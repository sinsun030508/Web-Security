"""`.gitignore`, `.dockerignore`, `.npmignore`에 적은 줄이 어떤 파일을 빼는지 셈한다.

같은 줄이라도 세 프로그램이 다르게 읽는다. 진짜 git 2.43, 도커(fsutil과 moby/patternmatcher), npm 10.9(npm-packlist)와 견주어 맞췄다.
결과는 `(뺐는지, 정한 줄의 번호)`다. 정한 줄이 없으면 번호는 0이다.
"""

import posixpath
import re
from functools import lru_cache

NPM_FIRST = [".npmignore", ".gitignore", "**/.git", "**/.svn", "**/.hg", "**/CVS", "**/.git/**", "**/.svn/**", "**/.hg/**", "**/CVS/**", "/.lock-wscript", "/.wafpickle-*", "/build/config.gypi", "npm-debug.log",
             "**/.npmrc", ".*.swp", ".DS_Store", "**/.DS_Store/**", "._*", "**/._*/**", "*.orig", "/archived-packages/**"]
NPM_LAST = ["/.git", "!/package.json", "!/readme", "!/readme.*[^~$]", "!/copying", "!/copying.*[^~$]", "!/license", "!/license.*[^~$]", "!/licence", "!/licence.*[^~$]", "/.git", "/node_modules", ".npmrc", "/package-lock.json", "/yarn.lock", "/pnpm-lock.yaml"]
NAMED = {"alnum": "a-zA-Z0-9", "alpha": "a-zA-Z", "digit": "0-9", "lower": "a-z", "upper": "A-Z", "xdigit": "0-9A-Fa-f", "space": r"\s", "punct": r"!-/:-@\[-`{-~", "blank": r" \t"}
NEVER = r"(?!)"
GO_CLASS = re.compile(r"\[\^?(?:\\.|\[:\w{1,10}:\]|[^\\])(?:\\.|\[:\w{1,10}:\]|[^\\\]])*\]")
MAX_LINES, MAX_LINE = 2000, 400


class BadRule(ValueError):
    """프로그램이 줄을 읽지 못해 멈춘다."""


def lines_of(text):
    return [line[:MAX_LINE] for line in text.lstrip("\ufeff").split("\n")[:MAX_LINES]]


def parents(path):
    """`a/b/c`에서 `a`, `a/b`를 차례로 준다."""
    return [path[:m.start()] for m in re.finditer("/", path)]


class Glob:
    """`*`와 `**`가 많아도 느려지지 않는 정규식을 만든다.

    다음 `*`가 나머지를 모두 받아 주므로, 그 앞의 조각은 가장 먼저 맞는 자리 하나만 보면 된다. 그 자리를 `(?=(...))\\1` 꼴로 묶어 되돌아가지 않게 한다.
    """

    def __init__(self, star="[^/]"):
        self.star, self.done, self.text, self.last, self.count = star, "", "", -1, 0

    def add(self, piece):
        self.text += piece

    def lock(self, piece):
        self.count += 1
        return f"(?=(?P<g{self.count}>{piece}))(?P=g{self.count})"

    def gap(self):
        if self.last >= 0:
            self.text = self.text[:self.last] + self.lock(self.text[self.last:])
        self.last = len(self.text)
        self.text += self.star + "*?"

    def deep(self, after_slash):
        """`**/`. 바로 앞이 `/`일 때만 앞의 조각을 묶는다."""
        if after_slash and self.text:
            self.done += self.lock(self.text)
            self.text = ""
        self.last = -1
        self.text += "(?:.*?/)??"

    def made(self):
        return self.done + self.text


def bracket(text, at):
    """git의 `[...]`를 정규식으로 옮긴다. 닫히지 않으면 None."""
    i, inside = at + 1, []
    negated = text[i:i + 1] in ("!", "^") and text[i:i + 1] != ""
    i += negated
    first = True
    while i < len(text):
        if text[i] == "]" and not first:
            body = "".join(inside)
            if negated:
                return f"(?!/)[^{body}]" if body else "[^/]", i + 1
            return f"(?!/)[{body}]" if body else NEVER, i + 1
        first = False
        if text[i] == "[" and text[i + 1:i + 2] == ":":
            end = text.find("]", i + 2)
            if end < 0:
                return None
            if text[end - 1] == ":" and end - 1 > i + 1:
                if text[i + 2:end - 1] not in NAMED:
                    return None
                inside.append(NAMED[text[i + 2:end - 1]])
                i = end + 1
                continue
        if text[i] == "\\":
            i += 1
            if i >= len(text):
                return None
        low = text[i]
        i += 1
        if text[i:i + 1] == "-" and text[i + 1:i + 2] not in ("]", ""):
            i += 1
            if text[i] == "\\":
                i += 1
                if i >= len(text):
                    return None
            high = text[i]
            i += 1
            if low <= high:
                inside.append(f"{re.escape(low)}-{re.escape(high)}")
            continue
        inside.append(re.escape(low))
    return None


def git_regex(text, whole):
    """경로 전체를 보는 줄은 첫 특수 글자 앞을 따로 견주므로, 그 바로 뒤의 `**`도 맨 앞에 있는 것처럼 읽는다."""
    out, i, start = Glob(), 0, re.match(r"[^*?\[\\]*", text).end() if whole else 0
    while i < len(text):
        c = text[i]
        if c == "\\":
            if i + 1 >= len(text):
                return NEVER
            out.add(re.escape(text[i + 1]))
            i += 2
        elif c == "?":
            out.add("[^/]")
            i += 1
        elif c == "[":
            got = bracket(text, i)
            if got is None:
                return NEVER
            out.add(got[0])
            i = got[1]
        elif c == "*":
            end = i
            while text[end:end + 1] == "*":
                end += 1
            deep = end - i > 1 and (i == start or text[i - 1] == "/") and text[end:end + 1] in ("", "/")
            if deep and end == len(text):
                out.add(".*")
            elif deep:
                out.deep(text[i - 1:i] == "/")
                end += 1
            else:
                out.gap()
            i = end
        else:
            out.add(re.escape(c))
            i += 1
    return out.made()


@lru_cache(maxsize=4096)
def git_rule(line):
    """`(다시 넣는지, 폴더만인지, 이름만 보는지, 정규식)`. 규칙이 아닌 줄은 None."""
    line = line.removesuffix("\r")
    if not line or line[0] == "#":
        return None
    kept = len(line)
    while kept and line[kept - 1] == " " and (kept < 2 or line[kept - 2] != "\\" or (len(line[:kept - 1]) - len(line[:kept - 1].rstrip("\\"))) % 2 == 0):
        kept -= 1
    line = line[:kept]
    back = line.startswith("!")
    line = line[back:]
    only_folder = line.endswith("/")
    line = line[:-1] if only_folder else line
    if not line:
        return None
    whole = "/" in line
    line = line[1:] if whole and line[0] == "/" else line
    return back, only_folder, not whole, re.compile(git_regex(line, whole), re.S)


def git_out(text, path):
    """git이 `path`를 뺄까? 뺀 폴더 안의 파일은 다시 넣을 수 없다."""
    rules = [(no, rule) for no, line in enumerate(lines_of(text), 1) if (rule := git_rule(line))]
    for one, folder in [*((p, True) for p in parents(path)), (path, False)]:
        for no, (back, only_folder, name_only, pattern) in reversed(rules):
            if (folder or not only_folder) and pattern.fullmatch(one.rpartition("/")[2] if name_only else one):
                if not back:
                    return True, no
                break
        else:
            no = 0
    return False, no if rules else 0


def clean_path(text):
    """Go의 filepath.Clean."""
    return posixpath.normpath(re.sub("^/+", "/", text)) if text else "."


def class_regex(text):
    """이미 확인한 `[...]`를 파이썬 정규식으로 옮긴다. 안쪽의 `[:alpha:]` 같은 이름은 푼다."""
    back = text[1:2] == "^"
    body = re.sub(r"\[:(\w+):\]", lambda m: NAMED.get(m[1], NEVER), text[1 + back:-1])
    if body == text[1 + back:-1]:
        body = re.sub(r"(?<!\\)[\[^&~|]", r"\\\g<0>", body)
    try:
        re.compile(f"[{body}]")
    except re.error as error:
        raise BadRule(text) from error
    return f"[{'^' if back else ''}{body}]"


def go_class(text, at):
    """Go의 filepath.Match가 읽는 `[...]`의 끝. 잘못 적었으면 BadRule."""
    i, count = at + 1, 0
    i += text[i:i + 1] == "^"
    while not (text[i:i + 1] == "]" and count):
        for part in range(2):
            if i >= len(text) or text[i] in "-]":
                raise BadRule(text)
            i += 1 + (text[i] == "\\")
            if i >= len(text):
                raise BadRule(text)
            if part or text[i] != "-":
                break
            i += 1
        count += 1
    return i + 1


def check_match(text):
    """도커는 줄마다 `filepath.Match(줄, ".")`을 불러 잘못 적은 줄을 찾는다. 이 함수는 어긋나는 순간 멈추므로 뒤쪽의 잘못은 지나간다."""
    name, i = ".", 0
    while i < len(text):
        star = text[i] == "*"
        while text[i:i + 1] == "*":
            i += 1
        made, used = [], i
        while i < len(text) and text[i] != "*":
            end = go_class(text, i) if text[i] == "[" else i + 1 + (text[i] == "\\")
            if end > len(text):
                raise BadRule(text)
            one = text[i:end]
            made.append(class_regex(one) if one[0] == "[" else "[^/]" if one == "?" else re.escape(one[-1]))
            i = end
        if star and used == i:
            return
        for rest in [name, name[1:]] if star and name else [name]:
            m = re.match("".join(made), rest)
            if m and (m.end() == len(rest) or i < len(text)):
                name = rest[m.end():]
                break
        else:
            return


@lru_cache(maxsize=4096)
def docker_rule(line):
    """`(다시 넣는지, 견주는 함수)`. 규칙이 아닌 줄은 None."""
    if line.startswith("#") or not line.strip():
        return None
    line = line.strip()
    back = line[0] == "!"
    line = line[1:].strip() if back else line
    if line:
        line = clean_path(line)
        line = line[1:] if len(line) > 1 and line[0] == "/" else line
    line = clean_path("!" + line if back else line)
    if line == "!":
        raise BadRule(line)
    back = line[0] == "!"
    line = line[back:]
    check_match(line)
    out, kind, i, nth = Glob(), "exact", 0, 0
    while i < len(line):
        c = line[i]
        i += 1
        if c == "*" and line[i:i + 1] == "*":
            after_slash = line[i - 2:i - 1] == "/" and i > 1
            i += 1
            i += line[i:i + 1] == "/"
            if i >= len(line):
                if kind == "exact":
                    kind = "prefix"
                else:
                    out.add(".*")
                    kind = "regex"
            else:
                out.deep(after_slash)
                kind = "regex"
            if nth == 0:
                kind = "suffix"
        elif c == "*":
            out.gap()
            kind = "regex"
        elif c == "?":
            out.add("[^/]")
            kind = "regex"
        elif c == "\\":
            out.add(re.escape(line[i:i + 1]))
            i += 1
            kind = "regex"
        elif c == "[":
            m = GO_CLASS.match(line, i - 1)
            if not m:
                raise BadRule(line)
            out.add(class_regex(m[0]))
            i = m.end()
            kind = "regex"
        elif c == "]":
            out.add("\\]")
            kind = "regex"
        else:
            out.add(re.escape(c))
        nth += 1
    if kind == "exact":
        return back, lambda path: path == line
    if kind == "prefix":
        return back, lambda path: path.startswith(line[:-2])
    if kind == "suffix":
        tail = line[2:]
        return back, lambda path: path.endswith(tail) or tail.startswith("/") and path == tail[1:]
    try:
        pattern = re.compile(out.made())
    except re.error as error:
        raise BadRule(line) from error
    return back, lambda path: bool(pattern.fullmatch(path))


def docker_out(text, path):
    """`docker build`가 `path`를 보내지 않을까?"""
    rules = [(no, rule) for no, line in enumerate(lines_of(text), 1) if (rule := docker_rule(line))]
    before = [False] * len(rules)
    out, at = False, 0
    for one in [*parents(path), path]:
        out, at = False, 0
        for i, (no, (back, matches)) in enumerate(rules):
            hit = before[i] or back == out and matches(one)
            before[i] = hit
            if hit:
                out, at = not back, no
    return out, at


def split_braces(text):
    """`a{b,c}`를 `ab`, `ac`로 나눈다. 겹친 괄호와 범위(`{1..3}`)는 보지 않는다."""
    made = [text]
    for _ in range(6):
        nxt = []
        for one in made:
            m = re.search(r"\{([^{}]*,[^{}]*)\}", one)
            nxt += [one[:m.start()] + part + one[m.end():] for part in m[1].split(",")] if m else [one]
        if nxt == made or len(nxt) > 200:
            break
        made = nxt
    return made


@lru_cache(maxsize=4096)
def npm_part(part):
    if part == "**" or part == "":
        return part
    if set(part) == {"*"}:
        return re.compile(".+", re.S)
    out, i = Glob("."), 0
    while i < len(part):
        c = part[i]
        if c == "\\" and i + 1 < len(part):
            out.add(re.escape(part[i + 1]))
            i += 2
            continue
        if c == "[":
            m = re.compile(r"\[([!^]?)((?:\\.|\[:\w+:\]|[^\\\]])(?:\\.|\[:\w+:\]|[^\\\]])*)\]").match(part, i)
            if m:
                body = re.sub(r"\[:(\w+):\]", lambda k: NAMED.get(k[1], ""), m[2])
                body = body if body != m[2] else re.sub(r"[\[\]^]", r"\\\g<0>", m[2])
                try:
                    re.compile(f"[{body}]")
                except re.error:
                    return re.compile(NEVER)
                out.add(f"[{'^' if m[1] else ''}{body}]")
                i = m.end()
                continue
        if c == "*":
            out.gap()
            while part[i + 1:i + 2] == "*":
                i += 1
        else:
            out.add("." if c == "?" else re.escape(c))
        i += 1
    return re.compile(out.made(), re.I | re.S)


@lru_cache(maxsize=4096)
def npm_rule(line):
    """`(다시 넣는지, 조각으로 나눈 규칙들)`. 규칙이 아닌 줄은 None."""
    line = line.strip()
    if not line or line[0] == "#":
        return None
    bangs = len(line) - len(line.lstrip("!"))
    line = line[bangs:]
    made = []
    for one in split_braces(line) if line else ():
        parts = []
        for part in re.split("/+", one):
            if part == "**" and parts[-1:] == ["**"]:
                continue
            if part == ".." and parts and parts[-1] not in ("", "..", ".", "**"):
                parts.pop()
                continue
            parts.append(part)
        made.append(tuple(parts or [""]))
    return bangs % 2 == 1, tuple(made)


def same_part(rule, name):
    rule = npm_part(rule)
    return rule == name if isinstance(rule, str) else bool(rule.fullmatch(name))


def match_parts(rule, names, partial):
    """minimatch의 matchOne. `**`는 폴더 몇 겹이든 지난다."""
    if "**" not in rule:
        if not all(same_part(r, n) for r, n in zip(rule, names)):
            return False
        if len(rule) == len(names):
            return True
        return partial if len(names) < len(rule) else len(rule) == len(names) - 1 and names[-1] == ""
    first = rule.index("**")
    last = len(rule) - 1 - rule[::-1].index("**")
    head, body, tail = rule[:first], rule[first + 1:] if partial else rule[first + 1:last], () if partial else rule[last + 1:]
    if head and not match_parts(head, names[:first], partial):
        return False
    at, taken = first, 0
    if tail:
        if len(tail) + at > len(names):
            return False
        if match_parts(tail, names[len(names) - len(tail):], False):
            taken = len(tail)
        elif names[-1] != "" or at + len(tail) == len(names) or not match_parts(tail, names[len(names) - len(tail) - 1:], False):
            return False
        else:
            taken = len(tail) + 1
    if not body:
        return partial or bool(taken) or at < len(names)
    groups = [[]]
    for part in body:
        if part == "**":
            groups.append([])
        else:
            groups[-1].append(part)
    left = len(names) - taken
    after = [left - sum(map(len, groups[i:])) for i in range(len(groups))]

    @lru_cache(maxsize=None)
    def walk(at, nth, saw):
        if nth == len(groups):
            return saw or at < len(names)
        while at <= after[nth]:
            if match_parts(tuple(groups[nth]), names[at:at + len(groups[nth])], partial):
                got = walk(at + len(groups[nth]), nth + 1, saw)
                if got is not None:
                    return got
            at += 1
        return partial or None
    return bool(walk(at, 0, bool(taken)))


def npm_match(sets, path, partial=False):
    names = re.split("/+", path)
    base = next((n for n in reversed(names) if n), "")
    return any(match_parts(one, [base] if len(one) == 1 else names, partial) for one in sets)


def package_rules(package, files, folders):
    """package.json의 `files`, `main`, `bin`이 만드는 규칙. `files`가 없으면 첫 값은 None."""
    last, first = list(NPM_LAST), None
    listed = package.get("files")
    if isinstance(listed, list):
        first = ["*"]
        for one in listed[:200]:
            if not isinstance(one, str):
                continue
            one = one[1:] if one.startswith("./") else one
            one += "*" if one.endswith("/*") else ""
            real = posixpath.normpath(one.lstrip("!")).strip("/")
            if real in files:
                last.insert(0, "!" + one)
            else:
                first += ["!" + one] + (["!" + one + "/**"] if real in folders else [])
    for key in ("browser", "main"):
        if isinstance(package.get(key), str) and package[key]:
            last.append("!/" + package[key])
    programs = package.get("bin")
    for one in programs.values() if isinstance(programs, dict) else [programs] if isinstance(programs, str) else ():
        if isinstance(one, str):
            last.append("!/" + re.sub(r"^\./", "", one))
    return first, last


class Npm:
    """`npm pack`이 담는 파일을 셈한다. ignores는 {`.npmignore`나 `.gitignore`: 글}."""

    def __init__(self, ignores, package, paths):
        folders = {p for path in paths for p in parents(path)}
        first, last = package_rules(package, set(paths), folders)
        named = ".npmignore" if ".npmignore" in ignores else ".gitignore"
        self.source = "package.json의 files" if first is not None else named if named in ignores else ""
        self.groups = [(0, NPM_FIRST), *([(0, first)] if first is not None else [(1, lines_of(ignores[named]))] if named in ignores else []), (0, last)]
        self.rules = [(no * mine, rule) for mine, lines in self.groups for no, line in enumerate(lines, 1) if (rule := npm_rule(line))]
        self.kept = {}

    def keeps(self, entry, partial, base):
        """ignore-walk의 filterEntry. 맨 위 폴더의 규칙만 있으므로 전체 경로로 한 번 본다."""
        kept, at = True, 0
        for no, (back, sets) in self.rules:
            if back == kept or not sets:
                continue
            hit = npm_match(sets, "/" + entry) or npm_match(sets, entry)
            if not hit and partial:
                hit = npm_match(sets, f"/{entry}/") or npm_match(sets, entry + "/") or back and (npm_match(sets, "/" + entry, True) or npm_match(sets, entry, True))
                if not hit and base and any(len(one) <= (1 if one[-1] else 2) for one in sets):
                    hit = npm_match(sets, f"/{base}/") or npm_match(sets, base + "/") or back and (npm_match(sets, "/" + base, True) or npm_match(sets, base, True))
            if hit:
                kept, at = back, no
        return kept, at

    def out(self, path):
        steps = [*parents(path), path]
        for one in steps:
            folder = one != path
            if (one, folder) not in self.kept:
                self.kept[one, folder] = self.keeps(one, folder, one.rpartition("/")[2] if "/" in one else "")
            kept, at = self.kept[one, folder]
            if not kept:
                return True, at
        return False, at
