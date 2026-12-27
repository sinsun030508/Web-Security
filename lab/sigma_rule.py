"""Sigma 탐지 규칙을 읽고 사건 하나에 맞춰 본다. 규칙에 쓰이는 만큼의 YAML만 직접 읽는다.

값의 뜻은 Sigma 명세(글자 크기 구별 안 함, *와 ?, 역슬래시)를 따르고, 결과는 pySigma와 SigmaHQ의 시험 자료로 견주었다.
"""

import base64
import ipaddress
import re
from dataclasses import dataclass, field

MAX_VALUE, MAX_DEPTH = 8000, 40
BLOCK = re.compile(r"([|>])([+-]?)\d?([+-]?)[ \t]*(?:#.*)?")
KEY = re.compile(r"(\"(?:\\.|[^\"\\]){0,500}\"|'(?:''|[^']){0,500}'|[^\s\"'#\-\[\]{},&*!|>%@`][^\n#]{0,500}?|-[^\s][^\n#]{0,500}?)[ \t]*:(?:[ \t]+|$)")
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v", "/": "/", '"': '"', "\\": "\\", " ": " "}
KNOWN = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "windash", "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "cased", "exists", "fieldref", "gt", "gte", "lt", "lte", "neq", "expand",
         "minute", "hour", "day", "week", "month", "year"}


class Map(dict):
    """이름마다 줄 번호를 함께 든다. 같은 이름이 두 번 나오면 twice에 적는다."""

    def __init__(self):
        super().__init__()
        self.lines, self.twice = {}, []


class Seq(list):
    def __init__(self):
        super().__init__()
        self.lines = []


# ---- YAML ----

def plain(text):
    """따옴표 없는 값."""
    text = text.strip()
    if text in ("", "~", "null", "Null", "NULL"):
        return None
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    if re.fullmatch(r"[+-]?(?:0|[1-9]\d{0,30})", text, re.A):
        return int(text)
    if re.fullmatch(r"0x[0-9a-fA-F]{1,30}", text):
        return int(text, 16)
    if re.fullmatch(r"[+-]?\d{1,30}\.\d{1,30}", text, re.A):
        return float(text)
    return text


def unescape(text):
    def one(m):
        if m[1]:
            return chr(min(int(m[1][1:], 16), 0x10FFFF))
        return ESCAPES.get(m[2], m[0])
    return re.sub(r"\\(?:(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})|(.))", one, text)


class Yaml:
    def __init__(self, text, first=1):
        self.rows, self.at, self.first = text.split("\n"), 0, first

    def fail(self, said, at=None):
        raise ValueError(f"{self.first + (self.at if at is None else at)}행: {said}")

    def peek(self):
        """다음에 읽을 줄의 들여쓰기. 끝이면 -1."""
        while self.at < len(self.rows):
            row = self.rows[self.at]
            body = row.lstrip(" ")
            if body.strip() and not body.startswith("#"):
                if body[0] == "\t":
                    self.fail("들여쓰기에 탭이 있습니다. YAML은 빈칸만 씁니다.")
                return len(row) - len(body)
            self.at += 1
        return -1

    def node(self, indent, depth=0):
        if depth > MAX_DEPTH:
            self.fail("너무 깊게 겹쳐 있습니다.")
        row = self.rows[self.at][indent:]
        if row == "-" or row.startswith("- "):
            return self.sequence(indent, depth)
        if KEY.match(row):
            return self.mapping(indent, depth)
        return self.scalar(row, indent - 1)

    def sequence(self, indent, depth):
        out = Seq()
        while self.peek() == indent:
            row = self.rows[self.at][indent:]
            if not (row == "-" or row.startswith("- ")):
                break
            out.lines.append(self.first + self.at)
            rest = row[1:].lstrip(" ")
            if not rest or rest.startswith("#"):
                self.at += 1
                deeper = self.peek()
                out.append(self.node(deeper, depth + 1) if deeper > indent else None)
                continue
            inner = indent + len(row) - len(rest)
            if rest == "-" or rest.startswith("- ") or KEY.match(rest):  # `- 이름: 값`은 줄표를 빈칸으로 본 것과 같다
                self.rows[self.at] = " " * inner + rest
                out.append(self.node(inner, depth + 1))
            else:
                out.append(self.scalar(rest, indent))
        return out

    def mapping(self, indent, depth):
        out = Map()
        while (now := self.peek()) >= indent:
            row = self.rows[self.at][indent:]
            if now > indent:
                self.fail("들여쓰기가 앞의 줄과 맞지 않습니다.")
            m = KEY.match(row)
            if not m:
                if row == "-" or row.startswith("- "):
                    break
                self.fail("`이름: 값`이 아닌 줄입니다. 콜론 뒤에 빈칸이 있는지 보세요.")
            key, no = m[1], self.first + self.at
            key = unescape(key[1:-1]) if key[0] == '"' else key[1:-1].replace("''", "'") if key[0] == "'" else key
            rest = row[m.end():].strip()
            if not rest or rest.startswith("#"):
                self.at += 1
                deeper = self.peek()
                next_row = self.rows[self.at][deeper:] if deeper >= 0 else ""
                value = self.node(deeper, depth + 1) if deeper > indent or deeper == indent and (next_row == "-" or next_row.startswith("- ")) else None
            else:
                value = self.scalar(rest, indent)
            if key in out:
                out.twice.append((key, out.lines[key], no))
            out[key], out.lines[key] = value, no
        return out

    def scalar(self, text, indent):
        """이 줄에서 시작하는 값. indent보다 깊은 다음 줄까지 이어질 수 있다."""
        began, text = self.at, text.strip()
        self.at += 1
        if m := BLOCK.fullmatch(text):
            return self.block(m[1], m[2] or m[3], indent)
        if text[0] in "\"'":
            end = re.compile(r"\"(?:\\.|[^\"\\])*\"" if text[0] == '"' else r"'(?:''|[^'])*'")
            while not (m := end.match(text)):
                if self.at >= len(self.rows) or self.at - began > 200:
                    self.fail("따옴표가 닫히지 않았습니다.", began)
                more = self.rows[self.at].strip()
                text = text[:-1] + more if text.endswith("\\") and text[0] == '"' else f"{text} {more}" if more else text + "\n"
                self.at += 1
            if text[m.end():].strip() and not re.match(r"\s+#", text[m.end():]):
                self.fail("닫는 따옴표 뒤에 글이 더 있습니다. 값 전체를 따옴표로 묶어야 합니다.", began)
            return unescape(m[0][1:-1]) if text[0] == '"' else m[0][1:-1].replace("''", "'")
        if text[0] in "[{":
            while text.count("[") + text.count("{") > text.count("]") + text.count("}") and self.at < len(self.rows) and self.at - began < 300:
                text += " " + self.rows[self.at].strip()
                self.at += 1
            return self.flow(text, began)
        if text[0] in "*&!%@`":
            self.fail(f"`{text[0]}`로 시작하는 값은 따옴표로 묶어야 합니다. YAML이 다른 뜻으로 읽습니다.", began)
        text = re.sub(r"(?:^|[ \t]+)#.*$", "", text)
        parts = [text]
        while self.at < len(self.rows):
            row = self.rows[self.at]
            body = row.strip()
            if body and (len(row) - len(row.lstrip(" ")) <= indent or body.startswith("#")):
                break
            if body and KEY.match(body):
                self.fail("값의 다음 줄에 `이름:`이 있습니다. 들여쓰기를 확인하세요.")
            parts.append(re.sub(r"[ \t]+#.*$", "", body))
            self.at += 1
        while len(parts) > 1 and not parts[-1]:
            parts.pop()
        return plain(text) if len(parts) == 1 else re.sub(r" ?\n ?", "\n", " ".join(p or "\n" for p in parts))

    def block(self, style, chomp, indent):
        rows, size = [], None
        while self.at < len(self.rows):
            row = self.rows[self.at]
            deep = len(row) - len(row.lstrip(" "))
            if row.strip() and deep <= indent:
                break
            if size is None and row.strip():
                size = deep
            rows.append(row[size or 0:] if row.strip() else "")
            self.at += 1
        while rows and not rows[-1]:
            rows.pop()
        text = "\n".join(rows) if style == "|" else re.sub(r"(?<!\n)\n(?!\n)", " ", "\n".join(rows))
        return text + ("" if chomp == "-" or not rows else "\n")

    def flow(self, text, began):
        """[a, 'b']와 {a: b}. 한 겹 안에 또 겹친 것까지."""
        at = 0

        def skip():
            nonlocal at
            while at < len(text) and text[at] in " \t":
                at += 1

        def item(depth):
            nonlocal at
            skip()
            if depth > 10 or at >= len(text):
                self.fail("대괄호나 중괄호가 닫히지 않았습니다.", began)
            if text[at] in "[{":
                closing, out = ("]", Seq()) if text[at] == "[" else ("}", Map())
                at += 1
                while True:
                    skip()
                    if at < len(text) and text[at] == closing:
                        at += 1
                        return out
                    value = item(depth + 1)
                    skip()
                    if closing == "}":
                        if text[at:at + 1] == ":":
                            at += 1
                            out[value], out.lines[value] = item(depth + 1), self.first + began
                        else:
                            self.fail("중괄호 안에 콜론이 없습니다.", began)
                    else:
                        out.append(value)
                        out.lines.append(self.first + began)
                    skip()
                    if text[at:at + 1] == ",":
                        at += 1
                    elif text[at:at + 1] != closing:
                        self.fail("대괄호나 중괄호가 닫히지 않았습니다.", began)
            m = re.compile(r"\"((?:\\.|[^\"\\])*)\"|'((?:''|[^'])*)'|((?:[^,\[\]{}:]|:(?! |$))+)").match(text, at)
            if not m:
                self.fail("대괄호 안의 값을 읽지 못했습니다.", began)
            at = m.end()
            return unescape(m[1]) if m[1] is not None else m[2].replace("''", "'") if m[2] is not None else plain(m[3])

        value = item(0)
        if text[at:].strip() and not re.match(r"\s*#", text[at:]):
            self.fail("닫는 괄호 뒤에 글이 더 있습니다.", began)
        return value


def read_yaml(text) -> list:
    """`---`로 나뉜 문서들. 읽지 못하면 줄 번호가 든 ValueError."""
    out, rows, start = [], [], 1
    for no, row in enumerate([*text.replace("\r\n", "\n").split("\n"), "---"], 1):
        if re.fullmatch(r"---[ \t]*(?:#.*)?|\.\.\.[ \t]*", row):
            reader = Yaml("\n".join(rows), start)
            if (indent := reader.peek()) >= 0:
                out.append(reader.node(indent))
                if reader.peek() >= 0:
                    reader.fail("앞의 줄과 이어지지 않습니다. 들여쓰기를 확인하세요.")
            rows, start = [], no + 1
        else:
            rows.append(row)
    return out


# ---- 값 ----

def glob(text) -> tuple:
    """(앞에 별표가 있나, 사이의 조각들, 뒤에 별표가 있나). 조각의 None은 아무 한 글자(?)."""
    parts, now, at = [], [], 0
    while at < len(text):
        c = text[at]
        if c == "\\" and text[at + 1:at + 2] in ("*", "?", "\\") and at + 1 < len(text):
            now.append(text[at + 1])
            at += 1
        elif c == "*":
            parts.append(now)
            now = []
        else:
            now.append(None if c == "?" else c)
        at += 1
    parts.append(now)
    return parts


def find_part(part, text, at, end):
    """조각이 처음 나오는 곳. 없으면 -1."""
    if None not in part:
        return text.find("".join(part), at, end)
    m = re.compile("".join("." if c is None else re.escape(c) for c in part), re.S).search(text, at, end)
    return m.start() if m else -1


def fits(parts, text) -> bool:
    """별표를 되짚지 않고 앞에서부터 하나씩 찾는다. 별표가 많아도 느려지지 않는다."""
    if len(parts) == 1:
        return len(parts[0]) == len(text) and find_part(parts[0], text, 0, len(text)) == 0
    first, last = parts[0], parts[-1]
    end = len(text) - len(last)
    if end < len(first) or first and find_part(first, text, 0, len(first)) != 0 or last and find_part(last, text, end, len(text)) != end:
        return False
    at = len(first)
    for part in parts[1:-1]:
        if part:
            at = find_part(part, text, at, end)
            if at < 0:
                return False
            at += len(part)
    return True


def lower(text):
    return "".join(c.lower() if len(c.lower()) == 1 else c for c in text)


@dataclass
class Test:
    """칸 하나의 조건. values 가운데 하나(every면 모두)가 맞으면 된다."""
    name: str  # 빈 글이면 칸을 가리지 않는 낱말
    mods: tuple
    values: list
    line: int
    checks: list = field(default_factory=list)  # 값마다 (사건의 값) -> True, False, None(판정 못 함)
    unsure: str = ""

    @property
    def every(self):
        return "all" in self.mods

    @property
    def flipped(self):
        return "neq" in self.mods


def spread(value, mods):
    """바꿈 표시(windash, base64, wide)를 풀어 맞춰 볼 글들을 만든다."""
    texts = [value]
    for mod in mods:
        if mod == "windash":
            texts = list(dict.fromkeys(re.sub(r"(?<!\S)[-/\u2013\u2014\u2015](?=\w)", dash, t) for t in texts for dash in "-/\u2013\u2014\u2015")) + [t for t in texts if not re.search(r"(?<!\S)[-/]", t)]
        elif mod in ("wide", "utf16le", "utf16be", "utf16"):
            texts = [t.encode({"utf16be": "utf-16-be", "utf16": "utf-16"}.get(mod, "utf-16-le")).decode("latin-1") for t in texts]
        elif mod == "base64":
            texts = [base64.b64encode(t.encode("latin-1" if all(ord(c) < 256 for c in t) else "utf-8")).decode() for t in texts]
        elif mod == "base64offset":
            raw = [t.encode("latin-1" if all(ord(c) < 256 for c in t) else "utf-8") for t in texts]
            texts = [base64.b64encode(b" " * n + r)[(0, 2, 3)[n]:(None, -3, -2)[(len(r) + n) % 3]].decode() for r in raw for n in range(3)]
    return list(dict.fromkeys(texts))


def as_word(value):
    return "" if value is None else str(value).lower() if isinstance(value, bool) else str(value)


def make_check(value, mods, test):
    """규칙의 값 하나로 (사건의 값, 사건) -> 맞는지를 만든다."""
    if "exists" in mods:
        return lambda got, _event: (got is not MISSING) is (value is True)
    if "fieldref" in mods:
        def same(got, event):
            other = event.get(str(value))
            if got is MISSING or other is MISSING:
                return False
            a, b = lower(as_word(got)), lower(as_word(other))
            return b in a if "contains" in mods else a.startswith(b) if "startswith" in mods else a.endswith(b) if "endswith" in mods else a == b
        return same
    if value is None:
        return lambda got, _event: got is MISSING or got is None
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            test.unsure = f"`{str(value)[:60]}`는 주소 묶음이 아닙니다."
            return lambda _got, _event: None

        def inside(got, _event):
            try:
                return ipaddress.ip_address(as_word(got).strip()) in net
            except ValueError:
                return False
        return inside
    if ways := [m for m in mods if m in ("gt", "gte", "lt", "lte")]:
        def compare(got, _event):
            try:
                a, b = float(got), float(value)
            except (TypeError, ValueError):
                return False
            return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[ways[0]]
        return compare
    if "re" in mods:
        from lab.regex_check import judge
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        try:
            pattern = re.compile(str(value), flags)
            risk = judge(str(value), flags)
            slow, most = risk.level != "안전" and risk.degree != 2, MAX_VALUE if risk.level == "안전" else 2000
        except (re.error, OverflowError, RecursionError, ValueError):
            test.unsure = "정규식을 읽지 못해 맞춰 보지 않았습니다."
            return lambda _got, _event: None
        if slow:
            test.unsure = "느려질 수 있는 정규식이라 맞춰 보지 않았습니다. `/tools/regex`에서 까닭을 볼 수 있습니다."
            return lambda _got, _event: None
        return lambda got, _event: bool(pattern.search(as_word(got)[:most]))
    if "expand" in mods or unknown(mods):
        test.unsure = "`%이름%` 자리에 무엇이 들어갈지 규칙 밖에서 정합니다." if "expand" in mods else f"모르는 바꿈 표시입니다: `{unknown(mods)[0][:40]}`"
        return lambda _got, _event: None
    text = as_word(value)
    options, cased = [], "cased" in mods
    encoded = any(m.startswith(("base64", "utf16", "wide")) for m in mods)
    for one in spread(text, mods):
        parts = [list(one)] if encoded else glob(one)
        if "contains" in mods or "endswith" in mods or not test.name:
            parts = [[], *parts]
        if "contains" in mods or "startswith" in mods or not test.name:
            parts = [*parts, []]
        options.append(parts if cased else [[c and lower(c) for c in p] for p in parts])

    def match(got, _event):
        if got is MISSING or got is None:
            return False
        seen = as_word(got)[:MAX_VALUE]
        seen = seen if cased else lower(seen)
        return any(fits(parts, seen) for parts in options)
    return match


def unknown(mods):
    return [m for m in mods if m not in KNOWN]


MISSING = object()


# ---- 조건 ----

TOKEN = re.compile(r"\s*(?:([()])|([\w*.-]+))", re.A)


@dataclass
class Rule:
    data: Map
    groups: dict  # 이름 -> [[Test, ...], ...] 안쪽은 모두 맞아야 하고, 바깥은 하나만 맞으면 된다
    lines: dict
    trees: list  # 읽은 조건식
    conditions: list
    notes: list

    def names(self, pattern):
        """`selection_*`나 them이 가리키는 이름들. 밑줄로 시작하는 이름은 them에서 뺀다."""
        if pattern == "them":
            return [n for n in self.groups if not n.startswith("_")]
        return [n for n in self.groups if fits(glob(pattern), n)]


def read_condition(text):
    """괄호, not, and, or 차례로 묶는다. ("name", 이름) ("of", 몇, 모양) ("not", x) ("and"|"or", [..])"""
    tokens, at = [], 0
    text = text.strip()
    while at < len(text):
        m = TOKEN.match(text, at)
        if not m:
            raise ValueError(f"조건식에서 `{text[at:at + 20]}`를 읽지 못했습니다.")
        tokens.append(m[1] or m[2])
        at = m.end()
    pos = 0

    def take(*words):
        nonlocal pos
        if pos < len(tokens) and tokens[pos].lower() in words:
            pos += 1
            return True
        return False

    def one(depth):
        nonlocal pos
        if depth > MAX_DEPTH:
            raise ValueError("조건식의 괄호가 너무 깊습니다.")
        if take("not"):
            return ("not", one(depth + 1))
        if take("("):
            inside = either(depth + 1)
            if not take(")"):
                raise ValueError("조건식의 괄호가 닫히지 않았습니다.")
            return inside
        if pos >= len(tokens) or tokens[pos] == ")" or tokens[pos].lower() in ("and", "or", "of"):
            raise ValueError("조건식의 `and`, `or`, `not` 앞뒤에 이름이 빠졌습니다.")
        word = tokens[pos]
        pos += 1
        if word.lower() in ("1", "any", "all") and take("of"):
            if pos >= len(tokens):
                raise ValueError("조건식의 `of` 뒤에 이름이 빠졌습니다.")
            pos += 1
            return ("of", "all" if word.lower() == "all" else "1", tokens[pos - 1])
        return ("name", word)

    def both(depth):
        items = [one(depth)]
        while take("and"):
            items.append(one(depth))
        return items[0] if len(items) == 1 else ("and", items)

    def either(depth):
        items = [both(depth)]
        while take("or"):
            items.append(both(depth))
        return items[0] if len(items) == 1 else ("or", items)

    tree = either(0)
    if pos != len(tokens):
        raise ValueError(f"조건식의 `{tokens[pos][:40]}` 앞에 `and`나 `or`가 빠졌습니다.")
    return tree


def read_tests(value, line):
    """selection 하나를 [[Test]]로."""
    if isinstance(value, Map):
        row = []
        for key, inner in value.items():
            name, *mods = str(key).split("|")
            row.append(make_test(name, tuple(m.lower() for m in mods), inner, value.lines[key]))
        return [row]
    if isinstance(value, Seq):
        out, words = [], []
        for item, no in zip(value, value.lines):
            if isinstance(item, (Map, Seq)):
                out += read_tests(item, no)
            else:
                words.append((item, no))
        if words:
            out.append([make_test("", (), [w for w, _no in words], words[0][1])])
        return out
    return [[make_test("", (), value, line)]]


def make_test(name, mods, value, line):
    values = list(value) if isinstance(value, list) else [value]
    if any(isinstance(v, (dict, list)) for v in values):
        raise ValueError(f"{line}행: 칸의 값 안에 또 다른 칸이 있습니다. 들여쓰기를 확인하세요.")
    test = Test(name, mods, values, line)
    test.checks = [make_check(v, mods, test) for v in values[:3000]]
    return test


def read_rule(text) -> Rule:
    docs = [d for d in read_yaml(text) if isinstance(d, Map)]
    data = next((d for d in docs if isinstance(d.get("detection"), Map)), None)
    if data is None:
        if any("correlation" in d for d in docs):
            raise ValueError("여러 사건을 세는 묶음 규칙(correlation)만 들어 있습니다. 그 규칙이 가리키는 바탕 규칙을 넣어 주세요.")
        raise ValueError("`detection:`이 있는 Sigma 규칙을 찾지 못했습니다.")
    notes = []
    if len(docs) > 1:
        notes.append(f"문서가 {len(docs)}개 들어 있어 `detection:`이 있는 첫 규칙만 보았습니다.")
    detection, groups, lines = data["detection"], {}, {}
    for name, value in detection.items():
        if name not in ("condition", "timeframe"):
            groups[str(name)], lines[str(name)] = read_tests(value, detection.lines[name]), detection.lines[name]
    given = detection.get("condition")
    conditions = [str(c) for c in (given if isinstance(given, list) else [given]) if c is not None]
    if not conditions:
        raise ValueError("`condition:`이 없습니다. 위에 적은 것들을 어떻게 묶을지 정해야 합니다.")
    trees = []
    for condition in conditions[:20]:
        main, pipe, count = condition.partition("|")
        if pipe:
            notes.append(f"`| {count.strip()[:60]}`는 옛 모양의 횟수 세기입니다. 지금은 따로 묶음 규칙(correlation)으로 적습니다. 여기서는 앞의 조건만 맞춰 보았습니다.")
        trees.append(read_condition(main))
    return Rule(data, groups, lines, trees, conditions, notes)


# ---- 맞추기 ----

class Event:
    """사건 하나. 칸의 이름은 글자 크기를 가리지 않고, 겹친 칸은 점으로 잇거나 끝 이름만으로도 찾는다."""

    def __init__(self, no, data, raw):
        self.no, self.data, self.raw = no, data, raw
        self.flat, self.short = {}, {}
        stack = [("", data, 0)]
        while stack and len(self.flat) < 2000:
            path, node, depth = stack.pop()
            for key, value in reversed(list(node.items())):
                full = f"{path}.{key}" if path else str(key)
                if isinstance(value, dict) and depth < 20:
                    stack.append((full, value, depth + 1))
                self.flat[lower(full)] = (full, value)
        for full, value in self.flat.values():
            if not isinstance(value, dict):
                self.short.setdefault(lower(full.rpartition(".")[2]), value)

    def get(self, name):
        name = lower(name)
        if name in self.flat and not isinstance(self.flat[name][1], dict):
            return self.flat[name][1]
        return self.short.get(name, MISSING)

    def words(self):
        return [self.raw, *(v for _k, v in self.flat.values() if not isinstance(v, dict))]


def all_of(results):
    results = list(results)
    return False if False in results else None if None in results else True


def any_of(results):
    results = list(results)
    return True if True in results else None if None in results else False


def flip(result):
    return None if result is None else not result


def try_test(test, event):
    def one(check):
        if test.name:
            got = event.get(test.name)
            if isinstance(got, list):
                return any_of(check(g, event) for g in got) if got else check(MISSING, event)
            return check(got, event)
        return any_of(check(got, event) for word in event.words() for got in (word if isinstance(word, list) else [word]))
    found = (all_of if test.every else any_of)(one(c) for c in test.checks)
    return flip(found) if test.flipped else found


def try_group(rows, event):
    return any_of(all_of(try_test(t, event) for t in row) for row in rows)


def try_tree(tree, rule, results):
    kind = tree[0]
    if kind == "name":
        return results.get(tree[1])
    if kind == "of":
        inside = [results[n] for n in rule.names(tree[2])]
        return None if not inside else (all_of if tree[1] == "all" else any_of)(inside)
    if kind == "not":
        return flip(try_tree(tree[1], rule, results))
    return (all_of if kind == "and" else any_of)(try_tree(t, rule, results) for t in tree[1])


def try_rule(rule, event):
    """(맞는지, {이름: 맞는지}). None은 판정하지 못한 것이다."""
    results = {name: try_group(rows, event) for name, rows in rule.groups.items()}
    return any_of(try_tree(t, rule, results) for t in rule.trees), results
