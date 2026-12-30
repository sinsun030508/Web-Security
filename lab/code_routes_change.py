"""주소 목록에서 GET인데 값을 바꾸는 주소를 찾는다. 처리하는 함수가 다른 파일에 있어도 두 번까지 따라간다.

한 파일 안에서 끝나는 것은 코드 검사(code_getchange.py)가 줄로 알려 준다. 여기서는 routes.php와 컨트롤러처럼 나뉜 것을 잇는다.
"""

import re
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath

from lab.code_check import SUFFIXES, suffix
from lab.code_getchange import CHECKED, FINE_PATH, change_in
from lab.code_laravel import pairs
from lab.code_other import blank, drop_comments
from lab.code_routes import Route
from lab.pcap_base import clean

FUNCTIONS = {
    "python": re.compile(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w{1,100})[ \t]*\(", re.M),
    "js": re.compile(r"\bfunction\s+(\w{1,100})\s*\(|\b(\w{1,100})\s*[:=]\s*(?:async\s*)?(?:function\b|\([^()\n]{0,300}\)\s*(?::[^={\n]{1,100})?=>|\w{1,60}\s*=>)|^[ \t]*(?:(?:public|private|static|async)[ \t]+){0,3}(\w{1,100})[ \t]*\([^()\n]{0,300}\)[ \t]*(?::[^={;\n]{1,100})?\{", re.M),
    "php": re.compile(r"\bfunction\s+(\w{1,100})\s*\("),
    "java": re.compile(r"^[ \t]*(?:@\w{1,60}[ \t]+){0,3}(?:(?:public|protected|private|static|final|synchronized)[ \t]+){0,4}[\w<>\[\],.? ]{1,100}[ \t](\w{1,100})[ \t]*\([^;{}]{0,1000}\)[^;{}()]{0,200}\{", re.M),
    "cs": re.compile(r"^[ \t]*(?:(?:public|protected|private|internal|static|async|virtual|override)[ \t]+){1,5}[\w<>\[\],.? ]{1,100}[ \t](\w{1,100})[ \t]*\([^;{}]{0,1000}\)\s{0,40}(?=\{|=>)", re.M),
    "go": re.compile(r"^func\s+(?:\([^()\n]{1,100}\)\s*)?(\w{1,100})\s*\(", re.M),
}
WORDS = re.compile(r"^(?:if|for|while|switch|catch|return|else|new|function|constructor|with|do)$")
CLASS = re.compile(r"\b(?:class|interface|trait)\s+(\w{1,100})|^func\s+\(\w{0,40}\s*\*?(\w{1,100})\)", re.M)
CALL = re.compile(r"(?:\b(\w{1,60})\s*(?:\(\))?\s*(?:\.|->|::))?\b(\w{3,100})\s*\(")
CHANGING_NAME = re.compile(r"^(?:_?(?:do|soft|force|batch|bulk|logic)_?)?(?:delete|remove|destroy|erase|drop|purge|cancel|refund|charge|transfer|withdraw|pay|update|set|save|insert|create|add|change|approve|reject|disable|enable)", re.I)


@dataclass
class Body:
    file: str
    owner: str
    text: str
    line: int


@dataclass
class Change:
    route: Route
    what: str
    file: str
    line: int
    through: list  # 거쳐 간 함수의 이름


def read_bodies(name, text, lang, into):
    text = text if lang == "python" else drop_comments(text, lang)
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    found = list(FUNCTIONS[lang].finditer(text))[:5000]
    owners = [(m.start(), m[1] or m[2]) for m in re.finditer(r"^class\s+(\w{1,100})()", text, re.M)] if lang == "python" else [(m.start(), m[1] or m[2]) for m in CLASS.finditer(text)]
    spots = [at for at, _owner in owners]
    ends = {} if lang == "python" else pairs(re.sub(r"\"(?<!\\\")(?:\\.|[^\"\\\n])*\"|'(?<!\\')(?:\\.|[^'\\\n])*'", lambda m: blank(m[0]), text))
    opens = sorted(at for at in ends if text[at] == "{")
    for n, m in enumerate(found):
        title = next((g for g in (m.groups()[1:] if lang == "python" else m.groups()) if g), "")
        if WORDS.match(title):
            continue
        if lang == "python":
            end = next((x.start() for x in found[n + 1:n + 200] if len(x[1]) <= len(m[1])), len(text))
        else:
            at = bisect_right(opens, m.end() - 2)
            near = opens[at] if at < len(opens) else -1
            end = ends[near] if 0 <= near < m.end() + 1500 else min(text.find("\n", m.end()) % (len(text) + 1), m.end() + 500)
        spot = bisect_right(spots, m.start()) - 1
        into[title].append(Body(name, owners[spot][1] if spot >= 0 else "", text[m.start():min(end, m.start() + 12_000)], bisect_right(starts, m.start())))


def same_owner(receiver, owner):
    """userService와 UserServiceImpl, orders와 OrderRepository를 같은 것으로 본다."""
    a, b = (re.sub(r"_|^[iI](?=[A-Z])|impl$", "", w, flags=re.I if w.lower().endswith("impl") else 0).lower() for w in (receiver, owner))
    return bool(a and b) and (a in b or b in a)


def follow(body, bodies, depth, seen, title):
    if m := change_in(body.text, title):
        return m.group(), body.file, body.line + body.text.count("\n", 0, m.start()), []
    if depth == 0 or CHECKED.search(body.text):
        return None
    for m in list(CALL.finditer(body.text))[1:200]:
        receiver, name = m[1] or "", m[2]
        if not CHANGING_NAME.search(name) or name in seen:
            continue
        there = bodies.get(name, [])
        fits = [b for b in there if same_owner(receiver, b.owner)] if receiver and receiver not in ("this", "self", "static") else [b for b in there if b.file == body.file or not receiver]
        if len(fits) != 1:  # 이름이 같은 함수가 여럿이면 어느 것인지 알 수 없다
            continue
        if found := follow(fits[0], bodies, depth - 1, seen | {name}, title):
            return found[0], found[1], found[2], [name, *found[3]]
    return None


def find_changes(routes, texts):
    """GET으로 열리는 주소 가운데, 따라가 보니 값을 바꾸는 것."""
    by_lang = defaultdict(lambda: defaultdict(list))
    langs = {name: SUFFIXES.get(suffix(name)) for name, _text in texts}
    wanted = [r for r in routes if ("GET" in r.method.split(", ") or r.method == "모두" and r.file.endswith((".java", ".php"))) and not FINE_PATH.search(r.path)]
    used = {langs.get(r.file) for r in wanted} & set(FUNCTIONS)
    for name, text in texts:
        if langs[name] in used:
            read_bodies(clean(name, 160), text, langs[name], by_lang[langs[name]])
    out = []
    for r in wanted:
        lang = langs.get(r.file)
        if lang not in used:
            continue
        owner, _, title = r.name.rpartition(".")
        there = by_lang[lang].get(title, [])
        near = [b for b in there if b.file == r.file and b.line >= r.line] if lang in ("java", "cs", "python") and not (lang == "python" and any(w in PurePosixPath(r.file).name for w in ("urls",))) else []
        fits = near[:1] or [b for b in there if owner and same_owner(owner, b.owner or PurePosixPath(b.file).name.split(".")[0])] or there
        if len(fits) != 1:
            continue
        if found := follow(fits[0], by_lang[lang], 2, frozenset([title]), r.path + r.name):
            out.append(Change(r, clean(re.sub(r"\s+", " ", found[0]), 80), found[1], found[2], found[3]))
    return out
