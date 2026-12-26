"""받을 값을 고르는 정규식이 글의 처음이나 끝 가운데 한쪽만 묶은 곳을 찾는다.

맞지 않으면 거절하는 조건에 쓰였고, 한쪽은 묶었는데 다른 쪽이 글자 묶음의 되풀이로 끝날 때만 알린다. `^가|나$`처럼 `|`가 묶는 표시를 갈라놓은 것도 본다.
"""

import re

from lab.anchor_rules import Unknown, split
from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "go", "java", "cs", "ruby"}
QUOTED = r"r?(?P<q>[\"'`])(?P<text>(?:\\.|(?!(?P=q))[^\\\n]){2,300})(?P=q)"
SLASHED = r"/(?P<text>(?:\\.|\[(?:\\.|[^\]\\\n]){1,200}\]|[^/\\\n\[]){2,300})/(?P<flags>[a-z]{0,8})"
# 그 자리에서 거절하는 조건
HERE = {
    "python": re.compile(rf"\bif\s+not\s+re\.(?P<call>match|search)\(\s{{0,3}}{QUOTED}"), "js": re.compile(rf"\bif\s{{0,2}}\(.{{0,80}}?!\s{{0,2}}{SLASHED}\.test\("),
    "php": re.compile(r"\bif\s{0,2}\(.{0,80}?!\s{0,2}preg_match\(\s{0,3}(?P<q>['\"])(?P<d>[/~#@])(?P<text>(?:\\.|(?!(?P=d)|(?P=q))[^\\\n]){2,300})(?P=d)(?P<flags>[a-zA-Z]{0,8})(?P=q)"),
    "cs": re.compile(r"\bif\s{0,2}\(.{0,80}?!\s{0,2}Regex\.IsMatch\([^\"\n]{1,120},\s{0,3}(?P<at>@?)\"(?P<text>(?:\\.|[^\"\\\n]){2,300})\""), "ruby": re.compile(rf"\bunless\s.{{0,80}}?(?:\.match\?\(|=~\s{{0,2}}){SLASHED}|\bif\s{{0,2}}!.{{0,80}}?\.match\?\({SLASHED.replace('?P<text>', '?P<text2>').replace('?P<flags>', '?P<flags2>')}"),
}
# 이름을 붙여 두고 나중에 쓰는 것: (이름을 붙이는 줄, 거절하는 조건)
NAMED = {
    "python": (re.compile(rf"^[ \t]{{0,40}}(?P<name>\w{{1,60}})\s{{0,3}}=\s{{0,3}}re\.compile\(\s{{0,3}}{QUOTED}"), r"\bif\s+not\s+{name}\.(?P<call>match|search)\("),
    "js": (re.compile(rf"^[ \t]{{0,40}}(?:export\s{{1,3}})?(?:const|let|var)\s{{1,3}}(?P<name>\w{{1,60}})\s{{0,3}}=\s{{0,3}}{SLASHED}\s{{0,3}};?\s{{0,3}}$"), r"\bif\s{{0,2}}\(.{{0,80}}?!\s{{0,2}}{name}\.test\("),
    "go": (re.compile(rf"^[ \t]{{0,40}}(?:var\s{{1,3}})?(?P<name>\w{{1,60}})\s{{0,3}}:?=\s{{0,3}}regexp\.MustCompile\(\s{{0,3}}{QUOTED}"), r"\bif\b.{{0,80}}?!\s{{0,2}}{name}\.MatchString\("),
    "java": (re.compile(r"\bPattern\s{1,3}(?P<name>\w{1,60})\s{0,3}=\s{0,3}Pattern\.compile\(\s{0,3}(?P<q>\")(?P<text>(?:\\.|[^\"\\\n]){2,300})\""), r"\bif\s{{0,2}}\(.{{0,80}}?!\s{{0,2}}{name}\.matcher\([^\n]{{1,80}}\)\.find\(\)"),
}
STOPS = re.compile(r"\b(?:return|abort|raise|throw|exit|die|halt|head|render|http\.Error|sendError|status|Forbid|BadRequest|redirect|reject)\b")
ANCHOR = {"^": 1, "\\A": 1, "$": 2, "\\z": 2, "\\Z": 2}


def bars(pieces):
    out, depth = [[]], 0
    for kind, text in pieces:
        depth += (kind == "open") - (kind == "close")
        if kind == "bar" and depth == 0:
            out.append([])
        else:
            out[-1].append((kind, text))
    return out


def half(pattern, begins=False):
    """한쪽만 묶었는지. begins: 부르는 함수가 처음을 묶어 준다(파이썬의 re.match)."""
    try:
        parts = bars(split(pattern))
    except Unknown:
        return False
    if any(not p for p in parts):
        return False
    tied = [(begins or ANCHOR.get(p[0][1]) == 1, ANCHOR.get(p[-1][1]) == 2) for p in parts]
    if len(parts) > 1:  # `^가|나$`
        return len(parts) == 2 and not begins and tied == [(True, False), (False, True)] and all(any(k == "rep" for k, _t in p) for p in parts)
    first, last = tied[0]
    if first == last or len(parts[0]) < 3 - begins:
        return False
    # 되풀이가 묶지 않은 쪽의 끝에 있어야 한다. `^https://`처럼 앞부분만 보려는 것은 뺀다
    kinds = [k for k, _t in parts[0]]
    if not last:
        tail = parts[0][-2:]
        body = [t for k, t in parts[0] if k in ("char", "dot")]
        return kinds[-1] == "rep" and tail[-1][1][0] in "+{" and tail[0][0] in ("cls", "esc") and tail[0][1] not in ("\\s", "\\S", "\\n") and not body and not any(k == "rep" for k in kinds[:-2])
    head = parts[0][:2]
    return kinds[1] == "rep" and head[0][0] in ("cls", "esc") and head[1][1][0] in "+{" and head[0][1] not in ("\\s", "\\S") and len(parts[0]) == 3


def plain(text, lang, quote=""):
    """따옴표 안의 글을 정규식으로"""
    return text.replace("\\\\", "\\") if lang == "java" or lang == "go" and quote == '"' else text.replace("\\/", "/")


def add_half(text, out):
    lang = out.lang
    if not re.search(r"\bre\.|\.test\(|preg_match|regexp\.|Pattern\.compile|Regex\.|match\?|=~", text):
        return
    rows = ["" if NOTE.match(row) else row[:600] for row in text.split("\n")]
    names = {}
    for no, row in enumerate(rows):
        if lang in NAMED and (m := NAMED[lang][0].search(row)):
            names[m["name"]] = (re.compile(NAMED[lang][1].format(name=re.escape(m["name"]))), plain(m["text"], lang, m.groupdict().get("q") or ""), no)
    for no, row in enumerate(rows):
        near = "\n".join(rows[no:no + 3])
        if "if" not in row and "unless" not in row or not STOPS.search(near) or re.search(r"parseInt|Number\(", near):  # 수로 읽어 쓰는 것은 뺀다
            continue
        if lang in HERE and (m := HERE[lang].search(row)):
            got = m.groupdict()
            if half(plain(got["text"] or got.get("text2") or "", lang), got.get("call") == "match"):
                out.add("halfmatch", no + 1, "중간", unsure=True)
                continue
        for rule, pattern, made in names.values():
            if (m := rule.search(row)) and half(pattern, m.groupdict().get("call") == "match"):
                out.add("halfmatch", made + 1, "중간", unsure=True)
