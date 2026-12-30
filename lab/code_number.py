"""숫자로 바꾼 값을 확인하는 곳에서 두 가지를 찾는다.

nancheck: `NaN`이 될 수 있는 수를, 거절하는 조건으로만 확인하고 셈에 쓴다. `NaN`은 무엇과 견주어도 거짓이라 모두 지나간다.
rawnumber: `parseInt`나 `(int)`로 읽은 수를 한도와 견주고는, 쓸 때는 받은 글자를 그대로 쓴다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"js", "python", "go", "java", "kotlin", "cs", "php"}
FROM = {
    "js": r"req(?:uest)?\.(?:body|query|params)\b|\bbody\.\w|\bformData\.get\(|\bsearchParams\.get\(", "python": r"request\.(?:form|args|values|json|get_json|GET|POST|data)\b", "go": r"\.FormValue\(|\.Query\(\)\.Get\(|\.PostFormValue\(|\bc\.(?:Query|PostForm|Param)\(",
    "java": r"\.getParameter\(", "kotlin": r"\.getParameter\(|\bparameters\[|\bparams\[", "cs": r"\bRequest\.(?:Form|Query)\[",
}
MADE = {
    "js": r"(?:const|let|var)?\s{0,3}(?P<name>\w{1,60})\s{0,3}(?::\s{0,2}number\s{0,2})?=\s{0,3}(?:Number|parseFloat|parseInt|Number\.parseInt|Number\.parseFloat)\((?P<from>.{0,200})", "python": r"(?P<name>\w{1,60})\s{0,3}=\s{0,3}float\((?P<from>.{0,200})",
    "go": r"(?P<name>\w{1,60}),\s{0,2}\w{1,20}\s{0,3}:?=\s{0,3}strconv\.ParseFloat\((?P<from>.{0,200})", "java": r"(?:double|float|Double|Float|var)\s{1,3}(?P<name>\w{1,60})\s{0,3}=\s{0,3}(?:Double\.(?:parseDouble|valueOf)|Float\.parseFloat)\((?P<from>.{0,200})",
    "kotlin": r"va[lr]\s{1,3}(?P<name>\w{1,60})\s{0,3}(?::\s{0,2}Double\??\s{0,2})?=\s{0,3}(?P<from>.{0,200})\.to(?:Double|Float)(?:OrNull)?\(\)", "cs": r"(?:double|float|var)\s{1,3}(?P<name>\w{1,60})\s{0,3}=\s{0,3}(?:double|float)\.Parse\((?P<from>.{0,200})",
}
FROM = {k: re.compile(v) for k, v in FROM.items()}
MADE = {k: re.compile(r"^[ \t]{0,60}" + v) for k, v in MADE.items()}
TURN = {"js": re.compile(r"\b(?:parseInt|parseFloat)\(\s{0,2}(req\.(?:body|query|params)\.\w{1,60})\b"), "php": re.compile(r"(?:\(int\)\s{0,2}|\bintval\(\s{0,2})(\$_(?:GET|POST|REQUEST)\[['\"]\w{1,60}['\"]\])")}
SIZE = re.compile(r"[<>]=?\s{0,3}[\w$.]|[\w)]\s{0,3}[<>]")
FINE = re.compile(r"isNaN|isFinite|isInteger|isSafeInteger|is_integer|IsNaN|IsInf|IsFinite|isfinite|isnan|ctype_digit|is_numeric|filter_var|preg_match|\.test\(|\bmatch\(|zod|\bjoi\b|validat|toFixed\(0\)|BigInt", re.I)
STOPS = re.compile(r"\b(?:return|abort|raise|throw|http\.Error|die|exit|sendError|reject|respond|BadRequest)\b")
STARTS = re.compile(r"^(?:async\s{1,3})?(?:def|func|fun|function|class)\b|^(?:app|router)\.\w{2,7}\(|^@")
MAX_AFTER = 40


def add_numbers(text, out):
    lang = out.lang
    if lang in MADE and FROM[lang].search(text):
        find_nan(["" if NOTE.match(row) else row[:600] for row in text.split("\n")], lang, out)
    if lang in TURN and TURN[lang].search(text):
        find_raw(["" if NOTE.match(row) else row[:600] for row in text.split("\n")], lang, out)


def body_after(rows, no):
    """이 줄 다음부터 같은 함수가 끝날 때까지의 줄"""
    out = []
    for row in rows[no + 1:no + 1 + MAX_AFTER]:
        if STARTS.match(row):
            break
        out.append(row)
    return out


def find_nan(rows, lang, out):
    for no, row in enumerate(rows):
        m = MADE[lang].match(row)
        if not m or not FROM[lang].search(m["from"]) or lang == "js" and re.search(r"\|\|\s{0,3}[\w-]", m["from"]) or FINE.search(row):
            continue
        name = re.escape(m["name"])
        after = body_after(rows, no)
        whole = "\n".join(after)
        if FINE.search(whole) or re.search(rf"!\s{{0,2}}{name}\b|!\(\s{{0,2}}{name}\b|\bnot\s{{1,3}}\(?\s{{0,2}}(?:\d+\s{{0,2}}<=?\s{{0,2}})?{name}\b|\|\|\s{{0,3}}!\(", whole):
            continue
        guard = next((i for i, r in enumerate(after) if re.search(rf"\bif\b.{{0,120}}\b{name}\s{{0,3}}[<>]|\bif\b.{{0,120}}[<>]=?\s{{0,3}}{name}\b", r) and STOPS.search("\n".join(after[i:i + 3]))), None)
        if guard is None or re.search(rf"\bif\b.{{0,40}}\b\d+\s{{0,2}}<=?\s{{0,2}}{name}\s{{0,2}}<=?", after[guard]):
            continue
        if re.search(rf"[-+]=?\s{{0,3}}{name}\b|\b{name}\s{{0,3}}[-+*]", "\n".join(after[guard + 1:])):
            out.add("nancheck", no + 1 + guard + 1, "중간")


def find_raw(rows, lang, out):
    for no, row in enumerate(rows):
        m = TURN[lang].search(row)
        if not m:
            continue
        named = re.match(r"[ \t]{0,60}(?:(?:const|let|var)\s{1,3})?(\$?\w{1,60})\s{0,3}=[^=]", row)
        after = body_after(rows, no)
        # 그 자리에서 견주거나, 이름을 붙인 뒤에 견준다
        if named:
            guard = next((i for i, r in enumerate(after) if re.search(rf"\bif\b.{{0,120}}{re.escape(named[1])}\s{{0,3}}[<>]", r)), None)
        else:
            guard = -1 if re.search(r"\bif\b", row) and SIZE.search(row[m.end():]) else None
        if guard is None or FINE.search("\n".join([row, *after[:guard + 1]])) or not STOPS.search("\n".join([row, *after][guard + 1:guard + 4])):
            continue
        for i, later in enumerate(after[guard + 1:], guard + 1):
            left = re.sub(r"(?:Number|parseInt|parseFloat|intval|floatval)\([^()]{0,120}\)|\((?:int|float)\)\s{0,2}\S{1,80}", "", later)
            if m[1] in left and not re.search(r"\b(?:log|console|error_log|logger|json|send|render|echo)\b", left):
                out.add("rawnumber", no + 1 + i + 1, "높음")
                break
