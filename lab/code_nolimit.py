"""요청에 적힌 개수를 위쪽 한도 없이 그대로 조회에 쓰는 곳을 찾는다.

`?limit=100000000` 한 번으로 표를 모두 가져가거나 서버의 기억 공간을 채운다. 가장 큰 값을 견주는 줄이 있으면 넘어간다.
"""

import re

NAME = r"(?:limit|per_?page|page_?size|page_?limit|max_?results|take|size|count|num|rows|top|length)"
FROM = {
    "js": rf"\breq(?:uest)?\.(?:query|body|params)(?:\.{NAME}\b|\[\s?['\"]{NAME}['\"]\s?\])|\bsearchParams\.get\(\s?['\"]{NAME}['\"]\s?\)|\bctx\.(?:request\.)?query\.{NAME}\b",
    "python": rf"\brequest\.(?:args|form|values|GET|POST|query_params|json)(?:\.get\(\s?['\"]{NAME}['\"][^()\n]{{0,60}}\)|\[\s?['\"]{NAME}['\"]\s?\])",
    "php": rf"\$_(?:GET|POST|REQUEST)\[\s?['\"]{NAME}['\"]\s?\]|(?:\$request|\brequest\(\))->(?:input|query|get|integer)\(\s?['\"]{NAME}['\"][^()\n]{{0,40}}\)|\$request->{NAME}\b(?!\()",
    "ruby": rf"\bparams(?:\[\s?:?['\"]?{NAME}['\"]?\s?\]|\.fetch\(\s?:{NAME}\b[^()\n]{{0,30}}\))",
    "go": rf"\b(?:r|req|request)\.(?:URL\.Query\(\)\.Get|FormValue)\(\s?\"{NAME}\"\s?\)|\bc(?:tx)?\.(?:Query|QueryParam|DefaultQuery|QueryInt|FormValue)\(\s?\"{NAME}\"[^()\n]{{0,30}}\)",
}
VAR = {"js": r"[\w$]{1,40}", "python": r"\w{1,40}", "php": r"\$\w{1,40}", "ruby": r"\w{1,40}", "go": r"\w{1,40}"}
MAKE = {
    "js": r"(?:const|let|var)\s{1,3}(?P<var>[\w$]{1,40})\s?(?::\s?\w{1,20}\s?)?=\s?", "python": r"^[ \t]*(?P<var>\w{1,40})\s?(?::\s?\w{1,20}\s?)?=\s?",
    "php": r"(?P<var>\$\w{1,40})\s?=\s?", "ruby": r"^[ \t]*(?P<var>\w{1,40})\s?=\s?", "go": r"^[ \t]*(?P<var>\w{1,40})(?:,\s?\w{1,20})?\s?:?=\s?",
}
# 받은 값을 그대로 넣는 곳. @@ 자리에 변수나 요청의 값이 온다
WRAP = r"(?:(?:Number|parseInt|int|intval|\(int\)|\+|max)\s?\(?\s?(?:1\s?,\s?)?){0,2}"
SINKS = {
    "js": [r"\.(?:limit|take)\(\s?" + WRAP + "@@", r"\b(?:take|limit)\s?:\s?" + WRAP + "@@", r"\bLIMIT\s{1,3}\$\{\s?" + WRAP + "@@", r"\bLIMIT\s{1,3}(?:\?|\$\d)[^\n]{0,60}[\"'`]\s?,\s?\[[^\]\n]{0,80}?\b" + WRAP + "@@"],
    "python": [r"\.(?:limit|paginate|fetchmany)\((?:\s?page\s?=[^,()\n]{1,40},\s?per_page\s?=\s?|\s?per_page\s?=\s?)?\s?" + WRAP + "@@", r"\bLIMIT\s{1,3}\{\s?" + WRAP + "@@", r"\bLIMIT\s{1,3}(?:\?|%s)[^\n]{0,60}[\"']\s?,\s?[(\[][^)\]\n]{0,80}?\b" + WRAP + "@@", r"\bPaginator\([^,()\n]{1,80},\s?" + WRAP + "@@"],
    "php": [r"(?:->|::)(?:limit|take|paginate|simplePaginate|cursorPaginate|setMaxResults)\(\s?" + WRAP + "@@", r"\bLIMIT\s{1,3}(?:[^\n;]{0,60},\s?)?[\"']?\s?[.{]?\s?" + WRAP + "@@"],
    "ruby": [r"\.(?:limit|per|take|first)\(\s?@@", r"\bpaginate\([^()\n]{0,80}\bper_page:\s?@@", r"\blimit:\s?@@"],
    "go": [r"\.Limit\(\s?(?:int(?:64)?\(\s?)?@@", r"\bLIMIT\s{1,3}(?:\?|\$\d)[^\n]{0,60}[\"`]\s?,[^\n]{0,80}?\b@@\b"],
}
CAPPED = re.compile(r"\bmin\s?\(|\.min\b|\bclamp|\bin_array\b|\bcoerce|\bvalidat|\ble\s?=|\bmax_?(?:limit|per_?page|page_?size|results|size|rows|count|num)|\bz\.|\bJoi\b|\binclude\?|\.includes\(|\bintersect", re.I)
NOTE = re.compile(r"\s{0,60}(?://|#(?!\[)|\*|/\*)")
FAR = 3000
MADE = {lang: re.compile(rf"{MAKE[lang]}(?P<rest>[^\n]{{0,80}}?(?:{FROM[lang]})[^\n]{{0,100}})", re.M) for lang in FROM}
STRAIGHT = {lang: [re.compile(s.replace("@@", f"(?:{FROM[lang]})")) for s in SINKS[lang]] for lang in FROM}
LANGS = set(FROM)
RULED = re.compile(rf"['\"]{NAME}['\"]\s?=>\s?[\['\"][^\n]{{0,120}}?\b(?:max|between|in|lte):")  # 라라벨의 validate


def add_limits(text, out):
    if out.lang == "php" and RULED.search(text):
        return
    rows, seen = text.split("\n"), set()

    def found(at, line):
        no = text.count("\n", 0, at) + 1
        if no not in seen and not NOTE.match(rows[no - 1]) and not CAPPED.search(line):
            seen.add(no)
            out.add("nolimit", no, "중간")

    for shape in STRAIGHT[out.lang]:
        for m in shape.finditer(text):
            found(m.start(), rows[text.count("\n", 0, m.start())])
    for m in list(MADE[out.lang].finditer(text))[:200]:
        if CAPPED.search(m["rest"]) or re.search(r"(?<![-=])[<>](?!=?>)", m["rest"]):
            continue
        after, var = text[m.end():m.end() + FAR], re.escape(m["var"]) + r"(?![\w$])"
        spots = [s for shape in SINKS[out.lang] if (s := re.search(shape.replace("@@", var), after))]
        if not spots:
            continue
        spot = min(spots, key=lambda s: s.start())
        between = after[:spot.start()]
        if re.search(rf"(?<![\w$]){var}\s?(?:[<>]|\.clamp|=[^=])|[<>]=?\s?{var}", between) or CAPPED.search(between):
            continue
        found(m.end() + spot.start(), spot[0])
