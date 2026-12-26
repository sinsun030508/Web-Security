"""값 하나를 확인하고는 받은 글을 통째로 넘기거나, 배열일 수 있는 값을 글자로 믿고 확인하는 곳을 찾는다.

같은 이름이 두 번 오면 언어마다 고르는 값이 다르다. 하나만 확인하고 원래의 글을 뒤로 넘기면, 뒤에서는 확인하지 않은 값을 쓸 수 있다.
"""

import re

from lab.code_shared import NOTE, part

LANGS = {"js", "python", "php", "go", "java", "ruby"}
SENDS = r"requests\.\w{3,7}\(|httpx\.\w{3,7}\(|urlopen\(|\bfetch\(|axios|curl_|file_get_contents\(|http\.(?:Get|Post|NewRequest)|restTemplate|HttpRequest|\b\w{0,20}client\.(?:Get|Post|Do)\(|WebClient|Net::HTTP|Faraday|URI\(|https?://"
WHOLE = {
    "python": re.compile(r"\brequest\.query_string\b"), "php": re.compile(r"\$_SERVER\[\s{0,2}['\"]QUERY_STRING['\"]\s{0,2}\]"), "go": re.compile(r"\b\w{1,10}\.URL\.RawQuery\b"),
    "java": re.compile(r"\bgetQueryString\(\)"), "ruby": re.compile(r"\brequest\.query_string\b"), "js": re.compile(r"\breq(?:uest)?\.(?:originalUrl|url)\b"),
}
ONE = {
    "python": re.compile(r"\brequest\.args(?:\.get\(|\[)"), "php": re.compile(r"\$_GET\["), "go": re.compile(r"\.Query\(\)\.Get\(|\.FormValue\("), "java": re.compile(r"\bgetParameter\(|@RequestParam\b"),
    "ruby": re.compile(r"\bparams\[|\bparams\.(?:require|fetch)\("), "js": re.compile(r"\breq(?:uest)?\.query\b"),
}
SENT = re.compile(SENDS, re.I)
HANDLER = re.compile(r"^[ \t]*(?:async\s{1,3})?(?:def|func|function|public|private|protected|@app\.|@bp\.|(?:app|router)\.(?:get|post|use|all)\(|get\s|post\s)")
STOPS = re.compile(r"\b(?:abort|halt|http_response_code|die|exit|sendError|sendStatus|status|http\.Error|ResponseStatusException|head|HttpStatus)\b", re.I)
COUNTED = re.compile(r"getlist\(|getParameterValues|\blen\(\s{0,2}\w{1,20}(?:\.URL)?\.Query\(\)|urlencode|\.Encode\(\)|to_query|Array\.isArray|typeof", re.I)
TEXTLY = re.compile(r"\breq\.(?:query|body)\.(\w{1,60})\.(?:includes|indexOf)\(\s{0,2}[\"'`](?:\.\.|<|\.\./|//|http|script|<script|'|--|;)")
NAMED = re.compile(r"\{([\w\s,]{1,200})\}\s{0,3}=\s{0,3}req\.(?:query|body)\b|\b(\w{1,60})\s{0,3}=\s{0,3}req\.(?:query|body)\.\w{1,60}\s{0,3};?\s{0,3}$")
CHECKS = re.compile(r"\b(\w{1,60})\.(?:includes|indexOf)\(\s{0,2}[\"'`](?:\.\.|<|\.\./|//|http|script|<script|'|--|;)")
EXPRESS = re.compile(r"\bexpress\b|\b(?:app|router)\.(?:get|post|use|all)\(")


def add_values(text, out):
    lang = out.lang
    rows = ["" if NOTE.match(row) else row[:600] for row in text.split("\n")]
    if WHOLE[lang].search(text) and ONE[lang].search(text):
        find_whole(rows, lang, out)
    if lang == "js" and EXPRESS.search(text):
        find_texts(rows, out)


def find_whole(rows, lang, out):
    for no, row in enumerate(rows):
        if not WHOLE[lang].search(row):
            continue
        near = "\n".join(rows[max(0, no - 1):no + 5])
        before = "\n".join(part(rows[:no], no - 1, lang)) if no else ""
        if SENT.search(near) and ONE[lang].search(before) and STOPS.search(before) and not COUNTED.search(before + near):
            out.add("manyvals", no + 1, "높음")


def find_texts(rows, out):
    """`req.query.name.includes("..")`: 배열이 오면 includes는 원소가 통째로 같은지를 본다."""
    names = {}
    for no, row in enumerate(rows):
        if HANDLER.match(row):
            names = {}
        if m := NAMED.search(row):
            for name in re.findall(r"\w+", m[1] or m[2]):
                names[name] = no
        for m in [*TEXTLY.finditer(row), *(c for c in CHECKS.finditer(row) if c[1] in names)]:
            around = "\n".join(rows[max(0, no - 12):no + 1])
            if not re.search(rf"typeof\s{{1,3}}(?:req\.\w{{4,5}}\.)?{re.escape(m[1])}\b|String\([^)\n]{{0,60}}\b{re.escape(m[1])}\b|isArray|\.parse\(|validat|\.toString\(\)", around, re.I):
                out.add("manyvals", no + 1, "중간")
                break
