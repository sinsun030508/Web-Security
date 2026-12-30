"""메일 주소에서 회사 도메인을 잘못 확인하는 곳(maildomain).

도메인이 아니라 글의 끝이나 가운데만 보면 `me@notcorp.example`이나 `"a@corp.example@b"@evil.example`도 지나간다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "java", "kotlin", "php", "ruby", "go", "cs", "swift", "rust"}
MAIL = r"(?i:mail)[\w()!?.]{0,30}"
HOST = r"(?!sha256\.|md5\.)[\w-]{1,60}(?:\.[\w-]{1,30}){1,4}"
BARE = rf"[\"'`](?![.@]){HOST}[\"'`]"  # 앞에 `@`가 없는 도메인
WITH = rf"[\"'`]@{HOST}[\"'`]"
ENDS = re.compile(rf"{MAIL}(?:\.|::)(?:endsWith|endswith|EndsWith|hasSuffix|end_with\?|ends_with)\(\s?{BARE}|\b(?:str_ends_with|strings\.HasSuffix)\(\s?\$?[\w.>()-]{{0,40}}{MAIL},\s?{BARE}")
HAS = re.compile(rf"{MAIL}\.(?:includes|contains|Contains|include\?|indexOf|IndexOf|match|index)\(\s?{WITH}|\b(?:strpos|stripos|str_contains|strstr|stristr|strings\.Contains|strings\.Index)\(\s?\$?[\w.>()-]{{0,40}}{MAIL},\s?{WITH}|{WITH} (?:not )?in [\w.]{{0,40}}(?i:mail)")
OPEN_END = re.compile(rf"/[^/\n]{{0,60}}@[\w-]{{1,60}}(?:\\?\.[\w-]{{1,30}}){{1,4}}/[a-z]{{0,3}}\.test\([^)\n]{{0,40}}(?i:mail)")
SECOND = re.compile(rf"{MAIL}\.split\(\s?[\"'`]@[\"'`]\s?\)(?:\[1\]|\.second\b|\.at\(1\)|\.get\(1\))|{MAIL}\.split\(\s?[\"'`]@[\"'`],\s?2\s?\)\[1\]|{MAIL}\.Split\(\s?[\"']@[\"']\s?\)\[1\]|\bexplode\(\s?[\"']@[\"'],\s?\$[\w.>()-]{{0,40}}{MAIL}\)\[1\]|\bstrings\.Split\([\w.]{{0,40}}{MAIL},\s?\"@\"\)\[1\]")
COMPARED = r"(?:[!=]={1,2}|\.(?:includes|contains|Contains|has|equals|Equals|equalsIgnoreCase|include\?)\(|\bnot in\b|\bin\s|\bin_array\()"
NAMED = re.compile(r"(?:^|[\s(])\$?(\w{1,40})(?::\s?\w{1,20})?\s?:?=\s?(?![=])")


def compared(rows, no, m):
    """자른 도메인을 무엇과 견주는지. 보여 주기만 하는 곳은 빼려고 본다."""
    if re.search(COMPARED, rows[no][m.end():]) or re.search(COMPARED + r"[^=]{0,80}\Z", rows[no][:m.start()]):
        return True
    named = NAMED.search(rows[no][:m.start()])
    if not named:
        return False
    name = re.compile(rf"\b{re.escape(named[1])}\b")
    return any(name.search(row) and re.search(COMPARED, row) and not re.search(r"\b(?:null|None|nil|undefined|length)\b", row) for row in rows[no + 1:no + 9])


def add_domain(text, out):
    if "@" not in text and not ENDS.search(text):
        return
    rows = ["" if len(row) > 1000 or NOTE.match(row) else row for row in text.split("\n")]
    for no, row in enumerate(rows):
        if not re.search(r"(?i:mail)", row):
            continue
        cut = SECOND.search(row)
        if cut and cut[0].endswith("2)[1]") and out.lang != "js":  # 다른 언어는 남은 글을 모두 뒤 칸에 둔다
            cut = None
        if ENDS.search(row) or HAS.search(row) or out.lang == "js" and OPEN_END.search(row) or cut and compared(rows, no, cut):
            out.add("maildomain", no + 1, "중간", unsure=True)
