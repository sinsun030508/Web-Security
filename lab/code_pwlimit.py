"""긴 비밀번호나 붙여넣기를 막아, 비밀번호를 지어 주는 앱을 쓰지 못하게 하는 곳(pwlimit)을 찾는다.

NIST SP 800-63B-4는 적어도 64자까지 받고, 비밀번호 관리 앱과 붙여넣기를 막지 말라고 한다. 30자까지도 못 쓰게 하는 것만 알린다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go", "html", "swift", "rust"}
MOST = 30
PASS = re.compile(r"(?i)pass(?:word|wd|phrase)|\bpwd?\b|new_?pw|비밀번호")
OTHER = re.compile(r"(?i)\bpin\b|pin_?code|passcode|\botp\b|one.?time|\bcvc|\bcvv|temp(?:orary)?_?pass|generat|random|비밀번호 없|hash|encrypt|slice|substring|truncat")
TAG = re.compile(r"<(?:input|[A-Z]\w{0,40}|v-text-field|el-input|[\w-]{0,30}input)\b(?:[^<>\"'{}]|\"[^\"]{0,500}\"|'[^']{0,500}'|=>|\{(?:[^{}]|\{[^{}]{0,300}\}){0,500}\}){0,60}")
SECRET = re.compile(r"(?i)\btype\s{0,3}=\s{0,3}[{\"']{0,2}password\b|\b(?:name|id|autocomplete)\s{0,3}=\s{0,3}[\"'][\w\[\]-]{0,30}password")
SHORT = re.compile(r"(?i)\bmax-?length\s{0,3}=\s{0,3}[{\"']{0,2}(\d{1,3})\b")
PASTE = re.compile(r"(?i)\bonpaste\s{0,3}=\s{0,3}(?:[\"'][^\"'\n]{0,60}(?:return\s{1,3}false|preventDefault)|\{[^{}\n]{0,60}(?:\{[^{}\n]{0,60})?preventDefault)|(?:@|v-on:|on:)paste(?:\.\w{1,10}){0,2}(?:\.prevent|\|preventDefault|\s{0,3}=\s{0,3}[\"'{]{1,2}[^\"'\n]{0,60}preventDefault)")
COUNT = [
    re.compile(r"(?i)(?:\blen\(|\bstrlen\(|\bmb_strlen\(|\butf8\.RuneCountInString\()\s{0,3}(?:\[\]rune\()?[$\w.>\[\]'\"-]{0,40}(?:pass(?:word|wd)?|pwd?|비밀번호)[\w'\"\])]{0,20}\)?\s{0,3}>\s{0,3}(\d{1,3})\b"),
    re.compile(r"(?i)\b[$\w.]{0,40}(?:pass(?:word|wd)?|pwd)\w{0,10}[?!]?\.(?:length|Length|count|size|len)(?:\(\))?\s{0,3}>\s{0,3}(\d{1,3})\b"),
]
RANGE = re.compile(r"(?:\.|\]|\)|\\S|\\w)\{(\d{1,2}),(\d{1,2})\}[)\s]{0,3}\$")
RULE = re.compile(r"(?i)\bpass(?:word|wd)?\w{0,12}[\"']?\s{0,3}(?:=>|[:=])[^\n]{0,160}?(?:\bmax(?:_?length)?\s{0,3}[:=(]\s{0,3}|\bbetween:\d{1,3},|\blength\(\s{0,3}\d{1,3}\s{0,3},\s{0,3})(\d{1,3})\b")
MARK = re.compile(r"(?:@(?:field:|get:)?(?:Size|Length)\([^)\n]{0,60}\bmax\s{0,3}=\s{0,3}|\[(?:StringLength|MaxLength)\(\s{0,3})(\d{1,3})\b")
RAILS = re.compile(r"(?i)\bvalidates\s{1,3}:password\b[^\n]{0,100}\blength:\s{0,3}\{[^}\n]{0,60}(?:\bmaximum:\s{0,3}|\d{1,2}\.\.)(\d{1,3})\b")
GOTAG = re.compile(r"(?i)^\s{0,20}\w{0,20}password\w{0,10}\s{1,20}string\s{1,20}`[^`\n]{0,100}\b(?:max|lte)=(\d{1,3})\b")
BOTH = re.compile(r"(?i)pass(?:word|wd)?\b[^\n]{0,40}>=?\s{0,3}\d{1,2}\b[^\n]{0,80}pass(?:word|wd)?\b[^\n]{0,30}<=\s{0,3}(\d{1,3})\b")  # 8자 이상이고 20자 이하
TESTS = re.compile(r"(?i:\bntlm|\blm_?hash)|\bdescribe\(|\bdef test_|\bfunc Test|^[ \t]*(?:it|test)(?:\(|[ \t]\")|@Test\b|\[Fact\]", re.M)


def small(value) -> bool:
    return 4 < int(value) <= MOST


def add_limits(text, out):
    if not PASS.search(text) or TESTS.search(text):
        return
    found = set()
    for m in TAG.finditer(text):
        tag = m[0]
        if not SECRET.search(tag) or OTHER.search(tag):
            continue
        spot = PASTE.search(tag) or next((s for s in SHORT.finditer(tag) if small(s[1])), None)
        if spot:
            found.add(text.count("\n", 0, m.start() + spot.start()) + 1)
    rows = text.split("\n")
    for no, row in enumerate(rows, 1):
        if len(row) > 1000 or NOTE.match(row) or OTHER.search(row):
            continue
        after = " ".join(rows[no:no + 3])
        if PASS.search(row):
            for test in COUNT:
                if any(small(m[1]) and int(m[1]) >= 12 for m in test.finditer(row)):  # 작은 수는 '몇 자보다 길면 좋음'일 때가 많다
                    found.add(no)
            if any(small(m[2]) and int(m[1]) >= 1 for m in RANGE.finditer(row)) or any(small(m[1]) for rule in (RULE, RAILS, GOTAG, BOTH) for m in rule.finditer(row)):
                found.add(no)
        if any(small(m[1]) for m in MARK.finditer(row)) and re.match(r"(?:\s|@[^\n]{0,200}?\)\s|\[[^\]\n]{0,200}\]\s){0,3}(?:(?:public|private|protected|val|var|required|final|String\??|string\??)\s{1,3}){0,4}\w{0,20}password", re.sub(r"^.{0,300}?[)\]](?=\s)", "", row, count=1).strip() + " " + after, re.I):
            found.add(no)
    for no in sorted(found):
        out.add("pwlimit", no, "낮음", True)
