"""올린 파일의 확장자를 허술하게 보는 곳을 찾는다.

이름 어딘가에 `.jpg`가 있는지만 보거나, 첫 점 뒤의 조각을 보거나, 끝을 묶지 않은 정규식을 쓰는 줄. 같은 함수에 올린 파일의 이름이 있을 때만 알린다.
"""

import re

from lab.code_shared import NOTE, part

LANGS = {"python", "js", "php", "java", "go", "ruby", "cs"}
END = r"\.?(?:jpe?g|png|gif|webp|pdf|docx?|xlsx?|hwpx?|zip|csv|txt)"
DOT = r"\.(?:jpe?g|png|gif|webp|pdf|docx?|xlsx?|hwpx?|zip|csv|txt)"
NAMED = r"[\w$.>\-\[\]'\"()]{0,60}(?:name|file|photo|image|upload)[\w$.>\-\[\]'\"()!]{0,40}"
FIRST = rf"{NAMED}\.split\(\s{{0,2}}(?:/\\\./|[\"'](?:\\\\)?\.[\"']|\"\[\.\]\")\s{{0,2}}\)\s{{0,2}}\[1\]"
OPEN = rf"/[^/\n]{{0,40}}\\\.\(?(?:\?:)?(?:{END}\|?){{1,12}}\)?/i?"
WAYS = {
    "python": [rf"[\"']{DOT}[\"']\s{{1,3}}(?:not\s{{1,3}})?in\s{{1,3}}{NAMED}", FIRST, rf"\bre\.search\(\s{{0,2}}r?[\"'][^\"'\n]{{0,40}}\\\.\(?(?:\?:)?(?:{END}\|?){{1,12}}\)?[\"']\s{{0,2}},"],
    "js": [rf"{NAMED}\.(?:includes|indexOf)\(\s{{0,2}}[\"'`]{DOT}[\"'`]\s{{0,2}}\)", FIRST, rf"{OPEN}\.test\(\s{{0,2}}{NAMED}|{NAMED}\.match\(\s{{0,2}}{OPEN}\s{{0,2}}\)"],
    "php": [rf"\b(?:strpos|stripos|str_contains|strstr|stristr)\(\s{{0,2}}(?:strtolower\()?\$[^,\n]{{1,60}},\s{{0,2}}[\"']{DOT}[\"']", r"\bexplode\(\s{0,2}[\"']\.[\"']\s{0,2},[^\n;]{1,80}\)\s{0,2}\[1\]", rf"\bpreg_match\(\s{{0,2}}[\"']{OPEN}[\"']"],
    "java": [rf"{NAMED}\.(?:contains|indexOf)\(\s{{0,2}}\"{DOT}\"\s{{0,2}}\)", FIRST],
    "go": [rf"\bstrings\.(?:Contains|Index)\([^,\n]{{1,60}},\s{{0,2}}[\"`]{DOT}[\"`]\s{{0,2}}\)", r"\bstrings\.Split\([^,\n]{1,60},\s{0,2}\"\.\"\s{0,2}\)\[1\]"],
    "ruby": [rf"{NAMED}\.(?:include\?|index)\s{{0,2}}\(?\s{{0,2}}[\"']{DOT}[\"']", FIRST, rf"=~\s{{0,3}}{OPEN}|\.match\?\(\s{{0,2}}{OPEN}\s{{0,2}}\)"],
    "cs": [rf"{NAMED}\.(?:Contains|IndexOf)\(\s{{0,2}}\"{DOT}\"", r"\.Split\(\s{0,2}['\"]\.['\"]\s{0,2}\)\s{0,2}\[1\]"],
}
WAYS = {lang: re.compile("|".join(f"(?:{w})" for w in ways), re.I) for lang, ways in WAYS.items()}
HINT = re.compile(DOT + r"|\[1\]|\\\.", re.I)
SENT = re.compile(r"\brequest\.files\b|\bUploadFile\b|\boriginalname\b|\$_FILES\b|\bgetClientOriginal(?:Name|Extension)\b|\bgetOriginalFilename\b|\bgetSubmittedFileName\b|\bFormFile\b|\bFileHeader\b|\boriginal_filename\b|\bIFormFile\b|\.Files\b|\.files\[")


def add_endings(text, out):
    if not SENT.search(text) or not HINT.search(text):
        return
    ways = WAYS[out.lang]
    rows = ["" if NOTE.match(row) else row[:600] for row in text.split("\n")]
    for no, row in enumerate(rows):
        if HINT.search(row) and ways.search(row) and SENT.search("\n".join(part(rows, no, out.lang))):
            out.add("extcheck", no + 1, "중간")
