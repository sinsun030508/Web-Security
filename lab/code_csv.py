"""CSV를 글로 잇는 곳(csvglue), 쉼표로만 자르는 곳(csvsplit), PHP가 `\\`를 따로 읽게 둔 곳(csvslash)을 찾는다.

쉼표로 잇고 자르는 일은 CSV가 아니어도 흔하다. 가까운 줄에 CSV를 다룬다는 표시(`text/csv`, `.csv`)가 있을 때만 본다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "java", "kotlin", "php", "ruby", "go", "cs", "rust", "swift"}
ABOUT = re.compile(r"text/csv|\.csv\b")
COMMA = r"(?:\"[,;]\"|'[,;]')"
JOIN = re.compile(rf"{COMMA}\.join\(|\bjoin\(\s?{COMMA}\s?\)|\bjoinToString\(\s?{COMMA}|\bimplode\(\s?{COMMA}|\b[Ss]tring\.[Jj]oin\(\s?{COMMA}|\bstrings\.Join\([^\n]{{1,80}},\s?{COMMA}\)|\bjoined\(separator:\s?{COMMA}\)")
HOLE = {"js": r"\$\{[^{}\n]{1,60}\}", "kotlin": r"\$(?:\w{1,40}|\{[^{}\n]{1,60}\})", "ruby": r"#\{[^{}\n]{1,60}\}", "php": r"(?:\{\$[^{}\n]{1,60}\}|\$\w{1,40})", "python": r"\{[^{}\n]{1,60}\}", "cs": r"\{[^{}\n]{1,60}\}", "swift": r"\\\([^()\n]{1,60}\)"}
HOLES = {lang: re.compile((r"\"[^\"\n]{0,200}" if lang == "php" else "") + rf"{hole}\s?[,;]\s?{hole}") for lang, hole in HOLE.items()}
PLUS = re.compile(rf"[+.]\s{{0,2}}{COMMA}\s{{0,2}}[+.]")
SPLIT = re.compile(rf"\bsplit\(\s?{COMMA}|\bexplode\(\s?{COMMA}|\bstrings\.Split\([^,\n]{{1,60}},\s?{COMMA}\)|\bcomponents\(separatedBy:\s?{COMMA}\)|\bSplit\(\s?{COMMA}")
READS = re.compile(r"(?i)read|open\(|fgets|\bfile\(|file_get|scanner|lines?\b|rows?\b|upload|foreach|\beach")
SAFE = re.compile(r"(?i)quot|escap|replace|gsub|stringify|csv\w{0,10}\(|\bmap\(\s?\w{0,20}(?:cell|csv|q)\b|head|column|keys|sql|insert\b|select\b|allow|origin|mime|accept|ext")
SLASHED = re.compile(r"(?:(?P<object>(?<!\$this)->)|(?<![\w>:$]))(?P<name>fgetcsv|str_getcsv|fputcsv)\((?P<args>(?:[^()\n]|\([^()\n]{0,200}\)){0,300})\)")
PLACES = {"fgetcsv": 5, "fputcsv": 5, "str_getcsv": 4}  # 몇 번째 값이 escape인지. SplFileObject의 함수는 파일을 받지 않아 하나 적고, fgetcsv는 길이도 받지 않는다


def default_escape(row):
    """escape를 정하지 않은 PHP의 CSV 함수. 그러면 `\\`가 따옴표의 뜻을 없앤다."""
    for m in SLASHED.finditer(row):
        args = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|\([^()]*\)|\[[^\[\]]*\]", "x", m["args"])
        if "escape:" not in args and (args.count(",") + 1 if args.strip() else 0) < PLACES[m["name"]] - bool(m["object"]) - (m["name"] == "fgetcsv" and bool(m["object"])):
            return True
    return False


def add_csv(text, out):
    lang = out.lang
    rows = text.split("\n")
    if lang == "php" and "csv(" in text and "setCsvControl" not in text:
        for no, row in enumerate(rows):
            if len(row) < 1000 and not NOTE.match(row) and default_escape(row):
                out.add("csvslash", no + 1, "낮음")
    near = {i for i, row in enumerate(rows) if len(row) < 1000 and ABOUT.search(row) and not NOTE.match(row)}
    if not near:
        return
    holes = HOLES.get(lang)
    for no, row in enumerate(rows):
        if len(row) > 1000 or not re.search(r"[,;]", row) or NOTE.match(row) or not any(abs(no - i) <= 15 for i in near):
            continue
        if SPLIT.search(row):
            if not SAFE.search(row) and READS.search("\n".join(rows[max(0, no - 6):no + 1])):
                out.add("csvsplit", no + 1, "낮음", unsure=True)
        elif not SAFE.search(row) and (JOIN.search(row) or PLUS.search(row) or holes and holes.search(row) and (lang not in ("python", "cs") or re.search(r"\b[fF]\"|\b[fF]'|\$@?\"", row)) and re.search(r"\\n|\\r|[\"'`]", row)):
            out.add("csvglue", no + 1, "중간", unsure=True)
