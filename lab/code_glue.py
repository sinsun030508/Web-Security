"""JSON을 글로 이어 붙이는 곳을 찾는다. `"name":"` 뒤에 사람이 적은 값을 그대로 넣으면, 값에 든 `"`로 새 열쇠를 더할 수 있다.

값의 이름이 사람이 적는 글로 보일 때(name, title, message, 요청의 값)만 알린다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "java", "kotlin", "php", "ruby", "go", "cs", "rust", "swift"}
# 큰따옴표를 `\"`로 적었거나, 바깥을 작은따옴표나 백틱으로 감싼 글 안이어야 한다. 그냥 사전에 적은 "name": "a" + b는 문제가 없다
ESCAPED = r"\\\"[\w-]{1,40}\\\"\s?:\s?\\\"[^\"\\\n{}$#%]{0,40}"
PLAIN = r"['`][^'`\n]{0,200}\"[\w-]{1,40}\"\s?:\s?\"[^\"\\\n{}$#%'`]{0,40}"
KEY = rf"(?:{ESCAPED}|{PLAIN})"
HUMAN = r"(?i:\w{0,20}(?:name|nick|title|text|message|msg|comment|email|query|search|input|content|memo|note|desc|description|subject|address|reason|review|bio|keyword)\b)"
SENT = r"(?:req(?:uest)?\.(?:body|query|params|args|form|getParameter|Form)\b|\$_(?:GET|POST|REQUEST)\b|params\[|r\.(?:FormValue|PathValue)\(|c\.(?:Query|PostForm|Param)\()"
SAFE = r"(?![^+}\n]{0,60}(?i:stringify|dumps|json_encode|to_json|escape|encode|quote|serializ|marshal|file_?name|host_?name|class_?name|func\w{0,8}name|package_?name|\bsafe))"
VALUE = rf"{SAFE}(?![A-Z0-9_]{{2,40}}\b)(?:[\w$]{{1,30}}(?:\.|->|\?\.|::)){{0,3}}\$?(?:{HUMAN}|{SENT})"
INTERPOLATED = {"js": r"\$\{\s?", "kotlin": r"\$\{?", "php": r"\{?(?=\$)", "ruby": r"#\{\s?", "swift": r"\\\("}
JOINED = re.compile(rf"(?:{ESCAPED}\"|{PLAIN}['`])\s{{0,2}}[+.]\s{{0,2}}(?=[\w$@(]){VALUE}")
INSIDE = {lang: re.compile(rf"{KEY}{hole}{VALUE}") for lang, hole in INTERPOLATED.items()}
BRACED = re.compile(rf"{KEY}\{{\s?{VALUE}")
FORMAT = re.compile(rf"{KEY}(?:%[sv]|\{{\d?\}})")
FORMATTER = {"python": r"[\"']\s{0,2}%\s{0,2}(?=[\w(])|\.format\(", "java": r"String\.format\(|\.formatted\(", "kotlin": r"\.format\(", "go": r"\bfmt\.(?:Sprintf|Fprintf|Appendf)\(", "cs": r"\b[Ss]tring\.Format\(", "php": r"\bsprintf\(", "ruby": r"\b(?:format|sprintf)\(|[\"']\s{0,2}%\s{0,2}(?=[\w\[])", "rust": r"\bformat!\(", "swift": r"String\(format:"}
FORMATTER = {lang: re.compile(p) for lang, p in FORMATTER.items()}
GIVEN = re.compile(rf"(?<![\w.$\"'>]){VALUE}\s{{0,2}}[,)\[(\n]")


def add_glued(text, out):
    lang = out.lang
    if not re.search(r"\\?\"\s?:\s?\\?\"", text):
        return
    rows = text.split("\n")
    for no, row in enumerate(rows):
        if len(row) > 1000 or '":' not in row or NOTE.match(row):
            continue
        hit = JOINED.search(row) or lang in INSIDE and INSIDE[lang].search(row)
        if not hit and (lang == "python" and re.search(r"\b[rR]?[fF][rR]?[\"']", row) or lang == "cs" and re.search(r"\$@?\"|@\$\"", row)) and "{{" in row:
            hit = BRACED.search(row)
        if not hit and lang in FORMATTER and FORMAT.search(row):
            near = "\n".join(rows[max(0, no - 1):no + 3])
            hit = (m := FORMATTER[lang].search(near)) and GIVEN.search(near[FORMAT.search(near).end():] if FORMAT.search(near) else near[m.end():])
        if hit:
            out.add("jsonglue", no + 1, "중간", unsure=not re.search(SENT, row))
