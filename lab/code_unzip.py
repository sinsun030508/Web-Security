"""압축에서 꺼낸 파일의 이름으로 저장할 자리를 만드는 곳을 찾는다(Zip Slip).

`extractall` 같은 함수는 검사기마다 따로 본다. 여기서는 하나씩 꺼내 직접 쓰는 코드만, 같은 함수 안에서 이름이나 완성된 자리를 확인하는지 본다.
"""

import re
from bisect import bisect_right

PY_LOOP = re.compile(r"\bfor[ \t]+(\w{1,60})[ \t]+in[ \t]+[\w.]{1,80}\.(?:(namelist|getnames)|infolist|getmembers)\(\)")
PLACES = {  # 이름이 저장할 자리에 붙는 모양
    "js": r"\bpath\.(?:join|resolve)\s*\([^;\n]{0,200}\b(?:\w{1,40}\.entryName|(?:entry|header)\.(?:path|name))\b|`\$\{[^{}\n]{1,80}\}/\$\{(?:\w{1,40}\.entryName|(?:entry|header)\.(?:path|name))\}",
    "java": r"\bnew\s+File\s*\([^;\n]{0,200}(?<!\w)(?:\w{0,40}[eE]ntry|ze|e)\.getName\(\)|\.resolve\s*\(\s*(?:\w{0,40}[eE]ntry|ze|e)\.getName\(\)|\bPaths?\.(?:get|of)\s*\([^;\n]{0,200}(?:[eE]ntry|\bze|\be)\.getName\(\)",
    "kotlin": r"(?<![\w.])File\s*\([^;\n]{0,200}\b(?:\w{0,40}[eE]ntry|ze)\.name\b|\.resolve\s*\(\s*(?:\w{0,40}[eE]ntry|ze)\.name\b",
    "cs": r"\bPath\.Combine\s*\([^;\n]{0,200}\b(?:\w{0,40}[eE]ntry|e|file)\.FullName\b",
    "php": r"(?:file_put_contents|fopen|copy|rename)\s*\([^;\n]{0,200}(?:getNameIndex\s*\(|\[['\"]name['\"]\][^;\n]{0,100}(?:getStream|getFrom))",
}
WRITES = {"python": r"\bopen\s*\([^\n]{0,200}[\"'][wxa]b?\+?[\"']|\.write_(?:bytes|text)\s*\(|\bcopyfileobj\s*\(", "js": r"\bcreateWriteStream\b|\bwriteFile(?:Sync)?\b|\.pipe\s*\(", "java": r"\bFileOutputStream\b|\bFiles\.(?:copy|write|newOutputStream)\b|\bcopyInputStreamToFile\b|\btransferTo\b",
          "kotlin": r"\boutputStream\s*\(|\bFileOutputStream\b|\bFiles\.copy\b|\bwriteBytes\s*\(", "cs": r"\bExtractToFile\b|\bFile\.(?:Create|OpenWrite|WriteAll\w{4,10})\b|\bnew\s+FileStream\b", "php": r""}
CHECKED = re.compile(r"\brealpath\b|\.resolve\(\)|\babspath\b|\bcommonp(?:ath|refix)\b|is_relative_to|\bbasename\b|secure_filename|safe_join|\bnormpath\b|[\"'/]\.\.|\bstarts_?with\b|(?i:startswith)|\brelative\s*\(|getCanonical(?:Path|File)|canonical(?:Path|File)|\.normalize\s*\(|GetFileName\b|GetFullPath|\b\w{0,40}(?i:safe|sanitiz|valid|secure|slip|check)\w{0,40}\s*\(")
HEAD = re.compile(r"[ \t]{0,40}(?:(?:export|async|static|public|private|protected|internal|override|suspend|final|void)[ \t]+){0,4}(?:def|function|fun|func)\b|[ \t]{0,40}(?:public|private|protected|internal)[ \t][^;=\n]{1,200}\([^;\n]{0,300}$")
LANGS = {"python", *PLACES}
PLACES, WRITES = {lang: re.compile(p) for lang, p in PLACES.items()}, {lang: re.compile(p) for lang, p in WRITES.items()}
NEAR = 40


def around(rows, line):
    """그 줄이 든 함수. 앞뒤 40줄까지만 본다."""
    first = next((n for n in range(line, max(0, line - NEAR), -1) if HEAD.match(rows[n - 1][:600])), max(1, line - NEAR))
    last = next((n - 1 for n in range(line + 1, min(len(rows), line + NEAR) + 1) if HEAD.match(rows[n - 1][:600])), min(len(rows), line + NEAR))
    return "\n".join(row[:1000] for row in rows[first - 1:last] if not row.lstrip().startswith(("#", "//", "*")))


def add_unzips(text, out):
    rows, starts = out.rows, [0, *(m.end() for m in re.finditer("\n", text))]
    if out.lang == "python":
        spots = []
        for m in list(PY_LOOP.finditer(text))[:100]:
            word = re.escape(m[1]) + ("" if m[2] else r"\.(?:filename|name)")
            use = re.compile(rf"\bos\.path\.join\s*\([^\n]{{0,200}}(?<![\w.]){word}\b|/[ \t]*{word}\b(?!\.)|/\{{{word}\}}")
            begin = bisect_right(starts, m.start())
            spots += [n for n in range(begin + 1, min(len(rows), begin + NEAR) + 1) if use.search(rows[n - 1][:1000])][:1]
    else:
        spots = [bisect_right(starts, m.start()) for m in list(PLACES[out.lang].finditer(text))[:100]]
    for line in dict.fromkeys(spots):
        if rows[line - 1].lstrip().startswith(("#", "//", "*")):
            continue
        body = around(rows, line)
        if WRITES[out.lang].search(body) and not CHECKED.search(body):
            out.add("zipslip", line, "높음")
