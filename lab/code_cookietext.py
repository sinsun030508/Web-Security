"""Cookie 머리글을 글자 그대로 뒤지거나 이어 붙여 넘기는 곳(cookietext)을 찾는다.

머리글을 읽은 변수를 따라가, 그 변수에서 찾거나 정규식을 돌리거나 `; 이름=`을 이어 붙이는 줄만 알린다. 브라우저의 document.cookie는 보지 않는다.
"""

import re

from lab.code_shared import NOTE

RAW = {  # 서버가 받은 Cookie 머리글 한 줄
    "python": r"\bheaders(?:\.get\(\s?|\[)[\"']cookie[\"']|\b(?:environ|META)(?:\.get\(\s?|\[)[\"']HTTP_COOKIE[\"']", "js": r"\breq(?:uest)?\.headers\.cookie\b|\bheaders(?:\(\))?(?:\.get\(\s?|\[)[\"'`]cookie[\"'`]|\b(?:req|ctx|c)(?:\.req)?\.(?:get|header)\(\s?[\"'`]cookie[\"'`]",
    "php": r"\$_SERVER\[\s?[\"']HTTP_COOKIE[\"']\s?\]|->header\(\s?[\"']cookie[\"']|->headers->get\(\s?[\"']cookie[\"']", "java": r"\.getHeader\(\s?(?:\"cookie\"|HttpHeaders\.COOKIE)", "kotlin": r"\.getHeader\(\s?\"cookie\"|\bheaders\[\s?(?:\"cookie\"|HttpHeaders\.Cookie)\s?\]|\.header\(\s?(?:\"cookie\"|HttpHeaders\.Cookie)",
    "go": r"\.Header\.Get\(\s?\"cookie\"", "cs": r"\bHeaders\[\s?\"cookie\"\s?\]|\bHeaders\.Cookie\b|\bHeaderNames\.Cookie\b", "ruby": r"\benv\[\s?[\"']HTTP_COOKIE[\"']\s?\]|\bheaders\[\s?[\"']cookie[\"']\s?\]",
}
SEEK = {  # %s에 변수나 머리글을 넣는다
    "python": r"[\"'][^\"'\n]{0,80}=[^\"'\n]{0,80}[\"'] (?:not )?in \(?(?:%s)|\bre\.(?:search|findall|match)\([^\n]{0,200}(?:%s)|(?:%s)\)?\]?[^\n;]{0,20}\.(?:find|index|count)\(", "js": r"(?:%s)\)?[?!]?\.(?:includes|indexOf|match|matchAll|search)\(|\.(?:test|exec)\(\s?(?:%s)",
    "php": r"\b(?:strpos|stripos|str_contains|strstr|stristr|preg_match(?:_all)?)\([^\n]{0,200}(?:%s)", "java": r"(?:%s)\)?\.(?:contains|indexOf|matches)\(|\.matcher\(\s?(?:%s)", "kotlin": r"(?:%s)\)?\]?(?:!!|\?)?\.(?:contains|indexOf|substringAfter|matches)\(|\"[^\"\n]{0,80}=[^\"\n]{0,80}\" !?in (?:%s)|\.(?:find|containsMatchIn)\(\s?(?:%s)",
    "go": r"\bstrings\.(?:Contains|Index)\(\s?[\w.]{0,20}(?:%s)|\.(?:FindStringSubmatch|MatchString|FindString)\(\s?[\w.]{0,20}(?:%s)", "cs": r"(?:%s)\]?(?:\.ToString\(\))?\??\.(?:Contains|IndexOf)\(|\bRegex\.(?:Match|IsMatch)\([^\n]{0,60}(?:%s)", "ruby": r"(?:%s)\]?(?:\.to_s)?&?(?:\.(?:include\?|match\??|scan|index)[ (]|\s?=~|\[/)",
}
JOIN = r"(?:%s)\)?\]?\s{0,3}(?:\+=|\.=|<<|\+|\.)\s{0,3}(?:\$|f)?[\"'`];\s?[\w-]{1,60}=|[\"'`][^\"'`\n]{0,20}\{(?:%s)\};\s?[\w-]{1,60}="
SET = re.compile(r"(?:^|[\s(])(\$?[A-Za-z_]\w{0,60})\s{0,3}(?::\s?[\w?|. ]{1,30}\s?)?(?::=|=)(?!=)")
LANGS = set(RAW)
RAW = {lang: re.compile(p, re.I) for lang, p in RAW.items()}


def add_cookietexts(text, out):
    lang = out.lang
    if not RAW[lang].search(text):
        return
    rows, known = text.split("\n"), {}
    for no, row in enumerate(rows):
        if len(row) > 1000 or NOTE.match(row):
            continue
        known = {name: at for name, at in known.items() if no - at < 40}  # 같은 함수쯤의 거리만
        raw = RAW[lang].search(row)
        names = [re.escape(name) + r"\b" for name in known]
        if names or raw:
            what = "|".join(names + (["MATCHED"] if raw else []))
            body = row[:raw.start()] + "MATCHED" + row[raw.end():] if raw else row
            if re.search(SEEK[lang].replace("%s", what), body) or re.search(JOIN.replace("%s", what), body):
                out.add("cookietext", no + 1, "중간", unsure=True)
        if raw and (m := SET.search(row[:raw.start()])):
            known[m[1]] = no
