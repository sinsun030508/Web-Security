"""메일로 보내는 링크의 주소를 요청에서 읽어 만드는 곳(비밀번호 재설정 링크 가로채기)을 찾는다."""

import re

FROM = {
    "python": r"\brequest\s*\.\s*(?:host(?:_url)?|url_root|root_url|get_host\s*\(\s*\)|base_url)(?![\w(])|\brequest\s*\.\s*(?:headers|META)\s*(?:\.\s*get\s*\(|\[)\s*[\"'](?:HTTP_)?(?:X[-_]Forwarded[-_])?Host[\"']",
    "js": r"\breq(?:uest)?\s*\.\s*(?:hostname|host)\b(?!\s*\()|\breq(?:uest)?\s*\.\s*(?:get|header)\s*\(\s*[\"'](?:x-forwarded-)?host[\"']|\breq(?:uest)?\s*\.\s*headers\s*(?:\.\s*host\b|(?:\.\s*get\s*\(|\[)\s*[\"'](?:x-forwarded-)?host[\"'])",
    "php": r"\$_SERVER\s*\[\s*[\"']HTTP_(?:X_FORWARDED_)?HOST[\"']|\brequest(?:\(\))?\s*->\s*(?:getHost|getHttpHost|getSchemeAndHttpHost|root)\s*\(|\bheader\s*\(\s*[\"'](?:x-forwarded-)?host[\"']",
    "ruby": r"\brequest\s*\.\s*(?:host(?:_with_port)?|base_url)\b|\brequest\s*\.\s*headers\s*\[\s*[\"'](?:HTTP_)?(?:X[-_]Forwarded[-_])?Host[\"']",
    "go": r"\b(?:r|req|request|c\.Request|ctx\.Request)\.(?:Host\b|Header\.Get\(\s*\"(?:X-Forwarded-)?Host\")|\bc\.(?:GetHeader|Get)\(\s*\"(?:X-Forwarded-)?Host\"|\bc\.(?:Hostname|BaseURL)\(",
    "java": r"\.\s*(?:getServerName|getRequestURL)\s*\(|\.\s*getHeader\s*\(\s*\"(?:X-Forwarded-)?Host\"|\bServletUriComponentsBuilder\s*\.\s*fromCurrent\w*\s*\(",
    "cs": r"\bRequest\s*\.\s*Host\b|\bRequest\s*\.\s*Headers\s*\[\s*\"(?:X-Forwarded-)?Host\"",
}
FROM = {lang: re.compile(pattern, re.I) for lang, pattern in FROM.items()}
KEEP = re.compile(r"^[ \t]*(?:[\w<>\[\]]{1,60}[ \t]+){0,2}\$?(\w{1,60})[ \t]*:?=(?!=)[ \t]*(\S.*)")
LINK = re.compile(r"(?:reset|verify|confirm|activate|invite|magic|token)[\w/-]{0,40}[/?=]", re.I)
CHECKED = re.compile(r"\bif\b.{0,80}\bnot[ \t]+in\b|\bif\b.{0,80}\.(?:includes|has)\(|\bif\b.{0,80}!==?|\bif\b.{0,80}[ \t]in[ \t]|\bif\b.{0,80}(?:[Cc]ontains|include\?|in_array|\.get)\b|\bunless\b", re.I)


def add_links(text, out):
    """요청의 이름을 담은 변수를 줄 순서대로 따라가, 토큰이 든 링크에 쓰이는 줄을 알린다."""
    source, held = FROM[out.lang], set()
    if not source.search(text):
        return
    for number, row in enumerate(text.split("\n"), 1):
        if len(row) > 2000 or row.lstrip().startswith(("#", "//", "*")):
            continue
        if re.match(r"[ \t]*(?:async[ \t]+)?(?:def|function|func|public|private|protected)\b|(?:app|router)\.\w+\(", row):
            held = set()
        words = set(re.findall(r"\w+", row))
        if held & words and CHECKED.search(row):
            held -= words
        dirty = bool(source.search(row) or held & words)
        if dirty and LINK.search(row) and re.search(r"[\"'`]", row) and not re.search(r"\bif\b", row):
            out.add("hostlink", number, "높음")
        if m := KEEP.match(row):
            dirty = bool(source.search(m[2]) or held & set(re.findall(r"\w+", m[2])))
            (held.add if dirty else held.discard)(m[1])
