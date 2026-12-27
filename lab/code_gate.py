"""들어온 주소의 글자를 그대로 견주어 권한을 보는 곳을 찾는다.

Express는 대소문자와 끝의 `/`를 가리지 않고, 자바의 getRequestURI()는 `%61`과 `;`를 풀지 않은 글이다. 그래서 견주는 쪽과 길을 고르는 쪽이 어긋난다.
관리자용으로 보이는 경로이고, 가까운 줄에서 막거나 로그인을 확인할 때만 알린다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"js", "java", "kotlin"}
PLACE = r"/(?:[\w-]{1,30}/){0,3}(?:admin|manage|manager|management|staff|internal|private|backoffice|system)\b[\w/-]{0,60}"
SPOT = {
    "js": re.compile(rf"\breq(?:uest)?\.(?:path|url|originalUrl)\s{{0,3}}(?:\.(?:startsWith|includes|indexOf)\(\s{{0,2}}[\"'`]{PLACE}[\"'`]|={{2,3}}\s{{0,3}}[\"'`]{PLACE}[\"'`])", re.I),
    "java": re.compile(rf"\b(?:getRequestURI\(\)|\w{{0,20}}(?:uri|url|path))\s{{0,3}}\.(?:startsWith|equals|contains|matches)\(\s{{0,2}}\"{PLACE}[\"]", re.I),
    "kotlin": re.compile(rf"\b(?:requestURI|\w{{0,20}}(?:uri|url|path))\s{{0,3}}(?:\.(?:startsWith|equals|contains)\(\s{{0,2}}\"{PLACE}\"|==\s{{0,3}}\"{PLACE}\")", re.I),
}
RAW = {"js": re.compile(r"\bexpress\b|\bapp\.use\(|\brouter\.use\("), "java": re.compile(r"\bgetRequestURI\(\)"), "kotlin": re.compile(r"\brequestURI\b")}
STOPS = re.compile(r"\b40[13]\b|FORBIDDEN|UNAUTHORIZED|\bsendError\(|\bisAdmin\b|\brole\b|\bsession\b|\breq\.user\b|\btoken\b|/login", re.I)
FLAT = re.compile(r"toLowerCase|normalize|case sensitive routing|caseSensitive|getServletPath|setRemoveSemicolonContent", re.I)


def add_gates(text, out):
    lang = out.lang
    if not RAW[lang].search(text) or FLAT.search(text):
        return
    rows = ["" if NOTE.match(row) else row[:600] for row in text.split("\n")]
    for no, row in enumerate(rows):
        if SPOT[lang].search(row) and STOPS.search("\n".join(rows[no:no + 4])):
            out.add("pathgate", no + 1, "높음" if lang == "js" else "중간", unsure=lang != "js")
