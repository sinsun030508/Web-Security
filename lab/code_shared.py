"""로그인한 사람에 따라 달라지는 답을, 여러 사람이 함께 쓰는 캐시에 저장하게 한 곳을 찾는다.

한 함수 안에서 `Cache-Control: public`(또는 `s-maxage`)과 로그인한 사람을 읽는 코드가 함께 있을 때만 알린다.
"""

import re

LANGS = {"python", "js", "php", "java", "go", "ruby", "cs"}
STORE = {
    "python": r"\bcache[-_]control\b[^\n]{0,60}[\"'][^\"'\n]{0,80}(?:\bpublic\b|\bs-maxage=[1-9])|\bcache_control\.public\s{0,3}=\s{0,3}True\b|@cache_control\([^)\n]{0,80}\bpublic\s{0,3}=\s{0,3}True|@(?:method_decorator\(\s{0,3})?cache_page\(",
    "js": r"[\"'`]cache-control[\"'`]\s{0,3}[,:]\s{0,3}[\"'`][^\"'`\n]{0,80}(?:\bpublic\b|\bs-maxage=[1-9])",
    "php": r"\bcache-control:?[\"']?\s{0,3}(?:,|=>)?\s{0,3}[\"']?[^\"'\n]{0,80}(?:\bpublic\b|\bs-maxage=[1-9])|->setPublic\(\)",
    "java": r"[\"']cache-control[\"']\s{0,3},\s{0,3}\"[^\"\n]{0,80}(?:\bpublic\b|\bs-maxage=[1-9])|\.cachePublic\(\)|\.sMaxAge\(",
    "go": r"[\"`]cache-control[\"`]\s{0,3},\s{0,3}[\"`][^\"`\n]{0,80}(?:\bpublic\b|\bs-maxage=[1-9])",
    "ruby": r"\bcache-control\b[^\n]{0,40}[\"'][^\"'\n]{0,80}(?:\bpublic\b|\bs-maxage=[1-9])|\bexpires_in\b[^\n]{0,60}\bpublic:\s{0,3}true",
    "cs": r"\bcache-?control\b[^\n]{0,40}\"[^\"\n]{0,80}(?:\bpublic\b|\bs-maxage=[1-9])|\[ResponseCache\([^)\n]{0,120}Location\s{0,3}=\s{0,3}ResponseCacheLocation\.Any|\[OutputCache\b",
}
WHO = {
    "python": r"\brequest\.user\b|\bcurrent_user\b|(?<![\w.])session(?:\[|\.get\()|\bg\.user\b|@login_required\b|\brequest\.session\b",
    "js": r"\breq(?:uest)?\.(?:session|user)\b|\bgetServerSession\(|\bcookies\(\)\.get\(|\bres\.locals\.user\b",
    "php": r"\$_SESSION\b|\bAuth::(?:user|id)\(|\bauth\(\)->|->user\(\)|\$this->getUser\(\)",
    "java": r"@AuthenticationPrincipal\b|\bPrincipal\s{1,3}\w|\bAuthentication\s{1,3}\w|\bSecurityContextHolder\b|\bgetUserPrincipal\(|\bgetSession\(",
    "go": r"\bsession\w{0,20}\.(?:Get|Values)\b|\b(?:currentUser|userFrom|UserFrom|sessionUser)\w{0,20}\(|\.Value\((?:user|userKey|ctxUser)\w{0,10}\)",
    "ruby": r"\bcurrent_user\b|(?<![\w.])session\[|\bauthenticate_user!",
    "cs": r"\bUser\.(?:Identity|FindFirst\w{0,8}|Claims)\b|\bHttpContext\.Session\b|\[Authorize\b|\bGetUserAsync\(",
}
HEAD = {
    "python": r"(?:async\s{1,3})?def\s{1,3}\w|class\s{1,3}\w|@\w", "js": r"(?:export\s{1,3})?(?:default\s{1,3})?(?:async\s{1,3})?function\b|\w{1,40}\.(?:get|post|put|patch|delete|use|all)\(|(?:export\s{1,3})?(?:const|let)\s{1,3}\w{1,60}\s{0,3}=\s{0,3}(?:async\s{0,3})?(?:\(|function|\w{1,40}\s{0,3}=>)",
    "php": r"(?:(?:public|private|protected|static|final)\s{1,3}){0,4}function\b|Route::", "java": r"@\w{1,30}Mapping\b|(?:public|private|protected)\s", "go": r"func\b|\w{1,40}\.(?:HandleFunc|GET|POST|Get|Post)\(",
    "ruby": r"def\s|(?:get|post|put|patch|delete)\s{1,3}[\"']", "cs": r"\[Http\w|(?:public|private|protected|internal)\s|\w{1,40}\.Map(?:Get|Post|Put|Delete)\(",
}
STORE, WHO = ({lang: re.compile(p, re.I) for lang, p in table.items()} for table in (STORE, WHO))
HEAD = {lang: re.compile(r"[ \t]{0,40}(?:" + p + ")") for lang, p in HEAD.items()}
NOTE = re.compile(r"\s{0,60}(?:#(?!\[)|//|\*|/\*)")


def part(rows, no, lang):
    """이 줄이 든 함수의 줄들. 앞에 붙은 데코레이터와 속성까지."""
    head, extra = HEAD[lang], re.compile(r"[ \t]{0,40}(?:@\w|\[\w)")
    start = no
    while start > 0 and no - start < 60 and not head.match(rows[start]):
        start -= 1
    while start > 0 and extra.match(rows[start - 1]):
        start -= 1
    end, begun = no + 1, not extra.match(rows[no])
    while end < len(rows) and end - no < 60:
        if head.match(rows[end]) and begun:
            break
        begun = begun or not extra.match(rows[end])
        end += 1
    return rows[start:end]


def add_shared(text, out):
    lang = out.lang
    if not STORE[lang].search(text) or not WHO[lang].search(text):
        return
    rows = ["" if NOTE.match(row) else row[:1000] for row in text.split("\n")]
    for no, row in enumerate(rows):
        if STORE[lang].search(row) and any(WHO[lang].search(r) for r in part(rows, no, lang)):
            near = "\n".join(part(rows, no, lang))
            if re.search(r"vary[^\n]{0,30}cookie|\bvary_on_cookie\b|\bno-store\b|\bprivate\b[^\n]{0,10}max-age", near, re.I):
                continue
            out.add("sharedcache", no + 1, "중간", unsure=True)
