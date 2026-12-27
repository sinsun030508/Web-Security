"""앱이 보내온 소셜 로그인 토큰을, 내 앱에 발급된 것인지 보지 않고 받아 주는 서버 코드(tokenaud)를 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go"}
# 토큰의 주인을 물어보는 주소. 어느 앱에 발급된 토큰인지는 알려 주지 않는다
WHO = re.compile(r"googleapis\.com/(?:oauth2/v[1-3]/userinfo|userinfo/v2/me|plus/v1/people/me)|openidconnect\.googleapis\.com/v1/userinfo|kapi\.kakao\.com/v[12]/user/me|openapi\.naver\.com/v1/nid/me|graph\.facebook\.com/(?:v[\d.]{1,5}/)?me\b|graph\.microsoft\.com/v1\.0/me\b(?!/)|api\.github\.com/user\b(?!s|/)")
TOKEN = r"(?:(?:kakao|naver|google|facebook|social|oauth|provider|github)_?)?(?:access_?)?token"
FROM = {
    "python": rf"\brequest\.(?:json|form|args|values|data|POST|GET|query_params|get_json\([^)\n]{{0,30}}\))(?:\.get\(\s{{0,3}}|\[)[\"']{TOKEN}[\"']|\b(?:payload|body|data|req)\.{TOKEN}\b|\b(?:data|body|payload)(?:\.get\(|\[)[\"']{TOKEN}[\"']",
    "js": rf"\breq(?:uest)?\.(?:body|query|params)\??\.{TOKEN}\b|\{{[^{{}}\n]{{0,80}}\b{TOKEN}\b[^{{}}\n]{{0,80}}\}}\s{{0,3}}=\s{{0,3}}(?:req(?:uest)?\.(?:body|query)|await\s{{1,3}}(?:req|request)\.json\(\)|ctx\.request\.body)",
    "php": rf"\$_(?:POST|GET|REQUEST)\[\s{{0,3}}[\"']{TOKEN}[\"']|\$request->(?:input|get|post|query|json)\(\s{{0,3}}[\"']{TOKEN}[\"']|\$request->{TOKEN}\b",
    "java": rf"@RequestParam(?:\([^)\n]{{0,60}}\))?\s{{1,3}}String\s{{1,3}}{TOKEN}\b|\b(?:request|req|dto|body|requestDto|loginRequest|command)\.(?:get)?{TOKEN}(?:\(\)|\b)|\bgetParameter\(\"{TOKEN}\"\)|\bbody\.get\(\"{TOKEN}\"\)",
    "cs": rf"\b(?:request|req|dto|model|body|input)\.{TOKEN}\b|\[From(?:Body|Query|Form)\]\s{{1,3}}string\s{{1,3}}{TOKEN}\b|Request\.(?:Form|Query)\[\"{TOKEN}\"\]",
    "ruby": rf"\bparams\[:{TOKEN}\]|\bparams\[[\"']{TOKEN}[\"']\]",
    "go": rf"\b(?:r|req)\.(?:FormValue|PostFormValue)\(\"{TOKEN}\"\)|\bc\.(?:PostForm|Query|FormValue|DefaultQuery)\(\"{TOKEN}\"|\b(?:req|body|in|input|payload)\.{TOKEN}\b",
}
FROM["kotlin"] = rf"@RequestParam(?:\([^)\n]{{0,60}}\))?\s{{1,3}}{TOKEN}\s{{0,3}}:|\b(?:request|req|dto|body|requestDto)\.{TOKEN}\b"
FROM = {lang: re.compile(rule, re.I) for lang, rule in FROM.items()}
# 어느 앱의 토큰인지 보거나, 서명된 ID 토큰을 확인하는 코드
CHECKED = re.compile(r"(?i)access_token_info|debug_token|tokeninfo|\baudience\b|\baud\b|\bazp\b|issued_to|\bapp_?id\b|verify_?(?:oauth2|id|firebase)_?token|verifyIdToken|GoogleIdTokenVerifier|GoogleJsonWebSignature|idtoken\.Validate|/applications/[^\s\"']{1,60}/token")
# 토큰의 주인을 내 회원으로 바꾸는 자리. 이것이 없으면 남의 자료를 대신 가져다주는 코드일 수 있다
SIGNS_IN = re.compile(r"(?i)\bsession\b|\blogin_?user\b|\blog_?in\(|jwt|create_?(?:access_?)?token|(?:generate|issue|make|sign)\w{0,12}token|find_?(?:or_?create_?)?(?:by|user|member|one|unique)\w{0,20}|get_or_create|first_?or_?create|sign_?in|setcookie|set_cookie|members?\b|SignInAsync|authenticate|loadUser")
NAMED = re.compile(r"\b([A-Za-z_$]\w{2,40})(?::\s?\w{1,20})?\s{0,3}(?::?=)\s{0,3}[@$]?[\"'`]https?://")
TESTS = re.compile(r"\bdescribe\(|\bdef test_|\bfunc Test|@Test\b|\[Fact\]")


def add_tokenaud(text, out):
    if len(text) > 400_000 or not WHO.search(text) or TESTS.search(text) or CHECKED.search(text) or not FROM[out.lang].search(text) or not SIGNS_IN.search(text):
        return
    marked = set()
    for no, row in enumerate(out.rows, 1):
        if len(row) > 2000 or NOTE.match(row) or not WHO.search(row):
            continue
        if m := NAMED.search(row):
            used = re.compile(rf"(?<![\w$]){re.escape(m[1])}(?!\w)")
            no = next((n for n, other in enumerate(out.rows, 1) if n != no and used.search(other) and not NOTE.match(other)), no)
        if no not in marked:
            marked.add(no)
            out.add("tokenaud", no, "높음")
