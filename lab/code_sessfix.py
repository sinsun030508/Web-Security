"""비밀번호를 확인한 뒤 세션 번호를 새로 만들지 않고 로그인시키는 코드를 찾는다.

세션의 내용을 서버에 두는 것만 본다(express-session, PHP, 자바 서블릿, Go의 scs). 내용을 쿠키에 통째로 담는 방식은 번호가 없어 해당하지 않는다.
같은 파일 어디에든 번호를 새로 만드는 줄이 있으면 넘어간다. 스프링 시큐리티와 Passport는 스스로 새로 만든다.
"""

import re

LANGS = {"js", "php", "java", "kotlin", "go"}
WHO = r"(?:user|userId|user_id|uid|userid|userID|username|member|memberId|memberID|member_id|account|accountId|admin|adminId|admin_id|isAdmin|loggedin|loggedIn|logged_in|isLoggedIn|loginUser|authenticated|isAuth\w{0,10})"
SETS = {
    "js": re.compile(rf"^[ \t]*(?:req|request|ctx|c)\.session(?:\.|!\.|\?\.){WHO}[ \t]{{0,3}}=(?!=)[^\n]{{1,200}}", re.M),
    "php": re.compile(rf"^[ \t]*\$_SESSION\[\s?['\"]{WHO}['\"]\s?\][ \t]{{0,3}}=(?!=)[^\n]{{1,200}}", re.M),
    "java": re.compile(rf"^[ \t]*(?:(?:\w{{1,20}}\.)?\w{{0,20}}[sS]ession|\w{{1,20}}\.getSession\([^()\n]{{0,10}}\))\.setAttribute\(\s?(?:\"{WHO}\"|\w{{0,30}}(?:USER|MEMBER|LOGIN)\w{{0,30}})\s?,[^\n]{{1,200}}", re.M),
    "go": re.compile(rf"^[ \t]*\w{{0,20}}(?:\.\w{{1,20}}){{0,2}}\.Put\(\s?(?:r\.Context\(\)|ctx|c\.Request\.Context\(\)|c\.Request\(\)\.Context\(\)|req\.Context\(\)),\s?\"{WHO}\"[^\n]{{1,200}}", re.M),
}
SETS["kotlin"] = SETS["java"]
NEWS = {
    "js": re.compile(r"\bregenerate\b|cookie-session|iron-session|secure-session|client-sessions|express-openid-connect|next-auth"),
    "php": re.compile(r"session_regenerate_id|session_create_id|migrate\(|regenerate\("),
    "java": re.compile(r"changeSessionId|\.invalidate\(|SessionFixation|SessionAuthenticationStrategy|AuthenticationManager"),
    "go": re.compile(r"RenewToken"),
}
NEWS["kotlin"] = NEWS["java"]
CHECKED = re.compile(r"\bpassword_verify\s?\(|\bbcrypt(?:js)?\.(?:compare|compareSync)\(|\bargon2\.verify\(|\bscrypt\.verify\(|\bBCrypt\.checkpw\(|\b\w{0,30}(?:[eE]ncoder|[hH]asher)\.(?:matches|verify)\(|\bbcrypt\.CompareHashAndPassword\(|\b(?:verify|check|compare|validate|valid)_?[pP]assword(?!\w{0,10}(?:strength|policy|length|format|rule|score|input|match))\w{0,20}\s?\(|\.(?:verify|check|compare|matches|validate)Password\(", re.I)
SCS = re.compile(r"alexedwards/scs|scs\.|[sS]essionManager")
NEXT = {"js": re.compile(r"^(?:\w|\}\)|router\.|app\.)", re.M), "php": re.compile(r"\bfunction\s", re.M), "java": re.compile(r"^[ \t]{0,8}(?:public|private|protected|@\w+)\s", re.M), "go": re.compile(r"^func\s", re.M)}
NEXT["kotlin"] = re.compile(r"\bfun\s")
NOTE = re.compile(r"\s{0,60}(?://|#|\*|/\*)")


def add_sessions(text, out):
    lang = out.lang
    if NEWS[lang].search(text) or lang == "go" and not SCS.search(text):
        return
    told = -1
    for m in SETS[lang].finditer(text):
        if NOTE.match(m[0]) or re.search(r"=\s?(?:null|undefined|false|''|\"\"|None)\s?;?\s{0,3}$", m[0]):
            continue
        near = text[max(0, m.start() - 1500):m.start()]
        checks = list(CHECKED.finditer(near))
        if not checks or NEXT[lang].search(near, checks[-1].end()):
            continue
        spot = m.start() - len(near) + checks[-1].start()  # 한 번의 확인에 한 번만 알린다
        if spot == told:
            continue
        told = spot
        out.add("sessfix", text.count("\n", 0, m.start()) + 1, "중간")
