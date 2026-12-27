"""계정을 만들거나 비밀번호를 되돌릴 때, 코드나 설정에 적어 둔 값 하나를 모두에게 넣는 코드를 찾는다.

`password="..."`처럼 이름 옆에 바로 적은 값은 비밀 값 검사가 찾는다. 여기서는 해시 함수나 비밀번호를 정하는 함수에 넘긴 고정된 값과,
`DEFAULT_PASSWORD`처럼 처음 비밀번호라는 뜻의 이름을 본다. 소문자 이름은 방금 지어낸 값일 때가 많아 보지 않는다.
"""

import re

LANGS = {"python", "js", "php", "java", "kotlin", "go", "ruby", "cs", "rust"}
SETTERS = {
    "python": r"(?:generate_password_hash|make_password|set_password(?!\(\s{0,30}['\"][^'\"\n]{0,60}['\"]\s{0,3},)|hashpw|(?:pwd_context|bcrypt|argon2|hasher|ph)\.hash)", "js": r"(?:bcrypt(?:js)?\.hash(?:Sync)?|argon2\.hash|hashPassword(?:Sync)?)",
    "php": r"(?:password_hash|Hash::make|bcrypt|hashPassword\(\s{0,3}\$\w{1,30},|wp_create_user\(\s{0,3}[^,()\n]{1,60},|wp_set_password)", "java": r"(?:(?!URL)\w{0,30}[eE]ncoder(?:\(\))?\.encode|BCrypt\.hashpw)", "kotlin": r"(?:(?!URL)\w{0,30}[eE]ncoder(?:\(\))?\.encode|BCrypt\.hashpw)",
    "go": r"(?:bcrypt\.GenerateFromPassword|[hH]ashPassword)", "ruby": r"BCrypt::Password\.create", "cs": r"(?:HashPassword|\w{1,40}\.(?:CreateAsync|AddPasswordAsync)\(\s{0,3}\w{1,30},|\w{1,40}\.ResetPasswordAsync\(\s{0,3}\w{1,30},\s{0,3}\w{1,30},)",
    "rust": r"(?:bcrypt::hash|hash_password)",
}
WORD = r"(?:DEFAULT|INITIAL|INIT|FIRST|TEMP|TEMPORARY|COMMON|STARTER)"
NAMED = rf"(?:[\w$]{{1,40}}(?:\.|->|::)){{0,4}}\$?(?:{WORD}_(?:[A-Z]{{1,12}}_)?(?:PASSWORD|PASSWD|PWD|PW)(?:_HASH)?|(?:Default|Initial|First)(?:User)?Password)\b(?!\s{{0,3}}[(.])"
LOOKED = rf"[\w.$:>-]{{1,50}}[\[(]\s{{0,3}}['\"]{WORD}_(?:[A-Z]{{1,12}}_)?(?:PASSWORD|PASSWD|PWD|PW)(?:_HASH)?['\"]\s{{0,3}}[\])]"
FIXED = r"(?:b|\[\]byte\(\s{0,3})?(?P<q>['\"])(?P<text>[^'\"\\\n${}]{4,60})(?P=q)"
MAKES = r"(?:\bcreate_user|\bcreate_superuser|\badd_(?:user|member|account)|\b[cC]reateUser|\baddUser|\b(?:User|Member|Account)s?(?:\.create!?|\.new|::create|\.build)|\bnew\s{1,3}(?:User|Member|Account)|\b(?:User|Member|Account))\s{0,3}[({][^;\n]{0,200}?\b[pP]assword(?:_?[hH]ash)?['\"]?\s{0,3}(?:=>|[:=])\s{0,3}"
SETTING = {lang: re.compile(rf"(?<![\w]){call}(?:\s{{0,3}}\(\s{{0,20}}|(?<=,)\s{{0,3}})(?:{FIXED}|(?:\[\]byte\(\s{{0,3}})?(?P<name>{NAMED}|{LOOKED}))") for lang, call in SETTERS.items()}
MAKING = re.compile(MAKES + rf"(?P<name>{NAMED}|{LOOKED})")
COMPARED = re.compile(r"dummy|fake|decoy|timing|placeholder|nobody|not[_-]?a[_-]?(?:real|user)|\bassert|\bexpect\(", re.I)  # 없는 아이디에도 같은 시간을 쓰려고 만드는 해시
NOTE = re.compile(r"\s{0,60}(?:#(?!\[)|//|\*|/\*)")


def add_firsts(text, out):
    if not SETTING[out.lang].search(text) and not MAKING.search(text):
        return
    rows, seen = text.split("\n"), set()
    if out.lang == "php" and re.search(r"\bextends\s{1,3}Factory\b", text):  # 라라벨이 시험할 때 쓰는 가짜 회원
        return
    for pattern in (SETTING[out.lang], MAKING):
        for m in pattern.finditer(text):
            no = text.count("\n", 0, m.end()) + 1
            if no in seen or NOTE.match(rows[no - 1]) or COMPARED.search(rows[no - 1]):
                continue
            seen.add(no)
            if fixed := m.groupdict().get("text"):
                out.secrets.add(fixed)
            out.add("samefirst", no, "중간")
