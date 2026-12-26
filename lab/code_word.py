"""설정에서 읽은 글 `false`, `no`, `0`을 참으로 보는 곳을 찾는다.

환경 변수는 언제나 글이다. js-yaml과 yaml은 `no`와 `off`를 글로 돌려준다. 비어 있지 않은 글은 참이라, 끄려고 적은 설정이 켜진다.
켜지면 위험한 이름(DEBUG, ALLOW_…, SKIP_…)일 때만 알린다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "ruby"}
RISKY = r"(?:(?:(?:APP|FLASK|DJANGO|WEB|SERVER|API)_)?DEBUG|(?:\w{0,30}_)?(?:ALLOW_(?!\w{0,40}(?:FROM|IPS?|HEADERS?|ORIGINS?|HOSTS?|LIST|METHODS?|DOMAINS?)\b)\w{1,30}|DISABLE_\w{0,20}(?:AUTH|LOGIN|SSL|TLS|CSRF|VERIFY|SECURITY|MFA|2FA|LIMIT)\w{0,20}|SKIP_\w{0,20}(?:AUTH|LOGIN|SSL|TLS|CSRF|VERIFY|VERIFICATION|MFA|2FA|SIGNATURE)\w{0,20}|INSECURE\w{0,20}|OPEN_(?:SIGNUP|REGISTRATION)|PUBLIC_(?:SIGNUP|UPLOAD|ACCESS|READ)|GUEST_\w{1,20}|ANONYMOUS_\w{1,20}))"
ENV = {
    "python": [rf"\bbool\(\s{{0,2}}(?:os\.)?(?:environ\.get|getenv)\(\s{{0,2}}[\"']{RISKY}[\"'][^()\n]{{0,40}}\)\s{{0,2}}\)",
               rf"^\s{{0,20}}(?:app\.debug|(?:\w{{1,20}}\.)?(?:config\[[\"'])?{RISKY}(?:[\"']\])?)\s{{0,2}}=\s{{0,2}}(?:os\.)?(?:environ\.get|getenv)\(\s{{0,2}}[\"']\w{{1,60}}[\"'][^()\n]{{0,40}}\)\s{{0,3}}$",
               rf"\bdebug\s{{0,2}}=\s{{0,2}}(?:os\.)?(?:environ\.get|getenv)\(\s{{0,2}}[\"']\w{{1,60}}[\"'][^()\n]{{0,40}}\)\s{{0,2}}[,)]",
               rf"\bif\s{{1,3}}(?:not\s{{1,3}})?(?:os\.)?(?:environ\.get|getenv)\(\s{{0,2}}[\"'](?!\w{{0,30}}DEBUG){RISKY}[\"'][^()\n]{{0,40}}\)\s{{0,2}}(?::|and\b|or\b)"],
    "js": [rf"(?:!!\s{{0,2}}|\bBoolean\(\s{{0,2}})process\.env\.{RISKY}\b(?!\s{{0,2}}[=!]==?)", rf"\bif\s{{0,2}}\(\s{{0,2}}!?process\.env\.(?!\w{{0,30}}DEBUG){RISKY}\s{{0,2}}(?:\)|&&|\|\|)"],
    "php": [rf"\(bool\)\s{{0,2}}(?:getenv\(\s{{0,2}}['\"]{RISKY}['\"]\s{{0,2}}\)|\$_ENV\[['\"]{RISKY}['\"]\])", rf"\bif\s{{0,2}}\(\s{{0,2}}!?getenv\(\s{{0,2}}['\"](?!\w{{0,30}}DEBUG){RISKY}['\"]\s{{0,2}}\)\s{{0,2}}(?:\)|&&|\|\|)"],
    "ruby": [rf"\b(?:if|unless)\s{{1,3}}ENV(?:\[['\"](?!\w{{0,30}}DEBUG){RISKY}['\"]\]|\.fetch\(['\"]{RISKY}['\"][^()\n]{{0,30}}\))\s{{0,2}}(?:$|&&|\|\||then\b)", rf"!!\s{{0,2}}ENV\[['\"]{RISKY}['\"]\]"],
}
ENV = {lang: [re.compile(p) for p in patterns] for lang, patterns in ENV.items()}
LOADED = re.compile(r"(?:const|let|var)\s{1,3}(?P<name>[\w$]{1,40})\s{0,2}=\s{0,2}(?:await\s{1,3})?(?:[\w$]{1,20}\.)?(?:load|parse|safeLoad)\(\s{0,2}(?:await\s{1,3})?(?:fs\.|fsp\.)?(?:readFile|readFileSync)\([^\n]{0,80}\.ya?ml\b")
OPEN = r"(?i:debug|allow\w{1,30}|guest\w{0,20}|anonymous\w{0,20}|public\w{1,20}|open_?(?:signup|registration)|insecure\w{0,20}|skip\w{0,20}(?:auth|verify|login)\w{0,10}|disable\w{0,20}(?:auth|login|csrf|verify|limit)\w{0,10})"


def add_words(text, out):
    lang = out.lang
    env = re.search(r"environ|getenv|process\.env|ENV\b", text)
    names = {m["name"] for m in LOADED.finditer(text)} if lang == "js" and re.search(r"yaml", text) else set()
    if not env and not names:
        return
    used = re.compile(rf"(?:\bif\s{{0,2}}\(\s{{0,2}}(?:[^()\n]{{1,60}}(?:&&|\|\|)\s{{0,2}})?!?|&&\s{{0,2}}!?|\|\|\s{{0,2}}!?|!!\s{{0,2}}|Boolean\(\s{{0,2}})(?:{'|'.join(sorted(map(re.escape, names))[:10])})(?:\??\.\w{{1,40}}){{0,3}}\??\.{OPEN}\s{{0,2}}(?:\)|&&|\|\||\?|;|$)") if names else None
    for no, row in enumerate(text.split("\n")):
        if NOTE.match(row) or len(row) > 1000:
            continue
        if env and ("ENV" in row or "env" in row) and any(p.search(row) for p in ENV[lang]):
            out.add("wordtruth", no + 1, "중간")
        elif used and used.search(row):
            out.add("wordtruth", no + 1, "중간", unsure=True)
