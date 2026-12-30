"""환경 변수가 없으면 코드에 적힌 비밀 값을 대신 쓰는 곳을 찾는다.

서명 열쇠와 비밀번호의 이름만 본다. 대신 쓰는 값이 비었거나 무작위로 만든 것이면 넘어간다.
"""

import re

LANGS = {"js", "python", "ruby", "php", "go", "java", "kotlin", "cs", "rust"}
KEY = r"(?!\w*(?:_NAME|_ID|_PATH|_FILE|_URL|_HEADER|_BROKER|_TABLE|_BACKEND|_MANAGER|_PROVIDER|_STORE|_ENGINE|_ARN|_LENGTH|_TTL|_HINT|PUBLIC\w*|\w*EXPIR\w*|_PREFIX|_REGION|_DIR|_ALGORITHM|_MODE|_MIN|_MAX|_FIELD)\b)(?:[A-Z][A-Z0-9_]{0,40}?)?(?:SECRET|PASSWORD|PASSWD|SIGNING_KEY|ENCRYPTION_KEY|PRIVATE_KEY|JWT_KEY|SECRET_KEY|AUTH_KEY|HMAC_KEY|APP_KEY|TOKEN_KEY|COOKIE_KEY)[A-Z0-9_]{0,20}"
TEXT = r"(?P<q>['\"`])(?P<text>(?:\\.|(?!(?P=q))[^\\\n]){1,200})(?P=q)"
PLAIN = r"\"(?P<text>(?:\\.|[^\"\\\n]){1,200})\""
JAVA = re.compile(rf"getOrDefault\(\s?\"(?:{KEY})\"\s?,\s?{PLAIN}|@Value\(\s?\"\$\{{(?:[\w-]{{1,30}}\.){{0,5}}[\w-]{{0,30}}(?:secret|password|signing-key|signingKey|secretKey|secret-key)[\w-]{{0,10}}:(?P<spring>[^}}\"\n#$]{{1,200}})\}}\"")
FORMS = {
    "js": re.compile(rf"\b(?:process\.env|import\.meta\.env|Bun\.env)(?:\.(?:{KEY})\b|\[\s?['\"](?:{KEY})['\"]\s?\])[ \t\n]{{0,30}}(?:\|\||\?\?)[ \t\n]{{0,30}}{TEXT}"),
    "python": re.compile(rf"\b(?:environ\.get|getenv|environ\.setdefault)\(\s{{0,20}}['\"](?:{KEY})['\"]\s{{0,3}},\s{{0,20}}(?:default\s?=\s?)?{TEXT}|\b(?:environ\.get|getenv)\(\s?['\"](?:{KEY})['\"]\s?\)\s{{1,3}}or\s{{1,3}}(?P<q2>['\"])(?P<text2>[^'\"\n]{{1,200}})(?P=q2)"),
    "ruby": re.compile(rf"\bENV\.fetch\(\s?['\"](?:{KEY})['\"]\s?(?:,\s?|\)\s?\{{\s?){TEXT}|\bENV\[\s?['\"](?:{KEY})['\"]\s?\]\s?\|\|\s?(?P<q2>['\"])(?P<text2>[^'\"\n]{{1,200}})(?P=q2)"),
    "php": re.compile(rf"(?:\bgetenv\(\s?['\"](?:{KEY})['\"]\s?\)|\$_(?:ENV|SERVER)\[\s?['\"](?:{KEY})['\"]\s?\])\s{{0,3}}(?:\?:|\?\?)\s{{0,3}}{TEXT}|\benv\(\s?['\"](?:{KEY})['\"]\s?,\s?(?P<q2>['\"])(?P<text2>[^'\"\n]{{1,200}})(?P=q2)"),
    "go": re.compile(rf"(?P<var>\b\w{{1,40}})\s?:?=\s?os\.Getenv\(\"(?:{KEY})\"\)\s{{1,10}}if\s(?P=var)\s?==\s?\"\"\s?\{{(?P<body>[^{{}}]{{0,300}}?)\b(?P=var)\s?=\s?{PLAIN}|\b(?:[gG]et[eE]nv\w{{0,20}}|env[oO]r\w{{0,10}}|getEnv\w{{0,20}})\(\s?\"(?:{KEY})\"\s?,\s?\"(?P<text2>[^\"\n]{{1,200}})\"\s?\)"),
    "java": JAVA,
    "kotlin": re.compile(rf"\bgetenv\(\s?\"(?:{KEY})\"\s?\)\s{{0,3}}\?:\s{{0,3}}{PLAIN}|\bSystem\.getenv\(\)\.getOrDefault\(\s?\"(?:{KEY})\"\s?,\s?\"(?P<text2>[^\"\n]{{1,200}})\""),
    "cs": re.compile(rf"(?:GetEnvironmentVariable\(\s?\"(?:{KEY})\"\s?\)|\b\w{{0,20}}[cC]onfig(?:uration)?\[\s?\"[\w:]{{0,40}}(?:Key|Secret|Password)\"\s?\])\s{{0,30}}\?\?\s{{0,3}}@?{PLAIN}"),
    "rust": re.compile(rf"\bvar\(\s?\"(?:{KEY})\"\s?\)\s{{0,40}}\.unwrap_or(?:_else)?\(\s?(?:\|_?\w{{0,10}}\|\s?)?(?:String::from\(\s?)?{PLAIN}"),
}
WEAK = re.compile(r"PASSW", re.I)
NOT_SECRET = re.compile(r"\A(?:/|\./|https?:|\$\{|<|undefined\Z|null\Z|none\Z|false\Z|true\Z)", re.I)
TESTING = re.compile(r"\btest\b|\bTEST\b|localhost|placeholder|throw ", re.I)
NOTE = re.compile(r"\s{0,60}(?://|#(?!\[)|\*|/\*)")


def add_fallbacks(text, out):
    rows = text.split("\n")
    for m in FORMS[out.lang].finditer(text):
        name = next(k for k in ("text", "text2", "spring") if k in m.groupdict() and m[k])
        value = m[name]
        no = text.count("\n", 0, m.start(name)) + 1
        if NOT_SECRET.match(value.strip()) or not value.strip() or NOTE.match(rows[no - 1]) or TESTING.search(rows[no - 1]) or m.groupdict().get("body") and re.search(r"\b(?:panic|Fatal|return|Exit)", m["body"]):
            continue
        out.secrets.add(value)
        out.add("fallback", no, "낮음" if WEAK.search(m[0][:m.start(name) - m.start()]) else "중간")
