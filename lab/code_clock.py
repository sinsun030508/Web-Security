"""시각이나 이메일처럼 아는 값만으로 비밀 값을 만드는 곳을 찾는다. 해시를 거쳐도 들어간 값을 알면 똑같이 만들 수 있다.

난수 함수를 잘못 고른 것은 검사기마다 따로 본다. 여기서는 이름이 비밀 값이고, 만드는 식이 시각과 해시 같은 아는 함수로만 된 것만 잡는다.
"""

import re

NAME = r"(?:[\w$]{0,40}(?:[tT]oken|[sS]ecret|OTP|[oO]tp|[sS]ession_?[iI][dD]|[aA][pP][iI]_?[kK]ey|(?:[rR]eset|[vV]erif\w{0,8}|[cC]oupon|[iI]nvite)_?(?:[cC]ode|[kK]ey)))"
MADE = {
    "python": re.compile(rf"^[ \t]*(?:self\.|\w{{1,40}}\.)?{NAME}[ \t]*(?::[ \t]*\w{{1,40}}[ \t]*)?=(?!=)[ \t]*(?P<how>[^\n]{{1,400}})", re.M),
    "js": re.compile(rf"(?:^|[;{{][ \t]*)[ \t]*(?:(?:const|let|var)[ \t]+)?(?:[\w$]{{1,40}}\.){{0,3}}{NAME}[ \t]*(?::[ \t]*string[ \t]*)?=(?![=>])[ \t]*(?P<how>[^\n;]{{1,400}})", re.M),
    "php": re.compile(rf"^[ \t]*(?:<\?php[ \t]+)?\$(?:\w{{1,40}}->){{0,3}}{NAME}(?:\['\w{{1,40}}'\])?[ \t]*=(?![=>])[ \t]*(?P<how>[^\n;]{{1,400}})", re.M),
    "java": re.compile(rf"^[ \t]*(?:(?:final|private|static)[ \t]+){{0,3}}(?:(?:String|var|long)[ \t]+)?(?:this\.)?{NAME}[ \t]*=(?!=)[ \t]*(?P<how>[^\n;]{{1,400}})", re.M),
    "kotlin": re.compile(rf"^[ \t]*(?:va[lr][ \t]+)?{NAME}[ \t]*(?::[ \t]*String[ \t]*)?=(?!=)[ \t]*(?P<how>[^\n;]{{1,400}})", re.M),
    "go": re.compile(rf"^[ \t]*(?:var[ \t]+)?{NAME}[ \t]*:?=(?!=)[ \t]*(?P<how>[^\n]{{1,400}})", re.M),
    "cs": re.compile(rf"^[ \t]*(?:(?:var|string)[ \t]+)?{NAME}[ \t]*=(?![=>])[ \t]*(?P<how>[^\n;]{{1,400}})", re.M),
    "ruby": re.compile(rf"^[ \t]*(?:@|self\.|\w{{1,40}}\.)?{NAME}[ \t]*=(?![=~>])[ \t]*(?P<how>[^\n]{{1,400}})", re.M),
}
CLOCK = {
    "python": r"\btime\.time(?:_ns)?\(\)|\b(?:datetime\.)?datetime\.(?:now|utcnow)\(|(?<!\w)timezone\.now\(\)|\buuid1\(",
    "js": r"\bDate\.now\(\)|\bnew Date\(\)|\+[ \t]*new Date\b|\buuid(?:\.v1|v1|V1)\(",
    "php": r"(?<![\w>:])(?:time|microtime|hrtime)\s*\(|(?<![\w>:])date\s*\(\s*['\"][^'\"]{1,20}['\"]\s*\)",
    "java": r"\bSystem\.(?:currentTimeMillis|nanoTime)\(\)|\bInstant\.now\(\)|\bnew Date\(\)", "kotlin": r"\bSystem\.(?:currentTimeMillis|nanoTime)\(\)|\bInstant\.now\(\)",
    "go": r"\btime\.Now\(\)", "cs": r"\bDateTime(?:Offset)?\.(?:Utc)?Now\b", "ruby": r"\bTime\.(?:now|current|zone\.now)\b|\bProcess\.clock_gettime\b",
}
CLOCK = {lang: re.compile(p) for lang, p in CLOCK.items()}
WHO = re.compile(r"(?<!\w)(?:e?mail|username|user_?name|login|(?:user|member|account)_?id|user\.id)\b", re.I)
DIGEST = re.compile(r"(?i:\b(?:md5|sha_?(?:1|224|256|384|512))\w{0,12})\b")
CALL = re.compile(r"([\w$]{1,60})(?:<\w{1,20}>)?\s*\(")
# 이 함수만 거쳤으면 안에 든 값으로 다시 만들 수 있다. 하나라도 모르는 함수가 있으면 말하지 않는다.
KNOWN = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "md5hex", "sha1hex", "sha256hex", "sha512hex", "hash", "new", "createhash", "update", "digest", "hexdigest", "digestasbyte", "sum", "sum256", "sum512", "encodetostring", "encodetostr", "sprintf", "sprint", "itoa", "formatint", "format",
         "encode", "byte", "bytes", "getbytes", "str", "string", "int", "float", "round", "hex", "bin2hex", "dechex", "base_convert", "base64_encode", "b64encode", "urlsafe_b64encode", "decode", "tostring", "tohexstring", "valueof", "tochararray", "f", "to_s", "to_i", "to_f", "hexencode", "base64encode", "crc32", "strrev", "substr", "slice", "substring", "strftime",
         "time", "time_ns", "microtime", "hrtime", "date", "now", "utcnow", "uuid1", "uuidv1", "v1", "gettime", "unix", "unixnano", "unixmilli", "currenttimemillis", "nanotime", "toepochmilli", "isoformat", "timestamp", "tounixtimeseconds", "tounixtimemilliseconds", "clock_gettime", "number", "btoa", "from", "hashdata", "hexdigest", "lower", "upper", "tolowercase", "touppercase"}
KEYED = re.compile(r"(?i:secret|salt|pepper|private|random|urandom|nonce|hmac|encrypt|sign|jwt|app_?key|password|passwd|rand\b)")
LANGS = set(MADE)


def add_clocks(text, out):
    for m in list(MADE[out.lang].finditer(text))[:2000]:
        how = m["how"].split(" #")[0] if out.lang in ("python", "ruby") else m["how"].split("//")[0]
        clock, digest = CLOCK[out.lang].search(how), DIGEST.search(how)
        if not clock and not (digest and WHO.search(how)):
            continue
        if KEYED.search(how) or any(name.lower() not in KNOWN for name in CALL.findall(how)) or re.search(r"[<>]|\?(?!->|\.)|\bif\b|[ \t]-[ \t]", how.replace("->", "").replace("=>", "")):
            continue
        if clock and out.lang in ("js", "java", "kotlin", "go") and re.fullmatch(rf"\s*(?:{CLOCK[out.lang].pattern})\s*(?:\.getTime\(\)|\.toEpochMilli\(\)|\.Unix\w{{0,5}}\(\))?\s*", how):
            continue  # 화면에서 앞선 요청을 알아보는 번호로 흔히 쓴다
        line = text.count("\n", 0, m.start("how")) + 1
        if (("token", line)) not in out.found:
            out.add("clocktoken", line, "중간")
