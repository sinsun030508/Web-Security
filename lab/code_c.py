"""C와 C++ 코드 검사. 실행하지 않고 글자로만 읽는다.

크기를 보지 않고 베끼는 함수(strcpy, gets, sprintf), 값을 형식으로 쓰는 printf, 값을 이어 붙인 명령과 SQL을 찾는다.
함수마다 문장을 순서대로 읽으며, 바깥에서 온 값(2)과 어디서 왔는지 모르는 글(1)이 어느 변수에 담겼는지 따라간다.
포인터 계산, 배열의 칸 번호, 해제한 뒤 쓰는 메모리처럼 글자만으로 알 수 없는 것은 보지 않는다.
"""

import re
from bisect import bisect_right

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_other import blank, split_args

TOKEN = re.compile(r"//[^\n]*|/\*(?:(?!\*/).)*(?:\*/|\Z)|\"(?<!\\\")(?:\\.|[^\"\\\n])*\"|'(?<!\\')(?:\\.|[^'\\\n])*'", re.S)
CALL = re.compile(r"\b(\w+)[ \t]*\(")
WORD = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\b(?![ \t]*\()")
NUMBERED = re.compile(r"\b(?:atoi|atol|strtol|strtoul|strlen|sizeof|stoi|stoul|size|length)[ \t]*\([^()]{0,200}\)")
OUTSIDE = re.compile(r"\bargv[ \t]*\[|\bgetenv[ \t]*\(|\bget_param_value[ \t]*\(|\burl_params\b|\bFCGX_GetParam[ \t]*\(")
ASSIGN = re.compile(r"(?:^|[ \t*&])(\w{1,80})[ \t]*(?:\[[^\]\n]{0,60}\])?[ \t]*\+?=(?!=)")
TEXT = re.compile(r'"((?:\\.|[^"\\\n])*)"')
HOLE = re.compile(r"%[-+ #0]*(\d+|\*)?(\.(?:\d+|\*))?(?:hh|h|ll|l|z|j|t|L)?([a-zA-Z%\[])")
# 읽은 값을 담는 자리가 몇 번째 인자인지
READS = {"gets": 0, "fgets": 0, "recv": 1, "recvfrom": 1, "read": 1, "fread": 0, "getline": 0}
PRINTS = {"printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2, "syslog": 1, "vprintf": 0}
COPIES = {"strcpy", "strcat", "stpcpy", "wcscpy", "wcscat", "lstrcpy", "lstrcpyA", "lstrcatA"}
RUNS = {"system", "popen", "_popen", "_wsystem"}
ASKS = {"sqlite3_exec": 1, "mysql_query": 1, "mysql_real_query": 1, "PQexec": 1, "sqlite3_prepare_v2": 1, "sqlite3_get_table": 1}
SHAPES = [(key, severity, re.compile(pattern)) for key, severity, pattern in [
    ("tls", "높음", r"\bCURLOPT_SSL_VERIFY(?:PEER|HOST)[ \t]*,[ \t]*(?:0L?|false|FALSE)\b|\bset_verify_mode[ \t]*\([^()\n]{0,60}\bverify_none\b|\benable_server_certificate_verification[ \t]*\([ \t]*false"),
    ("token", "중간", r"\b\w{0,40}(?:token|secret|password|session|otp|nonce)\w{0,40}[ \t]*(?:\[[^\]\n]{0,40}\][ \t]*)?=[^;\n=]{0,120}(?<![\w>.:])s?rand(?:om)?[ \t]*\("),
]]
HASHED = re.compile(r"\b(?:MD5|SHA1|SHA256|SHA512)[ \t]*\(([^;\n]{1,200})")
SECRET_LINE = re.compile(r"\b(\w{1,60})[ \t]*(?:\[[ \t]*\d{0,6}[ \t]*\])?[ \t]*=[ \t]*\"([^\"\n\\]{6,300})\"|^[ \t]*#[ \t]*define[ \t]+(\w{1,60})[ \t]+\"([^\"\n\\]{6,300})\"", re.M)
GOOD = {
    "overflow": 'int n = snprintf(name, sizeof name, "%s", input);\nif (n < 0 || (size_t)n >= sizeof name) return -1;  // 길면 받지 않는다',
    "format": 'printf("%s", message);',
    "cmdi": 'char *args[] = {"ping", "-c", "1", host, NULL};  // 셸을 거치지 않는다\nposix_spawnp(&pid, "ping", NULL, NULL, args, environ);',
    "sqli": 'sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &query, NULL);\nsqlite3_bind_text(query, 1, name, -1, SQLITE_TRANSIENT);',
    "tls": 'curl_easy_setopt(curl, CURLOPT_CAINFO, "company-ca.pem");  // 확인은 켜 둔다',
    "token": "unsigned char token[32];\nif (getrandom(token, sizeof token, 0) != sizeof token) return -1;",
    "storage": "crypto_pwhash_str(hashed, password, strlen(password),\n                  crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE);  // libsodium",
    "secret": 'const char *password = getenv("DB_PASSWORD");',
}
MAX_STATEMENT = 3000


def looks_like_c(text) -> bool:
    return bool(re.search(r"^[ \t]*#include[ \t]*(?:<[\w./+-]{1,100}>|\"[\w./+-]{1,100}\")", text, re.M))


class Function:
    """한 함수에서 어느 변수에 무엇이 담겼는지."""

    def __init__(self):
        self.held, self.measured, self.sized = {}, set(), {}

    def level(self, text) -> int:
        """2: 바깥에서 온 값, 1: 어디서 왔는지 모르는 변수, 0: 고정된 글이나 숫자."""
        if OUTSIDE.search(text):
            return 2
        text = NUMBERED.sub("0", TEXT.sub("0", text))
        return max((self.held.get(m[1], 0 if m[1].isupper() or m[1] in ("std", "string", "const", "char", "to_string") else 1) for m in WORD.finditer(text)), default=0)


def holes(form):
    """형식에서 `%s`마다 (그 자리가 몇 번째 값인지, 길이를 정했는지)."""
    spot, found = 0, []
    for m in HOLE.finditer(form):
        if m[3] == "%":
            continue
        spot += (m[1] == "*") + (m[2] == ".*")
        if m[3] in "s[":
            found.append((spot, bool(m[2]), bool(m[1])))
        spot += 1
    return found


def check(text) -> Problems:
    out = Problems(text, "c")
    code = TOKEN.sub(lambda m: m[0] if m[0][0] in "\"'" else blank(m[0]), text)
    starts = [0, *(m.end() for m in re.finditer("\n", code))]

    def add(key, spot, severity, unsure=False):
        out.add(key, bisect_right(starts, spot), severity, unsure, GOOD.get(key, ""))

    for key, severity, pattern in SHAPES:
        for m in pattern.finditer(code):
            add(key, m.start(), severity)
    for m in HASHED.finditer(code):
        if PASSWORD_WORD.search(m[1]):
            add("storage", m.start(), "중간")
    for m in SECRET_LINE.finditer(code):
        if is_secret(m[1] or m[3], m[2] or m[4]) and not re.search(r"^/|@", m[2] or m[4]):
            out.secrets.add(m[2] or m[4])
            add("secret", m.start(), "높음")
    code = re.sub(r"^[ \t]*#(?:[^\\\n]|\\\n|\\)*", lambda m: blank(m[0]), code, flags=re.M)  # 전처리 줄. `\`로 이어지는 줄까지
    here = Function()
    for piece in re.finditer(r"(?:\"(?<!\\\")(?:\\.|[^\"\\\n])*\"|'(?<!\\')(?:\\.|[^'\\\n])*'|[^;{}\"']|[\"'])+|[;{}]", code):
        if piece[0] == "}" and code[piece.start() - 1:piece.start()] in ("\n", ""):
            here = Function()
        elif len(piece[0]) > 1 and len(piece[0]) <= MAX_STATEMENT:
            read_statement(piece[0], piece.start(), here, add)
    return out


def read_statement(text, at, here, add):
    if m := re.search(r"\bstrn?len[ \t]*\(|\.(?:size|length)[ \t]*\(", text):
        here.measured |= set(re.findall(r"[A-Za-z_]\w*", text[m.start():]))
    if m := re.search(r"(?:\bstd[ \t]*::[ \t]*)?\bcin\b((?:[ \t]*>>[ \t]*\w+)+)", text):
        here.held.update(dict.fromkeys(re.findall(r"\w+", m[1]), 2))
    built = None
    for m in list(CALL.finditer(text))[:50]:
        name = m[1]
        if name in READS or name in PRINTS or name in COPIES or name in RUNS or name in ASKS or name in ("scanf", "sscanf", "fscanf"):
            args = [a.strip() for a in split_args(text, m.end())]
            built = look_call(name, args, at + m.start(), here, add) or built
    if (m := ASSIGN.search(text)) and not built:
        value = text[m.end():]
        level = here.level(value)
        fixed = TEXT.search(value) and not OUTSIDE.search(value)
        if "+" in value and '"' in value and level:
            here.held[m[1]] = max(level, here.held.get(m[1], 0) if "+=" in m[0] else 0)
            here.sized[m[1]] = True  # 글을 이어 붙인 것
        else:
            # `*p = 0`이나 `a[n] = 0`은 한 칸만 바꾼다.
            part = "+=" in m[0] or re.match(r"\s*(?:\*|\w+[ \t]*\[)", text)
            here.held[m[1]] = max(level, here.held.get(m[1], 0)) if part else 0 if fixed and level < 2 else level
            here.sized[m[1]] = "+=" in m[0] and bool(level) or bool(part) and here.sized.get(m[1], False)


def target(arg) -> str:
    m = re.search(r"[A-Za-z_]\w*", arg or "")
    return m[0] if m else ""


def look_call(name, args, at, here, add):
    """위험한 함수 하나를 보고, 글을 담은 변수가 있으면 그 이름을 돌려준다."""
    if name == "gets":
        add("overflow", at, "높음")
    if name in READS:
        spot = READS[name] + (name == "getline" and len(args) > 1 and target(args[0]) in ("std", "cin"))
        if len(args) > spot:
            here.held[target(args[spot])] = 2
        return None
    if name in ("scanf", "sscanf", "fscanf"):
        first = 0 if name == "scanf" else 1
        form = TEXT.findall(args[first]) if len(args) > first and not TEXT.sub("", args[first]).strip() else []  # 중간에 매크로가 있으면 모른다
        level = 2 if name != "sscanf" else here.level(args[0])
        for spot, _precision, width in holes("".join(form)):
            if not width:
                add("overflow", at, "높음" if name != "sscanf" else "중간", name == "sscanf")
            if len(args) > first + 1 + spot:
                here.held[target(args[first + 1 + spot])] = level
        return None
    if name in COPIES and len(args) == 2:
        into, level = target(args[0]), here.level(args[1])
        plain = target(args[1])
        if level and plain not in here.measured and not re.match(r"[ \t]*\"", args[1]):
            add("overflow", at, "높음" if level == 2 else "낮음", level != 2)
        joined = "cat" in name
        here.held[into] = max(level, here.held.get(into, 0) if joined else 0)
        here.sized[into] = joined and bool(level) or joined and here.sized.get(into, False)
        return into
    if name in PRINTS and len(args) > PRINTS[name]:
        first = PRINTS[name]
        form, values = args[first], args[first + 1:]
        if not values and '"' not in form and re.fullmatch(r"[\w.\[\]>*() -]+", form) and not re.fullmatch(r"[A-Z][A-Z0-9_]*|_\w*\(.*|\w*(?i:gettext|_tr|format|fmt|usage|help)\w*(?:\(.*)?|k[A-Z]\w*", form) and name != "vprintf":
            level = here.level(form)
            if level:
                add("format", at, "높음" if level == 2 else "중간", level != 2)
        if name in ("sprintf", "snprintf"):
            level, spots = 0, holes("".join(TEXT.findall(form)))
            for spot, precision, _width in spots:
                if spot < len(values):
                    one = here.level(values[spot])
                    level = max(level, one)
                    if name == "sprintf" and one and not precision and target(values[spot]) not in here.measured:
                        add("overflow", at, "높음" if one == 2 else "낮음", one != 2)
            into = target(args[0])
            here.held[into], here.sized[into] = level, bool(level)
            return into
        return None
    spot = ASKS.get(name, 0)
    if len(args) > spot:
        value = args[spot]
        level = here.level(re.sub(r"\.[ \t]*(?:c_str|data)[ \t]*\([ \t]*\)", "", value))
        joined = here.sized.get(target(value), False) or "+" in value and '"' in value
        key = "sqli" if name in ASKS else "cmdi"
        if level == 2 and (key == "cmdi" or joined) or level and joined:
            add(key, at, "높음" if level == 2 else "중간", level != 2)
    return None
