"""웹훅을 받는 곳에서 서명을 확인하지 않는지, 서명을 ==로 비교하는지 찾는다.

웹훅은 결제 회사나 GitHub가 내 서버를 부르는 것이라 로그인이 없다. 보낸 쪽을 확인할 방법은 서명이나 되묻기뿐이다.
"""

import re

LANGS = {"python", "js", "php", "ruby", "go", "cs"}
PATH = r"[\"'`][^\"'`\n]{0,120}?(?:web-?hooks?|\bhooks?/(?:github|gitlab|gitea|bitbucket|stripe|toss|portone|paypal|kakaopay|slack|deploy|push)|\bipn\b|(?:pay(?:ment)?s?|stripe|toss|portone|iamport|paypal|kakaopay|github|slack)[/_-](?:hook|notify|notification|callback|events?|result))\b(?![/_-]?(?:[<:{*]|settings|list|new|edit))[^\"'`\n]{0,60}[\"'`]"
PY_ROUTE = re.compile(rf"[ \t]{{0,40}}@\w{{1,40}}\.(?:post|route|api_route)\(\s{{0,5}}{PATH}(?P<rest>.{{0,300}})", re.I)
JS_ROUTE = re.compile(rf"[ \t]{{0,40}}\w{{1,40}}\.post\(\s{{0,5}}{PATH}(?P<rest>.{{0,300}})", re.I)
CS_ROUTE = re.compile(rf"[ \t]{{0,40}}(?:\w{{1,40}}\.MapPost\(|\[HttpPost\()\s{{0,5}}{PATH}(?P<rest>.{{0,300}})", re.I)
READS = re.compile(r"\bStreamReader\(|\bReadFromJsonAsync\b|\[FromBody\]|\bJsonSerializer\.|\bget_json\b|request\.(?:json|form|data|body|values)\b|\breq\.body\b|\bjson\.loads\(|\$_POST\b|\bctx\.request\.body\b|:\s{0,3}(?:dict|\w{1,40}(?:Event|Payload|Body|In))\b")
# 무언가를 바꾸는 일. 받은 것을 적어만 두는 곳은 알리지 않는다.
CHANGES = re.compile(r"\b(?:UPDATE\s+\w+\s+SET|INSERT\s+INTO|DELETE\s+FROM)\b|\.(?:status|paid|state|plan|is_paid)\s{0,3}=(?!=)|\bSaveChanges(?:Async)?\(|\bProcess\.Start\(|\.(?:save|update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|create|commit)\(|\b(?:ship|deliver|activate|grant|give|refund|deploy|charge|credit)\w{0,30}\(", re.I)
# 서명, 비밀 값, 로그인, 보낸 쪽에 되묻기 가운데 하나라도 있으면 확인한 것으로 본다.
CHECKED = re.compile(r"sign|hmac|digest|verif|valid|secret|token|auth|construct|compare|equal|require|session|current_user|password|allow|remote_addr|req\.(?:ip|user)\b|depends\(|requests\.|httpx|urlopen|fetch\(|axios|curl_|retrieve|get_payment|getPayment|api_?key", re.I)
MADE = re.compile(r"\bhmac\b|createHmac|hash_hmac|OpenSSL::HMAC|hmac\.New|\bHMACSHA\d", re.I)
NAMED = r"[$@]?(?:[A-Za-z_][\w.]{0,40}(?:\[[\"'][\w-]{0,40})?)?(?:sig(?:nature)?|hmac|digest|expected|computed)\w{0,30}(?:[\"']?\]|\([^()\n]{0,40}\))?"
EQUALS = re.compile(rf"(?<![\w.\"']){NAMED}\s{{0,3}}(?:[!=]==?)\s{{0,3}}(?![=\s]|None\b|null\b|nil\b|undefined\b|true\b|false\b|\d|[\"']{{2}})|(?:[!=]==?)\s{{0,3}}{NAMED}(?![\w.(])", re.I)
SAFE = re.compile(r"compare_digest|timingSafeEqual|hash_equals|secure_compare|hmac\.Equal|ConstantTimeCompare|FixedTimeEquals|[!=]=\s{0,3}(?-i:[A-Z]\w{0,60}\.[A-Z]\w{0,60}\b)(?!\()|\blen\(|\.length\b|strlen\(|typeof", re.I)
NOTE = re.compile(r"\s*(?:#|//|\*|/\*)")


def body_of(rows, start, lang):
    """길을 정한 줄에서 시작하는 함수의 글."""
    if lang == "python":
        n = start
        while n < min(len(rows), start + 12) and not re.match(r"\s*(?:async\s+)?def\b", rows[n]):
            n += 1
        if n >= len(rows):
            return ""
        deep, end = len(rows[n]) - len(rows[n].lstrip()), n + 1
        while end < min(len(rows), n + 120) and (not rows[end].strip() or len(rows[end]) - len(rows[end].lstrip()) > deep or rows[end].lstrip().startswith(")")):
            end += 1
        return "\n".join(rows[start:end])
    if lang == "cs" and rows[start].lstrip()[:1] == "[":  # 속성은 다음 줄부터가 함수다
        while start < len(rows) - 1 and rows[start].lstrip()[:1] == "[":
            start += 1
    level, opened = 0, lang != "cs"
    for end in range(start, min(len(rows), start + 120)):
        level += rows[end].count("(") + rows[end].count("{") - rows[end].count(")") - rows[end].count("}")
        opened = opened or "{" in rows[end] or "=>" in rows[end]
        if level <= 0 and opened:
            return "\n".join(rows[start:end + 1])
    return "\n".join(rows[start:start + 120])


def without_notes(text):
    return "\n".join(row[:1000] for row in text.split("\n") if not NOTE.match(row))


def add_hooks(text, out):
    rows, lang = out.rows, out.lang
    if lang in ("python", "js", "cs"):
        route = {"python": PY_ROUTE, "js": JS_ROUTE, "cs": CS_ROUTE}[lang]
        for n, row in enumerate(rows):
            found = route.match(row[:600])
            if not found or lang == "python" and ".route(" in row and "POST" not in found["rest"]:
                continue
            body = without_notes(body_of(rows, n, lang))
            inside = body if body and rows[n].lstrip()[:1] == "[" else body.partition("\n")[2] or found["rest"]
            if READS.search(body) and CHANGES.search(inside) and not CHECKED.search(found["rest"] + "\n" + inside):
                out.add("webhook", n + 1, "중간", unsure=True)
    elif lang == "php" and "php://input" in text:
        body = without_notes(text)
        if re.search(r"json_decode", body) and re.search(r"paid|payment|order|event|hook", body, re.I) and CHANGES.search(body) and not CHECKED.search(body):
            out.add("webhook", next((n for n, row in enumerate(rows, 1) if "php://input" in row), 1), "중간", unsure=True)
    if not MADE.search(text):
        return
    for n, row in enumerate(rows):
        row = row[:600]
        if NOTE.match(row) or SAFE.search(row) or not EQUALS.search(row):
            continue
        if MADE.search("\n".join(r[:600] for r in rows[max(0, n - 12):n + 1])):
            out.add("sigcompare", n + 1, "낮음")
