"""로그인한 사람의 응답까지 가리지 않고 저장하는 서비스 워커(swcache)를 찾는다. 서비스 워커 살펴보기도 함께 쓴다."""

import re

LANGS = {"js"}
# 글자와 정규식 상수는 그대로 두고 주석만 지운다. 줄 번호는 지킨다
TOKEN = re.compile(r"\"(?:\\.|[^\"\\\n]){0,5000}\"|'(?:\\.|[^'\\\n]){0,5000}'|(?<![\w)\]])/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n]){0,300}\]|[^/\\\n\[]){1,500}/|(?<!:)//[^\n]*|/\*")
WORKER = re.compile(r"\baddEventListener\(\s{0,20}[\"'](?:fetch|install|activate|push|notificationclick)[\"']|\bself\.on(?:fetch|install|activate|push|notificationclick)\s{0,3}=")
FETCH = re.compile(r"\baddEventListener\(\s{0,20}[\"']fetch[\"']|\bself\.onfetch\s{0,3}=")
PUT = re.compile(r"\.put\(\s{0,30}(?:\w{1,30}\.)?(?:request|req|event\.request|evt\.request|e\.request|url|key|cacheKey)\b(?:\.url|\.clone\(\))?\s{0,20},|\.add\(\s{0,10}(?:\w{1,20}\.)?request\s{0,5}\)")
# 거르는 것처럼 보이지만 로그인한 응답을 가려내지 못하는 조건
WEAK = re.compile(r"\.method\b[^\n;&|)]{0,30}|\.startsWith\(\s{0,5}(?:self\.)?location\.origin\s{0,5}\)|\.startsWith\(\s{0,5}[\"'](?:https?|chrome-extension)[^\"']{0,60}[\"']\s{0,5}\)|\.indexOf\(\s{0,5}[\"']https?[^\"']{0,60}[\"']\s{0,5}\)|\.origin\b[^\n;&|)]{0,40}|\.type\b[^\n;&|)]{0,30}|\.status\b[^\n;&|)]{0,20}|\.protocol\b[^\n;&|)]{0,30}|only-if-cached|same-origin")
FILTER = re.compile(r"\bpathname\b|\.destination\b|\.mode\b|\.includes\(|\.endsWith\(|\.startsWith\(|\.indexOf\(|\.test\(|\.match\(\s{0,5}/|\bnew RegExp\b|\.headers\b|\.credentials\b|\.search\b|\.some\(|\.find\(|\.has\(|\bno-store\b|\.url\s{0,3}(?:===?|!==?)|\.url\.match\(|\bswitch\s{0,3}\(|\bsearchParams\b|\bisCacheable|\bshouldCache|\bskipCache|\bcanCache", re.I)
ROUTE = re.compile(r"\bregisterRoute\(")
KEEPS = re.compile(r"\bnew\s{1,3}(?:\w{1,40}\.){0,3}(NetworkFirst|StaleWhileRevalidate|CacheFirst)\b|\b(?:strategies\.)?(networkFirst|staleWhileRevalidate|cacheFirst)\(")
PERSONAL = re.compile(r"(?i)[/^](?:api(?:\\?/v?\d+)?\\?/?(?=[\"'`$).*?]|$)|(?:graphql|account|my-?page|me|users?|orders?|profile|admin|messages?|inbox|payments?|invoices?|settings)(?=[/\\\"'`?$).*]|$))")


def uncommented(text):
    """주석을 지운 코드. 줄은 그대로다."""
    parts, at = [], 0
    while m := TOKEN.search(text, at):
        parts.append(text[at:m.start()])
        if m[0] == "/*":
            end = text.find("*/", m.end())
            end = len(text) if end < 0 else end + 2
            parts.append("\n" * text.count("\n", m.start(), end))
            at = end
        else:
            parts.append("" if m[0].startswith("//") else m[0])
            at = m.end()
    parts.append(text[at:])
    return "".join(parts)


def closed(code, at, limit=20_000):
    """괄호가 닫히는 자리까지의 끝. at은 여는 괄호나 그 앞."""
    depth, end = 0, min(len(code), at + limit)
    for no in range(at, end):
        if code[no] in "([{":
            depth += 1
        elif code[no] in ")]}":
            depth -= 1
            if depth == 0:
                return no + 1
    return end


def fetch_parts(code):
    """fetch를 받는 곳과, 거기서 부르는 함수들의 (시작, 끝)."""
    spans = []
    for m in list(FETCH.finditer(code))[:20]:
        spans.append((m.start(), closed(code, code.find("(", m.start()) if "(" in m[0] else code.find("{", m.end()) if "{" in code[m.end():m.end() + 200] else m.end())))
    made = {}
    for m in re.finditer(r"\bfunction\s{0,3}\*?\s{0,3}(\w{1,60})\s{0,3}\(|\b(?:const|let|var)\s{1,3}(\w{1,60})\s{0,3}=\s{0,3}(?:async\s{0,3})?(?:function\b|\([^()\n]{0,200}\)\s{0,3}=>|\w{1,40}\s{0,3}=>)", code):
        start = code.find("{", m.end())
        if 0 <= start < m.end() + 300 and len(made) < 300:
            made.setdefault(m[1] or m[2], (m.start(), closed(code, start)))
    todo, seen = list(spans), set()
    while todo and len(seen) < 40:
        a, b = todo.pop()
        for name in set(re.findall(r"\b(\w{1,60})\s{0,2}\(", code[a:b])) & set(made) - seen:
            seen.add(name)
            spans.append(made[name])
            todo.append(made[name])
    return spans


def keeps_all(code):
    """받은 답을 가리지 않고 저장하는 줄(없으면 0). code는 주석을 지운 것."""
    if not FETCH.search(code) or not PUT.search(code):
        return 0
    spans = fetch_parts(code)
    body = "\n".join(code[a:b] for a, b in spans)
    put = next((a + m.start() for a, b in spans for m in [PUT.search(code[a:b])] if m), None)
    if put is None or FILTER.search(WEAK.sub("", body)):
        return 0
    return code.count("\n", 0, put) + 1


def kept_routes(code):
    """Workbox로 개인 주소의 답을 저장하게 한 (줄, 주소)."""
    for m in list(ROUTE.finditer(code))[:200]:
        call = code[m.start():closed(code, m.end() - 1, 3000)]
        where = call.split("new ", 1)[0]
        if KEEPS.search(call) and not re.search(r"[!]\s{0,2}(?:\w{1,20}\.){0,3}(?:pathname|url|href)", where) and (p := PERSONAL.search(where)):
            yield code.count("\n", 0, m.start()) + 1, p[0]


def is_worker(text):
    return isinstance(text, str) and len(text) <= 2_000_000 and bool(WORKER.search(text) or ROUTE.search(text) and "workbox" in text.lower()) and not re.search(r"\bchrome\.(?:runtime|tabs|alarms|action)\b|\bbrowser\.runtime\b", text)


def add_swcache(text, out):
    if len(text) > 300_000 or not is_worker(text):
        return
    code = uncommented(text)
    if line := keeps_all(code):
        out.add("swcache", line, "중간")
    for line, _path in kept_routes(code):
        out.add("swcache", line, "중간")
