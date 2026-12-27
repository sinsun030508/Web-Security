"""웹소켓을 여는 곳에서 어느 사이트가 열었는지(Origin) 보지 않는 코드를 찾는다.

웹소켓에는 CORS가 걸리지 않는다. 브라우저는 남의 사이트에서 연 연결에도 쿠키를 붙이므로, 쿠키로 사람을 알아보는 서버는 Origin을 직접 확인해야 한다.
(Socket.IO의 문서도 `cors`는 긴 폴링에만 듣고 웹소켓에는 `allowRequest`를 쓰라고 한다. 2026-12-26 확인)
"""

import re

LANGS = {"python", "js", "go", "ruby", "java", "cs", "php"}
FLAGS = re.I | re.S
# 어느 사이트든 받겠다고 적은 곳: (언어, 심각도, 모양). 쿠키를 쓰는지는 이 줄만으로 알 수 없지만, 기본으로 켜져 있던 확인을 끈 것이다.
OPENED = [
    ("python", "높음", r"\bdef\s+check_origin\s*\([^()]{0,100}\)\s*(?:->\s*bool\s*)?:\s*(?:#[^\n]{0,200}\n\s*|\"\"\"[^\"]{0,500}\"\"\"\s*)?return\s+True\b"),
    ("python", "중간", r"\bSocketIO\s*\((?=[^()]{0,600}\bcors_allowed_origins\s*=\s*(?:\[\s*)?[\"']\*[\"'])|\bsocketio\.(?:Async)?Server\s*\((?=[^()]{0,600}\bcors_allowed_origins\s*=\s*(?:\[\s*)?[\"']\*[\"'])|\b\w{1,30}\.init_app\s*\((?=[^()]{0,600}\bcors_allowed_origins\s*=\s*(?:\[\s*)?[\"']\*[\"'])"),
    ("go", "높음", r"\bCheckOrigin\s*[:=]\s*(?:=\s*)?func\s*\([^()]{0,80}\)\s*bool\s*\{\s*(?://[^\n]{0,200}\n\s*)?return\s+true\b"),
    ("go", "중간", r"\bwebsocket\.AcceptOptions\s*\{(?=[^{}]{0,400}\bInsecureSkipVerify\s*:\s*true)|\bOriginPatterns\s*:\s*\[\]string\s*\{\s*\"\*\""),
    ("ruby", "높음", r"\baction_cable\.disable_request_forgery_protection\s*=\s*true\b|\baction_cable\.allowed_request_origins\s*=\s*\[?\s*(?:/\.\*/|/https?:\\/\\/\.\*/|['\"]\*['\"])"),
    ("java", "중간", r"\.addHandler\s*\([^;]{0,300}?\)\s*\.setAllowedOrigin(?:s|Patterns)\s*\(\s*\"\*\"|\.addEndpoint\s*\([^;]{0,200}?\)\s*\.setAllowedOrigin(?:s|Patterns)\s*\(\s*\"\*\""),
    ("cs", "중간", r"\bWebSocketOptions\b.{0,400}?\bAllowedOrigins\.Add\s*\(\s*\"\*\""),
    ("php", "중간", r"->\s*route\s*\(\s*['\"][^'\"\n]{0,100}['\"]\s*,\s*new\s+[\w\\]{1,80}(?:\([^()]{0,200}\))?\s*,\s*(?:\[|array\()\s*['\"]\*['\"]"),
]
OPENED = [(lang, severity, re.compile(pattern, FLAGS)) for lang, severity, pattern in OPENED]
# 접속을 받는 곳. 아무 확인도 하지 않는 것이 기본인 라이브러리들이라, 쿠키를 읽으면서 Origin을 말하지 않으면 알린다.
SERVERS = {
    "js": re.compile(r"\bnew\s+(?:WebSocketServer|(?:WebSocket|ws|WS)\.Server|WSServer)\s*\(|\bnew\s+(?:socketio\.|io\.)?Server\s*\((?=[^;]{0,300})|\bapp\.ws\s*\(\s*['\"`]"),
    "python": re.compile(r"@\w{1,40}\.websocket\s*\(|\bweb\.WebSocketResponse\s*\(|\bwebsockets\.serve\s*\(|(?<!def )\b(?:Auth|Session)MiddlewareStack\s*\("),
}
USES = {"js": re.compile(r"['\"](?:ws|socket\.io|express-ws|@fastify/websocket)['\"]"), "python": re.compile(r"\b(?:fastapi|starlette|aiohttp|websockets|channels)\b")}
COOKIE = {"js": re.compile(r"\bheaders\.cookie\b|\bheaders\[['\"]cookie['\"]\]|\bcookie\.parse\b|\bparseCookies?\s*\(|\bengine\.use\s*\(\s*session|\bsessionMiddleware\b|\bsessionParser\s*\(|\breq(?:uest)?\.session\b|\bwithCredentials\b"),
          "python": re.compile(r"\.cookies\b|\bget_session\s*\(\s*request|\bAuthMiddlewareStack\b|\bSessionMiddlewareStack\b|\bCookie\s*\(|\bheaders(?:\.get\(|\[)\s*[\"']cookie", re.I)}
ORIGIN = re.compile(r"origin(?!al|ate)|verifyClient|allowRequest|csrf", re.I)
PLAIN = re.compile(r"\bnew\s+WebSocket\s*\(\s*['\"`]ws://(?!localhost|127\.|\[::1\]|0\.0\.0\.0|\$\{|[^/@'\"`\s]{1,80}@(?:localhost|127\.)|[^/'\"`]{0,60}\.(?:local|test|internal)\b)", re.I)
NOTES = {"python": re.compile(r'\"\"\".*?(?:\"\"\"|\Z)|#[^\n]*', re.S), "ruby": re.compile(r"#[^\n]*")}
OTHER_NOTES = re.compile(r"(?<!:)//[^\n]*|/\*.*?(?:\*/|\Z)", re.S)


def add_sockets(text, out):
    if "ocket" not in text and "action_cable" not in text and "check_origin" not in text and "CheckOrigin" not in text and "setAllowedOrigin" not in text and "OriginPatterns" not in text and "->route" not in text:
        return
    lang = out.lang
    bare = NOTES.get(lang, OTHER_NOTES).sub(lambda m: re.sub(r"[^\n]", " ", m[0]), text)
    line = lambda at: text.count("\n", 0, at) + 1  # noqa: E731
    for name, severity, rule in OPENED:
        if name == lang:
            for m in rule.finditer(bare):
                at = m.start() + max(0, m[0].lower().rfind("allowedorigin")) if lang in ("java", "cs") else m.start()
                out.add("wsorigin", line(at), severity)
    if lang == "js":
        for m in PLAIN.finditer(bare):
            out.add("wsplain", line(m.start()), "중간")
    if lang in SERVERS and USES[lang].search(bare) and COOKIE[lang].search(bare) and not ORIGIN.search(bare if lang == "python" else without_cors(bare)):
        for m in SERVERS[lang].finditer(bare):
            if lang == "js" and "Server" in m[0] and "socket.io" not in bare and not re.search(r"\bws\b|WebSocket", m[0], re.I):
                continue
            out.add("wsorigin", line(m.start()), "중간", unsure=True)
            break


def without_cors(text):
    """Socket.IO의 `cors: {origin: …}`은 웹소켓 접속을 막아 주지 않으니 확인한 것으로 치지 않는다."""
    return re.sub(r"\bcors\s*(?::|\()\s*\{[^{}]{0,400}\}", "", text)
