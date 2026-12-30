"""웹소켓을 여는 곳에서 Origin을 보는지."""

import pytest

from lab.code_base import HELP
from lab.code_check import check_code
from lab.code_ws import COOKIE, OPENED, PLAIN, SERVERS
from lab.regex_check import LOOKS, judge

WS = 'import { WebSocketServer } from "ws";\nconst wss = new WebSocketServer({ server });\nwss.on("connection", (ws, req) => { const who = sessions.get(cookie.parse(req.headers.cookie).sid); });\n'
IO = 'const { Server } = require("socket.io");\nconst io = new Server(httpServer%s);\nio.engine.use(sessionMiddleware);\n'
FAST = 'from fastapi import FastAPI, WebSocket\napp = FastAPI()\n\n@app.websocket("/ws")\nasync def room(websocket: WebSocket):\n%s    user = find(websocket.cookies.get("session"))\n    await websocket.accept()\n'
UP = "var upgrader = websocket.Upgrader{\n\tCheckOrigin: func(r *http.Request) bool {%s}}\n"


def sockets(code, lang):
    return [(i.line, i.severity) for i in check_code(code, lang=lang).issues if i.key == "wsorigin"]


@pytest.mark.parametrize("code, lang, expected", [
    ("class A(WebSocketHandler):\n    def check_origin(self, origin):\n        return True\n", "python", [(2, "높음")]), ("class A(WebSocketHandler):\n    def check_origin(self, origin: str) -> bool:\n        # 개발용\n        return True\n", "python", [(2, "높음")]),
    ("class A(WebSocketHandler):\n    def check_origin(self, origin):\n        return origin in ALLOWED\n", "python", []), ('def f():\n    """def check_origin(self, origin):\n        return True\n    """\n', "python", []),
    ('socketio = SocketIO(app, cors_allowed_origins="*")\n', "python", [(1, "중간")]), ('socketio = SocketIO(app)\n', "python", []), ('socketio = SocketIO(app, cors_allowed_origins="https://my.site")\n', "python", []), ('sio = socketio.AsyncServer(async_mode="asgi", cors_allowed_origins=["*"])\n', "python", [(1, "중간")]),
    (FAST % "", "python", [(4, "중간")]), (FAST % '    if websocket.headers.get("origin") != SITE:\n        return\n', "python", []), ((FAST % "").replace('websocket.cookies.get("session")', 'await websocket.receive_text()'), "python", []),
    ('from channels.auth import AuthMiddlewareStack\napplication = ProtocolTypeRouter({"websocket": AuthMiddlewareStack(URLRouter(urls))})\n', "python", [(2, "중간")]),
    ('from channels.auth import AuthMiddlewareStack\napplication = ProtocolTypeRouter({"websocket": AllowedHostsOriginValidator(AuthMiddlewareStack(URLRouter(urls)))})\n', "python", []),
    (UP % " return true ", "go", [(2, "높음")]), (UP % "\n\t\treturn true\n\t", "go", [(2, "높음")]), (UP % ' return r.Header.Get("Origin") == site ', "go", []), ("var upgrader = websocket.Upgrader{ReadBufferSize: 1024}\n", "go", []), ("// CheckOrigin: func(r *http.Request) bool { return true }\nvar a = 1\n", "go", []),
    ("c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})\n", "go", [(1, "중간")]), ('o := &websocket.AcceptOptions{OriginPatterns: []string{"my.site"}}\n', "go", []),
    (WS, "js", [(2, "중간")]), (WS.replace("{ server }", '{ server, verifyClient: ({ origin }) => origin === SITE }'), "js", []), (WS.replace("cookie.parse(req.headers.cookie).sid", "req.url"), "js", []), (WS.replace("const who", "if (req.headers.origin !== SITE) return ws.close(); const who"), "js", []),
    (IO % "", "js", [(2, "중간")]), (IO % ', { cors: { origin: "https://my.site" } }', "js", [(2, "중간")]), (IO % ", { allowRequest: (req, done) => done(null, req.headers.origin === SITE) }", "js", []), ('const server = new Server({ port: 1 });\nconst who = req.headers.cookie;\n', "js", []),
    ("Rails.application.configure do\n  config.action_cable.disable_request_forgery_protection = true\nend\n", "ruby", [(2, "높음")]), ('Rails.application.configure do\n  config.action_cable.allowed_request_origins = ["https://my.site"]\nend\n', "ruby", []),
    ('registry.addEndpoint("/ws")\n    .setAllowedOriginPatterns("*").withSockJS();\n', "java", [(2, "중간")]), ('registry.addHandler(chat(), "/ws").setAllowedOrigins("*");\n', "java", [(1, "중간")]), ('registry.addEndpoint("/ws").setAllowedOrigins("https://my.site");\n', "java", []),
    ('var options = new WebSocketOptions();\noptions.AllowedOrigins.Add("*");\n', "cs", [(2, "중간")]), ("<?php\n$app = new Ratchet\\App('a.example', 8080);\n$app->route('/chat', new Chat, ['*']);\n", "php", [(3, "중간")]), ("<?php\n$app->route('/chat', new Chat, ['my.site']);\n", "php", []),
])
def test_origin(code, lang, expected):
    assert sockets(code, lang) == expected


@pytest.mark.parametrize("address, told", [("ws://my.site/ws", True), ("ws://10.0.0.5/ws", True), ("wss://my.site/ws", False), ("ws://localhost:8080", False), ("ws://127.0.0.1/ws", False), ("ws://dev.local/ws", False)])
def test_plain(address, told):
    assert [i.key for i in check_code(f'const s = new WebSocket("{address}");\n', lang="js").issues if i.key == "wsplain"] == ["wsplain"] * told


@pytest.mark.parametrize("lang", ["python", "js", "go", "ruby", "java", "cs", "php"])
def test_our_own_examples_pass(lang):
    good = HELP["wsorigin"][4][lang]
    assert not sockets(good if lang != "php" else "<?php\n" + good, lang)


def test_rules_do_not_explode():
    for rule in [*(r for _, _, r in OPENED), *SERVERS.values(), *COOKIE.values(), PLAIN]:
        risk = judge(rule.pattern[:1000], search=False)
        assert risk.level != "높음" or LOOKS in risk.notes
