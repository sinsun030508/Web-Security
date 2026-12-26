"""API 설명서(OpenAPI 3, Swagger 2) 검사: YAML과 JSON을 모두 읽는다.

설명서와 실제 서버가 다를 수 있으므로, 적혀 있지 않은 것은 '없다'가 아니라 '적혀 있지 않다'로만 알린다.
"""

import re

from lab import code_policy
from lab.code_base import Problems
from lab.code_cloud import EMPTY, read_docs

HEAD = re.compile(r"^[ \t]{0,8}\{?[ \t]*[\"']?(?:openapi|swagger)[\"']?[ \t]*:[ \t]*[\"']?[23]\.\d", re.M)
WRITES = ("post", "put", "patch", "delete")
METHODS = ("get", *WRITES)
# 로그인하기 전에 부르거나, 서명으로 따로 확인하는 주소
BEFORE_LOGIN = re.compile(r"log-?in|log-?out|sign-?(?:in|up|on)|register|regist|auth|token|oauth|session|password|passwd|forgot|reset|verif|confirm|captcha|webhook|callback|hook|health|ping|contact|newsletter|subscribe|search|query|validate|convert|track|event|metrics|otp|csrf|join", re.I)
SECRET_PARAM = re.compile(r"(?i)(?:.*[_-])?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|session[_-]?id|private[_-]?key|client[_-]?secret)|token|jwt")
SECRET_FIELD = re.compile(r"(?i)(?:user_?|hashed_?|encrypted_?)?(?:password|passwd|pwd)(?:_?(?:hash|digest|salt))?|ssn|resident_?(?:number|registration\w*)|(?:card_?)?cvv|private_?key|(?:totp|otp|mfa)_?secret")
LOCAL = re.compile(r"http://(?:localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|host\.docker\.internal|[\w-]+(?=[:/]|$)|[\w.-]+\.(?:local|internal|test|localhost)\b)", re.I)
GOOD = {
    "apinologin": "security:\n  - bearerAuth: []   # 모든 주소에 로그인을 요구한다\npaths:\n  /login:\n    post:\n      security: []   # 로그인 전에 부르는 주소만 연다",
    "apiscope": "delete:\n  security:\n    - bearerAuth: []",
    "apihttp": "servers:\n  - url: https://api.example.com/v1",
    "apiquery": "securitySchemes:\n  apiKey:\n    type: apiKey\n    in: header\n    name: X-API-Key",
    "apiparam": "# 주소가 아니라 헤더나 본문으로 받는다\nsecurity:\n  - bearerAuth: []",
    "apifield": "password:\n  type: string\n  writeOnly: true   # 받기만 하고 돌려주지 않는다. 서버의 응답에서도 뺀다",
    "apiflow": "flows:\n  authorizationCode:   # PKCE와 함께 쓴다\n    authorizationUrl: https://login.example/authorize\n    tokenUrl: https://login.example/token\n    scopes: {}",
}


def looks_like_api(text) -> bool:
    return bool(HEAD.search(text[:5000]) and re.search(r"[\"']?\b(?:paths|components|definitions)\b[\"']?[ \t]*:", text))


def kid(node, *names):
    """JSON을 읽을 때는 이름이 모두 소문자가 된다."""
    for name in names:
        node = node.items.get(name) or node.items.get(name.lower()) or EMPTY
    return node


class Api:
    def __init__(self, text, out):
        self.out = out
        self.top = code_policy.read(text) if text.lstrip()[:1] == "{" else read_docs(text)[0]
        if not self.top.items:
            docs = read_docs(text)
            self.top = next((d for d in docs if d.items), self.top)
        self.schemes = kid(self.top, "components", "securitySchemes").items or kid(self.top, "securityDefinitions").items
        self.servers()
        self.login()
        self.fields()

    def add(self, key, line, severity):
        self.out.add(key, line, severity, False, GOOD[key])

    def servers(self):
        for row in kid(self.top, "servers").rows:
            url = kid(row, "url")
            if url.value.lower().startswith("http://") and not LOCAL.match(url.value):
                self.add("apihttp", url.line, "중간")
        schemes, host = kid(self.top, "schemes"), kid(self.top, "host").value
        if [r.value for r in schemes.rows] == ["http"] and host and not LOCAL.match("http://" + host):
            self.add("apihttp", schemes.line, "중간")
        for scheme in self.schemes.values():
            if kid(scheme, "type").value.lower() == "apikey" and kid(scheme, "in").value == "query":
                self.add("apiquery", kid(scheme, "in").line, "중간")
            old = kid(scheme, "flow")
            for node in (kid(scheme, "flows", "implicit"), old if old.value == "implicit" else EMPTY):
                if node is not EMPTY:
                    self.add("apiflow", node.line, "낮음")

    def operations(self):
        for path, item in kid(self.top, "paths").items.items():
            for method in METHODS:
                if method in item.items:
                    yield path, method, item.items[method], item

    def login(self):
        overall = kid(self.top, "security")
        everywhere = bool(overall.rows) and all(r.items or r.value for r in overall.rows)
        named = any(op.items.get("security") for _p, _m, op, _i in self.operations())
        missing = []
        for path, method, op, item in self.operations():
            for row in kid(op, "parameters").rows + kid(item, "parameters").rows:
                name = kid(row, "name")
                if kid(row, "in").value in ("query", "path") and SECRET_PARAM.fullmatch(name.value) and not re.search(r"reset|verif|confirm|invit|activat", path, re.I):
                    self.add("apiparam", name.line, "중간" if kid(row, "in").value == "query" else "낮음")
            if not self.schemes or everywhere or method not in WRITES or BEFORE_LOGIN.search(path + kid(op, "operationId").value):
                continue
            # 전체에도 이 주소에도 security가 없다. 다른 주소에는 적었다면 빠뜨렸을 수 있다.
            if "security" not in op.items and named:
                missing.append(op.line)
        # 적은 곳보다 빠진 곳이 많으면 일부러 그렇게 쓴 설명서일 수 있으므로 한 번만 알린다.
        many = len(missing) > max(3, sum("security" in op.items for _p, _m, op, _i in self.operations()))
        for line in missing[:1] if many else missing:
            self.add("apiscope", line, "낮음" if many else "중간")
        if not everywhere and not named and any(m in WRITES and not BEFORE_LOGIN.search(p) for p, m, _o, _i in self.operations()):
            self.add("apinologin", kid(self.top, "paths").line, "낮음")

    def fields(self):
        """응답에 나오는 자료의 모양을 따라가며 비밀번호 같은 항목을 찾는다."""
        shapes = kid(self.top, "components", "schemas").items or kid(self.top, "definitions").items
        answers = kid(self.top, "components", "responses").items or kid(self.top, "responses").items
        seen, waiting = set(), [r for _p, _m, op, _i in self.operations() for r in kid(op, "responses").items.values()]
        steps = 0
        while waiting and steps < 200_000:
            node = waiting.pop()
            steps += 1
            ref = kid(node, "$ref").value
            if ref:
                kind, _, name = ref.rpartition("/")
                if ref not in seen:
                    seen.add(ref)
                    box = answers if kind.endswith("responses") else shapes
                    if found := box.get(name) or box.get(name.lower()):
                        waiting.append(found)
                continue
            for name, inside in kid(node, "properties").items.items():
                if SECRET_FIELD.fullmatch(name) and not kid(inside, "writeOnly").value.lower() == "true" and kid(inside, "type").value.lower() != "boolean" and not kid(inside, "properties").items:
                    self.add("apifield", inside.line, "중간")
                waiting.append(inside)
            waiting += [n for name, n in node.items.items() if name not in ("properties", "example", "examples")] + node.rows


def check(text) -> Problems:
    out = Problems(text, "api")
    Api(text, out)
    return out
