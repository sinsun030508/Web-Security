"""추가 실습 19차: XPath 인젝션, postMessage 출처 확인 누락.

XML은 앱 안에 적어 둔 것만 읽고, 검색식은 앱이 만든 모양 하나만 흉내 낸다. 창 사이 메시지도 흉내다.
"""

import re

from flask import render_template, request

from lab import lessons

# ---- XPath 인젝션 ----

USERS = [{"name": "alice", "password": "alice123"}, {"name": "admin", "password": "S3cret-xml!"}]
DENIED = "로그인 실패"
QUERY_RE = re.compile(r"name='([^']*)' and password='([^']*)'((?: or '([^']*)'='([^']*)')*)")


def build_query(name: str, password: str) -> str:
    return f"//user[name='{name}' and password='{password}']"


def run_query(query: str):
    """`name='..' and password='..'` 뒤에 `or 'a'='b'`가 붙은 모양만 계산한다. 찾은 이름 목록."""
    found = QUERY_RE.fullmatch(query[len("//user["):-1])
    if not found:
        return []
    name, password, tail = found.group(1), found.group(2), found.group(3)
    # XPath에서 and가 or보다 먼저 묶인다
    always = any(a == b for a, b in re.findall(r"or '([^']*)'='([^']*)'", tail))
    return [u["name"] for u in USERS if always or (u["name"] == name and u["password"] == password)]


def login_unsafe(name: str, password: str) -> str:
    """일부러 취약하게: 입력값을 검색식 글자에 그대로 이어 붙인다."""
    users = run_query(build_query(name, password))
    return f"{users[-1]}(으)로 로그인했습니다." if users else DENIED


def login_safe(name: str, password: str) -> str:
    """안전하게: 검색식에 넣지 않고, 값으로만 비교한다."""
    for user in USERS:
        if user["name"] == name and user["password"] == password:
            return f"{name}(으)로 로그인했습니다."
    return DENIED


# ---- postMessage ----

PAY_ORIGIN = "https://pay.example"
IGNORED = "메시지를 무시했습니다."
PAID = "결제 완료로 표시했습니다."


def receive_unsafe(origin: str, data: str) -> str:
    """일부러 취약하게: 보낸 곳의 주소에 pay.example 글자가 있으면 믿는다."""
    if "pay.example" not in origin or data != "paid":
        return IGNORED
    return PAID


def receive_safe(origin: str, data: str) -> str:
    """안전하게: 보낸 곳이 결제 사이트와 정확히 같아야 한다."""
    if origin != PAY_ORIGIN or data != "paid":
        return IGNORED
    return PAID


def register(app, query, missions):
    def xpath(safe):
        name = request.args.get("name", "")[:60]
        password = request.args.get("password", "")[:60]
        result = None
        if name or password:
            result = (login_safe if safe else login_unsafe)(name, password)
            if not safe and result != DENIED and login_safe(name, password) == DENIED:
                missions.solve("xpath")
        return render_template("xpath.html", safe=safe, name=name, password=password, result=result,
                               built=build_query(name, password), lesson=lessons.XPATH)

    def postmessage(safe):
        origin = request.args.get("origin", "").strip()[:100]
        result = None
        if origin:
            result = (receive_safe if safe else receive_unsafe)(origin, "paid")
            if not safe and result == PAID and origin.startswith(("http://", "https://")) \
                    and origin.rstrip("/").lower() not in (PAY_ORIGIN, PAY_ORIGIN + ":443"):
                missions.solve("postmessage")
        return render_template("postmessage.html", safe=safe, origin=origin, result=result,
                               lesson=lessons.POSTMESSAGE)

    for key, view in (("xpath", xpath), ("postmessage", postmessage)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
