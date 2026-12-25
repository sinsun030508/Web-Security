"""추가 실습 20차: 로그아웃 후에도 살아 있는 세션, Referer로 새는 재설정 토큰.

세션과 바깥 서버는 흉내다. 바깥으로 아무것도 보내지 않는다.
"""

import re
from urllib.parse import urlsplit

from flask import render_template, request

from lab import lessons

# ---- 로그아웃 후 세션 ----

OLD_COOKIE = "k9f3-demo-session"  # alice가 로그아웃하기 전에 복사해 둔 쿠키
EXPIRED = "로그인이 필요합니다."
ACCOUNT = "alice의 계정 화면입니다."


def visit_after_logout_unsafe(cookie: str) -> str:
    """일부러 취약하게: 로그아웃이 브라우저의 쿠키만 지우고 서버 목록은 그대로 둔다."""
    sessions = {OLD_COOKIE: "alice"}
    return ACCOUNT if cookie in sessions else EXPIRED


def visit_after_logout_safe(cookie: str) -> str:
    """안전하게: 로그아웃할 때 서버에서도 세션을 지운다."""
    sessions = {OLD_COOKIE: "alice"}
    sessions.pop(OLD_COOKIE)  # 로그아웃
    return ACCOUNT if cookie in sessions else EXPIRED


# ---- Referer 유출 ----

SITE_HOST = "shop.example"
RESET_URL = "https://shop.example/reset?token=R7-demo-token"
NOT_URL = "https://evil.example/a.png 같은 영문 주소를 적으세요."
SAME_SITE = "같은 사이트의 이미지라 바깥으로 나가지 않습니다."
HOST_RE = re.compile(r"[a-z0-9.-]+")


def https_host(address: str):
    """https 주소의 호스트. 주소 모양이 아니면 None."""
    try:
        parts = urlsplit(address)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return None
    if parts.scheme != "https" or not HOST_RE.fullmatch(host):
        return None
    return host


def outside_host(address: str):
    """쇼핑몰 바깥의 https 주소면 호스트를, 아니면 None."""
    host = https_host(address)
    return None if host == SITE_HOST else host


def referer_unsafe() -> str:
    """일부러 취약하게: Referrer-Policy를 unsafe-url로 풀어 전체 주소를 보낸다."""
    return RESET_URL


def referer_safe() -> str:
    """안전하게: Referrer-Policy: no-referrer — 아무것도 보내지 않는다."""
    return ""


def what_server_got(address: str, referer: str) -> str:
    host = outside_host(address)
    if host is None:
        return SAME_SITE if https_host(address) == SITE_HOST else NOT_URL
    return f"{host} 서버 기록: Referer: {referer or '(없음)'}"


def cookie_value(text: str) -> str:
    """`session=값`처럼 통째로 붙여 넣어도 값만 읽는다."""
    return text.strip().removeprefix("session=")[:60]


def register(app, query, missions):
    def oldcookie(safe):
        cookie = cookie_value(request.args.get("session", ""))
        result = None
        if cookie:
            result = (visit_after_logout_safe if safe else visit_after_logout_unsafe)(cookie)
            if not safe and result == ACCOUNT:
                missions.solve("oldcookie")
        return render_template("oldcookie.html", safe=safe, cookie=cookie, result=result,
                               old=OLD_COOKIE, lesson=lessons.OLDCOOKIE)

    def refleak(safe):
        image = request.args.get("image", "").strip()[:200]
        result = None
        if image:
            result = what_server_got(image, referer_safe() if safe else referer_unsafe())
            if not safe and outside_host(image):
                missions.solve("refleak")
        return render_template("refleak.html", safe=safe, image=image, result=result,
                               page=RESET_URL, lesson=lessons.REFLEAK)

    for key, view in (("oldcookie", oldcookie), ("refleak", refleak)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
