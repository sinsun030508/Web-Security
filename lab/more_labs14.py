"""추가 실습 14차: SSRF 차단 목록 우회, HTTP 메서드 재정의.

주소는 계산만 하고 접속하지 않는다. 공지 삭제도 흉내다.
"""

import ipaddress
import re
import socket

from flask import render_template, request

from lab import lessons

BLOCKED_HOSTS = ("127.0.0.1", "localhost")
FAKE_DNS = {"localhost": "127.0.0.1", "example.com": "93.184.216.34"}
HOST_RE = re.compile(r"[0-9A-Za-z.-]{1,60}")
DENIED = "막았습니다."
METHODS = ("GET", "POST", "DELETE")


def resolve(host: str):
    """이름이나 여러 표기의 IPv4 주소를 실제 주소로 바꾼다. 모르면 None (바깥 조회는 하지 않는다)."""
    if not HOST_RE.fullmatch(host):
        return None
    name = host.lower()
    if name in FAKE_DNS:
        return FAKE_DNS[name]
    try:
        return socket.inet_ntoa(socket.inet_aton(name))
    except (OSError, UnicodeError):
        return None


def describe_target(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    if address.is_unspecified:
        return f"{ip}: 리눅스에서는 보통 서버 자신으로 연결되어, 관리자 화면을 가져왔습니다(흉내)."
    if address.is_loopback:
        return f"{ip}(서버 자신)의 관리자 화면을 가져왔습니다(흉내)."
    return f"{ip}에 접속합니다(흉내)."


def fetch_unsafe(host: str) -> str:
    """일부러 취약하게: 글자가 차단 목록과 같은지만 본다."""
    if host.lower() in BLOCKED_HOSTS:
        return DENIED
    ip = resolve(host)
    return describe_target(ip) if ip else "알 수 없는 주소입니다."


def fetch_safe(host: str) -> str:
    """안전하게: 실제 주소로 바꾼 뒤, 공개된 주소일 때만 허용한다."""
    ip = resolve(host)
    address = ipaddress.ip_address(ip) if ip else None
    if address is None or not address.is_global or address.is_multicast:
        return DENIED
    return describe_target(ip)


def handle_unsafe(method: str, override: str):
    """일부러 취약하게: 앞에서는 진짜 메서드만 막고, 뒤에서는 `_method` 값을 따른다. (결과, 삭제됨)."""
    if method == "DELETE":
        return "일반 사용자는 삭제할 수 없습니다.", False
    action = override if method == "POST" and override else method  # POST일 때만 바꾼다
    if action == "DELETE":
        return "공지를 삭제했습니다(흉내).", True
    return "공지를 보여 줍니다.", False


def handle_safe(method: str, override: str):
    """안전하게: 실제로 할 동작을 먼저 정하고, 그 동작의 권한을 확인한다."""
    action = override if method == "POST" and override else method
    if action == "DELETE":
        return "일반 사용자는 삭제할 수 없습니다.", False
    return "공지를 보여 줍니다.", False


def register(app, query, missions):
    def ssrfip(safe):
        host = request.args.get("host", "").strip()[:60]
        result = None
        if host:
            result = (fetch_safe if safe else fetch_unsafe)(host)
            if not safe and "서버 자신" in result:  # 0.0.0.0 우회도 포함
                missions.solve("ssrfip")
        return render_template("ssrfip.html", safe=safe, host=host, result=result,
                               lesson=lessons.SSRFIP)

    def method(safe):
        sent = request.args.get("method", "")
        override = request.args.get("_method", "").strip().upper()[:10]
        result = None
        if sent in METHODS:
            result, deleted = (handle_safe if safe else handle_unsafe)(sent, override)
            if deleted:
                missions.solve("method")
        return render_template("method.html", safe=safe, sent=sent, override=override,
                               methods=METHODS, result=result, lesson=lessons.METHOD)

    for key, view in (("ssrfip", ssrfip), ("method", method)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
