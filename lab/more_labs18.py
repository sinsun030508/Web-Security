"""추가 실습 18차: JWT 약한 비밀키, 유니코드 정규화 우회, 메일 헤더 주입, 웹소켓 가로채기.

메일 발송과 웹소켓 연결은 흉내다. 바깥으로 아무것도 보내지 않는다.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import unicodedata
from urllib.parse import unquote, urlsplit

from flask import render_template, request

from lab import lessons

# ---- JWT 약한 비밀키 ----

WEAK_KEY = "changeme"
STRONG_KEY = secrets.token_hex(32)
WORDS = ("password", "qwerty", "sunshine", "letmein", "changeme")
REJECTED = "서명이 맞지 않아 거절했습니다."


def _part(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign_token(role: str, key: str) -> str:
    head = _part(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _part(json.dumps({"user": "alice", "role": role}).encode())
    mac = hmac.new(key.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_part(mac)}"


def check_token(role: str, token: str, server_key: str) -> str:
    """서버가 토큰의 서명을 자기 비밀키로 확인한다."""
    if not hmac.compare_digest(token.encode(), sign_token(role, server_key).encode()):
        return REJECTED
    return f"{role} 권한으로 받아들였습니다."


# ---- 유니코드 정규화 ----

RESERVED = "admin"
TAKEN = "사용할 수 없는 이름입니다."


def signup_unsafe(name: str) -> str:
    """일부러 취약하게: 검사한 뒤에 이름을 정규화한다."""
    if name.lower() == RESERVED:
        return TAKEN
    stored = unicodedata.normalize("NFKC", name).lower()
    return f"{stored} 계정으로 저장했습니다."


def signup_safe(name: str) -> str:
    """안전하게: 먼저 정규화하고, 그 값으로 검사하고 저장한다."""
    stored = unicodedata.normalize("NFKC", name).casefold()
    if stored == RESERVED:
        return TAKEN
    return f"{stored} 계정으로 저장했습니다."


# ---- 메일 헤더 주입 ----

SUPPORT = "help@shop.example"


def decode_input(text: str) -> str:
    """입력칸에 적은 %0d%0a 나 \\r\\n 을 실제 줄바꿈으로 바꾼다."""
    return unquote(text).replace("\\r", "\r").replace("\\n", "\n")


def build_mail_unsafe(subject: str) -> str:
    """일부러 취약하게: 제목을 헤더에 그대로 붙인다."""
    return f"To: {SUPPORT}\nSubject: {subject}"


def build_mail_safe(subject: str):
    """안전하게: 줄바꿈이 든 제목은 받지 않는다. 거절하면 None."""
    if "\r" in subject or "\n" in subject:
        return None
    return f"To: {SUPPORT}\nSubject: {subject}"


def recipients(mail: str) -> list:
    found = []
    for line in re.split(r"\r\n|\r|\n", mail):  # 메일 헤더는 CR·LF에서만 나뉜다
        name, _, value = line.partition(":")
        if name.strip().lower() in ("to", "cc", "bcc"):
            found += [address.strip() for address in value.split(",") if address.strip()]
    return found


# ---- 웹소켓 가로채기 ----

CHAT_ORIGIN = "https://chat.example"
HISTORY = "alice의 대화 기록: '계좌 비밀번호는 내일 알려 줄게'"
REFUSED = "연결을 거절했습니다."


def open_socket_unsafe(origin: str) -> str:
    """일부러 취약하게: 브라우저가 붙여 보낸 쿠키만 보고 연결한다."""
    return HISTORY


def open_socket_safe(origin: str) -> str:
    """안전하게: 어느 사이트에서 연 연결인지 Origin 헤더를 확인한다."""
    if origin != CHAT_ORIGIN:
        return REFUSED
    return HISTORY


def is_other_site(origin: str) -> bool:
    """호스트가 있고 채팅 사이트와 다른 http(s) 주소인가."""
    try:
        parts = urlsplit(origin)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(host) and host != urlsplit(CHAT_ORIGIN).hostname


def register(app, query, missions):
    def weakjwt(safe):
        key = request.args.get("key", "").strip()[:64]
        role = request.args.get("role", "user")
        role = role if role in ("user", "admin") else "user"
        token = result = None
        if key:
            token = sign_token(role, key)
            result = check_token(role, token, STRONG_KEY if safe else WEAK_KEY)
            if not safe and role == "admin" and result != REJECTED:
                missions.solve("weakjwt")
        return render_template("weakjwt.html", safe=safe, key=key, role=role, token=token,
                               result=result, words=WORDS, lesson=lessons.WEAKJWT,
                               mine=sign_token("user", STRONG_KEY if safe else WEAK_KEY))

    def unicodename(safe):
        name = request.args.get("name", "").strip()[:30]
        result = None
        if name:
            result = (signup_safe if safe else signup_unsafe)(name)
            if not safe and result == f"{RESERVED} 계정으로 저장했습니다.":
                missions.solve("unicodename")
        return render_template("unicodename.html", safe=safe, name=name, result=result,
                               lesson=lessons.UNICODENAME)

    def mailheader(safe):
        typed = request.args.get("subject", "").strip()[:200]
        mail, to = None, []
        if typed:
            mail = (build_mail_safe if safe else build_mail_unsafe)(decode_input(typed))
            to = recipients(mail) if mail else []
            if not safe and any(address != SUPPORT and "@" in address for address in to):
                missions.solve("mailheader")
        return render_template("mailheader.html", safe=safe, subject=typed, mail=mail, to=to,
                               lesson=lessons.MAILHEADER)

    def cswsh(safe):
        origin = request.args.get("origin", "").strip()[:100]
        result = None
        if origin:
            result = (open_socket_safe if safe else open_socket_unsafe)(origin)
            if not safe and is_other_site(origin):
                missions.solve("cswsh")
        return render_template("cswsh.html", safe=safe, origin=origin, result=result,
                               lesson=lessons.CSWSH)

    for key, view in (("weakjwt", weakjwt), ("unicodename", unicodename),
                      ("mailheader", mailheader), ("cswsh", cswsh)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
