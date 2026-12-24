"""추가 실습 4차: JWT 검증 누락, XXE(XML 외부 개체).

둘 다 안전하게 흉내만 낸다. XXE는 실제 XML 파서를 쓰지 않고, 외부 주소도 가상 파일로만 돌려준다.
(실제 파일을 읽거나 네트워크에 나가지 않는다.)
"""

import base64
import hashlib
import hmac
import json
import re

from flask import render_template, request
from markupsafe import escape

from lab import lessons

JWT_SECRET = b"practice-secret-key"
# XXE 실습용 가상 파일. 실제 디스크를 읽지 않는다.
EXAMPLE_XML = (
    '<!DOCTYPE contact [<!ENTITY xxe SYSTEM "file:///app/secret/config.txt">]>\n'
    '<contact><name>&xxe;</name></contact>'
)
XXE_FILES = {
    "file:///app/secret/config.txt": "DB_PASSWORD=practice-only (연습용 가짜 값)",
    "file:///etc/passwd": "root:x:0:0:root:/root:/bin/bash (연습용 가짜 값)",
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def make_token(payload: dict, signature: str | None = None) -> str:
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64url(json.dumps(payload).encode())
    if signature is None:
        signature = b64url(hmac.new(JWT_SECRET, f"{header}.{body}".encode(), hashlib.sha256).digest())
    return f"{header}.{body}.{signature}"


def read_payload(token: str) -> dict:
    header, body, _sig = token.split(".")
    return json.loads(b64url_decode(body))


def valid_signature(token: str) -> bool:
    header, body, sig = token.split(".")
    expected = b64url(hmac.new(JWT_SECRET, f"{header}.{body}".encode(), hashlib.sha256).digest())
    return hmac.compare_digest(sig, expected)


# 태그를 안 닫은 아주 긴 입력은 검색이 오래 걸리므로 길이를 제한한다.
XML_MAX_LEN = 2000


def resolve_xxe(xml: str) -> str:
    """일부러 취약하게: <!ENTITY x SYSTEM "URI"> 를 가상 파일로 바꿔 넣는다."""
    xml = xml[:XML_MAX_LEN]
    entity = re.search(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+["\']([^"\']+)["\']', xml)
    if entity:
        name, uri = entity.group(1), entity.group(2)
        xml = xml.replace(f"&{name};", XXE_FILES.get(uri, "(알 수 없는 주소)"))
    name_tag = re.search(r"<name>(.*?)</name>", xml, re.S)
    return name_tag.group(1).strip() if name_tag else ""


def read_name_safely(xml: str) -> str:
    """안전하게: 외부 개체를 전혀 해석하지 않고 <name>만 글자로 읽는다."""
    xml = xml[:XML_MAX_LEN]
    name_tag = re.search(r"<name>(.*?)</name>", xml, re.S)
    return name_tag.group(1).strip() if name_tag else ""


def register(app, query, missions):
    # ---- JWT 검증 누락 ----

    def jwt_lab(safe):
        token = request.args.get("token") or make_token({"user": "alice", "role": "user"})
        role = note = None
        try:
            if safe and not valid_signature(token):
                note = "토큰 서명이 올바르지 않습니다. 거부합니다."
                role = "anonymous"
            else:
                payload = read_payload(token)
                role = payload.get("role", "user") if isinstance(payload, dict) else "user"
                if not safe and role == "admin" and not valid_signature(token):
                    missions.solve("jwt")
        except Exception:  # 잘못된 토큰(형식·인코딩 오류 등)에 500 대신 거부로 처리
            note = "토큰 형식이 올바르지 않습니다."
            role = "anonymous"
        forged = make_token({"user": "alice", "role": request.args.get("forge_role", "admin")},
                            signature="forged")
        return render_template("jwt.html", safe=safe, token=token, role=role, note=note,
                               forged=forged, lesson=lessons.JWT)

    app.add_url_rule("/vulnerable/jwt", "vulnerable_jwt", lambda: jwt_lab(False))
    app.add_url_rule("/safe/jwt", "safe_jwt", lambda: jwt_lab(True))

    # ---- XXE ----

    def xxe_lab(safe):
        xml = request.form.get("xml", "")
        if not xml and request.args.get("example"):
            xml = EXAMPLE_XML
        name = None
        if xml and request.method == "POST":
            if safe:
                name = read_name_safely(xml)
            else:
                name = resolve_xxe(xml)
                if "practice-only" in name or "root:" in name:
                    missions.solve("xxe")
        return render_template("xxe.html", safe=safe, xml=xml, name=name, lesson=lessons.XXE)

    app.add_url_rule("/vulnerable/xxe", "vulnerable_xxe", lambda: xxe_lab(False),
                     methods=["GET", "POST"])
    app.add_url_rule("/safe/xxe", "safe_xxe", lambda: xxe_lab(True), methods=["GET", "POST"])
