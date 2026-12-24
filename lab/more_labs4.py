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


# 내 쇼핑몰 화면만 API 응답을 읽어야 한다.
CORS_ALLOWED = {"https://shop.example"}
CORS_SECRET = '{"user": "alice", "email": "alice@shop.example", "api_key": "practice-only"}'


def reflect_cors(origin: str) -> dict:
    """일부러 취약하게: 요청한 Origin을 그대로 허용하고 쿠키까지 허락한다."""
    headers = {}
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
    return headers


def allowlist_cors(origin: str) -> dict:
    """안전하게: 정확히 일치하는 허용 목록의 Origin에만 허용 헤더를 준다."""
    headers = {}
    if origin in CORS_ALLOWED:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
    return headers


def is_origin(value: str) -> bool:
    """브라우저가 보내는 Origin 모양(http/https 주소 또는 null)인지 확인한다."""
    return value == "null" or re.fullmatch(r"https?://[^\s/*]+", value) is not None


def browser_allows_read(origin: str, headers: dict) -> bool:
    """브라우저 규칙 흉내: 허용 헤더의 Origin이 요청한 곳과 같아야 응답을 읽을 수 있다."""
    return is_origin(origin) and headers.get("Access-Control-Allow-Origin") == origin


# 연습용 문서 DB(실제 MongoDB는 쓰지 않고 조건 비교만 흉내 낸다).
NOSQL_USERS = [{"id": "admin", "pw": "S3cure-practice"}, {"id": "bob", "pw": "sunshine"}]
NOSQL_EXAMPLE = '{"id": "admin", "pw": {"$ne": ""}}'


NOSQL_OPS = ("$ne", "$gt")
NOSQL_UNSUPPORTED = "이 연습장은 $ne와 $gt 연산자만 지원합니다."


def has_unsupported_operator(data: dict) -> bool:
    return any(isinstance(v, dict) and any(op not in NOSQL_OPS for op in v) for v in data.values())


def nosql_match(value, condition) -> bool:
    """값이 조건에 맞는지 본다. 조건이 객체면 $ne, $gt 연산자로 해석한다."""
    if isinstance(condition, dict):
        # $ne는 타입이 달라도 '같지 않음'(실제 MongoDB처럼), $gt는 글자끼리만 비교한다.
        if not condition or any(op not in NOSQL_OPS or (op == "$gt" and not isinstance(arg, str))
                                for op, arg in condition.items()):
            return False
        return all(value != arg if op == "$ne" else value > arg for op, arg in condition.items())
    return value == condition


def parse_login(body: str):
    """JSON 객체가 아니면 None."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def nosql_login_unsafe(data: dict):
    """일부러 취약하게: 입력의 타입을 확인하지 않고 그대로 검색 조건으로 쓴다."""
    for user in NOSQL_USERS:
        if nosql_match(user["id"], data.get("id")) and nosql_match(user["pw"], data.get("pw")):
            return user["id"]
    return None


def nosql_login_safe(data: dict):
    """안전하게: 아이디와 비밀번호가 문자열일 때만 비교한다."""
    if not isinstance(data.get("id"), str) or not isinstance(data.get("pw"), str):
        return None
    return nosql_login_unsafe(data)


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

    # ---- CORS 설정 실수 (헤더는 화면에 보여 주기만 하고 실제로 보내지 않는다) ----

    def cors_lab(safe):
        origin = request.args.get("origin", "")[:200].strip()
        headers = readable = invalid = None
        if origin and not is_origin(origin):
            invalid = True
        elif origin:
            headers = allowlist_cors(origin) if safe else reflect_cors(origin)
            readable = browser_allows_read(origin, headers)
            if (not safe and readable and origin not in CORS_ALLOWED
                    and origin.startswith(("https://", "http://"))):
                missions.solve("cors")
        return render_template("cors.html", safe=safe, origin=origin, headers=headers,
                               readable=readable, invalid=invalid, secret=CORS_SECRET, lesson=lessons.CORS)

    app.add_url_rule("/vulnerable/cors", "vulnerable_cors", lambda: cors_lab(False))
    app.add_url_rule("/safe/cors", "safe_cors", lambda: cors_lab(True))

    # ---- NoSQL 인젝션 ----

    def nosql_lab(safe):
        body = request.form.get("body", "")[:500]
        result = None
        if body and request.method == "POST":
            data = parse_login(body)
            if data is None:
                result = "JSON 객체 형식이 아닙니다."
            elif not safe and has_unsupported_operator(data):
                result = NOSQL_UNSUPPORTED
            else:
                user = (nosql_login_safe if safe else nosql_login_unsafe)(data)
                result = f"로그인 성공: {user}" if user else "로그인 실패"
                # 비밀번호를 몰라도(연산자로) admin이 되면 해결
                if not safe and user == "admin" and isinstance(data.get("pw"), dict):
                    missions.solve("nosql")
        return render_template("nosql.html", safe=safe, body=body, result=result,
                               lesson=lessons.NOSQL)

    app.add_url_rule("/vulnerable/nosql", "vulnerable_nosql", lambda: nosql_lab(False),
                     methods=["GET", "POST"])
    app.add_url_rule("/safe/nosql", "safe_nosql", lambda: nosql_lab(True), methods=["GET", "POST"])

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
