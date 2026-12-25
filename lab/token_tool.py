"""쿠키와 토큰 풀어 보기: JWT와 Flask 세션의 속을 보여 주고 약한 곳을 알려 준다.

붙여 넣은 값은 이 서버 안에서만 계산하고 저장하지 않는다. 주소에 남지 않게 POST로만 받는다.
"""

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
import zlib
from dataclasses import dataclass, field

from flask import render_template, request

from lab.deep import TOPICS
from lab.pcap_base import SESSION_COOKIE

MAX_INPUT, MAX_COOKIES, MAX_UNPACK = 20_000, 30, 100_000
# 예제 코드나 설명서에 나와서 그대로 쓰이곤 하는 서명 키
COMMON_KEYS = ["secret", "password", "123456", "12345678", "changeme", "change-me", "key", "test", "admin", "jwt",
               "jwt_secret", "jwtsecret", "secretkey", "secret_key", "secret-key", "mysecret", "supersecret", "dev",
               "your-256-bit-secret", "your_jwt_secret", "your-secret-key", "qwerty", "default", "s3cr3t", ""]
HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
PRIVATE_CLAIM = re.compile(r"pass|pwd|secret|ssn|주민|card|phone|birth", re.I)
WHEN = {"exp": "끝나는 때", "iat": "만든 때", "nbf": "쓸 수 있는 때"}


@dataclass
class Token:
    name: str
    kind: str
    parts: list[tuple[str, str]] = field(default_factory=list)  # (이름, 풀어 쓴 내용)
    issues: list[tuple[str, str, str, str]] = field(default_factory=list)  # (심각도, 문제, 막는 법, 심화 편)


def unbase64(text):
    if not re.fullmatch(r"[\w-]*", text, re.A):
        raise ValueError
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def pretty(value):
    return json.dumps(value, ensure_ascii=False, indent=2)[:5000]


def when(seconds):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(seconds)))
    except (ValueError, OverflowError, OSError, TypeError):
        return "알 수 없음"


def read_jwt(name, text, now=None):
    pieces = text.split(".")
    if len(pieces) != 3 or not pieces[0].startswith("eyJ"):
        return None
    try:
        head, body = json.loads(unbase64(pieces[0])), json.loads(unbase64(pieces[1]))
    except (ValueError, binascii.Error, RecursionError):
        return None
    if not isinstance(head, dict) or not isinstance(body, dict):
        return None
    now = time.time() if now is None else now
    token = Token(name, "JWT", [("머리말", pretty(head)), ("내용", pretty(body))])
    times = [f"{label}: {when(body[key])}" + (" (이미 지남)" if key == "exp" and body[key] < now else "")
             for key, label in WHEN.items() if type(body.get(key)) in (int, float)]
    if times:
        token.parts.append(("시각", "\n".join(times)))
    method = str(head.get("alg", ""))
    if method.lower() == "none" or not pieces[2]:
        token.issues.append(("높음", "서명이 없습니다. 서버가 받아 준다면 내용을 마음대로 바꿀 수 있습니다.",
                             "서버에서 허용할 서명 방식을 하나로 정해 검증합니다.", "jwt"))
    elif method in HASHES:
        signed = ".".join(pieces[:2]).encode()
        try:
            given = unbase64(pieces[2])
        except (ValueError, binascii.Error):
            given = b""
        weak = next((k for k in COMMON_KEYS
                     if hmac.compare_digest(hmac.new(k.encode(), signed, HASHES[method]).digest(), given)), None)
        if weak is not None:
            token.issues.append(("높음", f"서명 키가 흔한 값(`{weak or '빈 값'}`)입니다. 누구나 관리자 토큰을 만들 수 있습니다.",
                                 "`secrets.token_hex(32)`로 만든 긴 난수를 키로 쓰고, 이미 나간 토큰은 모두 무효로 만듭니다.", "jwt"))
    if "exp" not in body:
        token.issues.append(("중간", "끝나는 때(`exp`)가 없어, 한 번 새어 나가면 계속 쓸 수 있습니다.",
                             "짧은 `exp`를 넣고 새 토큰으로 바꿔 줍니다.", "jwt"))
    elif type(body["exp"]) in (int, float) and body["exp"] - now > 30 * 86400:
        token.issues.append(("낮음", "30일이 넘게 쓸 수 있는 토큰입니다.", "짧게 줄이고, 필요하면 갱신용 토큰을 따로 둡니다.", "jwt"))
    if any(PRIVATE_CLAIM.search(key) for key in body):
        token.issues.append(("중간", "비밀번호나 개인정보로 보이는 항목이 있습니다. JWT는 암호화가 아니라 누구나 읽을 수 있습니다.",
                             "토큰에는 사용자 번호처럼 공개돼도 되는 값만 넣습니다.", "jwt"))
    if re.search(r"[./\\'\"; ]", str(head.get("kid", ""))) or "jku" in head or "x5u" in head:
        token.issues.append(("중간", "머리말이 서명 키를 고르는 값(`kid`, `jku`, `x5u`)을 담고 있습니다.",
                             "서버는 미리 정한 키 목록에서만 고르고, 주소나 파일 경로로 쓰지 않습니다.", "jwt"))
    return token


def read_flask(name, text):
    """Flask의 세션 쿠키: 내용.시각.서명, 압축했으면 앞에 점이 붙는다."""
    packed = text.startswith(".")
    pieces = text.lstrip(".").split(".")
    if len(pieces) != 3 or len(pieces[2]) not in (27, 43):
        return None
    try:
        data = unbase64(pieces[0])
        if packed:
            data = zlib.decompressobj().decompress(data, MAX_UNPACK)
        body, made = json.loads(data), int.from_bytes(unbase64(pieces[1]), "big")
    except (ValueError, binascii.Error, zlib.error, RecursionError):
        return None
    token = Token(name, "Flask 세션", [("내용", pretty(body)), ("시각", f"만든 때: {when(made)}")])
    token.issues.append(("낮음", "서명만 되어 있고 암호화되지 않아, 쿠키를 가진 사람은 내용을 읽을 수 있습니다. "
                         "바꾸면 서명이 틀려 거부됩니다.", "비밀 값은 세션에 넣지 말고, `SECRET_KEY`는 긴 난수로 정합니다.", "token"))
    return token


def read_plain(name, text):
    token = Token(name, "일반 값")
    try:
        value = json.loads(base64.b64decode(text + "=" * (-len(text) % 4), validate=True))
        if isinstance(value, (dict, list)):
            token.kind = "Base64로 적은 JSON"
            token.parts.append(("내용", pretty(value)))
            token.issues.append(("높음", "서명이 없어, 풀어서 고친 뒤 다시 Base64로 적으면 그대로 받아들여질 수 있습니다.",
                                 "사용자 정보는 서버에 두고, 쿠키에는 추측할 수 없는 난수만 넣습니다.", "token"))
            return token
    except (ValueError, binascii.Error, RecursionError):
        pass
    if re.search(r"role|admin|level|grade|is_", name, re.I):
        token.issues.append(("높음", "권한을 쿠키에 그대로 적었습니다. 사용자가 개발자 도구로 바꿀 수 있습니다.",
                             "권한은 서버가 가진 정보로 확인합니다.", "access"))
    elif SESSION_COOKIE.search(name) and (text.isdecimal() or len(text) < 16):
        token.issues.append(("높음", "로그인 값이 짧거나 숫자뿐이라 남의 값을 추측할 수 있습니다.",
                             "`secrets.token_urlsafe(32)`처럼 긴 난수를 씁니다.", "token"))
    elif re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}", text, re.I):
        token.parts.append(("모양", "MD5나 SHA-1과 길이가 같은 16진수입니다. 아이디나 시각을 해시한 값이라면 추측할 수 있습니다."))
    return token


def read_tokens(text: str) -> list[Token]:
    text = re.sub(r"^\s*(cookie|set-cookie|authorization)\s*:\s*", "", text.strip()[:MAX_INPUT], flags=re.I)
    text = re.sub(r"^bearer\s+", "", text, flags=re.I)
    pairs = []
    for part in re.split(r"[;\n]", text):
        name, equal, value = part.strip().partition("=")
        if equal and re.fullmatch(r"[\w.\-]{1,80}", name) and value.strip("="):
            if name.lower() not in ("path", "domain", "expires", "max-age", "samesite", "priority"):
                pairs.append((name, value.strip().strip('"')))
        elif len(part.strip()) > 8:
            pairs.append(("붙여 넣은 값", part.strip()))
    return [read_jwt(n, v) or read_flask(n, v) or read_plain(n, v) for n, v in pairs[:MAX_COOKIES]]


def register(app):
    @app.route("/tools/token", methods=["GET", "POST"])
    def token_tool():
        text = request.form.get("text", "")
        return render_template("token_tool.html", tokens=read_tokens(text) if text else [], topics=TOPICS,
                               tried=request.method == "POST")
