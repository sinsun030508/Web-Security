"""페이로드 도구: 입력한 문자열을 여러 형태로 바꿔 보여 준다.

필터 우회·XSS 실습에서 `<script>` 같은 값이 `%3Cscript%3E`나 `&lt;script&gt;`로
어떻게 바뀌는지 눈으로 보려고 만든 교육용 변환기다. 순수한 인코딩/해시 계산만 하므로
네트워크나 파일, 셸에 손대지 않는다.
"""

import base64
import hashlib
import html
import re
import urllib.parse

from flask import render_template, request


def transform(text: str) -> list[tuple[str, str]]:
    """입력 문자열의 여러 표현을 (이름, 결과) 목록으로 돌려준다."""
    rows: list[tuple[str, str]] = []
    raw = text.encode("utf-8")

    rows.append(("URL 인코딩", urllib.parse.quote(text, safe="")))
    try:
        rows.append(("URL 디코딩", urllib.parse.unquote(text)))
    except Exception:
        rows.append(("URL 디코딩", "(디코딩 실패)"))
    # 폼으로 보낸 값은 공백이 +로 바뀌므로, +도 공백으로 되돌려 준다(패킷에서 본 값 해석용).
    try:
        rows.append(("폼 디코딩(+는 공백)", urllib.parse.unquote_plus(text)))
    except Exception:
        rows.append(("폼 디코딩(+는 공백)", "(디코딩 실패)"))

    rows.append(("Base64 인코딩", base64.b64encode(raw).decode("ascii")))
    try:
        # 글자가 맞지 않으면 디코딩이 깨질 수 있으니 엄격하게 검사한다.
        decoded = base64.b64decode(text, validate=True).decode("utf-8")
        rows.append(("Base64 디코딩", decoded))
    except Exception:
        rows.append(("Base64 디코딩", "(올바른 Base64가 아님)"))
    # JWT 토큰 조각은 끝의 =를 뺀 Base64URL이라 따로 디코딩해 준다.
    # urlsafe_b64decode는 허용되지 않는 글자를 조용히 버리므로, 먼저 글자를 검사한다.
    if re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", text):
        try:
            padded = text + "=" * (-len(text) % 4)
            rows.append(("Base64URL 디코딩(JWT)", base64.urlsafe_b64decode(padded).decode("utf-8")))
        except Exception:
            rows.append(("Base64URL 디코딩(JWT)", "(올바른 Base64URL이 아님)"))
    else:
        rows.append(("Base64URL 디코딩(JWT)", "(올바른 Base64URL이 아님)"))

    rows.append(("HTML 엔티티 인코딩", html.escape(text, quote=True)))
    rows.append(("HTML 엔티티 디코딩", html.unescape(text)))

    rows.append(("16진수(hex)", raw.hex(" ")))
    try:
        rows.append(("16진수(hex) 디코딩", bytes.fromhex(re.sub(r"\\x|0x|[\s:]", "", text)).decode("utf-8")))
    except ValueError:
        rows.append(("16진수(hex) 디코딩", "(올바른 16진수가 아님)"))
    for name in ("md5", "sha1", "sha256"):
        rows.append((f"해시 {name}", hashlib.new(name, raw).hexdigest()))
    return rows


def register(app):
    @app.get("/tools")
    def tools():
        text = request.args.get("text", "")
        rows = transform(text) if text else []
        return render_template("tools.html", text=text, rows=rows)
