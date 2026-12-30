"""2단계 인증의 열쇠나 로그인 표를 바깥의 QR 그림 서비스에 보내는 곳을 찾는다.

`otpauth://…?secret=…`을 그림 주소에 붙이면, 그 열쇠가 남의 서버 기록과 브라우저 방문 기록에 남는다.
"""

import re

LANGS = {"js", "python", "php", "ruby", "java", "go", "kotlin", "cs"}
SERVICE = re.compile(r"(?:chart\.(?:googleapis|apis\.google)\.com/chart|api\.qrserver\.com/v1|quickchart\.io/(?:qr|chart)|image-charts\.com/chart|qrickit\.com/api|qrcode\.tec-it\.com/API|qr-code-generator\.com|zxing\.org/w/chart|chart\.google\.com/chart)", re.I)
KEY = re.compile(r"otpauth(?::|%3A)", re.I)
NEAR = re.compile(r"\b\w{0,30}(?:otp|totp|two_?factor|2fa|mfa|secret|login_?token|session_?id)\w{0,30}\b", re.I)
NOTE = re.compile(r"\s{0,60}(?://|#(?!\[)|\*|/\*)")


def add_services(text, out):
    if not (found := list(SERVICE.finditer(text))[:50]):
        return
    rows, whole = text.split("\n"), bool(KEY.search(text))
    for m in found:
        no = text.count("\n", 0, m.start()) + 1
        near = " ".join(r[:500] for r in rows[max(0, no - 3):no + 3])
        if not NOTE.match(rows[no - 1]) and (whole or NEAR.search(near)):
            out.add("qrservice", no, "중간")
