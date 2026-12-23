"""취약점 점검 기능.

실습 사이트(127.0.0.1) 안의 페이지만 점검한다. 교육용이므로 입력값을 넣어 보고
돌아온 화면으로 간단히 판단한다. 권한 없는 외부 사이트는 점검하지 않는다.
"""

import urllib.error
import urllib.parse
import urllib.request

from flask import render_template, request

from lab.missions import SCANNER_USER_AGENT

# 점검을 허용하는 곳: 내 컴퓨터뿐이다.
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
TIMEOUT = 4


def fetch(url, params):
    query = urllib.parse.urlencode(params)
    full = f"{url}?{query}" if query else url
    req = urllib.request.Request(full, headers={"User-Agent": SCANNER_USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 (127.0.0.1만 허용)
        return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")


def check_allowed(url):
    """점검해도 되는 주소인지 확인한다."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return "http 또는 https 주소만 넣을 수 있습니다."
    if parsed.hostname not in ALLOWED_HOSTS:
        return "이 점검 기능은 내 컴퓨터(127.0.0.1)의 실습 사이트만 검사합니다."
    return None


def scan(url):
    """한 페이지에 몇 가지 검사를 하고, 발견한 문제 목록을 돌려준다."""
    findings = []
    base = fetch(url, {})
    status, headers, body = base

    # 1) 반사형 XSS: 넣은 태그가 그대로 돌아오는가
    marker = "<xss-77>"
    _, _, xss_body = fetch(url, {"q": marker, "text": marker, "name": marker})
    if marker in xss_body:
        findings.append((
            "높음", "반사형 XSS 가능",
            "입력한 HTML 태그가 이스케이프되지 않고 화면에 그대로 나옵니다.",
            "값을 출력할 때 이스케이프하고, 템플릿의 자동 이스케이프를 끄지 마세요(`|safe` 주의).",
        ))

    # 2) SQL 인젝션: 따옴표 하나로 DB 오류가 나는가
    _, _, err_body = fetch(url, {"q": "'", "name": "'", "id": "'"})
    if "오류" in err_body and ("syntax" in err_body.lower() or "sql" in err_body.lower()
                               or "unrecognized" in err_body.lower()):
        findings.append((
            "높음", "SQL 인젝션 가능",
            "작은따옴표를 넣으면 DB 오류가 나는 것으로 보아, 입력값이 SQL에 그대로 들어갑니다.",
            "입력값은 `?` 자리표시자로 전달하고, DB 오류 내용을 사용자에게 보여주지 마세요.",
        ))

    # 3) 보안 헤더가 있는가
    header_checks = [
        ("Content-Security-Policy", "스크립트 실행 범위를 제한해 XSS 피해를 줄입니다."),
        ("X-Content-Type-Options", "브라우저가 파일 종류를 멋대로 바꿔 해석하지 못하게 합니다."),
    ]
    for name, why in header_checks:
        if name not in headers:
            findings.append(("낮음", f"{name} 헤더 없음", f"{name} 응답 헤더가 없습니다.", f"{why} 이 헤더를 추가하세요."))

    # 4) 쿠키에 보호 속성이 있는가
    set_cookie = headers.get("Set-Cookie", "")
    if set_cookie and "httponly" not in set_cookie.lower():
        findings.append((
            "중간", "쿠키에 HttpOnly 없음",
            "서버가 준 쿠키에 HttpOnly 속성이 없어, XSS로 자바스크립트가 쿠키를 읽을 수 있습니다.",
            "세션 쿠키에 HttpOnly와 (HTTPS라면) Secure 속성을 설정하세요.",
        ))

    return status, findings


def register(app):
    @app.get("/scan")
    def scanner():
        url = request.args.get("url", "").strip()
        error = status = None
        findings = []
        if url:
            error = check_allowed(url)
            if not error:
                try:
                    status, findings = scan(url)
                except (urllib.error.URLError, ValueError, OSError) as exc:
                    error = f"그 주소에 접속할 수 없습니다: {exc}"
        return render_template(
            "scan.html", url=url, error=error, status=status, findings=findings
        )
