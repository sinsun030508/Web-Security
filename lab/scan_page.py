"""취약점 점검 기능.

실습 사이트(127.0.0.1) 안의 페이지만 점검한다. 교육용이므로 입력값을 넣어 보고
돌아온 화면으로 간단히 판단한다. 권한 없는 외부 사이트는 점검하지 않는다.
"""

import urllib.error
import urllib.parse
import urllib.request

from flask import Response, render_template, request

from lab import lessons
from lab.missions import SCANNER_USER_AGENT

# 점검을 허용하는 곳: 내 컴퓨터뿐이다.
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
TIMEOUT = 4
SEVERITY_ORDER = {"높음": 0, "중간": 1, "낮음": 2}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """리다이렉트를 따라가지 않는다(오픈 리다이렉트를 검사하고, 외부 접속을 막기 위해)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(NoRedirect)


def fetch(url, params, follow=False):
    query = urllib.parse.urlencode(params)
    full = f"{url}?{query}" if query else url
    req = urllib.request.Request(full, headers={"User-Agent": SCANNER_USER_AGENT})
    do_open = urllib.request.urlopen if follow else _opener.open
    try:
        with do_open(req, timeout=TIMEOUT) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:  # 4xx/5xx도 결과로 다룬다
        return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")


def check_allowed(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return "http 또는 https 주소만 넣을 수 있습니다."
    if parsed.hostname not in ALLOWED_HOSTS:
        return "이 점검 기능은 내 컴퓨터(127.0.0.1)의 실습 사이트만 검사합니다."
    return None


def _finding(sev, title, problem, fix):
    return {"severity": sev, "title": title, "problem": problem, "fix": fix}


def scan(url):
    """한 페이지에 여러 검사를 하고, 발견한 문제 목록을 돌려준다."""
    findings = []
    status, headers, body = fetch(url, {})  # 리다이렉트는 따라가지 않는다(점검이 127.0.0.1 밖으로 나가지 않게).

    marker = "<xss-77>"
    _, _, xss_body = fetch(url, {"q": marker, "text": marker, "name": marker})
    if marker in xss_body:
        findings.append(_finding(
            "높음", "반사형 XSS 가능",
            "입력한 HTML 태그가 이스케이프되지 않고 화면에 그대로 나옵니다.",
            "값을 출력할 때 이스케이프하고, 템플릿의 자동 이스케이프를 끄지 마세요(`|safe` 주의).",
        ))

    # DB가 실제로 내는 오류 문구. 설명 문단의 "SQL"·"오류" 같은 일반 단어는 쓰지 않는다.
    db_error_signs = ("unrecognized token", "syntax error", "no such column",
                      "unterminated", "sqlite3.", "operationalerror")
    baseline_low = body.lower()
    _, _, err_body = fetch(url, {"q": "'", "name": "'", "id": "'"})
    err_low = err_body.lower()
    # 작은따옴표를 넣은 뒤에만 새로 나타난 DB 오류여야 한다(처음부터 있던 설명 문구는 제외).
    if any(sign in err_low and sign not in baseline_low for sign in db_error_signs):
        findings.append(_finding(
            "높음", "SQL 인젝션 가능",
            "작은따옴표를 넣었을 때만 DB 오류가 새로 나오는 것으로 보아, 입력값이 SQL에 그대로 들어갑니다.",
            "입력값은 `?` 자리표시자로 전달하고, DB 오류 내용을 사용자에게 보여주지 마세요.",
        ))

    missing_checks = [
        ("Content-Security-Policy", "낮음", "스크립트 실행 범위를 제한해 XSS 피해를 줄입니다."),
        ("X-Content-Type-Options", "낮음", "브라우저가 파일 종류를 멋대로 바꿔 해석하지 못하게 합니다."),
        ("X-Frame-Options", "중간", "다른 사이트가 이 페이지를 투명한 창(iframe)에 넣는 클릭재킹을 막습니다."),
        ("Referrer-Policy", "낮음", "다른 사이트로 이동할 때 현재 주소가 새어 나가는 양을 줄입니다."),
        ("Permissions-Policy", "낮음", "카메라·위치 등 브라우저 기능을 페이지가 함부로 쓰지 못하게 제한합니다."),
    ]
    for name, sev, why in missing_checks:
        if name not in headers:
            findings.append(_finding(sev, f"{name} 헤더 없음", f"{name} 응답 헤더가 없습니다.",
                                     f"{why} 이 헤더를 추가하세요."))

    set_cookie = headers.get("Set-Cookie", "")
    if set_cookie and "httponly" not in set_cookie.lower():
        findings.append(_finding(
            "중간", "쿠키에 HttpOnly 없음",
            "서버가 준 쿠키에 HttpOnly 속성이 없어, XSS로 자바스크립트가 쿠키를 읽을 수 있습니다.",
            "세션 쿠키에 HttpOnly와 (HTTPS라면) Secure 속성을 설정하세요.",
        ))
    if set_cookie and "samesite" not in set_cookie.lower():
        findings.append(_finding(
            "낮음", "쿠키에 SameSite 없음",
            "서버가 준 쿠키에 SameSite 속성이 없어, 다른 사이트에서 온 요청에도 쿠키가 함께 보내집니다.",
            "세션 쿠키에 `SameSite=Lax`(또는 Strict)를 설정해 CSRF 위험을 줄이세요.",
        ))

    # 오픈 리다이렉트: next에 외부 주소를 넣고, 서버가 그대로 보내는지(302) 본다. 따라가지는 않는다.
    ext = "https://attacker.example.test/"
    r_status, r_headers, _ = fetch(url, {"next": ext}, follow=False)
    if r_status in (301, 302, 303, 307, 308) and r_headers.get("Location", "").startswith(ext):
        findings.append(_finding(
            "중간", "오픈 리다이렉트 가능",
            "이동할 주소(next)에 외부 주소를 넣으면 그대로 그 사이트로 보냅니다.",
            "우리 사이트 안의 경로(`/`로 시작, `//`·역슬래시 제외)만 허용하세요.",
        ))

    # CSRF: POST 폼이 있는데 csrf_token 숨은 입력이 없으면 경고.
    if "method=\"post\"" in body.lower() or "method='post'" in body.lower():
        if "csrf_token" not in body:
            findings.append(_finding(
                "중간", "CSRF 토큰 없음",
                "값을 바꾸는 POST 폼에 CSRF 토큰이 없어, 다른 사이트가 몰래 요청을 보낼 수 있습니다.",
                "폼마다 추측 불가능한 CSRF 토큰을 넣고 서버에서 확인하세요. 쿠키에 `SameSite`도 설정하세요.",
            ))

    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    return status, findings


def report_text(url, status, findings):
    lines = [f"취약점 점검 보고서", f"대상: {url}", f"응답 코드: {status}",
             f"발견한 문제: {len(findings)}개", ""]
    for i, f in enumerate(findings, 1):
        lines += [f"[{i}] ({f['severity']}) {f['title']}",
                  f"    문제: {f['problem']}", f"    고치기: {f['fix']}", ""]
    if not findings:
        lines.append("검사한 항목에서는 문제를 찾지 못했습니다.")
    lines += [
        "",
        "참고: 이 점검은 주소(GET)로 값을 넣어 보고 응답 헤더·쿠키·CSRF 토큰 유무를 봅니다.",
        "로그인처럼 POST로 보내는 폼의 입력값은 검사하지 않으므로, 문제 0개여도 POST로만",
        "생기는 취약점은 없다고 단정할 수 없습니다.",
        "주의: 교육용 간단 점검입니다. 허락받은 사이트에서만 사용하세요.",
    ]
    return "\n".join(lines)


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
        if url and not error and request.args.get("format") == "txt":
            text = report_text(url, status, findings)
            return Response(text, mimetype="text/plain; charset=utf-8",
                            headers={"Content-Disposition": "attachment; filename=scan-report.txt"})
        return render_template("scan.html", url=url, error=error, status=status, findings=findings)

    @app.get("/scan/all")
    def scan_all():
        base = f"{request.scheme}://{request.host}"
        rows = []
        if request.args.get("run"):
            for lab in lessons.LABS:
                path = f"/vulnerable/{lab.key}"
                try:
                    _, findings = scan(base + path)
                except (urllib.error.URLError, OSError):
                    findings = []
                counts = {"높음": 0, "중간": 0, "낮음": 0}
                for f in findings:
                    counts[f["severity"]] += 1
                rows.append({"lab": lab, "path": path, "total": len(findings), "counts": counts})
        return render_template("scan_all.html", rows=rows, labs=lessons.LABS)
