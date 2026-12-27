"""취약점 점검 기능.

실습 사이트(127.0.0.1) 안의 페이지만 점검한다. 교육용이므로 입력값을 넣어 보고
돌아온 화면으로 간단히 판단한다. 권한 없는 외부 사이트는 점검하지 않는다.
"""

import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from html.parser import HTMLParser

from flask import Response, render_template, request

from lab import lessons
from lab.missions import SCANNER_USER_AGENT

# 점검을 허용하는 곳: 내 컴퓨터뿐이다.
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
TIMEOUT = 4
SEVERITY_ORDER = {"높음": 0, "중간": 1, "낮음": 2}
PENALTY = {"높음": 25, "중간": 10, "낮음": 3}  # 점수에서 깎는 값
TOKEN_FIELD = re.compile(r"csrf|xsrf|authenticity_token|^_token$", re.I)
MAX_PARAMS = 8  # 한 페이지에서 따로 넣어 보는 입력 칸 수의 상한
DEFAULT_PARAMS = ("q", "text", "name", "id", "file", "host", "greeting", "next")
REDIRECT_NAMES = ("next", "url", "redirect", "return", "return_url", "goto", "continue")
EXTERNAL = "https://attacker.example.test/"
XSS_MARK = "<xss-77>"
SSTI_PROBE, SSTI_ANSWER = "{{8123*3}}", "24369"
# DB가 실제로 내는 오류 문구. 설명 문단의 "SQL"·"오류" 같은 일반 단어는 쓰지 않는다.
DB_ERROR = re.compile(r"unrecognized token|syntax error|no such column|unterminated|sqlite3\.|operationalerror", re.I)
FILE_LEAK = re.compile(r"DB_PASSWORD=|root:x:0:0:")
COMMAND_OUTPUT = re.compile(r"uid=\d+\(")
TRACEBACK = re.compile(r"Traceback(?: \(most recent call last\))?:")
SECRET_COMMENT = re.compile(r"<!--(?:(?!-->).)*?(?:password|passwd|secret|api[_-]?key|비밀번호)(?:(?!-->).)*-->", re.I | re.S)

# 점검 항목: (이름, OWASP 분류, 관련 실습 키)
CHECKS = {
    "xss": ("반사형 XSS", "A03 인젝션", "search"),
    "sqli": ("SQL 인젝션", "A03 인젝션", "login"),
    "ssti": ("서버 템플릿 인젝션", "A03 인젝션", "ssti"),
    "cmdi": ("명령어 주입", "A03 인젝션", "cmdinj"),
    "traversal": ("경로 조작", "A01 접근 제어 실패", "files"),
    "redirect": ("오픈 리다이렉트", "A01 접근 제어 실패", "redirect"),
    "csrf": ("CSRF 토큰", "A01 접근 제어 실패", "email"),
    "cors": ("CORS 설정", "A05 보안 설정 오류", "cors"),
    "trace": ("오류 정보 노출", "A05 보안 설정 오류", "errors"),
    "comment": ("주석 속 비밀 정보", "A05 보안 설정 오류", None),
    "getpass": ("비밀번호를 주소로 전송", "A02 암호화 실패", None),
    "headers": ("보안 응답 헤더", "A05 보안 설정 오류", "clickjack"),
    "cookie": ("쿠키 속성", "A05 보안 설정 오류", None),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """리다이렉트를 따라가지 않는다(오픈 리다이렉트를 검사하고, 외부 접속을 막기 위해)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(NoRedirect)


def fetch(url, params, follow=False, extra_headers=None):
    query = urllib.parse.urlencode(params)
    full = f"{url}?{query}" if query else url
    headers = {"User-Agent": SCANNER_USER_AGENT, **(extra_headers or {})}
    req = urllib.request.Request(full, headers=headers)
    do_open = urllib.request.urlopen if follow else _opener.open
    try:
        with do_open(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:  # 4xx/5xx도 결과로 다룬다
        return exc.code, exc.headers, exc.read().decode("utf-8", "replace")


class FormReader(HTMLParser):
    """페이지의 폼을 읽어, 넣어 볼 입력 칸 이름을 알아낸다."""

    def __init__(self):
        super().__init__()
        self.forms = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.forms.append({"method": (attrs.get("method") or "get").lower(), "inputs": []})
        elif tag in ("input", "textarea", "select") and self.forms and attrs.get("name"):
            self.forms[-1]["inputs"].append(
                (attrs["name"], (attrs.get("type") or "text").lower(), attrs.get("value") or ""))


def read_forms(body):
    reader = FormReader()
    reader.feed(body)
    return reader.forms


def check_allowed(url):
    try:
        parsed = urllib.parse.urlparse(url)
        parsed.port  # 숫자가 아닌 포트는 여기서 ValueError
    except ValueError:
        return "주소 모양이 올바르지 않습니다."
    if any(ch <= " " for ch in url):
        return "주소에 빈칸이나 줄바꿈을 넣을 수 없습니다."
    if parsed.scheme not in ("http", "https"):
        return "http 또는 https 주소만 넣을 수 있습니다."
    if parsed.hostname not in ALLOWED_HOSTS:
        return "이 점검 기능은 내 컴퓨터(127.0.0.1)의 실습 사이트만 검사합니다."
    return None


def _is_html(headers):
    """브라우저가 HTML로 그리는 응답인지. 종류를 안 알려 주면 HTML로 볼 수 있다."""
    kind = headers.get("Content-Type", "").split(";")[0].strip().lower()
    return kind in ("", "text/html", "application/xhtml+xml")


def _finding(check, sev, title, problem, fix, evidence="", param=None):
    name, owasp, lab = CHECKS[check]
    return {"check": check, "severity": sev, "title": title, "problem": problem, "fix": fix,
            "evidence": evidence, "param": param, "owasp": owasp, "lab": lab}


def _excerpt(body, start, end):
    """근거로 보여 줄, 응답에서 발견한 부분 앞뒤 조금."""
    return " ".join(body[max(0, start - 40):end + 60].split())


def _new_match(pattern, body, baseline):
    """기준 응답에는 없던 것이 시험 응답에만 새로 나타났을 때 그 위치를 돌려준다."""
    found = list(pattern.finditer(body))
    return found[-1] if len(found) > len(pattern.findall(baseline)) else None


def _request_line(path, params):
    return "GET " + path + ("?" + urllib.parse.urlencode(params, safe="<>{}'/;. ") if params else "")


def _probe_inputs(url, path, base, targets, baseline):
    """입력 칸마다 시험 값을 넣어 본다. 점검 종류마다 처음 찾은 한 건만 적는다."""
    found = {}

    def attempt(names, value):
        params = {**base, **{n: value for n in names}}
        status, headers, body = fetch(url, params)
        label = ", ".join(names)
        return params, status, headers, body, label

    def add(check, params, excerpt, sev, title, problem, fix, label):
        found[check] = _finding(check, sev, title, problem, fix,
                                f"요청: {_request_line(path, params)}\n응답: {excerpt}", label)

    for names in targets:
        params, _, headers, body, label = attempt(names, XSS_MARK)
        if "xss" not in found and XSS_MARK in body and _is_html(headers):
            at = body.index(XSS_MARK)
            add("xss", params, _excerpt(body, at, at + len(XSS_MARK)), "높음", "반사형 XSS 가능",
                "입력한 HTML 태그가 이스케이프되지 않고 화면에 그대로 나옵니다.",
                "값을 출력할 때 이스케이프하고, 템플릿의 자동 이스케이프를 끄지 마세요(`|safe` 주의).", label)
        for check, pattern, value, sev, title, problem, fix in (
            ("sqli", DB_ERROR, "'", "높음", "SQL 인젝션 가능",
             "작은따옴표를 넣었을 때만 DB 오류가 새로 나오는 것으로 보아, 입력값이 SQL에 그대로 들어갑니다.",
             "입력값은 `?` 자리표시자로 전달하고, DB 오류 내용을 사용자에게 보여주지 마세요."),
            ("ssti", re.compile(SSTI_ANSWER), SSTI_PROBE, "높음", "템플릿 인젝션 가능",
             "입력한 템플릿 식을 서버가 계산했습니다. 더 위험한 식으로 서버 정보를 읽거나 명령을 실행할 수 있습니다.",
             "사용자 입력을 템플릿 소스로 만들지 말고, 값으로만 넘기세요."),
            ("traversal", FILE_LEAK, "../secret/config.txt", "높음", "경로 조작 가능",
             "`../`를 넣자 공개하면 안 되는 파일 내용이 나왔습니다.",
             "최종 경로를 계산한 뒤 허용한 폴더 안인지 확인하세요."),
            ("cmdi", COMMAND_OUTPUT, "127.0.0.1; id", "높음", "명령어 주입 가능",
             "값 뒤에 `;`로 붙인 명령의 결과가 화면에 나왔습니다.",
             "셸을 거치지 않고 인자 목록으로 실행하고, 입력 형식을 먼저 확인하세요."),
        ):
            params, _, _, body, label = attempt(names, value)
            match = _new_match(pattern, body, baseline)
            # 오류 화면에 딸려 나온 비밀 값은 경로 조작이 아니라 오류 정보 노출이다.
            if check == "traversal" and _new_match(TRACEBACK, body, baseline):
                match = None
            if check not in found and match:
                add(check, params, _excerpt(body, *match.span()), sev, title, problem, fix, label)
            trace = _new_match(TRACEBACK, body, baseline)
            if "trace" not in found and trace:
                add("trace", params, _excerpt(body, *trace.span()), "중간", "오류 상세 정보 노출",
                    "잘못된 값을 넣자 프로그램 내부의 오류 내용(Traceback)이 화면에 나옵니다.",
                    "사용자에게는 짧은 안내만 보여 주고, 자세한 오류는 서버 기록에만 남기세요.", label)

    # 오픈 리다이렉트: 외부 주소를 넣고, 서버가 그대로 보내는지(302) 본다. 따라가지는 않는다.
    names = [n for group in targets for n in group if n.lower() in REDIRECT_NAMES]
    for name in dict.fromkeys(names):
        params, status, headers, _, label = attempt([name], EXTERNAL)
        location = headers.get("Location", "")
        if status in (301, 302, 303, 307, 308) and location.startswith(EXTERNAL):
            add("redirect", params, f"{status} Location: {location}", "중간", "오픈 리다이렉트 가능",
                f"이동할 주소({name})에 외부 주소를 넣으면 그대로 그 사이트로 보냅니다.",
                "우리 사이트 안의 경로(`/`로 시작, `//`·역슬래시 제외)만 허용하세요.", label)
            break
    return list(found.values())


def _use_ipv4(parsed):
    """localhost는 127.0.0.1로 접속한다. 윈도우는 IPv6(::1)부터 시도해 요청마다 몇 초를 버린다."""
    if parsed.hostname == "localhost":
        port = f":{parsed.port}" if parsed.port else ""
        return parsed._replace(netloc=f"127.0.0.1{port}")
    return parsed


def scan_detail(url):
    """한 페이지를 점검해 응답 코드, 발견 목록, 점검한 범위를 돌려준다."""
    parsed = _use_ipv4(urllib.parse.urlparse(url))
    url = urllib.parse.urlunparse(parsed._replace(query="", fragment=""))
    path = parsed.path or "/"
    base = dict(urllib.parse.parse_qsl(parsed.query))
    status, headers, body = fetch(url, base)  # 리다이렉트는 따라가지 않는다(점검이 127.0.0.1 밖으로 나가지 않게).
    forms = read_forms(body)

    # 주소와 GET 폼에서 찾은 입력 칸은 하나씩, 흔한 이름은 한꺼번에 넣어 본다.
    names = list(base)
    for form in forms:
        if form["method"] == "get":
            for name, kind, value in form["inputs"]:
                if kind not in ("submit", "button", "file") and not TOKEN_FIELD.search(name):
                    names.append(name)
    names = list(dict.fromkeys(names))
    skipped = names[MAX_PARAMS:]
    names = names[:MAX_PARAMS]
    others = [n for n in DEFAULT_PARAMS if n not in names]
    targets = [[n] for n in names] + ([others] if others else [])

    findings = _probe_inputs(url, path, base, targets, body)

    cors_status, cors_headers, _ = fetch(url, base, extra_headers={"Origin": EXTERNAL.rstrip("/")})
    allowed = cors_headers.get("Access-Control-Allow-Origin")
    if allowed == EXTERNAL.rstrip("/"):
        credentials = cors_headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        findings.append(_finding(
            "cors", "높음" if credentials else "중간", "CORS가 아무 출처나 허용",
            "요청의 Origin을 그대로 허용해, 다른 사이트의 스크립트가 응답을 읽을 수 있습니다.",
            "허용할 주소 목록과 정확히 일치할 때만 `Access-Control-Allow-Origin`을 주세요.",
            f"요청: Origin: {allowed}\n응답: Access-Control-Allow-Origin: {allowed}"
            + ("\n응답: Access-Control-Allow-Credentials: true" if credentials else "")))

    comment = SECRET_COMMENT.search(body)
    if comment:
        findings.append(_finding(
            "comment", "중간", "주석에 비밀로 보이는 내용",
            "HTML 주석은 화면에 안 보여도 누구나 소스 보기로 읽을 수 있습니다.",
            "비밀 값과 내부 메모는 HTML에 넣지 말고 지우세요.",
            "응답: " + " ".join(comment.group(0).split())[:200]))

    if any(f["method"] == "get" and any(kind == "password" for _, kind, _ in f["inputs"]) for f in forms):
        findings.append(_finding(
            "getpass", "중간", "비밀번호가 주소에 실림",
            "비밀번호 칸이 있는 폼이 GET으로 보내, 주소창·방문 기록·서버 기록에 남습니다.",
            "비밀번호는 `method=\"post\"`로 HTTPS에서 보내세요."))

    missing_checks = [
        ("Content-Security-Policy", "낮음", "스크립트 실행 범위를 제한해 XSS 피해를 줄입니다."),
        ("X-Content-Type-Options", "낮음", "브라우저가 파일 종류를 멋대로 바꿔 해석하지 못하게 합니다."),
        ("X-Frame-Options", "중간", "다른 사이트가 이 페이지를 투명한 창(iframe)에 넣는 클릭재킹을 막습니다."),
        ("Referrer-Policy", "낮음", "다른 사이트로 이동할 때 현재 주소가 새어 나가는 양을 줄입니다."),
        ("Permissions-Policy", "낮음", "카메라·위치 등 브라우저 기능을 페이지가 함부로 쓰지 못하게 제한합니다."),
    ]
    for name, sev, why in missing_checks:
        framed = "frame-ancestors" in headers.get("Content-Security-Policy", "").lower()
        if name not in headers and not (name == "X-Frame-Options" and framed):
            findings.append(_finding("headers", sev, f"{name} 헤더 없음", f"{name} 응답 헤더가 없습니다.",
                                     f"{why} 이 헤더를 추가하세요.", f"응답 {status} 헤더에 {name} 없음"))

    # 쿠키는 여러 줄로 올 수 있어 하나씩 본다. 같은 문제는 한 번만 적는다.
    cookies = headers.get_all("Set-Cookie") or []
    for attribute, sev, title, problem, fix in (
        ("httponly", "중간", "쿠키에 HttpOnly 없음",
         "서버가 준 쿠키에 HttpOnly 속성이 없어, XSS로 자바스크립트가 쿠키를 읽을 수 있습니다.",
         "세션 쿠키에 HttpOnly와 (HTTPS라면) Secure 속성을 설정하세요."),
        ("samesite", "낮음", "쿠키에 SameSite 없음",
         "서버가 준 쿠키에 SameSite 속성이 없어, 다른 사이트에서 온 요청에도 쿠키가 함께 보내집니다.",
         "세션 쿠키에 `SameSite=Lax`(또는 Strict)를 설정해 CSRF 위험을 줄이세요."),
    ):
        for cookie in cookies:
            flags = [part.split("=")[0].strip().lower() for part in cookie.split(";")[1:]]
            if attribute not in flags:
                shown = re.sub(r"=[^;]*", "=(가림)", cookie, count=1)
                findings.append(_finding("cookie", sev, title, problem, fix, f"응답: Set-Cookie: {shown}"))
                break

    # CSRF: POST 폼에 csrf_token 입력이 없으면 경고.
    for form in forms:
        if form["method"] == "post" and not any(TOKEN_FIELD.search(n) for n, _, _ in form["inputs"]):
            fields = ", ".join(n for n, _, _ in form["inputs"]) or "(없음)"
            findings.append(_finding(
                "csrf", "중간", "CSRF 토큰 없음",
                "값을 바꾸는 POST 폼에 CSRF 토큰이 없어, 다른 사이트가 몰래 요청을 보낼 수 있습니다.",
                "폼마다 추측 불가능한 CSRF 토큰을 넣고 서버에서 확인하세요. 쿠키에 `SameSite`도 설정하세요.",
                f"POST 폼의 입력 칸: {fields}"))
            break

    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    scope = {"params": names, "skipped": skipped, "post_forms": sum(f["method"] == "post" for f in forms)}
    return status, findings, scope


def scan(url):
    """한 페이지에 여러 검사를 하고, 발견한 문제 목록을 돌려준다."""
    status, findings, _ = scan_detail(url)
    return status, findings


def summarize(findings, status=200):
    """위험도별 개수, 점수(100점 만점), 등급. 열지 못한 페이지는 점수를 매기지 않는다."""
    counts = {level: sum(f["severity"] == level for f in findings) for level in SEVERITY_ORDER}
    if status and status >= 400:
        return {"counts": counts, "score": None, "grade": None}
    score = max(0, 100 - sum(PENALTY[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    if counts["높음"]:
        grade = max(grade, "D")  # 높음이 하나라도 있으면 D보다 좋게 매기지 않는다.
    return {"counts": counts, "score": score, "grade": grade}


def check_table(findings):
    """점검한 항목마다 발견 건수를 정리한다."""
    return [{"check": key, "name": name, "owasp": owasp, "count": sum(f["check"] == key for f in findings)}
            for key, (name, owasp, _) in CHECKS.items()]


LIMITS = [
    "이 점검은 주소(GET)로 값을 넣어 보고 응답 헤더·쿠키·CSRF 토큰 유무를 봅니다.",
    "로그인처럼 POST로 보내는 폼의 입력값은 검사하지 않으므로, 문제 0개여도 POST로만",
    "생기는 취약점은 없다고 단정할 수 없습니다.",
    "주의: 교육용 간단 점검입니다. 허락받은 사이트에서만 사용하세요.",
]


def report_text(url, status, findings, scope=None):
    summary = summarize(findings, status)
    counts = " · ".join(f"{level} {n}" for level, n in summary["counts"].items())
    lines = ["취약점 점검 보고서", f"대상: {url}", f"응답 코드: {status}",
             f"점검 시각: {datetime.now():%Y-%m-%d %H:%M}",
             f"점수: {summary['score']}점 (등급 {summary['grade']})" if summary["grade"]
             else "점수: 매기지 않음 (페이지를 열지 못함)",
             f"발견한 문제: {len(findings)}개 ({counts})"]
    if scope:
        lines.append(f"넣어 본 입력 칸: {', '.join(scope['params']) or '(페이지에서 찾은 칸 없음)'}")
    if scope and scope["skipped"]:
        lines.append(f"시험하지 않은 입력 칸(한 번에 {MAX_PARAMS}개까지): {', '.join(scope['skipped'])}")
    if scope and scope["post_forms"]:
        lines.append(f"POST 폼 {scope['post_forms']}개의 값은 시험하지 않았습니다.")
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines += [f"[{i}] ({f['severity']}) {f['title']}", f"    분류: OWASP {f['owasp']}"]
        if f["param"]:
            lines.append(f"    입력 칸: {f['param']}")
        lines += [f"    문제: {f['problem']}", f"    고치기: {f['fix']}"]
        lines += [f"    근거 {line}" for line in f["evidence"].splitlines()]
        lines.append("")
    if not findings:
        lines.append("검사한 항목에서는 문제를 찾지 못했습니다.")
    lines += ["", "점검 항목"]
    lines += [f"  {'발견 ' + str(row['count']) if row['count'] else '발견 없음'}: {row['name']} (OWASP {row['owasp']})"
              for row in check_table(findings)]
    lines += [""] + ["참고: " + LIMITS[0]] + LIMITS[1:]
    return "\n".join(lines)


def _download(body, mimetype, filename):
    return Response(body, mimetype=mimetype,
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


def register(app):
    @app.get("/scan")
    def scanner():
        url = request.args.get("url", "").strip()
        error = status = scope = None
        findings = []
        if url:
            error = check_allowed(url)
            if not error:
                try:
                    status, findings, scope = scan_detail(url)
                except (urllib.error.URLError, http.client.HTTPException, ValueError, OSError) as exc:
                    error = f"그 주소에 접속할 수 없습니다: {exc}"
        wanted = request.args.get("format")
        if url and not error and wanted == "txt":
            return _download(report_text(url, status, findings, scope),
                             "text/plain; charset=utf-8", "scan-report.txt")
        if url and not error and wanted == "json":
            data = {"target": url, "status": status, "scope": scope, **summarize(findings, status),
                    "findings": findings, "limits": " ".join(LIMITS)}
            return _download(json.dumps(data, ensure_ascii=False, indent=2),
                             "application/json", "scan-report.json")
        return render_template("scan.html", url=url, error=error, status=status, findings=findings,
                               scope=scope, summary=summarize(findings, status), checks=check_table(findings))

    @app.get("/scan/all")
    def scan_all():
        base = f"{request.scheme}://{request.host}"
        rows = []
        totals = {"높음": 0, "중간": 0, "낮음": 0}
        if request.args.get("run"):
            for lab in lessons.LABS:
                path = f"/vulnerable/{lab.key}"
                try:
                    status, findings = scan(base + path)
                    summary = summarize(findings, status)
                except (urllib.error.URLError, http.client.HTTPException, OSError):
                    findings, summary = [], None
                counts = summary["counts"] if summary else dict.fromkeys(SEVERITY_ORDER, 0)
                for level, n in counts.items():
                    totals[level] += n
                rows.append({"lab": lab, "path": path, "total": len(findings), "counts": counts,
                             "summary": summary})
            # 위험한 페이지부터 보이게 한다.
            rows.sort(key=lambda r: (-r["counts"]["높음"], -r["counts"]["중간"], -r["total"]))
        return render_template("scan_all.html", rows=rows, totals=totals, labs=lessons.LABS)
