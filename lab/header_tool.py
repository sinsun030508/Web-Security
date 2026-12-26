"""응답 헤더 살펴보기: 붙여 넣은 응답 헤더의 뜻, 빠진 보안 설정, 고친 모양을 보여 준다.

사이트에 접속하지 않는다. CSP·CORS·버전 검사는 페이지 분석(page_headers)과 같은 것을 쓴다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.deep import TOPICS
from lab.harden import WHY, security_headers
from lab.page_headers import header_problems, parse_headers, read_csp
from lab.pcap_auto import hide
from lab.pcap_base import SESSION_COOKIE, SEVERITY_ORDER, clean, mask

MAX_TEXT, MAX_HEADERS = 50_000, 100
STATUS = re.compile(r"^HTTP/[\d.]{1,3} (\d{3})[^\n]{0,80}$", re.M)
ABOUT = {
    "content-type": "내용의 종류입니다.", "content-length": "내용의 크기입니다.", "date": "서버가 답한 시각입니다.", "set-cookie": "브라우저에 쿠키를 저장하게 합니다.", "location": "이 주소로 이동시킵니다.",
    "cache-control": "누가 얼마나 오래 저장해 두어도 되는지 정합니다.", "expires": "저장해 둔 것을 쓸 수 있는 기한입니다.", "etag": "내용이 바뀌었는지 비교하는 표시입니다.", "last-modified": "마지막으로 고친 때입니다.",
    "server": "서버 프로그램의 이름입니다.", "x-powered-by": "사이트를 만든 도구의 이름입니다.", "vary": "이 요청 헤더가 다르면 따로 저장하라는 뜻입니다.", "access-control-allow-origin": "이 사이트의 스크립트가 응답을 읽어도 됩니다.",
    "access-control-allow-credentials": "다른 사이트에서 부를 때 쿠키를 함께 보내도 됩니다.", "x-xss-protection": "옛 브라우저의 XSS 필터입니다. 지금은 쓰이지 않습니다.", "content-encoding": "압축한 방식입니다.",
    "content-security-policy-report-only": "막지는 않고 어긴 것을 알리기만 하는 CSP입니다.", "cross-origin-resource-policy": "다른 사이트가 이 파일을 가져다 쓰지 못하게 합니다.", "cross-origin-embedder-policy": "허락하지 않은 다른 사이트의 파일을 불러오지 못하게 합니다.",
} | {name.lower(): why for name, why in WHY.items()}


@dataclass
class Issue:
    severity: str
    title: str
    source: str
    why: str
    fix: str
    good: str = ""
    deep: str = ""


@dataclass
class Response:
    status: str = ""
    skipped: int = 0  # 앞에 있던 다른 응답(이동)의 수
    rows: list[tuple[str, str, str]] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    good: str = ""


def read_response(text: str) -> tuple[str, int, list[tuple[str, str]]]:
    """(응답 코드, 건너뛴 응답 수, 헤더). curl -I, curl -v, 개발자 도구에서 복사한 글을 읽는다."""
    text = text[:MAX_TEXT].replace("\r", "")
    if re.search(r"^< ", text, re.M):  # curl -v: 받은 줄만 < 로 시작한다
        text = "\n".join(row[2:] for row in text.split("\n") if row.startswith("< "))
    starts = list(STATUS.finditer(text))
    if starts:
        text = text[starts[-1].start():]
    rows, blank = [], False
    for row in text.split("\n"):
        if blank and row.lstrip().startswith(("<", "{")):  # 빈 줄 뒤에 붙은 본문
            break
        blank = blank or bool(rows) and not row.strip()
        rows.append(row)
    found = parse_headers("\n".join(rows))
    status = starts[-1][1] if starts else next((m[1] for m in [re.search(r"^:status:?\s*(\d{3})", text, re.M)] if m), "")
    return status, max(0, len(starts) - 1), found[:MAX_HEADERS]


def look_headers(text: str) -> Response | None:
    status, skipped, headers = read_response(text)
    if not headers:
        return None
    r = Response(status, skipped)
    given = {}
    for name, value in headers:
        given.setdefault(name.lower(), value)
    for name, value in headers:
        shown = re.sub(r"\A([^=;]*=)([^;]*)", lambda m: m[1] + mask(m[2]), value) if name.lower() == "set-cookie" else hide(value)
        r.rows.append((clean(name, 60), clean(shown, 500), ABOUT.get(name.lower(), "")))

    best = dict(security_headers({"hosts": [], "inline_style": False, "frame": False, "https": True}))
    for severity, title, source, why, fix, deep in header_problems(headers):
        if title != "로그인 쿠키의 보호 속성 빠짐":  # 쿠키는 아래에서 고친 모양까지 보여 준다
            r.issues.append(Issue(severity, title, hide(source), why, fix, f"Content-Security-Policy: {best['Content-Security-Policy']}" if title.startswith("CSP") else "", deep))

    def add(severity, title, source, why, fix, good="", deep=""):
        r.issues.append(Issue(severity, title, hide(clean(source, 300)), why, fix, good, deep))

    kind = given.get("content-type", "text/html").lower()
    page, moved = "html" in kind, status.startswith("3")
    csp = given.get("content-security-policy")
    rules = read_csp(csp) if csp else {}
    if page and not moved:
        if not csp:
            only = "content-security-policy-report-only" in given
            add("중간", "CSP가 알리기만 함" if only else "CSP가 없음", "content-security-policy-report-only" if only else "content-security-policy 없음",
                "어긴 스크립트도 그대로 실행됩니다. 시험할 때만 쓰는 헤더입니다." if only else "XSS로 끼워 넣은 스크립트를 막아 줄 마지막 방어선이 없습니다.",
                "페이지가 쓰는 곳만 허락하는 CSP를 만듭니다. 처음에는 `Content-Security-Policy-Report-Only`로 시험합니다.", f"Content-Security-Policy: {best['Content-Security-Policy']}", "xss")
        frame = given.get("x-frame-options", "").strip().lower()
        if "frame-ancestors" not in rules and frame not in ("deny", "sameorigin"):
            add("중간", "창 안에 넣기를 막지 않음", f"x-frame-options: {frame}" if frame else "x-frame-options, frame-ancestors 없음",
                "이 값은 브라우저가 무시합니다. `ALLOW-FROM`은 요즘 브라우저에 없습니다." if frame else "다른 사이트가 이 페이지를 투명한 창으로 겹쳐, 사용자가 모르게 버튼을 누르게 할 수 있습니다.", "`DENY`나 `SAMEORIGIN`을 쓰거나 CSP에 `frame-ancestors`를 넣습니다.", "X-Frame-Options: DENY", "clickjack")
    if given.get("x-content-type-options", "").strip().lower() != "nosniff":
        add("낮음", "파일 종류를 추측하게 둠", "x-content-type-options 없음" if "x-content-type-options" not in given else f"x-content-type-options: {given['x-content-type-options']}", "브라우저가 내용을 보고 종류를 바꿔 해석하면, 사용자가 올린 글이 스크립트로 실행될 수 있습니다.", "모든 응답에 붙입니다.", "X-Content-Type-Options: nosniff", "upload")
    if given.get("referrer-policy", "").split(",")[-1].strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        add("낮음", "주소 전체를 다른 사이트에 알려 줌", f"referrer-policy: {given['referrer-policy']}", "주소에 든 검색어나 비밀 값이 링크를 누른 사이트의 기록에 남습니다.", "사이트 이름까지만 알려 줍니다.", "Referrer-Policy: strict-origin-when-cross-origin")
    check_hsts(given.get("strict-transport-security"), add)
    for name, value in headers:
        if name.lower() == "set-cookie":
            check_cookie(value, add)
    cache = given.get("cache-control", "").lower()
    stored = next((f"{n}: {given[n]}" for n in ("x-cache", "cf-cache-status", "x-cache-status", "x-proxy-cache") if re.search(r"\bhit\b", given.get(n, ""), re.I)), "")
    if stored and re.search(r"\b(?:private|no-store)\b", cache):
        add("높음", "저장하지 말라는 응답이 저장되어 있음", f"cache-control: {given['cache-control']}, {stored}", "앱은 혼자만 볼 화면이라고 적었는데 중간의 서버가 저장해 두고 나눠 줍니다. 다른 사람의 화면이 보일 수 있습니다.",
            "저장하는 서버가 `Cache-Control`을 따르게 하고, 파일만 있는 폴더를 정해 저장합니다.", "location /static/ { proxy_cache files; }  # 주소의 끝(.css)으로 고르지 않는다", "cachetrick")
    if any(n.lower() == "set-cookie" and SESSION_COOKIE.search(v.partition("=")[0]) for n, v in headers) and re.search(r"\bpublic\b|s-maxage=[1-9]", cache):
        add("높음", "로그인 쿠키가 든 응답을 모두가 저장함", f"cache-control: {given['cache-control']}", "중간의 캐시 서버가 이 응답을 다른 사람에게도 주면 그 사람이 내 로그인을 쓰게 됩니다.", "로그인한 화면과 쿠키를 주는 응답은 저장하지 않게 합니다.", "Cache-Control: no-store", "cachetrick")
    if given.get("access-control-allow-origin", "").strip() == "*" and given.get("access-control-allow-credentials", "").strip().lower() == "true":
        add("낮음", "함께 쓸 수 없는 CORS 설정", "access-control-allow-origin: * 와 allow-credentials: true", "브라우저가 이 조합을 거부하므로 쿠키를 쓰는 요청은 실패합니다. 고치려고 Origin을 그대로 되돌려 주면 아무 사이트나 읽게 됩니다.", "쿠키가 필요하면 믿는 사이트 이름을 정확히 적습니다.", "", "cors")
    r.issues.sort(key=lambda i: SEVERITY_ORDER.index(i.severity))
    r.good = "\n".join({i.good.partition("=")[0] if i.good.startswith("Set-Cookie") else i.good: i.good for i in r.issues if i.good}.values())  # 같은 쿠키는 마지막 것만
    return r


def check_hsts(value, add):
    good = "Strict-Transport-Security: max-age=31536000"
    if value is None:
        add("낮음", "HTTPS로 고정하지 않음", "strict-transport-security 없음", "주소를 `http`로 치고 들어온 첫 접속을 중간에서 가로챌 수 있습니다. HTTPS를 쓰지 않는 실습 사이트라면 필요 없습니다.",
            "HTTPS가 잘 되는지 확인한 뒤 하루(`86400`)로 시작해 늘립니다.", good)
        return
    age = re.search(r"max-age\s*=\s*\"?(\d{1,12})", value, re.I)
    if not age:
        add("중간", "HSTS가 잘못 적힘", f"strict-transport-security: {value}", "`max-age`가 없으면 브라우저가 이 헤더를 버립니다.", "기간을 초로 적습니다.", good)
    elif int(age[1]) == 0:
        add("중간", "HSTS를 끄고 있음", f"strict-transport-security: {value}", "`max-age=0`은 기억해 둔 설정을 지우라는 뜻입니다.", "HTTPS를 계속 쓴다면 기간을 적습니다.", good)
    elif int(age[1]) < 2_592_000:
        add("낮음", "HSTS 기간이 짧음", f"strict-transport-security: {value}", "한동안 들르지 않은 사용자는 다시 `http`로 접속할 수 있습니다. 막 켜서 시험 중이라면 맞는 값입니다.", "문제가 없으면 1년으로 늘립니다.", good)


def check_cookie(value, add):
    """쿠키 하나의 속성을 보고, 모자란 것을 채운 모양을 만든다."""
    first, *rest = [p.strip() for p in value.split(";")]
    name = first.partition("=")[0].strip()
    flags = {p.partition("=")[0].strip().lower(): p.partition("=")[2].strip() for p in rest}
    same, login = flags.get("samesite", "").lower(), bool(SESSION_COOKIE.search(name))
    shown = f"{name}=(가림)" + "".join(f"; {p}" for p in rest)
    keep = [p for p in rest if p.partition("=")[0].strip().lower() not in ("httponly", "secure", "samesite") and p]
    good = f"Set-Cookie: {clean(name, 80)}=...; " + "; ".join([clean(p, 80) for p in keep] + ["HttpOnly", "Secure", "SameSite=" + ("Lax" if same not in ("strict", "none") else same.title())])
    if same == "none" and "secure" not in flags:
        add("중간", "브라우저가 버리는 쿠키", shown, "`SameSite=None`은 `Secure`가 있어야만 받아들입니다.", "`Secure`를 붙이고 HTTPS에서 씁니다. 다른 사이트에서 쓸 일이 없으면 `Lax`로 바꿉니다.", good)
        return
    if name.startswith("__Host-") and ("secure" not in flags or "domain" in flags or flags.get("path") != "/") or name.startswith("__Secure-") and "secure" not in flags:
        add("중간", "브라우저가 버리는 쿠키", shown, "`__Host-`로 시작하면 `Secure`와 `Path=/`가 있고 `Domain`이 없어야 하고, `__Secure-`로 시작하면 `Secure`가 있어야 합니다.", "규칙에 맞게 적습니다.", f"Set-Cookie: {clean(name, 80)}=...; Path=/; HttpOnly; Secure; SameSite=Lax")
        return
    if not login:
        return
    missing = [label for flag, label in (("httponly", "HttpOnly"), ("secure", "Secure"), ("samesite", "SameSite")) if flag not in flags]
    whys = {"HttpOnly": "`HttpOnly`가 없으면 XSS로 끼워 넣은 스크립트가 쿠키를 읽습니다.", "Secure": "`Secure`가 없으면 `http` 접속에서 쿠키가 그대로 보입니다(HTTPS를 쓰지 않는 실습 사이트에는 붙일 수 없습니다).",
            "SameSite": "`SameSite`가 없으면 브라우저마다 다르게 다루어 CSRF에 쓰일 수 있습니다."}
    if missing:
        add("중간" if missing != ["Secure"] else "낮음", "로그인 쿠키의 보호 속성 빠짐", shown, " ".join(whys[m] for m in missing), "빠진 속성을 붙입니다.", good, "csrf" if missing == ["SameSite"] else "xss")
    if same == "none":
        add("낮음", "로그인 쿠키가 다른 사이트에서도 보내짐", shown, "다른 사이트가 보낸 요청에도 로그인 쿠키가 붙어 CSRF를 막아 주지 못합니다.", "다른 사이트 안에 넣어 쓰는 서비스가 아니라면 `Lax`로 바꿉니다.", good.replace("SameSite=None", "SameSite=Lax"), "csrf")
    age = flags.get("max-age", "")
    if re.fullmatch(r"[0-9]{7,12}", age) and int(age) >= 14 * 86400:
        add("낮음", "로그인 쿠키가 오래 살아 있음", shown, f"{int(age) // 86400}일 동안 씁니다. 그사이에 훔친 쿠키도 그만큼 통합니다. 비밀번호를 바꿔도 끊기지 않는 사이트가 많습니다.", "관리자 화면이라면 몇 시간으로 줄입니다. '로그인 유지'가 필요한 사이트라면 중요한 일을 할 때 비밀번호를 다시 묻습니다.",
            re.sub(r"max-age=[^;]*", "Max-Age=28800", good, flags=re.I))
    if flags.get("domain"):
        add("낮음", "하위 도메인 모두에 보내지는 로그인 쿠키", shown, "`Domain`을 적으면 모든 하위 도메인이 쿠키를 받습니다. 그 가운데 하나만 털려도 로그인이 새어 나갑니다.", "`Domain`을 빼면 이 주소에만 보내집니다.", re.sub(r"; domain=[^;]*", "", good, flags=re.I))


SAMPLES = {
    "weak": ("허술한 응답", "HTTP/1.1 200 OK\nServer: nginx/1.18.0\nContent-Type: text/html; charset=utf-8\nSet-Cookie: session=8f14e45fceea167a; Path=/; Domain=shop.example\nCache-Control: public, max-age=600\nX-Frame-Options: ALLOW-FROM https://a.example\nContent-Security-Policy: default-src * 'unsafe-inline'"),
    "good": ("잘된 응답", "HTTP/2 200\ncontent-type: text/html; charset=utf-8\ncontent-security-policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\nx-content-type-options: nosniff\nreferrer-policy: strict-origin-when-cross-origin\nstrict-transport-security: max-age=31536000\ncache-control: no-store\nset-cookie: __Host-session=Zk3vXq0aT9; Path=/; HttpOnly; Secure; SameSite=Lax"),
}


def register(app):
    @app.route("/tools/headers", methods=["GET", "POST"])
    def header_tool():
        looked = error = None
        sample = SAMPLES.get(request.form.get("sample", ""))
        text = sample[1] if sample else request.form.get("text", "")
        if request.method == "POST":
            looked = look_headers(text)
            if not looked:
                error = "응답 헤더를 찾지 못했습니다. `이름: 값` 모양의 줄을 붙여 넣어 주세요."
        return render_template("header_tool.html", looked=looked, error=error, samples=SAMPLES, topics=TOPICS, given=text if sample else "")
