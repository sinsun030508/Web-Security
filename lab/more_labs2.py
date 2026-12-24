"""추가 실습 2차: 명령어 주입, SSRF, 권한 상승, 세션 토큰, 파일 업로드, 클릭재킹.

안전을 위해 실제 셸, 실제 네트워크 요청, 디스크 저장을 쓰지 않는다. 모두 흉내만 낸다.
"""

import ipaddress
import re
import secrets
import urllib.parse

from flask import make_response, render_template, request
from markupsafe import Markup, escape

from lab import lessons

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*\Z")
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
IMAGE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF")

# SSRF 실습용 가짜 내부 주소. 실제로 네트워크에 나가지 않는다.
INTERNAL_PAGES = {
    "http://169.254.169.254/secret": "ACCESS_KEY=AKIA-PRACTICE-ONLY\nSECRET=do-not-use (연습용 가짜 값)",
    "http://169.254.169.254/latest/meta-data/": "iam/\nhostname\nlocal-ipv4\n(연습용 가짜 메타데이터) /secret 에 자격 증명이 있습니다.",
    "http://169.254.169.254/": "내부 메타데이터 서버 (연습용). /secret 를 열어 보세요.",
    "http://localhost:5000/": "실습 사이트 첫 페이지(가짜 응답).",
}
EXTERNAL_PAGES = {
    "https://example.com/logo.png": "[이미지 데이터 42KB] (연습용 가짜 응답)",
    "https://example.com/": "<h1>Example</h1> (연습용 가짜 응답)",
    "https://example.com": "<h1>Example</h1> (연습용 가짜 응답)",
}


def is_valid_host(host: str) -> bool:
    return bool(HOST_RE.match(host)) and ".." not in host


def fake_shell(command: str) -> str:
    """진짜 셸이 아니라, 명령 주입을 보여 주기 위한 가짜 셸. 몇 개 명령만 안다."""
    results = []
    # 셸 메타 문자로 명령을 이어 붙이는 경우를 흉내 낸다: ; && || | (진짜 파이프는 아니고 각각 실행)
    for part in re.split(r"&&|\|\||;|\|", command):
        part = part.strip()
        if part.startswith("ping"):
            host = part.split()[-1]
            results.append(f"PING {host}: 56 data bytes\n64 bytes from {host}: time=0.1 ms")
        elif part == "whoami":
            results.append("web-app-user")
        elif part == "id":
            results.append("uid=1000(web-app-user) gid=1000(web-app-user)")
        elif part.startswith("cat /etc/passwd"):
            results.append("root:x:0:0:root:/root:/bin/bash\nweb-app-user:x:1000:1000::/home:/bin/sh")
        elif part.startswith("ls"):
            results.append("app.py  config.secret  templates")
        elif part:
            results.append(f"sh: {part.split()[0]}: command not found")
    return "\n".join(results)


def fake_ping(host: str) -> str:
    return f"PING {host}: 56 data bytes\n64 bytes from {host}: time=0.1 ms\n--- {host} ping 통계 ---\n1 packets transmitted, 1 received"


def is_public_http_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    try:
        ip = ipaddress.ip_address(parsed.hostname)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except ValueError:
        # 이름이면 내부용으로 흔한 것만 막는다(실제로는 접속 직전 IP도 확인해야 한다).
        return parsed.hostname not in ("localhost", "metadata")


def fetch_internal(url: str) -> str:
    return INTERNAL_PAGES.get(url) or EXTERNAL_PAGES.get(url) or "(주소에서 응답이 없습니다)"


def is_allowed_image(filename: str, head: bytes) -> bool:
    ext_ok = any((filename or "").lower().endswith(ext) for ext in IMAGE_EXTS)
    magic_ok = any(head.startswith(m) for m in IMAGE_MAGIC)
    return ext_ok and magic_ok


def register(app, query, missions):
    profiles = {"vulnerable": {"name": "alice", "role": "user"},
                "safe": {"name": "alice", "role": "user"}}
    # 취약용과 안전용 세션 목록을 나눠야, 취약 쪽에서 발급한 번호가 안전 쪽에서 통하지 않는다.
    token_states = {False: {"counter": 40, "sessions": {}}, True: {"counter": 40, "sessions": {}}}

    # ---- 명령어 주입 ----

    def cmdinj(safe):
        host = request.args.get("host", "")
        output = None
        command = None
        if host and safe:
            if not is_valid_host(host):
                output = "호스트 이름 형식이 올바르지 않습니다."
            else:
                output = fake_ping(host)
        elif host:
            command = f"ping -c 1 {host}"
            output = fake_shell(command)
            if re.search(r";|&&|\|", host):
                missions.solve("cmdinj")
        return render_template(
            "cmdinj.html", safe=safe, host=host, output=output,
            command=command,
            lesson=lessons.CMDINJ,
        )

    app.add_url_rule("/vulnerable/cmdinj", "vulnerable_cmdinj", lambda: cmdinj(False))
    app.add_url_rule("/safe/cmdinj", "safe_cmdinj", lambda: cmdinj(True))

    # ---- SSRF ----

    def ssrf(safe):
        target = request.args.get("url", "")
        body = None
        if target and safe:
            if not is_public_http_url(target):
                body = "허용되지 않은 주소입니다. 외부 공개 주소만 가져올 수 있습니다."
            else:
                body = fetch_internal(target)
        elif target:
            body = fetch_internal(target)
            if target in INTERNAL_PAGES and "secret" in target:
                missions.solve("ssrf")
        return render_template("ssrf.html", safe=safe, url=target, body=body, lesson=lessons.SSRF)

    app.add_url_rule("/vulnerable/ssrf", "vulnerable_ssrf", lambda: ssrf(False))
    app.add_url_rule("/safe/ssrf", "safe_ssrf", lambda: ssrf(True))

    # ---- 권한 상승(mass assignment) ----

    def mass(safe):
        profile = profiles["safe" if safe else "vulnerable"]
        if request.method == "POST":
            if safe:
                if "name" in request.form:
                    profile["name"] = request.form["name"]
            else:
                for field, value in request.form.items():
                    if field != "csrf_token":
                        profile[field] = value
                if profile.get("role") == "admin":
                    missions.solve("mass")
        return render_template("mass.html", safe=safe, profile=profile, lesson=lessons.MASS)

    app.add_url_rule("/vulnerable/mass", "vulnerable_mass", lambda: mass(False),
                     methods=["GET", "POST"])
    app.add_url_rule("/safe/mass", "safe_mass", lambda: mass(True), methods=["GET", "POST"])

    # ---- 추측 가능한 세션 토큰 ----

    def issue_token(safe, username):
        token_state = token_states[safe]
        if safe:
            token = secrets.token_urlsafe(32)
        else:
            token_state["counter"] += 1
            token = str(token_state["counter"])
        token_state["sessions"][token] = username
        return token

    def token_lab(safe):
        token_state = token_states[safe]
        my_token = request.args.get("token")
        looked_up = None
        if not my_token:
            my_token = issue_token(safe, "alice")
            # 다른 사용자 bob의 세션도 하나 만들어 둔다(추측 대상).
            issue_token(safe, "bob")
        else:
            owner = token_state["sessions"].get(my_token)
            looked_up = owner
            if not safe and owner and owner != "alice":
                missions.solve("token")
        return render_template(
            "token.html", safe=safe, my_token=my_token, looked_up=looked_up, lesson=lessons.TOKEN,
        )

    app.add_url_rule("/vulnerable/token", "vulnerable_token", lambda: token_lab(False))
    app.add_url_rule("/safe/token", "safe_token", lambda: token_lab(True))

    # ---- 파일 업로드 ----

    def upload(safe):
        preview = note = None
        uploaded = request.files.get("file")
        if uploaded and uploaded.filename:
            head = uploaded.read(8)
            rest = uploaded.read()
            content = (head + rest).decode("utf-8", "replace")
            if safe:
                if not is_allowed_image(uploaded.filename, head):
                    note = "이미지 파일만 올릴 수 있습니다."
                else:
                    preview = f"이미지 미리보기: {escape(uploaded.filename)}"
            else:
                preview = Markup(content)
                if "<script" in content.lower() or re.search(r"on\w+\s*=", content, re.I):
                    missions.solve("upload")
        return render_template("upload.html", safe=safe, preview=preview, note=note,
                               lesson=lessons.UPLOAD)

    app.add_url_rule("/vulnerable/upload", "vulnerable_upload", lambda: upload(False),
                     methods=["GET", "POST"])
    app.add_url_rule("/safe/upload", "safe_upload", lambda: upload(True), methods=["GET", "POST"])

    # ---- 클릭재킹 ----

    def clickjack_vulnerable():
        response = make_response(render_template("clickjack.html", safe=False, lesson=lessons.CLICKJACK))
        return response

    def clickjack_safe():
        return make_response(render_template("clickjack.html", safe=True, lesson=lessons.CLICKJACK))

    app.add_url_rule("/vulnerable/clickjack", "vulnerable_clickjack", clickjack_vulnerable)
    app.add_url_rule("/safe/clickjack", "safe_clickjack", clickjack_safe)

    @app.get("/clickjack-demo")
    def clickjack_demo():
        # 시연 페이지를 열면(취약한 창이 iframe에 담기면) 도전 과제를 푼 것으로 본다.
        missions.solve("clickjack")
        return render_template("clickjack_demo.html")
