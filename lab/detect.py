"""공격 탐지 로그: 들어오는 요청에서 공격에 흔한 패턴을 찾아 기록한다.

실제 서비스의 침입 탐지(IDS)나 웹 방화벽(WAF)이 하는 일을 아주 단순하게 흉내 낸 것이다.
탐지는 보조 수단이며, 근본 수정(이스케이프·자리표시자 등)을 대신하지 못한다.
"""

import re
import time
from collections import deque

from flask import render_template, request

from lab.missions import SCANNER_USER_AGENT

# (이름, 정규식, 심각도, 설명)
RULES = [
    ("SQL 인젝션 징후", re.compile(r"union\s+select|\bor\s+(['\"]?)\w+\1\s*=|'\s*--|--\s|substr\s*\(", re.I),
     "높음", "SQL 명령에 쓰이는 표현이 입력값에 들어 있습니다."),
    ("XSS 징후", re.compile(r"<script|onerror\s*=|onload\s*=|<svg|<img[^>]*=", re.I),
     "높음", "스크립트를 실행하려는 HTML이 입력값에 들어 있습니다."),
    ("템플릿 인젝션 징후", re.compile(r"\{\{.*\}\}"),
     "중간", "템플릿 문법 `{{ }}`이 입력값에 들어 있습니다."),
    ("경로 조작 징후", re.compile(r"\.\./|\.\.\\"),
     "중간", "상위 폴더로 올라가는 `../`가 입력값에 들어 있습니다."),
    ("명령어 주입 징후", re.compile(r";\s*\w|&&|\|\||`"),
     "높음", "명령을 이어 붙이는 문자가 입력값에 들어 있습니다."),
]
EVENTS = deque(maxlen=50)


def inspect(method, path, values):
    for field, value in values:
        for name, pattern, severity, why in RULES:
            if pattern.search(value):
                EVENTS.appendleft({
                    "time": time.strftime("%H:%M:%S"),
                    "method": method, "path": path, "field": field,
                    "rule": name, "severity": severity, "why": why,
                    "sample": value[:80],
                })
                break  # 한 값에 규칙 하나만 기록


def register(app):
    @app.before_request
    def detect_attacks():
        # 점검 기능이 보낸 요청과 로그 화면 자체는 기록하지 않는다.
        if request.headers.get("User-Agent") == SCANNER_USER_AGENT:
            return
        # /tools·/deep·/packets·/page·/code 는 일부러 공격 문자열을 넣어 보고 보여 주는 곳이라 기록하지 않는다.
        if request.path.startswith(("/logs", "/static", "/captures", "/tools", "/deep", "/packets", "/page", "/code")):
            return
        values = list(request.args.items()) + list(request.form.items())
        inspect(request.method, request.path, [(k, v) for k, v in values if k != "csrf_token"])

    @app.get("/logs")
    def logs():
        if request.args.get("clear"):
            EVENTS.clear()
        return render_template("logs.html", events=list(EVENTS), rules=RULES)
