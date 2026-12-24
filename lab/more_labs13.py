"""추가 실습 13차: IP 헤더 위조로 시도 제한 우회, 정규식 폭주(ReDoS).

헤더와 정규식 처리 시간은 흉내다. 느린 정규식을 실제로 돌리지 않는다.
"""

import re

from flask import render_template, request

from lab import lessons

CONNECTION_IP = "203.0.113.9"  # 공격자가 실제로 접속한 주소(문서용 대역)
FAILED = {CONNECTION_IP: 3}  # 이미 3번 틀렸다
LIMIT = 3
BLOCKED = "시도 횟수를 넘어 막혔습니다."
MAX_STEPS = 10**9
MAX_TEXT = 60
TOO_LONG = f"{MAX_TEXT}자까지만 됩니다. a를 줄이고 끝에 다른 글자를 넣어 보세요."
SLOW_STEPS = 10**6


def attempt_unsafe(forwarded_for: str):
    """일부러 취약하게: 요청이 적어 온 X-Forwarded-For를 접속 주소로 믿는다. (주소, 결과)."""
    ip = forwarded_for.split(",")[0].strip() or CONNECTION_IP
    if FAILED.get(ip, 0) >= LIMIT:
        return ip, BLOCKED
    return ip, "비밀번호를 한 번 더 확인합니다."


def attempt_safe(forwarded_for: str):
    """안전하게: 실제 접속 주소로만 센다. 헤더는 보지 않는다."""
    ip = CONNECTION_IP
    if FAILED.get(ip, 0) >= LIMIT:
        return ip, BLOCKED
    return ip, "비밀번호를 한 번 더 확인합니다."


def steps_unsafe(text: str) -> int:
    """`^(a+)+$`가 되돌아가며 해 보는 횟수를 흉내 낸다. 실패할 때 a 하나마다 두 배가 된다."""
    head = re.match(r"a*", text).group()
    if len(head) == len(text):
        return len(text)
    return min(2 ** len(head), MAX_STEPS)


def steps_safe(text: str) -> int:
    """`^a+$`는 글자를 한 번씩만 보고, 맞지 않는 글자에서 바로 멈춘다."""
    head = re.match(r"a*", text).group()
    return min(len(head) + 1, len(text))


def describe(steps: int) -> str:
    if steps >= MAX_STEPS:
        return "10억 번 이상"
    return f"약 {steps:,}번"


def register(app, query, missions):
    def xff(safe):
        value = request.args.get("xff", "").strip()[:100]
        ip, result = (attempt_safe if safe else attempt_unsafe)(value)
        if value and not safe and result != BLOCKED:
            missions.solve("xff")
        return render_template("xff.html", safe=safe, value=value, ip=ip, result=result,
                               lesson=lessons.XFF)

    def redos(safe):
        text = request.args.get("text", "").strip()
        result = None
        if len(text) > MAX_TEXT:  # 잘라 내면 끝 글자가 사라지므로 거절한다
            text, result = text[:MAX_TEXT], TOO_LONG
        elif text:
            steps = (steps_safe if safe else steps_unsafe)(text)
            result = f"정규식이 {describe(steps)} 확인합니다."
            if steps >= SLOW_STEPS:
                result += " a가 하나 늘 때마다 걸리는 시간이 두 배가 되어, 서버가 점점 오래 멈춥니다."
                if not safe:
                    missions.solve("redos")
        return render_template("redos.html", safe=safe, text=text, result=result,
                               lesson=lessons.REDOS)

    for key, view in (("xff", xff), ("redos", redos)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
