"""추가 실습 12차: OAuth redirect_uri 검사 우회, 타이밍 공격.

인증 서버와 응답 시간은 흉내다. 바깥으로 보내는 것은 없다.
"""

import hmac
from urllib.parse import urlsplit

from flask import render_template, request

from lab import lessons

APP_ORIGIN = "https://app.example"
REGISTERED_URI = "https://app.example/callback"
AUTH_CODE = "code-7f3a(흉내)"
PIN = "7391"  # 흉내용 비밀 번호
REJECTED = "등록되지 않은 주소라 거절했습니다."


def authorize_unsafe(redirect_uri: str) -> str:
    """일부러 취약하게: 앞부분이 같으면 허용한다."""
    if not redirect_uri.startswith(APP_ORIGIN):
        return REJECTED
    return f"{redirect_uri} 로 인증 코드 {AUTH_CODE}를 보냅니다."


def authorize_safe(redirect_uri: str) -> str:
    """안전하게: 등록해 둔 주소와 글자 하나까지 같아야 한다."""
    if redirect_uri != REGISTERED_URI:
        return REJECTED
    return f"{redirect_uri} 로 인증 코드 {AUTH_CODE}를 보냅니다."


def host_of(url: str):
    try:
        # 브라우저는 http(s) 주소의 \\를 /로 읽고, 도메인 끝의 점은 같은 곳을 뜻한다.
        host = urlsplit(url.replace("\\", "/")).hostname
        return host.rstrip(".") if host else host
    except ValueError:
        return None


def check_pin_unsafe(guess: str):
    """일부러 취약하게: 틀린 자리에서 바로 멈춘다. (맞았는지, 흉내 낸 응답 시간 ms)를 돌려준다."""
    elapsed = 10
    for mine, real in zip(guess, PIN):
        if mine != real:
            return False, elapsed
        elapsed += 10
    return guess == PIN, elapsed


def check_pin_safe(guess: str):
    """안전하게: 어디가 틀렸든 같은 시간이 걸리는 비교를 쓴다."""
    return hmac.compare_digest(guess.encode(), PIN.encode()), 50


def register(app, query, missions):
    def oauth(safe):
        uri = request.args.get("redirect_uri", "").strip()[:200]
        result = None
        if uri:
            result = (authorize_safe if safe else authorize_unsafe)(uri)
            host = host_of(uri)
            if not safe and result != REJECTED and host and host != "app.example":
                missions.solve("oauth")
        return render_template("oauth.html", safe=safe, uri=uri, result=result, lesson=lessons.OAUTH)

    def timing(safe):
        guess = request.args.get("pin", "").strip()[:8]
        result = None
        if guess:
            ok, elapsed = (check_pin_safe if safe else check_pin_unsafe)(guess)
            result = f"{'맞았습니다' if ok else '틀렸습니다'}. 응답 시간 {elapsed}ms"
            if ok and not safe:
                missions.solve("timing")
        return render_template("timing.html", safe=safe, guess=guess, result=result,
                               lesson=lessons.TIMING)

    for key, view in (("oauth", oauth), ("timing", timing)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
