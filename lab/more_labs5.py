"""추가 실습 5차: 재설정 링크 변조, HTTP 헤더 주입, 쿠폰 중복 사용.

메일·헤더·결제는 모두 화면에 보여 주기만 하고 실제로 보내거나 저장하지 않는다.
"""

import re
from urllib.parse import unquote

from flask import render_template, request

from lab import lessons

SITE_HOST = "shop.example"
RESET_TOKEN = "practice-reset-token"
COUPON = 5000


def reset_link_unsafe(host: str) -> str:
    """일부러 취약하게: 요청의 Host 값을 그대로 링크에 쓴다."""
    return f"https://{host}/reset?token={RESET_TOKEN}"


def reset_link_safe(host: str) -> str:
    """안전하게: 서버 설정에 적어 둔 주소만 쓴다."""
    return f"https://{SITE_HOST}/reset?token={RESET_TOKEN}"


def headers_unsafe(lang: str) -> str:
    """일부러 취약하게: 한 번 더 디코딩한 값을 그대로 헤더에 붙인다."""
    value = unquote(lang)
    return f"HTTP/1.1 200 OK\r\nSet-Cookie: lang={value}\r\nContent-Type: text/html"


def headers_safe(lang: str):
    """안전하게: 줄바꿈이 있으면 거부(None)한다."""
    value = unquote(lang)
    if "\r" in value or "\n" in value:
        return None
    return f"HTTP/1.1 200 OK\r\nSet-Cookie: lang={value}\r\nContent-Type: text/html"


def redeem_unsafe(count: int) -> int:
    """일부러 취약하게: 모든 요청이 '사용 전'을 확인한 뒤에야 '사용함'을 기록한다."""
    used = False
    passed = [not used for _ in range(count)]
    used = True
    return sum(passed) * COUPON


def redeem_safe(count: int) -> int:
    """안전하게: 확인과 기록을 한 번에 해서 첫 요청만 통과한다."""
    used = False
    total = 0
    for _ in range(count):
        if not used:
            used = True
            total += COUPON
    return total


def clamp_count(text: str) -> int:
    """동시에 보낼 요청 수는 1~10. 숫자가 아니면 1."""
    text = text.strip()
    if not text.isdecimal():
        return 1
    # 아주 긴 숫자는 int()로 바꾸지 않고 바로 최댓값으로 본다.
    return 10 if len(text.lstrip("0")) > 2 else min(max(int(text), 1), 10)


def register(app, query, missions):
    # ---- 재설정 링크 변조(Host 헤더) ----

    def hostreset(safe):
        host = request.args.get("host", "").strip()[:100]
        link = None
        if host:
            link = (reset_link_safe if safe else reset_link_unsafe)(host)
            if not safe and host.lower().split(":")[0] == "evil.example":  # 대소문자·포트는 같은 곳
                missions.solve("hostreset")
        return render_template("hostreset.html", safe=safe, host=host, link=link,
                               lesson=lessons.HOSTRESET)

    # ---- HTTP 헤더 주입 ----

    def crlf(safe):
        lang = request.args.get("lang", "")[:300]
        head = rejected = None
        if lang:
            if safe:
                head = headers_safe(lang)
                rejected = head is None
            else:
                head = headers_unsafe(lang)
                if re.search(r"\nset-cookie:\s*admin=", head, re.I):  # 헤더 이름은 대소문자를 안 가림
                    missions.solve("crlf")
        return render_template("crlf.html", safe=safe, lang=lang, head=head, rejected=rejected,
                               lesson=lessons.CRLF)

    # ---- 쿠폰 중복 사용(경쟁 상태) ----

    def race(safe):
        raw = request.args.get("count", "")
        total = None
        count = clamp_count(raw)
        if raw:
            total = (redeem_safe if safe else redeem_unsafe)(count)
            if not safe and total > COUPON:
                missions.solve("race")
        return render_template("race.html", safe=safe, count=count, total=total,
                               coupon=COUPON, lesson=lessons.RACE)

    for key, view in (("hostreset", hostreset), ("crlf", crlf), ("race", race)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
