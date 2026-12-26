"""추가 실습 21차: 음수 송금, robots.txt로 알려 준 비밀 주소.

잔액과 페이지는 요청마다 새로 만드는 흉내다. 저장하는 것은 없다.
"""

import re

from flask import render_template, request

from lab import lessons

# ---- 음수 송금 ----

START = 10_000
OTHER_START = 50_000
AMOUNT_RE = re.compile(r"-?[0-9]{1,7}")
BAD_AMOUNT = "금액은 숫자로 적으세요."
TOO_MUCH = "잔액이 모자랍니다."
NOT_POSITIVE = "1원 이상만 보낼 수 있습니다."


def transfer_unsafe(amount: int):
    """일부러 취약하게: 잔액보다 큰지만 본다. (안내, 내 잔액, 상대 잔액)."""
    if amount > START:
        return TOO_MUCH, START, OTHER_START
    return f"{amount:,}원을 보냈습니다.", START - amount, OTHER_START + amount


def transfer_safe(amount: int):
    """안전하게: 0보다 크고 잔액 이하일 때만 보낸다."""
    if amount <= 0:
        return NOT_POSITIVE, START, OTHER_START
    if amount > START:
        return TOO_MUCH, START, OTHER_START
    return f"{amount:,}원을 보냈습니다.", START - amount, OTHER_START + amount


def describe_transfer(text: str, safe: bool):
    """입력 글자를 받아 (안내, 내 잔액, 상대 잔액). 숫자가 아니면 잔액은 그대로."""
    if not AMOUNT_RE.fullmatch(text):
        return BAD_AMOUNT, START, OTHER_START
    return (transfer_safe if safe else transfer_unsafe)(int(text))


# ---- robots.txt ----

SECRET_PATH = "/backup-7d1f"
ROBOTS = f"User-agent: *\nDisallow: /cart\nDisallow: {SECRET_PATH}\n"
BACKUP_PAGE = "백업 파일 목록: members-2026.sql (연습용 가짜)"
NEED_LOGIN = "관리자 로그인이 필요합니다."
NOT_FOUND = "없는 페이지입니다."


def browse_unsafe(path: str) -> str:
    """일부러 취약하게: 주소를 아는 사람은 누구나 볼 수 있다."""
    if path == "/robots.txt":
        return ROBOTS
    return BACKUP_PAGE if path == SECRET_PATH else NOT_FOUND


def browse_safe(path: str) -> str:
    """안전하게: robots.txt에 적지 않고, 화면 자체를 로그인으로 막는다."""
    if path == "/robots.txt":
        return "User-agent: *\nDisallow: /cart\n"
    return NEED_LOGIN if path == SECRET_PATH else NOT_FOUND


def register(app, query, missions):
    def negative(safe):
        amount = request.args.get("amount", "").strip()[:12]
        result = None
        if amount:
            result = describe_transfer(amount, safe)
            if not safe and result[1] > START:
                missions.solve("negative")
        return render_template("negative.html", safe=safe, amount=amount, result=result,
                               start=START, other=OTHER_START, lesson=lessons.NEGATIVE)

    def robots(safe):
        path = request.args.get("path", "").strip()[:100]
        result = None
        if path:
            result = (browse_safe if safe else browse_unsafe)(path)
            if not safe and result == BACKUP_PAGE:
                missions.solve("robots")
        return render_template("robots.html", safe=safe, path=path, result=result,
                               lesson=lessons.ROBOTS_LAB)

    for key, view in (("negative", negative), ("robots", robots)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
