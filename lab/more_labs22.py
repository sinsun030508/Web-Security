"""추가 실습 22차: 로그아웃 뒤에도 살아 있는 세션, 쿠폰 중복 적용.

세션과 결제는 요청마다 새로 만드는 흉내다. 저장하는 것은 없다.
"""

from flask import render_template, request

from lab import lessons

# ---- 로그아웃 뒤 세션 ----

COPIED_SID = "sess-7Qm2-demo"
WELCOME = "alice 님의 계정 화면입니다 (연습용 가짜)."
EXPIRED = "만료된 세션입니다. 다시 로그인하세요."
UNKNOWN = "로그인하지 않았습니다."


def account_unsafe(sid: str) -> str:
    """일부러 취약하게: 로그아웃해도 서버의 세션 목록에서 지우지 않는다."""
    sessions = {COPIED_SID: "alice"}  # 로그아웃: 브라우저 쿠키만 지웠다
    return WELCOME if sid in sessions else UNKNOWN


def account_safe(sid: str) -> str:
    """안전하게: 로그아웃할 때 서버에서도 세션을 지운다."""
    sessions = {COPIED_SID: "alice"}
    sessions.pop(COPIED_SID, None)  # 로그아웃
    if sid == COPIED_SID:
        return EXPIRED
    return WELCOME if sid in sessions else UNKNOWN


# ---- 쿠폰 중복 ----

PRICE = 10_000
OFF = 1_000
CODE = "WELCOME1000"


def total_unsafe(codes: list[str]) -> int:
    """일부러 취약하게: 글자가 똑같은 것만 중복으로 보고, 확인은 대소문자를 무시한다."""
    used = set(codes)
    valid = [c for c in used if c.strip().upper() == CODE]
    return max(0, PRICE - OFF * len(valid))


def total_safe(codes: list[str]) -> int:
    """안전하게: 먼저 같은 모양으로 바꾼 뒤 중복을 없앤다."""
    used = {c.strip().upper() for c in codes}
    valid = [c for c in used if c == CODE]
    return max(0, PRICE - OFF * len(valid))


def split_codes(text: str) -> list[str]:
    return [c for c in text.split(",") if c.strip()][:20]


def register(app, query, missions):
    def logout(safe):
        sid = request.args.get("sid", "").strip()[:60]
        result = None
        if sid:
            result = (account_safe if safe else account_unsafe)(sid)
            if not safe and result == WELCOME:
                missions.solve("logout")
        return render_template("logout.html", safe=safe, sid=sid, result=result,
                               copied=COPIED_SID, lesson=lessons.LOGOUT)

    def coupon(safe):
        codes = request.args.get("codes", "")[:200]
        total = None
        if split_codes(codes):
            total = (total_safe if safe else total_unsafe)(split_codes(codes))
            if not safe and total < PRICE - OFF:
                missions.solve("coupon")
        return render_template("coupon.html", safe=safe, codes=codes, total=total,
                               price=PRICE, off=OFF, code=CODE, lesson=lessons.COUPON)

    for key, view in (("logout", logout), ("coupon", coupon)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
