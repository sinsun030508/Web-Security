"""추가 실습 22차: 비밀번호를 바꿔도 남는 세션, 쿠폰 중복 적용.

세션과 결제는 요청마다 새로 만드는 흉내다. 저장하는 것은 없다.
"""

from flask import render_template, request

from lab import lessons

# ---- 비밀번호 변경 뒤 다른 기기의 세션 ----

OTHER_SID = "sess-9Kd4-phone"  # 공격자 기기에 남은 세션
MY_SID = "sess-2Ha8-laptop"  # alice가 비밀번호를 바꾼 기기
WELCOME = "alice 님의 계정 화면입니다 (연습용 가짜)."
EXPIRED = "만료된 세션입니다. 다시 로그인하세요."
UNKNOWN = "로그인하지 않았습니다."


def account_unsafe(sid: str) -> str:
    """일부러 취약하게: 비밀번호만 바꾸고 세션 목록은 그대로 둔다."""
    sessions = {OTHER_SID: "alice", MY_SID: "alice"}  # 비밀번호 변경: 세션은 그대로
    return WELCOME if sid in sessions else UNKNOWN


def account_safe(sid: str) -> str:
    """안전하게: 비밀번호를 바꾸면 지금 기기 말고는 모두 로그아웃시킨다."""
    sessions = {OTHER_SID: "alice", MY_SID: "alice"}
    sessions = {key: user for key, user in sessions.items() if key == MY_SID}  # 비밀번호 변경
    if sid == OTHER_SID:
        return EXPIRED
    return WELCOME if sid in sessions else UNKNOWN


# ---- 쿠폰 중복 ----

PRICE = 10_000
OFF = 1_000
CODE = "WELCOME1000"


def total_unsafe(codes: list[str]) -> int:
    """일부러 취약하게: 글자가 똑같은 것만 중복으로 보고, 확인은 대소문자를 무시한다."""
    used = set(codes)
    valid = [c for c in used if c.upper() == CODE]
    return max(0, PRICE - OFF * len(valid))


def total_safe(codes: list[str]) -> int:
    """안전하게: 먼저 같은 모양으로 바꾼 뒤 중복을 없앤다."""
    used = {c.strip().upper() for c in codes}
    valid = [c for c in used if c == CODE]
    return max(0, PRICE - OFF * len(valid))


def split_codes(text: str) -> list[str]:
    return [c.strip() for c in text.split(",") if c.strip()][:20]


def register(app, query, missions):
    def pwchange(safe):
        sid = request.args.get("sid", "").strip()[:60]
        result = None
        if sid:
            result = (account_safe if safe else account_unsafe)(sid)
            if not safe and result == WELCOME:
                missions.solve("pwchange")
        return render_template("pwchange.html", safe=safe, sid=sid, result=result,
                               other=OTHER_SID, lesson=lessons.PWCHANGE)

    def coupon(safe):
        codes = request.args.get("codes", "")[:200]
        total = None
        if split_codes(codes):
            total = (total_safe if safe else total_unsafe)(split_codes(codes))
            if not safe and total < PRICE - OFF:
                missions.solve("coupon")
        return render_template("coupon.html", safe=safe, codes=codes, total=total,
                               price=PRICE, off=OFF, code=CODE, lesson=lessons.COUPON)

    for key, view in (("pwchange", pwchange), ("coupon", coupon)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
