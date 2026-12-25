"""공격 심화 22차분. 형식은 deep_more.py와 같다."""

from .deep_more import TEMPLATE, _meta
from .more_labs22 import account_safe, account_unsafe, split_codes, total_safe, total_unsafe

TOPICS = {
    "logout": ("로그아웃 세션 심화", "로그아웃해도 서버가 세션을 기억하는 문제.", "중간", "A07", TEMPLATE),
    "coupon": ("쿠폰 중복 심화", "비교 기준이 엇갈려 할인이 쌓이는 문제.", "중간", "A04", TEMPLATE),
}

DEMO_META = {
    "logout": _meta("logout", "보낼 세션 ID", "sess-7Qm2-demo", "로그아웃 실습"),
    "coupon": _meta("coupon", "쿠폰 코드(쉼표로 구분)", "WELCOME1000,welcome1000", "쿠폰 실습"),
}

PAGES = {
    "logout": {
        "lead": "로그아웃은 **서버가 세션을 버려야** 끝납니다. 쿠키를 지우는 것만으로는 부족합니다.",
        "how": "쿠키는 브라우저의 사본일 뿐입니다. 같은 값을 다시 보내면 서버는 구별하지 못합니다.",
        "example": ("Cookie: session=", "sess-7Qm2-demo", ""),
        "types": [("서버 미삭제", "로그아웃 뒤에도 유효"), ("만료 없음", "몇 달 뒤에도 유효"),
                  ("비밀번호 변경", "다른 기기 세션이 남음")],
        "steps": [("ID 확보", "로그인한 상태의 세션 ID를 적는다."), ("로그아웃", "정상적으로 나간다."),
                  ("다시 보내기", "적어 둔 ID로 요청한다.")],
        "harms": [("계정 도용", "훔친 세션이 계속 쓰임"), ("공용 PC", "뒤에 앉은 사람이 접속")],
        "fix": "로그아웃과 비밀번호 변경 때 서버에서 세션을 무효화하고, 만료 시간을 둡니다.",
        "bad": 'response.delete_cookie("session")  # 쿠키만 지움',
        "good": 'sessions.pop(sid, None)\nresponse.delete_cookie("session")',
        "checks": ["로그아웃 뒤 옛 쿠키로 접속해 본다", "세션에 만료 시간을 둔다", "비밀번호를 바꾸면 모든 세션을 끊는다"],
        "demo_note": "`sess-7Qm2-demo`를 넣어 두 결과를 비교해 보세요.",
        "next": ("oldcookie", "옛 쿠키"),
    },
    "coupon": {
        "lead": "**중복 검사와 유효성 검사가 다른 기준**을 쓰면 그 틈으로 여러 번 통과합니다.",
        "how": "`set()`은 대소문자를 구별하는데, 쿠폰 확인은 `upper()`로 무시합니다.",
        "example": ("codes=", "WELCOME1000,welcome1000", ""),
        "types": [("대소문자", "같은 코드의 다른 모양"), ("앞뒤 공백", "`A`와 `A `"), ("유니코드", "비슷하게 생긴 글자")],
        "steps": [("정상 사용", "쿠폰을 한 번 쓴다."), ("모양 바꾸기", "소문자나 공백을 섞어 더 적는다."),
                  ("금액 확인", "할인이 쌓였는지 본다.")],
        "harms": [("금전 손실", "할인이 무한히 쌓임"), ("정책 우회", "1인 1회 제한이 무너짐")],
        "fix": "입력을 먼저 한 모양으로 바꾼 뒤 검사하고, 사용 기록도 같은 모양으로 저장합니다.",
        "bad": 'used = set(codes)\nvalid = [c for c in used if c.upper() == CODE]',
        "good": 'used = {c.strip().upper() for c in codes}\nvalid = [c for c in used if c == CODE]',
        "checks": ["정규화를 가장 먼저 한다", "사용 횟수를 서버에 기록한다", "DB에 중복 금지 제약을 둔다"],
        "demo_note": "`WELCOME1000,WELCOME1000`과 `WELCOME1000,welcome1000`을 비교해 보세요.",
        "next": ("negative", "음수 송금"),
    },
}


def _demo_logout(payload):
    sid = payload.strip()[:60]
    return {"code_label": "보낸 세션 ID", "code": sid, "vuln": account_unsafe(sid), "safe": account_safe(sid)}


def _demo_coupon(payload):
    text = payload[:200]
    codes = split_codes(text)
    return {"code_label": "적은 코드", "code": text,
            "vuln": f"결제 금액 {total_unsafe(codes):,}원", "safe": f"결제 금액 {total_safe(codes):,}원"}


DEMOS = {"logout": _demo_logout, "coupon": _demo_coupon}
