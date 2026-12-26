"""공격 심화 22차분. 형식은 deep_more.py와 같다."""

from .deep_more import TEMPLATE, _meta
from .more_labs22 import account_safe, account_unsafe, split_codes, total_safe, total_unsafe

TOPICS = {
    "pwchange": ("비밀번호 변경 뒤 세션 심화", "비밀번호를 바꿔도 다른 기기가 남는 문제.", "중간", "A07", TEMPLATE),
    "coupon": ("쿠폰 중복 심화", "비교 기준이 엇갈려 할인이 쌓이는 문제.", "중간", "A04", TEMPLATE),
}

DEMO_META = {
    "pwchange": _meta("pwchange", "보낼 세션 ID", "sess-9Kd4-phone", "비밀번호 변경 실습"),
    "coupon": _meta("coupon", "쿠폰 코드(쉼표로 구분)", "WELCOME1000,welcome1000", "쿠폰 실습"),
}

PAGES = {
    "pwchange": {
        "lead": "비밀번호를 바꾸는 까닭은 **남을 내보내기 위해서**입니다. 기존 세션을 안 끊으면 목적을 못 이룹니다.",
        "how": "로그인한 뒤에는 비밀번호가 아니라 세션 ID로 확인합니다. 비밀번호만 바꾸면 세션은 그대로입니다.",
        "example": ("Cookie: session=", "sess-9Kd4-phone", ""),
        "types": [("다른 기기", "휴대폰·PC방에 남은 로그인"), ("재설정", "비밀번호 찾기 뒤에도 유지"),
                  ("API 토큰", "오래 사는 토큰이 남음")],
        "steps": [("먼저 로그인", "훔친 비밀번호로 들어간다."), ("변경 기다리기", "사용자가 비밀번호를 바꾼다."),
                  ("계속 사용", "갖고 있던 세션으로 요청한다.")],
        "harms": [("계정 탈취 지속", "바꿔도 쫓아내지 못함"), ("정보 유출", "이후 활동까지 보임")],
        "fix": "비밀번호를 바꾸거나 재설정하면 다른 세션과 토큰을 모두 무효화하고, 기기 목록을 보여 줍니다.",
        "bad": 'user.password = new_hash  # 세션은 그대로',
        "good": 'user.password = new_hash\nsessions.delete_all(user, keep=current_sid)',
        "checks": ["다른 브라우저로 로그인한 뒤 비밀번호를 바꿔 본다", "재설정 때도 같은지 확인한다", "모든 기기에서 로그아웃 기능을 둔다"],
        "demo_note": "`sess-9Kd4-phone`을 넣어 두 결과를 비교해 보세요.",
        "next": ("oldcookie", "옛 쿠키"),
    },
    "coupon": {
        "lead": "**중복 검사와 유효성 검사가 다른 기준**을 쓰면 그 틈으로 여러 번 통과합니다.",
        "how": "`set()`은 대소문자를 구별하는데, 쿠폰 확인은 `upper()`로 무시합니다.",
        "example": ("codes=", "WELCOME1000,welcome1000", ""),
        "types": [("대소문자", "같은 코드의 다른 모양"), ("섞어 쓰기", "`Welcome1000`처럼"), ("유니코드", "비슷하게 생긴 글자")],
        "steps": [("정상 사용", "쿠폰을 한 번 쓴다."), ("모양 바꾸기", "대문자와 소문자를 섞어 더 적는다."),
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


def _demo_pwchange(payload):
    sid = payload.strip()[:60]
    return {"code_label": "보낸 세션 ID", "code": sid, "vuln": account_unsafe(sid), "safe": account_safe(sid)}


def _demo_coupon(payload):
    text = payload[:200]
    codes = split_codes(text)
    return {"code_label": "적은 코드", "code": text,
            "vuln": f"결제 금액 {total_unsafe(codes):,}원", "safe": f"결제 금액 {total_safe(codes):,}원"}


DEMOS = {"pwchange": _demo_pwchange, "coupon": _demo_coupon}
