"""공격 심화 21차분. 형식은 deep_more.py와 같다."""

from .deep_more import TEMPLATE, _meta
from .more_labs21 import SECRET_PATH, browse_safe, browse_unsafe, describe_transfer

TOPICS = {
    "negative": ("음수 송금 심화", "마이너스 금액으로 남의 돈을 가져오는 공격.", "높음", "A04", TEMPLATE),
    "robots": ("robots.txt 정보 노출 심화", "숨기려고 적은 목록이 안내판이 되는 문제.", "낮음", "A05", TEMPLATE),
}

DEMO_META = {
    "negative": _meta("negative", "보낼 금액", "-30000", "음수 송금 실습"),
    "robots": _meta("robots", "열 주소", "/robots.txt", "robots.txt 실습"),
}

PAGES = {
    "negative": {
        "lead": "금액의 **부호와 범위를 확인하지 않으면**, 보내는 기능이 빼앗는 기능이 됩니다.",
        "how": "`내 잔액 - 금액`에 음수를 넣으면 더하기가 됩니다. 화면에서 막아도 요청은 고칠 수 있습니다.",
        "example": ("amount=", "-30000", ""),
        "types": [("음수", "방향이 뒤집힘"), ("0과 소수", "수수료 계산의 빈틈"), ("아주 큰 수", "넘침이나 반올림 오류")],
        "steps": [("정상 요청", "작은 금액을 보내 본다."), ("부호 바꾸기", "금액 앞에 `-`를 붙인다."),
                  ("잔액 확인", "내 잔액이 늘었는지 본다.")],
        "harms": [("금전 피해", "남의 잔액이 빠짐"), ("재고·점수 조작", "수량 음수도 같은 원리")],
        "fix": "서버에서 금액이 0보다 크고 한도 이하인지 확인하고, 잔액 변경은 한 번에(트랜잭션) 처리합니다.",
        "bad": 'if amount <= balance:\n    move(amount)',
        "good": 'if 0 < amount <= balance:\n    move(amount)',
        "checks": ["음수·0·최댓값을 시험한다", "화면의 제한을 믿지 않는다", "금액은 정수(원)로 다룬다"],
        "demo_note": "`1000`, `-30000`, `999999`를 넣어 비교해 보세요.",
        "next": ("price", "가격 조작"),
    },
    "robots": {
        "lead": "`robots.txt`는 검색 로봇에게 하는 **부탁**이지 잠금이 아닙니다. 누구나 읽을 수 있습니다.",
        "how": "숨기고 싶은 주소를 적으면 공격자에게 목록을 주는 셈입니다.",
        "example": ("Disallow: ", SECRET_PATH, ""),
        "types": [("robots.txt", "금지 목록"), ("사이트맵", "주소 목록"), ("소스 주석", "남겨 둔 주소")],
        "steps": [("파일 읽기", "`/robots.txt`를 연다."), ("주소 따라가기", "적힌 곳을 방문한다."),
                  ("자료 확인", "로그인 없이 열리는지 본다.")],
        "harms": [("자료 유출", "백업·관리 화면 접근"), ("공격 단서", "내부 구조를 알려 줌")],
        "fix": "비밀 화면은 로그인과 권한으로 막고, 백업 파일은 웹 폴더 밖에 둡니다.",
        "bad": 'Disallow: /backup-7d1f   # 이걸로 숨겼다고 생각함',
        "good": '@app.route("/backup-7d1f")\n@admin_required\ndef backups(): ...',
        "checks": ["robots.txt에 비밀 주소를 적지 않는다", "주소를 몰라야 안전한 설계를 피한다", "백업은 밖에 보관한다"],
        "demo_note": "`/robots.txt`를 먼저 열고, 거기 적힌 주소를 넣어 보세요.",
        "next": ("access", "접근 제어"),
    },
}


def _demo_negative(payload):
    text = payload.strip()[:12]

    def show(result):
        return f"{result[0]} 내 잔액 {result[1]:,}원, 상대 잔액 {result[2]:,}원"

    return {"code_label": "보낸 금액", "code": text,
            "vuln": show(describe_transfer(text, False)), "safe": show(describe_transfer(text, True))}


def _demo_robots(payload):
    path = payload.strip()[:100]
    return {"code_label": "연 주소", "code": path, "vuln": browse_unsafe(path), "safe": browse_safe(path)}


DEMOS = {"negative": _demo_negative, "robots": _demo_robots}
