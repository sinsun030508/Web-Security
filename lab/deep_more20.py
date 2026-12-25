"""공격 심화 20차분. 형식은 deep_more.py와 같다."""

from .deep_more import TEMPLATE, _meta
from .more_labs20 import (OLD_COOKIE, cookie_value, referer_safe, referer_unsafe, visit_after_logout_safe,
                          visit_after_logout_unsafe, what_server_got)

TOPICS = {
    "oldcookie": ("로그아웃 후 세션 재사용 심화", "로그아웃한 뒤에도 옛 쿠키가 통하는 문제.", "높음", "A07", TEMPLATE),
    "refleak": ("Referer 토큰 유출 심화", "주소에 담긴 비밀 값이 바깥 서버 기록에 남는 문제.", "중간", "A05", TEMPLATE),
}

DEMO_META = {
    "oldcookie": _meta("oldcookie", "로그아웃 뒤에 보낼 쿠키 값", OLD_COOKIE, "로그아웃 후 세션 실습"),
    "refleak": _meta("refleak", "재설정 화면에 들어간 이미지 주소", "https://evil.example/pixel.png",
                     "Referer 유출 실습"),
}

PAGES = {
    "oldcookie": {
        "lead": "로그아웃 버튼이 **브라우저의 쿠키만 지우면**, 미리 복사해 둔 쿠키는 계속 통합니다.",
        "how": "서버가 아직 그 세션을 기억하기 때문입니다. 공용 PC나 가로챈 쿠키에서 문제가 됩니다.",
        "example": ("Cookie: session=", OLD_COOKIE, ""),
        "types": [("삭제 누락", "서버 저장소에서 세션을 지우지 않음"), ("긴 만료", "토큰이 며칠씩 유효"),
                  ("서명 토큰", "JWT는 따로 차단 목록이 없으면 만료까지 통함")],
        "steps": [("쿠키 확보", "로그인 중인 쿠키를 복사한다."), ("로그아웃 기다림", "피해자가 로그아웃한다."),
                  ("다시 사용", "옛 쿠키를 넣어 접속한다.")],
        "harms": [("계정 접근", "로그아웃해도 안전하지 않음"), ("대응 불가", "비밀번호를 바꿔도 세션이 남을 수 있음")],
        "fix": "로그아웃과 비밀번호 변경 때 서버에서 세션을 무효로 만들고, 만료를 짧게 둡니다.",
        "bad": 'response.delete_cookie("session")',
        "good": 'sessions.pop(request.cookies.get("session"), None)\nresponse.delete_cookie("session")',
        "checks": ["로그아웃 때 서버에서 지운다", "비밀번호를 바꾸면 모든 세션을 끊는다", "유휴·절대 만료를 둔다"],
        "demo_note": "옛 쿠키 값을 넣어 두 버전을 비교해 보세요.",
        "next": ("fixation", "세션 고정"),
    },
    "refleak": {
        "lead": "브라우저는 다른 곳에 요청할 때 **지금 보고 있던 주소**를 `Referer`에 담을 수 있습니다.",
        "how": "주소에 재설정 토큰이 있고 화면에 바깥 이미지가 있으면, 그 서버 기록에 토큰이 남습니다. "
               "요즘 브라우저의 기본값은 다른 사이트에 출처만 보내지만, 사이트가 정책을 느슨하게 바꾸면 전체가 나갑니다.",
        "example": ("Referer: https://shop.example/reset?token=", "R7-demo-token", ""),
        "types": [("이미지·스크립트", "바깥 자원을 불러올 때"), ("링크 클릭", "바깥 링크를 누를 때"),
                  ("분석 도구", "주소 전체를 수집함")],
        "steps": [("바깥 자원 심기", "프로필 그림처럼 주소를 넣을 곳을 찾는다."),
                  ("방문 대기", "피해자가 토큰이 있는 화면을 연다."), ("기록 확인", "내 서버에서 Referer를 읽는다.")],
        "harms": [("계정 탈취", "재설정 토큰으로 비밀번호 변경"), ("정보 유출", "주소의 검색어·식별자")],
        "fix": "`Referrer-Policy: no-referrer`를 보내고, 비밀 값은 주소에 오래 두지 않습니다.",
        "bad": 'Referrer-Policy: unsafe-url',
        "good": 'Referrer-Policy: no-referrer',
        "checks": ["토큰 화면에는 no-referrer", "토큰은 한 번 쓰면 버린다", "토큰 화면에 바깥 자원을 넣지 않는다"],
        "demo_note": "실제 요청은 보내지 않고, 상대 서버가 받았을 값을 보여 줍니다.",
        "next": ("redirect", "오픈 리다이렉트"),
    },
}


def _demo_oldcookie(payload):
    cookie = cookie_value(payload)
    return {"code_label": "로그아웃 뒤에 보낸 요청", "code": f"Cookie: session={cookie}",
            "vuln": visit_after_logout_unsafe(cookie), "safe": visit_after_logout_safe(cookie)}


def _demo_refleak(payload):
    image = payload.strip()[:200]
    return {"code_label": "불러온 이미지", "code": image,
            "vuln": what_server_got(image, referer_unsafe()), "safe": what_server_got(image, referer_safe())}


DEMOS = {"oldcookie": _demo_oldcookie, "refleak": _demo_refleak}
