"""공격 심화 19차분. 형식은 deep_more.py와 같다."""

from .deep_more import TEMPLATE, _meta
from .more_labs19 import build_query, login_safe, login_unsafe, receive_safe, receive_unsafe

TOPICS = {
    "xpath": ("XPath 인젝션 심화", "XML에서 사용자를 찾는 검색식을 바꾸는 공격.", "높음", "A03", TEMPLATE),
    "postmessage": ("postMessage 검증 누락 심화", "다른 창이 보낸 메시지를 의심 없이 믿는 문제.",
                    "중간", "A08", TEMPLATE),
}

DEMO_META = {
    "xpath": _meta("xpath", "admin의 비밀번호 칸에 넣을 값", "' or '1'='1", "XPath 인젝션 실습"),
    "postmessage": _meta("postmessage", "메시지를 보낸 곳(origin)", "https://pay.example.evil.example",
                         "postMessage 실습"),
}

PAGES = {
    "xpath": {
        "lead": "XPath는 **XML에서 원하는 항목을 고르는 검색식**입니다. 입력을 이어 붙이면 SQL 인젝션과 같은 일이 생깁니다.",
        "how": "따옴표로 값을 끝내고 `or`를 붙이면 조건 전체가 참이 됩니다.",
        "example": ("//user[name='admin' and password='", "' or '1'='1", "']"),
        "types": [("로그인 우회", "조건을 항상 참으로"), ("자료 훑기", "참·거짓 차이로 값을 한 글자씩 알아냄"),
                  ("구조 파악", "다른 항목 이름을 조건에 넣어 봄")],
        "steps": [("따옴표 시험", "`'`를 넣어 오류나 차이를 본다."), ("조건 붙이기", "`or '1'='1`을 더한다."),
                  ("로그인", "비밀번호 없이 들어간다.")],
        "harms": [("인증 우회", "비밀번호 없이 로그인"), ("자료 유출", "XML 전체에는 권한 구분이 없음")],
        "fix": "변수 바인딩을 지원하는 XPath 기능을 쓰거나, 검색식 밖에서 값을 비교합니다.",
        "bad": 'root.xpath(f"//user[name=\'{name}\' and password=\'{pw}\']")',
        "good": 'root.xpath("//user[name=$n and password=$p]", n=name, p=pw)  # lxml',
        "checks": ["입력을 검색식 글자에 이어 붙이지 않는다", "비밀번호는 해시로 저장해 코드에서 비교한다",
                   "오류 내용을 화면에 보이지 않는다"],
        "demo_note": "이 연습장은 이름·비밀번호·`'값'='값'` 조건만 계산합니다. 조건이 참이면 모든 사용자가 골라지고, 마지막 사용자(admin)로 로그인합니다.",
        "next": ("ldap", "LDAP 인젝션"),
    },
    "postmessage": {
        "lead": "`postMessage`는 **다른 사이트의 창끼리 글을 주고받는 기능**입니다. 받는 쪽이 누가 보냈는지 확인해야 합니다.",
        "how": "어떤 사이트든 창을 열거나 끼워 넣고 메시지를 보낼 수 있습니다. 주소에 특정 글자가 있는지만 보면 가짜 도메인이 통과합니다.",
        "example": ("https://pay.example", ".evil.example", ""),
        "types": [("확인 없음", "origin을 보지 않음"), ("부분 일치", "`includes`, `endsWith`로 느슨하게 비교"),
                  ("보낼 때 `*`", "받는 곳을 정하지 않아 내용이 새어 나감")],
        "steps": [("수신 코드 찾기", "`addEventListener(\"message\"`를 읽는다."),
                  ("가짜 페이지", "대상 페이지를 열고 메시지를 보낸다."), ("효과", "결제 완료 같은 처리가 실행된다.")],
        "harms": [("상태 위조", "결제·로그인 완료를 가짜로 알림"), ("스크립트 실행", "받은 글을 HTML로 넣으면 XSS")],
        "fix": "`event.origin`을 정확히 비교하고, 중요한 결과는 서버에 다시 확인합니다.",
        "bad": 'if (event.origin.includes("pay.example")) markPaid();',
        "good": 'if (event.origin !== "https://pay.example") return;\nverifyWithServer();',
        "checks": ["origin을 전체 문자열로 비교한다", "보낼 때도 대상 origin을 적는다", "결제 결과는 서버끼리 확인한다"],
        "demo_note": "`https://pay.example`과 비슷한 다른 주소를 비교해 보세요.",
        "next": ("oauth", "OAuth 리다이렉트 우회"),
    },
}


def _demo_xpath(payload):
    password = payload[:60]
    return {"code_label": "만들어진 검색식", "code": build_query("admin", password),
            "vuln": login_unsafe("admin", password), "safe": login_safe("admin", password)}


def _demo_postmessage(payload):
    origin = payload.strip()[:100]
    return {"code_label": "받은 메시지", "code": f'origin="{origin}", data="paid"',
            "vuln": receive_unsafe(origin, "paid"), "safe": receive_safe(origin, "paid")}


DEMOS = {"xpath": _demo_xpath, "postmessage": _demo_postmessage}
