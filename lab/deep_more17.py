"""공격 심화 17차분. 형식은 deep_more.py와 같다."""

from .deep_more import TEMPLATE, _meta
from .more_labs17 import open_safe, open_unsafe, who_is_safe, who_is_unsafe

TOPICS = {
    "predictid": ("세션 번호 예측 심화", "순서대로 매긴 번호로 남의 로그인 상태를 가져오는 공격.",
                  "높음", "A07", TEMPLATE),
    "pathbypass": ("경로 우회 심화", "같은 주소를 다르게 적어 접근 제한을 지나가는 공격.",
                   "높음", "A01", TEMPLATE),
}

DEMO_META = {
    "predictid": _meta("predictid", "쿠키에 넣을 세션 번호", "sess-1041", "예측 가능한 세션 번호 실습"),
    "pathbypass": _meta("pathbypass", "열 주소", "/Admin", "경로 우회 실습"),
}

PAGES = {
    "predictid": {
        "lead": "세션 번호는 **로그인한 사람을 가리키는 열쇠**입니다. 다음 번호를 짐작할 수 있으면 열쇠를 만들 수 있습니다.",
        "how": "비밀번호를 몰라도, 남의 세션 번호를 쿠키에 넣으면 서버는 그 사람으로 믿습니다.",
        "example": ("내 번호  sess-1042\n남의 번호 sess-", "1041", ""),
        "types": [("순번", "1씩 늘어나는 번호"), ("시간 값", "로그인 시각을 그대로 사용"),
                  ("약한 난수", "씨앗을 짐작할 수 있는 난수 함수")],
        "steps": [("번호 모으기", "여러 번 로그인해 번호를 적는다."), ("규칙 찾기", "늘어나는 방식을 본다."),
                  ("바꿔 넣기", "짐작한 번호를 쿠키에 넣는다.")],
        "harms": [("계정 탈취", "로그인한 상태를 그대로 가져감"), ("관리자 권한", "관리자 번호를 맞히면 전체가 위험")],
        "fix": "암호용 난수 생성기로 충분히 긴 번호를 만들고, 직접 만들기보다 프레임워크의 세션을 씁니다.",
        "bad": 'session_id = f"sess-{next_number}"',
        "good": 'session_id = secrets.token_urlsafe(32)',
        "checks": ["세션 번호는 secrets로 만든다", "로그인할 때 새로 발급하고 만료를 둔다",
                   "쿠키에 HttpOnly, Secure, SameSite를 붙인다"],
        "demo_note": "`sess-1041`과 다른 번호를 넣어 비교해 보세요.",
        "next": ("fixation", "세션 고정"),
    },
    "pathbypass": {
        "lead": "앞단 서버와 앱이 **같은 주소를 다르게 읽으면** 앞단의 차단 규칙이 무력해집니다.",
        "how": "앱이 겹친 빗금을 합치거나 대소문자를 무시하면, 앞단이 모르는 표기가 생깁니다. "
               "어떤 표기가 통하는지는 서버와 설정마다 다릅니다.",
        "example": ("", "//Admin", ""),
        "types": [("대소문자", "`/Admin`"), ("겹친 빗금", "`//admin`"), ("점 경로", "`/x/../admin`"),
                  ("퍼센트 인코딩", "`/%61dmin` (이 연습장은 흉내 내지 않습니다)")],
        "steps": [("막히는 주소 확인", "`/admin`이 거절되는지 본다."), ("표기 바꾸기", "같은 곳을 다르게 적는다."),
                  ("접근", "앱까지 도착하면 화면이 열린다.")],
        "harms": [("관리 기능 노출", "로그인 없이 관리 화면 접근"), ("규칙 우회", "방화벽의 경로 규칙이 무력화")],
        "fix": "주소를 한 번 정리한 값으로 검사와 처리를 하고, 앱에서도 권한을 확인합니다.",
        "bad": 'if raw_path.startswith("/admin"):\n    deny()\nhandle(normalize(raw_path))',
        "good": 'path = normalize(raw_path)\nif is_admin_path(path):\n    require_admin()\nhandle(path)',
        "checks": ["검사와 처리에 같은 값을 쓴다", "앞단 차단만 믿지 말고 앱에서 권한을 확인한다",
                   "허용할 주소를 정확히 정한다"],
        "demo_note": "`/admin`, `/Admin`, `//admin`, `/x/../admin`을 비교해 보세요.",
        "next": ("access", "접근 제어"),
    },
}

def _demo_predictid(payload):
    sid = payload.strip()[:60]
    return {"code_label": "쿠키에 넣은 세션 번호", "code": sid,
            "vuln": f"접속 결과: {who_is_unsafe(sid)}", "safe": f"접속 결과: {who_is_safe(sid)}"}


def _demo_pathbypass(payload):
    path = payload.strip()[:100]
    return {"code_label": "요청한 주소", "code": path,
            "vuln": open_unsafe(path), "safe": open_safe(path)}


DEMOS = {"predictid": _demo_predictid, "pathbypass": _demo_pathbypass}
