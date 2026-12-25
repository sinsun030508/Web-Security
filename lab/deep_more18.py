"""공격 심화 18차분. 형식은 deep_more.py와 같다."""

from .deep_more import TEMPLATE, _meta
from .more_labs18 import (STRONG_KEY, WEAK_KEY, build_mail_safe, build_mail_unsafe, check_token,
                          decode_input, open_socket_safe, open_socket_unsafe, recipients, sign_token,
                          signup_safe, signup_unsafe)

TOPICS = {
    "weakjwt": ("JWT 비밀키 대입 심화", "흔한 비밀키를 맞혀 서버의 서명을 똑같이 만드는 공격.",
                "높음", "A02", TEMPLATE),
    "unicodename": ("유니코드 정규화 우회 심화", "다르게 보이는 글자가 저장될 때 같아지는 틈을 노리는 공격.",
                    "중간", "A01", TEMPLATE),
    "mailheader": ("메일 헤더 주입 심화", "문의 양식으로 남에게 메일을 보내게 만드는 공격.",
                   "중간", "A03", TEMPLATE),
    "cswsh": ("웹소켓 가로채기 심화", "남의 사이트가 내 로그인 상태로 실시간 연결을 여는 공격.",
              "높음", "A01", TEMPLATE),
}

DEMO_META = {
    "weakjwt": _meta("weakjwt", "추측한 비밀키 (role은 admin)", "changeme", "JWT 약한 비밀키 실습"),
    "unicodename": _meta("unicodename", "가입할 이름", "ａｄｍｉｎ", "유니코드 우회 실습"),
    "mailheader": _meta("mailheader", "문의 제목", "hi%0d%0aBcc: me@evil.example", "메일 헤더 주입 실습"),
    "cswsh": _meta("cswsh", "연결을 연 페이지의 Origin", "https://evil.example", "웹소켓 가로채기 실습"),
}

PAGES = {
    "weakjwt": {
        "lead": "HS256 토큰은 **비밀키를 아는 사람이면 누구나** 만들 수 있습니다. 키가 흔한 단어면 맞힐 수 있습니다.",
        "how": "내 토큰 하나만 있으면, 후보 키로 서명해 같은지 보는 일을 내 컴퓨터에서 끝없이 할 수 있습니다. "
               "서버에는 흔적이 남지 않습니다.",
        "example": ("머리.내용.", "서명 = HMAC(changeme, 머리.내용)", ""),
        "types": [("기본값", "예제 코드의 키를 그대로 사용"), ("사전 단어", "짧고 흔한 단어"),
                  ("유출", "저장소나 앱에 키가 적혀 있음")],
        "steps": [("토큰 확보", "로그인해 내 토큰을 받는다."), ("대입", "단어 목록으로 서명을 맞춰 본다."),
                  ("위조", "role을 바꿔 다시 서명한다.")],
        "harms": [("권한 상승", "누구든 관리자 토큰을 만듦"), ("전체 계정", "다른 사용자 이름으로도 서명 가능")],
        "fix": "길고 무작위인 키를 코드 밖에서 관리하고, 새었으면 바꿉니다.",
        "bad": 'SECRET = "changeme"',
        "good": 'SECRET = os.environ["JWT_SECRET"]  # secrets.token_hex(32)로 만든 값',
        "checks": ["32바이트 이상의 난수 키를 쓴다", "키를 저장소에 넣지 않는다", "토큰에 짧은 만료를 둔다"],
        "demo_note": "`password`, `qwerty`, `changeme`를 차례로 넣어 보세요.",
        "next": ("jwt", "JWT 검증 누락"),
    },
    "unicodename": {
        "lead": "겉보기에 다른 글자도 **정규화하면 같은 글자**가 될 수 있습니다.",
        "how": "검사는 원래 글자로 하고 저장은 바꾼 글자로 하면, 막아 둔 이름이 만들어집니다.",
        "example": ("입력 ", "ａｄｍｉｎ", " → 저장 admin"),
        "types": [("전각 문자", "`ａｄｍｉｎ`"), ("특수 글꼴", "`𝐚dmin` 같은 수학용 글자"),
                  ("대소문자 규칙", "언어마다 다른 소문자 변환")],
        "steps": [("막힌 이름 확인", "`admin`으로 가입해 본다."), ("비슷한 글자", "전각 글자로 바꿔 적는다."),
                  ("저장 확인", "어떤 이름으로 저장됐는지 본다.")],
        "harms": [("계정 탈취", "기존 계정의 비밀번호 재설정·덮어쓰기"), ("필터 우회", "금지어 검사 통과")],
        "fix": "받자마자 한 번 정규화하고, 그 값으로 검사·저장·조회합니다.",
        "bad": 'check(name)\nsave(normalize(name))',
        "good": 'name = normalize(name).casefold()\ncheck(name)\nsave(name)',
        "checks": ["정규화는 검사보다 먼저 한 번만", "아이디에 허용할 글자를 정한다", "DB의 고유 제약도 같은 값에 건다"],
        "demo_note": "`admin`과 `ａｄｍｉｎ`을 비교해 보세요. 키릴 문자처럼 모양만 같은 글자는 NFKC로 바뀌지 않습니다.",
        "next": ("pathbypass", "경로 우회"),
    },
    "mailheader": {
        "lead": "메일의 받는 사람과 제목은 **한 줄에 하나씩인 헤더**입니다. 입력에 줄바꿈이 있으면 헤더가 늘어납니다.",
        "how": "제목 뒤에 줄바꿈과 `Bcc:`를 붙이면, 서버가 모르는 사람에게도 메일을 보냅니다.",
        "example": ("hi", "%0d%0aBcc: me@evil.example", ""),
        "types": [("Bcc 추가", "몰래 받는 사람을 늘림"), ("본문 바꾸기", "빈 줄 뒤에 본문을 끼움"),
                  ("보낸 사람 위조", "From 줄 추가")],
        "steps": [("양식 찾기", "문의·초대 같은 메일 양식을 찾는다."), ("줄바꿈 넣기", "제목에 헤더를 덧붙인다."),
                  ("발송", "서버가 그대로 보낸다.")],
        "harms": [("스팸 발송", "회사 서버가 스팸을 보냄"), ("피싱", "믿을 만한 주소에서 온 가짜 메일")],
        "fix": "헤더에 들어가는 값의 줄바꿈을 거절하고, 헤더를 만들어 주는 라이브러리를 씁니다.",
        "bad": 'msg = "To: " + to + CRLF + "Subject: " + subject',
        "good": 'msg = EmailMessage()\nmsg["Subject"] = subject  # 줄바꿈이 있으면 오류',
        "checks": ["CR·LF가 든 값은 거절한다", "받는 사람은 서버가 정한다", "발송 횟수를 제한한다"],
        "demo_note": "줄바꿈은 `%0d%0a`로 적습니다. 실제 메일은 보내지 않습니다.",
        "next": ("crlf", "HTTP 헤더 주입"),
    },
    "cswsh": {
        "lead": "웹소켓 연결에는 **쿠키가 자동으로 붙을 수 있고**, CORS 규칙이 적용되지 않습니다.",
        "how": "서버가 Origin을 보지 않으면, 공격자 사이트의 스크립트가 피해자 이름으로 연결해 내용을 읽습니다. "
               "실제로는 쿠키의 SameSite 설정에 따라 막히는 경우도 있습니다.",
        "example": ("Origin: ", "https://evil.example", ""),
        "types": [("대화 읽기", "실시간 메시지를 받아 감"), ("명령 보내기", "피해자 이름으로 글을 씀"),
                  ("느슨한 검사", "Origin에 특정 글자가 있는지만 봄")],
        "steps": [("주소 확인", "서비스의 웹소켓 주소를 본다."), ("함정 페이지", "그 주소로 연결하는 스크립트를 둔다."),
                  ("방문 유도", "로그인한 피해자가 열면 연결된다.")],
        "harms": [("개인정보 유출", "대화·알림 내용"), ("대신 행동", "메시지 전송, 설정 변경")],
        "fix": "연결을 받을 때 Origin을 정확히 비교하고, 가능하면 토큰으로도 확인합니다.",
        "bad": 'def on_connect():\n    user = session_user()',
        "good": 'def on_connect():\n    if request.headers.get("Origin") != "https://chat.example":\n        return False\n    user = session_user()',
        "checks": ["Origin을 허용 목록과 정확히 비교한다", "쿠키에 SameSite를 설정한다", "연결 직후 별도 토큰을 확인한다"],
        "demo_note": "`https://chat.example`과 다른 주소를 비교해 보세요.",
        "next": ("csrf", "CSRF"),
    },
}


def _demo_weakjwt(payload):
    key = payload.strip()[:64]
    token = sign_token("admin", key)
    return {"code_label": "이 키로 서명한 admin 토큰", "code": token,
            "vuln": check_token("admin", token, WEAK_KEY), "safe": check_token("admin", token, STRONG_KEY)}


def _demo_unicodename(payload):
    name = payload.strip()[:30]
    return {"code_label": "가입할 이름", "code": name, "vuln": signup_unsafe(name), "safe": signup_safe(name)}


def _demo_mailheader(payload):
    subject = decode_input(payload.strip()[:200])

    def show(mail):
        if mail is None:
            return "줄바꿈이 있어 보내지 않았습니다."
        return "받는 사람: " + ", ".join(recipients(mail))

    return {"code_label": "만들어진 메일 머리", "code": build_mail_unsafe(subject),
            "vuln": show(build_mail_unsafe(subject)), "safe": show(build_mail_safe(subject))}


def _demo_cswsh(payload):
    origin = payload.strip()[:100]
    return {"code_label": "연결 요청", "code": f"Origin: {origin}",
            "vuln": open_socket_unsafe(origin), "safe": open_socket_safe(origin)}


DEMOS = {"weakjwt": _demo_weakjwt, "unicodename": _demo_unicodename,
         "mailheader": _demo_mailheader, "cswsh": _demo_cswsh}
