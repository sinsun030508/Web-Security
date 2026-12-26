"""사고 조사 연습의 일흔네 번째 사건: 비밀번호를 없앤 사이트에서 계정을 빼앗겼다. 버려진 하위 도메인이 진짜 패스키 창을 띄웠다."""

import hashlib
import json

from lab.passkey_tool import Device, b64

SITE, OLD = "https://hanjibung.example", "https://summer.hanjibung.example"
TALK = """\
2028-08-10 09:15  공동 주택 관리 서비스 '한지붕'

입주민 대표 영선
  "관리비를 넣는 계좌가 어젯밤에 바뀌었어요. 제 이름으로 바꿨다는데 저는 자고 있었습니다.
   비밀번호요? 올봄에 다 없앴잖아요. 지문으로만 들어가요. 휴대전화도 제 손에 있었고요.
   아, 저녁에 '여름 행사 당첨' 문자를 받고 확인하려고 지문을 한 번 댔어요. 주소도 분명히 hanjibung.example로 끝났고, 지문 창에도 우리 서비스 이름이 떴어요."

서버를 맡은 도윤
  "패스키는 가짜 사이트에서는 아예 창이 안 뜹니다. 그래서 바꾼 건데요.
   기록에는 영선 님의 패스키로 정상 로그인했다고 나와요. 서명도 맞았습니다.
   여름 행사 페이지요? 2026년에 잠깐 쓰고 그 서비스는 해지했어요."
"""


def _values() -> str:
    seed = [hashlib.sha256(f"case 74 {n}".encode()).digest() for n in range(5)]
    device = Device("hanjibung.example", seed[4])
    params = [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}]
    asked = [{"challenge": b64(c), "rpId": "hanjibung.example", "allowCredentials": [], "userVerification": "required"} for c in seed[1:3]]
    parts = [{"rp": {"id": "hanjibung.example", "name": "한지붕"}, "user": {"id": b64(seed[3]), "name": "youngsun", "displayName": "영선"}, "challenge": b64(seed[0]), "pubKeyCredParams": params,
              "authenticatorSelection": {"residentKey": "required", "userVerification": "required"}, "attestation": "none"},
             device.make(seed[0], SITE, flags=0x5D), asked[0], device.sign(seed[1], SITE, flags=0x1D, count=0), asked[1], device.sign(seed[2], OLD, flags=0x1D, count=0)]
    when = ["2028-03-12 20:04 등록을 시작함", "2028-03-12 20:04 등록의 답", "2028-08-07 08:31 로그인을 시작함", "2028-08-07 08:31 로그인의 답", "2028-08-09 19:22 로그인을 시작함", "2028-08-09 19:22 로그인의 답"]
    return "\n".join(f"# {w}\n{json.dumps(p, ensure_ascii=False)}" for w, p in zip(when, parts)) + "\n"


VALUES = _values()
CODE = '''\
from flask import Flask, jsonify, request, session
from webauthn import generate_authentication_options, options_to_json, verify_authentication_response
from webauthn.helpers.structs import UserVerificationRequirement

from store import find_passkey

app = Flask(__name__)
app.config.from_prefixed_env()


@app.post("/login/start")
def start():
    options = generate_authentication_options(rp_id="hanjibung.example", user_verification=UserVerificationRequirement.REQUIRED)
    session["challenge"] = options.challenge
    return options_to_json(options)


@app.post("/login/finish")
def finish():
    answer = request.get_json()
    saved = find_passkey(answer["id"])
    # 관리자 화면과 앱의 주소가 달라서 온 곳을 그대로 씀
    verify_authentication_response(
        credential=answer,
        expected_challenge=session.pop("challenge"),
        expected_rp_id="hanjibung.example",
        expected_origin=request.headers["Origin"],
        credential_public_key=saved.public_key,
        credential_current_sign_count=saved.sign_count,
        require_user_verification=True,
    )
    session.clear()
    session["member"] = saved.member_id
    return jsonify(ok=True)
'''
NAMES = """\
# 도메인에 남아 있는 이름들 (2028-08-10 10:40 확인)
hanjibung.example.          A      198.51.100.20
admin.hanjibung.example.    A      198.51.100.20
summer.hanjibung.example.   CNAME  hanjibung-summer.pages.host.example.

# 도윤 님의 말: pages.host.example은 누구나 이름을 골라 페이지를 올리는 곳이다.
#               2026년 9월에 우리 계정을 해지했고, 그 뒤로 hanjibung-summer라는 이름은 비어 있었다.
# 그 서비스에 물어본 답: hanjibung-summer는 2028-08-02에 다른 계정이 새로 만들었다.
# summer.hanjibung.example의 https 인증서도 2028-08-02에 새로 발급되었다.

# 영선 님이 받은 문자 (2028-08-09 19:20)
[한지붕] 여름 행사에 당첨되셨습니다. 로그인하고 확인하세요
https://summer.hanjibung.example/win
"""
CLUES = [
    ("단서 1. 두 사람의 말", "계정을 빼앗긴 입주민 대표와 서버 담당자에게 들은 것입니다.", TALK, ""),
    ("단서 2. 영선 님의 패스키가 주고받은 값", "서버가 남겨 둔 것입니다. 봄에 등록할 때, 평소의 로그인, 사고가 난 날의 로그인이 차례로 있습니다. 시각은 한국 시각입니다.", VALUES, "passkey_tool"),
    ("단서 3. 로그인을 확인하는 코드", "2028년 3월부터 돌던 코드입니다.", CODE, "code_checker"),
    ("단서 4. 도메인에 남은 이름과 문자", "서버 담당자가 모은 것입니다.", NAMES, ""),
]
QUESTIONS = [
    ("8월 9일 저녁의 답은 어느 주소의 페이지에서 만들어졌나요? (예: https://a.example)", [OLD, "summer.hanjibung.example", OLD + "/", OLD + "/win"], "단서 2의 마지막 답에서 origin을 보세요.", "등록과 평소의 로그인은 `https://hanjibung.example`이었습니다. 기기는 답을 만든 페이지의 주소를 값에 함께 적고 서명하므로, 이 글자는 도중에 고칠 수 없습니다."),
    ("그 답의 서명은 등록한 공개 열쇠와 맞나요? (예/아니오)", ["예", "네", "맞다", "맞음", "맞습니다", "yes"], "단서 2를 도구에서 살펴보고 마지막 답의 '서명'을 보세요.", "영선 님의 진짜 기기가 진짜 지문을 확인하고 만든 답입니다. 서명이 맞다는 것은 '이 기기가 서명했다'는 뜻일 뿐, '우리 페이지에서 했다'는 뜻이 아닙니다."),
    ("가짜 사이트에서는 뜨지 않는 패스키 창이 뜬 것은, 옵션의 rpId가 하위 도메인까지 모두 허락하는 값이었기 때문입니다. 그 값은?", ["hanjibung.example"], "단서 2의 옵션이나 단서 3의 `rp_id`를 보세요.", "rpId가 `hanjibung.example`이면 `summer.hanjibung.example`의 페이지도 같은 패스키를 부를 수 있습니다. 브라우저의 보호는 거기까지이고, 어느 하위 도메인인지 가리는 것은 서버의 몫입니다."),
    ("서버가 그것을 가리지 못한 까닭이 되는 인자의 이름은? (단서 3)", ["expected_origin", "expected_origin=request.headers[\"Origin\"]", "expected_origin=request.headers['Origin']"], "있어야 할 값을 요청에서 읽어 오는 줄을 찾으세요.", "답을 넘긴 사람이 `Origin` 머리글도 함께 적어 보냅니다. 보낸 값끼리 견주니 언제나 같습니다. 관리자 화면의 주소도 필요하면 두 주소를 목록으로 적으면 됩니다."),
    ("공격자가 그 주소를 차지할 수 있었던 것은 어떤 종류의 DNS 기록이 남아 있었기 때문인가요?", ["CNAME", "cname", "CNAME 기록", "CNAME 레코드"], "단서 4에서 `summer`가 있는 줄을 보세요.", "해지한 서비스를 가리키는 이름이 2년 가까이 남아 있었고, 공격자는 그 서비스에서 같은 이름을 새로 만들었습니다. 인증서도 정상으로 발급되어 자물쇠까지 보였습니다."),
    ("영선 님의 패스키를 지우고 새로 등록하기만 하면 같은 일을 막을 수 있나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "열쇠가 새어 나간 것인가요?", "열쇠는 기기 밖으로 나간 적이 없습니다. 서버의 확인과 버려진 이름을 고치지 않으면 새 패스키로도 똑같이 당합니다. 급한 것은 이미 들어온 세션을 끊는 일입니다."),
]
STORY = [("2026년 9월", "여름 행사 페이지를 맡긴 서비스를 해지합니다. DNS의 이름은 남습니다."), ("2028년 3월", "비밀번호를 없애고 패스키로 바꿉니다. 출처는 요청에서 읽어 견줍니다."), ("8월 2일", "모르는 사람이 비어 있던 이름을 차지하고 인증서를 받습니다."), ("8월 9일 19:20", "영선 님에게 당첨 문자를 보냅니다."),
         ("19:22", "가짜 행사 페이지가 진짜 서버에서 challenge를 받아 와 패스키 창을 띄우고, 영선 님의 답을 서버에 넘겨 로그인합니다."), ("그날 밤", "관리비 계좌를 바꿉니다."), ("8월 10일", "계좌가 바뀐 것을 알아챕니다.")]
TODO = ["영선 님의 로그인을 모두 끊고, 관리비 계좌를 되돌립니다. 바뀐 계좌로 보낸 돈이 있으면 바로 은행과 112에 지급 정지를 요청합니다.", "DNS에서 `summer`의 기록을 지웁니다. 가리키는 곳이 없어진 다른 이름도 찾아 지웁니다.", "`expected_origin`에 로그인 화면이 있는 주소만 글자 그대로 적습니다.", "8월 2일 뒤의 로그인에서 출처가 `summer.hanjibung.example`인 것을 모두 찾습니다. 다른 입주민도 당했을 수 있습니다.",
        "계좌를 바꿀 때는 로그인했더라도 패스키를 한 번 더 확인하고, 다른 관리인에게 알립니다.", "서비스를 해지하기 전에 DNS부터 지우는 차례를 적어 둡니다. 새 인증서가 발급되면 알림을 받습니다.", "입주민에게 문자의 링크로 로그인하지 말라고 알립니다. 주소가 우리 도메인으로 끝나는 것만으로는 충분하지 않았다는 것도 함께 알립니다."]
