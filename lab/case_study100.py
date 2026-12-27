"""사고 조사 연습의 백 번째 사건: 앞문이 따옴표 안의 글로 본 것을 뒤의 서버가 새 쿠키로 읽어, 붙인 적 없는 직원 표시가 생겼다."""

TALK = """\
2029-01-06 10:20  겨울 캠프 신청 사이트

운영자 라온
  "참가자 명단을 직원만 볼 수 있는데, 어제 밤에 참가자 한 사람이 명단을 통째로 받았어요.
   비밀번호가 샌 직원은 없고, 그 사람은 계속 자기 계정으로 로그인해 있었어요."

앞문을 만든 이든
  "직원 표시인 role 쿠키는 앞문만 붙여요. 밖에서 role을 보내면 400으로 돌려보내게
   막아 두었고, 시험도 해 봤어요. 뒤의 명단 서버는 앞문이 붙인 role을 믿어요."

앞문의 기록 (1월 5일, Flask)
  23:07:41  GET /campers  이름표 sid                 직원 아님
  23:09:02  GET /campers  이름표 sid, role           400으로 돌려보냄
  23:15:30  GET /campers  이름표 sid, nick           직원 아님, 뒤로 넘김

명단 서버의 기록 (1월 5일, Express)
  23:07:41  GET /campers  role 없음                  내 신청 1건
  23:15:30  GET /campers  role=staff                 명단 214건
"""
HEADER = 'Cookie: sid=camper-7f3c2; nick="bom; role=staff; a="'
CODE = """\
# gate.py  캠프 사이트의 앞문. 로그인을 확인하고 뒤의 명단 서버로 넘긴다
from flask import Flask, Response, abort, request
import requests
from logins import find_login

app = Flask(__name__)
BACK = "http://127.0.0.1:9000/campers"


@app.get("/campers")
def campers():
    if "role" in request.cookies:
        abort(400)  # role은 앞문만 붙일 수 있다
    user = find_login(request.cookies.get("sid", ""))
    if user is None:
        abort(401)
    cookie = request.headers.get("Cookie", "")
    if user.staff:
        cookie += "; role=staff"
    answer = requests.get(BACK, headers={"Cookie": cookie}, timeout=5)
    return Response(answer.content, answer.status_code, content_type="application/json")
"""
CLUES = [
    ("단서 1. 두 사람의 말과 두 서버의 기록", "앞문이 돌려보낸 요청과 넘긴 요청이 6분 차이로 있습니다.", TALK, ""),
    ("단서 2. 23시 15분 요청의 쿠키", "앞문이 뒤로 넘긴 `Cookie` 줄입니다.", HEADER, "cookieread_tool"),
    ("단서 3. 앞문의 코드", "명단 서버는 `cookie-parser`를 쓰는 Express이고, `req.cookies.role === \"staff\"`이면 명단을 모두 줍니다.", CODE, "code_checker"),
]
QUESTIONS = [
    ("23시 15분에 앞문의 Flask가 읽은 쿠키는 몇 개인가요? 숫자만 적으세요.", ["2", "2개", "두 개"], "도구의 표에서 Flask 줄을 보세요. 단서 1의 기록에도 이름이 적혀 있습니다.", "2개입니다. `sid`와 `nick`뿐이라 12번째 줄의 확인을 지나갔습니다."),
    ("같은 줄에서 뒤의 Express만 더 읽은 이름 가운데, 직원 표시로 쓰는 것은 무엇인가요?", ["role", "role=staff"], "도구의 표에서 Express 줄을 보세요.", "`role`입니다. 값은 정확히 `staff`입니다. 뒤에 붙인 `a=\"`가 닫는 따옴표를 가져가서 값에 따옴표가 섞이지 않았습니다."),
    ("Flask는 값의 일부로 보고 Express는 자르는 자리로 본 글자는 무엇인가요?", [";", "세미콜론", "`;`", "쌍반점"], "따옴표 안에 두 번 나오는 글자입니다.", "`;`입니다. Flask는 따옴표가 닫힐 때까지를 값 하나로 읽습니다."),
    ("단서 3에서 받은 `Cookie` 줄을 고치지 않고 그대로 담아 두는 줄은 몇 번째 줄인가요? 숫자만 적으세요.", ["17", "17번째", "17행"], "`request.headers`가 있는 줄입니다.", "17번째 줄입니다. 확인은 Flask가 읽은 이름으로 하고, 넘기는 것은 읽기 전의 줄입니다. 둘이 다르다는 것이 문제의 전부입니다."),
    ("직원이 아닌 사람의 요청에도 19번째 줄이 실행되었나요? 예 또는 아니요로 적으세요.", ["아니요", "아니오", "아니", "no", "실행되지 않음"], "18번째 줄의 조건과 단서 1의 기록을 보세요.", "아니요. 앞문은 `role`을 붙이지 않았습니다. 뒤의 서버는 누가 붙였는지 알 방법이 없었습니다."),
]
STORY = [("1월 5일 23:07", "참가자 한 사람이 자기 계정으로 `/campers`를 열어 봅니다. 자기 신청만 나옵니다."), ("23:09", "`role` 쿠키를 붙여 보내자 앞문이 400으로 돌려보냅니다. 앞문이 그 이름을 쓴다는 것을 알게 됩니다."),
         ("23:15", "따옴표로 감싼 `nick` 안에 `role=staff`를 넣어 보냅니다. 앞문은 `nick` 하나로 읽고 줄을 그대로 넘깁니다."), ("바로 뒤", "명단 서버는 `;`마다 잘라 `role=staff`를 읽고, 참가자 214명의 명단을 줍니다.")]
TODO = ["앞문이 받은 `Cookie` 줄을 버리고, 뒤에서 쓰는 것만 새로 적어 넘깁니다.", "직원 표시는 쿠키가 아니라 앞문과 뒤만 아는 열쇠로 서명한 머리글로 넘기고, 뒤의 서버가 서명을 확인합니다. 밖에서 온 같은 이름의 머리글은 앞문이 지웁니다.",
        "앞문과 뒤의 기록을 견주어, 앞문에는 `role`이 없는데 뒤에는 있는 요청을 모두 찾습니다.", "명단이 나간 214명에게 알리고, 72시간 안에 신고가 필요한지 살펴봅니다.", "막는 규칙을 시험할 때 앞문의 답만 보지 말고, 뒤의 서버가 무엇을 읽었는지도 함께 봅니다."]
