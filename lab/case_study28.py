"""사고 조사 연습의 스물여덟 번째 사건: 관리자 단추를 화면에서만 숨기고, 서버의 적립금 주소에는 권한 확인을 빠뜨렸다."""

THIEF, STAFF, SHOPPER, AMOUNT = "203.0.113.231", "192.0.2.40", "198.51.100.172", 100000
SCRIPT = """\
// /static/app.js 의 일부
const me = await (await fetch("/api/me")).json();

if (me.role === "admin") {
  menu.append(link("회원 관리", "/admin"));
  menu.append(button("적립금 주기", openPointForm));
}

async function givePoints(member, amount) {
  return fetch("/api/admin/points", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ member, amount }),
  });
}
"""
CODE = """\
from flask import Blueprint, abort, request
from flask_login import current_user, login_required

api = Blueprint("api", __name__, url_prefix="/api")


@api.get("/me")
@login_required
def me():
    return {"name": current_user.name, "role": current_user.role}


@api.get("/admin/members")
@admin_required
def members():
    return {"members": all_members()}


@api.post("/admin/members/<int:number>/block")
@admin_required
def block(number):
    set_blocked(number)
    return "", 204


# 화면에서 관리자에게만 단추를 보여 주므로 괜찮음
@api.post("/admin/points")
def give_points():
    sent = request.get_json()
    add_points(sent["member"], sent["amount"])
    return "", 204
"""


def _log() -> str:
    staff, thief, person = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/151.0.0.0 Safari/537.36", "Mozilla/5.0 (X11; Linux x86_64) Firefox/152.0", "Mozilla/5.0 (iPhone; CPU iPhone OS 19_5 like Mac OS X) Safari/605.1"
    rows = [("10:12:40", STAFF, "POST /api/admin/points", 204, 0, staff), ("13:20:11", SHOPPER, "GET /", 200, 5120, person), ("22:31:02", THIEF, "GET /", 200, 5120, thief), ("22:31:03", THIEF, "GET /static/app.js", 200, 48210, thief),
            ("22:38:15", THIEF, "GET /admin", 403, 153, thief), ("22:39:02", THIEF, "GET /api/admin/members", 403, 27, thief), ("22:41:30", THIEF, "GET /api/admin/points", 405, 153, thief), ("22:43:08", THIEF, "POST /api/admin/points", 204, 0, thief),
            ("22:43:40", THIEF, "GET /my/points", 200, 2210, thief)]
    rows += [("22:45:12", THIEF, "POST /api/admin/points", 204, 0, thief)] * 9 + [("22:52:37", THIEF, "POST /orders", 302, 0, thief), ("22:58:01", THIEF, "POST /orders", 302, 0, thief)]
    return "".join(f'{ip} - - [19/Jul/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


LOG = _log()
LEDGER = "적립금 장부, 7월 19일\n\n시각       회원   바뀐 양      남은 양\n10:12:40   3120   +5,000       12,300\n22:43:08   8841   +1           1\n" + "".join(f"22:45:12   8841   +{AMOUNT:,}     {AMOUNT * (n + 1) + 1:,}\n" for n in range(9)) + f"22:52:37   8841   -480,000     {AMOUNT * 9 + 1 - 480000:,}\n22:58:01   8841   -420,000     1\n"
CLUES = [
    ("단서 1. 누구나 받는 화면 코드", "쇼핑몰의 모든 방문자가 받는 자바스크립트입니다. 관리자에게만 단추를 보여 줍니다.", SCRIPT, ""),
    ("단서 2. 서버의 코드", "주소마다 누가 쓸 수 있는지 정하는 부분입니다. 도구는 주소를 모두 뽑아 표로 만듭니다.", CODE, "code_routes"),
    ("단서 3. 접속 기록", f"7월 19일의 기록입니다. `{STAFF}`는 회사의 주소입니다.", LOG, "log_checker"),
    ("단서 4. 적립금 장부", "회원 8841번은 7월 18일에 가입했습니다. 적립금은 현금처럼 쓸 수 있습니다.", LEDGER, ""),
]
QUESTIONS = [
    ("권한을 확인하지 않은 주소는?", ["/api/admin/points", "POST /api/admin/points"], "단서 2를 도구로 열어 '먼저 보기'가 붙은 줄을 보세요.", "나머지 관리자 주소에는 모두 `@admin_required`가 있습니다. 하나만 빠졌습니다."),
    ("공격자는 이 주소를 어느 파일에서 알아냈을까요?", ["/static/app.js", "app.js"], "단서 3에서 공격자가 처음 받은 것 두 개를 보세요.", "단추를 숨겨도 단추가 부르는 주소는 모두에게 보내는 코드에 적혀 있습니다."),
    ("그 주소에 `GET`을 보냈을 때 받은 응답 코드는?", ["405"], "22:41:30의 줄입니다.", "403이 아니라 405였습니다. '권한이 없다'가 아니라 '방법이 틀렸다'는 뜻이라, POST로 부르면 될 것 같다고 알려 준 셈입니다."),
    ("처음에 시험 삼아 넣은 적립금은 얼마인가요?", ["1", "1원", "+1"], "단서 4의 22:43:08을 보세요.", "눈에 띄지 않는 양으로 통하는지 먼저 확인했습니다. 이런 작은 변화가 있을 때 알아챘다면 피해가 없었습니다."),
    ("물건을 사는 데 쓴 적립금은 모두 얼마인가요?", ["900000", "900,000", "900000원", "900,000원"], "장부에서 빠져나간 두 줄을 더하세요.", "아홉 번에 걸쳐 만든 90만 원을 두 주문에 나눠 썼습니다."),
    ("화면에서 단추를 없애는 것은 권한 확인인가요? (예 / 아니요)", ["아니요", "아니오", "아니"], "단추를 누르지 않고 요청을 보낼 수 있는지 생각해 보세요.", "화면은 사용자의 컴퓨터에서 돕니다. 단추를 숨기는 것은 헷갈리지 않게 하는 친절일 뿐이고, 막는 일은 서버만 할 수 있습니다."),
    ("앞으로 이런 실수를 줄이려면 기본값을 어느 쪽으로 해야 하나요? (모두 막고 필요한 곳만 열기 / 모두 열고 필요한 곳만 막기)", ["모두 막고 필요한 곳만 열기", "모두 막고", "막기"], "하나를 깜빡했을 때 어느 쪽이 덜 위험한지 견주어 보세요.", "관리자 주소를 한 묶음에 넣고 묶음 전체에 확인을 걸면(`before_request`), 새 주소를 만들 때 깜빡해도 막힙니다."),
]
STORY = [("22:31", "첫 화면과 자바스크립트를 받아 읽습니다."), ("22:38", "관리자 화면과 회원 목록을 열어 보지만 403으로 막힙니다."), ("22:41", "적립금 주소만 405로 답하는 것을 봅니다."), ("22:43", "자기에게 1원을 줘 봅니다."), ("22:45", "10만 원씩 아홉 번 줍니다."), ("22:52~22:58", "적립금으로 물건 두 개를 주문합니다.")]
TODO = ["두 주문의 배송을 멈추고, 회원 8841번의 적립금을 되돌립니다.", "`/api/admin/points`에 권한 확인을 넣습니다. 관리자 주소를 한 묶음(Blueprint)으로 옮기고 묶음 전체에 확인을 겁니다.", "장부에서 관리자가 준 적립금 가운데 회사 주소에서 오지 않은 것이 더 있는지 찾습니다.",
        "적립금을 준 사람이 누구인지 장부에 함께 적습니다. 지금은 받은 회원만 남아 있습니다.", "관리자 주소를 하나씩 로그인하지 않은 채로 불러 401이나 403이 오는지 보는 테스트를 만들어 둡니다.", "하루에 주는 적립금의 한도를 정하고, 넘으면 알림이 오게 합니다."]
