"""사고 조사 연습의 두 번째 사건: 주인 확인이 없는 주소와, 짐작하기 쉬운 키로 서명한 토큰."""

import base64
import hashlib
import hmac
import json

KEY = "secret"
THIEF, STAFF = "203.0.113.140", "192.0.2.15"
FIRST_ORDER, ORDERS = 5201, 24


def _token(body: dict) -> str:
    def pack(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    signed = ".".join(pack(json.dumps(part, separators=(",", ":")).encode()) for part in ({"alg": "HS256", "typ": "JWT"}, body))
    return signed + "." + pack(hmac.new(KEY.encode(), signed.encode(), hashlib.sha256).digest())


FORGED = _token({"sub": "1077", "role": "admin", "iat": 1797225480, "exp": 1797268680})

CODE = """\
JWT_KEY = "secret"

@app.get("/api/orders/<int:number>")
def show_order(number):
    me = jwt.decode(bearer(), JWT_KEY, algorithms=["HS256"])
    row = db.execute("SELECT * FROM orders WHERE id = ?", (number,)).fetchone()
    return jsonify(dict(row))

@app.get("/api/admin/members")
def list_members():
    me = jwt.decode(bearer(), JWT_KEY, algorithms=["HS256"])
    if me["role"] != "admin":
        abort(403)
    return jsonify(all_members())
"""


def _log() -> str:
    app, script = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0", "python-requests/2.32"
    rows = [("13:58:02", "198.51.100.20", "POST", "/api/login", 200, 312, app), ("13:58:03", "198.51.100.20", "GET", "/api/orders/5188", 200, 840, app),
            ("14:01:11", THIEF, "POST", "/api/signup", 201, 96, app), ("14:01:30", THIEF, "POST", "/api/login", 200, 312, app),
            ("14:02:05", THIEF, "GET", "/api/orders/5224", 200, 851, app), ("14:03:40", STAFF, "GET", "/api/admin/members", 200, 912400, app)]
    rows += [(f"14:10:{i:02d}", THIEF, "GET", f"/api/orders/{FIRST_ORDER + i}", 200, 830 + i * 7 % 40, script) for i in range(ORDERS)]
    rows += [("14:12:09", THIEF, "GET", "/api/admin/members", 403, 41, script), ("14:15:33", "198.51.100.31", "GET", "/api/products/7", 200, 1200, app),
             ("14:21:47", THIEF, "GET", "/api/admin/members", 200, 912400, script), ("14:30:00", "198.51.100.20", "GET", "/api/orders/5188", 200, 840, app)]
    return "".join(f'{ip} - - [14/Dec/2026:{at} +0900] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, method, path, status, size, agent in rows)


CLUES = [
    ("단서 1. 접속 기록", f"그날 오후 쇼핑몰 API 서버의 기록입니다. 직원의 자리는 {STAFF}입니다.", _log(), "log_checker"),
    ("단서 2. 서버 코드", "주문 하나를 보여 주는 주소와, 직원이 회원 목록을 받는 주소의 코드입니다.", CODE, "code_checker"),
    ("단서 3. 공격자가 마지막에 쓴 토큰", "서버의 자세한 기록에 남은 로그인 토큰입니다. 1077번은 그날 14:01에 가입한 일반 회원입니다.", FORGED, "token_tool"),
]
QUESTIONS = [
    ("공격자의 IP 주소는?", [THIEF],
     "짧은 시간에 주문 번호를 차례로 연 주소를 찾으세요.", "가입하고, 자기 주문을 하나 본 다음, 번호를 바꿔 보기 시작했습니다."),
    ("14시 10분에 차례로 열어 본 주문은 모두 몇 건?", [str(ORDERS), f"{ORDERS}건", f"{ORDERS}개"],
     f"번호가 {FIRST_ORDER}부터 하나씩 커집니다. 접속 기록 살펴보기가 세어 줍니다.", "사람이 누른 것이 아니라 프로그램(`python-requests`)으로 1초에 하나씩 가져갔습니다."),
    ("누구의 주문인지 확인하지 않고 찾아 주는 코드는 몇 번째 줄?", ["6", "6번", "6번째", "6행", "6줄"],
     "주문 번호만으로 자료를 찾는 줄입니다. `me`가 그 뒤에 쓰이는지 보세요.", "로그인했는지만 보고, 그 주문의 주인인지는 보지 않습니다. 조건에 `AND user_id = ?`를 넣어야 합니다."),
    ("공격자가 회원 목록을 처음 요청했을 때 받은 응답 코드는?", ["403"],
     "`/api/admin/members`를 연 줄이 공격자에게 두 번 있습니다.", "일반 회원의 토큰이라 막혔습니다. 여기까지는 권한 확인이 제대로 일했습니다."),
    ("토큰을 서명한 키는?", [KEY],
     "토큰 살펴보기나 서버 코드의 첫 줄에 나옵니다.", "흔한 단어라서, 공격자는 자기 토큰 하나만 가지고 자기 컴퓨터에서 키를 맞힐 수 있습니다. 서버에는 아무 기록도 남지 않습니다."),
    ("공격자가 만든 토큰에 적힌 역할(role)은?", ["admin"],
     "토큰의 가운데 부분을 풀어 보세요.", "키를 알면 내용을 바꾸고 올바른 서명까지 붙일 수 있어, 서버는 가짜인지 알 수 없습니다."),
    ("위조한 토큰으로 회원 목록을 가져간 시각은? (시:분:초)", ["14:21:47"],
     "같은 주소가 이번에는 200으로 답한 줄입니다.", "403을 받고 약 10분 뒤입니다. 그사이에 키를 알아낸 것으로 보입니다."),
]
STORY = [("14:01", "공격자가 일반 회원으로 가입해 로그인합니다."), ("14:02", "주소의 주문 번호가 차례로 커지는 것을 봅니다."), ("14:10", f"번호를 바꿔 남의 주문이 섞인 {ORDERS}건을 가져갑니다."),
         ("14:12", "회원 목록을 요청했다가 막힙니다."), ("14:12~14:21", "토큰의 키를 맞혀 관리자 토큰을 만듭니다. 기록에 없는 일이라 앞뒤로 미루어 짐작한 것입니다."), ("14:21", "위조한 토큰으로 회원 목록을 가져갑니다.")]
TODO = ["서명 키를 `secrets.token_hex(32)`로 만든 긴 난수로 바꿉니다. 이미 나간 토큰은 모두 쓸 수 없게 되고, 회원은 다시 로그인하면 됩니다.", "키를 코드에서 빼 환경 변수에 둡니다. 저장소 기록에 남은 옛 키는 새어 나간 것으로 봅니다.",
        "주문을 찾는 조건에 로그인한 회원의 번호를 넣습니다. 같은 모양의 다른 주소도 모두 확인합니다.", "역할은 토큰에 적힌 것을 믿지 말고 데이터베이스에서 다시 확인합니다.",
        "한 사람이 짧은 시간에 여러 번호를 열면 알려 주게 합니다.", "가져간 주문과 회원 목록의 범위를 확인해 법에서 정한 기한 안에 신고하고, 피해자에게 알립니다."]
