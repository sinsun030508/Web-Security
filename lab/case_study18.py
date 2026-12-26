"""사고 조사 연습의 열여덟 번째 사건: 한 번만 쓸 수 있는 쿠폰을 같은 순간에 여러 번 보내, 적립금을 여러 번 받았다."""

THIEF, SHOPPER, WORTH = "203.0.113.246", "198.51.100.17", 30_000

CODE = """\
@app.post("/coupons/redeem")
def redeem():
    me = session.get("user_id")
    if me is None:
        abort(401)
    code = request.form["code"].strip().upper()
    with db.begin():  # 중간에 멈추면 모두 되돌린다
        coupon = db.execute("SELECT id, worth, used FROM coupons WHERE code = ? AND user_id = ?", (code, me)).fetchone()
        if coupon is None:
            abort(404)
        if coupon["used"]:
            return render_template("coupon.html", message="이미 쓴 쿠폰입니다."), 409
        notify_marketing(me, code)  # 바깥 서버에 알린다. 0.2초쯤 걸린다
        db.execute("UPDATE coupons SET used = 1 WHERE id = ?", (coupon["id"],))
        db.execute("INSERT INTO point_log (user_id, amount, why) VALUES (?, ?, ?)", (me, coupon["worth"], code))
    return redirect("/me/points")
"""
REQUEST = """\
POST /coupons/redeem HTTP/1.1
Host: shop.example
User-Agent: python-httpx/0.28.1
Cookie: session=eyJ1c2VyX2lkIjo3MTIzfQ.Z9u1Xw.b8Q2kLr0sVd3
Content-Type: application/x-www-form-urlencoded
Content-Length: 17

code=WELCOME-7K2P
"""


def _log() -> str:
    phone, thief = "Mozilla/5.0 (Linux; Android 16) Chrome/145.0", "python-httpx/0.28.1"
    rows = [("22:40:10", SHOPPER, "GET /me/points", 200, 2204, phone), ("22:40:31", SHOPPER, "POST /coupons/redeem", 302, 203, phone), ("22:40:58", SHOPPER, "POST /coupons/redeem", 409, 1810, phone),
            ("22:51:07", THIEF, "POST /join", 302, 201, thief), ("22:51:09", THIEF, "GET /me/coupons", 200, 1932, thief)]
    rows += [("22:51:15", THIEF, "POST /coupons/redeem", 302, 203, thief)] * 14 + [("22:51:15", THIEF, "POST /coupons/redeem", 409, 1810, thief)] * 6
    rows += [("22:51:17", THIEF, "GET /me/points", 200, 4120, thief), ("22:52:40", THIEF, "POST /points/gift", 302, 204, thief), ("23:05:12", SHOPPER, "GET /products", 200, 7300, phone)]
    return "".join(f'{ip} - - [20/Mar/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


ACCESS = _log()
WRITE_LINE = CODE[:CODE.index("UPDATE coupons")].count("\n") + 1
CLUES = [
    ("단서 1. 쿠폰을 쓰는 코드", f"새 회원에게 주는 {WORTH:,}원 쿠폰을 적립금으로 바꿉니다. 쿠폰은 회원마다 하나이고, 한 번 쓰면 `used`가 1이 됩니다. 데이터베이스는 다른 트랜잭션이 아직 끝내지 않은 일을 보여 주지 않습니다.", CODE, "code_checker"),
    ("단서 2. 접속 기록", f"3월 20일 밤의 기록입니다. `{SHOPPER}`는 평범한 회원입니다. 쿠폰을 쓰면 302, 이미 쓴 쿠폰이면 409로 답합니다.", ACCESS, "log_checker"),
    ("단서 3. 남아 있던 요청 하나", "같은 순간에 온 요청 가운데 하나입니다. 나머지도 한 글자도 다르지 않습니다.", REQUEST, "request_tool"),
]
QUESTIONS = [
    ("평범한 회원이 같은 쿠폰을 27초 뒤에 다시 썼을 때 받은 응답 코드는?", ["409"], f"단서 2에서 `{SHOPPER}`의 두 번째 `POST`입니다.", "이미 쓴 쿠폰인지 확인하는 코드는 제대로 있습니다. 차례로 보내면 막힙니다."),
    ("범인이 쿠폰을 쓰는 요청을 한꺼번에 보낸 시각은? (시:분:초)", ["22:51:15"], "같은 주소가 같은 초에 여러 줄 이어지는 곳입니다.", "사람이 손으로 누를 수 있는 속도가 아닙니다. 프로그램이 요청을 미리 준비해 두었다가 함께 보냈습니다."),
    ("그 순간에 보낸 요청은 모두 몇 개인가요?", ["20", "20개"], "같은 시각의 `POST /coupons/redeem`을 세어 보세요.", "주소도 쿠키도 쿠폰 번호도 모두 같습니다."),
    ("그 가운데 쿠폰이 쓰인 것은 몇 개인가요?", ["14", "14개"], "302로 답한 줄을 세어 보세요.", "앞의 요청이 `used`를 1로 바꾸기 전에 열네 개가 모두 0을 읽었습니다."),
    ("범인이 받은 적립금은 모두 얼마인가요? (원)", [str(WORTH * 14), f"{WORTH * 14:,}", f"{WORTH * 14}원", f"{WORTH * 14:,}원"], "쿠폰 하나의 값은 단서 1의 설명에 있습니다.", f"원래는 {WORTH:,}원만 받을 수 있었습니다."),
    ("조건을 다시 보지 않고 쿠폰을 '쓴 것'으로 바꾸는 코드는 몇 번째 줄?", [str(WRITE_LINE), f"{WRITE_LINE}행", f"{WRITE_LINE}번째", f"{WRITE_LINE}줄"], "도구로 단서 1을 열어 보세요.", "`AND used = 0`을 붙이면 데이터베이스가 한 줄씩 차례로 바꾸므로 하나만 통합니다. 바뀐 줄이 없으면 적립금을 주지 않습니다."),
    ("확인과 바꾸기 사이의 틈을 크게 벌려 놓은 함수의 이름은?", ["notify_marketing", "notify_marketing()"], "코드에서 시간이 걸린다고 적힌 줄을 보세요.", "이 줄이 없어도 틈은 있습니다. 다만 0.2초는 요청 스무 개가 들어가기에 넉넉한 시간입니다."),
]
STORY = [("22:51:07", "범인이 새 계정을 만들고 환영 쿠폰을 받습니다."), ("22:51:15", "같은 쿠폰을 쓰는 요청 스무 개를 한꺼번에 보냅니다. 열네 개가 모두 '아직 안 쓴 쿠폰'을 읽고 적립금을 넣습니다."), ("22:51:17", "적립금이 얼마나 쌓였는지 봅니다."), ("22:52:40", "적립금을 다른 계정으로 보냅니다.")]
TODO = ["`UPDATE coupons SET used = 1 WHERE id = ? AND used = 0`으로 고치고, 바뀐 줄이 하나일 때만 적립금을 넣습니다.", "`point_log`에 회원과 쿠폰 번호를 묶어 겹칠 수 없게(UNIQUE) 합니다. 코드가 틀려도 데이터베이스가 막습니다.", "바깥 서버에 알리는 일은 트랜잭션이 끝난 뒤로 옮깁니다.",
        "`point_log`에서 같은 회원과 같은 쿠폰이 두 번 이상 나오는 줄을 찾아 다른 피해가 있는지 봅니다.", "잘못 준 적립금과 선물로 보낸 적립금을 되돌립니다.", "재고, 잔액, 투표처럼 한 번만 되어야 하는 다른 기능도 같은 방법으로 살펴봅니다."]
