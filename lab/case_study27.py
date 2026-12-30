"""사고 조사 연습의 스물일곱 번째 사건: 결제 회사인 척 '결제가 끝났다'는 알림을 보내, 돈을 내지 않고 상품권을 받아 갔다."""

import json

COMPANY, THIEF, SHOPPER, PRICE = "198.51.100.50", "203.0.113.226", "198.51.100.161", 50000
FAKE, REAL = [9102, 9103, 9104, 9105, 9106, 9107], [9098, 9100, 9101]
CODE = """\
import sqlite3

from flask import Flask, abort, request

app = Flask(__name__)


@app.post("/webhooks/payment")
def payment_done():
    event = request.get_json()
    if event.get("status") != "DONE" or "orderId" not in event:
        abort(400)
    with sqlite3.connect("shop.db") as db:
        db.execute("UPDATE orders SET status = 'paid' WHERE id = ?", (event["orderId"],))
        send_gift_card(db, event["orderId"])
    return "", 204
"""


def _log() -> str:
    company, thief, person = "PayCompany-Webhook/2.1", "python-requests/2.34.0", "Mozilla/5.0 (iPhone; CPU iPhone OS 19_5 like Mac OS X) Safari/605.1"
    rows = [("20:41:10", SHOPPER, "POST /orders", 302, 0, person), ("20:42:03", COMPANY, "POST /webhooks/payment", 204, 0, company), ("20:55:31", SHOPPER, "POST /orders", 302, 0, person), ("20:56:12", COMPANY, "POST /webhooks/payment", 204, 0, company),
            ("20:58:20", THIEF, "POST /orders", 302, 0, thief), ("20:59:02", COMPANY, "POST /webhooks/payment", 204, 0, company), ("21:03:15", THIEF, "GET /webhooks/payment", 405, 153, thief), ("21:04:40", THIEF, "POST /webhooks/payment", 400, 167, thief)]
    rows += [(f"21:06:{10 + n:02}", THIEF, "POST /orders", 302, 0, thief) for n in range(len(FAKE))]
    rows += [("21:07:02", THIEF, "POST /webhooks/payment", 204, 0, thief)] * len(FAKE) + [("21:07:30", THIEF, "GET /my/giftcards", 200, 6120, thief)]
    return "".join(f'{ip} - - [05/Jul/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


LOG = _log()
_BODY = json.dumps({"orderId": 9100, "status": "DONE", "amount": PRICE})
REQUEST = f"""\
POST /webhooks/payment HTTP/1.1
Host: shop.example
User-Agent: PayCompany-Webhook/2.1
Content-Type: application/json
X-Pay-Timestamp: 1814702172
X-Pay-Signature: 7be0c2d4…(가림)
Content-Length: {len(_BODY)}

{_BODY}
"""
SETTLED = "결제 회사의 7월 5일 정산 목록\n\n주문 번호  금액     승인 시각\n" + "".join(f"{number}       {PRICE:,}   {at}\n" for number, at in zip(REAL, ("20:42:01", "20:56:10", "20:59:00")))
SHIPPED = "쇼핑몰이 상품권을 보낸 주문\n\n주문 번호  금액     보낸 시각\n" + "".join(f"{number}       {PRICE:,}   {at}\n" for number, at in [*zip(REAL, ("20:42:03", "20:56:12", "20:59:02")), *((n, "21:07:02") for n in FAKE)])
CLUES = [
    ("단서 1. 결제 완료 알림을 받는 코드", "결제가 끝나면 결제 회사의 서버가 이 주소를 부릅니다. 이런 것을 웹훅이라고 합니다. `send_gift_card`는 상품권 번호를 메일로 보냅니다.", CODE, "code_checker"),
    ("단서 2. 접속 기록", "7월 5일 저녁의 기록입니다.", LOG, "log_checker"),
    ("단서 3. 결제 회사가 보낸 진짜 알림", "시험용으로 남겨 둔 요청 하나입니다. 헤더의 뜻과 본문의 모양은 결제 회사의 개발 문서에 누구나 볼 수 있게 적혀 있습니다.", REQUEST, ""),
    ("단서 4. 두 목록", "돈이 들어온 목록과 상품권을 보낸 목록입니다.", SETTLED + "\n" + SHIPPED, ""),
]
QUESTIONS = [
    ("진짜 결제 회사의 서버 주소는?", [COMPANY], "단서 2에서 단서 3과 같은 `User-Agent`로 온 곳입니다. 정산 목록의 시각과도 맞춰 보세요.", "`User-Agent`는 누구나 똑같이 적을 수 있으니, 정산 시각과 맞는지까지 보아야 합니다."),
    ("가짜 알림을 보낸 주소는?", [THIEF], "같은 주소가 주문도 하고 결제 알림도 보냈습니다.", "손님의 컴퓨터가 결제 회사 노릇을 할 까닭이 없습니다."),
    ("돈을 내지 않고 받아 간 상품권은 모두 얼마인가요? (원)", [f"{len(FAKE) * PRICE}", f"{len(FAKE) * PRICE:,}", f"{len(FAKE) * PRICE}원", f"{len(FAKE) * PRICE:,}원"], "단서 4의 두 목록에서 한쪽에만 있는 주문을 찾으세요.", f"{FAKE[0]}번부터 {FAKE[-1]}번까지 여섯 건입니다. 쇼핑몰의 화면에는 모두 '결제 완료'로 보였습니다."),
    ("공격자가 처음 보낸 알림이 거절된 시각은? (시:분:초)", ["21:04:40"], "단서 2에서 `POST /webhooks/payment`의 응답이 400인 줄입니다.", "본문의 모양을 틀려 거절되었습니다. 개발 문서를 다시 보고 고쳤을 것입니다."),
    ("코드가 보지 않고 넘어간 헤더 가운데, 보낸 쪽을 증명하는 것의 이름은?", ["X-Pay-Signature"], "단서 3의 헤더를 보세요. 결제 회사와 쇼핑몰만 아는 열쇠로 만드는 값입니다.", "본문과 시각을 열쇠와 함께 계산한 값이라, 열쇠를 모르면 만들 수 없습니다. `X-Pay-Timestamp`는 예전 알림을 다시 보내는 것을 막을 때 씁니다."),
    ("같은 초에 온 가짜 알림은 몇 개인가요?", [str(len(FAKE)), f"{len(FAKE)}개"], "단서 2의 21:07:02를 세어 보세요.", "주문을 여섯 개 만들어 두고 한꺼번에 '결제'했습니다."),
    ("결제 회사의 IP만 허용하면 서명 확인을 빼도 될까요? (예 / 아니요)", ["아니요", "아니오", "아니"], "앞단 서버 뒤에 있을 때 앱이 IP를 어떻게 아는지 떠올려 보세요.", "앞단 서버가 있으면 IP는 `X-Forwarded-For` 같은 헤더로 전해져 꾸밀 수 있고, 결제 회사가 서버를 옮기면 진짜 알림이 막힙니다. IP 제한은 서명에 더하는 것이지 대신하는 것이 아닙니다."),
]
STORY = [("20:58", "한 번은 진짜로 결제해 어떤 일이 일어나는지 봅니다."), ("21:03", "문서에 나온 흔한 주소로 알림을 받는 곳을 찾아봅니다. 405는 '있지만 GET은 안 된다'는 뜻입니다."), ("21:04", "가짜 알림을 보냈다가 모양이 틀려 거절당합니다."), ("21:06", "주문 여섯 개를 만들고 결제하지 않습니다."), ("21:07", "가짜 알림 여섯 개를 보내 상품권 30만 원어치를 받습니다.")]
TODO = ["보낸 상품권 여섯 장을 바로 정지합니다. 이미 쓴 것이 있는지 발행한 곳에 묻습니다.", "알림의 서명을 본문의 원래 글자 그대로 확인하도록 고칩니다. 고치기 전까지는 상품권을 저절로 보내는 기능을 끕니다.", "알림을 받으면 주문 번호로 결제 회사에 되물어, 상태와 금액이 주문과 같은지 확인합니다. 금액이 다른 결제도 이렇게 걸러집니다.",
        "지난 몇 달의 정산 목록과 보낸 목록을 맞춰 보아, 먼저 당한 것이 있는지 찾습니다. 앞으로는 날마다 저절로 맞춰 봅니다.", "같은 알림이 두 번 와도 상품권은 한 번만 보내게 합니다.", "주문한 계정과 주소를 남겨 신고합니다."]
