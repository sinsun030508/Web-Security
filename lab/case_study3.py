"""사고 조사 연습의 세 번째 사건: 후기에 심은 스크립트가 직원의 로그인 쿠키를 훔쳐 같은 후기 칸에 적었다."""

import html
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from ipaddress import ip_address
from urllib.parse import urlencode

from lab.pcap_from_lab import Tape

FILE_NAME = "case3.pcap"
SHOP, THIEF, STAFF, GUEST = "10.0.0.20", "203.0.113.9", "192.0.2.15", "198.51.100.20"
DAY = datetime(2026, 12, 21, 10, 0, tzinfo=timezone(timedelta(hours=9)))
PRODUCT, REVIEWS, STOLEN_PAGE = "/products/7", "/products/7/reviews", "/admin/orders"
COOKIE = "session=b7e2f0a94c1d4e6f8a35"
SCRIPT = f'배송 빨라요<script>fetch("{REVIEWS}",{{method:"POST",body:new URLSearchParams({{body:document.cookie}})}})</script>'
APP, OLD = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0", "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"

CODE = """\
@app.get("/products/<int:number>")
def product(number):
    rows = db.execute("SELECT body FROM reviews WHERE product_id = ?", (number,))
    reviews = ""
    for row in rows:
        reviews += "<li>" + row["body"] + "</li>"
    return render_template("product.html", number=number, reviews=Markup(reviews))
"""
HEADERS = """\
HTTP/1.1 302 Found
Location: /admin/reviews
Set-Cookie: session=0d9c41f7e2b84a56931c; Path=/; Secure; SameSite=Strict
X-Content-Type-Options: nosniff
"""


def _page(title, reviews):
    rows = "".join(f"<li>{r}</li>" for r in reviews)
    return f'<!doctype html><html lang="ko"><head><meta charset="utf-8"><title>{title}</title></head><body><h1>{title}</h1><ul>{rows}</ul></body></html>'


@lru_cache(maxsize=1)
def capture() -> bytes:
    """단서 파일. 네트워크를 쓰지 않고 바이트를 적어서 만든다."""
    tape = Tape()
    tape.server, tape.web = ip_address(SHOP).packed, 80

    def visit(at, who, method, path, status="200 OK", page="", form=None, cookie="", agent=APP):
        body = urlencode(form).encode() if form else b""
        asked = [f"{method} {path} HTTP/1.1", "Host: shop.example", f"User-Agent: {agent}"]
        asked += [f"Cookie: {cookie}"] if cookie else []
        asked += ["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body)}"] if form else []
        answer = page.encode()
        told = [f"HTTP/1.1 {status}", "Content-Type: text/html; charset=utf-8", f"Content-Length: {len(answer)}"]
        told += [f"Location: {PRODUCT}"] if status.startswith("302") else []
        minute, second = map(int, at.split(":"))
        tape.clock = int((DAY + timedelta(minutes=minute, seconds=second)).timestamp()) * 1_000_000
        tape.me = ip_address(who).packed
        tape.talk("\r\n".join(asked).encode() + b"\r\n\r\n" + body, "\r\n".join(told).encode() + b"\r\n\r\n" + answer)

    usual = ["색이 예뻐요", "잘 쓰고 있어요"]
    visit("02:10", GUEST, "GET", PRODUCT, page=_page("머그컵", usual))
    visit("05:31", THIEF, "GET", PRODUCT, page=_page("머그컵", usual), agent=OLD)
    visit("06:48", THIEF, "POST", REVIEWS, "302 Found", form={"body": SCRIPT}, agent=OLD)
    visit("06:49", THIEF, "GET", PRODUCT, page=_page("머그컵", [*usual, SCRIPT]), agent=OLD)
    visit("30:02", STAFF, "GET", "/admin/reviews", page=_page("새 후기", [SCRIPT]), cookie=COOKIE)
    visit("30:03", STAFF, "POST", REVIEWS, "302 Found", form={"body": COOKIE}, cookie=COOKIE)
    visit("41:20", THIEF, "GET", PRODUCT, page=_page("머그컵", [*usual, SCRIPT, html.escape(COOKIE)]), agent=OLD)
    visit("42:05", THIEF, "GET", STOLEN_PAGE, page=_page("주문 관리", ["5301 김하나 머그컵 2개", "5302 이두리 접시 1개"]), cookie=COOKIE, agent=OLD)
    visit("50:44", GUEST, "GET", "/products/9", page=_page("접시", ["가벼워요"]))
    return tape.data()


CLUES = [
    ("단서 1. 패킷 파일", f"쇼핑몰의 HTTPS를 푸는 앞단과 앱(10.0.0.20) 사이에서 잡은 그날 오전의 패킷입니다. 직원의 자리는 {STAFF}입니다.", "", "packets_auto_upload"),
    ("단서 2. 상품 화면의 코드", "상품과 후기를 보여 주는 코드입니다. 직원이 보는 새 후기 화면도 같은 방식으로 만듭니다.", CODE, "code_checker"),
    ("단서 3. 직원 로그인 응답의 헤더", "직원이 로그인하면 서버가 보내는 헤더입니다.", HEADERS, "header_tool"),
]
QUESTIONS = [
    ("스크립트가 든 후기를 쓴 공격자의 IP 주소는?", [THIEF],
     '자동 분석에서 XSS를 보거나, Wireshark에서 `http.request.method == "POST"`로 찾으세요.', "후기에 `<script>`를 넣었고, 바로 뒤에 상품 화면을 열어 그대로 나오는지 확인했습니다."),
    ("그 후기를 보낸 주소(경로)는?", [REVIEWS, REVIEWS[1:]],
     "공격자의 POST 요청 첫 줄을 보세요.", "누구나 쓸 수 있는 칸이라 로그인도 필요 없었습니다."),
    ("스크립트가 읽어 간 값은 자바스크립트에서 무엇이라고 쓰나요?", ["document.cookie"],
     "후기의 스크립트에서 `body:` 뒤를 보세요.", "그 화면을 연 사람의 쿠키입니다."),
    ("쿠키를 빼앗긴 사람의 IP 주소는?", [STAFF],
     "자동 분석의 '로그인 쿠키가 같은 사이트의 입력값으로 올라감'을 보거나, 공격자가 아닌데 후기 주소로 POST를 보낸 사람을 찾으세요.", "새 후기를 확인하려고 화면을 열었을 뿐입니다. 1초 뒤에 브라우저가 스크립트대로 쿠키를 후기로 올렸습니다."),
    ("이어 붙인 후기를 '안전하니 그대로 내보내라'고 표시한 코드는 몇 번째 줄?", ["7", "7번", "7번째", "7행", "7줄"],
     "`Markup`이 그런 뜻입니다.", "6번째 줄에서 후기와 `<li>`를 더한 글이 이스케이프 없이 나갑니다. 이어 붙이지 말고 목록을 템플릿에 넘겨 `{{ row.body }}`로 보여 주면 태그가 글자로 나옵니다."),
    ("로그인 쿠키에 있었다면 스크립트가 쿠키를 읽지 못했을 속성은?", ["HttpOnly"],
     "응답 헤더 살펴보기가 알려 줍니다.", "`SameSite=Strict`가 있어도, 같은 사이트 안에서 실행된 스크립트는 막지 못합니다."),
    ("공격자가 훔친 쿠키로 연 관리자 주소는?", [STOLEN_PAGE, STOLEN_PAGE[1:]],
     "공격자의 마지막 요청을 보세요. 직원과 같은 쿠키가 들어 있습니다.", "비밀번호를 몰라도 쿠키만 있으면 서버는 직원으로 봅니다."),
]
STORY = [("10:06", "공격자가 후기에 스크립트를 심습니다."), ("10:30", "직원이 새 후기 화면을 열자 스크립트가 실행되어, 직원의 쿠키를 후기로 올립니다. 바깥 서버로 보내지 않아 방화벽에는 걸리지 않습니다."),
         ("10:41", "공격자가 상품 화면을 다시 열어 후기에 적힌 쿠키를 읽습니다."), ("10:42", "그 쿠키로 주문 관리 화면을 엽니다.")]
TODO = ["직원의 로그인을 모두 끊습니다. 비밀번호를 바꾸는 것만으로는 훔친 쿠키가 살아 있을 수 있습니다.", "스크립트가 든 후기와 쿠키가 적힌 후기를 증거로 남긴 다음 지웁니다.",
        "후기를 이어 붙이지 말고 템플릿의 자동 이스케이프로 보여 줍니다. `Markup`과 `|safe`를 쓴 곳을 모두 찾아봅니다.", "로그인 쿠키에 `HttpOnly`를 붙이고, 허락한 스크립트만 실행하는 CSP를 넣습니다.",
        "그 후기를 연 다른 회원의 쿠키도 올라왔는지 확인합니다.", "주문에 담긴 개인정보가 보였으므로 신고와 알림이 필요한지 확인합니다."]
