"""패킷 분석 도전의 두 번째 캡처: 횟수 제한과 캐시를 노린 공격. 가짜 패킷을 조립해서 만든다."""

import json
from functools import lru_cache
from ipaddress import ip_address
from urllib.parse import urlencode

from lab.pcap_from_lab import Tape

FILE_NAME = "sample-shop.pcap"
SHOP, THIEF, MEMBER, GUEST = "10.0.0.20", "203.0.113.9", "198.51.100.20", "192.0.2.15"
HOST, FAKE, TRAP, COUPON = "shop.example.test", "shop-help.example", "/mypage/photo.css", "SPRING-0417"
SESSION, STOLEN = "session=practice-member-session", "session=practice-thief-session"
TRIES, RUSH, WON = 30, 6, 4


@lru_cache(maxsize=1)
def capture() -> bytes:
    tape = Tape()
    tape.server, tape.web = ip_address(SHOP).packed, 80

    def visit(who, method, path, status="200 OK", page="", form=None, data=None, cookie="", more=(), told=(), wait=4):
        body = json.dumps(data).encode() if data else urlencode(form).encode() if form else b""
        asked = [f"{method} {path} HTTP/1.1", f"Host: {HOST}", "User-Agent: Mozilla/5.0", "Accept: text/html,*/*", *more]
        asked += [f"Cookie: {cookie}"] if cookie else []
        asked += [f"Content-Type: application/{'json' if data else 'x-www-form-urlencoded'}", f"Content-Length: {len(body)}"] if body else []
        answer = page.encode()
        kind = "application/json" if data else "text/html; charset=utf-8"
        reply = [f"HTTP/1.1 {status}", f"Content-Type: {kind}", f"Content-Length: {len(answer)}", *told]
        tape.clock += int(wait * 1_000_000)
        tape.me = ip_address(who).packed
        tape.talk("\r\n".join(asked).encode() + b"\r\n\r\n" + body, "\r\n".join(reply).encode() + b"\r\n\r\n" + answer)
        tape.clock -= 280_000 if wait < 1 else 0

    mypage = "<h1>내 정보</h1><p>홍보라 님, 적립금 12,000원</p>"
    visit(GUEST, "GET", "/", page="<h1>봄맞이 쿠폰</h1>")
    visit(MEMBER, "GET", "/mypage", page=mypage, cookie=SESSION, told=["Cache-Control: private, no-store"])
    # 재설정 메일의 링크를 다른 사이트로 바꾸려 한다
    visit(THIEF, "POST", "/password/forgot", page="메일을 보냈습니다.", form={"username": "bora"}, more=[f"X-Forwarded-Host: {FAKE}"])
    # 요청 하나에 쿠폰 번호 서른 개
    codes = [f"SPRING-{400 + i:04d}" for i in range(TRIES)]
    query = "{ " + " ".join(f'c{i}: checkCoupon(code: "{code}") {{ valid }}' for i, code in enumerate(codes)) + " }"
    answer = json.dumps({"data": {f"c{i}": {"valid": code == COUPON} for i, code in enumerate(codes)}})
    visit(THIEF, "POST", "/graphql", page=answer, data={"query": query}, cookie=STOLEN)
    # 한 번만 쓸 수 있는 쿠폰을 겹쳐 보낸다
    for i in range(RUSH):
        visit(THIEF, "POST", "/coupon/redeem", "200 OK" if i < WON else "409 Conflict", "적립금 5,000원" if i < WON else "이미 쓴 쿠폰입니다.",
              form={"code": COUPON}, cookie=STOLEN, wait=4 if i == 0 else 0.02)
    # 회원이 파일처럼 꾸민 링크를 누르고, 공격자가 저장된 화면을 받아 간다
    visit(MEMBER, "GET", TRAP, page=mypage, cookie=SESSION, told=["Cache-Control: public, max-age=600", "X-Cache: MISS"])
    visit(THIEF, "GET", TRAP, page=mypage, told=["Cache-Control: public, max-age=600", "X-Cache: HIT"])
    # 숫자로 바꿔 적은 내부 주소
    visit(THIEF, "GET", "/preview?" + urlencode({"url": "http://2130706433:9200/"}), "403 Forbidden", "열 수 없는 주소입니다.", cookie=STOLEN)
    visit(GUEST, "GET", "/items?page=2", page="<h1>상품</h1>")
    return tape.data()


QUESTIONS = [
    ("공격자의 IP 주소는?", [THIEF], '`http.request.method == "POST"`를 보낸 주소를 보세요.', "이 캡처의 POST 요청은 모두 이 주소에서 왔습니다."),
    ("비밀번호 재설정 요청에 끼워 넣은 가짜 사이트의 이름은?", [FAKE], '`http.request.uri contains "forgot"`으로 찾은 요청의 헤더를 모두 펼쳐 보세요.',
     "`X-Forwarded-Host` 값으로 링크를 만드는 서버라면, 회원의 메일에 이 사이트로 가는 재설정 링크가 들어갑니다."),
    ("`/graphql` 요청 하나에 담긴 쿠폰 확인은 모두 몇 번?", [str(TRIES), f"{TRIES}번"], "요청의 JSON에서 별명이 `c0`부터 어디까지 있는지 보세요. 0부터 셉니다.",
     "서버가 요청 수만 센다면 한 번으로 보입니다."),
    ("그 가운데 진짜로 있던 쿠폰 번호는?", [COUPON], "응답에서 `valid`가 `true`인 별명을 찾고, 요청에서 같은 별명을 찾으세요.", "별명마다 결과가 따로 와서 하나씩 물은 것과 같습니다."),
    ("한 번만 쓸 수 있는 쿠폰은 실제로 몇 번 쓰였나요?", [str(WON), f"{WON}번"], '`http.request.uri contains "redeem"` 요청마다 응답 코드를 보세요.',
     f"{RUSH}번을 1초 안에 보내 {WON}번이 200으로 끝났습니다. 쿠폰을 확인하는 일과 썼다고 적는 일 사이에 다른 요청이 끼어든 것입니다."),
    ("회원이 눌러서 자기 화면이 저장된 주소(경로)는?", [TRAP, TRAP[1:]], "끝이 파일 이름인데 응답이 웹 페이지인 것을 찾으세요.", "앱은 `/mypage`로 알아듣고, 캐시는 스타일 파일로 여겨 저장했습니다."),
    ("공격자가 받은 화면이 저장해 둔 것임을 알려 주는 응답 헤더의 이름은?", ["X-Cache"], "같은 주소를 회원이 연 응답과 공격자가 연 응답을 견주어 보세요. 한쪽은 `MISS`입니다.",
     "공격자는 쿠키를 보내지 않았는데도 회원의 화면을 받았습니다."),
    ("링크 미리 보기로 열게 하려던 내부 주소를 보통 모양의 IP로 적으면?", ["127.0.0.1"], "`/preview` 요청의 숫자를 주소 살펴보기 도구에 넣어 보세요.",
     "2130706433은 127.0.0.1을 숫자 하나로 적은 것입니다. 서버는 403으로 막았습니다."),
]
