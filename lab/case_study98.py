"""사고 조사 연습의 아흔여덟 번째 사건: 앞의 프록시와 뒤의 서버가 요청의 끝을 다르게 읽어, 다음 손님이 직원용 명단을 받았다."""

TALK = """\
2028-12-31 09:30  동네 공방 모임의 전시회 사이트

첫 화면을 연 손님 수아
  "어제 저녁에 전시회 첫 화면을 열었는데, 화면은 안 나오고 staff-list.csv라는 파일이
   내려받아졌어요. 다른 사람들 이름과 전화번호가 있어서 놀라서 지웠어요."

프록시를 만든 지호
  "앞에 있는 프록시가 /staff로 시작하는 주소는 403으로 막아요. 기록을 봐도 그날 저녁에
   /staff를 연 사람은 없어요. 프록시는 뒤 서버와의 연결 하나를 여러 손님이 나눠 써요."

앞의 프록시 기록 (12월 30일)
  19:42:06.118  203.0.113.77   POST /postcard        보냄
  19:42:06.131  198.51.100.24  GET  /                보냄      ← 수아

뒤의 서버 기록 (같은 시각, 주소는 모두 프록시)
  19:42:06.119  127.0.0.1      POST /postcard              200
  19:42:06.120  127.0.0.1      GET  /staff/staff-list.csv  200
  19:42:06.132  127.0.0.1      GET  /                      200
"""
INSIDE = "0\r\n\r\nGET /staff/staff-list.csv HTTP/1.1\r\nHost: gallery.example\r\n\r\n"
WIRE = (f"POST /postcard HTTP/1.1\r\nHost: gallery.example\r\nContent-Length: {len(INSIDE)}\r\nTransfer-Encoding: chunked\r\n\r\n{INSIDE}"
        "GET / HTTP/1.1\r\nHost: gallery.example\r\n\r\n").replace("\r\n", "\n")
CODE = """\
# front.py  전시회 사이트의 앞에 놓은 작은 프록시
import re, socketserver
from pool import back  # 뒤 서버와 이어 둔 연결 하나를 모두 나눠 쓴다

class Front(socketserver.StreamRequestHandler):
    def handle(self):
        while line := self.rfile.readline():
            head = line
            while (row := self.rfile.readline()) not in (b"\\r\\n", b""):
                head += row
            if re.match(rb"\\w+ /staff", line):
                self.wfile.write(b"HTTP/1.1 403 Forbidden\\r\\nContent-Length: 0\\r\\n\\r\\n")
                return
            size = re.search(rb"(?i)content-length: *(\\d+)", head)
            body = self.rfile.read(int(size[1])) if size else b""
            back.send(head + b"\\r\\n" + body)
            self.wfile.write(back.read_response())
"""
CLUES = [
    ("단서 1. 두 사람의 말과 두 서버의 기록", "같은 0.02초 동안을 두 서버가 다르게 적었습니다.", TALK, ""),
    ("단서 2. 연결에 흐른 글", "프록시와 뒤 서버 사이의 연결에서 그 순간에 흐른 글입니다. 두 손님의 요청이 이어져 있습니다.", WIRE, "framing_tool"),
    ("단서 3. 앞의 프록시", "요청을 읽고 넘기는 부분입니다. 뒤의 서버는 Go의 `net/http`로 만들었습니다.", CODE, "code_checker"),
]
QUESTIONS = [
    ("같은 순간에 뒤의 서버는 앞의 프록시보다 요청을 몇 개 더 적었나요? 숫자만 적으세요.", ["1", "1개", "한 개", "하나"], "단서 1의 두 기록에서 줄을 세세요.", "1개입니다. 프록시가 넘긴 적이 없다고 여기는 `/staff/staff-list.csv`입니다."),
    ("단서 2의 글을 `Content-Length`만 보고 끊으면 요청은 몇 개인가요? 숫자만 적으세요.", ["2", "2개", "두 개"], "도구의 표에서 '직접 만든 코드'의 첫 줄을 보세요.", f"2개입니다. {len(INSIDE)}바이트를 모두 `/postcard`의 본문으로 봅니다. 프록시가 이렇게 읽었습니다."),
    ("Go의 서버가 `/postcard` 다음으로 읽은 주소는 무엇인가요?", ["/staff/staff-list.csv", "staff/staff-list.csv", "GET /staff/staff-list.csv"], "도구의 표에서 Go 줄을 보세요.", "`/staff/staff-list.csv`입니다. Go는 `Transfer-Encoding`을 먼저 보므로, `0`과 빈 줄에서 본문이 끝났다고 읽었습니다."),
    ("단서 3에서 본문의 길이를 정하는 머리글을 찾는 줄은 몇 번째 줄인가요? 숫자만 적으세요.", ["14", "14번째", "14행"], "`re.search`가 있는 줄입니다.", "14번째 줄입니다. `Transfer-Encoding`은 어디에서도 보지 않고, 16번째 줄에서 받은 머리글을 그대로 뒤로 넘깁니다."),
    ("명단이 요청을 보낸 203.0.113.77이 아니라 수아에게 간 것은, 뒤 서버와의 무엇을 여럿이 나눠 썼기 때문인가요?", ["연결", "연결 하나", "커넥션", "connection", "tcp 연결", "소켓"], "단서 3의 3번째 줄을 보세요.", "연결입니다. `/postcard`의 답 뒤에 명단의 답이 남아 있었고, 프록시는 다음 손님의 요청에 그것을 돌려주었습니다."),
    ("`Content-Length`와 `Transfer-Encoding`이 함께 온 요청을 앞에서 어떤 번호로 답하고 연결을 닫아야 하나요? 숫자만 적으세요.", ["400"], "nginx와 Node가 이 요청에 하는 일입니다.", "400입니다. 어느 쪽으로 읽을지 고르지 않고 거절하면, 뒤의 서버가 다르게 읽을 일도 없습니다."),
]
STORY = [("12월 30일 19:42:06.118", "누군가 `/postcard`로 길이를 두 가지로 적은 요청을 보냅니다. 본문 안에 `/staff/staff-list.csv`를 여는 요청이 들어 있습니다."), ("06.119", "프록시는 첫 줄이 `/staff`가 아니므로 모두 본문으로 보고 뒤로 넘깁니다."), ("06.120", "뒤의 서버는 `0`에서 본문이 끝났다고 읽고, 남은 글을 두 번째 요청으로 처리합니다."), ("06.131", "수아가 첫 화면을 엽니다. 프록시는 연결에 남아 있던 명단을 그 답으로 읽어 돌려줍니다."), ("12월 31일 09:30", "수아가 알려 와 두 기록을 나란히 놓고 봅니다.")]
TODO = ["직접 만든 프록시를 내리고 nginx를 앞에 둡니다. nginx는 길이를 두 가지로 적은 요청을 400으로 거절합니다.", "두 기록의 줄 수가 다른 시각을 모두 찾아, 명단이 다른 손님에게도 갔는지 살핍니다.", "명단이 나간 사람들에게 알리고, 72시간 안에 신고가 필요한지 살펴봅니다.",
        "`/staff`는 앞의 프록시만 믿지 말고 뒤의 서버에서도 로그인과 권한을 확인합니다.", "프록시가 요청마다 번호를 붙여 넘기고 두 기록에 함께 남깁니다. 번호가 없는 요청은 뒤에서 거절합니다."]
