"""사고 조사 연습의 백한 번째 사건: 요리 사이트가 제 이름의 주소를 집 안의 서버로 바꾸어, 낡은 태블릿의 브라우저가 집의 연락처를 읽어 넘겼다(DNS 리바인딩)."""

TALK = """\
2029-01-10 19:40  우리 집 연락처

집주인 보람
  "할머니와 고모께 제 이름을 대는 사기 전화가 왔어요. 집 안의 작은 서버에만 적어 둔
   별명까지 알고 있었대요. 그 서버에는 로그인이 없어요. 집 밖에서는 못 들어오니까요."

서버를 만든 동생 가람
  "공유기에서 연 포트는 하나도 없고, 밖에서 두드려 봐도 닫혀 있어요. 다른 사이트의
   스크립트가 읽을까 봐 CORS도 한 줄도 열지 않았어요. 집 기계에서 악성코드도 안 나왔어요."

집에 있는 것
  192.168.0.1    공유기 (이름 서버도 함께 맡음)
  192.168.0.10   작은 서버. 이름은 nas.home.arpa
  192.168.0.21   보람의 노트북
  192.168.0.23   부엌 벽의 태블릿. 브라우저 업데이트가 2023년에 끝남. 9일 저녁에 요리법을 띄워 둠
"""
NAMES = """\
Jan  9 20:51:33 dnsmasq[512]: query[A] nas.home.arpa from 192.168.0.21
Jan  9 20:51:33 dnsmasq[512]: config nas.home.arpa is 192.168.0.10
Jan  9 21:14:02 dnsmasq[512]: query[A] recipe.pancake-day.example from 192.168.0.23
Jan  9 21:14:02 dnsmasq[512]: forwarded recipe.pancake-day.example to 1.1.1.1
Jan  9 21:14:02 dnsmasq[512]: reply recipe.pancake-day.example is 203.0.113.77
Jan  9 21:14:03 dnsmasq[512]: query[A] fonts.example from 192.168.0.23
Jan  9 21:14:03 dnsmasq[512]: forwarded fonts.example to 1.1.1.1
Jan  9 21:14:03 dnsmasq[512]: reply fonts.example is 198.51.100.10
Jan  9 21:16:20 dnsmasq[512]: query[A] recipe.pancake-day.example from 192.168.0.23
Jan  9 21:16:20 dnsmasq[512]: forwarded recipe.pancake-day.example to 1.1.1.1
Jan  9 21:16:20 dnsmasq[512]: reply recipe.pancake-day.example is 192.168.0.10
Jan  9 21:16:22 dnsmasq[512]: query[A] in.pancake-day.example from 192.168.0.23
Jan  9 21:16:22 dnsmasq[512]: forwarded in.pancake-day.example to 1.1.1.1
Jan  9 21:16:22 dnsmasq[512]: reply in.pancake-day.example is 203.0.113.77
"""
SERVER = """\
# 집 서버의 기록 (1월 9일). 시각, 보낸 기계, 요청의 Host, 요청, 답
20:51:34  192.168.0.21  nas.home.arpa               GET /              200
20:51:36  192.168.0.21  nas.home.arpa               GET /api/contacts  200  41명
21:16:21  192.168.0.23  recipe.pancake-day.example  GET /api/contacts  200  41명

# contacts.py  집 서버의 코드
from flask import Flask, jsonify, render_template
from store import read_contacts

app = Flask(__name__)


@app.get("/")
def home():
    return render_template("home.html")


@app.get("/api/contacts")
def contacts():
    return jsonify(read_contacts())


# 공유기의 dnsmasq.conf
interface=br-lan
domain-needed
bogus-priv
no-resolv
server=1.1.1.1
address=/nas.home.arpa/192.168.0.10
log-queries
"""
CLUES = [
    ("단서 1. 두 사람의 말과 집에 있는 기계", "들어온 길도 없고 나쁜 프로그램도 없다고 합니다.", TALK, ""),
    ("단서 2. 공유기의 이름 기록", "집 안의 기계가 물어본 이름과 받은 답입니다.", NAMES, "dns_log"),
    ("단서 3. 집 서버의 기록과 코드, 공유기의 설정", "서버는 80번 포트에서 돌고, 집 안의 누구에게나 답합니다.", SERVER, ""),
]
QUESTIONS = [
    ("21시 16분 21초에 연락처를 받아 간 기계의 주소는 무엇인가요?", ["192.168.0.23", "태블릿"], "단서 3의 기록에서 두 번째 칸을 보세요.", "`192.168.0.23`, 부엌의 태블릿입니다. 밖에서 들어온 것이 아니라 집 안의 브라우저가 물었으므로, 공유기의 방화벽은 볼 일이 없었습니다."),
    ("`recipe.pancake-day.example`의 두 번째 답은 어느 주소였나요?", ["192.168.0.10"], "단서 2를 도구에 넣고 같은 이름의 답 두 개를 견주세요.", "`192.168.0.10`, 집 서버입니다. 처음에는 바깥 주소로 요리법과 스크립트를 주고, 2분 뒤에는 같은 이름의 주소를 집 안으로 바꾸었습니다. 이름의 주인은 아무 주소나 적을 수 있습니다."),
    ("태블릿의 브라우저가 보기에 요리법 페이지와 연락처 요청은 출처가 달랐나요? 예 또는 아니요로 적으세요.", ["아니요", "아니오", "아니", "no", "같았다", "같음"], "출처는 프로토콜, 이름, 포트입니다. IP 주소는 들어가지 않습니다.", "아니요. 이름도 포트도 그대로라 같은 출처입니다. CORS는 출처가 다를 때 보는 것이어서, 열지 않았어도 스크립트가 답을 읽었습니다."),
    ("집 서버가 이 요청이 이상하다는 것을 알 수 있던 머리글의 이름은 무엇인가요?", ["Host", "Host 머리글", "Host 헤더", "호스트"], "보람이 연 요청과 태블릿이 보낸 요청에서 다른 칸을 보세요.", "`Host`입니다. 브라우저는 주소창의 이름을 그대로 보냅니다. 집 서버의 이름은 `nas.home.arpa`뿐이므로 다른 이름은 거절하면 됩니다. 페이지의 스크립트는 `Host`를 고칠 수 없습니다."),
    ("공유기의 dnsmasq가 바깥에서 온 답 가운데 집 안 주소가 든 것을 버리게 하는 설정의 이름은 무엇인가요?", ["stop-dns-rebind", "--stop-dns-rebind"], "단서 2를 넣은 도구의 고치는 법에 있습니다. 이미 적힌 `bogus-priv`는 다른 일을 합니다.", "`stop-dns-rebind`입니다. `bogus-priv`는 집 안 주소의 이름을 거꾸로 묻는 질문을 밖으로 보내지 않는 설정이라, 이런 답은 그대로 통과합니다."),
]
STORY = [("1월 9일 21:14", "부엌의 태블릿이 요리법 사이트를 엽니다. 페이지의 스크립트가 때를 기다립니다."), ("21:16:20", "브라우저가 이름을 다시 묻자, 사이트 주인의 이름 서버가 `192.168.0.10`이라고 답합니다."),
         ("21:16:21", "스크립트가 제 사이트의 `/api/contacts`를 부릅니다. 요청은 집 서버로 가고, 브라우저는 같은 출처의 답이라 스크립트에게 보여 줍니다."), ("21:16:22", "스크립트가 `in.pancake-day.example`로 41명의 연락처를 보낸 것으로 보입니다. 보낸 내용은 기록에 없습니다."), ("1월 10일", "연락처에 있던 가족이 사기 전화를 받습니다.")]
TODO = ["집 서버가 제 이름이 아닌 `Host`를 거절하게 합니다. Flask 3.1부터는 `app.config[\"TRUSTED_HOSTS\"] = [\"nas.home.arpa\"]` 한 줄이면 다른 이름에 400으로 답합니다.", "집 안에만 있는 서버에도 로그인을 둡니다. 낯선 이름의 페이지에는 로그인 쿠키가 가지 않습니다.",
        "공유기의 dnsmasq에 `stop-dns-rebind`를 적습니다.", "업데이트가 끝난 브라우저로는 모르는 사이트를 열지 않습니다. 크롬은 142판부터 바깥 페이지가 집 안의 기계를 부르려 하면 먼저 허락을 받습니다.", "연락처에 있는 사람들에게 알리고, 전화로 돈을 말하면 끊고 다시 걸라고 합니다."]
