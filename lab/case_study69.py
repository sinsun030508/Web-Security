"""사고 조사 연습의 예순아홉 번째 사건: 한 번 누른 기부가 두 번 처리됐다. 암호를 풀지 못한 사람이 패킷을 그대로 다시 보냈다."""

REPORT = """\
2028-07-03 10:05  정기 후원자
  "토요일 낮에 카페에서 '지난번처럼 기부하기'를 딱 한 번 눌렀습니다. 감사 화면도 봤고요.
   그런데 3만 원이 두 번 나갔어요. 두 번째 시각에는 휴대전화를 가방에 넣고 책을 읽고 있었습니다."

보호소 사무국
  "기록을 보니 두 번 모두 같은 IP 주소이고, 로그인 쿠키도 후원자님 것입니다.
   두 번 누르신 것으로 보이는데, 죄송하지만 저희 잘못은 아닌 것 같습니다."

서버 담당자
  "비밀번호나 쿠키가 새어 나간 흔적은 없습니다. 접속은 모두 HTTPS이고, 지난달에 더 빠른 HTTP/3도 켰어요.
   화면을 새로 고쳐서 두 번 처리됐나 했는데, 새로 고친 기록도 없습니다."
"""
SITE = """\
server {
    listen 443 ssl;
    listen 443 quic reuseport;
    server_name shelter.example;
    server_tokens off;
    ssl_certificate     /etc/letsencrypt/live/shelter.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shelter.example/privkey.pem;
    ssl_protocols TLSv1.3;
    # 2028-06-12 다시 오신 분은 첫 화면이 더 빨리 뜨게
    ssl_early_data on;

    # 끝의 두 칸: 접속 번호와, 인사를 마치기 전에 온 요청이면 1
    # log_format main '$remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" c=$connection early=$ssl_early_data';
    access_log /var/log/nginx/shelter.log main;

    add_header Content-Security-Policy "default-src 'self'" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;

    location ~ /\\.(?!well-known) {
        deny all;
    }
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host shelter.example;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
"""
PHONE = "Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 Chrome/150.0.0.0 Mobile Safari/537.36"


def row(clock, request, status, size, number, early="-", back="-", address="203.0.113.24"):
    return f'{address} - - [01/Jul/2028:{clock} +0900] "{request} HTTP/3.0" {status} {size} "{back}" "{PHONE}" c={number} early={early}\n'


HOME = "https://shelter.example/"
LOG = (row("12:28:40", "GET /", 200, 8120, 5102, "1") + row("12:28:41", "GET /static/site.css", 200, 4410, 5102, back=HOME) + row("12:28:41", "GET /static/dogs.jpg", 200, 88213, 5102, back=HOME)
       + row("12:31:05", "GET /donate/again?amount=30000", 303, 0, 5117, "1", HOME) + row("12:31:05", "GET /thanks", 200, 3015, 5117, back=HOME) + row("12:31:06", "GET /static/thanks.jpg", 200, 51877, 5117, back=HOME + "thanks")
       + row("12:33:19", "GET /", 200, 8120, 5121, address="198.51.100.77") + row("12:34:40", "GET /donate/again?amount=30000", 303, 0, 5126, "1", HOME) + row("12:41:02", "GET /news", 200, 6020, 5133, address="198.51.100.77"))
APP = """\
# 기부 앱의 기록 (한국 시각)
2028-07-01 12:31:05  donate member=2207 amount=30000 form=again-91f3 card=ok   → 303 /thanks
2028-07-01 12:31:05  view   member=2207 page=/thanks
2028-07-01 12:34:40  donate member=2207 amount=30000 form=again-91f3 card=ok   → 303 /thanks

# '지난번처럼 기부하기'를 처리하는 곳
@app.get("/donate/again")
@login_required
def donate_again():
    amount = min(int(request.args["amount"]), 1_000_000)
    form = request.cookies.get("again_form", "")          # 첫 화면을 그릴 때마다 새로 정해 쿠키에 넣는다
    charge(current_user, amount)
    log.info("donate member=%s amount=%s form=%s card=ok", current_user.id, amount, form)
    return redirect("/thanks", 303)
"""
CLUES = [
    ("단서 1. 세 사람의 말", "후원자, 사무국, 서버 담당자에게 들은 것입니다.", REPORT, ""),
    ("단서 2. nginx의 설정", "HTTP/3과 함께 켠 것이 하나 더 있습니다.", SITE, "code_checker"),
    ("단서 3. 접속 기록", "그날 낮의 기록 가운데 후원자의 주소와 앞뒤의 줄입니다. `c=`는 접속 번호, `early=1`은 인사를 마치기 전에 온 요청입니다.", LOG, ""),
    ("단서 4. 앱의 기록과 코드", "`form`은 기부 화면마다 하나씩 정하는 번호입니다.", APP, ""),
]
QUESTIONS = [
    ("두 번째 기부가 온 접속의 번호는?", ["5126", "c=5126"], "단서 3에서 `/donate/again`이 두 번 나옵니다. 뒤의 것을 보세요.", "주소, 브라우저, 금액이 첫 번째와 똑같습니다. 카페의 와이파이를 쓰는 사람은 모두 같은 주소로 보이니, IP가 같다는 것은 '같은 카페'라는 뜻일 뿐입니다."),
    ("첫 번째 기부 바로 뒤에는 있는데 두 번째 뒤에는 없는 화면의 주소는?", ["/thanks", "thanks", "/thanks/"], "서버는 두 번 모두 303으로 `/thanks`에 가라고 답했습니다. 진짜 브라우저라면 어떻게 할까요?", "진짜 브라우저는 곧바로 감사 화면을 엽니다. 두 번째를 보낸 쪽은 답을 풀 열쇠가 없어, 어디로 가라는지도 읽지 못했습니다. 사람이 두 번 눌렀다면 감사 화면도 두 번 열렸어야 합니다."),
    ("두 기부 모두 인사를 마치기 전에 온 요청이었습니다. 이것을 켠 설정의 이름은?", ["ssl_early_data", "ssl_early_data on", "ssl_early_data on;"], "단서 2에서 2028-06-12의 주석 아래를 보세요.", "0-RTT라고 부릅니다. 인사를 기다리지 않아 빠르지만, 서버는 그 패킷이 지금 만든 것인지 몇 분 전 것을 다시 보낸 것인지 가리지 못합니다. TLS 1.3의 표준도 그렇게 적어 두었습니다."),
    ("다시 보낸 사람은 금액을 30만 원으로 바꿀 수 있었을까요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "그 사람은 패킷의 내용을 풀지 못했습니다.", "내용을 읽지도 고치지도 못합니다. 한 글자라도 바꾸면 서버가 버립니다. 할 수 있는 것은 똑같이 한 번 더 보내는 것뿐이지만, 기부나 송금은 그것만으로 충분합니다."),
    ("앱의 기록에서 두 기부가 같은 화면에서 온 것임을 보여 주는 값은?", ["again-91f3", "form=again-91f3"], "단서 4의 두 줄에서 시각 말고 무엇이 같은지 보세요.", "앱은 화면마다 다른 번호를 이미 만들어 두고, 기록만 하고 확인하지 않았습니다. 이미 쓴 번호면 거절하는 한 줄이 있었다면 두 번째는 처리되지 않았습니다."),
    ("브라우저는 POST를 0-RTT로 보내지 않습니다. 그런데도 기부가 그렇게 온 까닭은 단추가 어떤 메서드의 주소였기 때문인가요?", ["get", "GET", "get 요청"], "단서 4의 `@app.` 뒤를 보세요.", "브라우저는 '보기만 하는 요청'인 GET만 미리 보냅니다. 돈을 옮기는 일을 GET으로 만들어, 브라우저가 안전하다고 믿고 미리 보냈습니다. 같은 까닭으로 다른 사이트의 그림 주소 하나로도 기부가 됩니다(CSRF)."),
]
STORY = [("6월 12일", "서버 담당자가 HTTP/3을 켜며 0-RTT도 함께 켭니다. 앱에는 알리지 않습니다."), ("7월 1일 12:31:05", "후원자가 카페에서 단추를 한 번 누릅니다. 브라우저는 GET이라 인사와 함께 미리 보냅니다."), ("같은 때", "같은 와이파이의 누군가가 암호화된 패킷을 그대로 적어 둡니다. 내용은 읽지 못합니다."),
         ("12:34:40", "적어 둔 패킷을 다시 보냅니다. 서버는 새 접속으로 알고 한 번 더 기부를 처리합니다."), ("7월 3일", "사무국이 IP와 쿠키가 같다는 것만 보고 후원자가 두 번 눌렀다고 답합니다.")]
TODO = ["두 번째 3만 원을 돌려주고, 후원자에게 두 번 누른 것이 아니었다고 알립니다.", "`ssl_early_data off;`로 끄고 nginx에 알립니다. 접속 기록의 `early=1`에서 값을 바꾸는 주소가 또 있는지 찾습니다.", "기부를 POST로 바꾸고 CSRF 토큰을 확인합니다.",
        "화면마다의 번호를 데이터베이스에 한 번만 들어가는 값(UNIQUE)으로 적고, 이미 있으면 처리하지 않습니다. 통신이 끊겨 앱이 다시 보내는 경우도 함께 막습니다.", "0-RTT를 다시 켜려면 `proxy_set_header Early-Data $ssl_early_data;`로 앱에 알리고, 값을 바꾸는 요청은 425로 돌려보냅니다.",
        "누가 다시 보냈는지는 이 기록으로 알 수 없습니다. '같은 IP와 쿠키'만으로 본인이라고 정하지 않도록 사무국의 안내를 고칩니다."]
