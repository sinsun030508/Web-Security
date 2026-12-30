"""사고 조사 연습의 열아홉 번째 사건: 주소 끝에 .css를 붙인 링크로 회원의 주문 화면을 캐시에 남게 하고, 로그인 없이 꺼내 갔다."""

THIEF, OWNER, TRAP = "203.0.113.19", "198.51.100.140", "/me/orders/sale-2027.css"

MAIL = f"""\
Received: from out.example.org (out.example.org [203.0.113.18]) by mx.mail.example; Wed, 24 Mar 2027 12:01:40 +0900
Authentication-Results: mx.mail.example; spf=pass; dkim=none; dmarc=none
From: "봄맞이 알림" <event@spring-mail.example>
To: jun@mail.example
Subject: 주문 내역에서 쿠폰을 확인하세요
Date: Wed, 24 Mar 2027 12:01:38 +0900
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>쇼핑몰의 내 주문 화면에서 봄 쿠폰을 바로 확인할 수 있습니다.</p>
<p><a href="https://shop.example{TRAP}">https://shop.example{TRAP}</a></p>
"""
CONF = """\
proxy_cache_path /var/cache/nginx/files levels=1:2 keys_zone=files:20m max_size=2g inactive=1h;

server {
    listen 443 ssl;
    server_name shop.example;
    include snippets/security-headers.conf;
    server_tokens off;
    ssl_protocols TLSv1.2 TLSv1.3;

    location / {
        proxy_pass http://127.0.0.1:8000;
    }

    # 그림과 글꼴이 느려서 추가함
    location ~* \\.(?:css|js|png|jpg|woff2)$ {
        proxy_cache files;
        proxy_cache_valid 200 10m;
        proxy_ignore_headers Cache-Control Set-Cookie;
        add_header X-Cache $upstream_cache_status always;
        proxy_pass http://127.0.0.1:8000;
    }
}
"""
HEADERS = """\
HTTP/1.1 200 OK
Server: nginx
Content-Type: text/html; charset=utf-8
Cache-Control: private, no-store
X-Cache: HIT
Content-Security-Policy: default-src 'self'; base-uri 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Strict-Transport-Security: max-age=31536000
"""


def _log() -> str:
    phone, thief, other = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_3 like Mac OS X) Safari/605.1", "curl/8.12.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/148.0"
    rows = [("11:58:20", "198.51.100.22", "GET /", 200, 5230, other), ("11:58:21", "198.51.100.22", "GET /static/site.css", 200, 18340, other), ("12:00:12", THIEF, f"GET {TRAP}", 302, 204, thief), ("12:09:31", OWNER, f"GET {TRAP}", 200, 9417, phone),
            ("12:09:32", OWNER, "GET /static/site.css", 200, 18340, phone), ("12:10:05", THIEF, f"GET {TRAP}", 200, 9417, thief), ("12:15:05", THIEF, f"GET {TRAP}", 200, 9417, thief), ("12:20:05", THIEF, f"GET {TRAP}", 302, 204, thief), ("12:31:18", "198.51.100.22", "GET /me/orders", 200, 8110, other)]
    return "".join(f'{ip} - - [24/Mar/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


ACCESS = _log()
IGNORE_LINE = CONF[:CONF.index("proxy_ignore_headers")].count("\n") + 1
CLUES = [
    ("단서 1. 회원이 받은 메일", "피해를 본 회원이 받은 메일의 원본입니다. 회원은 링크가 진짜 쇼핑몰의 주소인지 확인하고 눌렀고, 평소처럼 자기 주문 내역이 보였습니다. 비밀번호를 적으라는 화면은 없었습니다.", MAIL, "mail_check"),
    ("단서 2. 앞에 있는 웹 서버의 설정", "일주일 전에 그림과 글꼴을 빨리 보여 주려고 아래쪽 묶음을 추가했습니다. 뒤의 쇼핑몰 앱은 `/me/orders/` 뒤에 무엇이 붙어 있어도 주문 화면을 보여 줍니다.", CONF, "code_checker"),
    ("단서 3. 이상한 응답의 헤더", f"조사하면서 로그인하지 않은 컴퓨터로 `{TRAP}`을 열었을 때 받은 헤더입니다. 본문에는 다른 회원의 주문 내역이 있었습니다.", HEADERS, "header_tool"),
    ("단서 4. 접속 기록", f"그날 낮의 기록입니다. 피해를 본 회원의 휴대전화는 `{OWNER}`입니다. 주문 화면은 로그인하지 않으면 302로 로그인 화면에 보냅니다.", ACCESS, "log_checker"),
]
QUESTIONS = [
    ("메일의 링크가 가리키는 사이트의 이름은?", ["shop.example", "https://shop.example"], "단서 1의 `href`에서 `https://`와 다음 빗금 사이입니다.", "진짜 쇼핑몰입니다. 주소를 확인하는 습관만으로는 알아챌 수 없었습니다."),
    ("앱이 '저장하지 말라'고 적은 헤더를 무시하게 한 설정은 몇 번째 줄?", [str(IGNORE_LINE), f"{IGNORE_LINE}행", f"{IGNORE_LINE}번째", f"{IGNORE_LINE}줄"], "도구로 단서 2를 열어 보세요.", "앱은 `private, no-store`를 제대로 붙였습니다. 이 줄이 없었다면 저장되지 않았습니다."),
    ("단서 3에서 응답이 앱이 아니라 저장해 둔 사본에서 나왔음을 알려 주는 헤더는? (이름)", ["X-Cache", "X-Cache: HIT"], "`HIT`은 저장해 둔 것을 찾았다는 뜻입니다.", "로그인을 확인하는 앱까지 요청이 가지 않았습니다."),
    ("설정이 이 화면을 그림이나 글꼴 같은 파일로 여긴 까닭은 주소의 끝에 무엇이 붙어서인가요?", [".css", "css"], "단서 2의 `location ~*` 줄과 메일의 주소를 견주어 보세요.", "앞의 웹 서버는 주소의 끝을 보고, 뒤의 앱은 앞부분을 봅니다. 두 곳이 주소를 다르게 읽는 틈입니다."),
    ("회원의 주문 화면이 저장된 시각은? (시:분:초)", ["12:09:31"], f"단서 4에서 `{OWNER}`가 그 주소를 연 줄입니다.", "회원이 연 순간 회원의 화면이 모두의 사본이 되었습니다."),
    ("범인이 회원의 주문 화면을 처음 받아 간 것은 저장되고 몇 초 뒤인가요?", ["34", "34초"], f"`{THIEF}`가 200을 받은 첫 줄과 앞 문제의 시각을 견주어 보세요.", "두 응답의 크기가 9,417바이트로 같습니다. 범인은 쿠키 없이 열었습니다."),
    ("12시 20분에는 범인이 받아 가지 못했습니다. 사본은 몇 분 동안 남아 있나요?", ["10", "10분"], "단서 2의 `proxy_cache_valid`를 보세요.", "사본이 지워지면 앱이 다시 로그인을 확인합니다. 범인은 5분마다 열어 보며 다른 회원이 누르기를 기다렸습니다."),
]
STORY = [("12:00:12", "범인이 함정으로 쓸 주소를 열어 봅니다. 아직은 로그인 화면으로 갑니다."), ("12:01:38", "진짜 쇼핑몰의 주소에 `.css`를 붙인 링크를 메일로 보냅니다."), ("12:09:31", "로그인해 둔 회원이 링크를 엽니다. 앞의 웹 서버가 그 화면을 파일로 여겨 저장합니다."),
         ("12:10:05", "범인이 같은 주소를 열어, 저장된 회원의 주문 내역을 받아 갑니다."), ("12:19:31", "10분이 지나 사본을 더는 쓰지 않습니다.")]
TODO = ["`proxy_ignore_headers` 줄을 지웁니다. 그러면 앱이 적은 `private, no-store`를 따릅니다.", "주소의 끝이 아니라 `/static/`처럼 파일만 있는 폴더를 정해 저장합니다.", "앱은 `/me/orders/` 뒤에 모르는 글이 붙으면 404로 답합니다.", "저장된 사본(`/var/cache/nginx/files`)을 모두 지웁니다.",
        "접속 기록에서 `/me/`로 시작하고 `.css`나 `.png`로 끝나는 주소를 찾아, 다른 피해자가 있는지 봅니다.", "주문 내역에 있던 이름, 주소, 전화번호가 새어 나갔으므로 피해자에게 알립니다."]
