"""사고 조사 연습의 네 번째 사건: 웹에서 열린 .env의 비밀번호로 서버에 직접 들어와 계정을 남겼다."""

THIEF, STAFF = "203.0.113.77", "192.0.2.15"
FILE, USER, MADE, ROOT = "/.env", "deploy", "support2", "/srv/shop"

CONF = f"""\
server {{
    listen 443 ssl;
    server_name shop.example;
    root {ROOT};

    location / {{
        try_files $uri @app;
    }}
    location @app {{
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }}
}}
"""


def _web() -> str:
    phone, tool = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0", "Mozilla/5.0 (compatible; checker/1.2)"
    rows = [("08:41:02", "198.51.100.20", "/", 200, 5120, phone), ("08:41:09", "198.51.100.20", "/products/7", 200, 4100, phone), ("08:52:30", THIEF, "/", 200, 5120, tool),
            ("08:52:31", THIEF, "/backup.zip", 404, 153, tool), ("08:52:31", THIEF, "/.git/HEAD", 404, 153, tool), ("08:52:32", THIEF, "/config.php.bak", 404, 153, tool),
            ("08:52:32", THIEF, FILE, 200, 318, tool), ("08:55:47", "198.51.100.31", "/products?page=2", 200, 7300, phone), ("09:20:11", "198.51.100.20", "/orders/5188", 200, 840, phone)]
    return "".join(f'{ip} - - [28/Dec/2026:{at} +0900] "GET {path} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, path, status, size, agent in rows)


def _login() -> str:
    key = "ssh2: ED25519 SHA256:cHJhY3RpY2UtZGVwbG95LWtleS1vbmx5"
    rows = [(f"Dec {day} {at}", f"sshd[{pid}]", f"Accepted publickey for {USER} from {STAFF} port {50000 + pid} {key}")
            for day, at, pid in ((23, "09:02:11", 711), (24, "09:05:40", 742), (26, "10:15:03", 790), (28, "08:30:26", 801))]
    ssh = [("09:01:15", 820, f"Failed password for root from {THIEF} port 41022 ssh2"), ("09:01:29", 821, f"Failed password for invalid user shop from {THIEF} port 41030 ssh2"),
           ("09:01:44", 822, f"Accepted password for {USER} from {THIEF} port 41044 ssh2")]
    rows += [(f"Dec 28 {at}", f"sshd[{pid}]", text) for at, pid, text in ssh]
    does = f"  {USER} : TTY=pts/1 ; PWD=/home/{USER} ; USER=root ; COMMAND="
    rows += [("Dec 28 09:03:10", "sudo", f"{does}/usr/sbin/useradd -m -s /bin/bash {MADE}"),
             ("Dec 28 09:03:10", "useradd[840]", f"new user: name={MADE}, UID=1004, GID=1004, home=/home/{MADE}, shell=/bin/bash, from=/dev/pts/1"),
             ("Dec 28 09:03:32", "usermod[844]", f"add '{MADE}' to group 'sudo'"),
             ("Dec 28 09:05:18", "sudo", f"{does}/usr/bin/tee /etc/cron.d/sync"),
             ("Dec 29 02:14:50", "sshd[911]", f"Accepted password for {MADE} from {THIEF} port 42210 ssh2")]
    return "".join(f"{at} web1 {app}: {text}\n" for at, app, text in rows)


CLUES = [
    ("단서 1. 웹 접속 기록", "28일 아침 쇼핑몰의 접속 기록입니다.", _web(), "log_checker"),
    ("단서 2. 서버 로그인 기록", f"같은 서버의 SSH 기록입니다. 직원의 자리는 {STAFF}입니다.", _login(), "login_log"),
    ("단서 3. nginx 설정", "웹 서버의 설정입니다. 앱의 코드와 설정 파일도 같은 폴더에 있습니다.", CONF, "code_checker"),
]
QUESTIONS = [
    ("공격자의 IP 주소는?", [THIEF],
     "접속 기록에서 없는 파일을 잇달아 찾아본 주소를 보세요.", "흔한 파일 이름을 차례로 넣어 보는 프로그램입니다. 인터넷에 열린 사이트에는 날마다 찾아옵니다."),
    ("공격자가 내려받는 데 성공한 숨은 파일은?", [FILE, ".env"],
     "404가 아니라 200으로 답한 것을 찾으세요.", "앱의 데이터베이스 비밀번호를 적어 두는 파일입니다."),
    ("공격자는 SSH에서 몇 번 틀린 뒤에 들어왔나요?", ["2", "2번", "두 번", "두번"],
     "공격자의 주소로 `Failed`가 적힌 줄을 세어 보세요.", "비밀번호는 이미 알고, 아이디만 바꿔 본 것입니다. 이렇게 적게 틀리면 fail2ban에도 걸리지 않습니다."),
    ("공격자가 들어온 계정의 아이디는?", [USER],
     "공격자의 주소로 `Accepted`가 적힌 첫 줄입니다.", "데이터베이스에 쓴 비밀번호를 서버 계정에도 똑같이 썼습니다."),
    ("그 계정의 주인은 평소에 무엇으로 로그인했나요? (기록에 적힌 영어 낱말)", ["publickey", "키", "public key"],
     "`Accepted` 바로 뒤의 낱말을 비교하세요.", "평소에 키만 썼다면 비밀번호 로그인은 꺼 둘 수 있었습니다. 껐다면 비밀번호가 새어도 들어오지 못합니다."),
    ("공격자가 새로 만든 계정의 이름은?", [MADE],
     "`useradd`의 줄을 보세요.", "직원이 비밀번호를 바꿔도 다시 들어오려고 남긴 뒷문입니다. 이튿날 새벽에 이 계정으로 들어왔습니다."),
    ("공격자가 저절로 실행되는 작업을 적어 둔 파일은?", ["/etc/cron.d/sync", "etc/cron.d/sync"],
     "`tee`는 글을 파일에 적는 명령입니다.", "계정을 지워도 이 작업이 남아 있으면 다시 뚫립니다. 무엇을 적었는지는 기록에 없으니 파일을 직접 봐야 합니다."),
    ("nginx가 웹에 통째로 보여 주던 폴더는?", [ROOT, ROOT + "/"],
     "`root`로 시작하는 줄입니다.", "웹에 보일 파일만 모은 `public` 폴더를 가리키고, 점으로 시작하는 이름을 막아야 합니다."),
]
STORY = [("28일 08:52", "공격자의 프로그램이 숨은 파일을 찾다가 `.env`를 내려받습니다."), ("09:01", "파일에 적힌 비밀번호를 여러 아이디에 넣어 보고, 세 번 만에 deploy 계정으로 들어옵니다. 파일의 내용은 기록에 없어 미루어 짐작한 것입니다."),
         ("09:03", "관리자 권한이 있는 새 계정을 만듭니다."), ("09:05", "저절로 실행되는 작업을 심습니다."), ("29일 02:14", "새 계정으로 다시 들어옵니다.")]
TODO = ["서버를 떼어 놓고 디스크와 기록의 사본을 남깁니다. root까지 쓴 공격자라 깨끗한 백업으로 새로 만드는 것이 안전합니다.", "`.env`에 있던 값을 모두 새로 발급받습니다. 파일을 지우는 것으로는 끝나지 않습니다.",
        "nginx의 `root`를 `/srv/shop/public`으로 바꾸고 `location ~ /\\.`을 막습니다.", "SSH의 비밀번호 로그인을 끄고 키로만 들어오게 합니다.", "데이터베이스와 서버 계정에 같은 비밀번호를 쓰지 않습니다. 데이터베이스는 바깥에서 닿지 않는지 확인합니다.",
        "데이터베이스의 자료가 새어 나갔는지 확인해, 필요하면 신고하고 피해자에게 알립니다."]
