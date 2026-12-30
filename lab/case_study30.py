"""사고 조사 연습의 서른 번째 사건: 방화벽에는 없는 포트를 Docker가 열어, 로그인 기억(세션)이 든 Redis를 바깥에서 읽었다."""

THIEF, STAFF = "203.0.113.140", "192.0.2.21"
PORTS = """\
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      4096       127.0.0.1:3000       0.0.0.0:*     users:(("docker-proxy",pid=1412,fd=7))
tcp   LISTEN 0      4096         0.0.0.0:6379       0.0.0.0:*     users:(("docker-proxy",pid=1398,fd=7))
tcp   LISTEN 0      511          0.0.0.0:443        0.0.0.0:*     users:(("nginx",pid=911,fd=6))
tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*     users:(("sshd",pid=820,fd=3))
"""
FIREWALL = """\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    192.0.2.0/24
443/tcp                    ALLOW IN    Anywhere
"""
COMPOSE = """\
services:
  shop:
    build: .
    ports:
      - "127.0.0.1:3000:3000"
    environment:
      SESSION_STORE: redis://cache:6379/0
    depends_on: [cache]

  # 로그인한 사람의 세션을 넣어 둔다
  cache:
    image: redis:7.4
    ports:
      - "6379:6379"   # 개발할 때 내 컴퓨터에서 보려고 엶
    volumes:
      - cache-data:/data

volumes:
  cache-data:
"""


def _log() -> str:
    staff, thief = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/151.0.0.0 Safari/537.36", "Mozilla/5.0 (X11; Linux x86_64) Firefox/152.0"
    rows = [("08/Aug", "18:04:10", STAFF, "GET /login", 200, 2110, staff), ("08/Aug", "18:04:31", STAFF, "POST /login", 302, 0, staff), ("08/Aug", "18:04:32", STAFF, "GET /admin", 200, 9120, staff), ("08/Aug", "18:22:05", STAFF, "POST /admin/products/77", 302, 0, staff),
            ("09/Aug", "03:12:44", THIEF, "GET /admin", 200, 9120, thief), ("09/Aug", "03:13:20", THIEF, "GET /admin/products", 200, 30441, thief), ("09/Aug", "03:15:02", THIEF, "POST /admin/products/201", 302, 0, thief),
            ("09/Aug", "03:19:36", THIEF, "POST /orders", 302, 0, thief), ("09/Aug", "03:24:11", THIEF, "POST /admin/products/201", 302, 0, thief)]
    return "".join(f'{ip} - - [{day}/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for day, at, ip, asked, status, size, agent in rows)


LOG = _log()
CLUES = [
    ("단서 1. 방화벽 설정", "서버에서 `sudo ufw status verbose`를 친 결과입니다. 담당자는 '필요한 두 개만 열어 두었다'고 합니다.", FIREWALL, ""),
    ("단서 2. 정말로 열려 있는 포트", "같은 서버에서 `ss -tlnp`를 친 결과입니다. 도구는 바깥에서 닿을 수 있는 것부터 보여 줍니다.", PORTS, "port_tool"),
    ("단서 3. 서비스를 띄우는 파일", "`docker compose`가 읽는 파일입니다.", COMPOSE, "code_checker"),
    ("단서 4. 접속 기록", f"8월 8일 저녁부터 9일 새벽까지입니다. `{STAFF}`는 관리자가 쓰는 회사의 주소입니다. 상품 201번은 98만 원짜리 카메라입니다.", LOG, ""),
]
QUESTIONS = [
    ("방화벽 설정에는 없는데 바깥에 열려 있는 포트는?", ["6379", "6379/tcp"], "단서 1에서 `ALLOW`가 붙은 것과 단서 2에서 `0.0.0.0`으로 시작하는 것을 견주어 보세요.", "22와 443은 두 곳에 모두 있습니다. 6379는 방화벽에는 없지만 모든 주소에서 듣고 있습니다."),
    ("그 포트를 연 프로그램은? (단서 2에 적힌 대로)", ["docker-proxy", "docker"], "줄 끝의 `users:` 안을 보세요.", "Docker가 컨테이너의 포트를 바깥으로 이어 줍니다."),
    ("방화벽이 막지 못한 까닭은? (Docker가 규칙을 따로 넣어서 / 방화벽이 꺼져 있어서)", ["Docker가 규칙을 따로 넣어서", "Docker", "규칙을 따로 넣어서"], "단서 1의 첫 줄은 `active`입니다.", "ufw는 이 서버로 들어오는 길에서 막는데, 컨테이너로 가는 요청은 넘겨주는 길로 지나갑니다. 그 길의 규칙은 Docker가 직접 넣으므로 ufw에는 보이지도 않습니다."),
    ("단서 3에서 고쳐야 하는 줄에 적힌 값은?", ["6379:6379", "\"6379:6379\""], "`shop`의 포트와 `cache`의 포트가 어떻게 다른지 보세요.", "`shop`에는 `127.0.0.1:`이 앞에 있어 이 컴퓨터에서만 닿습니다. `cache`에는 없습니다. 게다가 두 컨테이너는 같은 안쪽 네트워크에 있어, `cache`의 `ports`는 아예 없어도 됩니다."),
    ("공격자는 관리자 화면에 들어가면서 로그인 화면을 거쳤나요? (예 / 아니요)", ["아니요", "아니오", "아니"], f"단서 4에서 `{THIEF}`가 보낸 요청에 `/login`이 있는지 보세요.", "첫 요청이 바로 `/admin`이고 200을 받았습니다. 비밀번호를 맞힌 것이 아니라, 이미 로그인한 사람의 세션을 가지고 왔다는 뜻입니다."),
    ("공격자가 Redis에서 가져간 것은 무엇일까요?", ["세션", "관리자의 세션", "세션 번호", "로그인 세션", "session"], "단서 3의 주석과 `SESSION_STORE`를 보세요.", "저장소를 읽을 수 있으면 지금 로그인한 모든 사람의 세션을 볼 수 있습니다. 그 가운데 관리자의 것을 쿠키에 넣으면 비밀번호도 2단계 인증도 묻지 않습니다."),
    ("관리자의 비밀번호만 바꾸면 끝날까요? (예 / 아니요)", ["아니요", "아니오", "아니"], "공격자는 비밀번호를 쓴 적이 없습니다.", "이미 발급한 세션은 그대로 살아 있습니다. 세션을 모두 지워 전부 다시 로그인하게 하고, 포트를 닫아야 끝납니다."),
]
STORY = [("8월 8일 18:04", "관리자가 회사에서 로그인합니다. 세션이 Redis에 저장됩니다."), ("그 뒤", "공격자가 열린 6379번 포트로 Redis에 붙습니다. 비밀번호가 없어 세션을 그대로 읽습니다. 이 일은 웹 서버의 접속 기록에 남지 않습니다."), ("8월 9일 03:12", "관리자의 세션을 쿠키에 넣고 관리자 화면을 엽니다."), ("03:15", "카메라의 값을 바꿉니다."), ("03:19", "싼값에 주문합니다."), ("03:24", "값을 되돌려 놓아 눈에 띄지 않게 합니다.")]
TODO = ["`cache`의 `ports`를 지우고 다시 띄웁니다. 개발할 때만 필요하면 `127.0.0.1:6379:6379`로 적습니다.", "밖에 있는 다른 컴퓨터에서 6379번이 정말 닫혔는지 확인합니다. 서버 안에서 확인하면 언제나 열려 보입니다.", "Redis의 세션을 모두 지워, 모든 사람이 다시 로그인하게 합니다.",
        "Redis에 비밀번호를 겁니다. Docker용 Redis는 바깥 접속을 스스로 막는 보호 모드가 꺼진 채로 나옵니다.", "03:19의 주문을 멈추고, 관리자가 바꾼 상품 값 가운데 회사 주소에서 오지 않은 것이 더 있는지 찾습니다.", "Redis가 바깥에 열려 있던 동안 다른 회원의 세션도 읽혔을 수 있으므로 개인정보 유출 여부를 따져 봅니다.",
        "관리자 화면에서 값을 바꿀 때는 비밀번호를 다시 묻고, 세션을 쓰는 주소가 갑자기 바뀌면 다시 로그인하게 합니다."]
