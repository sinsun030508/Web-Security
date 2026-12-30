"""사고 조사 연습의 서른다섯 번째 사건: 새로 단 감시 카메라 녹화기가 공유기에 텔넷을 열어 달라고 했고, 기본 비밀번호로 들어온 공격자가 회사 안을 훑었다."""

from datetime import datetime, timedelta

ROUTER, RECORDER, COUNTER, FILES = "192.168.0.1", "192.168.0.64", "192.168.0.21", "192.168.0.10"
THIEF, ORDERS, UPDATE = "203.0.113.171", "198.51.100.214", "192.0.2.90"
ENTERED = datetime(2027, 10, 16, 2, 14, 37)
KNOCKED = [f"192.168.0.{n}" for n in (2, 5, 10, 11, 12, 20, 21, 22, 23, 30, 31, 40)]


def _line(at, verdict, src, dst, dport, sport=41000, into="eth0", out="br0"):
    return f"{at:%b %d %H:%M:%S} router kernel: [FW {verdict}] IN={into} OUT={out} SRC={src} DST={dst} LEN=60 TTL=51 PROTO=TCP SPT={sport} DPT={dport} SYN"


def _wall() -> str:
    rows = [(datetime(2027, 10, 15, 11, 3, 9), "ACCEPT", COUNTER, UPDATE, 443, 51020, "br0", "eth0")]
    rows += [(ENTERED - timedelta(minutes=6) + timedelta(seconds=n * 2), "DROP", THIEF, ROUTER, port, 40100 + n, "eth0", "") for n, port in enumerate((21, 22, 80, 443, 554, 3389, 5900, 8000, 8080, 8443))]
    rows += [(ENTERED, "ACCEPT", THIEF, RECORDER, 23, 40177)]
    rows += [(ENTERED + timedelta(minutes=3, seconds=300 * n + n % 3), "ACCEPT", RECORDER, ORDERS, 8443, 38000 + n, "br0", "eth0") for n in range(14)]
    rows += [(ENTERED + timedelta(minutes=21, seconds=n), "ACCEPT" if ip == FILES else "DROP", RECORDER, ip, 445, 39000 + n, "br0", "br0") for n, ip in enumerate(KNOCKED)]
    rows += [(datetime(2027, 10, 16, 10, 2, 44), "ACCEPT", COUNTER, UPDATE, 443, 51300, "br0", "eth0")]
    return "\n".join(_line(*row) for row in sorted(rows)) + "\n"


WALL = _wall()
FORWARDS = f"""\
공유기 관리 화면 > 포트 포워딩

바깥 포트   안쪽 주소              만든 방법            만든 때               설명
443        {FILES}:443        직접 입력            2027-03-02 10:11:20   shop-files
23         {RECORDER}:23        자동(UPnP)           2027-10-15 16:40:52   NVR-REMOTE
"""
PORTS = """\
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:23              0.0.0.0:*               LISTEN      141/telnetd
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      163/webview
tcp        0      0 0.0.0.0:554             0.0.0.0:*               LISTEN      170/rtspd
"""
CRON = f"""\
0 4 * * 0 /usr/bin/disk-check
*/5 * * * * /tmp/.nvr/agent {ORDERS} 8443
"""
CLUES = [
    ("단서 1. 공유기의 포트 포워딩", f"바깥에서 온 접속을 안쪽의 어느 기기로 넘길지 정한 표입니다. 녹화기(`{RECORDER}`)는 10월 15일 오후에 설치했고, 설치 기사는 공유기를 만지지 않았다고 합니다.", FORWARDS, ""),
    ("단서 2. 녹화기가 열어 둔 포트", "녹화기에 들어가 `netstat -tlnp`로 본 것입니다. 설명서에는 관리자 아이디와 비밀번호가 `admin`, `12345`라고 적혀 있고, 바꾼 적이 없습니다.", PORTS, "port_tool"),
    ("단서 3. 공유기의 방화벽 기록", f"10월 15일부터 이틀 동안의 기록입니다. 안쪽 기기는 `192.168.0.`으로 시작하고, 파일 서버는 `{FILES}`입니다. 공유기가 넘긴 접속은 넘긴 다음의 주소로 적힙니다.", WALL, "fire_log"),
    ("단서 4. 녹화기의 예약 작업", "녹화기에서 `crontab -l`로 본 것입니다. 같은 기기를 쓰는 다른 가게에는 첫 줄만 있다고 합니다.", CRON, "startup_tool"),
]
QUESTIONS = [
    ("공격자가 처음 들어온 기기의 주소는?", [RECORDER, "녹화기"], "단서 3에서 바깥의 주소가 안쪽 기기에 붙어 통과한 줄을 찾으세요.", "컴퓨터가 아니라 어제 단 감시 카메라의 녹화기입니다."),
    ("그때 들어온 포트 번호는?", ["23", "23번"], "같은 줄의 `DPT`입니다.", "텔넷입니다. 카메라와 공유기를 노리는 프로그램이 가장 먼저 두드리는 문입니다. 기본 비밀번호를 그대로 두었으니 맞힐 필요도 없었던 것으로 보입니다."),
    ("공유기에 그 포트를 열어 달라고 한 기능의 이름은? (네 글자, 영문)", ["UPnP"], "단서 1의 `만든 방법`을 보세요.", "안쪽의 기기가 부탁하면 공유기가 묻지 않고 문을 여는 기능입니다. 사람은 아무것도 열지 않았는데 문이 열렸습니다."),
    ("문이 열리고 공격자가 들어오기까지 걸린 시간은? (시간만, 예: 5시간)", ["9시간", "9", "9시간 33분"], "단서 1의 만든 때와 단서 3의 통과한 시각을 빼 보세요.", "9시간 33분입니다. 인터넷에는 온종일 모든 주소를 두드리는 프로그램이 있어, 연 문은 하루를 넘기지 않고 발견됩니다."),
    ("녹화기가 회사 안에서 두드린 기기는 몇 대?", [str(len(KNOCKED)), f"{len(KNOCKED)}대"], f"단서 3에서 `SRC={RECORDER}`이고 `DPT=445`인 줄을 세세요.", "카메라 녹화기가 파일 공유를 찾을 까닭은 없습니다."),
    ("그 가운데 접속이 통과한 기기의 주소는?", [FILES], "`ACCEPT`인 줄은 하나입니다.", "파일 서버입니다. 연결이 됐다는 것까지만 알 수 있고, 로그인했는지는 이 단서만으로는 알 수 없음. 파일 서버의 로그인 기록을 보아야 합니다."),
    ("녹화기가 명령을 받으러 가는 바깥 주소는?", [ORDERS], "단서 4의 둘째 줄과, 단서 3에서 5분마다 되풀이되는 줄을 짝지어 보세요.", "들어온 주소와 다릅니다. 들어온 주소만 막으면 녹화기는 계속 명령을 받습니다."),
]
STORY = [("10월 15일 16:40", "새로 단 녹화기가 UPnP로 공유기에 23번 포트를 열어 달라고 하고, 공유기가 엽니다."), ("10월 16일 02:08", "공격자의 주소가 공유기의 여러 포트를 두드리지만 모두 막힙니다."), ("02:14", "열려 있던 23번으로 녹화기에 들어갑니다. 설명서에 적힌 비밀번호가 그대로였습니다."),
         ("02:17", f"녹화기에 넣은 프로그램이 5분마다 `{ORDERS}`에 명령을 받으러 갑니다."), ("02:35", f"녹화기가 안쪽 기기 {len(KNOCKED)}대의 파일 공유를 두드리고, 파일 서버와 연결됩니다."), ("10월 18일", "느려진 인터넷을 살펴보다 공유기의 기록에서 발견합니다.")]
TODO = ["녹화기의 랜선을 뽑습니다. 메모리에만 있는 흔적이 사라지므로 전원은 기록을 옮긴 다음에 끕니다.", "공유기에서 23번 포워딩을 지우고 UPnP를 끕니다. 다른 기기가 연 문도 함께 확인합니다.", f"`{THIEF}`와 `{ORDERS}`를 모두 막고, 다른 기기가 같은 곳에 접속했는지 찾습니다.",
        f"파일 서버(`{FILES}`)의 로그인 기록에서 10월 16일 02시 35분쯤 녹화기의 주소를 찾습니다.", "녹화기를 공장 초기화하고 펌웨어를 새 판으로 올린 다음, 비밀번호를 바꾸고 텔넷을 끕니다. 끌 수 없으면 다른 제품으로 바꿉니다.", "카메라, 프린터 같은 기기는 손님용 와이파이처럼 회사 컴퓨터와 떨어진 네트워크에 둡니다.", "밖에서 카메라를 볼 일이 있으면 포트를 여는 대신 VPN을 씁니다."]
