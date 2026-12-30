"""사고 조사 연습의 서른여섯 번째 사건: 공짜로 풀린 유료 프로그램에 든 악성코드가, 방화벽에 막히자 저장된 비밀번호를 DNS 이름에 실어 내보냈다."""

from datetime import datetime, timedelta

from lab.dns_log import dnsmasq_line

PC, OTHER, GATEWAY, OUTSIDE = "192.168.0.33", "192.168.0.21", "192.168.0.1", "203.0.113.205"
OWNER, FILE, SIZE = "font-metrics.example", "saved-logins.csv", 16
STARTED = datetime(2027, 10, 22, 14, 6, 10)
BODY = "practice only. not a real password. "
PIECES = [f"{FILE:<{SIZE}}"[:SIZE], *((BODY * 20)[n * SIZE:(n + 1) * SIZE] for n in range(35))]


def _day(at):
    return f"{at:%b %d %H:%M:%S}"


def _names() -> str:
    rows = [(STARTED - timedelta(minutes=m), name, who, "198.51.100.10") for m, name, who in ((190, "shop.example", OTHER), (171, "mail.shop.example", PC), (64, "fonts.example", PC), (31, "free-design-tools.example", PC), (12, "news.example", OTHER))]
    rows += [(STARTED + timedelta(seconds=40 + n * 3), f"{n:02d}{piece.encode().hex()}.{OWNER}", PC, "NODATA-IPv4") for n, piece in enumerate(PIECES)]
    rows += [(STARTED + timedelta(minutes=50), "shop.example", OTHER, "198.51.100.10")]
    return "\n".join(dnsmasq_line(_day(at), name, who, answer, "TXT" if name.endswith(OWNER) else "A") for at, name, who, answer in sorted(rows)) + "\n"


def _wall() -> str:
    def line(at, verdict, src, dst, port, proto="TCP"):
        return f"{_day(at)} router kernel: [FW {verdict}] IN=br0 OUT=eth0 SRC={src} DST={dst} LEN=60 TTL=63 PROTO={proto} SPT={49000 + at.second + at.minute} DPT={port}"
    rows = [line(STARTED - timedelta(minutes=31), "ACCEPT", PC, "198.51.100.77", 443), line(STARTED - timedelta(minutes=12), "ACCEPT", OTHER, "198.51.100.10", 443)]
    rows += [line(STARTED + timedelta(seconds=n * 4), "DROP", PC, OUTSIDE, port) for n, port in enumerate((8443, 8080, 4444, 1080, 9001, 2222, 5000, 6000, 7000, 8888))]
    rows += [line(STARTED + timedelta(minutes=50), "ACCEPT", OTHER, "198.51.100.10", 443)]
    return "\n".join(rows) + "\n"


NAMES, WALL = _names(), _wall()
TALK = """\
10월 22일 금요일, 디자인 팀 대화방

13:31  하늘   견적 받은 프로그램 너무 비싼데, 공짜로 되는 판을 찾았어요
13:33  보라   그거 정품이에요?
13:36  하늘   정품 확인만 빼 둔 거래요. 설명서에 백신이 잘못 잡으니 끄고 설치하라고 돼 있네요
14:05  하늘   설치했어요! 잘 열려요
14:20  하늘   근데 컴퓨터가 잠깐 느렸다가 괜찮아졌어요
"""
STARTUP = r'''"Kind","Name","Command","User"
"Startup","OneDrive","""C:\Users\sky\AppData\Local\Microsoft\OneDrive\OneDrive.exe"" /background","DESIGN-3\sky"
"Startup","FontMetrics","C:\Users\sky\AppData\Roaming\fontmetrics.exe","DESIGN-3\sky"
"Service","Spooler","C:\Windows\System32\spoolsv.exe","LocalSystem"
'''
CLUES = [
    ("단서 1. 팀 대화방", "하늘 님의 컴퓨터는 `" + PC + "`입니다.", TALK, ""),
    ("단서 2. 공유기의 방화벽 기록", "회사에서는 웹(80, 443번)으로만 바깥에 나갈 수 있습니다. 나머지는 막고 기록합니다.", WALL, "fire_log"),
    ("단서 3. 공유기의 DNS 질의 기록", f"컴퓨터들은 공유기(`{GATEWAY}`)에 이름을 묻고, 공유기가 바깥의 DNS 서버에 대신 묻습니다.", NAMES, "dns_log"),
    ("단서 4. 하늘 님의 컴퓨터에서 저절로 실행되는 것", "10월 25일에 뽑은 목록입니다.", STARTUP, "startup_tool"),
]
QUESTIONS = [
    ("악성코드가 처음 붙으려고 한 바깥 주소는?", [OUTSIDE], "단서 2에서 `DROP`인 줄을 보세요.", "포트를 바꿔 가며 붙어 보았지만 모두 막혔습니다."),
    ("그 주소로 접속은 몇 번 통과했나요?", ["0", "0번", "없음"], f"`{OUTSIDE}`가 있는 줄에 `ACCEPT`가 있는지 보세요.", "방화벽은 할 일을 했습니다. 이 기록만 보면 사고가 없었던 것처럼 보입니다."),
    ("자료를 실어 보낸 이름의 주인(도메인)은?", [OWNER], "단서 3에서 길고 서로 다른 이름의 뒷부분을 보세요.", "이 도메인을 산 사람은 자기 DNS 서버로 온 질의를 모두 적어 둡니다. 답은 필요 없습니다. 묻는 것이 곧 보내는 것입니다."),
    ("첫 번째 이름에 실린 파일 이름은? 앞의 두 숫자는 차례이고, 나머지는 hex입니다.", [FILE], "첫 이름의 점 앞에서 맨 앞 `00`을 떼고, `/tools`의 16진수 디코딩에 넣으세요.", "브라우저에 저장한 아이디와 비밀번호를 뽑아 만든 파일로 보입니다."),
    ("그런 이름은 모두 몇 번 물었나요?", [str(len(PIECES)), f"{len(PIECES)}번"], "차례를 나타내는 숫자가 00부터 시작합니다.", "차례가 있어 받는 쪽에서 다시 이어 붙일 수 있습니다."),
    ("이름 하나에 자료가 16바이트씩 실렸다면, 모두 몇 바이트까지 나갔나요?", [str(len(PIECES) * SIZE), f"{len(PIECES) * SIZE}바이트", f"{len(PIECES) * SIZE} 바이트"], "앞의 답에 16을 곱하세요.", "아주 적지만 아이디와 비밀번호 여남은 개를 담기에는 넉넉합니다. 나간 양이 적다고 피해가 작은 것은 아닙니다."),
    ("컴퓨터를 껐다 켜도 다시 실행되게 해 둔 파일의 이름은?", ["fontmetrics.exe"], "단서 4에서 사용자 폴더 바로 아래에 있는 프로그램을 찾으세요.", "글꼴과 관련된 것처럼 이름을 지었습니다. 설치한 프로그램을 지워도 이것은 남습니다."),
]
STORY = [("10월 22일 13:35", "하늘 님이 유료 프로그램의 공짜 판을 내려받습니다. 설명서는 백신을 끄라고 했습니다."), ("14:05", "설치하자 프로그램과 함께 악성코드가 실행됩니다."), ("14:06", f"악성코드가 `{OUTSIDE}`에 열 번 붙어 보지만 방화벽이 모두 막습니다."),
         ("14:06 ~ 14:08", f"저장된 비밀번호를 잘게 나눠 `{OWNER}`의 이름에 싣고 {len(PIECES)}번 묻습니다."), ("그 뒤", "컴퓨터를 켤 때마다 다시 실행되게 등록합니다."), ("10월 25일", "하늘 님이 쓰던 쇼핑몰 관리 계정에 다른 나라에서 로그인하려 했다는 알림이 옵니다.")]
TODO = ["하늘 님의 컴퓨터를 네트워크에서 떼고, 브라우저에 저장했던 비밀번호를 다른 컴퓨터에서 모두 바꿉니다. 로그인되어 있던 세션도 끊습니다.", f"DNS에서 `{OWNER}`를 막고, 다른 컴퓨터도 이 이름을 물었는지 기록을 찾습니다.", "감염된 컴퓨터는 치료하지 말고 다시 설치합니다. 백신을 끈 동안 무엇이 더 들어왔는지 다 알기 어렵습니다.",
        "컴퓨터가 회사의 DNS 서버에만 묻게 하고, 길고 서로 다른 이름을 많이 물으면 알림이 오게 합니다.", "프로그램은 정해진 곳에서만 받게 하고, 직원 계정으로는 백신을 끄지 못하게 합니다.", "비밀번호는 브라우저 대신 잠글 수 있는 비밀번호 보관함에 두고, 관리 계정에는 패스키를 씁니다.", "비싼 프로그램이 필요한 사람이 말할 수 있는 길을 만듭니다. 못 사게만 하면 몰래 찾게 됩니다."]
