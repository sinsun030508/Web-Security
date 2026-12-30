"""패킷 분석 도전의 네 번째 캡처: 감염된 PC가 파일 공유로 서버에 옮겨 가 자료를 가져갔다. 가짜 패킷을 조립해서 만든다."""

from functools import lru_cache
from ipaddress import ip_address

from lab.pcap_from_lab import Tape

FILE_NAME = "sample-smb.pcap"
PC, STAFF, SERVER, NAS, OUTSIDE = "10.0.0.51", "10.0.0.52", "10.0.0.30", "10.0.0.40", "203.0.113.80"
CLOSED = [f"10.0.0.{n}" for n in (31, 32, 33, 35, 36)]
HOST, USER, SHARE, TOOL, PIPE, FILE = "cdn-update.example", "backup", "members", r"Windows\Temp\printfix.exe", "svcctl", "members-2027.xlsx"
WRONG, MORE = 0xC000006D, 0xC0000016
KINDS = {"hello": 0, "login": 1, "join": 3, "open": 5, "close": 6, "read": 8, "write": 9}


def n(value, size=2):
    return value.to_bytes(size, "little")


class Talk:
    """파일 공유(SMB2)의 대화 한 번. rounds에 (물음, 답)을 모은다."""

    def __init__(self, server):
        self.server, self.rounds, self.number, self.tree, self.session = server, [], 0, 0, 0

    def say(self, kind, asked, answered, status=0):
        def made(body, reply):
            head = b"\xfeSMB" + n(64) + n(1) + n(status if reply else 0, 4) + n(KINDS[kind]) + n(1) + n(reply, 4) + bytes(4) + n(self.number, 8) + n(0xFEFF, 4) + n(self.tree, 4) + n(self.session, 8) + bytes(16)
            return (64 + len(body)).to_bytes(4, "big") + head + body
        self.rounds.append((made(asked, 0), made(answered if not status or status == MORE else n(9) + bytes(7), 1)))
        self.number += 1

    def hello(self):
        self.say("hello", n(36) + n(1) + n(1) + bytes(6) + b"practice-client!" + bytes(8) + n(0x302), n(65) + n(3) + n(0x302) + bytes(2) + b"practice-server!" + bytes(4) + n(65536, 4) * 3 + bytes(16) + n(128) + n(0) + bytes(4))

    def login(self, user, status=0):
        self.session = 0
        start = b"NTLMSSP\0" + n(1, 4) + n(0xA2088207, 4) + bytes(16)
        ask = b"NTLMSSP\0" + n(2, 4) + bytes(4) + n(48, 4) + n(0xA2088205, 4) + b"practice" + bytes(8) + bytes(4) + n(48, 4)
        name, answer = user.encode("utf-16-le"), b"\x5a" * 16 + b"\1\1" + bytes(14) + b"\x5a" * 8 + bytes(12)
        prove = b"NTLMSSP\0" + n(3, 4) + b"".join(n(size) * 2 + n(at, 4) for size, at in ((0, 64), (len(answer), 64 + len(name)), (0, 64), (len(name), 64), (0, 64), (0, 64))) + n(0xA2088205, 4) + name + answer
        for given, told, code in ((start, ask, MORE), (prove, b"", status)):
            self.say("login", n(25) + b"\0\1" + bytes(8) + n(88) + n(len(given)) + bytes(8) + given, n(9) + bytes(2) + n(72) + n(len(told)) + told, code)
            self.session = 0x51

    def join(self, share):
        path = f"\\\\{self.server}\\{share}".encode("utf-16-le")
        self.tree = 0
        self.say("join", n(9) + bytes(2) + n(72) + n(len(path)) + path, n(16) + n(2 if share == "IPC$" else 1, 1) + bytes(9) + n(0x1F01FF, 4))
        self.tree = 7

    def open(self, name, size=0, new=False):
        text = name.encode("utf-16-le")
        self.say("open", n(57) + bytes(2) + n(2, 4) + bytes(16) + n(0x12019F, 4) + bytes(4) + n(7, 4) + n(5 if new else 1, 4) + n(64, 4) + n(120) + n(len(text)) + bytes(8) + text,
                 n(89) + bytes(2) + n(2 if new else 1, 4) + bytes(32) + n(size, 8) * 2 + n(32, 4) + bytes(4) + b"practice-file-id" + bytes(8))

    def write(self, data):
        self.say("write", n(49) + n(112) + n(len(data), 4) + bytes(8) + b"practice-file-id" + bytes(16) + data, n(17) + bytes(2) + n(len(data), 4) + bytes(8))

    def read(self, data):
        self.say("read", n(49) + bytes(2) + n(len(data), 4) + bytes(8) + b"practice-file-id" + n(1, 4) + bytes(13), n(17) + n(80, 1) + bytes(1) + n(len(data), 4) + bytes(8) + data)

    def close(self):
        self.say("close", n(24) + bytes(6) + b"practice-file-id", n(60) + bytes(58))


SHEET = ("이 파일은 연습용입니다. 진짜 회원 정보가 아닙니다.\n" * 40).encode()


@lru_cache(maxsize=1)
def capture() -> bytes:
    tape = Tape()

    def ends(who, server, port, wait=3):
        tape.me, tape.server, tape.web = ip_address(who).packed, ip_address(server).packed, port
        tape.clock += int(wait * 1_000_000)

    def share(who, server, *steps, wait=3):
        ends(who, server, 445, wait)
        talk = Talk(server)
        talk.hello()
        for step, *given in steps:
            getattr(talk, step)(*given)
        tape.chat(talk.rounds)

    def post(who, path, body):
        ends(who, OUTSIDE, 80, 4)
        tape.talk(f"POST {path} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/octet-stream\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body,
                  b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")

    share(STAFF, NAS, ("login", "bora"), ("join", "notice"), ("open", "vacation.txt", 60), ("read", "10월 휴무 안내\n".encode() * 3), ("close",))
    for server in [*CLOSED[:3], SERVER, *CLOSED[3:], NAS]:  # 닫힌 곳은 RST로 답한다
        ends(PC, server, 445, 0.2)
        tape.port += 1
        tape.add(tape.port, 445, 0x02, 1000, 0)
        if server in CLOSED:
            tape.add(445, tape.port, 0x14, 0, 1001)
        else:
            tape.add(445, tape.port, 0x12, 9000, 1001)
            tape.add(tape.port, 445, 0x04, 1001, 0)
    for user in ("administrator", "admin", "kim", "scan", "test", "office"):
        share(PC, SERVER, ("login", user, WRONG), wait=1)
    share(STAFF, NAS, ("login", "bora"), ("join", "notice"), ("open", "menu.txt", 30), ("read", "점심: 비빔밥\n".encode()), ("close",))
    share(PC, SERVER, ("login", USER), ("join", "C$"), ("open", TOOL, 0, True), ("write", b"practice only, not a program\r\n" * 60), ("close",), ("join", "IPC$"), ("open", PIPE), ("close",))
    post(SERVER, "/hello", b"name=FILE1")
    share(SERVER, NAS, ("login", USER), ("join", SHARE), ("open", FILE, len(SHEET)), ("read", SHEET), ("close",))
    post(SERVER, "/up", SHEET)
    share(STAFF, NAS, ("login", "bora"), ("join", "notice"), wait=9)
    return tape.data()


QUESTIONS = [
    ("파일 공유 포트로 여러 컴퓨터를 차례로 두드린 컴퓨터의 IP 주소는?", [PC], "`tcp.port == 445 && tcp.flags.syn == 1 && tcp.flags.ack == 0`으로 처음 거는 접속만 모으세요.", "직원의 PC입니다. 안에서 시작한 훑기는 이미 감염된 컴퓨터라는 신호입니다."),
    ("그 가운데 445번이 열려 있던 컴퓨터는 몇 대?", ["2", "2대"], f"`tcp.srcport == 445 && tcp.flags.syn == 1 && ip.dst == {PC}`로 받아 준 답만 모으고, 다른 주소를 세세요.", f"`{SERVER}`와 `{NAS}`입니다. 나머지는 RST로 거절했습니다."),
    ("서버에 들어가기 전에 로그인은 몇 번 틀렸나요?", ["6", "6번"], "`smb2.nt_status == 0xc000006d`가 로그인이 틀렸다는 답입니다.", "아이디 여섯 개를 한 번씩만 넣었습니다. 계정마다 한 번씩만 틀려서 잠기지 않습니다."),
    ("그 서버에 로그인한 아이디는?", [USER], f"`ntlmssp.auth.username && ip.dst == {SERVER}`의 마지막 것을 보세요.", "백업 프로그램이 쓰는 계정입니다. 쓰는 사람이 없어 비밀번호가 오래 그대로인 일이 많고, 권한은 큽니다."),
    ("서버에 둔 프로그램 파일의 이름은? (폴더는 빼고)", [TOOL.rpartition("\\")[2], TOOL], "`smb2.cmd == 5`(Create)에서 파일 이름을 보세요.", "관리자만 붙을 수 있는 `C$` 공유로 윈도우 폴더 안에 넣었습니다."),
    ("그 프로그램을 멀리서 실행하려고 연 파이프의 이름은?", [PIPE], "`IPC$`에 붙은 다음에 연 이름입니다.", "윈도우의 서비스를 다루는 창구입니다. 관리 도구 PsExec도 같은 길을 쓰므로, 누가 어디서 열었는지가 중요합니다. 실제로 무엇을 실행했는지는 이 캡처만으로는 알 수 없음."),
    ("옮겨 간 서버가 두 번째 서버에서 읽은 파일의 이름은?", [FILE], f"`ip.src == {SERVER} && ip.dst == {NAS} && smb2`를 보세요.", "같은 계정으로 다른 서버에도 그대로 들어갔습니다. 서버마다 비밀번호가 달랐다면 여기서 멈췄을 일입니다."),
    ("자료를 받아 간 바깥 서버의 IP 주소는?", [OUTSIDE], "`http.request.method == \"POST\"`를 보세요.", f"파일의 크기와 같은 {len(SHEET):,}바이트가 `/up`으로 나갔습니다. 서버가 인터넷으로 아무 데나 나갈 수 없게 했다면 막혔을 일입니다."),
]
