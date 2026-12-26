"""패킷 분석 도전의 세 번째 캡처: 열린 Redis에서 세션을 읽어 관리자가 되었다. 가짜 패킷을 조립해서 만든다."""

from functools import lru_cache
from ipaddress import ip_address

from lab.pcap_from_lab import Tape

FILE_NAME = "sample-redis.pcap"
WEB, DB, THIEF, STAFF, MEMBER = "10.0.0.20", "10.0.0.30", "203.0.113.44", "192.0.2.15", "198.51.100.20"
HOST, VERSION, FILE = "shop.example.test", "7.4.1", "/admin/members.csv"
PEOPLE = {"practice-7c1e": ("bora", "member"), "practice-a94d": ("minsu", "admin"), "practice-e02b": ("jihun", "member")}
CLOSED = (22, 3306, 5432)


def redis(*words):
    return f"*{len(words)}\r\n".encode() + b"".join(f"${len(w.encode())}\r\n{w}\r\n".encode() for w in words)


def bulk(text):
    return f"${len(text.encode())}\r\n{text}\r\n".encode()


@lru_cache(maxsize=1)
def capture() -> bytes:
    tape = Tape()

    def ends(who, server, port, wait=3):
        tape.me, tape.server, tape.web = ip_address(who).packed, ip_address(server).packed, port
        tape.clock += int(wait * 1_000_000)

    def visit(who, path, page, status="200 OK", cookie="", told=(), kind="text/html"):
        ends(who, WEB, 80)
        body = page.encode()
        asked = [f"GET {path} HTTP/1.1", f"Host: {HOST}", "User-Agent: Mozilla/5.0", *([f"Cookie: sid={cookie}"] if cookie else [])]
        reply = [f"HTTP/1.1 {status}", f"Content-Type: {kind}; charset=utf-8", f"Content-Length: {len(body)}", *told]
        tape.talk("\r\n".join(asked).encode() + b"\r\n\r\n", "\r\n".join(reply).encode() + b"\r\n\r\n" + body)

    def query(asked, answered, who=THIEF):
        ends(who, DB, 6379, 2)
        tape.talk(asked, answered)

    def session(key):
        name, role = PEOPLE[key]
        return bulk(f'{{"name": "{name}", "role": "{role}"}}')

    member, admin, _other = PEOPLE
    visit(MEMBER, "/", "<h1>상품</h1>", cookie=member)
    query(redis("GET", f"session:{member}"), session(member), WEB)  # 웹 서버가 세션을 찾는 보통의 모습
    visit(STAFF, "/admin", "<h1>관리</h1>", cookie=admin)
    query(redis("GET", f"session:{admin}"), session(admin), WEB)
    visit(THIEF, "/admin", "로그인하세요.", "403 Forbidden")
    for port in CLOSED:  # 닫힌 포트는 RST로 답한다
        ends(THIEF, DB, port, 0.2)
        tape.port += 1
        tape.add(tape.port, port, 0x02, 1000, 0)
        tape.add(port, tape.port, 0x14, 0, 1001)
    query(redis("INFO", "server"), bulk(f"# Server\r\nredis_version:{VERSION}\r\nos:Linux 6.8.0 x86_64"))
    query(redis("KEYS", "session:*"), f"*{len(PEOPLE)}\r\n".encode() + b"".join(bulk(f"session:{key}") for key in PEOPLE))
    for key in PEOPLE:
        query(redis("GET", f"session:{key}"), session(key))
    visit(THIEF, "/admin", "<h1>관리</h1>", cookie=admin)
    visit(THIEF, FILE, "name,phone\nbora,010-0000-0001\njihun,010-0000-0002\n", cookie=admin, kind="text/csv")
    visit(MEMBER, "/items/7", "<h1>찻잔</h1>", cookie=member)
    return tape.data()


QUESTIONS = [
    ("공격자의 IP 주소는?", [THIEF], "`tcp.flags.reset == 1`로 닫힌 포트를 두드린 주소를 찾아보세요.", "한 서버의 포트 여러 개에 차례로 붙어 보았습니다."),
    ("공격자가 붙을 수 있었던 데이터베이스의 포트 번호는?", ["6379"], f'`ip.addr == {THIEF} && ip.addr == {DB}`에서 SYN, ACK로 답한 포트를 찾으세요.', f"{', '.join(map(str, CLOSED))}번은 닫혀 있었고, Redis가 쓰는 6379번만 열려 있었습니다."),
    ("그 데이터베이스의 판 번호는?", [VERSION], "그 포트의 첫 대화에서 Follow > TCP Stream을 여세요.", "비밀번호를 묻지 않고 `INFO`에 답했습니다. 판 번호를 알면 알려진 약점을 찾기 쉬워집니다."),
    ("저장된 세션의 이름을 모두 알아내려고 쓴 명령은? (한 단어)", ["KEYS", "KEYS session:*"], "`INFO` 다음의 대화를 보세요.", "이름을 하나하나 맞힐 필요 없이 목록을 통째로 받았습니다."),
    ("그 명령으로 알아낸 세션은 몇 개?", [str(len(PEOPLE)), f"{len(PEOPLE)}개"], "답의 첫 줄에 있는 `*` 뒤의 숫자가 개수입니다.", "지금 로그인한 모든 사람의 세션입니다."),
    ("공격자가 골라 쓴 세션의 주인 이름은?", ["minsu"], "공격자가 웹 서버에 보낸 `Cookie`의 값과 데이터베이스가 답한 내용을 짝지어 보세요.", "세 사람 가운데 `role`이 `admin`인 사람의 것을 골랐습니다."),
    ("같은 주소 `/admin`의 응답 코드는 세션을 넣기 전과 뒤에 어떻게 달라졌나요? (예: 404, 500)", ["403, 200", "403,200", "403→200", "403 200", "403에서 200"], f'`ip.addr == {THIEF} && http`로 찾은 두 응답을 견주어 보세요.', "비밀번호를 한 번도 보내지 않고 관리자가 되었습니다."),
    ("마지막으로 가져간 파일의 주소(경로)는?", [FILE, FILE[1:]], "공격자의 마지막 HTTP 요청을 보세요.", "회원의 이름과 전화번호가 든 파일입니다. Redis를 안쪽에서만 듣게 하고 비밀번호를 걸었다면 처음부터 막혔을 일입니다."),
]
