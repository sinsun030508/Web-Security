"""패킷 자동 분석: 데이터베이스와 나눈 대화. 비밀번호 없이 열린 곳, 암호화 없이 보낸 비밀번호, 서버를 노리는 Redis 명령을 찾는다.

값은 하나도 보여 주지 않고, 명령의 이름만 적는다.
"""

import ipaddress
import re
import struct

from lab.pcap_base import clean

INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10")]
NEED = 100_000  # 앞부분만 보면 된다
REDIS = re.compile(rb"\*\d{1,4}\r\n\$\d{1,5}\r\n[A-Za-z]")
REDIS_ITEM = re.compile(rb"\*(\d{1,4})\r\n")
REDIS_SIZE = re.compile(rb"\$(\d{1,9})\r\n")
QUIET = {"HELLO", "CLIENT", "PING", "QUIT", "AUTH", "COMMAND", "RESET", "ECHO"}  # 암호가 없어도 부를 수 있거나 뜻이 없는 것
DANGER = {"SLAVEOF", "REPLICAOF", "MODULE LOAD", "MODULE LOADEX", "CONFIG SET dir", "CONFIG SET dbfilename", "FLUSHALL", "FLUSHDB", "SHUTDOWN", "DEBUG"}
MONGO_ASK = {"find", "insert", "update", "delete", "aggregate", "listDatabases", "listCollections", "dropDatabase", "drop", "count", "distinct", "createUser", "usersInfo", "getMore"}
FIX = "바깥과 이어진 주소에서 듣지 않게 하고(`bind`, Docker의 `ports`), 계정과 비밀번호를 걸고, 앱 서버만 닿게 방화벽으로 막습니다."


def far(ip):
    """인터넷에서 온 주소인지."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(address.version == n.version and address in n for n in INSIDE)


def find_databases(stream, chunks, out):
    asked, told = (chunks[side][0] if chunks[side] else (b"", []) for side in (True, False))
    if not told[0] or stream.client[0] == stream.server[0]:  # 같은 컴퓨터 안의 대화
        return
    for read in (read_redis, read_postgres, read_mysql, read_mongo):
        if read(stream, asked, told, out):
            return


def add(stream, out, ends, title, seen, severity, why, fix=FIX, **more):
    server = "%s:%d" % stream.server
    no = ends[0][1].no
    out.add(("db", title, stream.client[0], server), no, seen, severity=severity, title=title, where=f"{stream.client[0]} → {server}", actor=stream.client[0],
            why=why, fix=fix, filter=f"tcp.port == {stream.server[1]} && ip.addr == {stream.client[0]}" if ":" not in stream.client[0] else f"frame.number == {no}", **more)


def no_password(stream, out, ends, name, seen, bad="", good=""):
    outside = far(stream.client[0])
    add(stream, out, ends, f"비밀번호 없이 열린 {name}", seen, "높음" if outside else "중간",
        ("인터넷에서 온 주소가" if outside else "다른 컴퓨터가") + f" 비밀번호를 보내지 않았는데 {name} 서버가 자료를 다루는 명령에 답했습니다. 이 포트에 닿을 수 있는 사람은 누구나 모든 자료를 읽고 지울 수 있습니다."
        + ("" if outside else " 안쪽 네트워크라도 한 대가 뚫리면 여기까지 이어집니다."), bad=bad, good=good)


def plain_password(stream, out, ends, name, fix):
    add(stream, out, ends, f"{name} 비밀번호가 암호화 없이 전송됨", "로그인(값은 가림)", "높음", "이 연결을 엿볼 수 있는 사람은 비밀번호를 그대로 읽습니다.", fix)


def redis_commands(data):
    """[(이름, 첫 번째 값)]"""
    found, at = [], 0
    while len(found) < 2000 and (m := REDIS_ITEM.match(data, at)):
        at, words = m.end(), []
        for _ in range(int(m[1])):
            size = REDIS_SIZE.match(data, at)
            if not size:
                return found
            words.append(data[size.end():size.end() + min(int(size[1]), 40)].decode("latin-1"))
            at = size.end() + int(size[1]) + 2
        if words:
            found.append(words)
    return found


def redis_name(words):
    name = words[0].upper()
    if name in ("CONFIG", "MODULE", "CLIENT", "ACL", "SCRIPT") and len(words) > 1:
        name += " " + words[1].upper()
    return f"{name} {words[2].lower()}" if name == "CONFIG SET" and len(words) > 2 else name


def read_redis(stream, asked, told, out):
    data, ends = asked
    if not REDIS.match(data) or told[0][:1] not in b"+-$*:%_#":
        return False
    commands = [w for w in redis_commands(data[:NEED]) if re.fullmatch(r"[A-Za-z.]{2,30}", w[0])]
    if not commands:
        return False
    names = list(dict.fromkeys(redis_name(w) for w in commands))
    signed = any(w[0].upper() == "AUTH" or w[0].upper() == "HELLO" and any(x.upper() == "AUTH" for x in w[1:]) for w in commands)
    if signed:
        plain_password(stream, out, ends, "Redis", "TLS로 연결하고(`rediss://`), 바깥에서는 닿지 않게 막습니다.")
    refused = re.search(rb"(?:^|\r\n)-(?:NOAUTH|DENIED|WRONGPASS)", told[0][:NEED])
    used = [n for n in names if n.split()[0] not in QUIET]
    if used and not signed and not refused:
        no_password(stream, out, ends, "Redis", "명령: " + clean(", ".join(used[:8]), 100), "bind 0.0.0.0\nprotected-mode no", "bind 127.0.0.1\nrequirepass 길고-무작위인-값")
    if hits := [n for n in used if n in DANGER]:
        if not refused:
            add(stream, out, ends, "Redis로 서버를 바꾸려는 명령", "명령: " + clean(", ".join(hits), 100), "높음",
                "자료를 넣고 꺼내는 데는 쓰지 않는 명령입니다. 저장하는 폴더와 파일 이름을 바꾸거나 다른 서버를 따라 하게 만들면, Redis가 서버에 파일을 쓰게 할 수 있습니다. 관리자가 한 일이 아니라면 이미 침입한 것으로 보고 조사해야 합니다.",
                "관리자가 한 일인지 확인합니다. 아니라면 서버를 떼어 내고, 새로 생긴 자동 실행과 SSH 키를 살핍니다. 앱의 계정은 `ACL`로 필요한 명령만 쓰게 합니다.")
    return True


def read_postgres(stream, asked, told, out):
    data, ends = asked
    reply = told[0]
    if len(data) >= 8 and struct.unpack(">II", data[:8]) in ((8, 80877103), (8, 80877104)):  # 암호화할 수 있는지 먼저 묻는다
        if reply[:1] != b"N":
            return reply[:1] in (b"S", b"G")
        data, reply = data[8:], reply[1:]
    if len(data) < 9 or not 8 < struct.unpack(">I", data[:4])[0] <= 10_000 or data[4:8] not in (b"\0\3\0\0", b"\0\3\0\2") or reply[:1] != b"R" or len(reply) < 9:
        return False
    way = struct.unpack(">I", reply[5:9])[0]
    if way == 3:
        plain_password(stream, out, ends, "PostgreSQL", "TLS로만 받게 하고(`hostssl`), 방식은 `scram-sha-256`으로 바꿉니다.")
    elif way == 0:
        no_password(stream, out, ends, "PostgreSQL", "서버가 비밀번호를 묻지 않고 받아들임(trust)", "host all all 0.0.0.0/0 trust", "hostssl shop shop_app 10.0.0.5/32 scram-sha-256")
    unsealed(stream, out, ends, "PostgreSQL")
    return True


def unsealed(stream, out, ends, name):
    add(stream, out, ends, f"암호화 없이 오가는 {name} 대화", "", "중간" if far(stream.client[0]) else "낮음", "질문과 답이 그대로 흘러가므로, 이 연결을 엿볼 수 있는 사람은 회원 정보 같은 자료를 읽습니다.", "앱과 데이터베이스가 다른 컴퓨터에 있으면 TLS로만 연결하게 합니다.")


def mysql_packets(data, count=6):
    found, at = [], 0
    while len(found) < count and at + 4 <= len(data):
        size = int.from_bytes(data[at:at + 3], "little")
        found.append((data[at + 3], data[at + 4:at + 4 + size]))
        at += 4 + size
    return found


def read_mysql(stream, asked, told, out):
    data, ends = asked
    greeting = mysql_packets(told[0][:NEED])
    if not greeting or greeting[0][0] != 0 or not re.match(rb"\x0a[\w.:~+-]{3,60}\0", greeting[0][1]):
        return False
    login = mysql_packets(data[:NEED])
    if not login or len(login[0][1]) < 32:
        return False
    body = login[0][1]
    can = struct.unpack("<I", body[:4])[0]
    if can & 0x800:  # 바로 뒤부터 TLS
        return True
    at = body.find(b"\0", 32)
    if at < 0 or at + 1 >= len(body):
        return False
    size = body[at + 1]
    answer = greeting[1][1][:1] if len(greeting) > 1 else b""
    if b"mysql_clear_password" in body and size > 1:
        plain_password(stream, out, ends, "MySQL", "TLS로만 연결하게 하고(`require_secure_transport`), `mysql_clear_password`를 쓰지 않습니다.")
    elif size == 0 and answer == b"\0":
        no_password(stream, out, ends, "MySQL", "빈 비밀번호로 로그인함", "CREATE USER 'shop'@'%';", "CREATE USER 'shop'@'10.0.0.5' IDENTIFIED BY RANDOM PASSWORD REQUIRE SSL;")
    unsealed(stream, out, ends, "MySQL")
    return True


def mongo_commands(data):
    """메시지마다 첫 번째 이름(명령)."""
    found, at = [], 0
    while at + 26 <= len(data) and len(found) < 500:
        size, _id, _to, code = struct.unpack("<iiii", data[at:at + 16])
        if not 16 < size < 50_000_000 or code not in (1, 2004, 2012, 2013):
            break
        if code == 2013 and data[at + 20] == 0 and (m := re.match(rb"[\x01-\x13]([\w$]{1,40})\0", data[at + 25:at + 70])):
            found.append((m[1].decode(), data[at + 21:at + size]))
        elif code != 2013:
            found.append(("", b""))
        at += size
    return found


def read_mongo(stream, asked, told, out):
    data, ends = asked
    commands, replies = mongo_commands(data[:NEED]), mongo_commands(told[0][:NEED])
    if not commands or not replies:
        return False
    names = [n for n, _body in commands]
    signed = any(n in ("saslStart", "authenticate") for n in names) or b"speculativeAuthenticate" in data[:NEED]
    used = list(dict.fromkeys(n for n in names if n in MONGO_ASK))
    refused = b"requires authentication" in told[0][:NEED] or b"Unauthorized" in told[0][:NEED]
    if used and not signed and not refused:
        no_password(stream, out, ends, "MongoDB", "명령: " + ", ".join(used[:8]), "net:\n  bindIp: 0.0.0.0", "net:\n  bindIp: 127.0.0.1\nsecurity:\n  authorization: enabled")
    if any(names):
        unsealed(stream, out, ends, "MongoDB")
    return True
