"""데이터베이스와 나눈 대화: 비밀번호 없이 열린 곳, 암호화 없이 보낸 비밀번호, Redis의 위험한 명령."""

import re
import shutil
import socket
import struct
import subprocess
import time

import pytest
from test_pcap_auto import A, B, pcap, tcp, titles

from lab.pcap_auto import analyze, as_text

FAR = "203.0.113.9"


def talk(rounds, port, client=A):
    """[(물은 것, 답한 것)]"""
    packets, sent, got = [tcp(client, 50000, B, port, 2, 99), tcp(B, port, client, 50000, 18, 899)], 100, 900
    for asked, told in rounds:
        for side, data in ((True, asked), (False, told)):
            if not data:
                continue
            packets.append(tcp(client, 50000, B, port, 24, sent, data) if side else tcp(B, port, client, 50000, 24, got, data))
            sent, got = sent + len(data) * side, got + len(data) * (not side)
    return pcap(packets)


def names(rounds, port, client=A):
    return {title: f.severity for title, f in titles(talk(rounds, port, client)).items()}


def redis(*words):
    return b"*%d\r\n" % len(words) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w.encode()) for w in words)


OPEN, ORDER = "비밀번호 없이 열린 Redis", "Redis로 서버를 바꾸려는 명령"


def test_redis():
    assert names([(redis("GET", "session:9f8e"), b"$3\r\nkim\r\n")], 6379, FAR) == {OPEN: "높음"}
    assert names([(redis("GET", "a"), b"$-1\r\n")], 6400) == {OPEN: "중간"}  # 포트가 달라도 알아본다
    assert names([(redis("GET", "a"), b"-NOAUTH Authentication required.\r\n")], 6379) == {}
    assert names([(redis("AUTH", "hush-hush"), b"+OK\r\n"), (redis("GET", "a"), b"$-1\r\n")], 6379) == {"Redis 비밀번호가 암호화 없이 전송됨": "높음"}
    assert names([(redis("PING"), b"+PONG\r\n")], 6379) == names([(b"*1\r\n", b"-ERR\r\n")], 6379) == {}
    assert set(names([(redis("CONFIG", "SET", "dir", "/tmp"), b"+OK\r\n"), (redis("CONFIG", "GET", "maxmemory"), b"*0\r\n")], 6379)) == {OPEN, ORDER}


def test_redis_values_stay_hidden():
    report = analyze(talk([(redis("AUTH", "hush-pass") + redis("SET", "hush-key", "hush-value") + redis("SLAVEOF", "hush.example", "6379"), b"+OK\r\n+OK\r\n+OK\r\n")], 6379))
    assert "SLAVEOF" in as_text(report) and "hush" not in as_text(report) and "hush" not in str(report.findings)


def postgres(way, start=b""):
    body = b"\0\3\0\0user\0shop\0\0"
    return [(b"\0\0\0\x08\x04\xd2\x16\x2f", b"N"), (start + struct.pack(">I", len(body) + 4) + body, b"R" + struct.pack(">II", 8, way))]


def test_postgres():
    talked = "암호화 없이 오가는 PostgreSQL 대화"
    assert names(postgres(0), 5432, FAR) == {"비밀번호 없이 열린 PostgreSQL": "높음", talked: "중간"}
    assert names(postgres(3), 5432) == {"PostgreSQL 비밀번호가 암호화 없이 전송됨": "높음", talked: "낮음"}
    assert names(postgres(10)[1:], 5432) == {talked: "낮음"}
    assert names([(postgres(0)[0][0], b"S"), (b"\x16\x03\x01\0\5hello", b"")], 5432) == {}


def packet(number, body):
    return len(body).to_bytes(3, "little") + bytes([number]) + body


HELLO = packet(0, b"\x0a8.4.6\0" + bytes(60))


def mysql(answer, can=0x8200, plugin=b"mysql_native_password"):
    return packet(1, struct.pack("<IIB", can, 1 << 24, 45) + bytes(23) + b"shop\0" + bytes([len(answer)]) + answer + plugin + b"\0")


def test_mysql():
    talked, opened = "암호화 없이 오가는 MySQL 대화", "비밀번호 없이 열린 MySQL"
    assert names([(b"", HELLO), (mysql(b""), packet(2, b"\0\0\0"))], 3306, FAR) == {opened: "높음", talked: "중간"}
    assert names([(b"", HELLO), (mysql(b""), packet(2, b"\xff\x15\x04denied"))], 3306) == {talked: "낮음"}
    assert names([(b"", HELLO), (mysql(b"x" * 20), packet(2, b"\0\0\0"))], 3306) == {talked: "낮음"}
    assert "MySQL 비밀번호가 암호화 없이 전송됨" in names([(b"", HELLO), (mysql(b"hush\0", plugin=b"mysql_clear_password"), packet(2, b"\0\0\0"))], 3306)
    assert names([(b"", HELLO), (mysql(b"", can=0x8A00)[:36], b"\x16\x03\x03")], 3306) == {}


def mongo(name, value=b"\x10%s\0\1\0\0\0", number=1):
    body = value % name.encode()
    body = struct.pack("<i", len(body) + 5) + body + b"\0"
    return struct.pack("<iiii", 21 + len(body), number, 0, 2013) + b"\0\0\0\0\0" + body


def test_mongo():
    talked, opened = "암호화 없이 오가는 MongoDB 대화", "비밀번호 없이 열린 MongoDB"
    assert names([(mongo("hello"), mongo("ok")), (mongo("listDatabases"), mongo("databases"))], 27017, FAR) == {opened: "높음", talked: "중간"}
    assert names([(mongo("find"), mongo("ok", b"\x02%s\0\x20\0\0\0Command requires authentication\0"))], 27017) == {talked: "낮음"}
    assert names([(mongo("saslStart"), mongo("ok")), (mongo("find"), mongo("ok"))], 27017) == {talked: "낮음"}


def test_same_computer_and_other_traffic():
    assert titles(pcap([tcp(A, 5, A, 6379, 24, 1, redis("GET", "a")), tcp(A, 6379, A, 5, 24, 1, b"$-1\r\n")])) == {}
    for asked, told in ((b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n"), (b"SSH-2.0-x\r\n", b"SSH-2.0-y\r\n"), (bytes(40), bytes(40)), (b"\xff" * 60, b"\x4a\0\0\0\x0a8.4\0"), (b"*9999\r\n$9\r\nGET", b"+")):
        assert not [t for t in names([(asked, told)], 6379) if re.search("Redis|SQL|Mongo", t)]


def test_large_talk_is_fast():
    began = time.perf_counter()
    for data in (redis("GET", "a") * 20_000, mongo("find") * 10_000, b"*1\r\n" * 100_000):
        names([(data[i:i + 1400], b"+OK\r\n") for i in range(0, 300_000, 1400)], 6379)
    assert time.perf_counter() - began < 5


@pytest.mark.skipif(not shutil.which("redis-server"), reason="진짜 Redis가 있어야 해 볼 수 있다")
def test_real_redis_answers(tmp_path):
    run = subprocess.Popen(["redis-server", "--port", "18637", "--bind", "127.0.0.1", "--save", "", "--dir", str(tmp_path), "--requirepass", "hush"], stdout=subprocess.DEVNULL)
    try:
        for _try in range(50):
            try:
                link = socket.create_connection(("127.0.0.1", 18637), timeout=5)
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        rounds = []
        for asked in (redis("GET", "a"), redis("AUTH", "hush"), redis("GET", "a")):
            link.sendall(asked)
            rounds.append((asked, link.recv(1000)))
        link.close()
    finally:
        run.terminate()
        run.wait(10)
    assert names(rounds[:1], 6379) == {} and set(names(rounds[1:], 6379)) == {"Redis 비밀번호가 암호화 없이 전송됨"}


def test_csp_that_sends_anywhere():
    from lab.page_headers import csp_problems
    csp = "default-src 'self'; base-uri 'none'; connect-src "
    assert [p[1] for p in csp_problems(csp + "*")] == ["CSP가 어디로든 자료를 보내게 함"]
    assert csp_problems(csp + "'self' https://api.shop.example") == []
