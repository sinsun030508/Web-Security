import random
import re
import struct
import time
from pathlib import Path

import pytest
from test_pcap_auto import A, B, client, pcap, send, udp  # noqa: F401

from lab import http3, pcap_quic
from lab.pcap_auto import analyze, as_text, talk
from lab.pcap_quic import EARLY, INITIAL, SHORT, V1, V2, Keys, full_number, initial_keys, split
from lab.pcap_reader import read_packets, read_tls_keys
from lab.tls_decrypt import TLS13, parse_keylog

SAMPLE = Path("lab/captures/sample-http3.pcapng").read_bytes()  # 진짜 QUIC 라이브러리(aioquic)가 주고받은 것
CID = bytes.fromhex("8394c8f03e515708")


def test_standard_initial_keys():
    """RFC 9001 부록 A.1과 RFC 9369 부록 A.1의 값."""
    mine, theirs = initial_keys(CID, V1)[True], initial_keys(CID, V1)[False]
    assert mine.secret.hex() == "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
    assert mine.iv == 0xfa044b2f42a3fd3b46fb255c and mine.cover.hex() == "9f50449e04a0e810283a1e9933adedd2"
    assert theirs.secret.hex() == "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
    assert initial_keys(CID, V2)[True].secret.hex() == "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"


def test_standard_server_packet():
    """RFC 9001 부록 A.3."""
    data = bytes.fromhex(
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee")
    part, = split(data)
    assert part.kind == INITIAL and part.sender.hex() == "f067a5502a4262b5"
    keys = initial_keys(CID, V1)[False]
    _first, number, head = keys.uncover(part.data, part.at, -1)
    text = keys.open(number, head, part.data[len(head):])
    (stream, start, hello), = pcap_quic.frames(text)
    assert number == 1 and stream == -1 and start == 0 and hello[:4].hex() == "02000056"


def test_standard_chacha_packet():
    """RFC 9001 부록 A.5."""
    keys = Keys(bytes.fromhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"), TLS13[0x1303], V1)
    data = bytes.fromhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
    _first, number, head = keys.uncover(data, 1, 654360563)
    assert number == 654360564 and keys.open(number, head, data[len(head):]) == b"\x01"
    assert keys.following().secret.hex() == "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"


def test_packet_numbers():
    assert full_number(0x9b32, 2, 0xa82f30ea) == 0xa82f9b32  # RFC 9000 부록 A.3
    assert full_number(0, 1, 255) == 256 and full_number(255, 1, 256) == 255 and full_number(3, 1, -1) == 3


def test_sample_with_keys():
    report = analyze(SAMPLE)
    asked = [(m.method, m.path, m.status, m.http3, m.early) for m in report.messages]
    assert asked[:4] == [("GET", "/", 200, True, False), ("POST", "/login", 200, True, False), ("GET", "/search", 200, True, False), ("POST", "/order", 200, True, True)]
    found = {f.title: f for f in report.findings}
    assert found["SQL 인젝션 시도 의심"].severity == "높음"
    again = found["0-RTT 요청을 그대로 다시 보냄(재전송 공격) 의심"]
    assert again.actor == "10.0.0.66" and again.frames[0] > found["다시 보낼 수 있는 요청(0-RTT)으로 값을 바꿈"].frames[0]
    assert not any(f.filter.startswith("http.") for f in report.findings)
    text = as_text(report) + "".join(sum((list(talk(m)) for m in report.messages), []))
    assert "made-up-pass-1" not in text and "7f3a91c2d4" not in text and "암호화 없이" not in text
    assert report.protocols == [("QUIC", report.total)]


def no_keys(data=SAMPLE):
    packets, _cut = read_packets(data)
    return packets


def as_pcap(packets):
    return pcap([udp(p.src, p.sport, p.dst, p.dport, p.payload) for p in packets])


def test_sample_without_keys():
    report = analyze(as_pcap(no_keys()))
    assert report.messages == [] and report.tls_hosts == ["shop.example"]
    assert "shop.example(QUIC v1, h3)" in report.notes[0] and "3개의 내용은 잠겨" in report.notes[1]
    # 다시 보낸 것은 키가 없어도 보인다
    assert [f.title for f in report.findings] == ["0-RTT 요청을 그대로 다시 보냄(재전송 공격) 의심"]


def test_wrong_keys_and_lost_start():
    keys = read_tls_keys(SAMPLE)
    wrong = re.sub(r"[0-9a-f]{4}$", "0000", keys, flags=re.M)
    report = analyze(as_pcap(no_keys()), keylog=wrong)
    assert report.messages == [] and any("풀리지 않았습니다" in note for note in report.notes)
    late = [p for p in no_keys() if 5 < p.no < 15]  # 접속의 처음이 빠진 캡처
    assert analyze(as_pcap(late), keylog=keys).messages == []


def test_order_does_not_matter():
    packets = no_keys()
    packets[7:16] = random.Random(3).sample(packets[7:16], 9)
    twice = [p for p in packets for _ in range(2)]
    paths = {m.path for m in analyze(as_pcap(twice), keylog=read_tls_keys(SAMPLE)).messages}
    assert {"/", "/login", "/search", "/order"} <= paths


# 아래는 그 자리에서 잠가 만든 접속. 암호, 버전, 키 바꾸기를 바꿔 가며 본다.

def number(value):
    return struct.pack("!I", value | 0x80000000)


def seal(keys, head, count, text):
    """head 뒤에 두 바이트짜리 패킷 번호를 붙이고 잠근다."""
    shown = (count & 0xFFFF).to_bytes(2, "big")
    plain = bytes([head[0] | 1]) + head[1:] + shown
    body = keys.cipher.encrypt((keys.iv ^ count).to_bytes(12, "big"), text, plain)
    mask = keys.mask((shown + body)[4:20])
    first = plain[0] ^ mask[0] & (0x0F if plain[0] & 0x80 else 0x1F)
    return bytes([first]) + head[1:] + bytes(a ^ b for a, b in zip(shown, mask[1:])) + body


def long(keys, version, kind, to, sender, count, text):
    bits = (kind + 1) % 4 if version == V2 else kind
    head = bytes([0xC0 | bits << 4]) + struct.pack("!I", version) + bytes([len(to)]) + to + bytes([len(sender)]) + sender
    head += (b"\0" if kind == INITIAL else b"") + number(len(text) + 18)
    return seal(keys, head, count, text)


def hello(kind, cipher=0x1301):
    if kind == 1:
        name = b"flower.example"
        sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
        more = sni + struct.pack("!HHHB", 16, 5, 3, 2) + b"h3"
        body = b"\x03\x03" + b"R" * 32 + b"\0" + struct.pack("!HH", 2, cipher) + b"\x01\0" + struct.pack("!H", len(more)) + more
    else:
        more = struct.pack("!HHH", 43, 2, 0x0304)
        body = b"\x03\x03" + b"S" * 32 + b"\0" + struct.pack("!HB", cipher, 0) + struct.pack("!H", len(more)) + more
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def crypto(data, start=0):
    return b"\x06" + number(start) + number(len(data)) + data


def stream(name, data, start=0):
    return b"\x0e" + number(name) + number(start) + number(len(data)) + data


def framed(kind, data):
    return bytes([kind]) + number(len(data)) + data


def connection(version=V1, cipher=0x1301, turn=False):
    suite = TLS13[cipher]
    size = suite[1].digest_size
    secrets = {True: b"c" * size, False: b"s" * size}
    log = f"CLIENT_TRAFFIC_SECRET_0 {(b'R' * 32).hex()} {secrets[True].hex()}\nSERVER_TRAFFIC_SECRET_0 {(b'R' * 32).hex()} {secrets[False].hex()}\n"
    first, mine, theirs = b"firstcid", b"me", b"server-id"
    start = initial_keys(first, version)
    keys = {side: Keys(secret, suite, version) for side, secret in secrets.items()}
    asked = hello(1, cipher)
    raws = [(True, long(start[True], version, INITIAL, first, mine, 1, crypto(asked[30:], 30) + b"\0" * 1200)),  # 뒤쪽 조각이 먼저 온다
            (True, long(start[True], version, INITIAL, first, mine, 0, crypto(asked[:30]) + b"\0" * 1200)),
            (False, long(start[False], version, INITIAL, mine, theirs, 0, b"\x02\0\0\0\0" + crypto(hello(2, cipher)) + b"\0" * 1200))]

    def short(side, count, text, turned=0):
        used = keys[side]
        for _ in range(turned):
            used = used.following()
        return side, seal(used, bytes([0x40 | (turned % 2) << 2]) + (theirs if side else mine), count, text)
    table = b"\x02" + b"\x3f\xe1\x1f" + b"\xc1" + b"\x06/first"  # 표의 크기를 4096으로, 그리고 :path=/first
    raws.append(short(True, 0, stream(2, b"\0" + framed(4, b"")) + stream(6, table)))
    raws.append(short(False, 0, stream(3, b"\0" + framed(4, b"\x01\x50\x00"))))
    get = b"\x02\0" + bytes([0xC0 | 17, 0xC0 | 23]) + b"\x80" + b"\x50\x0eflower.example"  # 표의 줄 하나를 쓴다
    raws.append(short(True, 1, stream(0, framed(1, get))))
    raws.append(short(False, 1, stream(0, framed(1, b"\0\0" + bytes([0xC0 | 25])) + framed(0, b"hi there"))))
    if turn:
        for n in (1, 2, 3):
            raws.append(short(True, 1 + n, stream(4 * n, framed(1, b"\0\0" + bytes([0xC0 | 17, 0xC0 | 23, 0x51, 2]) + b"/%d" % n)), n))
    return pcap([udp(*((A, 5000, B, 8443) if side else (B, 8443, A, 5000)), data) for side, data in raws]), log


@pytest.mark.parametrize("version", [V1, V2])
@pytest.mark.parametrize("cipher", [0x1301, 0x1302, 0x1303])
def test_all_ciphers_and_versions(version, cipher):
    data, log = connection(version, cipher)
    report = analyze(data, keylog=log)
    message, = report.messages
    assert (message.method, message.host, message.path, message.status, message.reply_body) == ("GET", "flower.example", "/first", 200, b"hi there")
    assert ("QUIC v2" if version == V2 else "QUIC v1") in " ".join(report.notes)
    assert analyze(data).tls_hosts == ["flower.example"]


def test_changed_keys():
    data, log = connection(turn=True)
    assert [m.path for m in analyze(data, keylog=log).messages] == ["/first", "/1", "/2", "/3"]


def test_only_client_keys():
    data, log = connection()
    report = analyze(data, keylog=log.splitlines()[0])  # 상대의 설정을 모르면 표를 쓴 헤더는 읽지 못한다
    assert report.messages == [] and "1개를 풀어" in report.notes[0]


def test_static_table():
    assert len(http3.STATIC) == 99
    assert http3.STATIC[0] == (":authority", "") and http3.STATIC[17] == (":method", "GET") and http3.STATIC[98] == ("x-frame-options", "sameorigin")
    assert http3.read_headers(bytes.fromhex("0000510b2f696e6465782e68746d6c"), [], 0, 0) == [(b":path", b"/index.html")]  # RFC 9204 부록 B.1


def test_dynamic_table():
    """RFC 9204 부록 B.2와 B.4."""
    table = http3.read_table(bytes.fromhex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468"
                                           "4a637573746f6d2d6b65790c637573746f6d2d76616c7565" "02"))
    assert table.rows == [(b":authority", b"www.example.com"), (b":path", b"/sample/path"), (b"custom-key", b"custom-value"), (b":authority", b"www.example.com")]
    assert http3.read_headers(bytes.fromhex("03811011"), table.rows, 2, 220) == [(b":authority", b"www.example.com"), (b":path", b"/sample/path")]
    assert http3.read_headers(bytes.fromhex("050080c181"), table.rows, 4, 220) == [(b":authority", b"www.example.com"), (b":path", b"/"), (b"custom-key", b"custom-value")]


def test_broken_bytes():
    """어디가 깨져도 오류 없이 읽는다."""
    chance = random.Random(7)
    data, log = connection(turn=True)
    keys, packets = parse_keylog(log), no_keys(data)
    for _ in range(300):
        rows = [pcap_quic_copy(p, chance) for p in packets]
        for conn in pcap_quic.read_connections(rows)[0]:
            pcap_quic.open_later(conn, keys, lambda _data: None)
            list(pcap_quic.read_talks(conn))
    for _ in range(3000):
        raw = chance.randbytes(chance.randrange(60))
        list(pcap_quic.frames(raw)), list(split(bytes([0xC0]) + b"\0\0\0\x01" + raw)), pcap_quic.alpn(raw), http3.read_table(raw)
        http3.read_side({0: b"\x01" + bytes([len(raw)]) + raw, 2: raw, 6: b"\x02" + raw}, 4096)
        http3.table_size({3: b"\0" + raw})


def pcap_quic_copy(packet, chance):
    data = bytearray(packet.payload)
    if chance.random() < 0.3:
        data[chance.randrange(len(data))] ^= 1 << chance.randrange(8)
    if chance.random() < 0.1:
        del data[chance.randrange(len(data)):]
    return type(packet)(packet.no, packet.ts, packet.src, packet.dst, "UDP", packet.sport, packet.dport, payload=bytes(data))


def test_many_fake_starts_are_quick():
    fake = b"\xc0\0\0\0\x01\x08aaaaaaaa\0\0\x44\xc8" + b"x" * 1300
    rows = [udp(A, 1024 + n % 60000, B, 443, fake) for n in range(9000)]
    began = time.perf_counter()
    assert "풀지 못한" in " ".join(analyze(pcap(rows)).notes)
    assert time.perf_counter() - began < 12


def test_page(client):  # noqa: F811
    page = client.get(send(client, sample="http3").headers["Location"]).get_data(as_text=True)
    assert "재전송 공격" in page and "HTTP/3(QUIC) 접속 3개" in page and "made-up-pass-1" not in page
    assert client.get("/captures/sample-http3.pcapng").data == SAMPLE
    assert "sample-http3" in client.get("/packets/auto").get_data(as_text=True)
    assert EARLY == 1 and SHORT == 4
