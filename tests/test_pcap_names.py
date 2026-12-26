"""이름 속이기. 같은 판정을 진짜 삼바(nmbd)의 답과 scapy가 만든 패킷에서도 확인했다."""

import base64
import random
import struct

import pytest
from test_pcap_auto import A, B, pcap, talk_packets, tcp, udp
from test_pcap_remote import hello

from lab.pcap_auto import analyze, as_text
from lab.pcap_names import dns_answers, find_claims, http_logins, nbns_answers, netbios
from lab.pcap_reader import read_packets

BADBOX, OTHER = "10.0.0.66", "10.0.0.30"
CLAIM, PASSED = "남의 이름을 제 것이라고 답함(이름 속이기) 의심", "이름을 속인 컴퓨터로 윈도우 로그인이 넘어감"


def ip(text):
    return bytes(map(int, text.split(".")))


def coded(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def llmnr(name, address=BADBOX, port=5355):
    ask = b"\0\1\0\1" if port == 5355 else b""
    head = struct.pack("!HHHHHH", 7, 0x8400, 1 if ask else 0, 1, 0, 0) + (coded(name) + ask if ask else b"")
    return head + (b"\xc0\x0c" if ask else coded(name)) + struct.pack("!HHIH", 1, 1, 30, 4) + ip(address)


def nbns(name, address=BADBOX, kind=0x20, group=0, flags=0x8500):
    raw = name.ljust(15).encode() + bytes([kind])
    pairs = b"".join(bytes([65 + (c >> 4), 65 + (c & 15)]) for c in raw)
    return struct.pack("!HHHHHH", 9, flags, 0, 1, 0, 0) + b"\x20" + pairs + b"\0" + struct.pack("!HHIHH", 0x20, 1, 300, 6, group) + ip(address)


def say(data, port=5355, src=BADBOX, dst=A):
    return udp(src, port, dst, 137 if port == 137 else 50123, data)


def ntlm(user="sujin", size=300):
    name = user.encode("utf-16-le")
    head = b"NTLMSSP\0\3\0\0\0" + bytes(8) + size.to_bytes(2, "little") * 2 + bytes(4) + bytes(8) + len(name).to_bytes(2, "little") * 2 + (88).to_bytes(4, "little")
    return head.ljust(60, b"\0") + b"\1" + bytes(27) + name + b"SeCrEt" * (size // 6)


def smb_login(server, user="sujin", sport=50000):
    message = (b"\xfeSMB" + (64).to_bytes(2, "little") + bytes(6) + (1).to_bytes(2, "little")).ljust(64, b"\0") + bytes(24) + ntlm(user)
    data = len(message).to_bytes(4, "big") + message
    return [tcp(A, sport, server, 445, 2, 99), tcp(server, 445, A, sport, 18, 899), tcp(A, sport, server, 445, 24, 100, data), tcp(server, 445, A, sport, 24, 900, hello(3))]


def found(raws):
    return {f.title: f for f in analyze(pcap(raws)).findings}


MANY = [say(llmnr(n)) for n in ("oldfs", "fileserver", "prnter", "scann")]


def test_many_names():
    f = found(MANY)[CLAIM]
    assert f.severity == "중간" and f.actor == BADBOX and f.frames == [1, 2, 3, 4] and "OLDFS" in f.evidence[0]
    assert found([say(llmnr(f"name{n}")) for n in range(7)])[CLAIM].severity == "높음"
    mixed = [say(llmnr("oldfs")), say(nbns("PRNTER"), 137), say(llmnr("scann.local", port=5353), 5353), say(nbns("FILESERVER", kind=0), 137)]
    assert "LLMNR/NBNS/mDNS" in found(mixed)[CLAIM].where


def test_proxy_name_alone_is_enough():
    f = found([say(nbns("WPAD", kind=0), 137)])[CLAIM]
    assert f.severity == "높음" and "프록시" in f.why


@pytest.mark.parametrize("raws", [
    # 제 이름 하나를 세 가지 방법으로 답하는 보통 PC
    [say(llmnr("kim-pc")), say(nbns("KIM-PC"), 137), say(nbns("KIM-PC", kind=0), 137), say(llmnr("kim-pc.local", port=5353), 5353)] * 3,
    # 이름마다 다른 주소를 알려 주는 WINS 서버나 중계기
    [say(nbns(f"PC{n}", f"10.0.0.{n}"), 137) for n in range(20, 30)],
    # 작업 그룹의 이름과, 없다는 답
    [say(nbns(f"GROUP{n}", group=0x8000), 137) for n in range(6)], [say(nbns(f"PC{n}", flags=0x8583), 137) for n in range(6)],
    # 브라우저가 만드는 임시 이름
    [say(llmnr(f"0a1b2c3d-0000-4000-8000-00000000000{n}.local", port=5353), 5353) for n in range(8)],
    # DNS 서버의 답은 다른 이야기다
    [say(llmnr(f"a{n}.example"), 53) for n in range(8)],
])
def test_ordinary_answers(raws):
    assert CLAIM not in found(raws)


def test_login_handed_over():
    report = analyze(pcap(MANY + smb_login(BADBOX)))
    f = {x.title: x for x in report.findings}[PASSED]
    assert f.severity == "높음" and f.frames == [7] and f.evidence == [f"{A}의 su*** 계정(파일 공유)"]
    text = as_text(report)
    assert "sujin" not in text and "SeCrEt" not in text
    # 다른 서버로 간 로그인, 답이 오기 전의 로그인, 이름 없는 로그인
    assert PASSED not in found(MANY + smb_login(OTHER)) and PASSED not in found(smb_login(BADBOX) + MANY) and PASSED not in found(MANY + smb_login(BADBOX, ""))


def test_login_over_http():
    def ask(raw, word="NTLM"):
        return b"GET /wpad.dat HTTP/1.1\r\nHost: wpad\r\nAuthorization: %s %s\r\n\r\n" % (word.encode(), base64.b64encode(raw))
    for word, raw in (("NTLM", ntlm()), ("Negotiate", b"\xa1\x82\1\2" + ntlm())):
        raws = [say(llmnr("wpad"))] + talk_packets(ask(raw, word))
        raws = [r.replace(ip(B), ip(BADBOX)) for r in raws]
        assert found(raws)[PASSED].evidence == [f"{A}의 su*** 계정(HTTP)"]
    assert not list(http_logins(analyze(pcap(talk_packets(ask(b"NTLMSSP\0\1\0\0\0" + bytes(40))))).messages))


def test_names_are_read_like_wireshark():
    assert netbios(b"FHFAEBEECACACACACACACACACACACAAA") == ("WPAD", 0)
    assert list(nbns_answers(nbns("WPAD"))) == [("WPAD", BADBOX)] and list(dns_answers(llmnr("a.b"))) == [("a.b", BADBOX)]


def test_broken_and_many():
    chance = random.Random(5)
    raws = []
    for _ in range(4000):
        data = bytearray(chance.choice([llmnr("oldfs"), nbns("OLDFS"), llmnr("x.local", port=5353)]))
        for _n in range(3):
            data[chance.randrange(len(data))] = chance.randrange(256)
        raws.append(say(bytes(data[:chance.randrange(len(data) + 1)]), chance.choice([137, 5353, 5355])))
    find_claims(read_packets(pcap(raws))[0])
    assert len(found([say(llmnr(f"n{n}")) for n in range(5000)])[CLAIM].frames) == 50
