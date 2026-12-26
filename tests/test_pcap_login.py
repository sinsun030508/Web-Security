"""MQTT, LDAP, SNMP의 암호화 없는 로그인과, 세 번째 도전 캡처."""

import re
import shutil
import subprocess

import pytest
from test_pcap_auto import A, B, client, pcap, udp  # noqa: F401
from test_pcap_db import FAR, names, talk

from lab import pcap_challenge3
from lab.pcap_auto import analyze, as_text
from lab.pcap_login import ber


def text(value):
    return len(value).to_bytes(2, "big") + value


def mqtt(flags, *more, level=4):
    body = text(b"MQTT") + bytes([level, flags]) + b"\0\x3c" + (b"\0" if level == 5 else b"") + text(b"lamp-1") + b"".join(text(m) for m in more)
    return b"\x10" + bytes([len(body)]) + body


def pack(kind, *parts):
    body = b"".join(parts)
    return bytes([kind]) + (bytes([len(body)]) if len(body) < 128 else b"\x82" + len(body).to_bytes(2, "big")) + body


def bind(secret, way=0x80):
    return pack(0x30, pack(2, b"\1"), pack(0x60, pack(2, b"\3"), pack(4, b"uid=kim,dc=shop"), pack(way, secret)))


def snmp(name, kind=0xA0, version=1):
    return pack(0x30, pack(2, bytes([version])), pack(4, name), pack(kind, pack(2, b"\1"), pack(2, b"\0"), pack(2, b"\0"), pack(0x30, pack(0x30, pack(6, b"\x2b\6\1\2\1\1\1\0"), b"\5\0"))))


OK4, OK5 = b"\x20\x02\0\0", b"\x20\x03\0\0\0"


def test_mqtt():
    sent, opened = "MQTT 비밀번호가 암호화 없이 전송됨", "로그인 없이 열린 MQTT"
    assert names([(mqtt(0xC2, b"kim", b"hush"), OK4)], 1883) == {sent: "높음"}
    assert names([(mqtt(2), OK4)], 1883) == names([(mqtt(2, level=5), OK5)], 1883) == {opened: "중간"} and names([(mqtt(2), OK4)], 1883, FAR) == {opened: "높음"}
    assert names([(mqtt(2), b"\x20\x02\0\5")], 1883) == names([(mqtt(0x82, b"kim"), OK4)], 1883) == names([(b"\x10\x05hello", OK4)], 1883) == {}


def test_ldap():
    found = {"LDAP 비밀번호가 암호화 없이 전송됨": "높음"}
    assert names([(bind(b"hush"), b"")], 389) == names([(pack(0x30, pack(2, b"\1"), pack(0x63, bytes(200))) + bind(b"hush"), b"")], 3890) == found
    assert names([(bind(b""), b"")], 389) == names([(bind(b"x", 0xA3), b"")], 389) == names([(b"\x30\x84\xff\xff\xff\xff", b"")], 389) == {}
    assert ber(b"\x30\x80", 0) is ber(b"", 0) is None


def test_snmp():
    def look(*packets):
        return {f.title: (f.severity, f.evidence[0]) for f in analyze(pcap(list(packets))).findings}
    title = "SNMP 이름이 암호화 없이 전송됨"
    assert look(udp(A, 4000, B, 161, snmp(b"public")), udp(B, 161, A, 4000, snmp(b"public", 0xA2)))[title] == ("높음", "누구나 아는 기본 이름을 씀, 답이 옴")
    severity, seen = look(udp(A, 4000, B, 161, snmp(b"hush-name", 0xA3)))[title]
    assert severity == "낮음" and "바꾸는 요청" in seen and "hush" not in seen
    assert look(udp(A, 4000, B, 161, snmp(b"x", version=3))) == look(udp(A, 4000, B, 161, b"\x30\x05abc")) == {}


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark가 읽는 것과 견준다")
def test_tshark_reads_the_same(tmp_path):
    for name, data, field, want in (("m", talk([(mqtt(0xC2, b"kim", b"hush"), OK4)], 1883), "mqtt.passwd", "hush"), ("l", talk([(bind(b"hush"), b"")], 389), "ldap.simple", "hush"),
                                    ("s", pcap([udp(A, 4000, B, 161, snmp(b"public"))]), "snmp.community", "public")):
        path = tmp_path / f"{name}.pcap"
        path.write_bytes(data)
        out = subprocess.run(["tshark", "-r", str(path), "-T", "fields", "-e", field], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, check=False).stdout
        assert want in out or want.encode().hex() in out.replace(":", ""), (name, out)


def test_values_stay_hidden():
    for rounds, port in (([(mqtt(0xC2, b"kim", b"hush-pass"), OK4)], 1883), ([(bind(b"hush-pass"), b"")], 389)):
        assert "hush" not in as_text(analyze(talk(rounds, port)))


def test_third_challenge(client):  # noqa: F811
    answers = [q[1][0] for q in pcap_challenge3.QUESTIONS]
    report = analyze(pcap_challenge3.capture())
    thief = [m for m in report.messages if m.client == answers[0]]
    assert [m.status for m in thief if m.path == "/admin"] == [int(n) for n in answers[6].split(", ")] and thief[-1].path == answers[7]
    raw = pcap_challenge3.capture()
    key = dict(thief[-1].headers)["cookie"].partition("=")[2]
    assert re.search(rb'"name": "(\w+)", "role": "admin"', raw)[1].decode() == answers[5] == pcap_challenge3.PEOPLE[key][0]
    assert f"redis_version:{answers[2]}".encode() in raw and b"\r\nKEYS\r\n" in raw and f"*{answers[4]}\r\n$".encode() in raw
    assert {"비밀번호 없이 열린 Redis", "세션 탈취 의심"} <= {f.title for f in report.findings}
    page = client.get("/packets/challenge/3?a0=203.0.113.44").text
    assert "맞았습니다" in page and "minsu" not in page and 'href="/captures/sample-redis.pcap"' in page
    assert client.get("/captures/sample-redis.pcap").data == raw
