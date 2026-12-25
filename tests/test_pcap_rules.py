import datetime
import struct
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from test_pcap_auto import A, ATTACK, B, client, hello, ip4, pcap, post, send, talk_packets, tcp, titles, udp  # noqa: F401

from lab import pcap_challenge
from lab.pcap_auto import analyze, as_text, compare
from lab.pcap_reader import read_packets


def web(src, cookie="", reply="", sport=5000):
    """src가 보낸 GET 요청과 응답."""
    ask = f"GET /me HTTP/1.1\r\nHost: t.test\r\n{cookie and f'Cookie: {cookie}' + chr(13) + chr(10)}\r\n".encode()
    answer = f"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{reply and reply + chr(13) + chr(10)}\r\n".encode()
    return [tcp(src, sport, B, 80, 2, 1), tcp(src, sport, B, 80, 24, 2, ask), tcp(B, 80, src, sport, 24, 1, answer)]


def test_same_session_from_two_places():
    raws = web(A, "session=abcdef123456") + web("10.0.0.66", "session=abcdef123456")
    report = analyze(pcap(raws))
    found = {f.title: f for f in report.findings}["세션 탈취 의심"]
    assert found.actor == "10.0.0.66" and "abcdef123456" not in as_text(report)
    assert "세션 탈취 의심" not in titles(pcap(web(A, "session=abcdef123456") + web("10.0.0.66", "session=zzzzzz123456")))


def test_cookie_flags():
    title = "로그인 쿠키의 보호 속성 빠짐"
    assert titles(pcap(web(A, reply="Set-Cookie: session=x; Path=/")))[title].severity == "중간"
    assert titles(pcap(web(A, reply="Set-Cookie: session=x; HttpOnly")))[title].severity == "낮음"
    assert title not in titles(pcap(web(A, reply="Set-Cookie: session=x; httponly; samesite=Lax")))
    assert title not in titles(pcap(web(A, reply="Set-Cookie: theme=dark")))


def dns_reply(ip, number=7):
    name = b"\4shop\4test\0"
    return udp(B, 53, A, 5000, struct.pack("!HHHHHH", number, 0x8180, 1, 1, 0, 0) + name + b"\0\1\0\1"
               + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip4(ip))


def test_dns_spoof():
    assert "DNS 위조 의심" in titles(pcap([dns_reply("10.0.0.20"), dns_reply("10.0.0.66")]))
    assert not titles(pcap([dns_reply("10.0.0.20"), dns_reply("10.0.0.20")]))  # 같은 답이 다시 온 것
    assert not titles(pcap([dns_reply("10.0.0.20", 1), dns_reply("10.0.0.21", 2)]))  # 다른 질문의 답


def test_dns_name_loop_does_not_hang():
    loop = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c\0\1\0\1"
    analyze(pcap([udp(B, 53, A, 5000, loop)]))


def dhcp(server):
    payload = b"\2" + bytes(235) + b"\x63\x82\x53\x63" + b"\x35\1\2" + b"\x36\4" + ip4(server) + b"\xff"
    return udp(server, 67, "255.255.255.255", 68, payload)


def test_rogue_dhcp():
    assert "가짜 DHCP 서버 의심" in titles(pcap([dhcp("10.0.0.1"), dhcp("10.0.0.66")]))
    assert not titles(pcap([dhcp("10.0.0.1")] * 3))


def test_beacon():
    title = "일정한 간격의 접속 의심"
    steady = [tcp(A, 3000 + i, "8.8.8.8", 443, 2, 1) for i in range(10)]
    assert title in titles(pcap(steady, step=30))
    assert title not in titles(pcap(steady, step=1))  # 한꺼번에 여는 웹페이지
    assert title not in titles(pcap(steady[:5], step=30))
    uneven = [p for i, raw in enumerate(steady) for p in [raw] + [udp(A, 1, B, 2, b"x")] * (i * 3 % 7)]
    assert title not in titles(pcap(uneven, step=30))


def ping(data):
    body = b"\x08\0\0\0\0\1\0\1" + data
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, 1, 0, ip4(A), ip4(B)) + body


def test_icmp_tunnel_but_not_big_ping():
    title = "핑에 데이터를 숨긴 통신 의심"
    assert title in titles(pcap([ping(bytes([i]) * 400) for i in range(12)]))
    assert title not in titles(pcap([ping(b"a" * 1400)] * 20))


def certificate(days, bits=2048):
    key = rsa.generate_private_key(65537, bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "shop.test")])
    start = datetime.datetime(1970, 1, 1)  # 연습 캡처의 시각은 1970년이다
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=days))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def tls_server(cipher, der):
    size = len(der).to_bytes(3, "big")
    body = (len(der) + 3).to_bytes(3, "big") + size + der
    record = b"\x0b" + len(body).to_bytes(3, "big") + body
    return hello(2, 0x303, cipher=cipher) + b"\x16\3\3" + struct.pack("!H", len(record)) + record


def test_weak_cipher_and_certificate():
    found = titles(pcap(talk_packets(hello(1, 0x303), tls_server(0x000A, certificate(365, 1024)), port=443)))
    assert "3DES" in found["약한 TLS 암호"].evidence[0]
    text = found["HTTPS 인증서 문제"].evidence[0]
    assert "스스로 만든" in text and "RSA 1024" in text and "기간" not in text
    assert "약한 TLS 암호" not in titles(pcap(talk_packets(hello(1, 0x303), hello(2, 0x303, cipher=0xC02F), port=443)))


def test_broken_certificate_is_ignored():
    assert not titles(pcap(talk_packets(hello(1, 0x303), tls_server(0xC02F, b"\x30\x03abc"), port=443)))


# ---- 그래프, 비교, 도전 ----

def test_timeline_counts_every_packet():
    report = analyze(ATTACK)
    assert sum(n + b for _at, n, b in report.timeline) == report.total
    assert sum(b for _at, _n, b in report.timeline) > 20
    assert analyze(pcap([udp(A, 1, B, 2, b"x")])).timeline == []


def test_compare_reports():
    before = analyze(pcap(web(A, reply="Set-Cookie: session=x")))
    after = analyze(pcap(web(A, reply="Set-Cookie: session=x; HttpOnly; SameSite=Lax") 
                         + web(A, "session=aaaaaaaaa", sport=5001)))
    solved, left, new = (found for _title, found in compare(before, after))
    assert [f.title for f in solved] == ["로그인 쿠키의 보호 속성 빠짐"] and not left
    assert [f.title for f in new] == ["로그인 쿠키가 암호화 없이 전송됨"]


def test_compare_page_and_recent_list(client):  # noqa: F811
    keys = [send(client, sample="1").location.rsplit("/", 1)[1] for _ in range(2)]
    home = client.get("/packets/auto").text
    assert "최근 보고서" in home and "비교하기" in home
    page = client.get("/packets/auto/compare", query_string={"before": keys[0], "after": keys[1]})
    assert "아직 남은 문제 11개" in page.text
    assert client.get("/packets/auto/compare").status_code == 404
    assert "시간에 따른 통신량" in client.get(f"/packets/auto/report/{keys[0]}").text


def test_challenge_answers_are_in_the_capture():
    raw = Path("lab/captures/sample-attack.pcap").read_bytes()
    messages = analyze(raw).messages
    answers = [answers[0] for _q, answers, _h, _e in pcap_challenge.QUESTIONS]
    login = [dict(m.params) for m in messages if m.path == "/login"]
    assert answers[1] == login[0]["password"]
    assert b"Authorization: Basic bWFuYWdlcjpwcmFjdGljZS1wYXNzLTI=" in raw and answers[2] == "practice-pass-2"
    won = next(m for m in messages if m.client == answers[4] and m.status == 302)
    assert dict(won.params)["password"] == answers[6]
    assert pcap_challenge.normal(login[-1]["username"]) == answers[7]
    assert any(answers[8] in v for m in messages for _k, v in m.params)
    assert [str(m.status) for m in messages if m.path == "/ping"] == [answers[9]]


@pytest.mark.parametrize("given,right", [("10.0.0.66", True), (" 10.0.0.66 ", True), ("10.0.0.5", False)])
def test_challenge_page(client, given, right):  # noqa: F811
    page = client.get("/packets/challenge", query_string={"a4": given}).text
    assert ("맞았습니다" in page) == right and "practice-pass" not in page
    assert "practice-pass-3" in client.get("/packets/challenge?show=1").text


def fragments(raw, size, number=7):
    """IPv4 패킷 하나를 size바이트 조각으로 나눈다."""
    head, body = raw[:20], raw[20:]
    out = []
    for at in range(0, len(body), size):
        part = body[at:at + size]
        place = at // 8 | (0x2000 if at + size < len(body) else 0)
        out.append(head[:2] + struct.pack("!HHH", 20 + len(part), number, place) + head[8:] + part)
    return out


def test_ip_fragments_are_joined():
    whole = udp(A, 5000, B, 53, b"x" * 100)
    for order in (1, -1):
        packets, _ = read_packets(pcap(fragments(whole, 40)[::order]))
        assert [p.proto for p in packets] == ["IP 조각", "IP 조각", "UDP"]
        assert packets[-1].payload == b"x" * 100 and packets[-1].dport == 53
    packets, _ = read_packets(pcap(fragments(whole, 40)[:2]))
    assert {p.proto for p in packets} == {"IP 조각"}
    body = whole[20:]
    six = [struct.pack("!IHBB", 0x60000000, 8 + len(part), 44, 64) + b"\0" * 15 + b"\1" + b"\0" * 15 + b"\2"
           + struct.pack("!BBHI", 17, 0, at | more, 9) + part
           for at, more, part in ((0, 1, body[:56]), (56, 0, body[56:]))]
    assert read_packets(pcap(six))[0][1].payload == b"x" * 100


def test_attack_split_into_fragments_is_found():
    raws = talk_packets(b"GET /?q=<script>alert(1)</script>&pad=" + b"a" * 90 + b" HTTP/1.1\r\nHost: t\r\n\r\n")
    raws[2:3] = fragments(raws[2], 32)
    report = analyze(pcap(raws))
    assert any(f.title == "XSS 시도 의심" for f in report.findings)


def test_stored_xss_verdict():
    def visit(shown, headers=""):
        page = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{headers}Content-Length: {len(shown)}\r\n\r\n{shown}".encode()
        raws = talk_packets(post("body=<svg onload=x()>", "/write"), b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n")
        raws += talk_packets(b"GET /b HTTP/1.1\r\nHost: t.test\r\n\r\n", page, sport=50001)
        found, = [f for f in analyze(pcap(raws)).findings if f.title == "XSS 시도 의심"]
        return found.verdict
    assert visit("<p><svg onload=x()></p>") == "통했을 가능성 큼"
    assert visit("<p>&lt;svg onload=x()&gt;</p>") == "막힌 것으로 보임"
    assert visit("<p>없음</p>") == "응답만으로는 알 수 없음"
    assert visit("<svg onload=x()>", "Content-Security-Policy: default-src 'self'\r\n") == "응답만으로는 알 수 없음"
