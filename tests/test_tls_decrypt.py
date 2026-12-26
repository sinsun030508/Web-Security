import datetime
import gzip
import io
import random
import ssl
import struct

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from hpack import Encoder
from test_pcap_auto import A, B, client, pcap, pcapng, tcp  # noqa: F401

from lab import http2
from lab.filter_helper import EXAMPLES, build
from lab.pcap_auto import analyze, as_text, talk

ASK = (b"POST /login?password=inurl1234 HTTP/1.1\r\nHost: t.test\r\nCookie: session=abcdefgh1234\r\n"
       b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 37\r\n\r\nid=%27+or+1%3D1+--&password=topsecret")
ANSWER = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello"


@pytest.fixture(scope="module")
def pem(tmp_path_factory):
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(9))
            .sign(key, hashes.SHA256()))
    path = tmp_path_factory.mktemp("tls") / "t.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    return path


def tls_talk(pem, tmp_path, version, ciphers=None):
    """진짜 TLS 구현 둘을 메모리로 이어, 오간 바이트로 가짜 패킷을 만든다."""
    log = tmp_path / "keys.log"
    server_side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_side.load_cert_chain(pem)
    client_side = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_side.check_hostname, client_side.verify_mode = False, ssl.CERT_NONE
    client_side.minimum_version = client_side.maximum_version = version
    client_side.keylog_filename = str(log)
    if ciphers:
        client_side.set_ciphers(ciphers)
    pipes = [ssl.MemoryBIO() for _ in range(4)]
    cl = client_side.wrap_bio(pipes[0], pipes[1], server_hostname="t.test")
    sv = server_side.wrap_bio(pipes[2], pipes[3], server_side=True)
    raws, seq = [tcp(A, 5000, B, 443, 2, 0)], {True: 1, False: 1}

    def move():
        for mine, out, into in ((True, pipes[1], pipes[2]), (False, pipes[3], pipes[0])):
            data = out.read()
            into.write(data)
            for i in range(0, len(data), 700):  # 기록 하나가 여러 패킷에 걸치게 한다
                part = data[i:i + 700]
                ends = (A, 5000, B, 443) if mine else (B, 443, A, 5000)
                raws.append(tcp(*ends, 24, seq[mine], part))
                seq[mine] += len(part)

    done = set()
    for _ in range(10):
        for side in (cl, sv):
            try:
                side.do_handshake()
                done.add(side)
            except ssl.SSLWantReadError:
                pass
            move()
    assert len(done) == 2
    cl.write(ASK)
    move()
    assert sv.read() == ASK
    sv.write(ANSWER)
    move()
    return raws, log.read_text("utf-8")


CASES = [(ssl.TLSVersion.TLSv1_3, None), (ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES128-GCM-SHA256"),
         (ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES256-GCM-SHA384"), (ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-CHACHA20-POLY1305")]


@pytest.mark.parametrize("version,ciphers", CASES)
def test_decrypts_with_my_keys(pem, tmp_path, version, ciphers):
    raws, log = tls_talk(pem, tmp_path, version, ciphers)
    report = analyze(pcap(raws), keylog=log)
    message, = report.messages
    assert message.encrypted and message.status == 200 and ("password", "topsecret") in message.params
    assert "hello" in talk(message)[1]
    found = {f.title for f in report.findings}
    assert "SQL 인젝션 시도 의심" in found and "비밀번호가 주소(URL)에 들어 있음" in found
    assert not any("암호화 없이" in title for title in found)
    assert "topsecret" not in as_text(report) and "1개를 풀어" in as_text(report)


def test_without_or_with_wrong_keys(pem, tmp_path):
    raws, log = tls_talk(pem, tmp_path, ssl.TLSVersion.TLSv1_3)
    assert analyze(pcap(raws)).messages == [] and analyze(pcap(raws)).tls_hosts == ["t.test"]
    other = "\n".join(line[:-4] + "0000" for line in log.splitlines())
    assert analyze(pcap(raws), keylog=other).messages == []
    assert "맞는 키가 없습니다" in analyze(pcap(raws), keylog="CLIENT_RANDOM " + "00" * 32 + " " + "11" * 48).notes[0]
    assert analyze(pcap(raws), keylog="이상한 파일\0").notes == []


def test_keys_inside_pcapng(pem, tmp_path):
    raws, log = tls_talk(pem, tmp_path, ssl.TLSVersion.TLSv1_3)
    text = log.encode()
    text += b"\n" * (-len(text) % 4)
    block = struct.pack("<IIII", 10, len(text) + 20, 0x544C534B, len(text)) + text + struct.pack("<I", len(text) + 20)
    assert len(analyze(pcapng(raws) + block).messages) == 1


def test_upload_with_keys(client, pem, tmp_path):  # noqa: F811
    raws, log = tls_talk(pem, tmp_path, ssl.TLSVersion.TLSv1_3)
    resp = client.post("/packets/auto", data={"csrf_token": client.token, "file": (io.BytesIO(pcap(raws)), "a.pcap"),
                                              "keys": (io.BytesIO(log.encode()), "keys.log")})
    page = client.get(resp.location).text
    assert "연결 1개를 풀어" in page and "topsecret" not in page


# ---- HTTP/2 ----

def frame(kind, flags, number, body):
    return struct.pack("!I", len(body))[1:] + bytes([kind, flags]) + struct.pack("!I", number) + body


def h2_sides():
    ask, reply = Encoder(), Encoder()
    first = ask.encode([(":method", "GET"), (":path", "/s?q=<script>alert(1)</script>"), (":authority", "t.test"),
                        ("cookie", "a=1"), ("cookie", "session=abcdefgh1234")])
    second = ask.encode([(":method", "POST"), (":path", "/login"), (":authority", "t.test"),
                         ("content-type", "application/x-www-form-urlencoded")])
    sent = (http2.PREFACE + frame(4, 0, 0, b"") + frame(1, 0x21, 1, b"\0" * 5 + first[:9]) + frame(9, 4, 1, first[9:])
            + frame(1, 4, 3, second) + frame(0, 9, 3, b"\3password=topsecret" + b"\0" * 3))
    page = gzip.compress(b"<p><script>alert(1)</script></p>")
    got = (frame(5, 4, 1, struct.pack("!I", 2) + reply.encode([(":method", "GET"), (":path", "/x"), ("x-a", "b")]))
           + frame(1, 4, 3, reply.encode([(":status", "302"), ("x-a", "b")]))
           + frame(1, 4, 1, reply.encode([(":status", "103")]))
           + frame(1, 4, 1, reply.encode([(":status", "200"), ("content-type", "text/html"), ("content-encoding", "gzip")]))
           + frame(0, 0, 1, page[:9]) + frame(0, 1, 1, page[9:]))
    return sent, got


def test_http2(client):  # noqa: F811
    sent, got = h2_sides()
    raws = [tcp(A, 5000, B, 80, 2, 0), tcp(A, 5000, B, 80, 24, 1, sent), tcp(B, 80, A, 5000, 24, 1, got)]
    report = analyze(pcap(raws))
    get, post = report.messages
    assert (get.method, get.path, get.status, get.response_no) == ("GET", "/s", 200, 3)
    assert (post.path, post.status, post.params) == ("/login", 302, [("password", "topsecret")])
    assert ("cookie", "a=1; session=abcdefgh1234") in get.headers
    attack, = [f for f in report.findings if f.title == "XSS 시도 의심"]
    assert attack.verdict == "통했을 가능성 큼"
    assert any("비밀번호" in f.title for f in report.findings)
    resp = client.post("/packets/auto", data={"csrf_token": client.token, "file": (io.BytesIO(pcap(raws)), "a.pcap")})
    assert "요청 2개" in client.get(resp.location + "/talk/2").text
    assert "POST /login" in client.get(resp.location + "/talk/2?i=1").text
    assert client.get(resp.location + "/talk/2?i=2").status_code == client.get(resp.location + "/talk/2?i=-1").status_code == 404


def test_http2_header_bomb_is_cut():
    big = Encoder()
    data = http2.PREFACE + b"".join(
        frame(1, 4, n * 2 + 1, big.encode([(":path", "/")] + [("x", "y" * 3000)] * 15)) for n in range(2000))
    assert len(data) < 100_000
    assert len(http2.read_side(data, client=True)) < 500


def test_broken_http2_does_not_crash():
    sent, got = h2_sides()
    rng = random.Random(7)
    for n in range(150):
        bad, reply = bytearray(sent), bytearray(got)
        for data in (bad, reply):
            for _ in range(4):
                data[rng.randrange(24 if data is bad else 0, len(data))] = rng.randrange(256)
        raws = [tcp(A, 5000, B, 80, 2, 0), tcp(A, 5000, B, 80, 24, 1, bytes(bad)[:len(bad) - n % 40]),
                tcp(B, 80, A, 5000, 24, 1, bytes(reply))]
        report = analyze(pcap(raws))
        as_text(report)
        [talk(m) for m in report.messages]


# ---- 필터 만들기 ----

def test_filter_builder():
    text, means, error = build({"method": "POST", "src": "10.0.0.66", "port": "80", "text": 'a"b\\'})
    assert text == ('http.request.method == "POST" && ip.src == 10.0.0.66 && tcp.port == 80 && '
                    'frame contains "a\\"b\\\\"') and len(means) == 4 and not error
    assert build({"protocol": "dns", "port": "53", "invert": "1"})[0] == "!(dns && udp.port == 53)"
    assert build({"dst": "::1"})[0] == "ipv6.dst == ::1"
    assert build({}) == ("", [], None)
    for bad in ({"src": "1.2.3"}, {"port": "0"}, {"port": "99999"}, {"port": "²"}):
        assert build(bad)[2]


def test_filter_page(client):  # noqa: F811
    page = client.get("/packets/filters", query_string={"text": "<script>"}).text
    assert "frame contains &#34;&lt;script&gt;&#34;" in page and "<script>" not in page
    assert len(EXAMPLES) > 5
