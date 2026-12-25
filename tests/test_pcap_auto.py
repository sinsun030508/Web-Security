import io
import random
import struct
import time
from pathlib import Path

import pytest

from lab import live_capture, pcap_auto
from lab.app import create_app
from lab.pcap_auto import analyze, as_text
from lab.pcap_reader import CaptureError

ATTACK = Path("lab/captures/sample-attack.pcap").read_bytes()
A, B = "10.0.0.5", "10.0.0.20"


def ip4(text):
    return bytes(map(int, text.split(".")))


def tcp(src, sport, dst, dport, flags, seq, data=b""):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq % 2**32, 0, 0x50, flags, 1000, 0, 0) + data
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0, 64, 6, 0, ip4(src), ip4(dst)) + segment


def udp(src, sport, dst, dport, data):
    segment = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0, 64, 17, 0, ip4(src), ip4(dst)) + segment


def pcap(raws, link=101, end="<", step=0.01):
    out = [struct.pack(end + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)]
    for i, raw in enumerate(raws):
        out.append(struct.pack(end + "IIII", 1000 + int(i * step), int(i * step % 1 * 1e6),
                               len(raw), len(raw)) + raw)
    return b"".join(out)


def pcapng(raws, link=101):
    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        size = len(body) + 12
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", link, 0, 0) + struct.pack("<HHB3x", 9, 1, 9))  # 나노초
    for i, raw in enumerate(raws):
        ts = 2_000_000_000 * i
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(raw), len(raw)) + raw)
    return out


def talk(request, response=b"", port=80, sport=50000, start=100):
    """핸드셰이크와 요청, 응답."""
    return [tcp(A, sport, B, port, 2, start), tcp(B, port, A, sport, 18, 900),
            tcp(A, sport, B, port, 24, start + 1, request)] + (
        [tcp(B, port, A, sport, 24, 901, response)] if response else [])


def post(form, path="/login"):
    return f"POST {path} HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(form)}\r\n\r\n{form}".encode()


def titles(data):
    return {f.title: f for f in analyze(data).findings}


def test_attack_sample_finds_everything_with_right_packets():
    found = titles(ATTACK)
    assert set(found) == {
        "비밀번호가 암호화 없이 전송됨", "Basic 인증 정보가 암호화 없이 전송됨", "ARP 스푸핑 의심",
        "포트 스캔 의심", "비밀번호 대입 공격 의심", "SQL 인젝션 시도 의심", "XSS 시도 의심",
        "명령어 주입 시도 의심", "로그인 쿠키가 암호화 없이 전송됨", "경로 조작 시도 의심"}
    # Wireshark(tshark -Y http.request)가 보여 주는 번호와 같아야 한다.
    assert found["비밀번호가 암호화 없이 전송됨"].frames[0] == 14
    assert found["SQL 인젝션 시도 의심"].frames == [124]
    assert "22, 80" in found["포트 스캔 의심"].evidence[0]
    assert "302로 바뀜" in found["비밀번호 대입 공격 의심"].evidence[1]


def test_normal_login_is_not_an_attack():
    data = Path("lab/captures/sample-login.pcap").read_bytes()
    assert set(titles(data)) == {"비밀번호가 암호화 없이 전송됨"}


def test_report_never_contains_secret_values():
    text = as_text(analyze(ATTACK))
    for secret in ("practice-pass", "practice-session-id", "letmein"):
        assert secret not in text
    url = b"GET /x?password=topsecret&token=abcdef HTTP/1.1\r\nHost: t.test\r\n\r\n"
    report = analyze(pcap(talk(url)))
    assert "topsecret" not in as_text(report) + report.messages[0].url
    assert "abcdef" not in report.messages[0].url
    assert "비밀번호가 주소(URL)에 들어 있음" in {f.title for f in report.findings}


@pytest.mark.parametrize("make", [
    lambda raws: pcap(raws), lambda raws: pcap(raws, end=">"), lambda raws: pcapng(raws),
    lambda raws: pcap([b"\x02\0\0\0" + r for r in raws], link=0),  # Windows 루프백
    lambda raws: pcap([b"\0" * 12 + b"\x81\0\0\x05\x08\0" + r for r in raws], link=1),  # VLAN
    lambda raws: pcap([b"\0" * 14 + b"\x08\0" + r for r in raws], link=113),
    lambda raws: pcap([b"\x08\0" + b"\0" * 18 + r for r in raws], link=276),
])
def test_file_formats(make):
    found = titles(make(talk(post("id=a&pw=b"), b"HTTP/1.1 200 OK\r\n\r\n")))
    assert found["비밀번호가 암호화 없이 전송됨"].frames == [3]


def test_pcapng_time_unit():
    assert analyze(pcapng(talk(post("a=b")))).seconds == pytest.approx(4)


def test_reassembles_out_of_order_retransmitted_and_wrapping_segments():
    data = post("id=a&password=hello")
    start = 2**32 - 20  # 순서 번호가 요청 중간에 0으로 돌아간다
    cut = [tcp(A, 5, B, 80, 24, start + i, data[i:i + 30]) for i in range(0, len(data), 25)]
    raws = [tcp(A, 5, B, 80, 2, start - 1), cut[1], cut[0], cut[1], *cut[2:]]
    report = analyze(pcap(raws))
    assert report.messages[0].params == [("id", "a"), ("password", "hello")]


def test_reused_port_is_a_new_connection():
    raws = talk(post("a=1", "/one")) + talk(post("b=2", "/two"), start=70000)
    assert [m.path for m in analyze(pcap(raws)).messages] == ["/one", "/two"]


def test_keepalive_responses_pair_with_requests():
    ask = b"".join(f"{m} /{i} HTTP/1.1\r\nHost: t\r\n\r\n".encode()
                   for i, m in enumerate(("HEAD", "GET", "GET", "GET")))
    answer = (b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"
              b"HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n"
              b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
              b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    assert [m.status for m in analyze(pcap(talk(ask, answer))).messages] == [200, 304, 201, 404]


@pytest.mark.parametrize("kind,body", [
    ("application/json", '{"user": {"name": "\' OR \'1\'=\'1"}}'),
    ('multipart/form-data; boundary=XX',
     '--XX\r\nContent-Disposition: form-data; name="q"\r\n\r\n\' OR \'1\'=\'1\r\n--XX--\r\n'),
])
def test_attacks_in_json_and_multipart(kind, body):
    raw = f"POST /a HTTP/1.1\r\nHost: t\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n{body}"
    assert "SQL 인젝션 시도 의심" in titles(pcap(talk(raw.encode())))


def test_few_logins_or_slow_logins_are_not_bruteforce():
    def tries(count):
        return [r for i in range(count) for r in talk(post("id=a&pw=b"), sport=5000 + i)]
    assert "비밀번호 대입 공격 의심" not in titles(pcap(tries(4)))
    assert "비밀번호 대입 공격 의심" in titles(pcap(tries(5)))
    assert "비밀번호 대입 공격 의심" not in titles(pcap(tries(8), step=10))


def test_path_sweep():
    raws = [r for i in range(20) for r in talk(
        f"GET /p{i} HTTP/1.1\r\nHost: t\r\n\r\n".encode(),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", sport=5000 + i)]
    assert "숨은 페이지 찾기 의심" in titles(pcap(raws))


def test_dns_tunnel():
    def ask(name):
        return udp(A, 5000, B, 53, struct.pack("!HHHHHH", 1, 256, 1, 0, 0, 0) + b"".join(
            bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1")
    names = [f"{i:050d}.evil.test" for i in range(10)]
    assert "DNS로 데이터를 빼내는 통신 의심" in titles(pcap([ask(n) for n in names]))
    assert not titles(pcap([ask("www.example.test")] * 20))


def test_ftp_and_telnet():
    found = titles(pcap(talk(b"USER a\r\nPASS hunter2\r\n", port=21) + talk(b"ls\r\n", port=23)))
    assert {"FTP 비밀번호가 암호화 없이 전송됨", "텔넷 사용"} == set(found)


def hello(kind, version, extensions=b""):
    body = struct.pack("!H", version) + bytes(32) + b"\0"
    body += b"\0\2\0\5\1\0" if kind == 1 else b"\0\5\0"
    body += struct.pack("!H", len(extensions)) + extensions
    record = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return b"\x16\3\1" + struct.pack("!H", len(record)) + record


def test_tls_name_and_version():
    sni = struct.pack("!HHHBH", 0, 14, 12, 0, 9) + b"shop.test"
    old = analyze(pcap(talk(hello(1, 0x303, sni), hello(2, 0x301), port=443)))
    assert old.tls_hosts == ["shop.test"]
    assert [f.title for f in old.findings] == ["오래된 TLS 버전"]
    new = hello(2, 0x303, struct.pack("!HHH", 43, 2, 0x304))
    assert not analyze(pcap(talk(hello(1, 0x303, sni), new, port=443))).findings


@pytest.mark.parametrize("data", [b"", b"hello world", b"\x1f\x8b123", pcap([]), ATTACK[:10]])
def test_bad_files_explain_themselves(data):
    with pytest.raises(CaptureError):
        analyze(data)


def test_damaged_files_never_crash():
    rng = random.Random(1)
    ng = pcapng(talk(post("id=a&pw=b"), b"HTTP/1.1 200 OK\r\n\r\n") * 3)
    for source in (ATTACK, ng):
        for _ in range(150):
            data = bytearray(source[:rng.randrange(30, len(source))])
            for _ in range(rng.randrange(1, 40)):
                data[rng.randrange(4, len(data))] = rng.randrange(256)
            try:
                as_text(analyze(bytes(data)))
            except CaptureError:
                pass


def test_large_scan_is_fast():
    raws = [tcp(A, 40000, B, port, 2, 1) for port in range(1, 60000)]
    began = time.monotonic()
    assert "포트 스캔 의심" in titles(pcap(raws, step=0.0001))
    assert time.monotonic() - began < 20


# ---- 화면 ----

@pytest.fixture
def client():
    app = create_app(progress_path=None)
    app.config["TESTING"] = True
    client = app.test_client()
    client.get("/packets/auto")
    with client.session_transaction() as s:
        client.token = s["csrf_token"]
    return client


def send(client, path="/packets/auto", **data):
    return client.post(path, data={"csrf_token": client.token, **data})


def test_upload_shows_report_and_text(client):
    resp = send(client, file=(io.BytesIO(ATTACK), "내캡처.pcap"))
    assert resp.status_code == 302
    page = client.get(resp.location).text
    assert "내캡처.pcap" in page and "비밀번호 대입 공격 의심" in page
    assert "<script>alert(1)" not in page and "practice-pass" not in page
    text = client.get(resp.location + "?format=txt")
    assert text.mimetype == "text/plain" and "SQL 인젝션 시도 의심" in text.text


def test_sample_button_and_download(client):
    assert send(client, sample="1").status_code == 302
    assert client.get("/captures/sample-attack.pcap").data == ATTACK


def test_upload_errors(client):
    assert send(client).status_code == 400
    bad = send(client, file=(io.BytesIO(b"not a capture"), "a.txt"))
    assert bad.status_code == 400 and "캡처 파일" in bad.text
    assert client.post("/packets/auto", data={"sample": "1"}).status_code == 400  # CSRF
    assert client.get("/packets/auto/report/none").status_code == 404


def test_large_capture_is_accepted_up_to_limit(client):
    big = pcap([tcp(A, 1, B, 2, 24, i * 60000, b"x" * 60000) for i in range(150)])  # 9MB
    assert send(client, file=(io.BytesIO(big), "big.pcap")).status_code == 302
    assert send(client, file=(io.BytesIO(b"x" * 21_000_000), "big.pcap")).status_code == 413


def wait_live(client):
    for _ in range(100):
        resp = client.get("/packets/auto/live")
        if "Refresh" not in resp.headers:
            return resp
        time.sleep(0.05)
    raise AssertionError("캡처가 끝나지 않음")


def test_live_capture_flow(client, monkeypatch):
    asked = []
    monkeypatch.setattr(live_capture, "capture_loopback", lambda s, p: asked.append((s, p)) or ATTACK)
    assert send(client, "/packets/auto/live", seconds="10").status_code == 302
    resp = wait_live(client)
    assert "/packets/auto/report/" in resp.location and asked == [(10, 80)]
    assert send(client, "/packets/auto/live", seconds="9999").status_code == 400


def test_live_capture_failure_is_explained(client, monkeypatch):
    monkeypatch.setattr(live_capture, "find_dumpcap", lambda: None)
    assert "Wireshark를 설치" in client.get("/packets/auto").text
    send(client, "/packets/auto/live", seconds="10")
    assert "Wireshark를 찾지 못했습니다" in wait_live(client).text


def test_loopback_device_is_the_only_choice():
    windows = ("1. \\Device\\NPF_{AAAA} (Wi-Fi)\r\n"
               "10. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)\r\n")
    assert live_capture.loopback_number(windows) == "10"
    assert live_capture.loopback_number("1. eth0\n3. lo (Loopback)\n") == "3"
    assert live_capture.loopback_number("1. eth0\n") is None


def test_command_line(tmp_path, capsys):
    out = tmp_path / "report.txt"
    assert pcap_auto.main(["lab/captures/sample-attack.pcap", "--out", str(out)]) == 0
    assert "포트 스캔 의심" in out.read_text("utf-8")
    assert pcap_auto.main([str(tmp_path / "none.pcap")]) == 1
    assert "분석하지 못했습니다" in capsys.readouterr().err
