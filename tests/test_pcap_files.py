import gzip
import hashlib
import io
import json
import random
import struct
import zlib

from test_pcap_auto import A, B, client, pcap, talk_packets, tcp  # noqa: F401

from lab.page_analyze import analyze_page
from lab.pcap_auto import analyze, as_text, talk

SHELL = b"<?php system($_GET['c']); ?>"


def reply(body, extra="", kind="image/png"):
    return f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n{extra}Content-Length: {len(body)}\r\n\r\n".encode() + body


def get(path):
    return f"GET {path} HTTP/1.1\r\nHost: t.test\r\n\r\n".encode()


def upload(name, data):
    body = (f'--zz\r\nContent-Disposition: form-data; name="f"; filename="{name}"\r\nContent-Type: image/png\r\n\r\n'
            .encode() + data + b"\r\n--zz--\r\n")
    return (f"POST /up HTTP/1.1\r\nHost: t.test\r\nContent-Type: multipart/form-data; boundary=zz\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def found(raws):
    report = analyze(pcap(raws))
    return {f.title: f for f in report.findings}, report


def test_files_are_listed_with_real_kind_and_hash():
    png = b"\x89PNG\r\n" + b"x" * 3000
    raws = talk_packets(get("/a.png"), reply(png)[:1400])
    raws.append(tcp(B, 80, A, 50000, 24, 901 + 1400, reply(png)[1400:]))
    raws += talk_packets(get("/page"), reply(b"<p>hi", kind="text/html"), sport=50001)
    names, report = found(raws)
    file, = report.files
    assert (file.name, file.kind, file.size) == ("a.png", "PNG 그림", len(png))
    assert file.sha256 == hashlib.sha256(png).hexdigest() and file.sha256 in as_text(report) and not names
    file, = analyze(pcap(raws[:4])).files
    assert file.sha256 == ""  # 일부만 캡처됨


def test_programs():
    exe = b"MZ" + b"\0" * 50
    names, _ = found(talk_packets(get("/photo.png"), reply(exe)))
    assert names["다른 파일로 위장한 실행 파일"].severity == "높음"
    names, _ = found(talk_packets(get("/d"), reply(
        gzip.compress(exe, mtime=0), 'Content-Encoding: gzip\r\nContent-Disposition: attachment; filename="a.pdf.exe"\r\n',
        "application/octet-stream")))
    assert "다른 파일로 위장한 실행 파일" in names
    names, _ = found(talk_packets(get("/setup.exe"), reply(exe, kind="application/octet-stream")))
    assert set(names) == {"실행 파일을 암호화 없이 내려받음"}


def test_web_shell_upload_and_use():
    raws = talk_packets(upload("cute.php", SHELL), reply(b"ok", kind="text/html"))
    names, report = found(raws)
    assert names["웹셸 업로드 의심"].verdict == "응답만으로는 알 수 없음" and report.files[0].upload
    raws += talk_packets(get("/static/cute.php"), reply(b"uid", kind="text/html"), sport=50001)
    names, _ = found(raws)
    assert names["웹셸 업로드 의심"].verdict == "통했을 가능성 큼"
    assert "웹셸 업로드 의심" not in found(talk_packets(upload("cat.png", b"\x89PNG<?xml ?>")))[0]


# ---- 웹소켓 ----

def frame(text, mask=b"", first=0x81):
    size = len(text)
    length = bytes([size | 0x80 * bool(mask)]) if size < 126 else bytes([126 | 0x80 * bool(mask)]) + struct.pack("!H", size)
    if mask:
        text = bytes(c ^ mask[i % 4] for i, c in enumerate(text))
    return bytes([first]) + length + mask + text


OPEN = ("GET /chat HTTP/1.1\r\nHost: t.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Origin: {}\r\nCookie: session=abcdefgh1234\r\n\r\n")
OK = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{}\r\n"
KEY = b"\1\2\3\4"


def websocket(sent, got, origin="http://t.test", extra=""):
    raws = talk_packets(OPEN.format(origin).encode(), OK.format(extra).encode())
    a, b = 101 + len(OPEN.format(origin)), 901 + len(OK.format(extra))
    for mine, data in [(True, d) for d in sent] + [(False, d) for d in got]:
        raws.append(tcp(A, 50000, B, 80, 24, a, data) if mine else tcp(B, 80, A, 50000, 24, b, data))
        a, b = a + len(data) * mine, b + len(data) * (not mine)
    return raws


def test_websocket_messages(client):  # noqa: F811
    login = json.dumps({"user": "' or 1=1 --", "password": "topsecret"}).encode()
    raws = websocket([frame(login, KEY), frame(b"", KEY, 0x89), frame("안".encode()[:2], KEY, 0x01),
                      frame("안".encode()[2:], KEY, 0x80)],
                     [frame(b"SQLSTATE[42000] " + b"x" * 200)])
    names, report = found(raws)
    opening, first, second = report.messages
    assert opening.status == 101 and first.no == 5 and first.method == "WS"
    assert ("password", "topsecret") in first.params and second.params == [("메시지", "안")]
    assert "비밀번호가 암호화 없이 전송됨" in names and "SQL 인젝션 시도 의심" in names
    assert "다른 사이트에서 연 웹소켓" not in names
    assert "topsecret" not in talk(first)[0] and "SQLSTATE" in talk(second)[1]
    resp = client.post("/packets/auto", data={"csrf_token": client.token, "file": (io.BytesIO(pcap(raws)), "a.pcap")})
    assert "웹소켓" in client.get(resp.location).text and client.get(resp.location + "/talk/5").status_code == 200


def test_websocket_compressed_and_foreign_origin():
    pack = zlib.compressobj(wbits=-15)

    def squeeze(text):
        return (pack.compress(text) + pack.flush(zlib.Z_SYNC_FLUSH))[:-4]
    raws = websocket([frame(squeeze(b"hello hello hello"), KEY, 0xC1), frame(squeeze(b"hello hello again"), KEY, 0xC1)],
                     [], "https://evil.test", "Sec-WebSocket-Extensions: permessage-deflate\r\n")
    names, report = found(raws)
    assert [m.params for m in report.messages[1:]] == [[("메시지", "hello hello hello")], [("메시지", "hello hello again")]]
    assert names["다른 사이트에서 연 웹소켓"].frames == [3]


def test_broken_input_does_not_crash():
    rng = random.Random(3)
    base = websocket([frame(b"hello" * 40, KEY)], [frame(b"world")], extra="Sec-WebSocket-Extensions: permessage-deflate\r\n")
    for raws in (base, talk_packets(upload("a.png", SHELL), reply(gzip.compress(b"MZ" * 99), "Content-Encoding: gzip\r\n"))):
        for _ in range(100):
            bad = [bytearray(r) for r in raws]
            for _ in range(4):
                packet = rng.choice(bad[2:])
                packet[rng.randrange(40, len(packet))] = rng.randrange(256)
            report = analyze(pcap([bytes(r) for r in bad]))
            as_text(report)
            [talk(m) for m in report.messages]


# ---- 페이지 분석 ----

def issue_titles(html):
    return {i.title: i for i in analyze_page(html).issues}


def test_old_libraries():
    for src, old in [("/js/jquery-3.4.1.min.js", True), ("/js/jquery-3.5.0.min.js", False), ("/js/jquery.min.js", False),
                     ("https://cdn.example/npm/bootstrap@4.3.0/dist/js/bootstrap.min.js", True),
                     ("https://cdn.example/npm/bootstrap@5.3.0/dist/js/bootstrap.min.js", False),
                     ("https://cdn.example/ajax/libs/lodash.js/4.17.20/lodash.min.js", True),
                     ("https://cdn.example/ajax/libs/jquery/1.12.4/jquery.min.js", True),
                     ("https://cdn.example/ajax/libs/jqueryui/1.13.2/jquery-ui.min.js", False),
                     ("https://cdn.example/ajax/libs/angularjs/1.8.2/angular.min.js", True)]:
        names = issue_titles(f'<script src="{src}" integrity="x"></script>')
        assert any("알려진 약점" in name for name in names) == old, src


def test_script_messages_and_storage():
    code = "<script>\naddEventListener('message', (e) => { box.textContent = e.data; });\n%s</script>"
    names = issue_titles(code % "localStorage.setItem('jwt_token', t);\n")
    assert names["다른 창이 보낸 메시지를 확인 없이 받음"].line == 2
    assert names["로그인 토큰을 브라우저 저장소에 보관"].line == 3
    assert not issue_titles(code % "if (e.origin !== home) {}\nlocalStorage.setItem('theme', t);")


def test_form_fix_uses_the_same_form():
    names = issue_titles('<form class="a" METHOD=get action="/go"><input type="password" name="pw"></form>')
    assert names["비밀번호를 주소에 담아 보내는 폼"].good == '<form method="post" class="a" action="/go">'
    names = issue_titles('<form method="post" action="/x"></form>')
    assert names["CSRF 토큰이 없는 폼"].good.startswith('<form method="post" action="/x">\n')
