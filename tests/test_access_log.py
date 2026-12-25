import gzip
from pathlib import Path

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.pcap_auto import analyze, as_text
from lab.pcap_block import attackers
from lab.pcap_reader import CaptureError

SAMPLE = Path("lab/captures/sample-access.log").read_bytes()


def line(request, status=200, client="203.0.113.5", second=0, tail=' "-" "Mozilla/5.0"', time=None):
    time = time or f"25/Dec/2026:16:{second // 60:02}:{second % 60:02} +0900"
    return f'{client} - - [{time}] "{request}" {status} 10{tail}\n'


def titles(report):
    return {f.title: f for f in report.findings}


def test_sample():
    report = analyze(SAMPLE, "access.log")
    found = titles(report)
    assert found["숨겨야 할 파일이 열렸을 수 있음"].evidence == ["/.git/config → 응답 200"]
    assert any("비밀번호를 맞혔을 수" in line and "줄 244번" in line for line in found["비밀번호 대입 공격 의심"].evidence)
    assert {"공격 도구로 보낸 요청", "SQL 인젝션 시도 의심", "경로 조작 시도 의심", "숨은 페이지 찾기 의심"} <= found.keys()
    assert set(attackers(report)) == {"198.51.100.7", "192.0.2.50", "192.0.2.99"}
    text = as_text(report)
    assert "Wireshark" not in text and "패킷 " not in text.split("\n", 1)[1] and report.unit == "줄"
    assert SAMPLE.splitlines()[found["SQL 인젝션 시도 의심"].frames[0] - 1].count(b"OR%201=1") == 1


@pytest.mark.parametrize("text,path,param", [
    (line(r"GET /x?q=\x22<script> HTTP/1.1"), "/x", '"<script>'),  # nginx
    (line(r'GET /x?q=\"<script> HTTP/1.1', tail=""), "/x", '"<script>'),  # Apache common
    ("shop.test:443 " + line("GET /%EA%B0%80?q=1 HTTP/2.0"), "/가", "1"),
    ('INFO:werkzeug:127.0.0.1 - - [25/Dec/2026 16:03:35] "\x1b[33mGET /x?q="a\' OR 1=1 -- HTTP/1.1\x1b[0m" 404 -\n',
     "/x", "\"a' OR 1=1 --"),
])
def test_formats(text, path, param):
    m = analyze(text.encode()).messages[0]
    assert (m.path, m.params) == (path, [("q", param)])


def test_iis():
    text = ("#Software: Microsoft Internet Information Services 10.0\r\n"
            "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status\r\n"
            "2026-12-25 07:00:00 10.0.0.1 GET /a.aspx id=1'+OR+1=1-- 80 203.0.113.9 sqlmap/1.8+(x) 500\r\n"
            "2026-12-25 07:00:01 10.0.0.1 GET / - 80 203.0.113.9 - 200\r\n")
    report = analyze(text.encode())
    assert [(m.no, m.client, m.path, m.status) for m in report.messages] == [
        (3, "203.0.113.9", "/a.aspx", 500), (4, "203.0.113.9", "/", 200)]
    assert {"SQL 인젝션 시도 의심", "공격 도구로 보낸 요청"} <= titles(report).keys()


def test_login_guessing_needs_more_without_body():
    def tries(n):
        return "".join(line("POST /login HTTP/1.1", second=i) for i in range(n)).encode()
    assert "비밀번호 대입 공격 의심" not in titles(analyze(tries(9)))
    assert "비밀번호 대입 공격 의심" in titles(analyze(tries(10)))


def test_ordinary_visits_are_quiet():
    rows = [line(f"GET /page?id={i % 4} HTTP/1.1", second=i, tail=' "https://shop.test/a?email=kim@a.test" "Mozilla/5.0"')
            for i in range(200)]
    report = analyze("".join([*rows, "이상한 줄\n", line(r"\x16\x03", 400)]).encode())
    assert not report.findings and "건너뛰었습니다" in report.notes[-1] and "세지 않았습니다" in report.notes[-2]


def test_secrets_are_hidden_and_gzip_opens():
    data = line("GET /reset?token=abcdefgh1234 HTTP/1.1").encode()
    report = analyze(gzip.compress(data))
    assert "abcdefgh1234" not in report.messages[0].url
    for broken in (gzip.compress(data)[:-9], b"\x1f\x8bxxxx", b"hello\nworld\n"):
        with pytest.raises(CaptureError):
            analyze(broken)


@pytest.mark.parametrize("bad", ["99/Dec/2026:16:00:00 +0900", "25/Abc/2026:16:00:00 +0900", "25/Dec/0000:16:00:00 +9999"])
def test_bad_times(bad):
    report = analyze((line("GET / HTTP/1.1", time=bad) + line("GET / HTTP/1.1")).encode())
    assert len(report.messages) == 1


def test_page(client):  # noqa: F811
    resp = send(client, sample="log")
    page = client.get(resp.location).text
    assert "숨겨야 할 파일이 열렸을 수 있음" in page and "이 캡처로 문제 풀기" not in page and "3시간" in page
    assert "New-NetFirewallRule" in client.get(resp.location + "/rules").text
    assert client.get(resp.location + "/talk/345").status_code == 200
