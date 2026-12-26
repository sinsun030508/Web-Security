"""나가는 웹 기록과 Squid 설정 검사."""

import re
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import code_server, proxy_log
from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code
from lab.proxy_log import beat, line, look_proxy, sample_proxy_log
from lab.regex_check import LOOKS, judge
from lab.together import look_together

INSIDE, LOCAL, STRANGER, SENT, DROP, BEAT, FAKE, PROGRAM, DOOR, BARE, TOOL, DENIED, SCAN, WRONG = "프록시를 거쳐 안쪽으로 들어가려 함", "안쪽 서버로 가는 요청이 프록시를 거침", "바깥에서 이 프록시를 씀", "많은 자료를 바깥으로 보냄", "이름 없이 글이나 파일을 맡기는 곳에 접속함", "한 기기만 같은 곳에 일정하게 접속함", "그림인 척하는 실행 파일을 받음", "실행 파일을 HTTP로 받음", "웹이 아닌 포트로 통로를 엶", "이름 없이 IP 주소로 바로 나감", "브라우저가 아니라 윈도우의 도구로 받음", "거절된 요청이 몰림", "프록시로 포트를 두드려 봄", "프록시의 비밀번호를 거듭 틀림"
# Squid 6.14가 실제로 적은 줄
REAL = {
    "squid": """\
1798279266.255      4 127.0.0.1 TCP_MISS/200 272 GET http://127.0.0.1:8446/index.html? - HIER_DIRECT/127.0.0.1 text/html
1798279266.280      0 127.0.0.1 TCP_DENIED/403 1536 GET http://blocked.example/a - HIER_NONE/- text/html
1798279266.293      6 127.0.0.1 TCP_TUNNEL/200 838 CONNECT 127.0.0.1:8446 - HIER_DIRECT/127.0.0.1 -
1798279381.047      8 127.0.0.1 TCP_DENIED/407 1628 GET http://127.0.0.1:8447/ kim HIER_NONE/- text/html
""",
    "combined": """\
127.0.0.1 - - [26/Dec/2026:10:01:06 +0000] "GET http://127.0.0.1:8446/index.html? HTTP/1.1" 200 272 "-" "curl/8.5.0" TCP_MISS:HIER_DIRECT
127.0.0.1 - - [26/Dec/2026:10:01:06 +0000] "GET http://blocked.example/a HTTP/1.1" 403 1536 "-" "curl/8.5.0" TCP_DENIED:HIER_NONE
127.0.0.1 - - [26/Dec/2026:10:01:06 +0000] "CONNECT 127.0.0.1:8446 HTTP/1.1" 200 838 "-" "curl/8.5.0" TCP_TUNNEL:HIER_DIRECT
127.0.0.1 - kim [26/Dec/2026:10:03:01 +0000] "GET http://127.0.0.1:8447/ HTTP/1.1" 407 1628 "-" "curl/8.5.0" TCP_DENIED:HIER_NONE
""",
    "common": """\
127.0.0.1 - - [26/Dec/2026:10:01:06 +0000] "GET http://127.0.0.1:8446/index.html? HTTP/1.1" 200 272 TCP_MISS:HIER_DIRECT
127.0.0.1 - - [26/Dec/2026:10:01:06 +0000] "GET http://blocked.example/a HTTP/1.1" 403 1536 TCP_DENIED:HIER_NONE
127.0.0.1 - - [26/Dec/2026:10:01:06 +0000] "CONNECT 127.0.0.1:8446 HTTP/1.1" 200 838 TCP_TUNNEL:HIER_DIRECT
127.0.0.1 - kim [26/Dec/2026:10:03:01 +0000] "GET http://127.0.0.1:8447/ HTTP/1.1" 407 1628 TCP_DENIED:HIER_NONE
""",
    "updown": """\
1798279266.255      4 127.0.0.1 TCP_MISS/200 156/272 GET http://127.0.0.1:8446/index.html? - HIER_DIRECT/127.0.0.1 text/html
1798279266.280      0 127.0.0.1 TCP_DENIED/403 131/1536 GET http://blocked.example/a - HIER_NONE/- text/html
1798279266.309      0 127.0.0.1 TCP_TUNNEL/200 300264/838 CONNECT 127.0.0.1:8446 - HIER_DIRECT/127.0.0.1 -
1798279381.047      8 127.0.0.1 TCP_DENIED/407 140/1628 GET http://127.0.0.1:8447/ kim HIER_NONE/- text/html
""",
}
AT, PC, MATE, OUT = "2028-04-11 01:00:00", "10.0.0.5", "10.0.0.6", "203.0.113.9"


def titles(*rows):
    return {f.title: f.severity for f in look_proxy("\n".join(rows)).findings}


@pytest.mark.parametrize("name", REAL)
def test_what_squid_really_writes(name):
    looked = look_proxy(REAL[name])
    assert not looked.skipped and [(e.way, e.host, e.port, e.status, e.got) for e in looked.events] == [("GET", "127.0.0.1", 8446, 200, 272), ("GET", "blocked.example", 80, 403, 1536), ("CONNECT", "127.0.0.1", 8446, 200, 838), ("GET", "127.0.0.1", 8447, 407, 1628)]
    assert looked.period.startswith("2026-12-26 10:01:06") and looked.events[3].user == "kim" and (looked.events[2].sent == 300264) is (name == "updown")
    assert any("보낸 크기가 없어서" in n for n in looked.notes) is (name != "updown") and tool_for_text(REAL[name]) == tool_for_file("access.log", REAL[name].encode()) == "proxy_log"


@pytest.mark.parametrize("row, expected", [
    (line(AT, PC, "CONNECT", "shop.example:443"), {}), (line(AT, PC, "GET", "http://127.0.0.1/admin"), {INSIDE: "높음"}), (line(AT, PC, "GET", "http://127.0.0.1/admin", code="TCP_DENIED/403"), {INSIDE: "낮음"}), (line(AT, PC, "GET", "http://169.254.169.254/latest/"), {INSIDE: "높음"}),
    (line(AT, PC, "GET", "http://10.0.0.9/"), {LOCAL: "낮음"}), (line(AT, OUT, "GET", "http://shop.example/"), {STRANGER: "높음"}), (line(AT, OUT, "GET", "http://shop.example/", code="TCP_DENIED/403"), {}),
    (line(AT, PC, "CONNECT", "files.example:443", sent=50_000_000), {SENT: "중간"}), (line(AT, PC, "CONNECT", f"{OUT}:443", sent=50_000_000), {SENT: "높음"}), (line(AT, PC, "CONNECT", "gofile.io:443", sent=50_000_000), {SENT: "높음"}), (line(AT, PC, "CONNECT", "files.example:443", sent=50_000_000, got=40_000_000), {}),
    (line(AT, PC, "CONNECT", "files.example:443", sent=None), {}), (line(AT, PC, "CONNECT", "store1.gofile.io:443", sent=None), {DROP: "낮음"}), (line(AT, PC, "CONNECT", "notgofile.io:443"), {}),
    (line(AT, PC, "GET", "http://a.example/logo.png", mime="application/x-msdownload"), {FAKE: "높음"}), (line(AT, PC, "GET", "http://a.example/setup.exe"), {PROGRAM: "중간"}), (line(AT, PC, "GET", f"http://{OUT}/a.ps1"), {PROGRAM: "높음"}), (line(AT, PC, "GET", "http://a.example/setup.exe", code="TCP_MISS/404"), {}),
    (line(AT, PC, "GET", "http://au.download.windowsupdate.com/c/a.exe"), {}), (line(AT, PC, "GET", "http://a.example/app.js", mime="application/javascript"), {}),
    (line(AT, PC, "CONNECT", "a.example:22"), {DOOR: "높음"}), (line(AT, PC, "CONNECT", "a.example:8080"), {DOOR: "중간"}), (line(AT, PC, "CONNECT", "a.example:22", code="TCP_DENIED/403"), {}), (line(AT, PC, "CONNECT", f"{OUT}:443"), {BARE: "낮음"}),
    ('10.0.0.5 - - [11/Apr/2028:10:00:00 +0900] "GET http://a.example/x HTTP/1.1" 200 900 "-" "Mozilla/5.0 (Windows NT; Windows NT 10.0) WindowsPowerShell/5.1" TCP_MISS:HIER_DIRECT', {TOOL: "중간"}),
])
def test_one_row(row, expected):
    assert titles(row) == expected


def test_beats():
    def go(gaps, *more):
        rows, at = [], 0
        for g in gaps:
            at += g
            rows.append(line(f"2028-04-11 {1 + at // 3600:02d}:{at // 60 % 60:02d}:{at % 60:02d}", PC, "CONNECT", "a.example:443"))
        return titles(*rows, *more)
    mate = line(AT, MATE, "CONNECT", "b.example:443")
    assert go([300] * 15, mate) == {BEAT: "중간"} and go([300, 350, 260, 310, 290, 340, 280, 300, 320, 270, 330, 300, 5000, 300], mate) == {BEAT: "중간"}
    assert go([300] * 15) == {} and go([300] * 8, mate) == {} and go([300] * 15, line(AT, MATE, "CONNECT", "a.example:443")) == {} and go([10, 900, 30, 400, 20, 700, 60, 1200, 90, 45, 600, 25, 800], mate) == {}
    assert beat([0, 5, 10] * 20) == 0


def test_denied_and_wrong():
    def no(n, spot, who=PC):
        return line(f"2028-04-11 01:{n // 60:02d}:{n % 60:02d}", who, "CONNECT", spot, code="TCP_DENIED/403")
    assert titles(*(no(n, "ads.example:443") for n in range(50))) == {DENIED: "낮음"} and titles(*(no(n, f"10.0.0.9:{n + 20}") for n in range(50))) == {SCAN: "중간"} and titles(*(no(n, "ads.example:443") for n in range(30))) == {}
    login = [line(AT, PC, "GET", "http://a.example/", code="TCP_DENIED/407").replace(" - HIER", f" user{n % 5} HIER") for n in range(12)]
    assert titles(*login) == {WRONG: "중간"} and titles(*(row.replace(f" user{n % 5} ", " kim ") for n, row in enumerate(login))) == {WRONG: "낮음"} and titles(*(re.sub(r" user\d ", " - ", row) for row in login)) == {}


def test_secrets_are_covered():
    secret = "Zx9kQ2mN8vB4tR7w"
    looked = look_proxy("\n".join([line(AT, PC, "GET", f"http://{OUT}/a.exe?token={secret}&q=1"), line(AT, PC, "POST", f"http://api.telegram.org/bot123456789:{secret}/sendDocument"), line(AT, PC, "POST", f"http://discord.example/api/webhooks/123456/{secret}")]))
    assert secret not in repr(looked) and "q=1" in repr(looked) and "bot123456789:****" in repr(looked)


def test_page_and_report(client):  # noqa: F811
    page = send(client, "/logs/proxy", sample="1").get_data(as_text=True)
    assert all(t in page for t in (FAKE, SENT, DOOR, INSIDE, BEAT)) and "%&gt;st" in page and "318.0MB" in page
    text = send(client, "/logs/proxy", text=sample_proxy_log(), format="txt")
    assert "attachment" in text.headers["Content-Disposition"] and FAKE in text.get_data(as_text=True)
    assert "찾지 못했습니다" in send(client, "/logs/proxy", text="안녕").get_data(as_text=True)


def test_together():
    looked = look_together([("proxy.log", sample_proxy_log().encode())])
    assert not looked.problems and looked.files[0][1] == "프록시" and {p.ip for p in looked.people} == {"192.168.0.33", "192.168.0.50"}


NOBODY, OPEN, EARLY, LATE, PORTS = "마지막에 모두 막는 줄이 없음", "누구나 쓰는 프록시", "막기 전에 먼저 허용함", "뒤에 적은 규칙은 쓰이지 않음", "HTTPS가 아닌 포트로 통로를 열어 줌"
SAFE = "acl SSL_ports port 443\nacl lan src 10.0.0.0/8\nhttp_access deny CONNECT !SSL_ports\nhttp_access deny to_localhost\n"


@pytest.mark.parametrize("text, expected", [
    (SAFE + "http_access allow lan\nhttp_access deny all", set()), (SAFE + "http_access allow all", {OPEN}), (SAFE + "acl web port 80\nhttp_access allow web\nhttp_access deny all", {OPEN}), (SAFE + "acl w src all\nhttp_access allow w\nhttp_access deny all", {OPEN}), (SAFE + "http_port 127.0.0.1:3128\nhttp_access allow all", set()),
    (SAFE + "http_access allow lan", set()), (SAFE + "http_access allow lan\nhttp_access deny manager", {NOBODY}), (SAFE + "http_access deny all\nhttp_access allow lan", {LATE}), (SAFE + "acl who proxy_auth REQUIRED\nhttp_access allow who\nhttp_access deny all", set()),
    ("acl lan src 10.0.0.0/8\nhttp_access allow lan\nhttp_access deny all", {EARLY}), ("acl lan src 10.0.0.0/8\nhttp_access allow lan\n" + SAFE + "http_access deny all", {EARLY}), ("http_access allow localhost manager\nhttp_access deny manager\nhttp_access allow localhost\nhttp_access deny all", set()),
    (SAFE + "acl SSL_ports port 22 # 원격\nhttp_access allow lan\nhttp_access deny all", {PORTS}), ("# http_access allow all\n" + SAFE + "http_access deny all", set()),
])
def test_squid_conf(text, expected):
    assert code_server.kind_of(text) == "squid" and {i.title for i in check_code(text).issues} == expected


def test_rules_do_not_explode():
    for rule in [*vars(proxy_log).values(), code_server.SQUID]:
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern


def test_large_input_is_fast():
    start = time.time()
    many = "\n".join(line(f"2028-04-{1 + n // 86400:02d} {n // 3600 % 24:02d}:{n // 60 % 60:02d}:{n % 60:02d}", f"10.0.{n % 40}.5", "CONNECT", f"h{n % 3000}.example:{443 + n % 7}") for n in range(100_000))
    assert len(look_proxy(many).events) == 100_000
    for text in ("1838858472.080 " * 50_000, "a " * 200_000, '10.0.0.5 - - [11/Apr/2028:10:00:00 +0900] "GET ' + "a" * 100_000, ("1838858472.080 80 10.0.0.5 TCP_MISS/200 500 GET http://[bad/ - x y\n") * 5000):
        with pytest.raises(ValueError):
            look_proxy(text)
    for text in ("http_access allow a\n" * 5000, "acl a port 1\n" * 20_000 + "http_access deny a", "http_access deny all\n" * 5000):
        check_code(text)
    assert time.time() - start < 40
