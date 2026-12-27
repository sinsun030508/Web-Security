import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.port_tool import EVERYWHERE, MINE, NEARBY, SAMPLES, look_ports


def rows(text):
    looked = look_ports(text)
    return [(r.port, r.proto, r.scope, r.program) for r in looked.rows] if looked else []


@pytest.mark.parametrize("line, expected", [
    ('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=8,fd=3))', (22, "tcp", EVERYWHERE, "sshd")),
    ("LISTEN 0 511 *:80 *:*", (80, "tcp", EVERYWHERE, "")),
    ("udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*", (53, "udp", MINE, "")),
    ("LISTEN 0 100 [::ffff:127.0.0.1]:8080 *:*", (8080, "tcp", MINE, "")),
    ("tcp        0      0 192.168.0.5:3306   0.0.0.0:*   LISTEN      812/mysqld", (3306, "tcp", NEARBY, "mysqld")),
    ("tcp6       0      0 :::6379   :::*   LISTEN      -", (6379, "tcp", EVERYWHERE, "")),
    ("udp        0      0 0.0.0.0:68   0.0.0.0:*      700/dhclient", (68, "udp", EVERYWHERE, "dhclient")),
    ("  TCP    [::]:445    [::]:0    LISTENING   4", (445, "tcp", EVERYWHERE, "PID 4")),
    ("  UDP    0.0.0.0:5353   *:*    1200", (5353, "udp", EVERYWHERE, "PID 1200")),
    ("nginx  812 root 6u IPv4 1234 0t0 TCP *:80 (LISTEN)", (80, "tcp", EVERYWHERE, "nginx")),
    ("5432/tcp open  postgresql PostgreSQL DB 15", (5432, "tcp", EVERYWHERE, "postgresql PostgreSQL DB 15")),
    ("3f2a mysql \"x\" 0.0.0.0:3307->3306/tcp, :::3307->3306/tcp shop-db", (3307, "tcp", EVERYWHERE, "shop-db")),
])
def test_reads_each_command(line, expected):
    assert rows(line) == [expected]


def test_ignores_what_is_not_listening():
    for line in ("tcp 0 0 192.168.0.5:50122 93.184.216.34:443 ESTABLISHED 900/firefox", "  TCP 192.168.0.5:50122 93.184.216.34:443 ESTABLISHED 900",
                 "23/tcp closed telnet", "80/tcp filtered http", "tcp LISTEN 0 1 999.1.1.1:22 0.0.0.0:*", "tcp LISTEN 0 1 0.0.0.0:99999 0.0.0.0:*"):
        assert not rows(line)
    assert look_ports("hello") is None


def test_judging():
    titles = {key: [(i.severity, i.title) for i in look_ports(text).issues] for key, (_n, text) in SAMPLES.items()}
    assert titles["ss"] == [("높음", "Redis 포트가 열려 있음"), ("낮음", "SSH(원격 접속) 포트가 열려 있음")]
    assert [t for _s, t in titles["docker"]] == ["MySQL, MariaDB 포트가 열려 있음"] and "원격 데스크톱" in titles["windows"][0][1]
    issue, = look_ports("x 0.0.0.0:3307->3306/tcp db").issues
    assert "ufw" in issue.why and "127.0.0.1:3307:3306" in issue.good
    named = look_ports("  TCP 0.0.0.0:8080 0.0.0.0:0 LISTENING\n [java.exe]")
    assert named.rows[0].program == "java.exe"
    assert look_ports("x 0.0.0.0:8000-8010->8000-8010/tcp web").rows[0].shown == "8000-8010/tcp"


def test_page(client):  # noqa: F811
    page = send(client, "/tools/ports", sample="docker").text
    assert "127.0.0.1:3306:3306" in page and "shop-db" in page and "/tools/ports" in client.get("/tools").text
    assert "찾지 못했습니다" in send(client, "/tools/ports", text="x").text
    assert "<script>" not in send(client, "/tools/ports", text="80/tcp open <script>alert(1)</script>").text


def test_any_tool_and_large_input():
    assert all(tool_for_text(text) == "port_tool" for _n, text in SAMPLES.values())
    began = time.perf_counter()
    for text in ("tcp " * 50_000, "tcp LISTEN 0 1 " + "1:" * 90_000, ("a 1 b c IPv4 " + "x TCP " * 150 + "\n") * 200, "0.0.0.0:1->" * 18_000, ("tcp 0 0 " + "f:" * 400 + "\n") * 200):
        look_ports(text)
        tool_for_text(text)
    assert time.perf_counter() - began < 5
