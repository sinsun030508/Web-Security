"""방화벽 기록과, 파일 공유로 옮겨 다니는 모습."""

import io

import pytest
from test_code_check import client, send  # noqa: F401
from test_pcap_db import names
from test_pcap_remote import hello, joined, login, smb2

from lab import pcap_challenge4 as fourth
from lab.any_tool import tool_for_text
from lab.fire_log import flow_line, look_fire, sample_fire_log, sample_flow_log, ufw_line
from lab.pcap_auto import analyze

ME, FAR = "10.0.0.20", "203.0.113.9"
WINDOWS = """\
#Version: 1.5
#Software: Microsoft Windows Firewall
#Time Format: Local
#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid

2027-10-01 09:10:11 DROP TCP 203.0.113.9 192.168.0.5 51000 3389 52 S 1 0 8192 - - - RECEIVE 4
2027-10-01 10:10:11 ALLOW TCP 203.0.113.9 192.168.0.5 51001 3389 0 - 0 0 0 - - - RECEIVE 4
2027-10-01 10:12:11 ALLOW TCP 192.168.0.5 198.51.100.4 51002 445 0 - 0 0 0 - - - SEND 4
"""


def found(*rows):
    return {f.title: f.severity for f in look_fire("\n".join(rows)).findings}


def test_samples():
    linux, cloud = look_fire(sample_fire_log()), look_fire(sample_flow_log())
    assert (linux.kind, cloud.kind) == ("리눅스 방화벽 기록", "AWS VPC 흐름 기록") and linux.counts == [("막음", 15), ("통과", 3)]
    assert [f.title for f in linux.findings] == ["막히던 접속이 통과함", "인터넷에서 열면 안 되는 포트에 접속함", "포트를 훑음", "채굴에 자주 쓰는 포트로 나감"]
    assert "데이터베이스에서 많은 자료가 나감" in {f.title for f in cloud.findings} and "734MB" in str(cloud.findings)
    assert "10.0.0.20" not in linux.rules[0][1] and "203.0.113.91" in linux.rules[0][1]


def test_windows_log():
    looked = look_fire(WINDOWS)
    assert looked.kind == "윈도우 방화벽 기록" and tool_for_text(WINDOWS) == "fire_log" and looked.rules[0][0].startswith("윈도우")
    assert {f.title for f in looked.findings} == {"막히던 접속이 통과함", "인터넷에서 열면 안 되는 포트에 접속함", "인터넷의 파일 서버에 접속함"}


def test_ordinary_traffic_is_quiet():
    web = [ufw_line(f"Dec 28 09:{n:02d}:00", "ALLOW", f"192.0.2.{n + 1}", ME, 443) for n in range(40)]
    names_asked = [ufw_line(f"Dec 28 10:{n:02d}:00", "ALLOW", ME, "8.8.8.8", 53, out=True, proto="UDP") for n in range(40)]
    assert found(*web, *names_asked) == {}
    # 답으로 나간 것은 새로 건 접속이 아니다
    assert found(*(flow_line(1798416000 + n * 60, ME, FAR, 443, 40000 + n, 900_000_000) for n in range(20))) == {}
    assert found(*(ufw_line(f"Dec 28 09:{n:02d}:00", "BLOCK", FAR, ME, 22) for n in range(40))) == {}


def test_inside_machine_is_worse():
    assert found(*(ufw_line(f"Dec 28 09:{n:02d}:00", "BLOCK", ME, f"10.0.0.{n + 30}", 445) for n in range(12))) == {"안쪽 컴퓨터가 여러 곳을 두드림": "높음"}
    assert found(*(ufw_line(f"Dec 28 09:{n:02d}:00", "BLOCK", FAR, f"10.0.0.{n + 30}", 445) for n in range(12))) == {"한 포트로 여러 컴퓨터를 훑음": "중간"}
    assert found(*(ufw_line(f"Dec 28 09:{n * 5:02d}:00", "ALLOW", ME, FAR, 8443, out=True) for n in range(12))) == {"일정한 간격으로 바깥에 접속함": "낮음"}


@pytest.mark.parametrize("row,allowed", [
    ("[12345.678901] [UFW BLOCK] IN=eth0 OUT= MAC= SRC=203.0.113.9 DST=10.0.0.20 LEN=40 PROTO=TCP SPT=4 DPT=22 SYN", 0),
    ("2027-10-01T09:10:11.123456+09:00 dropbox-1 kernel: [UFW ALLOW] IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.20 LEN=40 PROTO=TCP SPT=4 DPT=443", 1),
    ("Oct  1 09:10:11 fw kernel: IPTables-Dropped: IN=eth0 OUT= SRC=2001:db8::9 DST=fd00::1 LEN=40 PROTO=UDP SPT=4 DPT=161 LEN=20", 0),
])
def test_shapes(row, allowed):
    assert look_fire(row).counts == [("막음", 1 - allowed), ("통과", allowed)]


def test_blocked_only_says_so(client):  # noqa: F811
    row = ufw_line("Dec 28 09:00:00", "BLOCK", FAR, ME, 22)
    assert "알 수 없음" in look_fire(row).notes[0]
    page = send(client, "/logs/firewall", file=(io.BytesIO(sample_fire_log().encode()), "<b>.log")).text
    assert "sev-높음" in page and "<b>.log" not in page
    assert "방화벽 기록을 찾지 못했습니다" in send(client, "/logs/firewall", text="hello").text
    assert "할 일" in send(client, "/logs/firewall", sample="aws", format="txt").text


def opened(name, new, number=5):
    text = name.encode("utf-16-le")
    asked = smb2(5, bytes(36) + (5 if new else 1).to_bytes(4, "little") + bytes(4) + (120).to_bytes(2, "little") + len(text).to_bytes(2, "little") + bytes(8) + text, number=number)
    return asked, smb2(5, bytes(88), True, number=number)


def test_moving_to_another_computer():
    title = "다른 컴퓨터에 프로그램을 넣고 실행 창구를 엶"
    start = [(login(300), hello(3))]
    assert names([*start, *joined(0, "C$"), opened(r"Temp\a.exe", True), opened("svcctl", False, 6)], 445, ME) == {title: "높음"}
    for share, file, new, pipe in (("files", "a.exe", True, "svcctl"), ("C$", "a.exe", False, "svcctl"), ("C$", "a.txt", True, "svcctl"), ("C$", "a.exe", True, "srvsvc")):
        assert names([*start, *joined(0, share), opened(file, new), opened(pipe, False, 6)], 445, ME) == {}


def test_fourth_challenge(client):  # noqa: F811
    raw, answers = fourth.capture(), [q[1][0] for q in fourth.QUESTIONS]
    report = analyze(raw)
    moved, = report.findings
    assert moved.actor == answers[0] and answers[5] in str(moved.evidence)
    assert raw.count((0xC000006D).to_bytes(4, "little")) == int(answers[2])
    assert all(word.encode("utf-16-le") in raw for word in (answers[3], answers[4], answers[5], answers[6]))
    assert {m.server.rpartition(":")[0] or m.server for m in report.messages} == {answers[7]}
    page = client.get("/packets/challenge/4?a0=10.0.0.51").text
    assert "sample-smb.pcap" in page and client.get("/captures/sample-smb.pcap").data == raw
