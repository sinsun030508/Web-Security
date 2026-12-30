"""hosts 파일 살펴보기: 듣는 줄만 보고, 멀쩡한 파일은 조용해야 한다."""

import io

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.hosts_tool import SAMPLES, is_hosts, look_hosts, read_hosts

EMPTY = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n#\r\n#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n"


def told(text):
    looked = look_hosts(text)
    return {(f.severity, f.title) for f in looked.findings}, looked


def test_the_bad_sample():
    found, looked = told(SAMPLES["bad"][1])
    assert found == {
        ("높음", "잘 알려진 사이트의 이름을 다른 서버로 보냄"), ("높음", "백신이나 업데이트의 주소를 막거나 돌림"), ("높음", "화면 밖으로 밀어 숨긴 줄이 있음"),
        ("중간", "바깥 서버로 보내는 이름"), ("낮음", "정품 확인 주소를 막아 둠"), ("낮음", "적었지만 듣지 않는 줄")}
    proof = {f.title: f.proof for f in looked.findings}
    assert [p.split(": ")[1].split()[0] for p in proof["잘 알려진 사이트의 이름을 다른 서버로 보냄"]] == ["www.naver.com", "nid.naver.com", "obank.kbstar.com"]
    assert len(proof["화면 밖으로 밀어 숨긴 줄이 있음"]) == 5 and "빈 줄 60개 아래" in proof["화면 밖으로 밀어 숨긴 줄이 있음"][0]
    assert looked.rows[0][3] == "바깥 서버"


@pytest.mark.parametrize("text", [SAMPLES["good"][1], EMPTY, "127.0.0.1 localhost\n::1 localhost ip6-loopback\nff02::1 ip6-allnodes\n", "127.0.0.1 localhost\n255.255.255.255 broadcasthost\n::1 localhost\n", "192.168.65.2 host.docker.internal\n127.0.0.1 kubernetes.docker.internal\n"])
def test_ordinary_files_are_quiet(text):
    assert told(text)[0] == set() and is_hosts(text)


def test_an_empty_windows_file_says_so():
    assert "듣는 줄이 하나도 없습니다" in " ".join(told(EMPTY)[1].notes)


def test_names_match_at_the_dot_only():
    assert told("203.0.113.9 notnaver.com\n")[0] == {("중간", "바깥 서버로 보내는 이름")}
    assert told("203.0.113.9 NAVER.com.\n")[0] == {("높음", "잘 알려진 사이트의 이름을 다른 서버로 보냄")}
    # 막아 둔 것은 돌린 것이 아니다
    assert told("0.0.0.0 www.youtube.com\n")[0] == set()


def test_a_known_site_on_an_inside_address_is_still_told():
    assert ("높음", "잘 알려진 사이트의 이름을 다른 서버로 보냄") in told("192.168.0.77 www.naver.com\n")[0]


def test_localhost_elsewhere_and_two_addresses():
    found, _ = told("203.0.113.9 localhost\n10.0.0.1 a.example\n10.0.0.2 a.example\n")
    assert found == {("높음", "`localhost`가 이 컴퓨터를 가리키지 않음"), ("낮음", "같은 이름에 서로 다른 주소를 적음")}
    assert told("127.0.0.1 a.example\n::1 a.example\n")[0] == set()  # IPv4와 IPv6는 짝이다


def test_comments_and_pushed_lines():
    entries, useless = read_hosts("# 203.0.113.9 naver.com\n127.0.0.1 localhost # 203.0.113.9 naver.com\n" + " " * 80 + "203.0.113.9 naver.com\nhello\n")
    assert [(e.name, bool(e.hidden)) for e in entries] == [("localhost", False), ("naver.com", True)] and [u[0] for u in useless] == [4]
    assert not read_hosts("127.0.0.1 localhost\n" + "\n" * 10 + "10.0.0.1 a.example\n")[0][1].hidden


def test_other_files_are_not_hosts():
    for text in ("203.0.113.9 - - [20/Dec/2026:10:00:00 +0900] \"GET / HTTP/1.1\" 200 1", "10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5", "1.2.3.4", "", "안녕하세요", "a.example 1.2.3.4", "10.0.0.1 255.255.255.0"):
        assert not is_hosts(text), text
    with pytest.raises(ValueError, match="hosts` 파일이 아닌"):
        look_hosts("안녕하세요")
    with pytest.raises(ValueError, match="있는 곳"):
        look_hosts("  ")


def test_routing_and_page():
    for _name, text in SAMPLES.values():
        assert tool_for_text(text) == "hosts_tool" and tool_for_file("hosts", text.encode()) == "hosts_tool"
    assert tool_for_file("hosts", EMPTY.encode()) == "hosts_tool"
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/hosts").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/hosts", data={"csrf_token": token, "sample": "bad"}).get_data(as_text=True)
    assert "nid.naver.com" in page and "듣는 줄" in page
    page = client.post("/tools/hosts", data={"csrf_token": token, "file": (io.BytesIO(EMPTY.encode("utf-16")), "hosts")}, content_type="multipart/form-data").get_data(as_text=True)
    assert "눈에 띄는 것이 없습니다" in page
