"""방화벽 규칙: 진짜 리눅스 방화벽과 견줄 수 있으면 견주고, 다섯 가지 모양을 같은 뜻으로 읽는지 본다."""

import json
import os
import random
import shutil
import subprocess
import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.fire_rules import decide, read_ports, read_wall, wide
from lab.firewall_tool import SAMPLES, look_firewall
from tests.test_code_check import client, send  # noqa: F401


def reached(text, way="in", proto="tcp", name=None):
    """1~65535 가운데 살펴볼 포트에서 받아 주는 것."""
    wall = read_wall(text)
    return {p for title, w, chains in wall.doors if w == way and name in (None, title) for p in (22, 80, 443, 445, 3306, 6500, 40000) if decide(wall, chains, proto, p)[0]}


def ipt(*rules, policy="DROP"):
    return f"*filter\n:INPUT {policy} [0:0]\n:mine - [0:0]\n" + "\n".join(rules) + "\nCOMMIT\n"


EVERY = {22, 80, 443, 445, 3306, 6500, 40000}


@pytest.mark.parametrize("rules,policy,found", [
    ((), "DROP", set()), ((), "ACCEPT", EVERY), (("-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT",), "DROP", {80, 443}),
    (("-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT", "-A INPUT -i lo -j ACCEPT", "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"), "DROP", set()),
    (("-A INPUT ! -s 10.0.0.0/8 -p tcp -m tcp --dport 22 -j ACCEPT",), "DROP", {22}), (("-A INPUT -p tcp -m tcp --dport 22 -j DROP", "-A INPUT -p tcp --dport 22 -j ACCEPT"), "DROP", set()),
    (("-A INPUT -p tcp -m tcp ! --dport 22 -j DROP",), "ACCEPT", {22}), (("-A INPUT -p tcp -m tcp --dport 1:100 -j mine", "-A mine -p tcp --dport 80 -j RETURN", "-A mine -j DROP"), "ACCEPT", EVERY - {22}),
    (("-A INPUT -p tcp -m limit --limit 3/min -j ACCEPT",), "DROP", set()), (("-A INPUT -p udp -j ACCEPT", "-A INPUT -p icmp -j ACCEPT"), "DROP", set()), (("-A INPUT -j mine", "-A mine -j mine"), "DROP", set()),
    (("-A INPUT -m addrtype --dst-type LOCAL -j RETURN", "-A INPUT -j DROP"), "ACCEPT", EVERY),
])
def test_iptables(rules, policy, found):
    assert reached(ipt(*rules, policy=policy)) == found


def nft(body, policy="drop"):
    return "table inet a {\n\tchain other {\n\t\ttcp dport 445 drop\n\t}\n\tchain input {\n\t\ttype filter hook input priority filter; policy " + policy + ";\n" + body + "\n\t}\n}\n"


@pytest.mark.parametrize("body,policy,found", [
    ("tcp dport { 22, 80 } accept", "drop", {22, 80}), ("tcp dport { ssh, 6000-7000 } counter packets 0 bytes 0 accept", "drop", {22, 6500}), ("ip saddr 10.0.0.0/8 tcp dport 22 accept\niifname \"lo\" accept\nct state established,related accept", "drop", set()),
    ("ct state vmap { established : accept, related : accept, invalid : drop }\ntcp dport 443 accept comment \"web; { ok }\"", "drop", {443}), ("jump other\naccept", "drop", EVERY - {445}), ("tcp dport != 22 drop", "accept", {22}),
    ("ip saddr @friends tcp dport 22 accept", "drop", set()), ("tcp dport 22 reject with icmp host-prohibited", "accept", EVERY - {22}), ("fib daddr type local return\ndrop", "accept", EVERY), ("jump other-logging", "accept", EVERY),
])
def test_nft(body, policy, found):
    assert reached(nft(body, policy)) == found
    assert reached(nft(body, policy).replace("\n", " ").replace("accept ", "accept; ")) is not None


def test_ufw():
    text = SAMPLES["ufw"][1]
    assert reached(text) == {22, 80, 443} and reached(text, "out") == EVERY - {445} and [i.severity for i in look_firewall(text).issues] == ["높음", "낮음"]
    row = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
    assert reached(row + "[ 1] OpenSSH                    ALLOW IN    Anywhere\n[ 2] 443/tcp (v6)               ALLOW IN    Anywhere (v6)\n") == {22, 443}
    assert reached(row + "Anywhere                   ALLOW       203.0.113.5\n3306 on lo                 ALLOW IN    Anywhere\n6000:7000/udp              ALLOW       Anywhere\n") == set()
    assert reached(row + "Anywhere                   ALLOW       Anywhere\n") == EVERY
    assert [i.title for i in look_firewall("Status: inactive\n").issues] == ["방화벽이 꺼져 있음"]


def test_aws():
    assert [i.title for i in look_firewall(SAMPLES["aws"][1]).issues] == ["윈도우 원격 데스크톱 포트가 인터넷에 열려 있음", "인터넷으로 나가는 445번이 열려 있음"]
    rules = {"SecurityGroupRules": [{"GroupId": "sg-1", "IsEgress": False, "IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "CidrIpv4": "0.0.0.0/0"}, {"GroupId": "sg-2", "IsEgress": False, "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "ReferencedGroupInfo": {"GroupId": "sg-1"}}]}
    assert [i.title for i in look_firewall(json.dumps(rules)).issues] == ["인터넷에서 모든 포트에 닿음"]
    rules["SecurityGroupRules"].pop(0)
    assert look_firewall(json.dumps(rules)).issues == []


def test_windows():
    head = '"Name","Direction","Action","Profile","Protocol","LocalPort","RemotePort","RemoteAddress","Program"\n'
    assert reached(head + '"web","Inbound","Allow","Any","TCP","80,443","Any","Any","Any"\n"file","Inbound","Allow","Domain, Private","TCP","445","Any","Any","System"\n"db","Inbound","Allow","Any","TCP","3306","Any","LocalSubnet","Any"\n"app","Inbound","Allow","Any","TCP","Any","Any","Any","C:\\a.exe"') == {80, 443}
    both = head + '"a","Inbound","Allow","Any","TCP","22","Any","Any","Any"\n"b","Inbound","Block","Any","TCP","22","Any","Any","Any"\n"c","Outbound","Block","Any","TCP","Any","445","Any","Any"'
    assert reached(both) == set() and reached(both, "out") == EVERY - {445}  # 윈도우는 막는 규칙이 먼저다
    netsh = "Rule Name:                            rdp\n----------\nEnabled:                              Yes\nDirection:                            In\nProfiles:                             Domain,Private,Public\nRemoteIP:                             Any\nProtocol:                             TCP\nLocalPort:                            3306\nRemotePort:                           Any\nAction:                               Allow\n"
    assert reached(netsh) == {3306} and reached(netsh.replace("Yes", "No") + netsh.replace("3306", "80")) == {80}


def test_findings():
    issues = {i.title: i for i in look_firewall(SAMPLES["iptables"][1]).issues}
    assert {"도커가 방화벽을 지나쳐 Redis 포트를 엶", "막는 규칙까지 오지 않음", "MySQL, MariaDB 포트가 인터넷에 열려 있음"} <= issues.keys()
    guarded = SAMPLES["iptables"][1].replace("COMMIT\n*nat", "-A DOCKER-USER -i eth0 -j DROP\nCOMMIT\n*nat")
    assert not [i for i in look_firewall(guarded).issues if "도커" in i.title]
    assert [i.title for i in look_firewall(ipt("-A INPUT -p tcp --dport 30000:39000 -j ACCEPT")).issues] == ["포트를 넓게 열어 둠"]
    assert look_firewall(ipt("-A INPUT -p tcp --dport 443 -j ACCEPT")).issues == []


def test_small_parts():
    assert wide("0.0.0.0/0") and wide("::/0") and not wide("10.0.0.0/8") and wide("evil") is None and not wide("203.0.113.0/24")
    assert read_ports("22,6000:7000") == [(22, 22), (6000, 7000)] and read_ports("{ http, 8-9 }") == [(80, 80), (8, 9)] and read_ports("$web") is None


def test_which_tool():
    assert all(tool_for_text(text) == "firewall_tool" for _n, text in SAMPLES.values())
    assert tool_for_file("rules.v4", SAMPLES["iptables"][1].encode()) == "firewall_tool"
    for text in ("", "hello", '{"a": 1}', "chain of trust {", "[1, 2]", '{"IpPermissions": 3}', '{"SecurityGroups": [1, {"IpPermissions": [3]}]}', "Direction,LocalPort", 'Direction,LocalPort\n"', "To Action From"):
        look_firewall(text)
    assert look_firewall("hello") is None and look_firewall('{"IpPermissions": 3}') is None


def test_quick():
    for text in ("*filter\n" + "-A INPUT -p tcp --dport 1 -j ACCEPT\n" * 5000, "table inet f {" * 3000, "table inet f { chain a { " + "{" * 50000, "table inet f { chain a { " + "tcp dport { 1, 2 } " * 20000,
                 "*filter\n:INPUT DROP [0:0]\n" + "-A INPUT -j c\n-A c -j c\n" * 2000, '{"IpPermissions":' + "[" * 90000, "To Action From\n" + "a " * 200000, "Rule Name: a\n" * 50000, "table inet f { chain a { " + '"' * 90000):
        began = time.monotonic()
        look_firewall(text)
        assert time.monotonic() - began < 5, text[:40]


def test_broken():
    dice = random.Random(9)
    for _ in range(400):
        text = dice.choice(list(SAMPLES.values()))[1]
        for _n in range(dice.randint(1, 6)):
            at = dice.randrange(len(text))
            text = text[:at] + dice.choice(["", "{", "}", '"', "\\", "-1", "9" * 9, "\0", "!", " ", ";", "٣"]) + text[at + dice.randint(0, 5):]
        look_firewall(text)


def test_screen(client):  # noqa: F811
    page = send(client, "/tools/firewall", sample="iptables").text
    assert "확인할 곳 4개" in page and "막는 규칙까지 오지 않음" in page and "정한 경우만" in page
    assert "읽지 못했습니다" in send(client, "/tools/firewall", text="x").text
    assert "&lt;script&gt;" in send(client, "/tools/firewall", text=ipt('-A INPUT -p tcp --dport 3306 -m comment --comment "<script>" -j ACCEPT')).text


@pytest.mark.skipif(not (shutil.which("nft") and shutil.which("unshare") and hasattr(os, "geteuid") and os.geteuid() == 0), reason="리눅스의 root와 nft가 있어야 견준다")
def test_same_as_the_real_firewall():
    """따로 떨어진 네트워크 안에서만 규칙을 넣어, 진짜로 붙는 포트가 같은지 본다."""
    rules = 'table inet a {\n chain more {\n  tcp dport 80 return\n  tcp dport 1-100 reject with icmp type host-prohibited\n }\n chain input {\n  type filter hook input priority 0; policy drop;\n  ct state established,related accept\n  jump more\n  tcp dport != { 443, 6500 } accept\n  reject with icmp type host-prohibited\n }\n}\n'
    code = "import socket\nfor p in (22, 80, 443, 445, 3306, 6500, 40000):\n s = socket.socket(); s.settimeout(1)\n try: s.connect(('127.0.0.1', p))\n except ConnectionRefusedError: print(p)\n except OSError: pass\n"
    made = subprocess.run(["unshare", "-n", "sh", "-c", 'ip link set lo up && printf %s "$1" | nft -f - && python3 -c "$2"', "sh", rules, code], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, check=False)
    if made.returncode:
        pytest.skip("이 컴퓨터에서는 떨어진 네트워크를 만들 수 없다")
    assert {int(n) for n in made.stdout.split()} == reached(rules)
