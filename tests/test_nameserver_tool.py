"""DNS 서버 설정 살펴보기."""

import ipaddress
import re
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import nameserver_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code
from lab.key_tool import letters, made_github
from lab.nameserver_tool import GOOD_BIND, GOOD_UNBOUND, Look, is_nameserver, kind_of, look_nameserver, network, parts_of, records, sample_nameserver
from lab.regex_check import LOOKS, judge

OPEN, BROAD, MOVE, UNSET, EDIT, BY_IP, DEAD, NO_CHECK, PORT, DOOR, STATS = "아무나 이 서버로 이름을 찾음(오픈 리졸버)", "인터넷의 넓은 주소에 열어 둠", "존을 아무에게나 통째로 넘김", "통째로 받아 갈 사람을 정하지 않음", "아무나 도메인의 주소를 바꿈", "주소만 보고 도메인을 고치게 함", "넓게 허용한 뒤에 적은 막기", "받은 답이 진짜인지 확인하지 않음", "물음을 늘 같은 포트로 보냄", "서버를 조작하는 문을 바깥에 엶", "통계 화면을 바깥에 엶"
KEY, OLD, FILTER, NAME, NO_NAME, REBIND, PRIVATE, STAR, DOT, TXT = "여러 사람이 읽는 설정에 열쇠를 적음", "옛 방식의 열쇠", "꾸민 답을 거르는 확인을 끔", "서명을 확인하지 않는 이름", "암호화하지만 상대를 확인하지 않음", "바깥 이름이 안쪽 주소를 가리켜도 받음", "바깥에 보이는 도메인에 안쪽 주소가 있음", "적지 않은 이름에도 모두 답함", "끝의 점을 빠뜨림", "누구나 읽는 TXT에 비밀 값을 적음"
PASS = letters(24, 21)
CLIENTS = [("203.0.113.9", False), ("198.51.100.7", False), ("192.168.5.5", False), ("10.0.0.2", True), ("127.0.0.1", True)]
# 네트워크를 끊은 곳에서 켠 BIND 9.18.39의 답. 위의 손님 차례대로 R 대신 찾기, T 존을 통째로 받기, U 존을 고치기
REAL = [
    ('acl a { !localnets; localnets; }; acl b { !198.51.100.0/24; { 198.51.100.0/24; }; 203.0.113.9; 10/8; }; options { }; view one { match-clients { !any; }; zone "shop.example" { type primary; file "z"; }; }; view two { zone "shop.example" { type primary; file "z2"; allow-update { !10/8; { 127.0.0.1; }; 127.0.0.1; }; allow-query { !b; }; }; };', '-T- -T- -T- RT- RT-'),
    ('acl a { 198.51.100.0/24; }; acl b { 192.168.0.0/16; a; 203.0.113.9; }; options { }; view one { match-clients { localhost; !10/8; }; zone "shop.example" { type primary; file "z"; allow-update { 203.0.113.0/24; }; }; }; view two { zone "shop.example" { type primary; file "z2"; allow-transfer { !0.0.0.0/0; 192.168.0.0/16; 192.168.0.0/16; 203.0.113.9; }; }; };', '--- --- --- R-- RT-'),
    ('acl a { 10/8; 192.168.0.0/16; }; acl b { 192.168.0.0/16; }; options { recursion yes; allow-transfer { 127.0.0.1; 192.168.0.0/16; !203.0.113.9; }; }; view one { match-clients { { 127.0.0.1; }; a; }; zone "shop.example" { type primary; file "z"; allow-update { localnets; a; !203.0.113.0/24; b; }; }; }; view two { zone "shop.example" { type primary; file "z2"; }; };', '--- --- -TU R-U RTU'),
    ('acl a { 127.0.0.1; 0.0.0.0/0; }; acl b { !203.0.113.9; a; localhost; }; options { recursion yes; }; view one { match-clients { 192.168.0.0/16; }; recursion no; zone "shop.example" { type primary; file "z"; }; }; view two { allow-transfer { any; 0.0.0.0/0; 203.0.113.9; localnets; }; zone "shop.example" { type primary; file "z2"; allow-query { 198.51.100.0/24; 203.0.113.9; !b; }; }; };', '-T- -T- -T- RT- RT-'),
    ('acl a { none; }; acl b { 127.0.0.1; { a; 10/8; }; }; options { }; view one { zone "shop.example" { type primary; file "z"; allow-transfer { { { 203.0.113.9; }; }; !localhost; { any; !localnets; a; }; }; }; }; view two { match-clients { localnets; !{ 192.168.0.0/16; }; !203.0.113.9; }; zone "shop.example" { type primary; file "z2"; allow-transfer { localhost; 198.51.100.0/24; }; }; };', '-T- -T- -T- RT- R--'),
    ('acl a { { 203.0.113.0/24; 203.0.113.0/24; }; }; acl b { 203.0.113.9; 0.0.0.0/0; }; options { recursion yes; allow-recursion { b; !{ none; !127.0.0.1; none; }; b; }; }; view one { match-clients { localhost; }; recursion no; zone "shop.example" { type primary; file "z"; allow-update { 10/8; localnets; }; }; }; view two { zone "shop.example" { type primary; file "z2"; allow-update { key k; 0.0.0.0/0; }; }; };', 'RTU RTU RTU RTU -TU'),
    ('acl a { localnets; localhost; localnets; !any; }; acl b { any; }; options { }; view one { match-clients { !{ !127.0.0.1; !192.168.0.0/16; !127.0.0.1; key k; }; }; allow-recursion { localhost; { 10/8; any; }; localnets; }; recursion no; zone "shop.example" { type primary; file "z"; }; }; view two { allow-recursion { localhost; }; allow-transfer { key k; b; }; zone "shop.example" { type primary; file "z2"; }; };', '-T- -T- -T- -T- RT-'),
    ('acl a { key k; !198.51.100.0/24; }; acl b { 0.0.0.0/0; !10/8; }; options { }; zone "shop.example" { type primary; file "z"; };', '-T- -T- -T- RT- RT-'),
    ('acl a { !198.51.100.0/24; localhost; !10/8; }; acl b { !a; localnets; }; options { allow-recursion { !key k; }; }; zone "shop.example" { type primary; file "z"; allow-transfer { !none; localnets; 203.0.113.0/24; }; allow-update { 198.51.100.0/24; 198.51.100.0/24; { { 127.0.0.1; }; 127.0.0.1; }; }; };', '-T- -TU -T- -T- -TU'),
    ('acl a { { !{ !none; 10/8; 10/8; }; { 192.168.0.0/16; }; }; { 0.0.0.0/0; }; }; acl b { !localnets; !192.168.0.0/16; 203.0.113.9; }; options { recursion yes; allow-transfer { !b; }; }; zone "shop.example" { type primary; file "z"; allow-update { 198.51.100.0/24; !none; }; };', '--U --U --U R-U R-U'),
    ('acl a { 10/8; 203.0.113.9; }; acl b { any; }; options { allow-query { !none; 127.0.0.1; { 127.0.0.1; 127.0.0.1; }; }; allow-recursion { !198.51.100.0/24; !a; localnets; }; allow-transfer { key k; key k; }; }; zone "shop.example" { type primary; file "z"; allow-transfer { { 127.0.0.1; localhost; !localhost; }; b; }; allow-query { b; 203.0.113.0/24; none; }; };', '-T- -T- -T- -T- RT-'),
    ('acl a { localnets; 127.0.0.1; }; acl b { any; a; }; options { recursion no; allow-query-cache { key k; }; allow-transfer { key k; none; }; }; zone "shop.example" { type primary; file "z"; allow-transfer { localhost; }; allow-update { 0.0.0.0/0; !0.0.0.0/0; !localhost; }; };', '--U --U --U --U -TU'),
    ('acl a { !127.0.0.1; localnets; 203.0.113.0/24; 203.0.113.0/24; }; acl b { !{ localnets; 127.0.0.1; none; 0.0.0.0/0; }; 127.0.0.1; 198.51.100.0/24; none; }; options { recursion no; allow-recursion { !{ none; }; any; }; allow-query-cache { !198.51.100.0/24; b; a; }; }; zone "shop.example" { type primary; file "z"; allow-update { 192.168.0.0/16; b; 198.51.100.0/24; 203.0.113.9; }; };', '-TU -TU -TU -T- -T-'),
    ('acl a { !{ localnets; }; !10/8; { !192.168.0.0/16; }; }; acl b { key k; 203.0.113.9; !10/8; !0.0.0.0/0; }; options { recursion yes; allow-recursion { any; 0.0.0.0/0; !a; }; allow-transfer { 127.0.0.1; 192.168.0.0/16; }; }; zone "shop.example" { type primary; file "z"; allow-update { any; 198.51.100.0/24; }; };', 'R-U R-U RTU R-U RTU'),
    ('acl a { any; !10/8; }; acl b { !a; !any; 192.168.0.0/16; }; options { }; zone "shop.example" { type primary; file "z"; allow-transfer { 203.0.113.0/24; 0.0.0.0/0; { !localhost; }; }; allow-update { localhost; localhost; }; };', '-T- -T- -T- RT- RTU'),
    ('acl a { !192.168.0.0/16; 10/8; none; }; acl b { !{ !a; !10/8; 0.0.0.0/0; }; }; options { allow-recursion { !192.168.0.0/16; 203.0.113.9; }; allow-transfer { 0.0.0.0/0; localnets; }; }; zone "shop.example" { type primary; file "z"; };', 'RT- -T- -T- -T- -T-'),
    ('acl a { 198.51.100.0/24; 203.0.113.0/24; none; 203.0.113.0/24; }; acl b { !localhost; a; a; }; options { allow-recursion { 203.0.113.0/24; 192.168.0.0/16; !127.0.0.1; }; }; zone "shop.example" { type primary; file "z"; allow-transfer { 203.0.113.0/24; 127.0.0.1; }; };', 'RT- --- R-- --- -T-'),
    ('acl a { any; !203.0.113.9; 10/8; }; acl b { 192.168.0.0/16; }; options { allow-recursion { !b; { !localhost; 10/8; }; !0.0.0.0/0; { { 203.0.113.9; 203.0.113.9; }; !a; localnets; !192.168.0.0/16; }; }; allow-transfer { a; 198.51.100.0/24; }; }; zone "shop.example" { type primary; file "z"; allow-query { localhost; }; };', '-T- -T- -T- RT- -T-'),
    ('acl a { 198.51.100.0/24; }; acl b { localhost; 203.0.113.9; }; options { }; zone "shop.example" { type primary; file "z"; allow-transfer { !203.0.113.0/24; { !{ localnets; 203.0.113.0/24; 192.168.0.0/16; }; 0.0.0.0/0; }; }; allow-update { { none; 192.168.0.0/16; 198.51.100.0/24; }; { !none; }; }; };', '--U -TU --U R-U R-U'),
    ('acl a { { 203.0.113.9; }; 192.168.0.0/16; }; acl b { localhost; any; }; options { recursion yes; }; zone "shop.example" { type primary; file "z"; allow-update { !localhost; a; { { !localhost; !127.0.0.1; }; !localhost; any; }; }; };', '-TU -TU -TU RTU RT-'),
    ('acl a { none; localnets; localnets; }; acl b { { !localhost; }; }; options { allow-query { any; !203.0.113.9; { { key k; none; 198.51.100.0/24; localhost; }; 203.0.113.9; 198.51.100.0/24; }; }; }; zone "shop.example" { type primary; file "z"; allow-transfer { localnets; 192.168.0.0/16; 203.0.113.9; 127.0.0.1; }; };', 'RT- R-- RT- RT- RT-'),
    ('acl a { !203.0.113.9; }; acl b { none; !{ !none; 203.0.113.9; }; !203.0.113.0/24; }; options { recursion no; allow-query { 192.168.0.0/16; b; !{ { 127.0.0.1; !203.0.113.9; !203.0.113.9; !a; }; 10/8; !a; }; !127.0.0.1; }; allow-query-cache { b; !198.51.100.0/24; { { !key k; }; }; !203.0.113.9; }; }; zone "shop.example" { type primary; file "z"; allow-update { any; }; };', '-T- -T- -TU -T- -T-'),
    ('acl a { 0.0.0.0/0; !localhost; 0.0.0.0/0; }; acl b { key k; !{ localhost; !localnets; !a; }; }; options { recursion yes; allow-query { { 127.0.0.1; }; 127.0.0.1; !203.0.113.9; }; allow-recursion { 198.51.100.0/24; !{ none; }; !127.0.0.1; }; }; zone "shop.example" { type primary; file "z"; };', '-T- RT- -T- -T- -T-'),
    ('acl a { 192.168.0.0/16; any; 203.0.113.0/24; 10/8; }; acl b { key k; key k; }; options { allow-recursion { 203.0.113.0/24; !any; }; allow-transfer { any; 10/8; }; }; zone "shop.example" { type primary; file "z"; };', 'RT- -T- -T- -T- -T-'),
    ('acl a { !10/8; localnets; 198.51.100.0/24; }; acl b { !203.0.113.0/24; localhost; !any; 198.51.100.0/24; }; options { }; zone "shop.example" { type primary; file "z"; allow-transfer { none; !{ !127.0.0.1; 203.0.113.9; !192.168.0.0/16; any; }; }; };', '--- --- --- R-- R--'),
    ('acl a { !{ localhost; 203.0.113.9; }; any; }; acl b { key k; { 203.0.113.9; a; !a; 203.0.113.0/24; }; none; }; options { allow-query { 192.168.0.0/16; localnets; 0.0.0.0/0; }; }; zone "shop.example" { type primary; file "z"; allow-update { !localnets; !198.51.100.0/24; 192.168.0.0/16; !127.0.0.1; }; };', 'RT- RT- RTU RT- RT-'),
    ('acl a { localhost; 127.0.0.1; 198.51.100.0/24; 192.168.0.0/16; }; acl b { 198.51.100.0/24; 192.168.0.0/16; localnets; 127.0.0.1; }; options { recursion yes; }; zone "shop.example" { type primary; file "z"; };', '-T- -T- -T- RT- RT-'),
    ('acl a { 203.0.113.0/24; 203.0.113.0/24; }; acl b { 203.0.113.0/24; key k; }; options { recursion yes; }; zone "shop.example" { type primary; file "z"; allow-update { localhost; }; };', '-T- -T- -T- RT- RTU'),
    ('acl a { 192.168.0.0/16; { { !198.51.100.0/24; any; !localnets; localhost; }; }; { 0.0.0.0/0; 203.0.113.9; }; }; acl b { { 127.0.0.1; 198.51.100.0/24; 198.51.100.0/24; }; !{ localnets; a; localnets; localhost; }; localhost; }; options { }; zone "shop.example" { type primary; file "z"; };', '-T- -T- -T- RT- RT-'),
]


def titles(text):
    return {f.title: f.severity for f in look_nameserver(text).findings}


@pytest.mark.parametrize("text, expected", REAL)
def test_agrees_with_the_real_server(text, expected):
    look = Look()
    look.look_bind(parts_of(text))
    assert " ".join("".join(k if v else "-" for k, v in zip("RTU", look.answers(a, near))) for a, near in CLIENTS) == expected


def zone(inner="", kind="primary", name="shop.example"):
    return f'zone "{name}" {{ type {kind}; file "db.shop"; {inner} }};\n'


@pytest.mark.parametrize("text, expected", [
    ("options { recursion yes; };", {}), ("options { allow-recursion { any; }; };", {OPEN: "높음"}), ("options { allow-query { any; }; };", {OPEN: "높음"}), ("options { allow-query-cache { any; }; };", {OPEN: "높음"}), ("options { allow-query { any; }; recursion no; };", {}), ("options { allow-query { any; }; allow-recursion { 10/8; }; };", {}),
    ("options { allow-recursion { ::/0; }; };", {OPEN: "높음"}), ("options { allow-recursion { all; }; };\nacl all { 0.0.0.0/1; 128.0.0.0/1; };", {OPEN: "높음"}), ("options { allow-recursion { any; }; listen-on { 127.0.0.1; }; };", {}), ("options { allow-recursion { any; }; allow-query-cache { 10/8; }; };", {}), ("options { allow-recursion { key a; }; };", {}), ("options { allow-recursion { 23.0.0.0/8; }; };", {BROAD: "중간"}), ("options { allow-recursion { 23.1.2.0/24; }; };", {}),
    ("options { recursion no; };\nview in { match-clients { 10/8; }; recursion yes; };\nview out { recursion no; };", {}), ("options { };\nview in { match-clients { 10/8; }; };\nview out { allow-recursion { any; }; };", {OPEN: "높음"}), ("options { allow-recursion { a; }; };\nacl a { b; };\nacl b { a; };", {}),
    (zone("allow-transfer { any; };"), {MOVE: "중간"}), (zone("allow-transfer { none; };"), {}), (zone("allow-transfer { key a; };"), {}), (zone(), {UNSET: "낮음"}), ("options { allow-transfer { 10.0.0.2; }; };\n" + zone(), {}), (zone("allow-transfer { any; };", "secondary"), {MOVE: "중간"}), (zone(name="localhost"), {}), (zone(kind="forward"), {}),
    (zone("allow-transfer { none; }; allow-update { any; };"), {EDIT: "높음"}), (zone("allow-transfer { none; }; allow-update { 10/8; };"), {BY_IP: "중간"}), (zone("allow-transfer { none; }; allow-update { key a; 127.0.0.1; };"), {}), (zone("allow-transfer { none; }; update-policy { grant a subdomain b. A; };"), {}),
    ("options { allow-recursion { 10/8; !10.0.5.0/24; }; };", {DEAD: "중간"}), ("options { allow-recursion { !10.0.5.0/24; 10/8; }; };", {}), ("options { dnssec-validation no; };", {NO_CHECK: "중간"}), ("options { dnssec-validation yes; };", {NO_CHECK: "중간"}), ("options { dnssec-validation auto; };", {}), ("options { dnssec-validation no; recursion no; };", {}), ('options { dnssec-validation yes; };\ntrust-anchors { "." initial-key 257 3 8 "AwEA"; };', {}),
    ("options { recursion yes; query-source address * port 5353; };", {PORT: "높음"}), ("options { recursion yes; query-source address * port *; };", {}), ("controls { inet * port 953 allow { any; } keys { k; }; };", {DOOR: "중간"}), ("controls { inet 127.0.0.1 allow { any; }; };", {}), ("controls { inet * allow { 10/8; } keys { k; }; };", {}), ("statistics-channels { inet * port 8053; };", {STATS: "중간"}),
    (f'key k {{ algorithm hmac-sha256; secret "{PASS}"; }};', {KEY: "낮음"}), (f'==> /etc/bind/keys.conf <==\nkey k {{ algorithm hmac-sha256; secret "{PASS}"; }};', {}), ('key k { algorithm hmac-sha256; secret "????????????"; };', {}), ('key k { algorithm hmac-md5; secret "????????????"; };', {OLD: "낮음"}),
    ("/* options { allow-recursion { any; }; }; */\noptions { recursion yes; # allow-recursion { any; };\n};", {}),
])
def test_bind(text, expected):
    assert titles(text + "\n") == expected


@pytest.mark.parametrize("text, expected", [
    ("access-control: 10.0.0.0/8 allow", {}), ("access-control: 0.0.0.0/0 allow", {OPEN: "높음"}), ("access-control: ::/0 allow_snoop", {OPEN: "높음"}), ("access-control: 0.0.0.0/0 refuse", {}), ("access-control: 0.0.0.0/0 allow\naccess-control: 0.0.0.0/0 refuse", {}), ("access-control: 23.0.0.0/8 allow", {BROAD: "중간"}), ("val-permissive-mode: yes", {NO_CHECK: "중간"}), ('module-config: "iterator"', {NO_CHECK: "중간"}), ('module-config: "validator iterator" # 처음 값', {}),
    ("harden-glue: no", {FILTER: "중간"}), ('domain-insecure: "a.example"', {NAME: "낮음"}), ("control-enable: yes\ncontrol-interface: 0.0.0.0\ncontrol-use-cert: no", {DOOR: "높음"}), ("control-enable: yes\ncontrol-interface: 10.0.0.1", {DOOR: "낮음"}), ("control-enable: yes\ncontrol-interface: /run/a.ctl", {}), ("control-enable: no\ncontrol-interface: 0.0.0.0", {}),
    ("forward-tls-upstream: yes\nforward-addr: 9.9.9.9@853", {NO_NAME: "중간"}), ("forward-tls-upstream: yes\nforward-addr: 9.9.9.9@853#dns.quad9.net", {}), ("forward-addr: 9.9.9.9", {}),
])
def test_unbound(text, expected):
    assert titles("server:\ninterface: 0.0.0.0\nprivate-address: 10.0.0.0/8\n" + text + "\n") == expected


def test_unbound_only_for_itself():
    assert titles("server:\ninterface: 127.0.0.1\naccess-control: 0.0.0.0/0 allow\n") == {} and titles("server:\ninterface: 10.0.0.1\naccess-control: 10.0.0.0/8 allow\n") == {REBIND: "낮음"}
    look = Look()
    look.look_unbound(parts_of("server:\naccess-control: 0.0.0.0/0 refuse\naccess-control: 192.0.0.0/8 allow\naccess-control: 192.168.0.0/16 deny\n"))
    assert [look.unbound_allows(ipaddress.ip_address(a)) for a in ("192.0.2.1", "192.168.5.5", "8.8.8.8", "127.0.0.1")] == [True, False, False, True]  # unbound 1.19의 답과 같다


ZONE = "$ORIGIN shop.example.\n@ 60 IN SOA ns.shop.example. a.shop.example. (\n 1 ; 번호\n 60 60 60 60 )\n IN NS ns.shop.example.\n"


@pytest.mark.parametrize("row, expected", [
    ("www IN A 203.0.113.8", {}), ("db A 10.0.0.3", {PRIVATE: "낮음"}), ("local A 127.0.0.1", {}), ("* 60 IN A 203.0.113.8", {STAR: "낮음"}), ("* IN MX 10 a.shop.example.", {}), ("*.dev IN CNAME www", {STAR: "낮음"}), ("@ IN MX 10 mail.shop.example", {DOT: "중간"}), ("a CNAME cdn.far.com", {DOT: "중간"}), ("a CNAME www", {}), ("a CNAME b.dev-1", {}), ("; * IN A 10.0.0.1", {}),
    (f'a TXT "db_password={PASS}"', {TXT: "높음"}), ('a TXT "v=DKIM1; k=rsa; p=' + PASS * 9 + '"', {}), ('a TXT "google-site-verification=' + PASS + '"', {}), ('a TXT "' + made_github(8) + '"', {TXT: "높음"}), ("$ORIGIN office.local.\ndb A 10.0.0.3", {}),
])
def test_zone(row, expected):
    assert titles(ZONE + row + "\n") == expected


def test_zone_knows_the_config():
    text = '==> named.conf <==\nview in { match-clients { 10/8; }; %s };\n==> /etc/bind/db.shop <==\n@ IN SOA a b 1 1 1 1 1\n@ NS ns\ndb A 10.0.0.3\nm MX 10 mail.shop.example\n' % zone("allow-transfer { none; };")
    found = look_nameserver(text)
    assert [f.title for f in found.findings] == [DOT] and "mail.shop.example.shop.example" in found.findings[0].proof[0]
    rows = list(records(ZONE + "a 1h IN A 192.0.2.1\n  IN TXT \"x ; y\" z ; 설명\nb.other. A 192.0.2.2\n"))
    assert [(r[1], r[2]) for r in rows[-3:]] == [("a.shop.example", "A"), ("a.shop.example", "TXT"), ("b.other", "A")] and rows[-2][3] == ["x ; y", "z"] and rows[0][0] == 2


def test_small_parts():
    assert str(network("10/8")) == "10.0.0.0/8" and str(network("192.168/16")) == "192.168.0.0/16" and network("office") is None
    assert kind_of(GOOD_BIND) == "bind" and kind_of(GOOD_UNBOUND) == "unbound" and kind_of(ZONE) == "zone" and not titles(GOOD_BIND) and not titles(GOOD_UNBOUND)
    assert look_nameserver(sample_nameserver()).rows == [("서버", "아무나", "", ""), ("zone shop.example", "", "아무나", "안쪽 네트워크")]
    assert [f.proof[0].split("번째")[0] for f in look_nameserver(sample_nameserver()).findings[:3]] == ["6", "13", "14"]


def test_typed_commands_in_python():
    def keys(line, guard=""):
        return {i.key for i in check_code(f"import re, subprocess\nfrom flask import request\ndef a():\n    p = request.form['p']\n{guard}    subprocess.run({line}, text=True)\n", lang="python").issues}
    assert keys('["nsupdate"], input=f"update add {p}\\nsend\\n"') == {"typedcmd"} and keys('["/usr/sbin/chpasswd"], input="kim:" + p') == {"typedcmd"}
    assert not keys('["wc", "-l"], input=p') and not keys('["bc"], input=str(int(p))') and not keys('["bc"], input=p', "    if not re.fullmatch(r'[0-9]+', p):\n        return ''\n")


def test_java_arguments_are_not_a_shell():
    def keys(args):
        return {i.key for i in check_code("public class A extends HttpServlet {\n void a(HttpServletRequest req) {\n  String n = req.getParameter(\"n\");\n  new ProcessBuilder(" + args + ").start();\n }\n}\n", lang="java").issues}
    assert not keys('"dig", n') and not keys('List.of("dig", n)')
    assert all(keys(a) == {"cmdi"} for a in ('n, "x"', '"sh", "-c", "dig " + n', '"dig " + n', 'List.of("sh", "-c", n)', 'n.split(" ")'))


def test_secrets_are_never_shown(client):  # noqa: F811
    page = send(client, "/tools/nameserver", text=f'key k {{ algorithm hmac-md5; secret "{PASS}"; }};\noptions {{ allow-recursion {{ any; }}; }};\n==> db.a <==\n{ZONE}a TXT "password={PASS}"\n').get_data(as_text=True)
    assert KEY in page and TXT in page and OPEN in page and PASS not in page


def test_routes(client):  # noqa: F811
    for text in (sample_nameserver(), GOOD_BIND, GOOD_UNBOUND, ZONE):
        assert is_nameserver(text) and tool_for_text(text) == "nameserver_tool"
    assert tool_for_file("named.conf", GOOD_BIND.encode()) == tool_for_file("db.shop.example", ZONE.encode()) == tool_for_file("unbound.conf", GOOD_UNBOUND.encode()) == "nameserver_tool"
    assert not any(is_nameserver(t) for t in ("server {\n listen 80;\n}\n", "version: 3\nservices:\n  a:\n    image: b\n", "options: a\n", ";; ANSWER SECTION:\nshop.example. 60 IN SOA a. b. 1 1 1 1 1\nshop.example. 60 IN NS a.\n", "zone = {}\n", "key: value\n"))
    page = send(client, "/tools/nameserver", sample="1").get_data(as_text=True)
    assert all(t in page for t in (OPEN, MOVE, BY_IP, DEAD, NO_CHECK, STATS, DOT))
    assert "찾지 못했습니다" in send(client, "/tools/nameserver", text="안녕").get_data(as_text=True)


def test_rules_do_not_explode():
    for rule in vars(nameserver_tool).values():
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern


@pytest.mark.parametrize("text", [
    "options { " * 20_000, "options { recursion yes; };\n" + "/* " * 100_000, "options { recursion yes; allow-recursion { " + "10.0.0.1; " * 30_000 + "}; };", "options { recursion yes; allow-recursion { " + "{ " * 9000 + "any; " + "}; " * 9000 + "}; };",
    "".join(f"acl a{i} {{ a{i + 1}; a{i + 1}; !a{i + 1}; }};\n" for i in range(2000)) + "options { allow-recursion { a0; }; };\n", "options { recursion yes; };\n" + zone("allow-transfer { any; };") * 3000, "".join(f"view v{i} {{ {zone()} }};\n" for i in range(3000)), "server:\n" + "access-control: 23.0.0.0/8 allow\n" * 12_000,
    ZONE + "a IN CNAME b.example.com\n" * 15_000, ZONE + "a IN TXT (\n" + '"x" ' * 90_000, ZONE + 'a TXT "' + "password=" * 30_000, "a" * 400_000, "options { recursion yes; x " + "/" * 300_000, '"' * 300_000, ZONE + "$ORIGIN a\n" * 30_000,
])
def test_large_input_is_fast(text):
    start = time.time()
    is_nameserver(text)
    try:
        look_nameserver(text)
    except ValueError:
        pass
    assert time.time() - start < 6
