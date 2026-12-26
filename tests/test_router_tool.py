"""공유기와 와이파이 설정 살펴보기."""

import re
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import router_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.key_tool import letters
from lab.regex_check import LOOKS, judge
from lab.router_tool import GOOD, is_router, look_router, sample_router

OPEN, WEP, OLD, WEAK, UNSAID, UNUSED, WPS = "암호 없는 와이파이", "몇 분이면 풀리는 와이파이(WEP)", "옛 암호화 방식(WPA1, TKIP)을 받음", "짐작하기 쉬운 와이파이 암호", "적지 않아서 옛 방식이 됨", "암호를 적었지만 쓰지 않음", "간편 연결(WPS)을 켜 둠"
AUTO, HIDE, GUEST, PANEL, EACH, BARE, INSIDE = "암호 없는 와이파이에 저절로 붙음", "숨긴 와이파이를 찾아다님", "손님용 와이파이가 안쪽에 닿음", "손님이 공유기의 관리 화면에 닿음", "손님끼리 서로 닿음", "바깥에서 공유기에 그대로 닿음", "바깥에서 안쪽 네트워크로 들어옴"
DOOR, DMZ, BROAD, GRAVE, SOME, UPNP, SSH, REBIND, PLAIN = "공유기의 문을 바깥에 엶", "한 기기를 통째로 바깥에 내놓음", "포트를 넓게 넘김", "안쪽 기기의 위험한 문을 바깥에 엶", "안쪽 기기를 바깥에 엶", "안쪽 프로그램이 저절로 문을 엶(UPnP)", "공유기에 비밀번호로 SSH 로그인", "바깥 사이트가 관리 화면을 건드림", "관리 비밀번호를 암호화하지 않고 보냄"
KEY = letters(20, 64)
ZONES = """
config zone
	option name		lan
	list   network		'lan'
	option input		ACCEPT
config zone
	option name		wan
	list   network		'wan'
	list   network		'wan6'
	option input		REJECT
	option forward		REJECT
	option masq		1
config forwarding
	option src		lan
	option dest		wan
"""


def titles(text):
    return {f.title: f.severity for f in look_router(text).findings}


def air(encryption, key=KEY, more="", ssid="home", network="lan"):
    return f"config wifi-iface\n  option network '{network}'\n  option mode 'ap'\n  option ssid '{ssid}'\n  option encryption '{encryption}'\n  option key '{key}'\n{more}"


def rule(**options):
    return ZONES + "config rule\n" + "".join(f"  option {k} '{v}'\n" for k, v in options.items())


def turn(**options):
    return ZONES + "config redirect\n" + "".join(f"  option {k} '{v}'\n" for k, v in options.items())


@pytest.mark.parametrize("text, expected", [
    (air("psk2"), {}), (air("psk2+ccmp"), {}), (air("sae"), {}), (air("sae-mixed"), {}), (air("owe", ""), {}), (air("wpa2", ""), {}), (air("wpa3-mixed", ""), {}), (air("none"), {OPEN: "중간"}), (air("wep-open", "1"), {WEP: "높음"}), (air("psk"), {OLD: "중간"}), (air("psk-mixed"), {OLD: "중간"}), (air("psk2+tkip+ccmp"), {OLD: "중간"}), (air("wpa", ""), {OLD: "중간"}),
    (air("psk2", "12345678"), {WEAK: "높음"}), (air("psk2", "01012345678"), {WEAK: "높음"}), (air("psk2", "home-net1", ssid="home-net"), {WEAK: "높음"}), (air("psk2", "2849105736"), {WEAK: "높음"}), (air("psk2", "kq7vbn2x"), {WEAK: "중간"}), (air("sae", "12345678"), {WEAK: "낮음"}), (air("psk2", "********"), {}), (air("psk2", "a1" * 32), {}),
    (air("none", more="  option disabled '1'\n"), {}), (air("none").replace("'ap'", "'sta'"), {}), (air("psk2", more="  option wps_pushbutton '1'\n"), {WPS: "낮음"}), (air("psk2", more="  option wps_label '1'\n"), {WPS: "높음"}),
    (air("psk2", ssid="our-guest"), {GUEST: "중간"}), (air("psk2", ssid="손님용", more="  option isolate '1'\n"), {GUEST: "중간"}), (air("psk2", network="guest"), {EACH: "낮음"}), (air("psk2", network="guest", more="  option isolate 1\n") + ZONES + "config zone\n option name guest\n list network guest\n option input ACCEPT\n", {PANEL: "중간"}),
    (air("psk2", network="guest", more="  option isolate 1\n") + ZONES + "config forwarding\n option src guest\n option dest wan\n", {}), (air("psk2", network="guest", more="  option isolate 1\n") + ZONES + "config forwarding\n option src guest\n option dest lan\n", {GUEST: "중간"}),
    (ZONES, {}), (ZONES.replace("REJECT", "ACCEPT", 1), {BARE: "높음"}), (ZONES.replace("forward		REJECT", "forward ACCEPT"), {INSIDE: "높음"}), (ZONES + "config forwarding\n option src wan\n option dest lan\n", {INSIDE: "높음"}), (ZONES + "config forwarding\n option src wan\n option dest lan\n option enabled 0\n", {}),
    (rule(src="wan", proto="tcp", dest_port="22", target="ACCEPT"), {DOOR: "높음"}), (rule(src="wan", proto="tcp", dest_port="22", target="ACCEPT", enabled="0"), {}), (rule(src="wan", proto="tcp", dest_port="22", target="ACCEPT", src_ip="203.0.113.7"), {}), (rule(src="wan", proto="tcp", dest_port="22", target="ACCEPT", src_ip="0.0.0.0/0"), {DOOR: "높음"}), (rule(src="wan", proto="tcp", dest_port="22", target="DROP"), {}),
    (rule(src="wan", proto="udp", dest_port="51820", target="ACCEPT"), {}), (rule(src="wan", proto="tcp udp", dest_port="50-60", target="ACCEPT"), {DOOR: "높음"}), (rule(src="wan", proto="icmp", target="ACCEPT"), {}), (rule(src="wan", target="ACCEPT"), {BARE: "높음"}), (rule(src="wan", dest="lan", target="ACCEPT"), {INSIDE: "높음"}), (rule(src="wan", dest="lan", proto="esp", target="ACCEPT"), {}), (rule(src="lan", target="ACCEPT", dest_port="22"), {}),
    (turn(src="wan", src_dport="50554", dest_ip="192.168.1.4", dest_port="554"), {GRAVE: "높음"}), (turn(src="wan", src_dport="443", dest_ip="192.168.1.4"), {SOME: "낮음"}), (turn(src="wan", dest_ip="192.168.1.4"), {DMZ: "높음"}), (turn(src="wan", src_dport="10000-20000", dest_ip="192.168.1.4"), {BROAD: "중간"}), (turn(src="wan", src_dport="27015", dest_ip="192.168.1.4"), {}), (turn(src="lan", src_dport="53", target="DNAT"), {}),
    ("config upnpd config\n option enabled 1\n option secure_mode 1\n", {UPNP: "낮음"}), ("config upnpd config\n option enabled 1\n option secure_mode 0\n", {UPNP: "중간"}), ("config upnpd config\n option enabled 0\n", {}),
    ("config dropbear main\n option Port 22\n", {SSH: "낮음"}), ("config dropbear\n option PasswordAuth 'off'\n", {}), ("config dropbear\n option enable '0'\n", {}), ("config uhttpd main\n list listen_http 0.0.0.0:80\n option redirect_https 0\n option rfc1918_filter 0\n", {REBIND: "중간", PLAIN: "낮음"}), ("config uhttpd main\n list listen_http 0.0.0.0:80\n option redirect_https 1\n option rfc1918_filter 1\n", {}),
])
def test_openwrt(text, expected):
    assert titles(text) == expected


# 진짜 hostapd 2.10에 넣고 `hostapd_cli get_config`로 받은 답: 암호를 묻는지, WPA1을 받는지, TKIP를 쓰는지
REAL = [
    ('wpa=2', 'yny'), ('wpa=2 rsn_pairwise=CCMP', 'ynn'), ('wpa=1', 'yyy'), ('wpa=3 wpa_pairwise=CCMP', 'yyn'), ('wpa=3 wpa_pairwise=TKIP rsn_pairwise=CCMP', 'yyy'), ('wpa=2 wpa_pairwise=CCMP', 'ynn'), ('wpa=2 wpa_pairwise=TKIP CCMP', 'yny'), ('wpa=2 wpa_key_mgmt=SAE rsn_pairwise=CCMP ieee80211w=2', 'ynn'), ('wep_default_key=0 wep_key0="12345"', 'nnn'), ('rsn_pairwise=CCMP', 'nnn'), ('wpa=0 rsn_pairwise=CCMP', 'nnn'), ('wpa=2 rsn_pairwise=CCMP wpa=1', 'yyy'), ('wpa=2 rsn_pairwise=CCMP wpa_key_mgmt=OWE', 'ynn'), ('wpa=2 wpa_key_mgmt=OWE wpa_pairwise=CCMP rsn_pairwise=TKIP', 'yny'), ('wpa=2 wpa_key_mgmt=OWE', 'yny'), ('wpa=2 wpa_key_mgmt=OWE wpa_pairwise=CCMP TKIP rsn_pairwise=GCMP', 'ynn'), ('wpa=0 wpa_key_mgmt=WPA-PSK wpa_pairwise=CCMP rsn_pairwise=GCMP', 'nnn'), ('wpa_pairwise=CCMP', 'nnn'), ('wpa_key_mgmt=SAE wpa_pairwise=CCMP TKIP rsn_pairwise=GCMP', 'nnn'), ('wpa_pairwise=CCMP rsn_pairwise=GCMP', 'nnn'), ('wpa=2 wpa_key_mgmt=OWE wpa_pairwise=TKIP rsn_pairwise=GCMP', 'ynn'), ('wpa=0 wpa_key_mgmt=SAE rsn_pairwise=TKIP', 'nnn'), ('wpa=2 wpa_key_mgmt=SAE wpa_pairwise=TKIP rsn_pairwise=CCMP', 'ynn'), ('wpa_key_mgmt=SAE wpa_pairwise=TKIP rsn_pairwise=TKIP', 'nnn'), ('wpa=2 wpa_key_mgmt=OWE rsn_pairwise=TKIP', 'yny'), ('wpa=2 wpa_key_mgmt=SAE wpa_pairwise=TKIP', 'yny'), ('wpa=2 wpa_key_mgmt=SAE rsn_pairwise=GCMP', 'ynn'), ('wpa=2 rsn_pairwise=TKIP', 'yny'), ('wpa=1 wpa_key_mgmt=WPA-PSK wpa_pairwise=TKIP rsn_pairwise=TKIP', 'yyy'), ('wpa=2 wpa_key_mgmt=WPA-PSK wpa_pairwise=TKIP rsn_pairwise=CCMP', 'ynn'), ('wpa=1 wpa_key_mgmt=WPA-PSK wpa_pairwise=CCMP TKIP rsn_pairwise=TKIP', 'yyy'), ('wpa_pairwise=CCMP rsn_pairwise=TKIP', 'nnn'), ('wpa=0 wpa_key_mgmt=SAE wpa_pairwise=TKIP', 'nnn'), ('wpa=2 wpa_key_mgmt=SAE wpa_pairwise=CCMP TKIP rsn_pairwise=TKIP', 'yny'),
]


@pytest.mark.parametrize("lines, answer", REAL)
def test_same_as_real_hostapd(lines, answer):
    seen = []
    look = router_tool.Look()
    look.look_wifi = seen.append
    look.look_air("ssid=home\nwpa_passphrase=" + KEY + "\n" + re.sub(r" (?=\w+=)", "\n", lines))
    wifi = seen[0]
    assert "".join("ny"[x] for x in (wifi.kind not in ("open", "wep"), wifi.old, wifi.tkip)) == answer


def test_hostapd():
    base = f"interface=wlan0\nssid=home\nwpa_passphrase={KEY}\n"
    assert titles(base + "wpa=2\nrsn_pairwise=CCMP\n") == {} and titles(base) == {OPEN: "중간", UNUSED: "높음"} and titles(base + "wpa=2\n") == {OLD: "중간", UNSAID: "중간"}
    assert titles(base + "wpa=2\nrsn_pairwise=CCMP\nwps_state=2\nap_pin=48631204\n") == {WPS: "높음"} and titles(base + "wpa=2\nrsn_pairwise=CCMP\nwps_state=2\n") == {WPS: "낮음"} and titles("ssid=old\nwep_default_key=0\nwep_key0=1234567890\nchannel=1\n") == {WEP: "높음"}
    two = look_router(base + "wpa=2\nrsn_pairwise=CCMP\nbss=wlan0_1\nssid=second\n")
    assert [r[:2] for r in two.rows] == [("home", "WPA2"), ("second", "암호 없음")]


PROFILE = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>{name}</name>
	<SSIDConfig><SSID><name>{name}</name></SSID><nonBroadcast>{hidden}</nonBroadcast></SSIDConfig>
	<connectionType>ESS</connectionType>
	<connectionMode>{mode}</connectionMode>
	<MSM><security>
		<authEncryption>
			<authentication>{way}</authentication>
			<encryption>{code}</encryption>
			<useOneX>false</useOneX>
		</authEncryption>
		<sharedKey><keyType>passPhrase</keyType><protected>{closed}</protected><keyMaterial>{key}</keyMaterial></sharedKey>
	</security></MSM>
</WLANProfile>
"""


@pytest.mark.parametrize("way, code, more, expected", [
    ("WPA2PSK", "AES", {}, {}), ("WPA3SAE", "AES", {}, {}), ("WPAPSK", "TKIP", {}, {OLD: "중간"}), ("open", "none", {}, {OPEN: "중간", AUTO: "높음"}), ("open", "none", {"mode": "manual"}, {OPEN: "중간"}), ("open", "WEP", {}, {WEP: "높음"}), ("OWE", "AES", {}, {}),
    ("WPA2PSK", "AES", {"hidden": "true"}, {HIDE: "낮음"}), ("WPA2PSK", "AES", {"closed": "false", "key": "12345678"}, {WEAK: "높음"}), ("WPA2PSK", "AES", {"closed": "true", "key": "12345678"}, {}),
])
def test_windows(way, code, more, expected):
    text = PROFILE.format(**{"name": "cafe", "hidden": "false", "mode": "auto", "closed": "true", "key": "01000000D0", "way": way, "code": code} | more)
    assert titles(text) == expected and tool_for_text(text) == "router_tool"


def test_both_openwrt_shapes_say_the_same():
    show = "wireless.a=wifi-iface\nwireless.a.network='lan'\nwireless.a.ssid='home'\nwireless.a.encryption='none'\nfirewall.@zone[0]=zone\nfirewall.@zone[0].name='wan'\nfirewall.@zone[0].network='wan' 'wan6'\nfirewall.@zone[0].input='ACCEPT'\n"
    assert titles(show) == {OPEN: "중간", BARE: "높음"} and router_tool.parts_of(show)[1].all("network") == ["wan", "wan6"]
    assert [f.proof[0].split("번째")[0] for f in look_router(show).findings] == ["8", "4"]
    commented = "config zone\n option name 'wan'  # 바깥\n option input REJECT # 막음\n#config zone\n# option input ACCEPT\n"
    assert titles(commented) == {} and titles(GOOD) == {}


def test_secrets_are_never_shown(client):  # noqa: F811
    for text in (air("none", KEY), air("psk2", "1234" + "5678"), f"ssid=a\nwpa_passphrase={KEY}\nap_pin=48631204\nwps_state=2\n", PROFILE.format(name="a", hidden="false", mode="auto", closed="false", key="2849105736", way="WPA2PSK", code="AES")):
        page = send(client, "/tools/router", **{"text": text}).get_data(as_text=True)
        body = page.split("</textarea>", 1)[1]
        assert "찾은 것" in body and not any(s in body for s in (KEY, "12345678", "48631204", "2849105736"))


def test_page(client):  # noqa: F811
    assert "WPS" in client.get("/tools/router").get_data(as_text=True)
    assert GRAVE in send(client, "/tools/router", **{"sample": "1"}).get_data(as_text=True) and "찾지 못했습니다" in send(client, "/tools/router", **{"text": "안녕"}).get_data(as_text=True)
    assert tool_for_text(sample_router()) == "router_tool" == tool_for_file("backup.txt", sample_router().encode())


@pytest.mark.parametrize("text", ["", "안녕하세요", "name=kim\nssid 이야기", "[Interface]\nPrivateKey = x\n", "server {\n listen 80;\n}\n", "config = load()\n", "interface=eth0\ndhcp-range=10.0.0.2,10.0.0.9\n"])
def test_other_text_is_not_router(text):
    assert not is_router(text)


def test_nothing_explodes():
    for name, rule_ in vars(router_tool).items():
        if isinstance(rule_, re.Pattern):
            risk = judge(rule_.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, name
    start = time.time()
    for text in (air("none") * 3000, ZONES * 1500, "ssid=a\nwpa=2\n" + "bss=x\nssid=b\n" * 9000, "<WLANProfile <authentication>" * 9000, "config zone " + "' " * 99999, "firewall.a.b=" + "'a' " * 60000, rule(src="wan", target="ACCEPT", dest_port="1-65535 " * 20000)):
        look_router(text) if is_router(text) else None
    assert time.time() - start < 8
