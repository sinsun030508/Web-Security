"""dnsmasq.conf 읽기와, 어떤 이름으로 불러도 답하게 푼 서버를 찾는 검사."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.case_study102 import CONF
from lab.code_base import HELP
from lab.code_check import check_code
from lab.dnsmasq_rules import GOOD, Conf, is_dnsmasq
from lab.nameserver_tool import look_nameserver

DOORS = [("br-lan", "192.168.0.1"), ("ppp0", "23.77.5.1")]


# 진짜 dnsmasq 2.91의 답: 안쪽에서, 바로 바깥에서, 먼 바깥에서
@pytest.mark.parametrize("rows, seen", [
    ("no-hosts", "111"), ("local-service", "110"), ("local-service=host", "000"), ("interface=br-lan", "100"), ("interface=ppp0", "011"), ("interface=br-*", "100"), ("interface=*", "111"), ("except-interface=ppp0", "100"),
    ("listen-address=192.168.0.1", "100"), ("listen-address=23.77.5.1", "011"), ("listen-address=192.168.0.1,23.77.5.1", "111"), ("listen-address=127.0.0.1", "000"), ("interface=lo", "000"),
    ("interface=br-lan\nexcept-interface=br-lan", "000"), ("listen-address=192.168.0.1\nexcept-interface=br-lan", "100"), ("interface=br-lan,ppp0\nexcept-interface=ppp0\nlisten-address=23.77.5.1", "111"), ("interface=br-lan\nport=0", "000"), ("interface=br-lan\nlocal-service", "100"),
])
def test_doors_like_the_real_one(rows, seen):
    lan, out = Conf([(rows, 1)]).answers(DOORS)
    assert "".join("1" if v else "0" for v in (lan[0], *out)) == seen


OUTER, ALL, REBIND, LEAK = "바깥으로 난 문에서도 이름을 찾아 줌", "모든 문에서 이름을 찾아 줌", "바깥 이름이 안쪽 주소를 가리켜도 받음", "집 안의 이름을 바깥에 물어봄"
TFTP, SCRIPT, ROOT, WPAD, UNSIGNED = "TFTP로 서버의 파일을 모두 읽을 수 있음", "다른 계정이 고칠 수 있는 자리의 스크립트를 root로 실행", "root로 계속 실행", "wpad라는 이름을 아무 기계나 가질 수 있음", "서명이 사라진 답을 그대로 믿음"
CLEAN = "interface=br-lan\ndomain-needed\nbogus-priv\nstop-dns-rebind\n"


def titles(text):
    return {f.title: f.severity for f in look_nameserver(text).findings}


@pytest.mark.parametrize("rows, expected", [
    ("", {}), ("interface=ppp0", {OUTER: "높음"}), ("interface=ppp0\nexcept-interface=ppp0", {}), ("listen-address=23.77.5.1", {OUTER: "높음"}), ("listen-address=192.168.0.1", {}), ("interface=wan\nport=0", {}),
    ("enable-tftp", {TFTP: "높음"}), ("enable-tftp\ntftp-root=/", {TFTP: "높음"}), ("enable-tftp\ntftp-root=/srv/tftp", {}), ("tftp-root=/srv/tftp", {}),
    ("dhcp-script=/tmp/a.sh", {SCRIPT: "중간"}), ("dhcp-script=/tmp/a.sh\ndhcp-scriptuser=nobody", {}), ("dhcp-script=/usr/local/sbin/a", {}), ("user=root", {ROOT: "중간"}), ("user=dnsmasq", {}),
    ("dhcp-range=192.168.0.10,192.168.0.99,12h", {WPAD: "낮음"}), ("dhcp-range=192.168.0.0,static", {}), ("dhcp-range=192.168.0.10,192.168.0.99\ndhcp-name-match=set:x,wpad\ndhcp-ignore-names=tag:x", {}),
    ("dnssec\ndnssec-check-unsigned=no", {UNSIGNED: "중간"}), ("# enable-tftp\n#user=root", {}),
])
def test_findings(rows, expected):
    assert titles(CLEAN + rows + "\n") == expected


def test_missing_rows():
    assert titles("no-hosts\ncache-size=10\n") == {ALL: "중간", REBIND: "낮음", LEAK: "낮음"}
    assert titles("local-service\ncache-size=10\n") == {REBIND: "낮음", LEAK: "낮음"}
    assert titles("listen-address=127.0.0.1\ncache-size=10\n") == {}
    assert titles("interface=br-lan\nno-resolv\ndomain-needed\nserver=/in.example/10.0.0.1\n") == {}  # 바깥에 물어볼 곳이 없다
    assert titles(GOOD) == {}
    assert titles(CONF) == {TFTP: "높음"}


def test_reading_the_shape():
    assert is_dnsmasq(GOOD) and is_dnsmasq("no-resolv\nserver=1.1.1.1") and not is_dnsmasq("interface=wlan0\nssid=home\nwpa=2\nwpa_passphrase=x") and not is_dnsmasq("user=a\nport=1\ndomain=x") and not is_dnsmasq("")
    assert tool_for_text(GOOD) == "nameserver_tool" and tool_for_file("dnsmasq.conf", GOOD.encode()) == "nameserver_tool"
    both = "==> /etc/dnsmasq.conf <==\n" + CONF + "\n==> /etc/bind/named.conf <==\noptions { allow-recursion { any; }; };\n"
    assert set(titles(both)) == {TFTP, "아무나 이 서버로 이름을 찾음(오픈 리졸버)"}
    assert any("conf-dir" in n for n in look_nameserver(CLEAN + "conf-dir=/etc/dnsmasq.d").notes)


def lines(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "anyhost"]


@pytest.mark.parametrize("lang, code, line", [
    ("js", "export default {\n  server: { allowedHosts: true },\n};", 2), ("js", "module.exports = {\n  devServer: { allowedHosts: 'all' },\n};", 2), ("js", "module.exports = {\n  devServer: { disableHostCheck: true },\n};", 2), ("js", "new StreamableHTTPServerTransport({\n  enableDnsRebindingProtection: false,\n});", 2),
    ("python", "security = TransportSecuritySettings(\n    enable_dns_rebinding_protection=False,\n)", 2), ("python", "c = get_config()\nc.ServerApp.allow_remote_access = True", 2), ("python", "app = FastAPI()\napp.add_middleware(TrustedHostMiddleware, allowed_hosts=[\"*\"])", 2),
    ("ruby", "Rails.application.configure do\n  config.hosts.clear\nend", 2), ("ruby", "Rails.application.configure do\n  config.hosts = nil\nend", 2), ("ruby", "Rails.application.configure do\n  config.hosts << /.*/\nend", 2), ("go", "package main\n\nvar o = mcp.StreamableHTTPOptions{DisableLocalhostProtection: true}", 3),
    ("deps", '{\n  "scripts": { "dev": "webpack serve --allowed-hosts all" }\n}', 2), ("shell", "#!/bin/sh\nDANGEROUSLY_DISABLE_HOST_CHECK=true npm start", 2), ("deploy", "services:\n  web:\n    command: npx webpack serve --disable-host-check", 3),
])
def test_any_host(lang, code, line):
    assert lines(code, lang) == [line]


@pytest.mark.parametrize("lang, code", [
    ("js", "export default { server: { allowedHosts: ['dev.shop.example'] } };"), ("js", "export default {\n  // allowedHosts: true\n  server: { allowedHosts: [] },\n};"), ("js", "const o = { enableDnsRebindingProtection: true, x: allowedHosts };"), ("ruby", 'config.hosts << "dev.shop.example"'), ("ruby", "# config.hosts.clear"), ("ruby", r"config.hosts << /.*\.shop\.example/"),
    ("python", "security = TransportSecuritySettings(allowed_hosts=['127.0.0.1:*'])"), *HELP["anyhost"][4].items(),
])
def test_named_hosts_are_fine(lang, code):
    assert lines(code, lang) == []
