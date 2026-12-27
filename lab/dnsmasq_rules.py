"""dnsmasq.conf(집 공유기, 작은 사무실의 이름 서버)를 읽는다. 화면은 DNS 서버 설정 살펴보기(nameserver_tool)가 맡는다.

어느 문에서 온 물음에 답하는지, 무엇이 바깥으로 나가는지, 안쪽 주소가 든 답을 버리는지는
진짜 dnsmasq 2.91을 네트워크 이름공간에서 켜고 안쪽, 바로 바깥, 먼 바깥에서 물어본 답과 견주었다.
"""

import fnmatch
import ipaddress
import re

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
ROW = re.compile(r"([a-z][a-z0-9-]{1,40})(?:\s{0,5}=\s{0,5}(.*))?")
COMMON = {"server", "address", "domain", "interface", "user", "group", "port", "local", "dnssec", "log-facility", "pid-file", "cname", "conf-file"}  # 다른 프로그램의 설정에도 있는 이름
OWN = {"domain-needed", "bogus-priv", "no-resolv", "stop-dns-rebind", "rebind-localhost-ok", "rebind-domain-ok", "dhcp-range", "dhcp-host", "dhcp-option", "dhcp-option-force", "dhcp-authoritative", "dhcp-leasefile", "dhcp-script", "dhcp-scriptuser", "dhcp-boot", "dhcp-match",
       "dhcp-mac", "dhcp-vendorclass", "dhcp-userclass", "dhcp-ignore", "dhcp-ignore-names", "dhcp-name-match", "dhcp-lease-max", "dhcp-sequential-ip", "dhcp-rapid-commit", "dhcp-fqdn", "enable-ra", "ra-param", "cache-size", "no-hosts", "addn-hosts", "expand-hosts", "local-service",
       "conf-dir", "strict-order", "all-servers", "log-queries", "log-dhcp", "log-async", "enable-tftp", "tftp-root", "tftp-secure", "tftp-no-fail", "listen-address", "except-interface", "no-dhcp-interface", "bind-interfaces", "bind-dynamic", "resolv-file", "no-poll", "no-negcache",
       "trust-anchor", "dnssec-check-unsigned", "dnssec-no-timecheck", "proxy-dnssec", "auth-server", "auth-zone", "txt-record", "srv-host", "mx-host", "mx-target", "ptr-record", "host-record", "interface-name", "pxe-service", "pxe-prompt", "filterwin2k", "filter-AAAA", "neg-ttl", "local-ttl",
       "edns-packet-max", "localise-queries", "bogus-nxdomain", "ipset", "nftset", "servers-file", "hostsdir", "dns-forward-max", "min-port", "query-port", "quiet-dhcp", "quiet-ra", "clear-on-reload", "read-ethers", "leasefile-ro", "connmark-allowlist-enable", "min-cache-ttl", "max-cache-ttl"}
OUTER = re.compile(r"(?:wan|ppp|wwan|pppoe|pptp|l2tp)[\w.-]{0,12}\*?")
ASKED = ("안쪽 기계", "바로 바깥의 기계", "먼 바깥의 기계")
GOOD = """\
interface=br-lan
except-interface=ppp0
domain-needed
bogus-priv
stop-dns-rebind
rebind-localhost-ok
dhcp-range=192.168.0.100,192.168.0.200,12h
dhcp-name-match=set:wpad-ignore,wpad
dhcp-ignore-names=tag:wpad-ignore"""


def rows_of(text, line=1):
    for no, row in enumerate(text.split("\n"), line):
        row = re.sub(r"(?:^|\s)#.*", "", row[:2000]).strip()
        if row:
            yield no, row


def is_dnsmasq(text):
    names, total = [], 0
    for _no, row in rows_of(text[:120_000]):
        total += 1
        if m := ROW.fullmatch(row):
            names.append(m[1])
        if total >= 600:
            break
    own = OWN & set(names)
    return bool(own) and len(names) * 10 >= total * 9 and (len(own) >= 2 or set(names) <= OWN | COMMON)


class Conf:
    def __init__(self, parts):
        self.rows = [(no, m[1], (m[2] or "").strip().strip('"')) for text, line in parts for no, row in rows_of(text, line) if (m := ROW.fullmatch(row))][:20_000]

    def all(self, *names):
        return [(no, name, value) for no, name, value in self.rows if name in names]

    def has(self, name):
        return any(n == name for _no, n, _v in self.rows)

    def words(self, name):
        return [(no, w.strip()) for no, _n, value in self.all(name) for w in value.split(",") if w.strip()]

    def off(self):
        """이름 서버 일은 하지 않고 주소만 나눠 주는 설정"""
        ports = self.all("port")
        return bool(ports) and ports[-1][2] == "0"

    def answers(self, doors):
        """doors는 (문의 이름, 그 문의 주소). 문마다 (같은 네트워크에서, 먼 곳에서) 온 물음에 답하는가."""
        if self.off():
            return [(False, False)] * len(doors)
        named, numbers = [w for _no, w in self.words("interface")], {w for _no, w in self.words("listen-address")}
        shut = [w for _no, w in self.words("except-interface")]
        service = [v for _no, _n, v in self.all("local-service")]
        found = []
        for name, address in doors:
            if named or numbers:  # 주소로 적은 문은 except-interface에 있어도 답한다
                near = far = address in numbers or any(fnmatch.fnmatchcase(name, w) for w in named) and not any(fnmatch.fnmatchcase(name, w) for w in shut)
            elif shut:
                near = far = not any(fnmatch.fnmatchcase(name, w) for w in shut)
            else:
                near, far = "host" not in service, not service
            found.append((near, far))
        return found


def look_dnsmasq(parts, tell, table, notes):
    """parts는 (글, 첫 줄의 번호). tell은 찾은 것을 적는 함수이다."""
    conf = Conf(parts)

    def told(no, name, value=""):
        return f"{no}번째 줄  {name}{'=' if value else ''}{clean(covered(value))[:200]}"

    chosen = conf.all("interface", "listen-address")
    shut = {w for _no, w in conf.words("except-interface")}
    outer = [(no, n, v) for no, n, v in chosen if any(OUTER.fullmatch(w.strip()) and w.strip() not in shut for w in v.split(",")) and not conf.off()]
    public = []
    for no, _n, value in conf.all("listen-address"):
        for word in value.split(","):
            try:
                address = ipaddress.ip_address(word.strip().split("%")[0])
            except ValueError:
                continue
            if address.is_global and not conf.off():
                public.append((no, "listen-address", value))
    loop = bool(chosen) and all(re.fullmatch(r"lo|127\.[\d.]{5,12}|::1", w.strip()) for _no, _n, v in chosen for w in v.split(",")) or ("host" in [v for _no, _n, v in conf.all("local-service")] and not chosen)
    open_all = not chosen and not conf.has("except-interface") and not conf.has("local-service") and not conf.off()
    if outer or public:
        tell(HIGH, "바깥으로 난 문에서도 이름을 찾아 줌", "\n".join(told(*row) for row in (outer + public)[:6]), "인터넷 쪽에서 온 물음에도 답합니다. 보낸 곳을 남의 주소로 꾸며 작은 물음을 보내면 큰 답이 그 사람에게 쏟아집니다(오픈 리졸버). 우리 집이 무엇을 묻는지도 저장된 답으로 짐작할 수 있습니다.",
             "안쪽 문의 이름만 적습니다.", "interface=br-lan\nexcept-interface=ppp0")
    elif open_all:
        tell(MIDDLE, "모든 문에서 이름을 찾아 줌", "interface, listen-address, local-service  적은 것이 없음", "어느 문으로 온 물음이든, 먼 곳에서 온 것까지 답합니다. 인터넷에 바로 닿는 기계면 아무나 쓰는 서버가 됩니다. 데비안과 우분투의 서비스로 켰으면 `--local-service`를 붙여 주어 같은 네트워크만 받습니다.",
             "안쪽 문의 이름을 적습니다. 문이 하나뿐이면 `local-service`를 적습니다.", "interface=br-lan")
    table.append(("dnsmasq", "이름을 찾아 주지 않음" if conf.off() else "이 기계만" if loop else "바깥에서도" if outer or public else "모두" if open_all else "정한 문에서만" if chosen or conf.has("except-interface") else "같은 네트워크만", "", ""))
    asks = [v for _no, _n, v in conf.all("server") if not v.startswith("/")]  # 모르는 이름을 물어볼 곳
    if not conf.off() and not loop:
        if not conf.has("stop-dns-rebind") and (asks or not conf.has("no-resolv")):
            proof = "stop-dns-rebind  적은 것이 없음" + "".join("\n" + told(*row) for row in conf.all("rebind-localhost-ok", "rebind-domain-ok")[:3])
            tell(LOW, "바깥 이름이 안쪽 주소를 가리켜도 받음", proof, "나쁜 사이트가 제 이름의 주소를 `192.168.0.1`로 바꾸면, 방문한 사람의 브라우저가 공유기나 집 안의 서버에 요청을 보냅니다(DNS 리바인딩). `bogus-priv`는 이것을 막지 않습니다.",
                 "안쪽 주소가 든 답을 버리게 합니다. 일부러 안쪽을 가리키는 우리 이름은 `rebind-domain-ok`에 적습니다.", "stop-dns-rebind\nrebind-localhost-ok\nrebind-domain-ok=/office.example/")
        lost = [n for n in ("domain-needed", "bogus-priv") if not conf.has(n)]
        if lost and (asks or not conf.has("no-resolv")):
            tell(LOW, "집 안의 이름을 바깥에 물어봄", ", ".join(lost) + "  적은 것이 없음", "`printer`처럼 점이 없는 이름(`domain-needed`)이나 안쪽 주소의 이름을 거꾸로 묻는 질문(`bogus-priv`)이 바깥의 이름 서버까지 갑니다. 안에 어떤 기계가 있는지 알려 주고, 바깥에서 답을 지어낼 수도 있습니다.",
                 "두 줄을 적습니다.", "domain-needed\nbogus-priv")
    for no, name, value in conf.all("dnssec-check-unsigned"):
        if value.lower() == "no":
            tell(MIDDLE, "서명이 사라진 답을 그대로 믿음", told(no, name, value), "서명이 있어야 하는 이름인데 없이 온 답을 확인하지 않습니다. 중간에서 서명을 떼고 주소를 바꾸면 알아채지 못합니다.", "줄을 지웁니다. 윗 서버가 DNSSEC를 넘겨주지 못하면 다른 서버를 씁니다.", "dnssec")
    roots = conf.all("tftp-root")
    for no, name, value in conf.all("enable-tftp")[:1]:
        if not roots or roots[-1][2].split(",")[0] in ("", "/"):
            tell(HIGH, "TFTP로 서버의 파일을 모두 읽을 수 있음", told(no, name, value) + ("\n" + told(*roots[-1]) if roots else "\ntftp-root  적은 것이 없음"), "TFTP에는 로그인이 없습니다. 나눠 줄 폴더를 정하지 않으면 `/etc/passwd`처럼 누구나 읽는 권한의 파일을 경로로 모두 받아 갑니다.",
                 "부팅용 파일만 둔 폴더를 적습니다. 쓰지 않으면 끕니다.", "enable-tftp\ntftp-root=/srv/tftp\ntftp-secure")
    for no, name, value in conf.all("dhcp-script", "dhcp-luascript"):
        if re.match(r"/(?:tmp|var/tmp|dev/shm|home)/", value) and not any(v not in ("", "root") for _no, _n, v in conf.all("dhcp-scriptuser")):
            tell(MIDDLE, "다른 계정이 고칠 수 있는 자리의 스크립트를 root로 실행", told(no, name, value), "기계가 주소를 받을 때마다 root로 실행합니다. 그 폴더에 파일을 만들 수 있는 계정이 스크립트를 바꾸면 root가 됩니다.", "root만 고칠 수 있는 곳으로 옮기고, 낮은 계정으로 실행합니다.", "dhcp-script=/usr/local/sbin/lease-note\ndhcp-scriptuser=nobody")
    for no, name, value in conf.all("user")[-1:]:
        if value == "root":
            tell(MIDDLE, "root로 계속 실행", told(no, name, value), "이름과 주소를 묻는 글은 바깥에서 옵니다. 그 글을 읽는 곳에 구멍이 있으면 바로 root를 빼앗깁니다.", "줄을 지웁니다. 적지 않으면 켠 뒤에 낮은 계정으로 바꿉니다.")
    ranges = [row for row in conf.all("dhcp-range") if not row[2].endswith("static")]
    if ranges and not conf.off() and not any("wpad" in v for _no, _n, v in conf.all("dhcp-name-match", "dhcp-ignore-names", "address", "server", "local")) and not any(v == "" for _no, _n, v in conf.all("dhcp-ignore-names")):
        tell(LOW, "wpad라는 이름을 아무 기계나 가질 수 있음", told(*ranges[0]), "주소를 받는 기계가 알려 준 이름을 그대로 이름 서버에 올립니다. 이름이 `wpad`인 기계가 들어오면, 프록시를 자동으로 찾는 컴퓨터가 그 기계에게 설정을 받아 웹 요청을 모두 맡깁니다.", "그 이름은 무시합니다. dnsmasq의 예제 설정에도 있는 줄입니다.", "dhcp-name-match=set:wpad-ignore,wpad\ndhcp-ignore-names=tag:wpad-ignore")
    if conf.all("conf-dir", "conf-file", "servers-file"):
        notes.append("`conf-dir`나 `conf-file`로 부른 파일은 읽지 못했습니다. 그 안의 설정도 함께 넣어 보세요.")
