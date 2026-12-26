"""DNS 서버 설정 살펴보기: BIND의 named.conf와 존 파일, unbound.conf, dnsmasq.conf에서 아무나 쓰는 서버, 통째로 넘기는 존, 아무나 고치는 존을 찾는다.

누가 무엇을 할 수 있는지는, 네트워크를 끊은 곳에서 켠 BIND 9.18과 unbound 1.19에 주소를 바꿔 가며 물어본 답과 견주었다.
"""

import ipaddress
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab import dnsmasq_rules
from lab.code_base import is_secret
from lab.key_tool import look_keys
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_TOKENS, MAX_DEPTH, MAX_ZONES = 400_000, 60_000, 30, 60
COMMAND = "sudo named-checkconf -px; sudo tail -n +1 /etc/bind/db.* /etc/unbound/unbound.conf /etc/dnsmasq.conf"
HEAD = re.compile(r"==> (/?\S{1,300}) <==")
TOKEN = re.compile(r'\s+|//[^\n]*(?:\n|\Z)|#[^\n]*(?:\n|\Z)|/\*(?:[^*]|\*(?!/))*(?:\*/|\Z)|"[^"\n]*(?:"|\n|\Z)|[{};!]|/(?![/*])|[^\s{};!"#/]+')
PAIR = re.compile(r"([a-z][a-z0-9-]{1,60}):(?:[ \t]+(.*))?")
KINDS = {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "PTR", "CAA", "DNAME", "TLSA", "HINFO", "DS", "DNSKEY", "RRSIG", "NSEC", "SVCB", "HTTPS", "SPF", "SSHFP", "NAPTR"}
SOA = re.compile(r"(?mi)^[^;\n]{0,200}[ \t]SOA[ \t]+[^\s;]+[ \t]+[^\s;]+")
OUTSIDE = ["23.77.5.9", "101.33.7.5", "185.9.77.3"], ["2a01:77::9", "2400:cb00:9::7", "2600:1f18::5"]
NEAR = ["10.9.8.7", "172.20.3.4", "192.168.77.9"]
INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10")]
PRIVATE_NAMES = ("local", "internal", "lan", "home", "corp", "intra", "arpa", "test", "localhost", "localdomain")
ENDINGS = ("com", "net", "org", "kr", "io", "dev", "app", "jp", "cn", "example", "co", "shop", "me", "ai", "cloud")
OLD_KEYS = {"hmac-md5", "hmac-md5.sig-alg.reg.int"}
PRIMARY, SECONDARY = {"primary", "master"}, {"secondary", "slave", "mirror"}
UNBOUND = {"access-control", "interface", "val-permissive-mode", "module-config", "private-address", "control-enable", "control-interface", "control-use-cert", "forward-addr", "forward-tls-upstream", "auto-trust-anchor-file", "hide-version", "harden-dnssec-stripped", "harden-glue", "do-ip6", "num-threads", "verbosity", "domain-insecure", "forward-zone", "stub-zone", "remote-control", "local-data", "local-zone", "prefetch", "qname-minimisation"}
BIND = {"options", "zone", "view", "acl", "controls", "key", "logging", "include", "statistics-channels", "server", "trust-anchors", "managed-keys", "trusted-keys", "masters", "primaries", "tls", "http", "dnssec-policy", "parental-agents", "dlz", "dyndb", "plugin", "remote-servers", "key-store"}
GOOD_BIND = """\
acl inside { 127.0.0.0/8; 10.0.0.0/8; };
options {
    recursion yes;
    allow-recursion { inside; };
    allow-query-cache { inside; };
    allow-transfer { none; };
    dnssec-validation auto;
    version none;
};
include "/etc/bind/keys.conf";   // 열쇠는 bind만 읽는 파일에
zone "shop.example" {
    type primary;
    file "/etc/bind/db.shop.example";
    allow-transfer { key second; };
    update-policy { grant dhcp subdomain office.shop.example. A TXT; };
};"""
GOOD_UNBOUND = """\
server:
    interface: 10.0.0.1
    access-control: 10.0.0.0/8 allow
    private-address: 10.0.0.0/8
    private-address: 192.168.0.0/16
    private-domain: "office.example"
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    hide-version: yes
remote-control:
    control-enable: yes
    control-interface: /run/unbound.ctl"""


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list


@dataclass
class Part:
    file: str
    line: int
    text: str


@dataclass
class Row:
    """`이름 값 { 안 };` 한 덩이. 안쪽은 Row의 목록으로 words 사이에 들어 있다."""
    line: int
    words: list = field(default_factory=list)

    @property
    def name(self):
        return self.words[0].lower() if self.words and isinstance(self.words[0], str) else ""

    def block(self):
        return next((w for w in self.words if isinstance(w, list)), None)

    def text(self, at=1):
        return next((w for w in self.words[at:at + 1] if isinstance(w, str)), "")

    def shown(self):
        return " ".join("{ … }" if isinstance(w, list) and len(w) > 6 else "{ " + " ".join(r.shown() + ";" for r in w) + " }" if isinstance(w, list) else w for w in self.words[:12]).replace("! ", "!")[:300]


@dataclass
class Place:
    """설정을 찾는 차례: 존, view, options."""
    title: str
    chain: list
    zone: Row = None
    kind: str = ""

    def find(self, *names):
        for block in self.chain:
            for row in block:
                if row.name in names:
                    return row
        return None


def parts_of(text):
    parts, start, file, keep = [], 1, "", []
    for no, line in enumerate(text.split("\n"), 1):
        if m := HEAD.fullmatch(line.strip()):
            parts.append(Part(file, start, "\n".join(keep)))
            file, start, keep = m[1], no + 1, []
        else:
            keep.append(line)
    parts.append(Part(file, start, "\n".join(keep)))
    return [p for p in parts if p.text.strip()][:200]


def tree_of(text, line=1):
    """named.conf를 Row의 나무로 읽는다."""
    top, stack = [], []
    here, row = top, None
    for count, m in enumerate(TOKEN.finditer(text)):
        if count > MAX_TOKENS:
            break
        token, no = m[0], line
        line += token.count("\n")
        if token.isspace() or token.startswith(("//", "#", "/*")):
            continue
        if token == "}":
            if stack:
                here, row = stack.pop()
            continue
        if token == ";":
            row = None
            continue
        if row is None:
            row = Row(no)
            here.append(row)
        if token == "{":
            inner = []
            row.words.append(inner)
            stack.append((here, row))
            here, row = inner, None
        elif token[0] == '"':
            row.words.append(token.strip('"\n'))
        elif row.words and isinstance(row.words[-1], str) and (token == "/" or row.words[-1].endswith("/")) and len(row.words[-1]) < 300:
            row.words[-1] += token
        else:
            row.words.append(token[:2000])
    return top


def network(word):
    """`10/8`처럼 줄여 적은 것도 읽는다."""
    if m := re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){0,2})\.?/(\d{1,2})", word):
        word = ".".join((m[1].split(".") + ["0"] * 3)[:4]) + "/" + m[2]
    try:
        return ipaddress.ip_network(word, strict=False)
    except ValueError:
        return None


def is_inside(net):
    return any(net.version == n.version and net.subnet_of(n) for n in INSIDE)


class Access:
    """주소 목록(acl). 앞에서부터 처음 맞는 것이 답이다."""

    def __init__(self, tree):
        self.named = {r.text(): r.block() or [] for r in tree if r.name == "acl"}
        self.seen = {}

    def match(self, rows, who, near=False, depth=0):
        """1이면 받고, -1이면 거절하고, 0이면 맞는 것이 없다. near는 서버와 같은 네트워크인지."""
        for row in rows:
            words = row.words
            turned = len(words) > 1 and words[0] == "!"
            value = self.element(words[1] if turned else words[0] if words else "", who, near, depth)
            if value:
                return -value if turned else value
        return 0

    def element(self, word, who, near, depth):
        if isinstance(word, list):
            return int(depth < MAX_DEPTH and self.match(word, who, near, depth + 1) > 0)
        low = word.lower()
        if low == "any":
            return 1
        if low == "none":
            return -1
        if low == "localhost":
            return int(who.is_loopback)
        if low == "localnets":
            return int(near or who.is_loopback)
        if net := network(word):
            return int(net.version == who.version and who in net)
        if word in self.named and depth < MAX_DEPTH:
            key = (word, who, near)
            if key not in self.seen:
                self.seen[key] = 0  # 저를 다시 부르는 목록에서 멈춘다
                self.seen[key] = int(self.match(self.named[word], who, near, depth + 1) > 0)
            return self.seen[key]
        return 0  # 열쇠(key)나 나라(geoip)는 주소만으로는 맞지 않는다

    def allows(self, row, who, near=False):
        return self.match(row.block() or [], who, near) > 0

    def flat(self, rows, depth=0, used=None):
        """목록 안의 모든 낱말(부정한 것은 빼고)."""
        used = set() if used is None else used
        for row in rows[:2000]:
            word = row.words[0] if row.words else ""
            if word == "!":
                continue
            if isinstance(word, list):
                if depth < MAX_DEPTH:
                    yield from self.flat(word, depth + 1, used)
            elif word in self.named:
                if word not in used:
                    used.add(word)
                    yield from self.flat(self.named[word], depth + 1, used)
            else:
                yield word if word != "key" else "key " + row.text()


def everyone(test):
    """바깥의 아무 주소나 받는가. IPv4나 IPv6 어느 한쪽이라도."""
    return any(all(test(ipaddress.ip_address(a), False) for a in group) for group in OUTSIDE)


def label(test):
    if everyone(test):
        return "아무나"
    if any(test(ipaddress.ip_address(a), False) for a in NEAR):
        return "안쪽 네트워크"
    if test(ipaddress.ip_address("10.9.8.7"), True):
        return "같은 네트워크"
    return "이 서버만" if test(ipaddress.ip_address("127.0.0.1"), True) else ""


class Look:
    def __init__(self):
        self.found, self.rows, self.notes = {}, [], []
        self.tree, self.access, self.where = [], Access([]), {}
        self.hidden = set()  # 바깥에서는 볼 수 없는 존의 파일
        self.origins, self.views = {}, None

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.get(title)
        if not found:
            found = self.found[title] = Finding(severity, title, [], why, fix, good)
        elif SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    # ---- BIND ----

    def places(self):
        """view가 없으면 하나, 있으면 view마다 하나."""
        if self.views is None:
            self.views = self.read_places()
        return self.views

    def read_places(self):
        options = next((r.block() or [] for r in self.tree if r.name == "options"), [])
        views = [r for r in self.tree if r.name == "view" and r.block() is not None]
        return [Place(f"view {clean(v.text())}", [v.block(), options]) for v in views[:MAX_ZONES]] or [Place("서버", [self.tree and [r for r in self.tree if r.name == "zone"], options])]

    def view_for(self, who, near=False):
        for place in self.places():
            row = next((r for r in place.chain[0] if r.name == "match-clients"), None)
            if not row or self.access.allows(row, who, near):
                return place
        return None

    def recurses(self, place, who, near=False):
        """대신 찾아 달라는 물음을 받아 주는가."""
        row = place.find("recursion")
        if row and row.text().lower() in ("no", "false", "0"):
            return False
        recursion, cache, query = (place.find(n) for n in ("allow-recursion", "allow-query-cache", "allow-query"))
        for rule in (recursion or cache or query, cache or recursion or query):
            if not (self.access.allows(rule, who, near) if rule else near or who.is_loopback):
                return False
        return True

    def zones(self, place):
        for row in place.chain[0]:
            if row.name == "zone" and row.block() is not None:
                kind = next((r.text().lower() for r in row.block() if r.name == "type"), "")
                yield Place(row.text(), [row.block(), *place.chain], row, kind)

    def transfers(self, zone, who, near=False):
        row = zone.find("allow-transfer")
        return self.access.allows(row, who, near) if row else True

    def updates(self, zone, who, near=False):
        row = None if any(r.name == "update-policy" for r in zone.chain[0]) else zone.find("allow-update")
        query = zone.find("allow-query")  # 물을 수 없는 곳은 고치지도 못한다
        return bool(row) and self.access.allows(row, who, near) and (not query or self.access.allows(query, who, near))

    def closed(self, place, who, near=False):
        """이 주소에는 아예 답하지 않는가(blackhole)."""
        row = place.find("blackhole")
        return bool(row) and self.access.allows(row, who, near)

    def answers(self, address, near=False):
        """이 주소가 (대신 찾기, 통째로 받기, 고치기)를 할 수 있는가. 진짜 named와 견줄 때 쓴다."""
        who = ipaddress.ip_address(address)
        place = self.view_for(who, near)
        if not place or self.closed(place, who, near):
            return False, False, False
        zone = next(self.zones(place), None)
        return self.recurses(place, who, near), bool(zone) and self.transfers(zone, who, near), bool(zone) and self.updates(zone, who, near)

    def told(self, row):
        file = next((f for start, f in reversed(self.where.get("starts", [])) if row.line >= start), "")
        return f"{row.line}번째 줄  {covered(clean(row.shown()))[:260]}" + (f"  ({clean(file)[:80]})" if file else "")

    def look_bind(self, parts):
        for part in parts:
            self.where.setdefault("starts", []).append((part.line, part.file))
            self.tree += tree_of(part.text, part.line)
        self.access = Access(self.tree)
        places = self.places()
        options = places[0].chain[-1]
        local = self.only_here(options)
        for place in places:
            seen = (lambda who, near, p=place: self.view_for(who, near) is not None and self.view_for(who, near).title == p.title and not self.closed(p, who, near))
            self.look_recursion(place, seen, local)
            for zone in list(self.zones(place))[:MAX_ZONES]:
                self.look_zone(zone, place, seen, local)
        self.look_lists()
        self.look_dnssec(places)
        self.look_doors()
        self.look_keys(parts)
        includes = [r.text() for r in self.tree if r.name == "include"]
        have = {p.file for p in parts}
        if missing := [clean(i)[:80] for i in includes if i and i not in have][:5]:
            self.notes.append(f"넣은 글에 없는 파일이 있습니다: {', '.join(missing)}. `named-checkconf -px`는 이어 붙인 결과를 보여 주고 열쇠는 가립니다.")
        if not any(r.name == "version" for r in options):
            self.notes.append("`version`을 적지 않아 물어보면 BIND의 판을 알려 줍니다. `version none;`으로 감출 수 있지만, 판을 올리는 것을 대신하지는 않습니다.")

    def only_here(self, options):
        """바깥에서 닿는 주소로는 듣지 않는가."""
        rows = [r for r in options if r.name in ("listen-on", "listen-on-v6")]
        four = [r for r in rows if r.name == "listen-on"]
        return bool(four) and all(set(self.access.flat(r.block() or [])) <= {"127.0.0.1", "::1", "127.0.0.0/8", "localhost", "none"} and "localhost" not in self.access.flat(r.block() or []) for r in rows)

    def look_recursion(self, place, seen, local):
        test = (lambda who, near: seen(who, near) and self.recurses(place, who, near))
        self.rows.append((place.title, "이 서버만" if local else label(test) or "없음", "", ""))
        rule = place.find("allow-recursion") or place.find("allow-query-cache") or place.find("allow-query")
        if local or not rule:
            return
        if everyone(test):
            why = "이 서버에 아무 이름이나 대신 찾아 달라고 할 수 있습니다. 보낸 곳을 남의 주소로 꾸며 작은 물음을 보내면 큰 답이 그 사람에게 쏟아져, 우리 서버가 공격에 쓰입니다. 저장된 답을 바꿔치기하려는 시도도 훨씬 쉬워집니다."
            if rule.name == "allow-query":
                why += " `allow-recursion`을 적지 않으면 `allow-query`의 값을 그대로 씁니다. 우리 도메인을 누구나 묻게 하려던 줄이 다른 모든 이름까지 열었습니다."
            self.tell(HIGH, "아무나 이 서버로 이름을 찾음(오픈 리졸버)", self.told(rule), why, "우리 도메인만 알려 주는 서버면 `recursion no;`로 끕니다. 회사 안에서도 쓰면 안쪽 주소에만 엽니다.", "allow-recursion { 127.0.0.0/8; 10.0.0.0/8; };\nallow-query-cache { 127.0.0.0/8; 10.0.0.0/8; };")
        else:
            self.look_broad(rule)

    def look_broad(self, rule):
        for word in self.access.flat(rule.block() or []):
            net = network(word)
            if net and not is_inside(net) and net.prefixlen < (20 if net.version == 4 else 40):
                self.tell(MIDDLE, "인터넷의 넓은 주소에 열어 둠", f"{self.told(rule)}\n{net}", "우리 것이 아닌 주소가 많이 들어 있는 대역입니다. 그 안의 누구나 이 서버로 이름을 찾습니다.", "우리가 쓰는 주소만 적습니다.")

    def look_zone(self, zone, place, seen, local):
        name = zone.title.lower().rstrip(".")
        file = next((r.text() for r in zone.zone.block() if r.name == "file"), "")
        query = zone.find("allow-query")
        hidden = local or not everyone(lambda who, near: seen(who, near) and (not query or self.access.allows(query, who, near)))
        if file:
            base = file.rsplit("/", 1)[-1]
            self.origins[base] = name or "."
            if hidden:
                self.hidden.add(base)
        if zone.kind not in PRIMARY | SECONDARY or name in ("", "localhost", "0.in-addr.arpa", "127.in-addr.arpa", "255.in-addr.arpa"):
            return
        shown = f"zone {clean(name)[:80]}"
        move = (lambda who, near: seen(who, near) and self.transfers(zone, who, near))
        edit = (lambda who, near: seen(who, near) and self.updates(zone, who, near))
        policy = any(r.name == "update-policy" for r in zone.chain[0])
        self.rows.append((shown + (f" ({place.title})" if place.title != "서버" else ""), "", self.limited(move, zone.find("allow-transfer"), local), "정한 곳만" if policy else self.limited(edit, zone.find("allow-update"), local)))
        if not local and everyone(move):
            rule = zone.find("allow-transfer")
            why = "도메인에 적은 이름을 한 번에 모두 받아 갑니다. `vpn`, `dev`, `backup` 같은 이름과 주소가 그대로 지도가 됩니다."
            fix = "둘째 서버만 열쇠(TSIG)로 받아 가게 하고, 없으면 `none`으로 둡니다."
            good = "allow-transfer { key second; };"
            if rule:
                self.tell(MIDDLE, "존을 아무에게나 통째로 넘김", f"{self.told(rule)}\n{shown}", why, fix, good)
            else:
                self.tell(LOW, "통째로 받아 갈 사람을 정하지 않음", f"{self.told(Row(zone.zone.line, zone.zone.words[:2]))}", why + " 적지 않으면 BIND 9.18까지는 아무나 받아 가고, 9.20부터는 아무도 받아 가지 못합니다.", fix, good)
        rule = zone.find("allow-update")
        if rule and not local:
            words = list(self.access.flat(rule.block() or []))
            if everyone(edit):
                self.tell(HIGH, "아무나 도메인의 주소를 바꿈", f"{self.told(rule)}\n{shown}", "인터넷의 누구나 `www`가 가리키는 주소를 제 서버로 바꿀 수 있습니다. 인증서도 새로 받을 수 있어서 자물쇠 표시까지 진짜처럼 보입니다.", "열쇠를 가진 프로그램만, 정한 이름만 고치게 합니다.", 'update-policy { grant dhcp subdomain office.shop.example. A TXT; };')
            elif any(network(w) or w.lower() == "localnets" for w in words if w not in ("127.0.0.1", "::1", "127.0.0.0/8")) and label(edit) != "":
                self.tell(MIDDLE, "주소만 보고 도메인을 고치게 함", f"{self.told(rule)}\n{shown}", "고치는 요청은 UDP로도 받아서 보낸 곳의 주소를 꾸밀 수 있습니다. 안쪽의 컴퓨터 한 대가 뚫려도 도메인 전체를 고칩니다.", "주소 대신 열쇠(TSIG)로 확인하고, `update-policy`로 고칠 이름을 좁힙니다.", 'update-policy { grant dhcp subdomain office.shop.example. A TXT; };')

    def limited(self, test, rule, local):
        """표에 적을 말. 열쇠로만 받는 곳은 '정한 곳만'이다."""
        shown = label(test)
        if shown and local:
            return "이 서버만"
        return shown or ("정한 곳만" if rule and set(self.access.flat(rule.block() or [])) - {"none"} else "없음")

    def look_lists(self):
        """`any` 뒤에 적은 막기는 쓰이지 않는다."""
        stack, count = [(r, r) for r in self.tree], 0
        while stack and count < 20_000:
            count += 1
            row, top = stack.pop()
            rows = row.block()
            if rows is None:
                continue
            if row.name == "acl" or row.name.startswith(("allow-", "match-", "blackhole", "listen-on")):
                opened = []
                for inner in rows[:300]:
                    word, denied = (inner.words[0] if inner.words else ""), None
                    if word == "!" and len(inner.words) > 1:
                        denied = inner.words[1]
                    if isinstance(word, str) and word != "!":
                        if net := ("any" if word.lower() == "any" else network(word)):
                            opened.append(net)
                    elif isinstance(denied, str) and opened:
                        net = network(denied)
                        if "any" in opened or net and any(o.version == net.version and net.subnet_of(o) for o in opened):
                            self.tell(MIDDLE, "넓게 허용한 뒤에 적은 막기", self.told(row), "앞에서부터 읽다가 처음 맞는 것이 답입니다. 앞의 넓은 주소가 먼저 맞으므로 뒤에 `!`로 적은 막기는 한 번도 쓰이지 않습니다.", "막을 주소를 앞에 적습니다.", "allow-recursion { !10.0.5.0/24; 10.0.0.0/8; };")
                            break
            else:
                stack += [(r, top) for r in rows]

    def look_dnssec(self, places):
        anchored = any(r.name in ("trust-anchors", "managed-keys", "trusted-keys") for p in places for block in [*p.chain, self.tree] for r in block)
        for place in places:
            if not self.recurses(place, ipaddress.ip_address("127.0.0.1"), True):
                continue
            row = place.find("dnssec-validation")
            if row and row.text().lower() in ("no", "false", "0"):
                self.tell(MIDDLE, "받은 답이 진짜인지 확인하지 않음", self.told(row), "서명한 도메인이라도 서명을 보지 않고 답을 믿습니다. 중간에서 바꿔치기한 주소가 이 서버를 쓰는 모두에게 갑니다.", "`auto`로 두면 BIND가 가진 뿌리 열쇠로 확인합니다.", "dnssec-validation auto;")
            elif row and row.text().lower() in ("yes", "true", "1") and not anchored:
                self.tell(MIDDLE, "받은 답이 진짜인지 확인하지 않음", self.told(row), "`yes`는 믿을 열쇠를 `trust-anchors`에 직접 적었을 때만 확인합니다. 적지 않으면 켠 것처럼 보이지만 아무것도 확인하지 않습니다.", "`auto`로 두면 BIND가 가진 뿌리 열쇠로 확인합니다.", "dnssec-validation auto;")
            row = place.find("query-source", "query-source-v6")
            port = row and next((row.text(i + 1) for i, w in enumerate(row.words) if w == "port"), "*")
            if port and port.isdecimal():
                self.tell(HIGH, "물음을 늘 같은 포트로 보냄", self.told(row), "답을 가짜로 지어내려면 물음이 나간 포트를 맞혀야 합니다. 포트를 고정하면 맞힐 것이 16비트의 번호뿐이라 저장된 답을 바꿔치기하기가 6만 배쯤 쉬워집니다.", "포트를 적지 않습니다. 방화벽에는 나가는 DNS를 주소로 허용합니다.", "query-source address *;")

    def look_doors(self):
        for row in self.tree:
            if row.name not in ("controls", "statistics-channels"):
                continue
            for inner in row.block() or []:
                address = inner.text()
                if inner.name != "inet" or address in ("127.0.0.1", "::1"):
                    continue
                allow = next((inner.words[i + 1] for i, w in enumerate(inner.words[:-1]) if w == "allow" and isinstance(inner.words[i + 1], list)), None)
                if not (allow is None or everyone(lambda who, near, a=allow: self.access.match(a, who, near) > 0)):
                    continue
                if row.name == "controls":
                    self.tell(MIDDLE, "서버를 조작하는 문을 바깥에 엶", self.told(Row(inner.line, inner.words)), "`rndc`로 서버를 멈추고, 존을 다시 읽히고, 저장된 답을 지우는 문입니다. 열쇠 하나만 새면 어디서나 조작합니다.", "이 서버 안에서만 받습니다. 멀리서는 SSH로 들어와서 씁니다.", 'controls { inet 127.0.0.1 allow { localhost; } keys { "rndc-key"; }; };')
                else:
                    self.tell(MIDDLE, "통계 화면을 바깥에 엶", self.told(Row(inner.line, inner.words)), "로그인 없이 보이는 화면입니다. BIND의 판, 가진 존의 이름, 물음의 양이 나옵니다. `allow`를 적지 않으면 아무나 봅니다.", "이 서버 안에서만 듣게 합니다.", "statistics-channels { inet 127.0.0.1 port 8053 allow { localhost; }; };")

    def look_keys(self, parts):
        quiet = {p.line for p in parts if "key" in p.file.rsplit("/", 1)[-1]}
        starts = sorted(p.line for p in parts)
        for row in [r for r in self.tree if r.name == "key"] + [r for p in self.places() for r in p.chain[0] if r.name == "key" and r.block()]:
            for inner in row.block() or []:
                if inner.name == "secret" and len(inner.text()) > 7 and not re.fullmatch(r"\?+", inner.text()) and max((s for s in starts if s <= row.line), default=1) not in quiet:
                    self.tell(LOW, "여러 사람이 읽는 설정에 열쇠를 적음", f"{inner.line}번째 줄  key {clean(row.text())[:60]} {{ secret (가림); }}", "`named.conf`는 보통 서버의 모든 계정이 읽습니다. 이 열쇠로 존을 받아 가거나 고칠 수 있으면 웹 서버가 뚫렸을 때 도메인까지 넘어갑니다.", "열쇠만 따로 적은 파일을 bind만 읽게 하고 `include`합니다. 이미 보였던 열쇠는 새로 만듭니다.", 'include "/etc/bind/keys.conf";   // chown root:bind, chmod 640')
                elif inner.name == "algorithm" and inner.text().lower() in OLD_KEYS:
                    self.tell(LOW, "옛 방식의 열쇠", self.told(inner), "MD5로 만든 서명입니다. 새 판의 도구는 받지 않는 곳이 많습니다.", "`tsig-keygen`으로 새로 만듭니다.", "algorithm hmac-sha256;")

    # ---- unbound ----

    def look_unbound(self, parts):
        rows, section = [], ""
        for part in parts:
            for no, line in enumerate(part.text.split("\n"), part.line):
                line = re.sub(r"(?:^|(?<=\s))#.*", "", line[:2000]).strip()
                for m in [PAIR.fullmatch(line)] if line else []:
                    if m and not m[2]:
                        section = m[1]
                    elif m:
                        rows.append((no, section, m[1], m[2].strip().replace('"', "")))
        self.unbound = rows = rows[:20_000]
        def last(name, default=""):
            return next(((no, value) for no, _s, n, value in reversed(rows) if n == name), (0, default))
        def told(no, name, value):
            return f"{no}번째 줄  {name}: {clean(covered(value))[:200]}"
        doors = [v.split("@")[0] for _no, _s, n, v in rows if n in ("interface", "ip-address")]
        local = all((net := network(d)) is not None and is_loop(net) for d in doors)
        self.rows.append(("unbound", "이 서버만" if local else label(lambda who, near: self.unbound_allows(who)) or "정한 곳만", "", ""))
        rules = [(no, v.split()) for no, _s, n, v in rows if n == "access-control" and len(v.split()) >= 2]
        if not local:
            for no, (address, action, *_rest) in rules:
                net = network(address)
                if net and action in ("allow", "allow_snoop", "allow_setrd") and not is_inside(net):
                    if net.prefixlen < 8 and everyone(lambda who, _near: self.unbound_allows(who)):
                        self.tell(HIGH, "아무나 이 서버로 이름을 찾음(오픈 리졸버)", told(no, "access-control", f"{address} {action}"), "이 서버에 아무 이름이나 대신 찾아 달라고 할 수 있습니다. 보낸 곳을 남의 주소로 꾸며 작은 물음을 보내면 큰 답이 그 사람에게 쏟아져, 우리 서버가 공격에 쓰입니다.", "우리가 쓰는 안쪽 주소만 허용합니다. 적지 않은 곳은 unbound가 알아서 거절합니다.", "access-control: 10.0.0.0/8 allow")
                    elif net.prefixlen < (20 if net.version == 4 else 40) and any(self.unbound_allows(ipaddress.ip_address(int(net.network_address) + step)) for step in (9, 77_777 % net.num_addresses)):
                        self.tell(MIDDLE, "인터넷의 넓은 주소에 열어 둠", told(no, "access-control", f"{address} {action}"), "우리 것이 아닌 주소가 많이 들어 있는 대역입니다. 그 안의 누구나 이 서버로 이름을 찾습니다.", "우리가 쓰는 주소만 적습니다.")
        for no, _s, name, value in rows:
            low = value.lower()
            if name == "val-permissive-mode" and low == "yes" or name == "module-config" and "validator" not in low:
                self.tell(MIDDLE, "받은 답이 진짜인지 확인하지 않음", told(no, name, value), "서명이 틀린 답도 그대로 돌려줍니다. 중간에서 바꿔치기한 주소가 이 서버를 쓰는 모두에게 갑니다.", "문제를 찾느라 잠깐 끈 것이면 되돌립니다. 한 도메인만 문제면 그 이름만 `domain-insecure`에 적습니다.", 'val-permissive-mode: no\nmodule-config: "validator iterator"')
            elif name in ("harden-dnssec-stripped", "harden-glue") and low == "no":
                self.tell(MIDDLE, "꾸민 답을 거르는 확인을 끔", told(no, name, value), "처음부터 켜져 있는 확인입니다. 끄면 서명을 떼어 낸 답이나, 묻지 않은 이름까지 함께 넣어 보낸 답을 받아들입니다.", "줄을 지웁니다.")
            elif name == "domain-insecure":
                self.tell(LOW, "서명을 확인하지 않는 이름", told(no, name, value), "이 이름과 그 아래는 답을 바꿔치기해도 모릅니다.", "서명이 고쳐졌는지 보고, 고쳐졌으면 지웁니다.")
        control = [(no, v) for no, _s, n, v in rows if n == "control-interface" and "/" not in v and not ((net := network(v.split("@")[0])) and is_loop(net))]
        if control and last("control-enable")[1].lower() == "yes":
            bare = last("control-use-cert", "yes")[1].lower() == "no"
            self.tell(HIGH if bare else LOW, "서버를 조작하는 문을 바깥에 엶", "\n".join([told(no, "control-interface", v) for no, v in control[:5]] + ([told(last("control-use-cert")[0], "control-use-cert", "no")] if bare else [])), "`unbound-control`로 답을 마음대로 바꾸고 서버를 멈추는 문입니다. " + ("인증서를 확인하지 않으므로 이 문에 닿는 누구나 조작합니다." if bare else "인증서 파일이 새면 어디서나 조작합니다."), "이 서버 안의 파일로만 받습니다.", "control-interface: /run/unbound.ctl")
        if last("forward-tls-upstream", last("forward-ssl-upstream")[1])[1].lower() == "yes":
            for no, _s, name, value in rows:
                if name == "forward-addr" and "#" not in value and not ((net := network(value.split("@")[0])) and is_loop(net)):
                    self.tell(MIDDLE, "암호화하지만 상대를 확인하지 않음", told(no, name, value), "주소 뒤에 이름을 적지 않으면 인증서의 이름을 보지 않습니다. 중간에 끼어든 사람의 인증서도 받습니다.", "주소 뒤에 `#이름`을 붙이고 `tls-cert-bundle`을 적습니다.", "forward-addr: 9.9.9.9@853#dns.quad9.net")
        if not local and not any(n == "private-address" for _no, _s, n, _v in rows):
            self.tell(LOW, "바깥 이름이 안쪽 주소를 가리켜도 받음", "private-address  적은 것이 없음", "나쁜 사이트가 제 이름의 주소를 `192.168.0.1`로 바꾸면, 방문한 사람의 브라우저가 공유기나 사내 화면에 요청을 보냅니다(DNS 리바인딩).", "안쪽 주소가 든 답을 버리게 하고, 사내 도메인만 `private-domain`에 적습니다.", "private-address: 10.0.0.0/8\nprivate-address: 172.16.0.0/12\nprivate-address: 192.168.0.0/16")
        if any(n.startswith("include") for _no, _s, n, _v in rows):
            self.notes.append("`include`한 파일은 읽지 못했습니다. 그 안의 설정도 함께 넣어 보세요.")

    def unbound_allows(self, who):
        """가장 좁게 적은 줄이 답이다. 같은 주소면 뒤의 줄."""
        best = (8, True) if who.is_loopback else (-1, False)
        for _no, _s, name, value in self.unbound:
            words = value.split()
            if name == "access-control" and len(words) > 1 and (net := network(words[0])) and net.version == who.version and who in net and net.prefixlen >= best[0]:
                best = (net.prefixlen, words[1] in ("allow", "allow_snoop", "allow_setrd"))
        return best[1]

    # ---- 존 파일 ----

    def look_records(self, part):
        base = part.file.rsplit("/", 1)[-1]
        origin = self.origins.get(base, "")
        for no, owner, kind, data, origin, raw in records(part.text, part.line, origin):
            place = f"{no}번째 줄  {clean(covered(' '.join(raw.split())))[:200]}" + (f"  ({clean(base)[:60]})" if base else "")
            inside = base in self.hidden or origin.rsplit(".", 1)[-1] in PRIVATE_NAMES
            if kind in ("A", "AAAA") and data and not inside and (net := network(data[0])) and is_inside(net) and not is_loop(net):
                self.tell(LOW, "바깥에 보이는 도메인에 안쪽 주소가 있음", place, "이름만 맞히면 회사 안의 서버가 어디에 있는지 알게 됩니다. 나쁜 사이트가 이 이름으로 사내 화면에 요청을 보내기도 합니다.", "사내용 이름은 안쪽에서만 답하는 서버나 `view`로 옮깁니다.")
            if owner.startswith("*.") or owner == "*":
                if kind in ("A", "AAAA", "CNAME"):
                    self.tell(LOW, "적지 않은 이름에도 모두 답함", place, "`login-check.우리도메인`처럼 지어낸 이름도 우리 서버로 옵니다. 서버가 처음 보는 이름에 기본 화면을 보여 주면 속이는 주소로 쓰입니다. 오래된 이름을 지워도 계속 열립니다.", "쓰는 이름만 하나씩 적습니다. 꼭 필요하면 웹 서버가 모르는 이름을 거절하게 합니다.")
            target = data[-1] if data and kind in ("CNAME", "MX", "NS", "SRV", "PTR") else ""
            if target and target[-1] != "." and "." in target and origin != ".":
                low = target.lower()
                if origin and (low == origin or low.endswith("." + origin)) or low.rsplit(".", 1)[-1] in ENDINGS:
                    self.tell(MIDDLE, "끝의 점을 빠뜨림", f"{place}\n실제로는 {clean(low)[:100]}.{clean(origin)[:80] or '(이 존의 이름)'}", "점으로 끝나지 않는 이름에는 존의 이름이 한 번 더 붙습니다. 메일이나 화면이 엉뚱한 이름을 찾습니다. 별표(`*`)가 있으면 오류도 없이 다른 서버로 갑니다.", "다른 이름을 온전히 적을 때는 끝에 점을 붙입니다.", f"{kind} {'10 ' if kind == 'MX' else ''}mail.shop.example.")
            if kind in ("TXT", "SPF"):
                text = "".join(data)[:4000]
                m = re.match(r"([\w .-]{1,60})\s{0,5}[=:]\s{0,5}(\S.{0,400})", text)
                if not re.match(r"v=|google-|ms=|[\w-]{0,60}verif", text, re.I) and (m and is_secret(m[1], m[2]) or has_secret(text)):
                    self.tell(HIGH, "누구나 읽는 TXT에 비밀 값을 적음", f"{no}번째 줄  {clean(owner)[:80]} TXT (가림)", "TXT는 이름을 물어본 누구에게나 답합니다. 지워도 이미 모아 둔 곳이 있습니다.", "지우고, 적었던 값은 새로 만듭니다.")


def has_secret(text):
    return bool(text.strip()) and any(k.severity == HIGH for k in look_keys(text).keys)


def is_loop(net):
    return net.is_loopback or net.version == 4 and net.subnet_of(ipaddress.ip_network("127.0.0.0/8"))


def records(text, line=1, origin=""):
    """존 파일의 (줄, 이름, 종류, 값, 존의 이름, 글)."""
    owner, depth, words, start, raw, lead = "", 0, [], line, "", False
    for no, row in enumerate(text.split("\n"), line):
        found = re.findall(r'"(?:[^"\\]|\\.)*(?:"|\Z)|;.*|[()]|[^\s"();]+', row[:5000])
        if not depth:
            words, start, raw, lead = [], no, row.strip(), row[:1].isspace()
        for word in found[:500]:
            if word[0] == ";":
                break
            if word in "()":
                depth = int(word == "(")
            elif len(words) < 2000:
                words.append(word)
        if depth or not words:
            continue
        if words[0][0] == "$":
            if words[0].upper() == "$ORIGIN" and len(words) > 1:
                origin = (words[1].rstrip(".") or "." if words[1].endswith(".") or origin in ("", ".") else f"{words[1]}.{origin}").lower()[:255]
            continue
        rest = words if lead else words[1:]
        if not lead:
            name = words[0].lower()
            owner = origin if name == "@" else name.rstrip(".") if name.endswith(".") else f"{name}.{origin}" if origin.strip(".") else name
        while rest and (re.fullmatch(r"(?i)\d[\dsmhdw]*|IN|CH", rest[0])):
            rest = rest[1:]
        if rest and rest[0].upper() in KINDS:
            yield start, owner[:255], rest[0].upper(), [w.strip('"') for w in rest[1:]], origin, raw


def kind_of(text):
    """BIND의 설정이면 bind, unbound면 unbound, dnsmasq면 dnsmasq, 존 파일이면 zone."""
    text = text[:120_000]
    rows = [r.strip() for r in text.split("\n")]
    rows = [r for r in rows if r and r[0] not in "#;" and not r.startswith("//")][:600]
    pairs = [m[1] for r in rows if (m := PAIR.fullmatch(r))]
    if len(pairs) * 10 >= len(rows) * 9 and pairs and (len(set(pairs) & UNBOUND) >= 2 or "server" in pairs and set(pairs) & UNBOUND or len(rows) < 3 and "access-control" in pairs):
        return "unbound"
    if dnsmasq_rules.is_dnsmasq(text):
        return "dnsmasq"
    if ";; " not in text and SOA.search(text) and sum(1 for _ in zip(records(text), range(3))) >= 2:
        return "zone"
    if "{" in text:
        top = tree_of(text)[:400]
        names = [r for r in top if r.name in BIND and (r.block() is not None or r.name == "include")]
        inner = {r.name for t in names for r in t.block() or []}
        if names and len(names) * 10 >= len(top) * 9 and (inner & {"allow-recursion", "allow-query", "allow-transfer", "allow-update", "recursion", "dnssec-validation", "listen-on", "listen-on-v6", "forwarders", "allow-query-cache", "blackhole"} or any(r.name == "zone" and {"type", "file"} & {i.name for i in r.block() or []} for r in names) or any(r.name == "view" for r in names) or any(r.name == "key" and "algorithm" in inner for r in names) or any(r.name in ("controls", "statistics-channels") and "inet" in inner for r in names)):
            return "bind"
    return ""


def look_nameserver(text):
    look = Look()
    kinds = {"bind": [], "unbound": [], "dnsmasq": [], "zone": []}
    for part in parts_of(text[:MAX_TEXT].replace("\0", "").replace("\r", "")):
        if kind := kind_of(part.text):
            kinds[kind].append(part)
        elif re.match(r'\s*include\s+"', part.text):
            kinds["bind"].append(part)
    if not any(kinds.values()):
        raise ValueError("DNS 서버의 설정을 찾지 못했습니다. `named-checkconf -px`의 결과, `named.conf`, 존 파일, `unbound.conf`, `dnsmasq.conf`의 내용을 그대로 넣어 주세요.")
    if kinds["bind"]:
        look.look_bind(kinds["bind"])
    if kinds["unbound"]:
        look.look_unbound(kinds["unbound"])
    if kinds["dnsmasq"]:
        dnsmasq_rules.look_dnsmasq([(p.text, p.line) for p in kinds["dnsmasq"]], look.tell, look.rows, look.notes)
    for part in kinds["zone"][:MAX_ZONES]:
        look.look_records(part)
    look.notes.append("넣은 글만 읽었습니다. 서버에 물어보지 않습니다. 앞에 방화벽이 있으면 실제로는 닿지 않을 수 있습니다.")
    return Looked(look.rows, sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), look.notes)


def is_nameserver(text):
    """BIND, unbound, dnsmasq의 설정이나 존 파일인가."""
    return any(kind_of(p.text) for p in parts_of(text[:200_000])[:20])


def sample_nameserver():
    return """\
==> /etc/bind/named.conf <==
acl office { 10.0.0.0/8; !10.0.5.0/24; };
options {
    directory "/var/cache/bind";
    recursion yes;
    allow-query { any; };          // 우리 도메인은 누구나 물어야 하니까
    dnssec-validation yes;
};
statistics-channels { inet * port 8053; };
zone "shop.example" {
    type primary;
    file "/etc/bind/db.shop.example";
    allow-transfer { any; };
    allow-update { office; };
};

==> /etc/bind/db.shop.example <==
$TTL 3600
@      IN SOA ns.shop.example. admin.shop.example. ( 2028050101 3600 900 604800 300 )
       IN NS  ns.shop.example.
       IN MX  10 mail.shop.example
ns     IN A   203.0.113.53
*      IN A   203.0.113.80
db     IN A   10.0.0.30
"""


def register(app):
    @app.route("/tools/nameserver", methods=["GET", "POST"])
    def nameserver_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_nameserver(sample_nameserver() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("nameserver_tool.html", looked=looked, error=error, command=COMMAND, good_bind=GOOD_BIND, good_unbound=GOOD_UNBOUND, good_dnsmasq=dnsmasq_rules.GOOD)
