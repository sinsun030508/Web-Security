"""VPN 설정 살펴보기: WireGuard의 설정과 `wg show`의 결과, OpenVPN의 서버와 사용자 설정에서 위험한 것을 찾는다.

모양과 동작은 진짜 wireguard-tools 1.0.20210914와 OpenVPN 2.6.19로 확인했다. 비밀 열쇠와 비밀번호는 읽기만 하고 화면에도 파일에도 남기지 않는다.
"""

import base64
import binascii
import hashlib
import ipaddress
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from flask import render_template, request

from lab.command_tool import look_command
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.run_log import say
from lab.sent import sent_text
from lab.ssh_tool import HEADING, Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_ROWS = 2_000_000, 40_000
KEY = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")
SECTION = re.compile(r"\[(interface|peer)\]", re.I)
SETTING = re.compile(r"([A-Za-z]{2,30})\s{0,20}=\s{0,20}(.{0,5000})")
UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "year": 365 * 86400}
IDLE = 90 * 86400
WEAK = re.compile(r"\b(?:BF-CBC|DES-\w{2,12}|DESX-CBC|RC2-[\w-]{2,12}|CAST5-CBC|SEED-CBC)\b", re.I)
SCRIPTS = ("up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify", "client-connect", "client-disconnect", "learn-address", "auth-user-pass-verify", "client-crresponse", "tls-crypt-v2-verify")
# OpenVPN에만 있는 이름. 이 가운데 셋이 있으면 OpenVPN 설정으로 본다
OVPN = {"client", "remote", "dev", "proto", "nobind", "persist-key", "persist-tun", "resolv-retry", "ca", "cert", "key", "dh", "server", "server-bridge", "remote-cert-tls", "tls-auth", "tls-crypt", "tls-crypt-v2", "tls-client", "tls-server", "ifconfig-pool-persist", "keepalive", "comp-lzo", "cipher", "data-ciphers", "data-ciphers-fallback",
        "verify-x509-name", "duplicate-cn", "client-to-client", "auth-user-pass", "script-security", "redirect-gateway", "push", "topology", "explicit-exit-notify", "management", "key-direction", "ifconfig", "secret", "verify-client-cert", "client-cert-not-required", "client-config-dir", "crl-verify", "reneg-sec", "mute-replay-warnings", "remote-random", "tls-version-min", "tun-mtu", "mssfix", "float", "peer-fingerprint", "setenv", "auth-nocache", "allow-compression", "compress", "plugin", "username-as-common-name"}


@dataclass
class Peer:
    no: int
    place: str
    live: bool  # `wg show`에서 읽은 것
    key: str = ""
    name: str = ""
    ips: list = field(default_factory=list)
    endpoint: str = ""
    age: float = -1  # 마지막으로 악수한 지 몇 초. 모르면 -1, 한 번도 없으면 -2

    @property
    def said(self):
        who = f"  {clean(self.name, 60)}" if self.name else ""
        return f"{self.no}번째 줄  {clean(self.place, 60) + '  ' if self.place else ''}{self.key or '(열쇠 없음)'}{who}  {', '.join(map(str, self.ips[:4])) or '(주소 없음)'}"


@dataclass
class Tunnel:
    """설정 파일 하나. [Interface] 하나와 [Peer] 여럿."""
    place: str
    values: list = field(default_factory=list)
    peers: list = field(default_factory=list)
    mine: str = ""  # 이 파일의 비밀 열쇠에서 나오는 공개 열쇠
    at: int = 1

    def all(self, name):
        return [(no, value) for no, key, value in self.values if key == name]


@dataclass
class Looked:
    kinds: list
    findings: list
    peers: list
    notes: list


def public_of(secret):
    """비밀 열쇠에서 나오는 공개 열쇠. `wg pubkey`와 같은 값."""
    try:
        key = X25519PrivateKey.from_private_bytes(base64.b64decode(secret, validate=True))
    except (binascii.Error, ValueError):
        return ""
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def networks(value):
    out = []
    for part in value.split(",")[:200]:
        try:
            out.append(ipaddress.ip_network(part.strip(), strict=False))
        except ValueError:
            continue
    return out


def seconds(text):
    """`97 days, 1 hour, 1 minute, 41 seconds ago`를 초로."""
    parts = re.findall(r"(\d{1,6}) (second|minute|hour|day|year)s?", text[:200])
    return sum(int(n) * UNITS[unit] for n, unit in parts) if parts else 0 if text.startswith("Now") else -1


class Look:
    def __init__(self, today):
        self.found, self.tunnels, self.live, self.kinds, self.notes, self.today = {}, [], [], [], [], today

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.setdefault((severity, title), Finding(severity, title, [], why, fix, good))
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    def read(self, place, first, rows):
        text = "\n".join(rows)
        if is_wg_conf(rows):
            self.kinds.append("WireGuard 설정")
            self.read_conf(place, first, rows)
        elif is_wg_show(rows):
            self.kinds.append("wg show의 결과")
            self.read_show(place, first, rows)
        elif is_dump(rows):
            self.kinds.append("wg show dump의 결과")
            self.read_dump(place, first, rows)
        elif is_ovpn(text):
            self.kinds.append("OpenVPN 설정")
            look_ovpn(self, place, first, text)

    # ---- WireGuard를 읽기 ----

    def read_conf(self, place, first, rows):
        tunnel, here, above = Tunnel(place, at=first), None, ""
        self.tunnels.append(tunnel)
        for no, row in enumerate(rows, first):
            code, mark, comment = row.partition("#")
            code, comment = code.strip(), comment.strip(" #\t")
            label = re.sub(r"^(?:name|friendly_name|client|user|이름)\s{0,5}[=:]\s{0,5}", "", comment[:200], flags=re.I).strip()
            label = "" if SETTING.fullmatch(label) or SECTION.search(label) else label
            if not code:
                if label and here and not here.name and not here.key and not here.ips:
                    here.name = label
                elif label:
                    above = label
                continue
            if m := SECTION.fullmatch(code):
                here = None
                if m[1].lower() == "peer":
                    here = Peer(no, place, False, name=label or above)
                    tunnel.peers.append(here)
                above = ""
            elif m := SETTING.fullmatch(code):
                name, value = m[1].lower(), m[2].strip()
                above = ""
                if not here:
                    tunnel.values.append((no, name, value))
                    if name == "privatekey":
                        tunnel.mine = public_of(value)
                elif name == "publickey":
                    here.key = value if KEY.fullmatch(value) else ""
                    here.name = here.name or label
                elif name == "allowedips":
                    here.ips += networks(value)
                    here.name = here.name or label
                elif name == "endpoint":
                    here.endpoint = clean(value, 80)

    def read_show(self, place, first, rows):
        here = None
        for no, row in enumerate(rows, first):
            name, _, value = row.strip().partition(": ")
            if name == "interface":
                here = None
            elif name == "peer":
                here = Peer(no, place, True, value.strip() if KEY.fullmatch(value.strip()) else "", age=-2)
                self.live.append(here)
            elif here and name == "allowed ips":
                here.ips = networks(value)
            elif here and name == "endpoint":
                here.endpoint = clean(value, 80)
            elif here and name == "latest handshake":
                here.age = seconds(value)

    def read_dump(self, place, first, rows):
        for no, row in enumerate(rows, first):
            cells = row.strip().split("\t")[-8:]
            if len(cells) == 8 and KEY.fullmatch(cells[0]) and cells[4].isdigit():
                at = int(cells[4])
                self.live.append(Peer(no, place, True, cells[0], ips=networks(cells[3]), endpoint="" if cells[2] == "(none)" else clean(cells[2], 80), age=max(self.today - at, 0) if at else -2))

    # ---- WireGuard에서 찾기 ----

    def look_wg(self):
        owners = defaultdict(list)
        for tunnel in self.tunnels:
            if tunnel.mine:
                owners[tunnel.mine].append(tunnel)
            server = len(tunnel.peers) > 1 or bool(tunnel.all("listenport")) and not any(p.endpoint for p in tunnel.peers)
            self.look_interface(tunnel, server)
            if server:
                self.look_peers(tunnel.peers)
            elif tunnel.peers:
                self.look_client(tunnel)
        for key, same in owners.items():
            for tunnel in same if len(same) > 1 else []:
                self.tell(HIGH, "여러 파일이 같은 비밀 열쇠를 씀", f"{clean(tunnel.place, 80) or '파일'}  공개 열쇠 {key}", "한 설정을 복사해 여러 기기에 넣은 것입니다. 서버는 마지막에 말한 기기에게만 답하므로 서로 끊기고, 하나를 잃어버리면 모두 막아야 합니다. 누가 접속했는지도 가릴 수 없습니다.",
                          "기기마다 `wg genkey`로 열쇠를 새로 만들고 주소도 따로 줍니다.")
        self.look_peers(self.live)
        self.look_live()

    def look_interface(self, tunnel, server):
        for name in ("preup", "postup", "predown", "postdown"):
            for no, value in tunnel.all(name):
                row = f"{no}번째 줄  {name}: {say(value, 200)}"
                if self.run(row, value, "VPN을 켜고 끌 때마다 관리자 권한으로 실행됩니다. 접속은 멀쩡히 되므로 알아채기 어렵습니다."):
                    continue
                if name == "postup" and server and re.search(r"-j\s{1,5}MASQUERADE", value) and re.search(r"FORWARD(?:\s{1,5}\d{1,3})?\s{1,5}-i\s{1,5}\S{1,20}\s{1,5}-j\s{1,5}ACCEPT", value):
                    self.tell(LOW, "들어온 사람은 안쪽 어디든 감", row, "VPN에서 온 것이면 가는 곳을 가리지 않고 통과시키고, 서버의 주소로 바꿔 내보냅니다. 잃어버린 노트북 한 대로 안쪽의 모든 서버에 닿고, 안쪽 서버의 기록에는 VPN 서버의 주소만 남습니다.",
                              "사람마다 갈 수 있는 곳과 포트를 정해 그것만 통과시킵니다. 인터넷으로만 내보내는 VPN이라면 안쪽 주소를 막습니다.", "PostUp = iptables -A FORWARD -i %i -d 192.168.0.10 -p tcp --dport 443 -j ACCEPT\nPostUp = iptables -A FORWARD -i %i -j DROP")

    def look_peers(self, peers):
        if len(peers) < 2:
            return
        exact, seen = {}, {}
        for p in peers:
            if p.key and p.key in seen:
                self.tell(MIDDLE, "같은 열쇠가 두 번 적힘", f"{seen[p.key].said}\n{p.said}", "WireGuard는 열쇠로 사람을 가립니다. 같은 열쇠는 한 사람이므로 뒤에 적은 주소만 남고 앞의 것은 사라집니다.", "사람마다 열쇠를 따로 만듭니다.")
            seen.setdefault(p.key, p)
            for net in p.ips:
                if net in exact and exact[net] is not p:
                    self.tell(HIGH, "두 사람에게 같은 주소를 줌", f"{exact[net].said}\n{p.said}", "주소 하나는 한 사람만 가집니다. 나중에 적은 쪽이 가져가고 앞사람은 붙어 있어도 아무 데도 닿지 못합니다. 안쪽 서버의 기록에는 주소만 남으므로 앞사람이 한 일로 보입니다. 잘못 적은 것일 수도 있고, 남의 이름으로 다니려고 넣은 것일 수도 있습니다.",
                              "사람마다 다른 주소를 `/32`로 주고, 뒤의 줄을 누가 왜 넣었는지 확인합니다.", "[Peer]\n# 이민지, 노트북\nPublicKey = …\nAllowedIPs = 10.8.0.7/32")
                exact[net] = p
            for net in p.ips:
                if net.prefixlen == 0:
                    self.tell(MIDDLE, "한 사람에게 모든 주소를 줌", p.said, "서버에서 `AllowedIPs`는 그 사람이 쓸 수 있는 주소입니다. 모든 주소를 주면 다른 사람인 척 보낼 수 있고, 서버가 바깥으로 보낼 것도 그 사람에게 갑니다. 사용자 쪽 설정을 서버에 옮겨 적으면 이렇게 됩니다.",
                              "서버에는 그 사람의 주소 하나만 `/32`로 적습니다. `0.0.0.0/0`은 사용자 쪽 파일에 적는 것입니다.", "AllowedIPs = 10.8.0.7/32")
        rest = [(net, p) for p in peers for net in p.ips if net.prefixlen][:3000]
        wide = [(net, p) for net, p in rest if net.num_addresses > 1][:100]
        for net, p in wide:
            inside = next((q for small, q in rest if q is not p and small.version == net.version and small != net and small.subnet_of(net)), None)
            if inside:
                self.tell(MIDDLE, "한 사람의 범위에 다른 사람의 주소가 들어 있음", f"{p.said}\n{inside.said}", "더 좁게 적은 쪽이 이기므로 지금은 섞이지 않습니다. 하지만 좁은 쪽을 지우거나 아직 아무도 쓰지 않는 주소로는 이 사람이 다른 사람인 척할 수 있습니다.", "한 사람에게는 `/32` 하나만 줍니다. 건물끼리 잇는 것이면 서로 겹치지 않는 범위를 씁니다.")
        if not any(p.live for p in peers):
            for p in peers:
                if not p.name:
                    self.tell(LOW, "누구인지 적지 않은 사용자", p.said, "열쇠만 보고는 누구의 기기인지 알 수 없습니다. 직원이 나갔을 때 어느 것을 지울지 모르고, 몰래 넣은 줄도 눈에 띄지 않습니다.", "`[Peer]` 아래에 이름, 기기, 넣은 날짜를 적습니다. 주인을 찾지 못하면 지웁니다.")

    def look_live(self):
        names = {p.key: p.name for t in self.tunnels for p in t.peers if p.key}
        for p in self.live:
            p.name = p.name or names.get(p.key, "")
            if names and p.key and p.key not in names:
                self.tell(HIGH, "설정 파일에 없는 사용자가 있음", p.said + (f"  {p.endpoint}" if p.endpoint else ""), "지금 돌고 있는 VPN에는 있는데 파일에는 없습니다. `wg set`으로 바로 넣으면 파일에는 남지 않고, 서버를 다시 켜면 사라집니다. 파일을 고치고 아직 적용하지 않았거나 다른 VPN의 파일을 넣어도 이렇게 보입니다.",
                          "누가 넣었는지 명령 기록과 `sudo` 기록에서 찾습니다. 모르는 것이면 접속한 곳의 주소를 적어 두고 `wg set wg0 peer 열쇠 remove`로 끊습니다.")
            if not p.ips:
                self.tell(MIDDLE, "주소를 모두 빼앗긴 사용자", p.said, "붙어 있어도 아무 데도 닿지 못합니다. 같은 주소를 다른 사람에게 주면 앞사람은 이렇게 됩니다.", "설정 파일에서 이 사람의 주소를 찾아, 지금 그 주소를 가진 사람이 누구인지 봅니다.")
            if p.age >= IDLE:
                self.tell(MIDDLE, "오래 쓰지 않은 사용자", f"{p.said}  {p.age // 86400:.0f}일 전", "나간 직원이나 버린 기기의 열쇠일 수 있습니다. WireGuard에는 비밀번호도 기한도 없어서, 파일만 있으면 몇 년 뒤에도 들어옵니다.", "주인에게 묻고, 쓰지 않으면 지웁니다. 석 달마다 이 목록을 확인합니다.")
            elif p.age == -2:
                self.tell(LOW, "한 번도 접속하지 않은 사용자", p.said, "서버를 켠 뒤로 접속한 적이 없습니다. 서버를 방금 다시 켰다면 모두 이렇게 보입니다.", "쓰지 않는 것이면 지웁니다.")

    def look_client(self, tunnel):
        peer = tunnel.peers[0]
        whole = {net.version for net in peer.ips if net.prefixlen == 0} | ({4} if {"0.0.0.0/1", "128.0.0.0/1"} <= set(map(str, peer.ips)) else set())
        if 4 not in whole:
            return
        if 6 not in whole:
            self.tell(LOW, "IPv6는 VPN을 거치지 않음", peer.said, "모든 IPv4는 VPN으로 가지만 IPv6는 지금 쓰는 인터넷으로 바로 나갑니다. 카페의 무선 인터넷이 IPv6를 주면 그쪽으로 가는 접속은 보호받지 못합니다.", "`::/0`도 함께 적습니다. 서버가 IPv6를 내보내지 않으면 그 접속은 막히고, 대개 IPv4로 다시 갑니다.", "AllowedIPs = 0.0.0.0/0, ::/0")
        if not tunnel.all("dns"):
            self.tell(LOW, "이름을 묻는 곳을 정하지 않음", f"{tunnel.at}번째 줄부터  [Interface]에 DNS가 없음", "모든 접속을 VPN으로 보내면서 이름은 어디에 물을지 적지 않았습니다. 같은 무선 인터넷의 공유기에 바로 물으면 어디에 가는지 그대로 보입니다.", "VPN 안쪽의 DNS 서버를 적습니다.", "[Interface]\nDNS = 10.8.0.1")

    def run(self, row, command, when):
        looked = look_command(command)
        bad = [i for i in looked.issues if i.severity == HIGH] if looked else []
        if bad or re.search(r"/dev/shm/|/tmp/|\bcurl\b|\bwget\b|\bbase64\b", command):
            self.tell(HIGH, "VPN과 함께 수상한 명령을 실행함", row, (f"{bad[0].title}. " if bad else "") + when, "직접 적은 것이 아니면 사본을 남기고 지웁니다. 받은 설정 파일은 쓰기 전에 이런 줄이 있는지 먼저 읽습니다.")
            return True
        return False


# ---- OpenVPN ----

def blocks(rows):
    """`<key>`처럼 파일 안에 넣은 것: 이름 → (첫 줄, 끝 줄). 닫지 않았으면 끝까지로 본다."""
    found, at = [], 0
    while at < len(rows):
        name = rows[at].strip()
        if re.fullmatch(r"<[a-z][a-z0-9-]{1,30}>", name) and name != "<connection>":
            end = next((n for n in range(at + 1, len(rows)) if rows[n].strip() == f"</{name[1:]}"), len(rows))
            found.append((name[1:-1], at, end))
            at = end
        at += 1
    return found


def ovpn_rows(text, first=1):
    """(줄, 이름, 값들, 원래 글). 안에 든 인증서와 열쇠는 건너뛴다."""
    rows = text.split("\n")
    for _name, at, end in blocks(rows):
        rows[at:end + 1] = [""] * (min(end + 1, len(rows)) - at)
    for no, row in enumerate(rows, first):
        row = row.strip()[:3000]
        if not row or row[0] in "#;<":
            continue
        words = [a or b or c for a, b, c in re.findall(r"\"([^\"]*)\"|'([^']*)'|([^\s\"']+)", re.split(r"\s[#;]", row)[0])]
        if words:
            yield no, words[0].removeprefix("--").lower(), words[1:], row


def is_ovpn(text):
    names = {name for _no, name, _v, _r in ovpn_rows(text[:200_000])}
    return len(names & OVPN) >= 3 and bool(names & {"remote", "server", "server-bridge", "ifconfig", "tls-server", "secret"}) and len(names & OVPN) * 2 >= len(names)


def look_ovpn(look, place, first, text):
    said = defaultdict(list)
    inline = {name: first + at for name, at, _end in blocks(text.split("\n"))}
    for no, name, values, row in ovpn_rows(text, first):
        said[name].append((no, values, f"{no}번째 줄  {clean(place, 60) + '  ' if place else ''}{say(row, 200)}"))

    def value(name):
        return said[name][0][1][0] if name in said and said[name][0][1] else ""

    def rows(name):
        return said.get(name, [])
    server = any(n in said for n in ("server", "server-bridge", "tls-server"))
    client = any(n in said for n in ("client", "tls-client"))
    if client and not any(n in said for n in ("remote-cert-tls", "remote-cert-eku", "verify-x509-name", "ns-cert-type", "tls-verify", "tls-remote", "peer-fingerprint")) and not value("setenv").startswith("CLIENT_CERT"):
        no = (rows("client") or rows("tls-client"))[0][2]
        look.tell(MIDDLE, "상대가 서버인지 확인하지 않음", f"{no}\n(remote-cert-tls가 없음)", "같은 곳에서 인증서를 받은 사람이면 누구든 서버인 척할 수 있습니다. 직원 한 사람의 인증서로 카페에서 다른 직원의 접속을 받아 볼 수 있습니다. OpenVPN도 켤 때 이것을 경고합니다.",
                  "`remote-cert-tls server`를 적습니다. 서버의 인증서에 서버용이라는 표시가 있어야 합니다. 이름까지 정하려면 `verify-x509-name`을 함께 씁니다.", "remote-cert-tls server\nverify-x509-name vpn.shop.example name")
    for no, values, row in rows("verify-client-cert") + rows("client-cert-not-required"):
        if not values or values[0] == "none":
            asks = "auth-user-pass-verify" in said or "plugin" in said
            look.tell(MIDDLE if asks else HIGH, "인증서 없이 비밀번호만으로 들어옴" if asks else "아무나 들어오는 VPN", row, "비밀번호를 맞히거나 속여서 알아내면 어느 컴퓨터에서든 들어옵니다." if asks else "인증서를 보지 않고 비밀번호를 묻는 설정도 없습니다.", "인증서와 비밀번호를 함께 받습니다. 비밀번호만 받아야 하면 2단계 인증을 붙입니다.", "verify-client-cert require")
    for no, values, row in rows("duplicate-cn"):
        look.tell(MIDDLE, "한 인증서로 여럿이 함께 들어옴", row, "같은 인증서를 여러 사람이 동시에 쓸 수 있습니다. 누가 들어왔는지 가릴 수 없고, 훔친 인증서를 주인과 함께 써도 티가 나지 않습니다.", "사람마다, 기기마다 인증서를 만들고 이 줄을 지웁니다.")
    for name in ("data-ciphers", "ncp-ciphers", "data-ciphers-fallback", "cipher"):
        for no, values, row in rows(name):
            words = " ".join(values)
            if re.search(r"(?:^|:)none(?:$|:)", words, re.I):
                look.tell(HIGH, "암호화하지 않는 VPN", row, "오가는 것이 그대로 보입니다. 상대도 받아들이면 암호화 없이 이어집니다. OpenVPN도 '제발 다시 생각하라'고 경고합니다.", "이 줄을 지웁니다. 새 판은 알아서 AES-GCM을 고릅니다.", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
            elif WEAK.search(words):
                look.tell(MIDDLE if name != "cipher" else LOW, "오래된 암호를 받아들임", row, "64비트씩 묶는 옛 암호입니다. 같은 접속으로 많은 자료가 오가면 내용을 조금씩 알아낼 수 있습니다(SWEET32)." + (" 2.6판은 이 줄을 무시하지만 2.4판과 이어지면 쓰입니다." if name == "cipher" else ""), "양쪽을 2.5판 이상으로 올리고 이 줄을 지웁니다.", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
    for no, values, row in rows("secret"):
        look.tell(MIDDLE, "오래된 열쇠 하나를 함께 씀", row, "양쪽이 같은 열쇠를 바꾸지 않고 씁니다. 이 파일이 한 번 새면 예전에 엿들어 둔 것까지 모두 풀립니다. 2.7판부터는 이 방식이 없어집니다.", "인증서를 쓰거나, 둘만 잇는 것이면 `peer-fingerprint`나 WireGuard로 바꿉니다.")
    for no, values, row in rows("tls-version-min"):
        if values and values[0] in ("1.0", "1.1"):
            look.tell(LOW, "오래된 TLS를 받아들임", row, "TLS 1.0과 1.1은 2021년에 쓰지 않기로 정한 판입니다.", "이 줄을 지우거나 `1.2`로 올립니다.", "tls-version-min 1.2")
    packs = [r for r in rows("comp-lzo") if r[1][:1] != ["no"]] + [r for r in rows("compress") if r[1] and not r[1][0].startswith(("stub", "migrate"))] + [r for r in rows("allow-compression") if r[1][:1] == ["yes"]]
    for no, values, row in packs:
        look.tell(MIDDLE if row.find("allow-compression") > 0 else LOW, "줄인 다음 암호화함", row, "줄어든 크기를 보고 안의 내용을 알아맞히는 공격(VORACLE)이 있습니다. 2.5판부터는 받기만 하고 보낼 때는 줄이지 않습니다.", "양쪽에서 함께 지웁니다. 한쪽만 지우면 이어지지 않을 수 있습니다.")
    for no, values, row in rows("management"):
        if values and values[1:2] != ["unix"] and values[0] not in ("127.0.0.1", "localhost", "::1", "tunnel") and not values[0].startswith("/"):
            locked = len(values) > 2
            look.tell(MIDDLE if locked else HIGH, "관리하는 문을 바깥에 엶", row, "이 문으로 들어온 사람은 접속한 사람을 보고 끊고, 설정에 따라 비밀번호를 받아 볼 수도 있습니다. 암호화하지 않습니다." + ("" if locked else " 비밀번호도 정하지 않았습니다."), "`127.0.0.1`이나 유닉스 소켓에서만 기다립니다.", "management /run/openvpn/admin.sock unix")
    if value("script-security") == "3":
        look.tell(MIDDLE, "비밀번호를 환경 변수로 넘김", rows("script-security")[0][2], "실행하는 스크립트에 사용자의 비밀번호를 환경 변수로 넘깁니다. 같은 서버의 다른 프로그램이나 기록에 남을 수 있습니다.", "`auth-user-pass-verify`를 `via-file`로 바꾸고 `script-security 2`로 내립니다.", "script-security 2\nauth-user-pass-verify /etc/openvpn/check.sh via-file")
    allowed = value("script-security") in ("2", "3")
    for name in SCRIPTS:
        for no, values, row in rows(name):
            if not look.run(row, " ".join(values), "VPN이 이어질 때마다 실행됩니다. 서버에서는 관리자 권한일 때가 많습니다.") and client and allowed and name in ("up", "down", "route-up", "ipchange") and "update-resolv-conf" not in row and "update-systemd-resolved" not in row:
                look.tell(MIDDLE, "설정을 열면 프로그램이 실행됨", row, "`script-security 2`와 함께 적으면 접속할 때 내 컴퓨터에서 이 프로그램이 실행됩니다. 남이 준 `.ovpn` 파일은 문서가 아니라 프로그램처럼 다뤄야 합니다.", "내가 적은 줄이 아니면 지웁니다. 준 사람에게 무엇을 하는 것인지 묻습니다.")
    for no, values, row in rows("auth-user-pass"):
        if values:
            look.tell(LOW, "비밀번호를 파일에 적어 둠", row, "파일을 가져간 사람은 인증서와 비밀번호를 한꺼번에 얻습니다. 두 가지를 확인하는 뜻이 없어집니다.", "파일 이름을 지우면 접속할 때 묻습니다. 사람이 없는 서버라면 본인만 읽는 파일(`600`)로 둡니다.", "auth-user-pass\nauth-nocache")
    if "auth-user-pass" in inline:
        look.tell(MIDDLE, "비밀번호를 파일에 적어 둠", f"{inline['auth-user-pass']}번째 줄부터  <auth-user-pass> ****", "설정 파일 하나에 인증서, 열쇠, 비밀번호가 모두 있습니다. 이 파일을 메일로 보내면 받은 사람은 누구든 들어옵니다.", "비밀번호는 빼고 접속할 때 묻게 합니다.", "auth-user-pass")
    for no, values, row in rows("client-to-client"):
        look.tell(LOW, "들어온 사람끼리 서로 닿음", row, "OpenVPN이 안에서 바로 이어 주므로 서버의 방화벽 규칙을 거치지 않습니다. 감염된 노트북 한 대가 다른 노트북을 바로 두드립니다.", "이 줄을 지우고, 필요한 것만 방화벽에서 엽니다.")
    if server:
        if "crl-verify" not in said and "peer-fingerprint" not in said:
            look.notes.append("`crl-verify`가 없습니다. 인증서는 정한 날까지 살아 있어서, 나간 직원의 것을 막으려면 이 목록이 있어야 합니다.")
        if not {"tls-auth", "tls-crypt", "tls-crypt-v2"} & (set(said) | set(inline)):
            look.notes.append("`tls-crypt`가 없습니다. 있으면 열쇠가 없는 사람의 접속은 답도 하지 않아, 바깥에서 VPN이 있는지조차 알기 어렵습니다.")
    if "key" in inline or "pkcs12" in inline:
        look.notes.append(f"{inline.get('key') or inline['pkcs12']}번째 줄부터 비밀 열쇠가 들어 있습니다. 이 파일을 가진 사람은 그 사람으로 들어옵니다. 메신저나 메일로 보낸 적이 있으면 인증서를 새로 만듭니다.")


# ---- 무엇인지 알아보기 ----

def is_wg_conf(rows):
    heads = [r.strip().lower() for r in rows if SECTION.fullmatch(r.split("#")[0].strip())]
    names = {m[1].lower() for r in rows if (m := SETTING.fullmatch(r.strip()[:5000]))}
    return bool(heads) and bool(names & {"privatekey", "publickey", "allowedips", "listenport"})


def is_wg_show(rows):
    text = "\n".join(rows[:400])
    return bool(re.search(r"^(?:interface|peer): \S+\n  (?:public key|private key|preshared key|endpoint|allowed ips|listening port): ", text, re.M))


def is_dump(rows):
    return any(len(c := r.strip().split("\t")) in (8, 9) and KEY.fullmatch(c[-8]) and c[-4].isdigit() for r in rows[:50])


def files(text):
    """`==> 이름 <==`으로 나눈 파일. (이름, 첫 줄의 번호, 줄들)"""
    out, place, first, rows = [], "", 1, []
    for no, row in enumerate(text.split("\n")[:MAX_ROWS], 1):
        row = row.rstrip("\r")
        if m := HEADING.fullmatch(row.strip()):
            out.append((place, first, rows))
            place, first, rows = m[1], no + 1, []
        else:
            rows.append(row[:6000])
    return [f for f in [*out, (place, first, rows)] if any(r.strip() for r in f[2])][:500]


def split_show(place, first, rows):
    """설정 뒤에 `wg show`를 이어 붙였으면 나눈다."""
    at = next((i for i, r in enumerate(rows) if re.match(r"interface: \S", r)), 0)
    return [(place, first, rows[:at]), ("", first + at, rows[at:])] if at else [(place, first, rows)]


def pieces(text):
    return [part for f in files(text) for part in split_show(*f) if any(r.strip() for r in part[2])]


def is_vpn(text):
    return any(is_wg_conf(rows) or is_wg_show(rows) or is_dump(rows) or is_ovpn("\n".join(rows)) for _place, _first, rows in pieces(text[:300_000])[:20])


def look_vpn(text, today=None):
    look = Look(today or time.time())
    for place, first, rows in pieces(text[:MAX_TEXT].replace("\0", "")):
        look.read(place, first, rows)
    if not look.kinds:
        raise ValueError("VPN 설정을 찾지 못했습니다. WireGuard의 `.conf`나 `wg show`의 결과, OpenVPN의 `.conf`나 `.ovpn`의 내용을 넣어 주세요.")
    look.look_wg()
    if any(t.mine for t in look.tunnels):
        look.notes.append("비밀 열쇠가 든 설정 파일입니다. WireGuard에는 비밀번호가 없어서 이 파일이 곧 출입증입니다. `chmod 600`으로 본인만 읽게 하고, 다른 곳에 보인 적이 있으면 새로 만듭니다.")
    peers = look.live or [p for t in look.tunnels for p in t.peers]
    shown = [(p, clean(p.name, 60) or "모름", ", ".join(map(str, p.ips[:6])) or "없음", p.endpoint or "모름", "모름" if p.age == -1 else "없음" if p.age == -2 else ago(p.age)) for p in peers[:300]]
    return Looked(list(dict.fromkeys(look.kinds)), sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), shown, list(dict.fromkeys(look.notes)))


def ago(n):
    return f"{n // 86400:.0f}일 전" if n >= 86400 else f"{n // 3600:.0f}시간 전" if n >= 3600 else f"{n // 60:.0f}분 전" if n >= 60 else "방금"


# ---- 예제 ----

def made(seed):
    """연습용 비밀 열쇠. 실행할 때마다 같은 값이 나온다."""
    raw = bytearray(hashlib.sha256(f"lab vpn {seed}".encode()).digest())
    raw[0] &= 248
    raw[31] = raw[31] & 127 | 64
    return base64.b64encode(bytes(raw)).decode()


def shared(seed):
    return public_of(made(seed))


COMMAND = "sudo sh -c 'tail -n +1 /etc/wireguard/*.conf; wg show' > vpn.txt"


def sample_wg():
    return f"""\
==> /etc/wireguard/wg0.conf <==
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = {made('server')}
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE

[Peer]
# 이민지, 노트북
PublicKey = {shared('minji')}
AllowedIPs = 10.8.0.7/32

[Peer]
# 창고 태블릿
PublicKey = {shared('tablet')}
AllowedIPs = 0.0.0.0/0

[Peer]
PublicKey = {shared('extra')}
AllowedIPs = 10.8.0.7/32

==> wg show <==
interface: wg0
  public key: {shared('server')}
  private key: (hidden)
  listening port: 51820

peer: {shared('extra')}
  endpoint: 198.51.100.44:40112
  allowed ips: 10.8.0.7/32
  latest handshake: 1 minute, 16 seconds ago
  transfer: 1.43 MiB received, 2.10 GiB sent

peer: {shared('minji')}
  endpoint: 203.0.113.20:51123
  allowed ips: (none)
  latest handshake: 41 seconds ago
  transfer: 12.20 KiB received, 3.10 KiB sent

peer: {shared('tablet')}
  allowed ips: 0.0.0.0/0
  latest handshake: 97 days, 1 hour, 1 minute, 41 seconds ago
  transfer: 148 B received, 92 B sent
"""


SAMPLE_OVPN = """\
# 새로 온 직원에게 보내는 파일
client
dev tun
proto udp
remote vpn.shop.example 1194
nobind
persist-key
persist-tun
data-ciphers AES-256-GCM:BF-CBC
comp-lzo yes
auth-user-pass pass.txt
script-security 2
up /opt/vpn/start.sh
ca ca.crt
cert staff.crt
key staff.key
"""


def register(app):
    @app.route("/tools/vpn", methods=["GET", "POST"])
    def vpn_tool():
        looked = error = None
        if request.method == "POST":
            text = {"wg": sample_wg(), "ovpn": SAMPLE_OVPN}.get(request.form.get("sample")) or sent_text()
            try:
                looked = look_vpn(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("vpn_tool.html", looked=looked, error=error, command=COMMAND)
