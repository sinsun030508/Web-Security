"""패킷 자동 분석: 사내망에서 남의 이름을 제 것이라고 답하는 컴퓨터와, 그곳으로 넘어간 윈도우 로그인을 찾는다.

윈도우는 DNS에 없는 이름을 옆 컴퓨터들에게 물어본다(LLMNR, NBNS, mDNS). 답이 맞는지는 확인하지 않는다.
로그인에 쓴 값은 보여 주지 않고, 아이디는 앞의 두 글자만 보인다.
"""

import base64
import binascii
import ipaddress
import re
import struct
from collections import defaultdict

from lab.pcap_base import clean
from lab.pcap_remote import LOOKED, NTLM, number, packet
from lab.pcap_rules import _dns_name

KINDS = {5355: "LLMNR", 137: "NBNS", 5353: "mDNS"}
FEW = 3  # 한 컴퓨터가 이름을 몇 가지까지 가질 수 있다. 이보다 많으면 알린다
UUID = re.compile(r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}")  # 브라우저가 주소를 숨기려고 만드는 이름
FIX = ("이름을 옆 컴퓨터에게 묻는 기능(LLMNR, NBNS)을 끕니다. 이름은 사내 DNS로만 찾게 합니다. 끄기 전에, 이름으로 찾던 옛 복합기나 저장 장치가 DNS에 있는지 확인합니다. "
       "답한 컴퓨터는 네트워크에서 떼고 누가 쓰는 것인지, 무엇이 돌고 있는지 봅니다.")
BAD = "# 윈도우의 기본값: DNS에 없는 이름을 옆 컴퓨터들에게 묻는다"
GOOD = """$key = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient'
New-Item $key -Force | Out-Null
Set-ItemProperty $key EnableMulticast 0 -Type DWord          # LLMNR 끄기
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' |
  Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 }   # NBNS 끄기"""


def netbios(raw) -> tuple[str, int]:
    """두 글자로 나눠 적은 NetBIOS 이름을 (이름, 종류)로."""
    text = bytes((a - 65 << 4) + b - 65 & 255 for a, b in zip(raw[::2], raw[1::2]))
    return text[:15].decode("latin-1").strip(" \0"), text[15]


def nbns_answers(data):
    """NBNS의 '그 이름은 나'라는 답."""
    flags, _asked, count = struct.unpack_from("!HHH", data, 2)
    # 답(0x8000)이고, 묻는 일(이름 등록이 아님)이고, 오류가 아닌 것
    if not flags & 0x8000 or flags & 0x780F or not count or data[12] != 32:
        return
    name, kind = netbios(data[13:45])
    pos = 46
    rtype, _class, _ttl, size = struct.unpack_from("!HHIH", data, pos)
    if rtype != 0x20 or kind not in (0, 0x20):
        return
    for at in range(pos + 10, min(pos + 10 + size, len(data)) - 5, 6):
        if not data[at] & 0x80:  # 작업 그룹처럼 여럿이 함께 쓰는 이름은 뺀다
            yield name, str(ipaddress.IPv4Address(data[at + 2:at + 6]))


def dns_answers(data):
    """LLMNR과 mDNS의 답에서 (이름, 주소)."""
    flags, asked, answers, extra, more = struct.unpack_from("!HHHHH", data, 2)
    if not flags & 0x8000 or flags & 0xF:
        return
    pos = 12
    for _ in range(min(asked, 20)):
        pos = _dns_name(data, pos)[1] + 4
    for _ in range(min(answers + extra + more, 60)):
        name, pos = _dns_name(data, pos)
        kind, _class, ttl, size = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        if (kind, size) in ((1, 4), (28, 16)) and ttl:
            yield name, str(ipaddress.ip_address(data[pos:pos + size]))
        pos += size


def short(name) -> str:
    """세 가지 방법에서 같은 이름을 같게."""
    name = name.upper().rstrip(".")
    return name[:-6] if name.endswith(".LOCAL") else name


def find_claims(packets) -> dict:
    """{답에 적힌 주소: {이름: [(패킷, 방법)]}}"""
    claims = defaultdict(lambda: defaultdict(list))
    for p in packets:
        if p.proto != "UDP" or p.sport not in KINDS:
            continue
        try:
            for name, address in (nbns_answers if p.sport == 137 else dns_answers)(p.payload):
                name = short(name)
                if name and not UUID.fullmatch(name) and not name.endswith(".ARPA"):
                    claims[address][name].append((p, KINDS[p.sport]))
        except (struct.error, IndexError, ValueError):
            continue
    return claims


def http_logins(messages):
    """(패킷 번호, 때, 보낸 곳, 받는 주소, 아이디)"""
    for m in messages:
        for name, value in m.headers:
            if name.lower() in ("authorization", "proxy-authorization") and (found := re.match(r"(?:NTLM|Negotiate)\s+([A-Za-z0-9+/]{40,8000}={0,2})\s*\Z", value, re.I)):
                try:
                    raw = base64.b64decode(found[1])
                except (binascii.Error, ValueError):
                    continue
                at = raw.find(NTLM)
                if at >= 0 and (who := person(raw, at)):
                    yield m.no, m.ts, m.client, m.server.rpartition(":")[0], who, "HTTP"


def stream_logins(stream, chunks):
    """파일 공유처럼 NTLM을 그대로 담는 말(SMB, SQL 서버, LDAP 등)의 로그인."""
    if not chunks[True]:
        return
    data, ends = chunks[True][0]
    at = data.find(NTLM, 0, LOOKED)
    while at >= 0:
        if who := person(data, at):
            no = packet(ends, at)
            yield no, next(p.ts for _end, p in ends if p.no == no), stream.client[0], stream.server[0], who, "파일 공유" if stream.server[1] in (445, 139) else f"{stream.server[1]}번 포트"
        at = data.find(NTLM, at + 1, LOOKED)


def person(data, at) -> str:
    """로그인하려는 아이디. 비어 있거나 비밀번호로 만든 답이 없으면 빈 글."""
    size, start = number(data, at + 36), at + number(data, at + 40, 4)
    if not size or not number(data, at + 20):
        return ""
    raw = data[start:start + size][:200]
    return raw.decode("utf-16-le" if number(data, at + 60, 4) & 1 else "latin-1", "replace")


def hidden(who) -> str:
    return clean(who[:2], 2) + "*" * min(max(len(who) - 2, 1), 8)


def find_names(packets, logins, out):
    """logins: 캡처 전체에서 본 윈도우 로그인."""
    suspects = []
    for address, names in find_claims(packets).items():
        if len(names) <= FEW and "WPAD" not in names:
            continue
        rows = sorted(((p, kind, name) for name, found in names.items() for p, kind in found), key=lambda row: row[0].no)
        # 같은 컴퓨터가 IPv4와 IPv6으로 함께 답하면 한 묶음으로 본다.
        same = next((s for s in suspects if len(s["names"] & names.keys()) * 2 >= len(names)), None)
        if same:
            same["at"].add(address)
            same["at"].update(p.src for p, _kind, _name in rows)
            same["names"] |= names.keys()
            same["rows"] = sorted(same["rows"] + rows, key=lambda row: row[0].no)
            continue
        suspects.append({"at": {address, *(p.src for p, _kind, _name in rows)}, "main": address, "names": set(names), "rows": rows})
    for suspect in suspects[:20]:
        rows, main, wpad = suspect["rows"], suspect["main"], "WPAD" in suspect["names"]
        shown = list(dict.fromkeys(name for _p, _kind, name in rows))
        kinds = "/".join(dict.fromkeys(kind for _p, kind, _name in rows))
        began = rows[0][0].ts
        for p, _kind, _name in rows[:50]:
            out.add(("names", main), p.no, f"{len(shown)}가지 이름을 {main}이라고 답함: {', '.join(clean(n, 40) for n in shown[:6])}{' …' if len(shown) > 6 else ''}",
                    severity="높음" if wpad or len(shown) > 5 else "중간", title="남의 이름을 제 것이라고 답함(이름 속이기) 의심", where=f"{main} ({kinds})", actor=main,
                    why=("윈도우는 DNS에 없는 이름(잘못 친 이름, 없어진 서버)을 옆 컴퓨터들에게 묻고, 먼저 온 답을 그대로 믿습니다. 한 컴퓨터가 아무 이름에나 '나'라고 답하면 접속과 로그인이 모두 그리로 갑니다. "
                         + ("`WPAD`는 프록시 설정을 받아 오는 이름이라, 이것을 속이면 웹 접속 전체가 그 컴퓨터를 거칩니다. " if wpad else "")
                         + "한 서버에 별명을 여럿 붙였을 때도 이렇게 보일 수 있습니다."),
                    fix=FIX, filter="(llmnr || nbns || mdns) && " + f"ip{'v6' if ':' in rows[0][0].src else ''}.src == {rows[0][0].src}", bad=BAD, good=GOOD)
        for no, ts, client, server, who, way in sorted(logins):
            if server not in suspect["at"] or client in suspect["at"] or ts < began:
                continue
            out.add(("names-login", main), no, f"{client}의 {hidden(who)} 계정({way})", severity="높음", title="이름을 속인 컴퓨터로 윈도우 로그인이 넘어감", where=f"{client} → {main}", actor=main,
                    why="비밀번호로 만든 답(값은 가림)이 넘어갔습니다. 받은 쪽은 제 컴퓨터에서 비밀번호를 얼마든지 맞혀 볼 수 있고, 서명을 요구하지 않는 다른 서버에 그 자리에서 넘겨(릴레이) 이 사람으로 들어갈 수도 있습니다.",
                    fix="넘어간 계정의 비밀번호를 길고 새로운 것으로 바꿉니다. 그 시각 뒤에 이 계정으로 들어온 기록을 서버마다 찾습니다. 파일 공유의 서명을 꼭 요구하게 하면 넘겨 쓰는 것을 막습니다.",
                    filter=f"ntlmssp.messagetype == 3 && ip{'v6' if ':' in client else ''}.addr == {client}",
                    bad="Set-SmbServerConfiguration -RequireSecuritySignature $false", good="Set-SmbServerConfiguration -RequireSecuritySignature $true")
