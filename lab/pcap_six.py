"""패킷 자동 분석: IPv6의 설정을 나눠 주는 척하며 끼어드는 컴퓨터를 찾는다.

IPv4만 쓰는 사무실에서도 PC는 IPv6 설정을 늘 기다린다. 라우터 광고(RA)나 DHCPv6로 'DNS는 나'라고 알리면
PC는 그 뒤의 이름을 모두 그곳에 묻는다. 어느 쪽이 진짜인지는 캡처만으로 정할 수 없어, 서로 다른 점만 알린다.
"""

import ipaddress
import struct
from dataclasses import dataclass, field

from lab.pcap_reader import Packet

ADVERT = 134
FIX = ("답한 컴퓨터를 찾아 네트워크에서 떼고 무엇이 돌고 있는지 봅니다. 스위치에서 PC가 꽂힌 포트의 라우터 광고와 DHCPv6 답을 버리게 합니다(RA Guard, DHCPv6 Guard). "
       "IPv6를 쓰지 않는 사무실이라면 윈도우 방화벽에서 들어오는 라우터 광고와 DHCPv6를 막습니다. IPv6를 통째로 끄는 것은 마이크로소프트가 권하지 않습니다.")
BAD = "interface range GigabitEthernet1/0/1-24\n switchport mode access   ! 아무 PC나 라우터라고 말할 수 있다"
GOOD = """ipv6 nd raguard policy PC
 device-role host
ipv6 dhcp guard policy PC
 device-role client
interface range GigabitEthernet1/0/1-24
 switchport mode access
 ipv6 nd raguard attach-policy PC
 ipv6 dhcp guard attach-policy PC"""


@dataclass
class Teller:
    """설정을 나눠 준 곳 하나."""
    first: Packet
    frames: list[int] = field(default_factory=list)
    ways: list[str] = field(default_factory=list)
    router: bool = False  # 나를 거쳐 나가라고 했나
    pushy: bool = False  # 다른 라우터보다 먼저 쓰라고 했나
    prefixes: set[str] = field(default_factory=set)
    dns: set[str] = field(default_factory=set)


def read_advert(p, teller):
    """라우터 광고: p.head는 앞의 8바이트, p.payload는 그 뒤."""
    teller.router |= struct.unpack_from("!H", p.head, 6)[0] > 0
    teller.pushy |= p.head[5] >> 3 & 3 == 1
    data, pos = p.payload, 8
    while pos + 8 <= len(data):
        kind, size = data[pos], data[pos + 1] * 8
        if not size or pos + size > len(data):
            return
        if kind == 3 and size == 32:
            teller.prefixes.add(f"{ipaddress.IPv6Address(data[pos + 16:pos + 32])}/{data[pos + 2]}")
        elif kind == 25 and struct.unpack_from("!I", data, pos + 4)[0]:
            teller.dns |= {str(ipaddress.IPv6Address(data[at:at + 16])) for at in range(pos + 8, pos + size - 15, 16)}
        pos += size


def read_dhcp(data, teller) -> bool:
    """DHCPv6의 제안(2)이나 답(7)에 적힌 DNS 서버."""
    if len(data) < 4 or data[0] not in (2, 7):
        return False
    pos = 4
    while pos + 4 <= len(data):
        code, size = struct.unpack_from("!HH", data, pos)
        pos += 4
        if pos + size > len(data):
            break
        if code == 23:
            teller.dns |= {str(ipaddress.IPv6Address(data[at:at + 16])) for at in range(pos, pos + size - 15, 16)}
        pos += size
    return True


def find_tellers(packets) -> dict[str, Teller]:
    found = {}
    for p in packets:
        if p.proto == "ICMP" and p.head[:1] == bytes([ADVERT]) and ":" in p.src and len(p.head) == 8:
            way, teller = "라우터 광고", found.setdefault(p.src, Teller(p))
            read_advert(p, teller)
        elif p.proto == "UDP" and p.sport == 547 and p.dport == 546 and ":" in p.src:
            way, teller = "DHCPv6", found.get(p.src) or Teller(p)
            if not read_dhcp(p.payload, teller):
                continue
            found[p.src] = teller
        else:
            continue
        teller.frames.append(p.no)
        if way not in teller.ways:
            teller.ways.append(way)
    return found


def same_card(a, b) -> bool:
    """뒤의 64비트가 같으면 한 컴퓨터의 다른 주소로 본다."""
    return ipaddress.IPv6Address(a).packed[8:] == ipaddress.IPv6Address(b).packed[8:]


def find_six(packets, out):
    tellers = find_tellers(packets)
    main = next((src for src, t in tellers.items() if t.router), "")
    for src, t in list(tellers.items())[:50]:
        if src == main:
            continue
        mine = {d for d in t.dns if same_card(d, src)}
        real = tellers.get(main)
        proof = []
        if real and t.router and t.prefixes and not t.prefixes & real.prefixes:
            proof.append(f"{main}과 다른 주소 묶음을 나눠 줌: {', '.join(sorted(t.prefixes)[:3])}")
        if mine and not (real and mine & real.dns):
            proof.append(f"DNS 서버는 자기({', '.join(sorted(mine)[:2])})라고 알림" + ("" if t.router else ", 그런데 자기를 거쳐 나가라고는 하지 않음"))
        if not proof:
            continue
        # 알려 준 DNS가 원래 것과 다르면, 그 뒤에 그곳에 물은 PC를 센다.
        asked = [p for p in packets if p.proto == "UDP" and p.dport == 53 and p.dst in mine | {src} and p.no > t.first.no] if mine else []
        people = list(dict.fromkeys(p.src for p in asked))
        if people:
            proof.append(f"그 뒤에 컴퓨터 {len(people)}대가 이곳에 이름을 {len(asked)}번 물음")
        for no in t.frames[:50]:
            item = out.add(("six", src), no, "", severity="높음" if people or t.pushy else "중간", title="IPv6 설정을 나눠 주며 끼어드는 컴퓨터 의심", where=f"{src} ({', '.join(t.ways)})", actor=src,
                           why="IPv4만 쓰는 곳에서도 윈도우는 IPv6 설정을 늘 기다리고, 받으면 IPv6 쪽의 DNS에 먼저 묻습니다. 여기에 끼어들면 사이트의 주소를 마음대로 알려 줄 수 있고, 윈도우 로그인을 끌어올 수도 있습니다. "
                               "휴대폰 인터넷을 나눠 쓰는 PC, 새로 단 공유기, 사내 DNS를 겸하는 DHCP 서버도 이렇게 보입니다. 어느 쪽이 진짜인지는 응답만으로는 알 수 없음.",
                           fix=FIX, filter=f"ipv6.src == {src} && (icmpv6.type == {ADVERT} || dhcpv6)", bad=BAD, good=GOOD)
        item.evidence = proof
