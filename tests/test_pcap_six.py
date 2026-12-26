"""IPv6로 끼어들기. 같은 판정을 scapy가 만든 패킷에서도 확인했고, 읽은 값을 tshark와 견주었다."""

import ipaddress
import struct

import pytest
from test_pcap_auto import pcap

from lab.pcap_auto import analyze

ROUTER, BADBOX, PC = "fe80::1", "fe80::66", "fe80::5"
TITLE = "IPv6 설정을 나눠 주며 끼어드는 컴퓨터 의심"


def packed(address):
    return ipaddress.IPv6Address(address).packed


def six(src, dst, kind, data):
    return struct.pack("!IHBB", 6 << 28, len(data), kind, 255) + packed(src) + packed(dst) + data


def udp(src, sport, dst, dport, data):
    return six(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data)


def advert(src, life=1800, prefix="", dns="", flags=0, kind=134):
    data = struct.pack("!BBHBBHII", kind, 0, 0, 64, flags, life, 0, 0)
    if prefix:
        data += struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 9000, 9000, 0) + packed(prefix)
    if dns:
        data += struct.pack("!BBHI", 25, 3, 0, 600) + packed(dns)
    return six(src, "ff02::1", 58, data)


def dhcp(src, dns, kind=7):
    return udp(src, 547, PC, 546, bytes([kind, 0, 0, 5]) + struct.pack("!HH", 1, 4) + b"abcd" + struct.pack("!HH", 23, 16) + packed(dns))


def ask(dst):
    return udp(PC, 5000, dst, 53, b"\0\1\1\0\0\1\0\0\0\0\0\0\5intra\7example\0\0\1\0\1")


def found(*raws):
    return [f for f in analyze(pcap(list(raws))).findings if f.title == TITLE]


def test_dns_from_a_machine_that_is_no_router():
    item, = found(advert(BADBOX, 0, flags=0x80), dhcp(BADBOX, BADBOX, 2), dhcp(BADBOX, BADBOX), ask(BADBOX))
    assert item.severity == "높음" and item.actor == BADBOX and item.frames == [1, 2, 3]
    assert "거쳐 나가라고는 하지 않음" in item.evidence[0] and "1대가 이곳에 이름을 1번" in item.evidence[1]
    assert "라우터 광고, DHCPv6" in item.where and "알 수 없음" in item.why


def test_only_offering_is_less_certain():
    item, = found(dhcp(BADBOX, BADBOX))
    assert item.severity == "중간"


def test_second_router_with_another_prefix():
    item, = found(advert(ROUTER, prefix="2001:db8:1::"), advert(BADBOX, prefix="2001:db8:bad::", flags=0x08))
    assert item.severity == "높음" and "2001:db8:bad::/64" in item.evidence[0] and item.actor == BADBOX


@pytest.mark.parametrize("raws", [
    [advert(ROUTER, prefix="2001:db8:1::"), advert("fe80::2", prefix="2001:db8:1::")],
    [advert(ROUTER, prefix="2001:db8:1::", dns=ROUTER), dhcp(ROUTER, ROUTER), ask(ROUTER)],
    [advert(ROUTER, prefix="2001:db8:1::"), advert("fe80::9", 0, prefix="fd00:1::")],
    [advert(ROUTER), dhcp("fe80::7", "2001:db8:1::53")],
    [advert(BADBOX, dns=BADBOX, kind=133)],
])
def test_ordinary_networks_are_quiet(raws):
    assert not found(*raws)


def test_broken_packets_do_not_stop_the_reader():
    whole = [advert(BADBOX, prefix="2001:db8::", dns=BADBOX), dhcp(BADBOX, BADBOX)]
    for raw in whole:
        for size in range(1, len(raw)):
            analyze(pcap([raw[:size]]))
    analyze(pcap([six(BADBOX, "ff02::1", 58, bytes([134]) + bytes(15) + b"\3\0" * 9)]))
