"""캡처 파일(.pcap, .pcapng)을 읽어 패킷 목록으로 풀어 준다.

Wireshark가 저장한 파일을 추가 프로그램 없이 읽는다. 다른 사람이 만든 파일일 수 있으므로
길이를 항상 확인하고, 깨진 패킷은 건너뛰되 번호는 Wireshark의 No.와 같게 유지한다.
"""

import ipaddress
import struct
from dataclasses import dataclass

MAX_PACKETS = 100_000
MAX_FRAGMENTED = 200  # 한꺼번에 모으는 조각난 패킷 수


class CaptureError(ValueError):
    """사용자에게 그대로 보여 줄 수 있는, 파일을 읽지 못한 이유."""


@dataclass
class Packet:
    no: int
    ts: float
    src: str = ""
    dst: str = ""
    proto: str = "기타"  # TCP, UDP, ICMP, ARP, IP 조각, 기타
    sport: int = 0
    dport: int = 0
    flags: int = 0
    seq: int = 0
    payload: bytes = b""
    mac: str = ""  # ARP에서 주장한 MAC 주소
    head: bytes = b""  # ICMPv6의 앞 8바이트(종류와 표시)
    asks: bool = False  # ARP나 핑으로 "거기 있나요?"라고 묻는 패킷


FIN, SYN, RST, ACK = 1, 2, 4, 16


def read_frames(data: bytes):
    """(번호, 시각, 링크 종류, 바이트)를 차례로 돌려준다."""
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(data)
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        yield from _read_pcap(data, "<", 1e9 if magic[0] == 0x4D else 1e6)
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        yield from _read_pcap(data, ">", 1e9 if magic[2] == 0x3C else 1e6)
    elif magic[:2] == b"\x1f\x8b":
        raise CaptureError("압축된 캡처 파일입니다. Wireshark에서 압축 없이 다시 저장해 주세요.")
    else:
        raise CaptureError("Wireshark 캡처 파일(.pcap, .pcapng)이 아닙니다.")


def _read_pcap(data, end, ticks):
    if len(data) < 24:
        raise CaptureError("캡처 파일이 중간에 잘려 있습니다.")
    link = struct.unpack_from(end + "I", data, 20)[0] & 0xFFFF
    pos, no = 24, 0
    while pos + 16 <= len(data):
        sec, frac, size, _orig = struct.unpack_from(end + "IIII", data, pos)
        pos += 16
        if pos + size > len(data):
            return
        no += 1
        yield no, sec + frac / ticks, link, data[pos:pos + size]
        pos += size


def _read_pcapng(data):
    pos, no, end, interfaces = 0, 0, "<", []
    while pos + 12 <= len(data):
        if data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":  # 구역 머리: 바이트 순서가 여기서 정해진다
            order = data[pos + 8:pos + 12]
            if order == b"\x4d\x3c\x2b\x1a":
                end = "<"
            elif order == b"\x1a\x2b\x3c\x4d":
                end = ">"
            else:
                raise CaptureError("캡처 파일의 머리 부분이 깨져 있습니다.")
            interfaces = []
        kind, size = struct.unpack_from(end + "II", data, pos)
        if size < 12 or size % 4 or pos + size > len(data):
            return
        body = data[pos + 8:pos + size - 4]
        if kind == 1 and len(body) >= 8:  # 인터페이스 설명
            link, _, snap = struct.unpack_from(end + "HHI", body)
            interfaces.append((link, _ticks(body[8:], end), snap))
        elif kind == 6 and len(body) >= 20:  # 패킷
            iface, high, low, cap, _orig = struct.unpack_from(end + "IIIII", body)
            no += 1
            if iface < len(interfaces) and 20 + cap <= len(body):
                link, ticks, _ = interfaces[iface]
                yield no, ((high << 32) | low) / ticks, link, body[20:20 + cap]
        elif kind == 3 and len(body) >= 4:  # 시각이 없는 간단한 패킷
            no += 1
            if interfaces:
                size_orig = struct.unpack_from(end + "I", body)[0]
                link, _, snap = interfaces[0]
                yield no, 0.0, link, body[4:4 + min(size_orig, snap or size_orig)]
        pos += size


def _ticks(options, end):
    """인터페이스의 시각 단위(if_tsresol). 없으면 백만분의 1초."""
    pos = 0
    while pos + 4 <= len(options):
        code, size = struct.unpack_from(end + "HH", options, pos)
        if code == 0:
            break
        if code == 9 and size >= 1 and pos + 4 < len(options):
            value = options[pos + 4]
            return 2.0 ** (value & 0x7F) if value & 0x80 else 10.0 ** value
        pos += 4 + (size + 3) // 4 * 4
    return 1e6


def read_tls_keys(data: bytes) -> str:
    """pcapng 파일 안에 함께 저장된 TLS 키 기록."""
    if data[:4] != b"\x0a\x0d\x0d\x0a" or data[8:12] not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
        return ""
    end = "<" if data[8] == 0x4D else ">"
    texts, pos = [], 0
    while pos + 12 <= len(data):
        kind, size = struct.unpack_from(end + "II", data, pos)
        if size < 12 or size % 4 or pos + size > len(data):
            break
        if kind == 10 and size >= 20:
            secret, length = struct.unpack_from(end + "II", data, pos + 8)
            if secret == 0x544C534B:
                texts.append(data[pos + 16:pos + 16 + min(length, size - 20)].decode("ascii", "replace"))
        pos += size
    return "\n".join(texts)


def read_packets(data: bytes) -> tuple[list[Packet], bool]:
    """모든 패킷과, 너무 많아 뒤를 잘랐는지를 돌려준다."""
    packets, pieces = [], Fragments()
    for no, ts, link, raw in read_frames(data):
        if len(packets) >= MAX_PACKETS:
            return packets, True
        packet = Packet(no, ts)
        try:
            _decode_link(packet, link, raw, pieces)
        except (struct.error, IndexError, ValueError):
            pass  # 깨진 패킷은 '기타'로 세기만 한다
        packets.append(packet)
    return packets, False


class Fragments:
    """조각난 IP 패킷을 모은다. 다 모이면 마지막에 온 패킷이 전체 내용을 갖는다(Wireshark와 같음)."""

    def __init__(self):
        self.waiting = {}

    def add(self, key, start, data, more):
        """다 모였으면 이어 붙인 내용, 아니면 None."""
        if key not in self.waiting and len(self.waiting) >= MAX_FRAGMENTED:
            self.waiting.pop(next(iter(self.waiting)))
        got = self.waiting.setdefault(key, {"parts": {}, "size": None, "count": 0})
        if start not in got["parts"]:
            got["parts"][start] = data
            got["count"] += len(data)
        if not more:
            got["size"] = start + len(data)
        if got["size"] is None or got["count"] < got["size"]:
            return None
        whole = b""
        for at, part in sorted(got["parts"].items()):
            if at > len(whole):
                return None  # 아직 빠진 조각이 있다
            whole += part[len(whole) - at:]
        if not len(whole) == got["size"] <= 65535:
            return None
        del self.waiting[key]
        return whole


def _decode_link(p, link, raw, pieces):
    if link == 1:  # Ethernet
        kind, pos = struct.unpack_from("!H", raw, 12)[0], 14
        while kind in (0x8100, 0x88A8):  # VLAN 꼬리표
            kind, pos = struct.unpack_from("!H", raw, pos + 2)[0], pos + 4
    elif link in (0, 108):  # 루프백(Windows Npcap, macOS): 앞 4바이트는 주소 종류
        kind, pos = (0x0800 if raw[4] >> 4 == 4 else 0x86DD), 4
    elif link in (12, 14, 101, 228, 229):  # IP만 있는 캡처
        kind, pos = (0x0800 if raw[0] >> 4 == 4 else 0x86DD), 0
    elif link == 113:  # Linux 'any'
        kind, pos = struct.unpack_from("!H", raw, 14)[0], 16
    elif link == 276:  # Linux 'any' (새 형식)
        kind, pos = struct.unpack_from("!H", raw, 0)[0], 20
    else:
        return
    if kind == 0x0800:
        _decode_ipv4(p, raw[pos:], pieces)
    elif kind == 0x86DD:
        _decode_ipv6(p, raw[pos:], pieces)
    elif kind == 0x0806:
        _decode_arp(p, raw[pos:])


def _decode_arp(p, raw):
    if struct.unpack_from("!HHBB", raw) != (1, 0x0800, 6, 4) or len(raw) < 28:
        return
    p.proto = "ARP"
    p.mac = raw[8:14].hex(":")
    p.asks = raw[7] == 1
    p.src, p.dst = str(ipaddress.IPv4Address(raw[14:18])), str(ipaddress.IPv4Address(raw[24:28]))


def _decode_ipv4(p, raw, pieces):
    head, total = (raw[0] & 15) * 4, struct.unpack_from("!H", raw, 2)[0]
    if head < 20 or len(raw) < head:
        return
    p.src, p.dst = str(ipaddress.IPv4Address(raw[12:16])), str(ipaddress.IPv4Address(raw[16:20]))
    number, place = struct.unpack_from("!HH", raw, 4)
    if place & 0x3FFF:  # 뒤에 조각이 더 있거나, 첫 조각이 아니다
        p.proto = "IP 조각"
        whole = pieces.add((p.src, p.dst, raw[9], number), (place & 0x1FFF) * 8, raw[head:total], place & 0x2000)
        if whole is not None:
            _decode_transport(p, raw[9], whole)
        return
    # 네트워크 카드가 나눠 보내기를 대신하면 길이가 0으로 잡힌다. 그때는 남은 전부를 쓴다.
    _decode_transport(p, raw[9], raw[head:total or len(raw)])


def _decode_ipv6(p, raw, pieces):
    if len(raw) < 40:
        return
    size, kind = struct.unpack_from("!HB", raw, 4)
    p.src, p.dst = str(ipaddress.IPv6Address(raw[8:24])), str(ipaddress.IPv6Address(raw[24:40]))
    rest = raw[40:40 + size] if size else raw[40:]
    while kind in (0, 43, 44, 60):  # 확장 헤더를 건너뛴다
        if kind == 44:
            place, number = struct.unpack_from("!HI", rest, 2)
            kind, rest = rest[0], rest[8:]
            if place & 0xFFF9:
                p.proto = "IP 조각"
                rest = pieces.add((p.src, p.dst, kind, number), place & 0xFFF8, rest, place & 1)
                if rest is None:
                    return
        else:
            kind, rest = rest[0], rest[(rest[1] + 1) * 8:]
    _decode_transport(p, kind, rest)


def _decode_transport(p, kind, raw):
    if kind == 6:
        p.sport, p.dport, p.seq = struct.unpack_from("!HHI", raw)
        head = (raw[12] >> 4) * 4
        p.flags = raw[13]
        if head < 20:
            return
        p.payload = raw[head:]
        p.proto = "TCP"
    elif kind == 17:
        p.sport, p.dport = struct.unpack_from("!HH", raw)
        p.payload = raw[8:]
        p.proto = "UDP"
    elif kind in (1, 58):
        p.proto = "ICMP"
        p.payload = raw[8:]
        p.head = bytes(raw[:8]) if kind == 58 else b""
        p.asks = raw[0] == (8 if kind == 1 else 128)
