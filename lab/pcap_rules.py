"""패킷 자동 분석의 추가 탐지: 세션 탈취, 이름·주소 위조, 악성 프로그램 통신, 약한 TLS."""

import datetime
import ipaddress
import statistics
import struct
from collections import defaultdict

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from lab.pcap_base import SESSION_COOKIE, WINDOW, burst, clean, filter_text, mask
from lab.pcap_reader import ACK, SYN

BEACON_COUNT = 8
ICMP_BYTES, ICMP_COUNT = 200, 10


# ---- 세션과 쿠키 ----

def find_stolen_session(messages, out):
    """같은 로그인 쿠키를 서로 다른 주소에서 쓰는지 본다."""
    users = defaultdict(dict)
    for m in messages:
        for name, value in m.headers:
            if name != "cookie":
                continue
            for part in value.split(";"):
                cookie, _, secret = part.strip().partition("=")
                if len(secret) >= 8 and SESSION_COOKIE.search(cookie):
                    users[m.server, m.host, cookie, secret].setdefault(m.client, m)
    for (server, host, cookie, secret), first in users.items():
        if len(first) < 2:
            continue
        owner, *others = sorted(first.values(), key=lambda m: m.no)
        for m in (owner, *others):
            out.add(("stolen", server, host, cookie, secret), m.no,
                    f"{m.client}이 패킷 {m.no}번에서 사용: {clean(cookie)} = {mask(secret)}",
                    severity="높음", title="세션 탈취 의심", where=host, actor=others[0].client,
                    why="로그인 쿠키 하나를 서로 다른 주소에서 썼습니다. 훔친 쿠키로 접속하면 이렇게 보입니다. "
                        "와이파이를 바꾸거나 VPN을 켠 같은 사람일 수도 있습니다.",
                    fix="HTTPS와 HttpOnly 쿠키를 쓰고, 접속 환경이 크게 바뀌면 다시 로그인하게 합니다.",
                    filter=f'http.cookie contains "{filter_text(cookie)}"', deep="fixation")


def find_cookie_flags(messages, out):
    for m in messages:
        for name, value in m.reply_headers:
            cookie, _, rest = value.partition("=")
            if name != "set-cookie" or not SESSION_COOKIE.search(cookie):
                continue
            flags = {part.strip().partition("=")[0].lower() for part in rest.split(";")[1:]}
            missing = [label for flag, label in (("httponly", "HttpOnly"), ("samesite", "SameSite"))
                       if flag not in flags]
            if missing:
                out.add(("flags", m.server, m.host, cookie), m.response_no,
                        f"{clean(cookie)}에 없는 속성: {', '.join(missing)}",
                        severity="중간" if "HttpOnly" in missing else "낮음",
                        title="로그인 쿠키의 보호 속성 빠짐", where=m.host,
                        why="HttpOnly가 없으면 XSS로 쿠키를 훔칠 수 있고, SameSite가 없으면 다른 사이트에서 "
                            "보낸 요청에도 쿠키가 따라갈 수 있습니다.",
                        fix="쿠키를 만들 때 두 속성을 함께 붙입니다.",
                        filter=f'http.set_cookie contains "{filter_text(cookie)}"', deep="csrf",
                        bad='response.set_cookie("session", value)',
                        good='response.set_cookie("session", value,\n    httponly=True, samesite="Lax", secure=True)')


# ---- 이름과 주소 위조 ----

def dns_answer(payload):
    """DNS 응답의 (번호, 이름, IPv4 주소들). 다른 것이면 None."""
    try:
        number, flags, asked, answers = struct.unpack_from("!HHHH", payload)
        if not flags & 0x8000 or asked != 1:
            return None
        name, pos = _dns_name(payload, 12)
        pos += 4
        found = set()
        for _ in range(min(answers, 50)):
            _owner, pos = _dns_name(payload, pos)
            kind, _cls, _ttl, size = struct.unpack_from("!HHIH", payload, pos)
            pos += 10
            if kind == 1 and size == 4:
                found.add(str(ipaddress.IPv4Address(payload[pos:pos + 4])))
            pos += size
        return number, name, frozenset(found)
    except (struct.error, IndexError, ValueError):
        return None


def _dns_name(data, pos):
    labels, end = [], None
    for _ in range(64):  # 자기 자신을 가리키는 압축 이름에 갇히지 않게 한다
        size = data[pos]
        if size >= 0xC0:
            end = end or pos + 2
            pos = struct.unpack_from("!H", data, pos)[0] & 0x3FFF
        elif size:
            labels.append(data[pos + 1:pos + 1 + size].decode("ascii", "replace"))
            pos += 1 + size
        else:
            return clean(".".join(labels).lower(), 255), end or pos + 1
    raise ValueError("이름이 너무 김")


def find_dns_spoof(packets, out):
    """질문 하나에 서로 다른 답이 왔는지 본다."""
    answers = defaultdict(list)
    for p in packets:
        if p.proto == "UDP" and p.sport == 53:
            answer = dns_answer(p.payload)
            if answer and answer[2]:
                answers[p.src, p.dst, p.dport, answer[0], answer[1]].append((p.no, answer[2]))
    for (_server, client, _port, _number, name), replies in answers.items():
        if len({found for _no, found in replies}) < 2:
            continue
        for no, found in replies:
            out.add(("dnsspoof", client, name), no, f"{name} → {', '.join(sorted(found))}",
                    severity="높음", title="DNS 위조 의심", where=f"{client}이 물은 {name}",
                    why="같은 질문에 서로 다른 답이 두 번 왔습니다. 공격자가 진짜보다 먼저 가짜 주소를 "
                        "보내 가짜 사이트로 이끌 때 나타납니다.",
                    fix="HTTPS를 쓰면 가짜 사이트에서 인증서 경고가 뜹니다. DNS over HTTPS나 DNSSEC도 도움이 됩니다.",
                    filter=f'dns.flags.response == 1 && dns.qry.name == "{filter_text(name)}"')


def dhcp_offer(payload):
    """DHCP 제안(2)이나 승인(5)을 보낸 서버의 주소. 다른 것이면 None."""
    if len(payload) < 241 or payload[0] != 2 or payload[236:240] != b"\x63\x82\x53\x63":
        return None
    kind = server = None
    pos = 240
    while pos + 1 < len(payload) and payload[pos] != 255:
        if payload[pos] == 0:
            pos += 1
            continue
        code, size = payload[pos], payload[pos + 1]
        value = payload[pos + 2:pos + 2 + size]
        if code == 53 and size == 1 and value:
            kind = value[0]
        elif code == 54 and len(value) == 4:
            server = str(ipaddress.IPv4Address(value))
        pos += 2 + size
    return server if kind in (2, 5) else None


def find_rogue_dhcp(packets, out):
    servers = {}
    for p in packets:
        if p.proto == "UDP" and p.sport == 67:
            server = dhcp_offer(p.payload)
            if server:
                servers.setdefault(server, p.no)
    if len(servers) > 1:
        for server, no in servers.items():
            out.add(("dhcp",), no, f"주소를 나눠 준 서버: {server}",
                    severity="높음", title="가짜 DHCP 서버 의심", where="이 네트워크",
                    why="인터넷 설정을 나눠 주는 서버가 둘 이상입니다. 공격자가 가짜 서버를 두면 모든 통신이 "
                        "공격자를 거치게 할 수 있습니다. 공유기를 두 대 연결해도 이렇게 보입니다.",
                    fix="모르는 서버의 장치를 찾아 떼어 내고, 스위치의 DHCP 스누핑을 켭니다.",
                    filter="dhcp.option.dhcp == 2 || dhcp.option.dhcp == 5")


# ---- 악성 프로그램이 하는 통신 ----

def find_beacon(packets, out):
    """바깥의 한 곳에 시계처럼 일정한 간격으로 접속하는지 본다."""
    visits = defaultdict(list)
    for p in packets:
        if p.proto == "TCP" and p.flags & SYN and not p.flags & ACK:
            visits[p.src, p.dst, p.dport].append(p)
    for (src, dst, port), knocks in visits.items():
        # 답이 없어 다시 보낸 SYN은 새 접속이 아니다.
        fresh = list({(p.sport, p.seq): p for p in reversed(knocks)}.values())[::-1]
        if len(fresh) < BEACON_COUNT or ipaddress.ip_address(dst).is_private:
            continue
        gaps = [b.ts - a.ts for a, b in zip(fresh, fresh[1:])]
        average = statistics.fmean(gaps)
        if average < 5 or statistics.pstdev(gaps) > average * 0.1:
            continue
        ip = "ipv6" if ":" in src else "ip"
        for p in fresh:
            out.add(("beacon", src, dst, port), p.no,
                    f"약 {average:.0f}초마다 {len(fresh)}번 접속",
                    severity="중간", title="일정한 간격의 접속 의심", where=f"{src} → {dst}:{port}", actor=src,
                    why="사람이 쓰면 간격이 들쭉날쭉합니다. 악성 프로그램은 명령을 받으려고 정해진 시간마다 "
                        "접속합니다. 업데이트 확인이나 메신저도 비슷하게 움직일 수 있습니다.",
                    fix="이 주소로 접속하는 프로그램을 찾아 확인합니다. Windows에서는 `netstat -bno`로 볼 수 있습니다.",
                    filter=f"{ip}.src == {src} && {ip}.dst == {dst} && tcp.dstport == {port} && tcp.flags.syn == 1")


def find_icmp_tunnel(packets, out):
    big = defaultdict(list)
    for p in packets:
        if p.proto == "ICMP" and p.asks and len(p.payload) > ICMP_BYTES:
            big[p.src, p.dst].append(p)
    for (src, dst), pings in big.items():
        # 크기만 키운 평범한 핑은 내용이 매번 같다. 데이터를 실으면 내용이 계속 달라진다.
        if not burst([(p.ts, p.payload[16:]) for p in pings], ICMP_COUNT):
            continue
        ip = "ipv6" if ":" in src else "ip"
        kind = "icmpv6.type == 128" if ip == "ipv6" else "icmp.type == 8"
        total = sum(len(p.payload) for p in pings)
        for p in pings:
            out.add(("icmp", src, dst), p.no, f"내용이 서로 다른 큰 핑 {len(pings)}개, 모두 {total}바이트",
                    severity="중간", title="핑에 데이터를 숨긴 통신 의심", where=f"{src} → {dst}", actor=src,
                    why=f"{WINDOW}초 안에 크고 내용이 매번 다른 핑을 {ICMP_COUNT}개 넘게 보냈습니다. "
                        "방화벽을 피해 데이터를 빼내는 수법(ICMP 터널링)과 모습이 같습니다.",
                    fix="바깥으로 나가는 핑을 막거나 크기를 제한합니다.",
                    filter=f"{kind} && {ip}.src == {src} && {ip}.dst == {dst}")


# ---- 약한 TLS ----

WEAK_CIPHERS = {
    "암호화하지 않음(NULL)": {0x0001, 0x0002, 0x003B, 0xC006, 0xC010},
    "RC4": {0x0004, 0x0005, 0xC007, 0xC011},
    "3DES": {0x000A, 0x0013, 0x0016, 0xC008, 0xC012},
    "수출용(EXPORT)": {0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017, 0x0019},
    "상대를 확인하지 않음(anon)": {0x0018, 0x001B, 0x0034, 0x003A, 0x006C, 0x006D, 0x00A6, 0x00A7, 0xC018, 0xC019},
}


def handshakes(data):
    """TLS 기록에서 (종류, 내용)을 꺼낸다. 암호화가 시작되면 멈춘다."""
    parts, pos = [], 0
    while pos + 5 <= len(data) and data[pos] == 22 and data[pos + 1] == 3:
        size = struct.unpack_from("!H", data, pos + 3)[0]
        parts.append(data[pos + 5:pos + 5 + size])
        pos += 5 + size
    data, pos = b"".join(parts), 0
    while pos + 4 <= len(data):
        size = int.from_bytes(data[pos + 1:pos + 4], "big")
        if pos + 4 + size > len(data):
            return
        yield data[pos], data[pos + 4:pos + 4 + size]
        pos += 4 + size


def find_weak_tls(stream, chunks, out):
    if not chunks[False]:
        return
    data, ends = chunks[False][0]
    first = ends[0][1]
    server = "%s:%d" % stream.server
    for kind, body in handshakes(data):
        if kind == 2 and len(body) > 35:
            pos = 35 + body[34]
            if pos + 2 > len(body):
                return
            cipher = struct.unpack_from("!H", body, pos)[0]
            for name, numbers in WEAK_CIPHERS.items():
                if cipher in numbers:
                    out.add(("cipher", server), first.no, f"서버가 고른 암호: {name} (0x{cipher:04x})",
                            severity="높음", title="약한 TLS 암호", where=server,
                            why="HTTPS여도 이 암호는 약점이 알려져 있어 내용이 풀리거나 바뀔 수 있습니다.",
                            fix="서버 설정에서 AES-GCM이나 ChaCha20만 허용합니다.",
                            filter=f"tls.handshake.ciphersuite == 0x{cipher:04x} && tls.handshake.type == 2")
        elif kind == 11 and len(body) > 6:
            size = int.from_bytes(body[3:6], "big")
            problems = certificate_problems(body[6:6 + size], first.ts)
            if problems:
                out.add(("cert", server), first.no, ", ".join(problems),
                        severity="중간", title="HTTPS 인증서 문제", where=server,
                        why="인증서가 올바르지 않으면 진짜 서버인지 확인할 수 없어, 가짜 서버가 끼어들어도 모릅니다.",
                        fix="Let's Encrypt처럼 믿을 수 있는 곳에서 인증서를 받고 자동으로 갱신합니다. "
                            "내 컴퓨터의 실습용 임시 인증서라면 정상입니다.",
                        filter=f"tls.handshake.type == 11 && tcp.srcport == {stream.server[1]}")


def certificate_problems(der, when) -> list[str]:
    try:
        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        now = datetime.datetime.fromtimestamp(when, datetime.timezone.utc)
        same = cert.issuer == cert.subject
        start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    except Exception:  # 남이 만든 바이트라 라이브러리가 어떤 오류든 낼 수 있다
        return []
    problems = []
    if now > end:
        problems.append(f"기간이 끝남: {end:%Y-%m-%d}까지")
    if now < start:
        problems.append(f"아직 시작 전: {start:%Y-%m-%d}부터")
    if same:
        problems.append("스스로 만든 인증서(발급한 곳과 주인이 같음)")
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        problems.append(f"키가 짧음: RSA {key.key_size}비트")
    return problems
