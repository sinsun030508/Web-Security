"""QUIC(HTTP/3) 접속을 읽는다.

첫 패킷(Initial)의 키는 접속 번호와 표준에 적힌 값으로 만들므로(RFC 9001 5.2), 보는 사람 누구나 풀 수 있다.
거기에 서버 이름이 들어 있다. 그 뒤의 내용은 TLS 1.3의 키로 잠기므로, 내 브라우저가 남긴 키 기록이 있어야 풀린다.
"""

import struct
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from lab import http3
from lab.http3 import varint
from lab.tls_decrypt import TLS13

V1, V2 = 1, 0x6B3343CF
SALT = {V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
        V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")}
VERSION_NAMES = {V1: "QUIC v1", V2: "QUIC v2"}
INITIAL, EARLY, HANDSHAKE, RETRY = range(4)
SHORT = 4  # 짧은 머리: 연결된 뒤의 본문
MAX_CONNECTIONS = 2000
MAX_TRIES = 6000  # 첫 패킷이라고 주장하는 것을 풀어 보는 횟수(하나마다 키를 새로 만든다)
MAX_GUESSES = 3  # 한 접속에서 연달아 풀리지 않으면 키가 다른 것으로 본다
BASIC = (16, hashes.SHA256(), False)


def label(secret, name, size, algorithm):
    name = b"tls13 " + name
    return HKDFExpand(algorithm, size, struct.pack("!HB", size, len(name)) + name + b"\0").derive(secret)


class Keys:
    """한 방향의 키. 머리글을 가린 것부터 벗기고 내용을 푼다."""

    def __init__(self, secret, suite, version, cover=None):
        self.secret, self.suite, self.version = secret, suite, version
        self.chain = [self]  # 접속 도중에 바꾼 키들을 차례로
        size, algorithm, chacha = suite
        self.names = b"quicv2 " if version == V2 else b"quic "
        self.cipher = (ChaCha20Poly1305 if chacha else AESGCM)(label(secret, self.names + b"key", size, algorithm))
        self.iv = int.from_bytes(label(secret, self.names + b"iv", 12, algorithm), "big")
        self.cover = cover or label(secret, self.names + b"hp", size, algorithm)

    def following(self):
        """키를 바꾼 뒤의 다음 키. 머리글을 가리는 키는 그대로 쓴다."""
        algorithm = self.suite[1]
        return Keys(label(self.secret, self.names + b"ku", algorithm.digest_size, algorithm), self.suite, self.version, self.cover)

    def mask(self, sample):
        if self.suite[2]:
            return Cipher(algorithms.ChaCha20(self.cover, sample), None).encryptor().update(bytes(5))
        return Cipher(algorithms.AES(self.cover), modes.ECB()).encryptor().update(sample)[:5]

    def uncover(self, data, at, largest):
        """머리글을 벗긴다. (첫 바이트, 패킷 번호, 벗긴 머리글) 또는 None."""
        sample = data[at + 4:at + 20]
        if len(sample) < 16:
            return None
        mask = self.mask(sample)
        first = data[0] ^ mask[0] & (0x0F if data[0] & 0x80 else 0x1F)
        size = (first & 3) + 1
        shown = bytes(a ^ b for a, b in zip(data[at:at + size], mask[1:]))
        return first, full_number(int.from_bytes(shown, "big"), size, largest), bytes([first]) + data[1:at] + shown

    def open(self, number, head, body):
        try:
            return self.cipher.decrypt((self.iv ^ number).to_bytes(12, "big"), body, head)
        except (InvalidTag, ValueError, OverflowError):
            return None


def full_number(value, size, largest):
    """줄여 적은 패킷 번호를 되살린다(RFC 9000 부록 A.3)."""
    window = 1 << 8 * size
    wanted = largest + 1
    guess = wanted & ~(window - 1) | value
    if guess <= wanted - window // 2 and guess < (1 << 62) - window:
        return guess + window
    if guess > wanted + window // 2 and guess >= window:
        return guess - window
    return guess


def initial_keys(cid, version) -> dict[bool, Keys]:
    """첫 패킷의 키 {브라우저 쪽인가: 키}."""
    mac = hmac.HMAC(SALT[version], hashes.SHA256())
    mac.update(cid)
    secret = mac.finalize()
    return {mine: Keys(label(secret, name, 32, hashes.SHA256()), BASIC, version)
            for mine, name in ((True, b"client in"), (False, b"server in"))}


@dataclass
class Part:
    """한 UDP 패킷 안에 이어 붙은 QUIC 패킷 하나."""
    kind: int
    data: bytes
    at: int  # 패킷 번호가 시작하는 위치
    version: int = 0
    to: bytes = b""
    sender: bytes = b""


def split(data):
    """UDP 패킷 하나를 QUIC 패킷으로 나눈다. 짧은 머리는 번호의 길이를 몰라 위치를 비워 둔다."""
    pos = 0
    try:
        while pos < len(data):
            if not data[pos] & 0x80:
                yield Part(SHORT, data[pos:], 0)
                return
            version = struct.unpack_from("!I", data, pos + 1)[0]
            if version not in SALT:
                return
            kind = data[pos] >> 4 & 3
            if version == V2:
                kind = (kind - 1) % 4
            at = pos + 5
            ids = []
            for _ in range(2):
                size = data[at]
                if size > 20 or at + 1 + size > len(data):
                    return
                ids.append(bytes(data[at + 1:at + 1 + size]))
                at += 1 + size
            if kind == RETRY:
                yield Part(kind, data[pos:], 0, version, *ids)
                return
            if kind == INITIAL:
                size, at = varint(data, at)
                at += size
            size, at = varint(data, at)
            if at + size > len(data):
                return
            yield Part(kind, data[pos:at + size], at - pos, version, *ids)
            pos = at + size
    except (IndexError, struct.error):
        return


def frames(data):
    """내용이 든 것만 (스트림 번호, 위치, 바이트). TLS 대화(CRYPTO)의 스트림 번호는 -1. 모르는 종류를 만나면 멈춘다."""
    pos = 0
    try:
        while pos < len(data):
            if not data[pos]:  # 채움
                pos += 1
                continue
            kind, pos = varint(data, pos)
            if kind == 6:
                start, pos = varint(data, pos)
                size, pos = varint(data, pos)
                yield -1, start, data[pos:pos + size]
                pos += size
            elif 8 <= kind <= 15:
                number, pos = varint(data, pos)
                start, pos = varint(data, pos) if kind & 4 else (0, pos)
                size, pos = varint(data, pos) if kind & 2 else (len(data) - pos, pos)
                yield number, start, data[pos:pos + size]
                pos += size
            elif kind in (2, 3):
                for _ in range(2):
                    pos = varint(data, pos)[1]
                ranges, pos = varint(data, pos)
                for _ in range(1 + 2 * ranges + (3 if kind == 3 else 0)):
                    pos = varint(data, pos)[1]
            elif kind in (7, 0x31):
                size, pos = varint(data, pos)
                pos += size
            elif kind == 0x18:
                for _ in range(2):
                    pos = varint(data, pos)[1]
                pos += 1 + data[pos] + 16
            elif kind in (0x1A, 0x1B):
                pos += 8
            elif kind in (0x1C, 0x1D):
                for _ in range(2 if kind == 0x1C else 1):
                    pos = varint(data, pos)[1]
                size, pos = varint(data, pos)
                pos += size
            elif kind in COUNTS:
                for _ in range(COUNTS[kind]):
                    pos = varint(data, pos)[1]
            else:
                return
    except IndexError:
        return


# 숫자만 든 종류와 그 개수: PING, RESET_STREAM, STOP_SENDING, 흐름 조절, 접속 번호 버리기, HANDSHAKE_DONE
COUNTS = {1: 0, 4: 3, 5: 2, 0x10: 1, 0x11: 2, 0x12: 1, 0x13: 1, 0x14: 1, 0x15: 2, 0x16: 1, 0x17: 1, 0x19: 1, 0x1E: 0}


def join(pieces):
    """(위치, 바이트, 패킷, 처음부터 보냈나) 조각을 앞에서부터 이어 붙인다. (바이트, [(끝 위치, 패킷, 처음부터 보냈나)])"""
    parts, ends, size = [], [], 0
    for start, data, packet, early in sorted(pieces, key=lambda piece: (piece[0], piece[2].no)):
        if start > size:
            break
        fresh = data[size - start:]
        if fresh:
            parts.append(fresh)
            size += len(fresh)
            ends.append((size, packet, early))
    return b"".join(parts), ends


@dataclass
class Connection:
    client: tuple
    server: tuple
    version: int
    keys: dict[bool, Keys]
    first: object  # 접속을 연 패킷
    hello: dict[bool, list] = field(default_factory=lambda: {True: [], False: []})  # TLS의 첫 인사 조각
    ids: dict[bool, int] = field(default_factory=dict)  # 받는 쪽이 정한 접속 번호의 길이
    later: list = field(default_factory=list)  # 첫 패킷 뒤의 것 (패킷, 브라우저 쪽인가, QUIC 패킷)
    largest: dict[bool, int] = field(default_factory=lambda: {True: -1, False: -1})
    streams: dict[bool, dict] = field(default_factory=lambda: {True: {}, False: {}})
    opened: bool = False
    tried: bool = False  # 맞는 이름의 키가 있어 풀어 보았나

    def said(self, mine) -> bytes:
        """TLS의 첫 인사를 tls_hello가 읽는 모양(기록 머리 5바이트)으로."""
        data = join(self.hello[mine])[0][:65535]
        return b"\x16\x03\x01" + struct.pack("!H", len(data)) + data if data else b""

    @property
    def protocols(self) -> list[str]:
        return alpn(self.said(True))


def alpn(data) -> list[str]:
    """ClientHello에 적힌, 이 접속으로 하려는 말(h3 등)."""
    try:
        pos = 44 + data[43]
        pos += 2 + struct.unpack_from("!H", data, pos)[0]
        pos += 1 + data[pos] + 2
        while pos + 4 <= len(data):
            code, size = struct.unpack_from("!HH", data, pos)
            if code == 16:
                names, at, stop = [], pos + 6, pos + 4 + size
                while at < stop:
                    names.append(data[at + 1:at + 1 + data[at]].decode("ascii", "replace"))
                    at += 1 + data[at]
                return names
            pos += 4 + size
    except (IndexError, struct.error):
        pass
    return []


def read_connections(packets) -> tuple[list[Connection], int]:
    """(첫 패킷이 풀린 접속들, QUIC처럼 생겼지만 풀지 못한 접속 시작의 수)"""
    found, current, tries, missed = [], {}, 0, 0
    for p in packets:
        if p.proto != "UDP" or len(p.payload) < 21:
            continue
        ends = frozenset(((p.src, p.sport), (p.dst, p.dport)))
        conn = current.get(ends)
        if conn is None and p.payload[0] & 0xC0 != 0xC0:
            continue
        mine = conn is None or (p.src, p.sport) == conn.client
        parts = list(split(p.payload))
        for part in parts:
            if part.kind == INITIAL:
                text = open_initial(conn, mine, part) if conn else None
                if text is None and tries < MAX_TRIES and len(p.payload) >= 1200 and len(found) < MAX_CONNECTIONS:
                    # 새 접속이거나, 서버가 주소를 확인하려고 번호를 바꾸게 한(Retry) 뒤의 첫 패킷
                    tries += 1
                    fresh = Connection((p.src, p.sport), (p.dst, p.dport), part.version, initial_keys(part.to, part.version), p)
                    text = open_initial(fresh, True, part)
                    if text is not None and conn and mine and not conn.hello[False]:
                        conn.keys, conn.largest, conn.hello[True] = fresh.keys, fresh.largest, []
                    elif text is not None:
                        conn, mine = fresh, True
                        current[ends] = conn
                        found.append(conn)
                if text is None:
                    continue
                conn.ids[mine] = len(part.sender)
                conn.hello[mine] += [(start, data, p, False) for number, start, data in frames(text) if number == -1]
            elif conn and part.kind in (EARLY, SHORT):
                conn.later.append((p, mine, part))
        missed += conn is None and len(p.payload) >= 1200 and p.dport == 443
    for conn in found:
        conn.largest = {True: -1, False: -1}  # 본문의 번호는 따로 센다
    return found, missed


def open_initial(conn, mine, part):
    if part.version != conn.version:
        return None
    keys = conn.keys[mine]
    shown = keys.uncover(part.data, part.at, conn.largest[mine])
    if not shown:
        return None
    _first, number, head = shown
    text = keys.open(number, head, part.data[len(head):])
    if text is not None:
        conn.largest[mine] = max(conn.largest[mine], number)
    return text


def open_later(conn, keylog, server_choice) -> bool:
    """키 기록으로 본문을 풀어 스트림에 담는다."""
    hello = conn.said(True)
    random = hello[11:43].hex()
    secrets = {(True, SHORT): "CLIENT_TRAFFIC_SECRET_0", (False, SHORT): "SERVER_TRAFFIC_SECRET_0", (True, EARLY): "CLIENT_EARLY_TRAFFIC_SECRET"}
    secrets = {key: keylog[name, random] for key, name in secrets.items() if (name, random) in keylog}
    if not secrets or len(hello) < 43:
        return False
    conn.tried = True
    choice = server_choice(conn.said(False))
    suites = [TLS13[choice[1]]] if choice and choice[1] in TLS13 else list(TLS13.values())
    keys, turned, failed = {}, {True: 0, False: 0}, {}
    for p, mine, part in conn.later:
        slot = mine, part.kind
        if slot not in secrets or failed.get(slot, 0) >= MAX_GUESSES and slot not in keys:
            continue
        if part.kind == SHORT:
            part.at = 1 + conn.ids.get(not mine, 0)
        choices = [keys[slot]] if slot in keys else [
            Keys(secrets[slot], suite, conn.version) for suite in suites if len(secrets[slot]) == suite[1].digest_size]
        for key in choices:
            text = open_body(key, conn, mine, part, turned)
            if text is not None:
                keys.setdefault(slot, key)
                conn.opened = True
                for number, start, data in frames(text):
                    if number >= 0:
                        conn.streams[mine].setdefault(number, []).append((start, data, p, part.kind == EARLY))
                break
        else:
            failed[slot] = failed.get(slot, 0) + 1
    return conn.opened


def open_body(key, conn, mine, part, turned):
    shown = key.uncover(part.data, part.at, conn.largest[mine])
    if not shown:
        return None
    first, number, head = shown
    body, text = part.data[len(head):], None
    if part.kind == EARLY:
        text = key.open(number, head, body)
    else:
        # 머리글의 비트 하나가 뒤집히면 키를 바꾼 것이다(RFC 9001 6절).
        chain = key.chain
        want = turned[mine] if (first >> 2 & 1) == turned[mine] % 2 else turned[mine] + 1
        if want == len(chain):
            chain.append(chain[-1].following())
        text = chain[want].open(number, head, body)
        if text is None and want > turned[mine] and turned[mine]:  # 늦게 온, 바꾸기 전의 패킷
            want = turned[mine] - 1
            text = chain[want].open(number, head, body)
        if text is not None:
            turned[mine] = max(turned[mine], want)
    if text is not None:
        conn.largest[mine] = max(conn.largest[mine], number)
    return text


def read_talks(conn):
    """HTTP/3 요청과 응답을 (요청, 요청의 패킷, 처음부터 보냈나, 응답 또는 None, 응답의 패킷)으로."""
    if conn.protocols and not any(name.startswith("h3") for name in conn.protocols):
        return
    joined = {mine: {number: join(pieces) for number, pieces in conn.streams[mine].items()} for mine in (True, False)}
    raw = {mine: {number: data for number, (data, _ends) in side.items()} for mine, side in joined.items()}

    def finder(mine):
        return lambda number, at: found_at(joined[mine][number][1], at)[1].no

    asked = http3.read_side(raw[True], http3.table_size(raw[False]), finder(True))
    answers = http3.read_side(raw[False], http3.table_size(raw[True]), finder(False))
    for number, half in asked.items():
        _size, packet, _early = found_at(joined[True][number][1], half.end - 1)
        early = joined[True][number][1][0][2]
        answer = answers.get(number)
        reply = found_at(joined[False][number][1], answer.end - 1)[1] if answer else None
        yield half, packet, early, answer, reply


def found_at(ends, position):
    """이어 붙인 바이트에서 position 번째 글자가 든 조각."""
    low, high = 0, len(ends) - 1
    while low < high:
        mid = (low + high) // 2
        if ends[mid][0] > position:
            high = mid
        else:
            low = mid + 1
    return ends[low]


def notes(connections, missed, names) -> list[str]:
    """보고서에 적을 말. names는 접속마다의 서버 이름."""
    out = []
    if connections:
        rows = dict.fromkeys(f"{name}({VERSION_NAMES[conn.version]}{', ' + '/'.join(conn.protocols[:3]) if conn.protocols else ''})"
                             for conn, name in zip(connections, names))
        shown = ", ".join(list(rows)[:10]) + (f" 외 {len(rows) - 10}곳" if len(rows) > 10 else "")
        out.append(f"HTTP/3(QUIC) 접속 {len(connections)}개: {shown}. 첫 패킷은 표준에 적힌 값으로 누구나 풀 수 있어서, 같은 네트워크의 사람도 서버 이름까지는 봅니다.")
        closed = sum(not conn.opened for conn in connections)
        if any(conn.tried and not conn.opened for conn in connections):
            out.append("키 기록에 이 QUIC 접속의 키가 있지만 풀리지 않았습니다. 캡처가 접속의 처음부터 시작하지 않았거나, 지원하지 않는 암호(CCM)일 수 있습니다.")
        elif closed:
            out.append(f"QUIC 접속 {closed}개의 내용은 잠겨 있습니다. 내 브라우저의 접속이라면 TLS 키 기록을 함께 넣으면 풀립니다.")
    if missed:
        out.append("QUIC처럼 보이지만 첫 패킷을 풀지 못한 접속이 있습니다. 접속의 처음이 캡처에 없거나, 알지 못하는 버전입니다.")
    return out


def find_copies(connections, names, out):
    """첫 인사(난수까지)와 0-RTT 요청이 다른 주소에서 똑같이 또 왔는지 본다. 키가 없어도 알 수 있다."""
    seen = {}
    for conn, name in zip(connections, names):
        early = [p.no for p, mine, part in conn.later if mine and part.kind == EARLY]
        random = conn.said(True)[11:43]
        if not early or len(random) < 32:
            continue
        first = seen.setdefault(random, conn)
        if first is conn:
            continue
        for number in early:
            out.add(("copy", random), number, f"패킷 {first.first.no}에서 시작한 접속({first.client[0]})과 난수가 같음",
                    severity="높음", title="0-RTT 요청을 그대로 다시 보냄(재전송 공격) 의심", where=f"{conn.client[0]} → {name}", actor=conn.client[0],
                    verdict="응답만으로는 알 수 없음", deep="",
                    why="첫 인사의 난수는 접속마다 새로 만들므로 두 접속이 같을 수 없습니다. 누가 엿들은 패킷을 그대로 다시 보낸 것으로 보입니다. "
                        "내용을 못 읽어도 서버는 같은 요청을 한 번 더 처리할 수 있습니다. 드물게 접속 도중에 주소가 바뀐 휴대폰도 이렇게 보입니다.",
                    fix="서버에서 0-RTT를 끄거나, 한 번 쓴 접속 표(세션 티켓)를 다시 받지 않게 합니다. 주문처럼 값을 바꾸는 요청은 425로 돌려보냅니다. "
                        "서버의 기록에서 같은 요청이 두 번 처리됐는지 확인하세요.",
                    filter="quic.long.packet_type == 1", bad="ssl_early_data on;", good="ssl_early_data off;")


def find_replay(messages, out):
    """답을 기다리지 않고 보낸 요청(0-RTT)은 엿들은 사람이 그대로 한 번 더 보낼 수 있다."""
    for m in messages:
        if not m.early or m.method in ("GET", "HEAD", "OPTIONS") or m.status == 425:
            continue
        out.add(("early", m.server, m.path), m.no, f"{m.method} {m.url} → {m.status or '응답 없음'}",
                severity="중간", title="다시 보낼 수 있는 요청(0-RTT)으로 값을 바꿈", where=f"{m.host}{m.path}",
                why="0-RTT는 전에 만난 서버에 인사와 요청을 한꺼번에 보내는 방식입니다. 내용은 못 읽어도, 엿들은 사람이 그 패킷을 그대로 다시 보내면 "
                    "서버가 같은 요청을 한 번 더 처리할 수 있습니다. 주문이나 송금이 두 번 되는 식입니다. 브라우저는 보통 GET만 이렇게 보내지만, 앱이나 다른 프로그램은 그렇지 않을 수 있습니다.",
                fix="값을 바꾸는 요청은 0-RTT로 받지 않고 425(Too Early)로 돌려보냅니다. 브라우저는 연결을 마친 뒤 다시 보냅니다. "
                    "주문 번호처럼 한 번만 쓰는 값을 확인하는 것도 막아 줍니다.",
                filter="quic.long.packet_type == 1",
                bad="ssl_early_data on;", good="ssl_early_data on;\nproxy_set_header Early-Data $ssl_early_data;\n# 앱: Early-Data가 1이고 GET이 아니면 425로 답한다")
