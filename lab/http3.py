"""HTTP/3 대화를 요청과 응답으로 나눈다.

HTTP/3은 요청마다 스트림 하나를 쓰고, 헤더를 QPACK(RFC 9204)으로 줄인다. 앞에서 보낸 헤더를 다시 쓰는 표는
따로 있는 스트림(인코더 스트림)으로 온다. HTTP/2의 HPACK과 달리 순서가 어긋나도 읽을 수 있게 만든 것이다.
"""

from bisect import bisect_right
from dataclasses import dataclass, field
from itertools import accumulate

from hpack.exceptions import HPACKError
from hpack.huffman_table import decode_huffman

from lab.http2 import MAX_HEADERS, MAX_STREAMS, Half

DATA, HEADERS, SETTINGS = 0, 1, 4
CONTROL, ENCODER = 0, 2  # 한쪽으로만 흐르는 스트림의 종류
TABLE_SIZE = 1  # 설정 번호: 상대가 만들어도 되는 표의 크기
MAX_ENTRIES = 100_000

# RFC 9204 부록 A의 정해진 표. 순서가 곧 번호다.
STATIC = [(name, value) for name, values in (
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""), ("content-length", "0"), ("cookie", ""), ("date", ""), ("etag", ""), ("if-modified-since", ""),
    ("if-none-match", ""), ("last-modified", ""), ("link", ""), ("location", ""), ("referer", ""), ("set-cookie", ""), (":method", ["CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"]),
    (":scheme", ["http", "https"]), (":status", ["103", "200", "304", "404", "503"]), ("accept", ["*/*", "application/dns-message"]), ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"), ("access-control-allow-headers", ["cache-control", "content-type"]), ("access-control-allow-origin", "*"),
    ("cache-control", ["max-age=0", "max-age=2592000", "max-age=604800", "no-cache", "no-store", "public, max-age=31536000"]), ("content-encoding", ["br", "gzip"]),
    ("content-type", ["application/dns-message", "application/javascript", "application/json", "application/x-www-form-urlencoded", "image/gif", "image/jpeg", "image/png", "text/css", "text/html; charset=utf-8", "text/plain", "text/plain;charset=utf-8"]),
    ("range", "bytes=0-"), ("strict-transport-security", ["max-age=31536000", "max-age=31536000; includesubdomains", "max-age=31536000; includesubdomains; preload"]),
    ("vary", ["accept-encoding", "origin"]), ("x-content-type-options", "nosniff"), ("x-xss-protection", "1; mode=block"), (":status", ["100", "204", "206", "302", "400", "403", "421", "425", "500"]),
    ("accept-language", ""), ("access-control-allow-credentials", ["FALSE", "TRUE"]), ("access-control-allow-headers", "*"), ("access-control-allow-methods", ["get", "get, post, options", "options"]),
    ("access-control-expose-headers", "content-length"), ("access-control-request-headers", "content-type"), ("access-control-request-method", ["get", "post"]), ("alt-svc", "clear"),
    ("authorization", ""), ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"), ("early-data", "1"), ("expect-ct", ""), ("forwarded", ""), ("if-range", ""),
    ("origin", ""), ("purpose", "prefetch"), ("server", ""), ("timing-allow-origin", "*"), ("upgrade-insecure-requests", "1"), ("user-agent", ""), ("x-forwarded-for", ""),
    ("x-frame-options", ["deny", "sameorigin"]),
) for value in ([values] if isinstance(values, str) else values)]


class Unreadable(ValueError):
    """깨졌거나 앞부분이 빠져 읽을 수 없는 헤더."""


@dataclass
class Table:
    """한쪽이 만든 표. 캡처는 이미 다 온 것이라 지워진 줄도 그대로 둔다."""
    rows: list[tuple[bytes, bytes]] = field(default_factory=list)
    ends: list[int] = field(default_factory=list)  # 줄마다 인코더 스트림에서 끝나는 위치


def varint(data, pos):
    """QUIC의 길이가 바뀌는 숫자. (값, 다음 위치)"""
    size = 1 << (data[pos] >> 6)
    if pos + size > len(data):
        raise IndexError(pos)
    return int.from_bytes(data[pos:pos + size], "big") & ((1 << (8 * size - 2)) - 1), pos + size


def number(data, pos, bits):
    """앞의 bits 비트에서 시작하는 숫자(RFC 7541 5.1)."""
    top = (1 << bits) - 1
    value = data[pos] & top
    pos += 1
    if value < top:
        return value, pos
    for shift in range(0, 63, 7):
        value += (data[pos] & 0x7F) << shift
        pos += 1
        if not data[pos - 1] & 0x80:
            return value, pos
    raise Unreadable("숫자가 너무 큼")


def text(data, pos, bits):
    """길이가 앞에 적힌 글. 길이 바로 앞의 비트가 1이면 허프만으로 줄인 것이다."""
    packed = data[pos] >> bits & 1
    size, pos = number(data, pos, bits)
    if pos + size > len(data):
        raise IndexError(pos)
    raw = bytes(data[pos:pos + size])
    return decode_huffman(raw) if packed else raw, pos + size


def static(index):
    if index >= len(STATIC):
        raise Unreadable("정해진 표에 없는 번호")
    name, value = STATIC[index]
    return name.encode(), value.encode()


def row(rows, index):
    if not 0 <= index < len(rows):
        raise Unreadable("받지 못한 표의 줄")
    return rows[index]


def read_table(data, pos=0) -> Table:
    """인코더 스트림에서 표를 다시 만든다. 끊긴 곳에서 멈춘다."""
    table = Table()
    rows = table.rows
    try:
        while pos < len(data) and len(rows) < MAX_ENTRIES:
            first = data[pos]
            if first & 0x80:  # 있는 이름에 새 값
                index, pos = number(data, pos, 6)
                name = (static(index) if first & 0x40 else row(rows, len(rows) - 1 - index))[0]
                value, pos = text(data, pos, 7)
            elif first & 0x40:  # 이름과 값 모두 새것
                name, pos = text(data, pos, 5)
                value, pos = text(data, pos, 7)
            elif first & 0x20:  # 표의 크기를 바꿈
                pos = number(data, pos, 5)[1]
                continue
            else:  # 있는 줄을 한 번 더
                index, pos = number(data, pos, 5)
                name, value = row(rows, len(rows) - 1 - index)
            rows.append((name, value))
            table.ends.append(pos)
    except (IndexError, HPACKError, Unreadable):
        pass
    return table


def read_headers(data, rows, known, size) -> list[tuple[bytes, bytes]]:
    """헤더 묶음 하나를 푼다. rows는 표, known은 이때까지 온 줄 수, size는 상대가 허락한 표의 크기."""
    wanted, pos = number(data, 0, 8)
    if wanted:  # 몇 줄까지 온 표를 쓰는지가 나머지만 적혀 있다(RFC 9204 4.5.1.1)
        full = 2 * (size // 32)
        if wanted > full:
            raise Unreadable("표의 크기를 모름")
        most = known + size // 32
        wanted += most // full * full - 1
        if wanted > most:
            wanted -= full
        if wanted < 1:
            raise Unreadable("줄 번호가 맞지 않음")
    minus = data[pos] & 0x80
    delta, pos = number(data, pos, 7)
    base = wanted - delta - 1 if minus else wanted + delta
    found = []
    while pos < len(data):
        first = data[pos]
        if first & 0x80:
            index, pos = number(data, pos, 6)
            found.append(static(index) if first & 0x40 else row(rows, base - 1 - index))
            continue
        if first & 0x40:
            index, pos = number(data, pos, 4)
            name = (static(index) if first & 0x10 else row(rows, base - 1 - index))[0]
        elif first & 0x20:
            name, pos = text(data, pos, 3)
        elif first & 0x10:
            index, pos = number(data, pos, 4)
            found.append(row(rows, base + index))
            continue
        else:
            index, pos = number(data, pos, 3)
            name = row(rows, base + index)[0]
        value, pos = text(data, pos, 7)
        found.append((name, value))
    return found


def frames(data, pos=0):
    """(종류, 내용, 끝 위치). 끊긴 프레임은 버린다."""
    try:
        while pos < len(data):
            kind, pos = varint(data, pos)
            size, pos = varint(data, pos)
            if pos + size > len(data):
                return
            yield kind, data[pos:pos + size], pos + size
            pos += size
    except IndexError:
        return


def one_way(streams):
    """{종류: (스트림 번호, 내용이 시작하는 위치)}: 설정과 표가 오는 스트림."""
    found = {}
    for key, data in streams.items():
        if key & 2 and data:
            try:
                kind, pos = varint(data, 0)
            except IndexError:
                continue
            found.setdefault(kind, (key, pos))
    return found


def table_size(streams) -> int:
    """이쪽이 상대에게 허락한 표의 크기."""
    key, pos = one_way(streams).get(CONTROL, (None, 0))
    for kind, body, _end in frames(streams[key], pos) if key is not None else ():
        at = 0
        try:
            while kind == SETTINGS and at < len(body):
                name, at = varint(body, at)
                value, at = varint(body, at)
                if name == TABLE_SIZE:
                    return min(value, 1 << 24)
        except IndexError:
            pass
        break
    return 0


def read_side(streams, size, arrived=None) -> dict[int, Half]:
    """{스트림 번호: 보낸 것}. streams는 이쪽이 보낸 {번호: 이어 붙인 바이트}, size는 상대가 허락한 표의 크기.
    arrived(번호, 위치)는 그 바이트가 온 차례를 알려 준다. 없으면 표가 모두 먼저 온 것으로 본다."""
    key, pos = one_way(streams).get(ENCODER, (None, 0))
    table = read_table(streams[key], pos) if key is not None else Table()
    when = list(accumulate((arrived(key, end - 1) for end in table.ends), max)) if arrived else []
    found, left = {}, MAX_HEADERS
    for number_, data in sorted(streams.items()):
        if number_ & 3 or len(found) >= MAX_STREAMS:  # 브라우저가 연 두 방향 스트림만 요청이다
            continue
        half = None
        for kind, body, end in frames(data):
            if kind == DATA and half:
                half.body += body
                half.end = end
            elif kind == HEADERS:
                known = len(table.rows)
                if arrived:
                    now = arrived(number_, end - 1)
                    known = bisect_right(when, now)
                try:
                    headers = read_headers(body, table.rows, known, size)
                except (IndexError, HPACKError, Unreadable):
                    break
                left -= sum(len(n) + len(v) for n, v in headers)
                if left < 0:
                    return found
                # 1xx 중간 안내는 진짜 응답으로 바꾸고, 본문 뒤의 덧붙임 헤더는 버린다.
                if half is None or half.fields.get(":status", "").startswith("1"):
                    half = found[number_] = Half([(n.decode("utf-8", "replace").lower(), v.decode("utf-8", "replace")) for n, v in headers])
                half.end = end
    return found
