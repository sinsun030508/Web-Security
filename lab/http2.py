"""HTTP/2 대화를 요청과 응답으로 나눈다.

HTTP/2는 한 연결에 여러 요청을 번호(스트림)로 섞어 보내고, 헤더를 압축(HPACK)한다.
압축표가 앞의 헤더에 이어지므로 연결의 처음부터 빠짐없이 캡처돼 있어야 읽을 수 있다.
"""

import struct
from dataclasses import dataclass, field

from hpack import Decoder, HPACKError

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, PUSH_PROMISE, CONTINUATION = 0, 1, 5, 9
END_HEADERS, PADDED, PRIORITY = 0x4, 0x8, 0x20
MAX_STREAMS = 20_000
MAX_HEADERS = 20_000_000  # 압축을 풀어 나온 헤더의 전체 크기(압축 폭탄 대비)


@dataclass
class Half:
    """한 스트림에서 한쪽이 보낸 것."""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytearray = field(default_factory=bytearray)
    end: int = 0  # 마지막 프레임이 끝나는 위치

    @property
    def fields(self):
        return dict(self.headers)


def frames(data, pos):
    """(종류, 표시, 스트림 번호, 내용, 끝 위치)"""
    while pos + 9 <= len(data):
        size = int.from_bytes(data[pos:pos + 3], "big")
        kind, flags, number = data[pos + 3], data[pos + 4], struct.unpack_from("!I", data, pos + 5)[0] & 0x7FFFFFFF
        pos += 9
        if pos + size > len(data):
            return
        yield kind, flags, number, data[pos:pos + size], pos + size
        pos += size


def _unpad(kind, flags, body):
    if kind in (DATA, HEADERS, PUSH_PROMISE) and flags & PADDED:
        if not body or body[0] >= len(body):
            return b""
        body = body[1:len(body) - body[0]]
    if kind == HEADERS and flags & PRIORITY:
        body = body[5:]
    return body


def read_side(data, client) -> dict[int, Half]:
    """{스트림 번호: 보낸 것}. 읽을 수 없는 곳을 만나면 거기까지만 돌려준다."""
    decoder = Decoder()
    decoder.max_allowed_table_size = 1 << 20  # 상대가 허락한 크기를 따지지 않고 읽기만 한다
    found, block, owner, left = {}, bytearray(), 0, MAX_HEADERS
    for kind, flags, number, raw, end in frames(data, len(PREFACE) if client else 0):
        body = _unpad(kind, flags, raw)
        if kind == DATA and number in found:
            found[number].body += body
            found[number].end = end
        elif kind in (HEADERS, PUSH_PROMISE, CONTINUATION):
            if kind == CONTINUATION:
                block += body
            else:
                # 서버가 미리 보내겠다는 요청(PUSH_PROMISE)도 압축표를 바꾸므로 읽고 버린다.
                block, owner = (bytearray(body), number) if kind == HEADERS else (bytearray(body[4:]), 0)
            if not flags & END_HEADERS:
                continue
            try:
                headers = decoder.decode(bytes(block), raw=True)
            except (HPACKError, IndexError, ValueError):
                break
            block = bytearray()
            left -= sum(len(n) + len(v) for n, v in headers)
            if left < 0:
                break
            if not owner:
                continue
            headers = [(n.decode("utf-8", "replace").lower(), v.decode("utf-8", "replace")) for n, v in headers]
            half = found.get(owner)
            # 1xx 중간 안내는 진짜 응답으로 바꾸고, 본문 뒤의 덧붙임 헤더는 버린다.
            if half is None or half.fields.get(":status", "").startswith("1"):
                if len(found) >= MAX_STREAMS:
                    break
                half = found[owner] = Half(headers)
            half.end = end
    return found
