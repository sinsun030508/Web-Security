"""웹소켓 대화 읽기. 웹소켓은 HTTP로 시작한 연결을 그대로 이어 쓰며 양쪽이 아무 때나 글을 보낸다."""

import re
import urllib.parse
import zlib

from lab.pcap_base import SESSION_COOKIE, clean

UPGRADE = re.compile(rb"\r\nupgrade:[ \t]*websocket[ \t]*\r\n", re.I)
MAX_MESSAGES, MAX_SIZE = 5000, 200_000


def read_side(data, side, extensions):
    """data는 업그레이드 헤더부터 시작한다. 업그레이드 뒤에 한쪽이 보낸 글을 [(끝 위치, 글)]로 돌려준다."""
    upgrade = UPGRADE.search(data)
    pos = data.find(b"\r\n\r\n", upgrade.end() - 2) + 4 if upgrade else 3
    if pos == 3:
        return []
    unzip = zlib.decompressobj(-15) if "permessage-deflate" in extensions else None
    forget = f"{side}_no_context_takeover" in extensions
    found, parts, packed, text = [], [], False, False
    while pos + 2 <= len(data) and len(found) < MAX_MESSAGES:
        first, second = data[pos], data[pos + 1]
        size, pos = second & 0x7F, pos + 2
        if size >= 126:
            width = 2 if size == 126 else 8
            size, pos = int.from_bytes(data[pos:pos + width], "big"), pos + width
        key = b""
        if second & 0x80:
            key, pos = data[pos:pos + 4], pos + 4
        if pos + size > len(data):
            break
        body = data[pos:pos + size]
        pos += size
        if key and body:
            pad = (key * (size // 4 + 1))[:size]
            body = (int.from_bytes(body, "big") ^ int.from_bytes(pad, "big")).to_bytes(size, "big")
        kind = first & 0x0F
        if kind >= 8:  # 연결 확인과 종료 신호
            continue
        if kind:
            parts, packed, text = [], bool(first & 0x40), kind == 1
        parts.append(body)
        if not first & 0x80:
            continue
        whole, parts = b"".join(parts), []
        if packed:
            if not unzip:
                break
            try:
                whole = unzip.decompress(whole + b"\0\0\xff\xff", MAX_SIZE)
            except zlib.error:
                break
            if unzip.unconsumed_tail:
                break  # 너무 큰 글. 압축이 이어져 있어 뒤도 풀 수 없다
            if forget:
                unzip = zlib.decompressobj(-15)
        found.append((pos, whole[:MAX_SIZE].decode("utf-8", "replace") if text
                      else f"(글자가 아닌 데이터 {len(whole)}바이트)"))
    return found


def find_hijack(messages, out):
    """다른 사이트의 페이지가 로그인 쿠키를 실은 채 웹소켓을 연 경우(CSWSH)."""
    for m in messages:
        fields = dict(m.headers)
        origin = fields.get("origin", "")
        if m.status != 101 or not SESSION_COOKIE.search(fields.get("cookie", "")):
            continue
        try:
            home = urllib.parse.urlsplit(origin).netloc
        except ValueError:
            continue
        if home and home.lower() != m.host.lower():
            out.add(("cswsh", m.server, m.host, m.path, home), m.no, f"연 곳: {clean(origin)}, 서버가 허락함(101)",
                    severity="중간", title="다른 사이트에서 연 웹소켓", where=f"{m.host}{clean(m.path)}",
                    why="웹소켓에는 CORS가 적용되지 않아, 서버가 Origin을 확인하지 않으면 다른 사이트가 "
                        "로그인한 사용자의 이름으로 대화를 엿보거나 보낼 수 있습니다. 허락한 사이트라면 괜찮습니다.",
                    fix="연결을 받을 때 Origin 헤더가 내 사이트인지 확인합니다.",
                    filter=f"frame.number == {m.no}", deep="csrf",
                    bad="def connect(ws):\n    serve(ws, user_from_cookie())",
                    good='def connect(ws):\n    if request.headers.get("Origin") != "https://my.site":\n'
                         "        return ws.close()\n    serve(ws, user_from_cookie())")
