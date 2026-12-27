"""패킷 자동 분석: 캡처 파일에서 위험한 통신과 공격 흔적을 찾아 보고서로 만든다.

Wireshark에서 사람이 하던 일(필터 걸기, Follow Stream, 공격 문자열 찾기)을 대신한다.
찾은 항목마다 패킷 번호와 Wireshark 필터를 함께 알려 주어 직접 확인할 수 있게 한다.
보고서를 남에게 보여 줄 수 있으므로 비밀번호·쿠키 값은 가려서 담는다.

실행: python -m lab.pcap_auto 파일.pcapng        (파일 분석)
      python -m lab.pcap_auto --live 30          (실습 사이트 통신을 30초 캡처한 뒤 분석)
      python -m lab.pcap_auto --watch 폴더        (새 캡처 파일이 생길 때마다 분석)
"""

import argparse
import base64
import html
import ipaddress
import json
import re
import struct
import sys
import time
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from lab import access_log, har, http2, pcap_db, pcap_files, pcap_leak, pcap_login, pcap_more, pcap_names, pcap_quic, pcap_remote, pcap_rules, pcap_share, pcap_six, pcap_web, pcap_ws, tls_decrypt
from lab.detect import RULES
from lab.pcap_base import (
    HTTPS_FIX, PASSWORD_FIELD, SESSION_COOKIE, SEVERITY_ORDER, TOKEN_FIELD, VERDICTS, WINDOW, Finding, Findings,
    burst, clean, duration, filter_text, mask, show,
)
from lab.pcap_reader import ACK, SYN, CaptureError, Packet, read_packets, read_tls_keys
from lab.unzip import can_read, unzip

BRUTE_COUNT = 5
SCAN_PORTS = 15
SWEEP_COUNT = 20
HOST_COUNT = 15
FLOOD_COUNT, FLOOD_SECONDS = 100, 10
MAX_TEXT = 200_000  # 응답 하나에서 풀어 보는 글자 수
TEXT_BUDGET = 50_000_000  # 캡처 하나에서 풀어 보는 전체 양(압축 폭탄 대비)
MAX_VALUE = 2000  # 공격 문자열을 찾을 때 값 하나에서 보는 글자 수
MAX_FINDINGS = 100
MAX_STORED, MAX_PAGES = 30, 500  # 저장형 XSS를 볼 때 따라가는 값과 페이지 수
MAX_WATCH_FILE = 200_000_000
MAX_UNPACKED = 100_000_000


@dataclass
class Message:
    """HTTP 요청 하나와 짝이 되는 응답."""
    no: int  # Wireshark가 HTTP로 표시하는 패킷 번호
    ts: float
    client: str
    server: str
    method: str
    host: str
    path: str
    params: list[tuple[str, str]]
    headers: list[tuple[str, str]]
    query: list[tuple[str, str]]
    status: int = 0
    response_no: int = 0
    body: bytes = b""
    reply_headers: list[tuple[str, str]] = field(default_factory=list)
    reply_body: bytes = b""
    encrypted: bool = False  # TLS로 암호화된 것을 키로 풀어 본 대화
    http2: bool = False
    http3: bool = False
    early: bool = False  # 연결을 마치기 전에 미리 보낸 요청(0-RTT)
    hidden: set[str] = field(default_factory=set)  # 비밀 값으로 밝혀져 가릴 칸의 이름

    @property
    def url(self):
        """주소에 담긴 비밀 값은 가리고 보여 준다."""
        shown = "&".join(f"{k}={mask(v) if k in self.hidden else show(k, v)}" for k, v in self.query)
        return clean(self.path + ("?" + shown if shown else ""), 160)


@dataclass
class Report:
    name: str
    total: int
    seconds: float
    truncated: bool
    protocols: list[tuple[str, int]]
    talkers: list[tuple[str, str, int]]
    hosts: list[tuple[str, str, int, int, list[int]]]  # (주소, 어디, 보낸 바이트, 받은 바이트, 열린 포트)
    names: list[str]
    tls_hosts: list[str]
    messages: list[Message]
    findings: list[Finding]
    stories: list[tuple[str, list[tuple[float, Finding]]]]  # (공격자, [(시작한 때, 항목)])
    timeline: list[tuple[float, int, int]]  # (시작한 때, 보통 패킷 수, 공격에 쓰인 패킷 수)
    notes: list[str]
    files: list[pcap_files.File]
    when: dict = field(default_factory=dict)  # 문제에 나온 패킷의 시각과, 처음과 끝(0, -1)의 시각
    unit: str = "패킷"  # 번호로 세는 것: 패킷(캡처), 요청(브라우저의 HAR)

    def messages_at(self, no):
        """한 패킷에 요청이 여럿 담길 수 있다(HTTP/2 등)."""
        return [m for m in self.messages if m.no == no]

    @property
    def local_only(self):
        """내 컴퓨터 안에서만 오간 통신인지."""
        return bool(self.talkers) and all(
            ip in ("::1", "localhost", har.BROWSER) or ip.startswith("127.") for a, b, _n in self.talkers for ip in (a, b))

    @property
    def counts(self):
        found = Counter(f.severity for f in self.findings)
        return [(s, found[s]) for s in SEVERITY_ORDER]


# ---- TCP 대화 합치기 (Follow Stream) ----

class Stream:
    def __init__(self, packet):
        self.client = (packet.src, packet.sport)
        self.server = (packet.dst, packet.dport)
        self.syn = packet.seq if packet.flags & SYN else None
        self.sides = {True: [], False: []}  # True: 클라이언트가 보낸 쪽


def build_streams(packets) -> list[Stream]:
    streams, current = [], {}
    for p in packets:
        if p.proto != "TCP":
            continue
        ends = frozenset(((p.src, p.sport), (p.dst, p.dport)))
        stream = current.get(ends)
        opening = p.flags & SYN and not p.flags & ACK
        # 같은 포트를 다시 쓰는 새 연결은 따로 센다(SYN 재전송은 같은 연결).
        if stream is None or (opening and stream.syn != p.seq):
            stream = current[ends] = Stream(p)
            if p.flags & SYN and p.flags & ACK:  # 첫 SYN을 놓친 캡처
                stream.client, stream.server = stream.server, stream.client
            streams.append(stream)
        if p.payload:
            stream.sides[(p.src, p.sport) == stream.client].append(p)
    return streams


def reassemble(segments) -> list[tuple[bytes, list[tuple[int, Packet]]]]:
    """순서대로 이어 붙인다. 빠진 곳이 있으면 거기서 나눈다.
    돌려주는 값: (이어 붙인 바이트, [(이 패킷까지의 끝 위치, 패킷)])"""
    if not segments:
        return []
    base = segments[0].seq
    # 순서 번호는 2^32에서 0으로 돌아가므로 첫 패킷과의 차이로 비교한다.
    placed = sorted((((p.seq - base + 2**31) % 2**32) - 2**31, p.no, p) for p in segments)
    chunks, parts, ends, size, expected = [], [], [], 0, None
    for start, _no, p in placed:
        if expected is not None and start > expected:
            chunks.append((b"".join(parts), ends))
            parts, ends, size, expected = [], [], 0, None
        skip = 0 if expected is None else expected - start  # 재전송으로 겹친 만큼 버린다
        fresh = p.payload[skip:]
        if fresh:
            parts.append(fresh)
            size += len(fresh)
            ends.append((size, p))
            expected = start + skip + len(fresh)
    chunks.append((b"".join(parts), ends))
    return chunks


def packet_at(ends, position) -> Packet:
    """이어 붙인 바이트에서 position 번째 글자를 담은 패킷."""
    low, high = 0, len(ends) - 1
    while low < high:
        mid = (low + high) // 2
        if ends[mid][0] > position:
            high = mid
        else:
            low = mid + 1
    return ends[low][1]


# ---- HTTP ----

REQUEST_LINE = re.compile(
    rb"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE) ([^\s]{1,8000}) HTTP/1\.[01]\r\n")
STATUS_LINE = re.compile(rb"HTTP/1\.[01] (\d{3})[^\r\n]{0,200}\r\n")


def http_messages(chunks, start_line, methods=()):
    """(첫 줄 매치, 헤더, 본문, 마지막 바이트를 담은 패킷)을 차례로 돌려준다."""
    index = 0
    for data, ends in chunks:
        pos = 0
        while True:
            line = start_line.search(data, pos)
            head_end = data.find(b"\r\n\r\n", line.end() - 2) if line else -1
            if head_end < 0:
                break
            headers = []
            for raw in data[line.end():head_end].decode("utf-8", "replace").split("\r\n"):
                name, colon, value = raw.partition(":")
                if colon:
                    headers.append((name.strip().lower(), value.strip()))
            body_start = head_end + 4
            # HEAD의 응답과 204·304 응답은 길이가 적혀 있어도 본문이 없다.
            no_body = start_line is STATUS_LINE and (
                line.group(1) in (b"204", b"304") or methods[index:index + 1] == ["HEAD"])
            if not line.group(1).startswith(b"1"):
                index += 1
            fields = dict(headers)
            if no_body or start_line is STATUS_LINE and line.group(1).startswith(b"1"):
                body, pos = b"", body_start
            elif (start_line is STATUS_LINE and "content-length" not in fields
                  and "transfer-encoding" not in fields):
                body, pos = data[body_start:], len(data)  # 길이가 없으면 연결이 끝날 때까지가 본문
            else:
                body, pos = _read_body(data, body_start, fields)
            yield line, headers, body, packet_at(ends, max(pos, body_start) - 1)
            pos = max(pos, body_start)


def _read_body(data, pos, headers):
    if "chunked" in headers.get("transfer-encoding", "").lower():
        parts = []
        while True:
            line_end = data.find(b"\r\n", pos, pos + 100)
            size_text = data[pos:line_end].split(b";")[0].strip() if line_end >= 0 else b""
            if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size_text):
                return b"".join(parts), pos
            size, pos = int(size_text, 16), line_end + 2
            if size == 0:
                return b"".join(parts), min(pos + 2, len(data))
            parts.append(data[pos:pos + size])
            pos = min(pos + size + 2, len(data))
    length = headers.get("content-length", "")
    size = int(length) if re.fullmatch(r"[0-9]{1,12}", length) else 0
    end = min(pos + size, len(data))
    return data[pos:end], end


def body_params(content_type, body) -> list[tuple[str, str]]:
    text = body[:200_000].decode("utf-8", "replace")
    kind = content_type.lower()
    if "x-www-form-urlencoded" in kind:
        return _parse_pairs(text)
    if "json" in kind:
        try:
            return _flatten("", json.loads(text), [])
        except (ValueError, RecursionError):
            return []
    if "multipart/form-data" in kind:
        boundary = re.search(r'boundary="?([^";]{1,100})', content_type)
        pairs = []
        for part in text.split("--" + boundary.group(1)) if boundary else []:
            head, _, value = part.partition("\r\n\r\n")
            name = re.search(r'\bname="([^"]*)"', head)
            if name and "filename=" not in head:  # 파일 내용은 보지 않는다
                pairs.append((name.group(1), value.removesuffix("\r\n")))
        return pairs
    return []


def _parse_pairs(text):
    try:
        return urllib.parse.parse_qsl(text, keep_blank_values=True, max_num_fields=1000)
    except ValueError:
        return []


def _flatten(name, value, out):
    """{"user": {"id": 1}} → [("user.id", "1")]"""
    if len(out) >= 1000:
        return out
    if isinstance(value, dict):
        for key, inner in value.items():
            _flatten(f"{name}.{key}" if name else key, inner, out)
    elif isinstance(value, list):
        for inner in value:
            _flatten(name, inner, out)
    else:
        out.append((name, str(value)))
    return out


def read_http2(stream, chunks) -> list[Message]:
    data, ends = chunks[True][0]
    replies, reply_ends = chunks[False][0] if chunks[False] else (b"", [])
    answers = http2.read_side(replies, client=False)
    found = []
    for number, asked in http2.read_side(data, client=True).items():
        answer = answers.get(number)
        found.append(read_pair(stream, asked, packet_at(ends, asked.end - 1), answer,
                               packet_at(reply_ends, answer.end - 1) if answer else None))
        found[-1].http2 = True
    return found


def read_pair(stream, asked, packet, answer, reply) -> Message:
    """HTTP/2나 HTTP/3의 요청 하나와 그 답."""
    fields = asked.fields
    path, _, query_text = fields.get(":path", "/").partition("?")
    query = _parse_pairs(query_text)
    body = bytes(asked.body)
    message = Message(
        packet.no, packet.ts, stream.client[0], "%s:%d" % stream.server, clean(fields.get(":method", "?"), 20),
        clean(fields.get(":authority") or fields.get("host") or stream.server[0]), urllib.parse.unquote(path),
        query + body_params(fields.get("content-type", ""), body),
        _plain_headers(asked.headers), query, body=body)
    if answer and re.fullmatch(r"[2-9][0-9]{2}", answer.fields.get(":status", "")):
        message.status = int(answer.fields[":status"])
        message.response_no = reply.no
        message.reply_headers, message.reply_body = _plain_headers(answer.headers), bytes(answer.body)
    return message


def read_quic(packets, keys, tls_hosts, out):
    """HTTP/3 접속에서 (요청들, 패킷 번호들, 풀린 접속 수, 보고서에 적을 말)."""
    connections, missed = pcap_quic.read_connections(packets)
    found, names, used, opened = [], [], set(), 0
    for conn in connections:
        name = tls_hello(conn.said(True), 1) or conn.server[0]
        names.append(name)
        used.update(p.no for p, _mine, _part in conn.later)
        used.update(p.no for side in conn.hello.values() for _start, _data, p, _early in side)
        if not keys or not pcap_quic.open_later(conn, keys, tls_decrypt.server_choice):
            tls_hosts[name] += 1
            continue
        opened += 1
        for asked, packet, early, answer, reply in pcap_quic.read_talks(conn):
            message = read_pair(conn, asked, packet, answer, reply)
            message.encrypted = message.http3 = True
            message.early = early
            found.append(message)
    pcap_quic.find_copies(connections, names, out)
    return found, used, opened, pcap_quic.notes(connections, missed, names)


def _plain_headers(headers):
    """:path 같은 HTTP/2 전용 칸을 빼고, 나누어 보낸 쿠키를 하나로 합친다."""
    cookies = "; ".join(v for n, v in headers if n == "cookie")
    return [(n, v) for n, v in headers if n[:1] != ":" and n != "cookie"] + ([("cookie", cookies)] if cookies else [])


def read_http(stream, chunks) -> list[Message]:
    if chunks[True] and chunks[True][0][0].startswith(http2.PREFACE):
        return read_http2(stream, chunks)
    found = []
    for line, headers, body, packet in http_messages(chunks[True], REQUEST_LINE):
        target = line.group(2).decode("utf-8", "replace")
        if target.startswith("http"):  # 프록시로 보낸 요청은 주소 전체가 들어 있다
            target = re.sub(r"^https?://[^/?]*", "", target)
        path, _, query_text = target.partition("?")
        fields = dict(headers)
        query = _parse_pairs(query_text)
        found.append(Message(
            packet.no, packet.ts, stream.client[0], "%s:%d" % stream.server,
            line.group(1).decode(), clean(fields.get("host") or stream.server[0]),
            urllib.parse.unquote(path), query + body_params(fields.get("content-type", ""), body),
            headers, query, body=body))
    # 1xx는 중간 안내라 요청의 답이 아니다.
    replies = [r for r in http_messages(chunks[False], STATUS_LINE, [m.method for m in found])
               if r[0].group(1)[:1] != b"1"]
    # 응답은 요청 순서대로 온다. 중간이 빠진 캡처는 짝이 어긋날 수 있어 맞추지 않는다.
    if len(chunks[True]) == 1 and len(chunks[False]) == 1:
        for message, (line, headers, body, packet) in zip(found, replies):
            message.status = int(line.group(1))
            message.response_no = packet.no
            message.reply_headers, message.reply_body = headers, body
    if found and chunks[False] and "websocket" in dict(found[-1].headers).get("upgrade", "").lower():
        found += read_websocket(stream, chunks, found[-1])
    return found


def read_websocket(stream, chunks, opening) -> list[Message]:
    """브라우저가 보낸 글 하나를 요청 하나로 다룬다. 다음 글 전까지 서버가 보낸 글을 그 답으로 본다."""
    (sent, sent_ends), (got, got_ends) = chunks[True][0], chunks[False][0]
    answer = got.rfind(b"HTTP/1.1 101", 0, 1_000_000)
    if answer < 0 or not pcap_ws.UPGRADE.search(got, answer):
        return []
    opening.status, opening.response_no = 101, packet_at(got_ends, answer).no
    agreed = got[answer:got.find(b"\r\n\r\n", answer)].decode("latin-1").lower()
    start = max(sent.lower().rfind(b"\r\nupgrade: websocket"), 0)
    talks = [(packet_at(sent_ends, start + end - 1), True, text)
             for end, text in pcap_ws.read_side(sent[start:], "client", agreed)]
    talks += [(packet_at(got_ends, answer + end - 1), False, text)
              for end, text in pcap_ws.read_side(got[answer:], "server", agreed)]
    found = []
    for packet, mine, text in sorted(talks, key=lambda t: t[0].no):
        if mine or not found:
            params = (body_params("application/json", text.encode()) or [("메시지", text)]) if mine else []
            found.append(Message(packet.no, packet.ts, opening.client, opening.server, "WS", opening.host,
                                 opening.path, params, [], [], body=text.encode() if mine else b""))
        if not mine:
            m = found[-1]
            m.response_no = m.response_no or packet.no
            m.reply_body += text.encode() + b"\n"
    return found


# ---- DNS와 TLS ----

def dns_query_name(payload) -> str | None:
    """DNS 질문의 이름. 응답이나 깨진 패킷이면 None."""
    if len(payload) < 17 or payload[2] & 0x80 or struct.unpack_from("!H", payload, 4)[0] != 1:
        return None
    labels, pos = [], 12
    while pos < len(payload) and payload[pos]:
        size = payload[pos]
        if size > 63 or pos + 1 + size > len(payload):
            return None
        labels.append(payload[pos + 1:pos + 1 + size].decode("ascii", "replace"))
        pos += 1 + size
    return clean(".".join(labels), 255) or None


TLS_NAMES = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
             0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


def tls_hello(data, kind):
    """ClientHello(1)는 접속할 이름(SNI), ServerHello(2)는 고른 TLS 버전을 돌려준다."""
    try:
        if data[0] != 22 or data[1] != 3 or data[5] != kind:
            return None
        version = struct.unpack_from("!H", data, 9)[0]
        pos = 43 + 1 + data[43]  # 난수 뒤의 세션 ID
        if kind == 1:
            pos += 2 + struct.unpack_from("!H", data, pos)[0]
            pos += 1 + data[pos]
        else:
            pos += 3
        name = ""
        if pos + 2 <= len(data):
            stop = min(pos + 2 + struct.unpack_from("!H", data, pos)[0], len(data))
            pos += 2
            while pos + 4 <= stop:
                code, size = struct.unpack_from("!HH", data, pos)
                value = data[pos + 4:pos + 4 + size]
                if code == 0 and kind == 1 and len(value) > 5:
                    name = clean(value[5:].decode("ascii", "replace"), 255)
                if code == 43 and kind == 2 and len(value) == 2:  # TLS 1.3은 여기에 적힌다
                    version = struct.unpack("!H", value)[0]
                pos += 4 + size
        return name if kind == 1 else version
    except (IndexError, struct.error):
        return None


# ---- 탐지 ----

# 공격 이름 → (심화 편, 문제가 되는 코드, 고친 코드, 막는 법)
ATTACK_HELP = {
    "SQL 인젝션 징후": (
        "sqli", "db.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
        'db.execute("SELECT * FROM users WHERE name = ?", (name,))',
        "입력값을 SQL 문장에 이어 붙이지 말고 ? 자리로 전달합니다."),
    "XSS 징후": (
        "xss", "<p>검색어: {{ q|safe }}</p>", "<p>검색어: {{ q }}</p>",
        "화면에 넣을 때 HTML 이스케이프를 합니다. CSP 헤더를 2차 방어로 둡니다."),
    "템플릿 인젝션 징후": (
        "ssti", 'render_template_string("안녕 " + name)',
        'render_template_string("안녕 {{ name }}", name=name)',
        "입력값을 템플릿 문장에 섞지 말고 변수로 넘깁니다."),
    "경로 조작 징후": (
        "traversal", 'open("files/" + name)', 'send_from_directory("files", name)',
        "정해진 폴더 밖으로 나가는 경로를 거부합니다."),
    "명령어 주입 징후": (
        "cmdi", 'subprocess.run("ping " + host, shell=True)',
        'subprocess.run(["ping", "-c", "1", host])  # host는 형식을 먼저 확인',
        "셸을 거치지 않고 인자를 목록으로 넘기며, 입력 형식을 먼저 확인합니다."),
}


def find_plaintext(m, out):
    """암호화 없이 지나간 비밀번호와 세션 쿠키."""
    where = f"{m.method} {m.host}{clean(m.path)}"
    names = {k for k, v in m.params if PASSWORD_FIELD.search(k) and v and not m.encrypted}
    for name in sorted(names):
        value = next(v for k, v in m.params if k == name and v)
        out.add(("password", m.server, m.host, m.path, name), m.no,
                f"{clean(name)} = {mask(value)}",
                severity="높음", title="비밀번호가 암호화 없이 전송됨", where=where,
                why="HTTP는 내용을 암호화하지 않아, 같은 와이파이나 중간 장비에서 패킷을 보는 사람이 "
                    "비밀번호를 그대로 읽을 수 있습니다.",
                fix=HTTPS_FIX, filter=f"frame.number == {m.no}")
    if any(PASSWORD_FIELD.search(k) and v for k, v in m.query):
        out.add(("password-url", m.server, m.host, m.path), m.no, m.url,
                severity="중간", title="비밀번호가 주소(URL)에 들어 있음", where=where,
                why="주소는 방문 기록과 서버 로그에 남으므로 HTTPS를 써도 비밀번호가 새어 나갈 수 있습니다.",
                fix="비밀번호는 POST 본문으로 보냅니다.", filter=f"frame.number == {m.no}",
                bad='<form method="get">', good='<form method="post">')
    for name, value in [] if m.encrypted else m.headers:
        if name == "authorization" and value.lower().startswith("basic "):
            try:
                user = base64.b64decode(value[6:].strip()).decode("utf-8", "replace").partition(":")[0]
            except ValueError:
                user = "(읽을 수 없음)"
            out.add(("basic", m.server, m.host), m.no, f"아이디 {clean(user)}, 비밀번호는 가림",
                    severity="높음", title="Basic 인증 정보가 암호화 없이 전송됨", where=where,
                    why="Basic 인증은 아이디와 비밀번호를 Base64로 바꿀 뿐 암호화하지 않습니다. "
                        "누구나 원래 값으로 되돌릴 수 있습니다.",
                    fix=HTTPS_FIX, filter="http.authorization")
        elif name == "cookie":
            for part in value.split(";"):
                cookie, _, secret = part.strip().partition("=")
                if secret and SESSION_COOKIE.search(cookie):
                    out.add(("cookie", m.server, m.host, cookie), m.no,
                            f"{clean(cookie)} = {mask(secret)}",
                            severity="중간", title="로그인 쿠키가 암호화 없이 전송됨", where=m.host,
                            why="이 쿠키를 가로채면 비밀번호를 몰라도 로그인된 사용자로 행세할 수 있습니다.",
                            fix="HTTPS를 쓰고 쿠키에 Secure와 HttpOnly 속성을 붙입니다.",
                            filter=f'http.cookie contains "{filter_text(cookie)}"',
                            bad="SESSION_COOKIE_SECURE = False", good="SESSION_COOKIE_SECURE = True")


# ---- 공격이 통했는지 응답으로 판정 ----

LEAK_SIGNS = {
    "SQL 인젝션 징후": ("DB 오류 문구", re.compile(
        r"error in your SQL syntax|unrecognized token|SQLSTATE\[|ORA-\d{5}|unterminated quoted string"
        r"|Unclosed quotation mark|near \"[^\"]{0,40}\": syntax error|no such column", re.I)),
    "경로 조작 징후": ("시스템 파일 내용", re.compile(
        r"root:[^:\s]{0,20}:0:0:|\[boot loader\]|\[extensions\]|-----BEGIN [A-Z ]{0,20}PRIVATE KEY")),
    "명령어 주입 징후": ("명령 실행 결과", re.compile(
        r"uid=\d+\([\w-]+\) gid=\d+|root:[^:\s]{0,20}:0:0:")),
}


class Bodies:
    """응답 본문을 글자로 풀어 준다. 압축은 정해진 양까지만 푼다."""

    def __init__(self):
        self.left = TEXT_BUDGET

    def text(self, m) -> str:
        data, fields = m.reply_body, dict(m.reply_headers)
        if not data or self.left <= 0 or not re.match(
                r"text/|application/(json|xml|javascript|xhtml)|$", fields.get("content-type", "").lower()):
            return ""
        opened = unzip(data, fields.get("content-encoding", "identity").lower().strip(), MAX_TEXT)
        if not opened:
            return ""
        data = opened[0][:MAX_TEXT]
        self.left -= len(data)
        return data.decode("utf-8", "replace")


def judge(rule, value, m, text, usual) -> tuple[str, str]:
    """(판정, 근거). usual은 같은 주소에 평범한 값을 보냈을 때의 응답들이다."""
    if not m.status and m.method != "WS":
        return VERDICTS[1], "응답이 캡처에 없음"
    if m.status in (400, 403, 406, 429):
        return VERDICTS[2], f"서버가 {m.status} 응답으로 거부함"
    if rule == "XSS 징후" and value and text:
        if "html" in dict(m.reply_headers).get("content-type", "").lower() and value in text:
            csp = dict(m.reply_headers).get("content-security-policy", "")
            if re.search(r"(default|script)-src", csp) and "unsafe-inline" not in csp:
                return VERDICTS[1], "공격 코드가 응답에 그대로 있지만, CSP 헤더가 실행을 막을 수 있음"
            return VERDICTS[0], "공격 코드가 응답 HTML에 그대로 들어 있음"
        if value in html.unescape(text):
            return VERDICTS[2], "공격 코드가 이스케이프되어 글자로만 나옴"
    if rule == "템플릿 인젝션 징후":
        sum_ = re.search(r"\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}", value)
        # 입력을 그대로 되돌려 주는 페이지는, 평소 응답과 비교할 수 있을 때만 판단한다.
        if sum_ and (usual or sum_.group() not in html.unescape(text)):
            answer = re.compile(rf"\b{int(sum_.group(1)) * int(sum_.group(2))}\b")
            if answer.search(text) and not any(answer.search(t) for t in usual):
                return VERDICTS[0], f"{clean(sum_.group())}의 계산 결과가 응답에 나옴"
    if rule in LEAK_SIGNS:
        name, sign = LEAK_SIGNS[rule]
        # 원래 그 문구가 있는 페이지(설명 글 등)를 성공으로 오해하지 않게, 보낸 값과 평소 응답은 뺀다.
        hit = sign.search(html.unescape(text))
        if hit and hit.group() not in value and not any(sign.search(html.unescape(t)) for t in usual):
            return VERDICTS[0], f"응답에서 찾은 것: {name}"
    return VERDICTS[1], ""


def match_attacks(m) -> list[tuple]:
    """요청의 입력값과 경로에서 공격 문자열을 찾는다. 규칙은 공격 탐지 로그(/logs)와 같다."""
    found = []
    for name, value in [*m.params, ("주소 경로", m.path)]:
        for rule, pattern, severity, why in RULES:
            if name == "주소 경로" and rule == "명령어 주입 징후":
                continue  # 경로의 ;는 정상 주소에도 쓰인다
            if name in m.hidden and rule == "명령어 주입 징후":
                continue  # 훔친 쿠키 목록의 ;는 명령을 잇는 것이 아니다
            if pattern.search(value[:MAX_VALUE]):
                found.append((name, value, rule, severity, why))
                break
    return found


def find_attacks(messages, out, bodies):
    attacks = [(m, match_attacks(m)) for m in messages]
    watched = []  # 바로 되돌아오지 않은 XSS 값. 저장됐다가 나중에 나오는지 본다
    usual = defaultdict(list)  # 공격이 아닌 요청의 응답을 주소마다 몇 개만 둔다
    targets = {(m.server, m.host, m.path) for m, found in attacks if found}
    for m, found in attacks:
        place = m.server, m.host, m.path
        if not found and place in targets and len(usual[place]) < 3:
            usual[place].append(bodies.text(m))
    for m, found in attacks:
        text = bodies.text(m) if found else ""
        for name, value, rule, severity, why in found:
            deep, bad, good, fix = ATTACK_HELP[rule]
            verdict, reason = judge(rule, value, m, text, usual[m.server, m.host, m.path])
            lost = m.status == 200 and not m.reply_body  # 답을 못 봤으면 저장됐다고 짐작하지 않는다
            if rule == "XSS 징후" and verdict == VERDICTS[1] and not reason and not lost and len(watched) < MAX_STORED:
                watched.append((m, name, value))
            reply = f" → 응답 {m.status}" if m.status else ""
            reply += f" ({reason})" if reason else ""
            item = out.add(
                (rule, m.client, m.server, m.host, m.path, name), m.no,
                f"{clean(name)} = {mask(value) if name in m.hidden else show(name, value)}{reply}",
                severity=severity, title=rule.replace(" 징후", " 시도 의심"),
                where=f"{m.client} → {m.method} {m.host}{clean(m.path)}", why=why,
                fix=fix, filter=f"frame.number == {m.no}", deep=deep, bad=bad, good=good,
                actor=m.client, verdict=verdict)
            if VERDICTS.index(verdict) < VERDICTS.index(item.verdict):
                item.verdict = verdict
            if verdict == VERDICTS[0]:
                item.severity = "높음"
                item.filter = f"frame.number == {m.no}"
    if watched:
        find_stored_xss(watched, messages, out, bodies)


def find_stored_xss(watched, messages, out, bodies):
    """앞에서 보낸 공격 코드가 나중에 연 페이지에 나오는지 본다(저장형 XSS)."""
    pages = [m for m in messages if m.status == 200 and m.no > watched[0][0].no
             and "html" in dict(m.reply_headers).get("content-type", "").lower()][:MAX_PAGES]
    waiting = dict(enumerate(watched))
    for page in pages:
        text = bodies.text(page) if waiting else ""
        plain = html.unescape(text)
        for i, (m, name, value) in list(waiting.items()):
            if (page.no <= m.no or page.server != m.server or value not in plain
                    or any(value in v for _k, v in page.params)):
                continue
            del waiting[i]
            item = out.items["XSS 징후", m.client, m.server, m.host, m.path, name]
            raw = value in text
            csp = dict(page.reply_headers).get("content-security-policy", "")
            held = raw and re.search(r"(default|script)-src", csp) and "unsafe-inline" not in csp
            verdict = VERDICTS[1] if held else VERDICTS[0] if raw else VERDICTS[2]
            how = ("그대로 있지만, CSP 헤더가 실행을 막을 수 있음" if held else "그대로 나옴(저장형 XSS)" if raw
                   else "이스케이프되어 글자로만 나옴")
            item.evidence.append(f"나중에 {page.client}에서 연 {clean(page.path)}(패킷 {page.response_no}번)에 {how}")
            if verdict == VERDICTS[0] or item.verdict == VERDICTS[1]:
                item.verdict = verdict


# ---- 개인정보 ----

RESIDENT_NO = re.compile(r"(?<![\d-])\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[1-8]\d{6}(?![\d-])")
CARD_NO = re.compile(r"(?<![\d-])[3-6]\d{3}([- ]?)\d{4}\1\d{4}\1\d{4}(?![\d-])")


def is_card(number: str) -> bool:
    """카드 번호의 마지막 자리 검사(룬 알고리즘). 아무 숫자나 카드로 보지 않게 한다."""
    digits = [int(c) for c in number if c.isdigit()][::-1]
    return sum(d if i % 2 == 0 else d * 2 - 9 * (d > 4) for i, d in enumerate(digits)) % 10 == 0


def find_personal(messages, out, bodies):
    for m in messages:
        if m.encrypted:
            continue
        sent = "\n".join(v[:MAX_VALUE] for _k, v in m.params)
        for side, no, text in (("요청", m.no, sent), ("응답", m.response_no, bodies.text(m))):
            for name, numbers in (
                    ("주민등록번호", {n.group() for n in RESIDENT_NO.finditer(text)}),
                    ("카드 번호", {n.group() for n in CARD_NO.finditer(text) if is_card(n.group())})):
                if numbers:
                    out.add(("personal", m.server, m.host, m.path), no,
                            f"{side}에 {name} 모양의 숫자 {len(numbers)}개(값은 가림)",
                            severity="높음", title="개인정보가 암호화 없이 전송됨",
                            where=f"{m.method} {m.host}{clean(m.path)}",
                            why="주민등록번호나 카드 번호로 보이는 값이 HTTP로 지나가, 중간에서 그대로 읽을 수 있습니다.",
                            fix=HTTPS_FIX + " 화면에는 뒷자리를 가려서 보냅니다.",
                            filter=f"frame.number == {no}")


def find_bruteforce(messages, out):
    groups = defaultdict(list)
    for m in messages:
        if m.method == "POST" and any(PASSWORD_FIELD.search(k) for k, _ in m.params):
            groups[m.client, m.server, m.host, m.path].append(m)
    for (client, server, host, path), tries in groups.items():
        tries.sort(key=lambda m: m.no)
        if not burst([(m.ts, m.no) for m in tries], BRUTE_COUNT):
            continue
        evidence = [f"로그인 시도 {len(tries)}번, 걸린 시간 {duration(tries[-1].ts - tries[0].ts)}"]
        usual = tries[0].status
        changed = next((i for i, m in enumerate(tries) if m.status != usual), 0)
        # 계속 같던 응답이 바뀌면 성공했을 수 있다. 429는 시도가 막혔다는 뜻이라 뺀다.
        if usual and changed >= BRUTE_COUNT - 1 and tries[changed].status not in (0, 429):
            evidence.append(f"{changed}번 {usual}이던 응답이 패킷 {tries[changed].no}번 시도에서 "
                            f"{tries[changed].status}로 바뀜: 비밀번호를 맞혔을 수 있습니다")
        for m in tries:
            for line in evidence:
                out.add(("brute", client, server, host, path), m.no, line,
                        severity="높음", title="비밀번호 대입 공격 의심", actor=client,
                        where=f"{client} → {host}{clean(path)}",
                        why=f"{WINDOW}초 안에 같은 곳으로 로그인을 {BRUTE_COUNT}번 이상 시도했습니다.",
                        fix="실패 횟수를 세어 잠시 막고, 2단계 인증을 붙입니다.", deep="brute",
                        filter=f'ip.addr == {client} && http.request.method == "POST"'
                        if ":" not in client else
                        f'ipv6.addr == {client} && http.request.method == "POST"',
                        bad="if check(user, password): login()",
                        good="if too_many_failures(user): abort(429)\nif check(user, password): login()")


def find_path_sweep(messages, out):
    groups = defaultdict(list)
    for m in messages:
        if m.status == 404:
            groups[m.client, m.server, m.host].append(m)
    for (client, server, host), misses in groups.items():
        misses.sort(key=lambda m: m.no)
        if burst([(m.ts, m.path) for m in misses], SWEEP_COUNT):
            for m in misses:
                out.add(("sweep", client, server, host), m.no, clean(m.path),
                        severity="중간", title="숨은 페이지 찾기 의심", actor=client, where=f"{client} → {host}",
                        why=f"{WINDOW}초 안에 없는 주소를 {SWEEP_COUNT}가지 이상 요청했습니다. "
                            "관리자 페이지나 백업 파일을 자동으로 찾는 도구가 이렇게 움직입니다.",
                        fix="백업·설정 파일을 웹 폴더에 두지 않고, 404가 몰리는 주소는 속도를 제한합니다.",
                        filter="http.response.code == 404")


def find_port_scan(packets, out):
    knocks, opened = defaultdict(list), defaultdict(set)
    for p in packets:
        if p.proto == "TCP" and p.flags & SYN:
            if p.flags & ACK:
                opened[p.dst, p.src].add(p.sport)
            else:
                knocks[p.src, p.dst].append(p)
    for (src, dst), syns in knocks.items():
        if not burst([(p.ts, p.dport) for p in syns], SCAN_PORTS):
            continue
        ports = {p.dport for p in syns}
        answer = ", ".join(map(str, sorted(opened[src, dst] & ports)[:20])) or "없음"
        ip = "ipv6" if ":" in src else "ip"
        for p in syns:
            out.add(("scan", src, dst), p.no, f"두드린 포트 {len(ports)}개, 열려 있다고 답한 포트: {answer}",
                    severity="높음", title="포트 스캔 의심", actor=src, where=f"{src} → {dst}",
                    why=f"{WINDOW}초 안에 한 컴퓨터의 포트 {SCAN_PORTS}개 이상에 연결을 시도했습니다. "
                        "공격 전에 열린 문을 찾는 단계에서 자주 보입니다.",
                    fix="쓰지 않는 포트는 닫고, 방화벽에서 필요한 주소만 허용합니다.",
                    filter=f"{ip}.src == {src} && {ip}.dst == {dst} && "
                           "tcp.flags.syn == 1 && tcp.flags.ack == 0")


def find_host_sweep(packets, out):
    """한 컴퓨터가 네트워크의 여러 컴퓨터를 차례로 두드리는지 본다."""
    asked = defaultdict(list)
    for p in packets:
        if p.proto in ("ARP", "ICMP") and p.asks and p.src != p.dst:
            asked[p.src, p.proto].append(p)
        # 웹 서핑도 여러 서버에 접속하므로, TCP는 내부 네트워크 주소만 본다.
        elif (p.proto == "TCP" and p.flags & SYN and not p.flags & ACK
              and ipaddress.ip_address(p.dst).is_private):
            asked[p.src, f"TCP {p.dport}번 포트"].append(p)
    for (src, how), knocks in asked.items():
        if not burst([(p.ts, p.dst) for p in knocks], HOST_COUNT):
            continue
        ip = "ipv6" if ":" in src else "ip"
        where = {"ARP": f"arp.opcode == 1 && arp.src.proto_ipv4 == {src}",
                 "ICMP": f"{'icmpv6.type == 128' if ip == 'ipv6' else 'icmp.type == 8'} && {ip}.src == {src}",
                 }.get(how, f"tcp.flags.syn == 1 && tcp.flags.ack == 0 && {ip}.src == {src}"
                            f" && tcp.dstport == {knocks[0].dport}")
        count = len({p.dst for p in knocks})
        for p in knocks:
            out.add(("hosts", src, how), p.no, f"{how}로 물어본 주소 {count}개",
                    severity="중간", title="켜진 컴퓨터 훑기 의심", where=src, actor=src,
                    why=f"{WINDOW}초 안에 주소 {HOST_COUNT}개 이상에 차례로 말을 걸었습니다. 공격할 컴퓨터를 "
                        "고르는 첫 단계와 같습니다. 공유기나 관리 프로그램도 이렇게 움직일 수 있습니다.",
                    fix="이 주소가 어떤 장치인지 확인하고, 네트워크를 나눠 서로 닿지 않게 합니다.",
                    filter=where)


def find_syn_flood(packets, out):
    """연결을 열어만 놓고 마치지 않는 요청이 한 포트에 몰리는지 본다."""
    half = {}
    for p in packets:
        if p.proto == "TCP":
            key = p.src, p.sport, p.dst, p.dport
            if p.flags & SYN and not p.flags & ACK:
                half.setdefault(key, p)
            elif p.flags & ACK and not p.flags & SYN:
                half.pop(key, None)  # 보낸 쪽이 마지막 ACK까지 보냈으면 정상 연결
    groups = defaultdict(list)
    for (_src, _sport, dst, dport), p in half.items():
        groups[dst, dport].append(p)
    for (dst, dport), syns in groups.items():
        syns.sort(key=lambda p: p.no)
        if not burst([(p.ts, p.no) for p in syns], FLOOD_COUNT, FLOOD_SECONDS):
            continue
        sources = Counter(p.src for p in syns)
        ip = "ipv6" if ":" in dst else "ip"
        for p in syns:
            out.add(("flood", dst, dport), p.no,
                    f"끝맺지 않은 연결 {len(syns)}개, 보낸 주소 {len(sources)}개",
                    severity="높음", title="SYN 플러드(서비스 방해) 의심", where=f"{dst}:{dport}",
                    actor=next(iter(sources)) if len(sources) == 1 else "",
                    why=f"{FLOOD_SECONDS}초 안에 연결 요청 {FLOOD_COUNT}개 이상이 끝맺지 않은 채 몰렸습니다. "
                        "서버의 대기 자리를 채워 다른 사람이 접속하지 못하게 하는 공격입니다.",
                    fix="SYN 쿠키를 켜고, 방화벽이나 CDN에서 연결 속도를 제한합니다.",
                    filter=f"{ip}.dst == {dst} && tcp.dstport == {dport} && "
                           "tcp.flags.syn == 1 && tcp.flags.ack == 0")


def find_arp_spoof(packets, out):
    owners = defaultdict(dict)
    for p in packets:
        if p.proto == "ARP" and p.src != "0.0.0.0":
            owners[p.src].setdefault(p.mac, p.no)
    for ip, macs in owners.items():
        if len(macs) < 2:
            continue
        for mac, no in macs.items():
            out.add(("arp", ip), no, f"{ip}의 주인이라고 답한 MAC: {mac}",
                    severity="높음", title="ARP 스푸핑 의심", where=ip,
                    why="IP 주소 하나를 두 장치가 자기 것이라고 했습니다. 공유기인 척해서 통신을 "
                        "가로챌 때 나타납니다. 장치를 바꿨거나 IP가 겹쳐도 같은 모습이 됩니다.",
                    fix="공유기의 실제 MAC과 비교하고, 스위치의 ARP 검사(DAI)를 켭니다. "
                        "HTTPS를 쓰면 가로채도 내용은 읽지 못합니다.",
                    filter=f"arp.src.proto_ipv4 == {ip}")


def find_dns_tunnel(queries, out):
    groups = defaultdict(dict)
    for no, name in queries:
        labels = name.split(".")
        if len(labels) > 2 and max(map(len, labels[:-2])) >= 40:
            groups[".".join(labels[-2:]).lower()].setdefault(name, no)
    for base, names in groups.items():
        if len(names) >= 10:
            for name, no in names.items():
                out.add(("dns", base), no, clean(name, 90),
                        severity="중간", title="DNS로 데이터를 빼내는 통신 의심", where=base,
                        why="아주 길고 서로 다른 이름을 계속 물었습니다. 이름 안에 데이터를 숨겨 "
                            "내보내는 수법(DNS 터널링)과 모습이 같습니다.",
                        fix="이 도메인을 묻는 프로그램을 찾아 확인하고, 필요 없으면 DNS에서 막습니다.",
                        filter=f'dns.qry.name contains "{filter_text(base)}"')


# 포트 → (이름, 비밀번호를 보내는 명령, 바꿀 것)
PLAIN_LOGINS = {
    21: ("FTP", re.compile(rb"(?:^|\r\n)PASS ([^\r\n]+)", re.I), "SFTP나 FTPS로 바꿉니다."),
    110: ("POP3", re.compile(rb"(?:^|\r\n)PASS ([^\r\n]+)", re.I), "POP3S(995번 포트)를 씁니다."),
    143: ("IMAP", re.compile(rb"(?:^|\r\n)[\w.]+ LOGIN [^\r\n ]+ ([^\r\n]+)", re.I), "IMAPS(993번 포트)를 씁니다."),
}
PLAIN_LOGINS[25] = PLAIN_LOGINS[587] = (
    "SMTP", re.compile(rb"(?:^|\r\n)AUTH (?:PLAIN |LOGIN\b)([^\r\n]*)", re.I),
    "STARTTLS를 필수로 하거나 465번 포트(SMTPS)를 씁니다.")


def find_old_protocols(stream, chunks, out):
    """FTP·메일·텔넷처럼 암호화 없이 쓰일 수 있는 프로토콜과 오래된 TLS."""
    server = "%s:%d" % stream.server
    port = stream.server[1]
    if port in PLAIN_LOGINS:
        name, command, fix = PLAIN_LOGINS[port]
        for data, ends in chunks[True]:
            if name == "FTP" and pcap_share.ANONYMOUS.search(data):  # 비밀번호가 없는 로그인
                continue
            for hit in command.finditer(data):
                no = packet_at(ends, hit.end() - 1).no
                out.add(("pass", server), no, f"{name} 로그인 명령(값은 가림)",
                        severity="높음", title=f"{name} 비밀번호가 암호화 없이 전송됨", where=server,
                        why=f"이 연결에서는 {name}가 비밀번호를 암호화 없이 보냅니다. "
                            "Base64로 보여도 누구나 되돌릴 수 있습니다.",
                        fix=fix, filter=f"frame.number == {no}")
    if port == 23 and chunks[True]:
        out.add(("telnet", server), chunks[True][0][1][0][1].no, "",
                severity="높음", title="텔넷 사용", where=server,
                why="텔넷은 입력한 글자와 화면을 모두 암호화 없이 보냅니다.",
                fix="SSH로 바꿉니다.", filter="telnet")
    if chunks[False]:
        data, ends = chunks[False][0]
        version = tls_hello(data, 2)
        if version is not None and version < 0x0303:
            name = TLS_NAMES.get(version, hex(version))
            out.add(("tls", server), ends[0][1].no, f"서버가 고른 버전: {name}",
                    severity="중간", title="오래된 TLS 버전", where=server,
                    why="TLS 1.1 이하는 알려진 약점이 있어 더는 쓰지 않도록 권고됩니다.",
                    fix="서버에서 TLS 1.2와 1.3만 켭니다.", filter=f"tls.handshake.type == 2 && tcp.port == {port}")


def label(p, http_frames, tls_frames, quic_frames=()) -> str:
    if p.no in quic_frames:
        return "QUIC"
    if p.no in http_frames:
        return "HTTP"
    if p.no in tls_frames:
        return "TLS"
    if p.proto == "UDP" and 53 in (p.sport, p.dport):
        return "DNS"
    return p.proto


def open_tls(chunks, keys):
    """TLS 대화를 키로 풀어, HTTP를 읽을 수 있는 모양(이어 붙인 바이트, 패킷 위치)으로 바꾼다."""
    if not keys or not chunks[True] or not chunks[False]:
        return None
    # 빠진 곳 뒤로는 기록 번호가 어긋나 풀 수 없으므로 첫 덩어리만 본다.
    opened = tls_decrypt.decrypt(chunks[True][0][0], chunks[False][0][0], keys)
    if opened is None:
        return None
    result = {}
    for side, parts in opened.items():
        size, ends = 0, []
        for text, end in parts:
            size += len(text)
            if text:
                ends.append((size, packet_at(chunks[side][0][1], end - 1)))
        result[side] = [(b"".join(text for text, _end in parts), ends)] if ends else []
    return result


def check_messages(messages, packets, out) -> list[pcap_files.File]:
    """HTTP 대화에서 문제를 찾고, 오간 파일을 돌려준다."""
    pcap_leak.find_leaks(messages, out)  # 가릴 값을 먼저 정한다
    for m in messages:
        find_plaintext(m, out)
    bodies = Bodies()
    find_attacks(messages, out, bodies)
    find_personal(messages, out, bodies)
    files = pcap_files.find_files(messages, out)
    pcap_ws.find_hijack(messages, out)
    pcap_web.find_web_attacks(messages, packets, out, bodies)
    pcap_web.find_id_sweep(messages, out)
    pcap_more.find_more(messages, out)
    find_bruteforce(messages, out)
    find_path_sweep(messages, out)
    pcap_rules.find_stolen_session(messages, out)
    pcap_rules.find_cookie_flags(messages, out)
    pcap_quic.find_replay(messages, out)
    return files


def open_gzip(data: bytes) -> bytes:
    """Wireshark와 웹 서버는 파일을 gzip으로 줄여 두기도 한다."""
    if data[:2] != b"\x1f\x8b":
        return data
    opened = unzip(data, "gzip", MAX_UNPACKED)
    if not opened or not opened[1]:
        raise CaptureError("압축이 깨졌거나, 풀면 100MB가 넘는 파일입니다.")
    return opened[0]


def analyze_har(data: bytes, name: str) -> Report:
    entries, truncated = har.load(data)
    messages, exact = har.read_messages(entries, Message, body_params, _parse_pairs)
    out = Findings()
    files = check_messages(messages, [], out)
    for file in files:
        if file.upload or file.no not in exact:
            file.sha256 = ""  # 글자로 바꿔 적은 내용이라 원래 파일의 지문과 다를 수 있다
    findings = out.sorted()[:MAX_FINDINGS]
    for f in findings:
        f.filter = ""  # Wireshark로 열 수 있는 파일이 아니다
        f.evidence = [re.sub(r"패킷(?= ?\d)", "요청", line) for line in f.evidence]
    times = {m.no: m.ts for m in reversed(messages)}
    began = min(times.values())
    return Report(
        name=clean(name, 80), total=len(entries), seconds=max(times.values()) - began, truncated=truncated,
        protocols=Counter(har.version(entry) for _ts, entry in entries).most_common(),
        talkers=har.hosts(messages), hosts=[], names=[], tls_hosts=[], messages=messages, findings=findings,
        stories=tell_stories(findings, times, began), timeline=count_over_time(messages, findings),
        notes=har.notes(messages), files=files, unit="요청", when=times_of(findings, times))


def analyze(data: bytes, name: str = "캡처", keylog: str = "") -> Report:
    data = open_gzip(data)
    if har.looks_like_har(data):
        return analyze_har(data, name)
    if access_log.looks_like_log(data):
        raise CaptureError("웹 서버의 접속 기록입니다. 첫 화면의 '접속 기록 분석'(/logs/file)에 넣어 주세요.")
    packets, truncated = read_packets(data)
    if not packets:
        raise CaptureError("패킷이 하나도 없는 캡처 파일입니다.")
    out, messages, tls_hosts, tls_frames = Findings(), [], Counter(), set()
    keys = tls_decrypt.parse_keylog(keylog + "\n" + read_tls_keys(data))
    opened_count, slow, tries, logins = 0, [], [], []
    for stream in build_streams(packets):
        chunks = {side: reassemble(segments) for side, segments in stream.sides.items()}
        found = read_http(stream, chunks)
        messages += found
        if chunks[True]:
            sni = tls_hello(chunks[True][0][0], 1)
            if sni is not None:
                plain = open_tls(chunks, keys)
                if plain is None:
                    tls_hosts[sni or stream.server[0]] += 1
                else:
                    opened_count += 1
                    for m in read_http(stream, plain):
                        m.encrypted = True
                        messages.append(m)
                tls_frames.update(p.no for side in stream.sides.values() for p in side)
        if late := pcap_web.slow_request(stream, chunks):
            slow.append(late)
        find_old_protocols(stream, chunks, out)
        pcap_db.find_databases(stream, chunks, out)
        pcap_login.find_logins(stream, chunks, out)
        pcap_share.find_shares(stream, chunks, out)
        pcap_remote.find_remote(stream, chunks, out, tries)
        logins += pcap_names.stream_logins(stream, chunks)
        pcap_rules.find_weak_tls(stream, chunks, out)
    talks, quic_frames, quic_opened, quic_notes = read_quic(packets, keys, tls_hosts, out)
    messages += talks
    opened_count += quic_opened
    messages.sort(key=lambda m: m.no)
    files = check_messages(messages, packets, out)
    pcap_web.find_slow_requests(slow, out)
    pcap_web.find_large_upload(packets, out)
    find_port_scan(packets, out)
    find_host_sweep(packets, out)
    find_syn_flood(packets, out)
    find_arp_spoof(packets, out)
    pcap_login.find_snmp(packets, out)
    pcap_share.find_tftp(packets, out)
    pcap_remote.find_guesses(tries, out)
    queries = [(p.no, q) for p in packets if p.proto == "UDP" and p.dport == 53
               and (q := dns_query_name(p.payload))]
    find_dns_tunnel(queries, out)
    pcap_names.find_names(packets, logins + list(pcap_names.http_logins(messages)), out)
    pcap_rules.find_dns_spoof(packets, out)
    pcap_rules.find_rogue_dhcp(packets, out)
    pcap_six.find_six(packets, out)
    pcap_rules.find_beacon(packets, out)
    pcap_rules.find_icmp_tunnel(packets, out)

    http_frames = {m.no for m in messages} | {m.response_no for m in messages}
    times = [p.ts for p in packets]
    findings = out.sorted()[:MAX_FINDINGS]
    newer = {m.no for m in messages if m.http2 or m.http3} | {m.response_no for m in messages if m.http2 or m.http3}
    for f in findings:
        if f.filter.startswith("http.") and newer.issuperset(f.frames):  # Wireshark의 http 필터는 HTTP/1만 본다
            f.filter = "frame.number in {" + ", ".join(map(str, f.frames[:50])) + "}"
    talkers = Counter(tuple(sorted((p.src, p.dst))) for p in packets if p.src)
    return Report(
        name=clean(name, 80), total=len(packets), seconds=max(times) - min(times),
        truncated=truncated,
        protocols=Counter(label(p, http_frames, tls_frames, quic_frames) for p in packets).most_common(),
        talkers=[(a, b, n) for (a, b), n in talkers.most_common(10)],
        hosts=host_summary(packets),
        names=list(dict.fromkeys(q for _no, q in queries))[:30],
        tls_hosts=[h for h, _n in tls_hosts.most_common(30)],
        messages=messages, findings=findings,
        stories=tell_stories(findings, {p.no: p.ts for p in packets}, min(times)),
        timeline=count_over_time(packets, findings),
        files=files, when=times_of(findings, {p.no: p.ts for p in packets}),
        notes=tls_notes(bool(keys), opened_count) + packed_notes(messages) + quic_notes)


def times_of(findings, times) -> dict:
    used = {no for f in findings for no in f.frames if no in times}
    return {0: min(times.values()), -1: max(times.values()), **{no: times[no] for no in used}}


def host_summary(packets, limit=20):
    """주소마다 오간 내용의 양과, 접속을 받아 준 TCP 포트."""
    sent, got, ports = Counter(), Counter(), defaultdict(set)
    for p in packets:
        if not p.src:
            continue
        sent[p.src] += len(p.payload)
        got[p.dst] += len(p.payload)
        if p.proto == "TCP" and p.flags & SYN and p.flags & ACK:
            ports[p.src].add(p.sport)
    busy = sorted({*sent, *got}, key=lambda ip: (-len(ports[ip]), -sent[ip] - got[ip], ip))
    return [(ip, place(ip), sent[ip], got[ip], sorted(ports[ip])[:20]) for ip in busy[:limit]]


EXAMPLE_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def place(ip) -> str:
    address = ipaddress.ip_address(ip)
    if address.is_loopback:
        return "내 컴퓨터"
    if address.is_multicast or ip.endswith(".255"):
        return "여럿에게 보내는 주소"
    if any(address in net for net in EXAMPLE_NETS if net.version == address.version):
        return "예제용 주소"
    return "인터넷" if address.is_global else "안쪽 네트워크"


def tls_notes(has_keys, opened) -> list[str]:
    if not has_keys:
        return []
    if not opened:
        return ["TLS 키를 읽었지만 이 캡처의 HTTPS 연결과 맞는 키가 없습니다. 연결을 시작하는 순간부터 캡처했는지, "
                "키 기록을 켠 브라우저로 접속했는지 확인해 주세요."]
    return [f"TLS 키로 HTTPS 연결 {opened}개를 풀어 분석했습니다. 키가 없는 사람에게는 여전히 암호문으로만 보입니다."]


def count_over_time(packets, findings, bars=40):
    """전체 시간을 똑같이 나눠 (시작한 때, 보통 패킷 수, 공격에 쓰인 패킷 수)를 센다."""
    suspicious = {no for f in findings if f.actor for no in f.frames}
    began = min(p.ts for p in packets)
    width = (max(p.ts for p in packets) - began) / bars
    if not width:
        return []
    counts = [[0, 0] for _ in range(bars)]
    for p in packets:
        counts[min(int((p.ts - began) / width), bars - 1)][p.no in suspicious] += 1
    return [(i * width, normal, bad) for i, (normal, bad) in enumerate(counts)]


def compare(before: Report, after: Report) -> list[tuple[str, list[Finding]]]:
    """두 보고서에서 없어진 문제, 그대로인 문제, 새로 생긴 문제를 나눈다."""
    def places(report):
        return {(f.title, f.where) for f in report.findings}
    old, new = places(before), places(after)
    return [("해결된 문제", [f for f in before.findings if (f.title, f.where) not in new]),
            ("아직 남은 문제", [f for f in after.findings if (f.title, f.where) in old]),
            ("새로 생긴 문제", [f for f in after.findings if (f.title, f.where) not in old])]


def tell_stories(findings, times, began):
    """공격자마다 무엇을 어떤 순서로 했는지 시간순으로 묶는다."""
    actors = defaultdict(list)
    for f in findings:
        if f.actor:
            actors[f.actor].append((times[min(f.frames)] - began, f))
    return [(actor, sorted(steps, key=lambda s: s[0])) for actor, steps in
            sorted(actors.items(), key=lambda item: min(s[0] for s in item[1]))]


# ---- 요청과 응답 대화 보기 ----

SECRET_TEXT = re.compile(
    r"""([\w-]{0,40}(?:pass|pwd|token|secret|session|api[_-]?key)[\w-]{0,40}["']?(?:\s*[:=]\s*|\s+value=)["']?)"""
    r"""([^"'&\s<>,;]{4,})""", re.I)


def hide(text, secrets=()) -> str:
    """글 속의 비밀 값과 개인정보를 별표로 바꾼다."""
    for secret in secrets:
        text = text.replace(secret, "****").replace(html.escape(secret), "****")
    text = SECRET_TEXT.sub(lambda v: v.group(1) + "****", text)
    text = RESIDENT_NO.sub("******-*******", text)
    return CARD_NO.sub(lambda v: "****-****-****-****" if is_card(v.group()) else v.group(), text)


def talk(m, secrets=()) -> tuple[str, str]:
    """요청과 응답을 이어서 보여 준다(Follow Stream). 비밀 값과 개인정보는 가린다."""
    def head(headers):
        lines = []
        for name, value in headers:
            if name in ("cookie", "set-cookie"):
                value = re.sub(r"=([^;]*)", lambda v: "=" + mask(v.group(1)), value, count=0 if name == "cookie" else 1)
            elif name in ("authorization", "proxy-authorization") or TOKEN_FIELD.search(name):
                value = mask(value)
            lines.append(f"{name}: {clean(hide(value, secrets), 300)}")
        return "\n".join(lines)

    form = m.params[len(m.query):]
    sent = "\n".join(f"{clean(k)} = {mask(v) if k in m.hidden else hide(show(k, v), secrets)}" for k, v in form[:100])
    if m.body and not form:
        sent = f"(본문 {len(m.body)}바이트)"
    asked = f"{m.method} {hide(m.url, secrets)}\n{head(m.headers)}" + (f"\n\n{sent}" if sent else "")
    if not m.response_no:
        return asked, "(응답이 캡처에 없습니다)"
    # 잘린 끝에 비밀 값이 반쯤 걸려도 보이지 않게, 조금 넉넉히 가린 뒤 자른다.
    full = Bodies().text(m)
    text = hide(full[:5000], secrets)
    shown = "\n".join(clean(line, 500) for line in text[:4000].splitlines())
    if len(full) > 4000:
        shown += "\n…(뒤는 줄임)"
    if m.reply_body and not text:
        shown = f"(글자로 볼 수 없는 본문 {len(m.reply_body)}바이트)"
    if m.method == "WS":
        return asked, shown
    return asked, f"응답 {m.status}\n{head(m.reply_headers)}" + (f"\n\n{shown}" if shown else "")


def secret_values(report) -> list[str]:
    """요청에 담겼던 비밀 값들. 응답이 되돌려 보여 줄 때도 가리는 데 쓴다."""
    found = {v for m in report.messages for k, v in m.params
             if len(v) >= 4 and (PASSWORD_FIELD.search(k) or TOKEN_FIELD.search(k))}
    found |= {value for m in report.messages for _name, value in pcap_leak.cookies(m)}
    return sorted(found, key=len, reverse=True)[:200]


def packed_notes(messages) -> list[str]:
    """압축 방식을 몰라 읽지 못한 응답을 알려 준다."""
    left = Counter(kind for m in messages if m.reply_body and not can_read(
        kind := dict(m.reply_headers).get("content-encoding", "").lower().strip()))
    if not left:
        return []
    names = ", ".join(clean(kind, 20) for kind in left)
    more = " `pip install brotli`를 하면 br로 압축된 응답도 읽습니다." if "br" in left else ""
    return [f"{names}(으)로 압축된 응답 {left.total()}개는 내용을 읽지 못했습니다.{more}"]


LOCAL_NOTE = ("내 컴퓨터 안에서만 오간 통신이라 지금은 밖에서 볼 수 없습니다. "
              "같은 사이트를 인터넷에 HTTP로 열면 아래 내용이 그대로 노출됩니다.")


def as_text(report: Report) -> str:
    lines = [f"패킷 자동 분석 보고서: {report.name}",
             f"{report.unit} {report.total}개, {duration(report.seconds)} 동안의 통신",
             "프로토콜: " + ", ".join(f"{name} {count}" for name, count in report.protocols),
             "발견: " + ", ".join(f"{name} {count}" for name, count in report.counts), ""]
    if report.truncated:
        lines += [f"주의: {report.unit}이 너무 많아 앞부분만 분석했습니다.", ""]
    lines += [f"참고: {note}\n" for note in report.notes]
    if report.local_only:
        lines += [LOCAL_NOTE, ""]
    for actor, steps in report.stories:
        lines.append(f"{actor}의 행동 순서")
        lines += [f"   {duration(at)}  {f.title}" + (f" - {f.verdict}" if f.verdict else "") for at, f in steps]
        lines.append("")
    for number, f in enumerate(report.findings, 1):
        lines += [f"{number}. [{f.severity}] {f.title}", f"   위치: {f.where}",
                  f"   {report.unit}: {frame_list(f.frames)}"]
        lines += [f"   판정: {f.verdict}"] if f.verdict else []
        lines += [f"   근거: {line}" for line in f.evidence]
        lines += [f"   이유: {f.why}", f"   막는 법: {f.fix}"]
        lines += [f"   Wireshark 필터: {f.filter}", ""] if f.filter else [""]
    if not report.findings:
        lines += ["정해 둔 규칙에 걸린 것은 없습니다. 안전하다는 보증은 아닙니다.", ""]
    if report.files:
        lines.append("캡처에 담긴 파일")
        lines += [f"   {report.unit} {x.no}: {'올림' if x.upload else '받음'} {x.name}, {x.kind or x.declared or '종류 모름'}, "
                  f"{x.size}바이트, SHA-256 {x.sha256 or '(알 수 없음)'}" for x in report.files]
        lines.append("")
    if report.tls_hosts:
        lines.append("암호화되어 내용을 볼 수 없는 접속: " + ", ".join(report.tls_hosts))
    return "\n".join(lines) + "\n"


def frame_list(frames) -> str:
    text = ", ".join(map(str, frames[:8]))
    return f"{text} 외 {len(frames) - 8}개" if len(frames) > 8 else text


def watch(folder: Path, seconds=2.0, rounds=None):
    """폴더에 캡처 파일이 새로 생기거나 바뀌면 옆에 '이름.report.txt' 보고서를 만든다."""
    before, done, first = {}, {}, None
    while rounds is None or rounds > 0:
        now = {p: (p.stat().st_mtime_ns, p.stat().st_size) for p in folder.iterdir()
               if p.suffix.lower() in (".pcap", ".pcapng", ".cap", ".har") and p.is_file()}
        first = now if first is None else first
        for path, state in sorted(now.items()):
            # 아직 쓰는 중인 파일을 읽지 않도록, 한 번 쉬는 동안 그대로인 것만 분석한다.
            if before.get(path) != state or done.get(path) == state:
                continue
            done[path] = state
            result = path.with_name(path.name + ".report.txt")
            # 지켜보는 동안 생기거나 바뀐 파일은 수정 시각이 옛날이어도 분석한다(Windows 복사는 원래 시각을 유지한다).
            if first.get(path) == state and result.exists() and result.stat().st_mtime_ns >= state[0]:
                continue  # 지난번에 이미 분석한 파일
            try:
                if state[1] > MAX_WATCH_FILE:
                    raise CaptureError("파일이 200MB보다 큽니다.")
                report = analyze(path.read_bytes(), path.name)
                result.write_text(as_text(report), encoding="utf-8")
            except (CaptureError, OSError) as exc:
                print(f"{path.name}: 분석하지 못했습니다. {exc}", flush=True)
                continue
            counts = ", ".join(f"{name} {count}" for name, count in report.counts)
            print(f"{path.name}: {counts} → {result.name}", flush=True)
        before = now
        if rounds is not None:
            rounds -= 1
        time.sleep(seconds)


def read_keylog(path) -> str:
    return Path(path).read_text("ascii", "replace") if path else ""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.pcap_auto", description="패킷 자동 분석")
    parser.add_argument("file", nargs="?", help="Wireshark에서 저장한 .pcap, .pcapng 또는 브라우저에서 저장한 .har 파일")
    parser.add_argument("--live", type=int, metavar="초", help="실습 사이트 통신을 이만큼 캡처한 뒤 분석")
    parser.add_argument("--port", type=int, default=5000, help="--live로 캡처할 실습 사이트 포트")
    parser.add_argument("--out", help="보고서를 저장할 텍스트 파일")
    parser.add_argument("--watch", metavar="폴더", help="이 폴더에 새 캡처 파일이 생길 때마다 분석")
    parser.add_argument("--keys", metavar="파일", help="브라우저가 남긴 TLS 키 기록(SSLKEYLOGFILE)")
    args = parser.parse_args(argv)
    if sum(map(bool, (args.file, args.live, args.watch))) != 1:
        parser.error("파일 이름, --live, --watch 중 하나를 정해 주세요.")
    if args.watch:
        folder = Path(args.watch)
        if not folder.is_dir():
            print(f"폴더가 없습니다: {folder}", file=sys.stderr)
            return 1
        print(f"{folder} 폴더를 지켜봅니다. 끝내려면 Ctrl+C를 누르세요.", flush=True)
        try:
            watch(folder)
        except KeyboardInterrupt:
            return 0
    try:
        if args.live:
            from lab.live_capture import capture_loopback
            print(f"{args.live}초 동안 캡처합니다. 지금 실습 사이트를 사용해 보세요.", flush=True)
            report = analyze(capture_loopback(args.live, args.port), "실시간 캡처",
                             read_keylog(args.keys))
        else:
            with open(args.file, "rb") as file:
                report = analyze(file.read(), args.file, read_keylog(args.keys))
    except (CaptureError, OSError) as exc:
        print(f"분석하지 못했습니다: {exc}", file=sys.stderr)
        return 1
    text = as_text(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as file:
            file.write(text)
        print(f"보고서를 저장했습니다: {args.out}")
    else:
        sys.stdout.reconfigure(errors="replace")  # 한글 Windows 콘솔에 없는 글자 대비
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
