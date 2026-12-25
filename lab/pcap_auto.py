"""패킷 자동 분석: 캡처 파일에서 위험한 통신과 공격 흔적을 찾아 보고서로 만든다.

Wireshark에서 사람이 하던 일(필터 걸기, Follow Stream, 공격 문자열 찾기)을 대신한다.
찾은 항목마다 패킷 번호와 Wireshark 필터를 함께 알려 주어 직접 확인할 수 있게 한다.
보고서를 남에게 보여 줄 수 있으므로 비밀번호·쿠키 값은 가려서 담는다.

실행: python -m lab.pcap_auto 파일.pcapng        (파일 분석)
      python -m lab.pcap_auto --live 30          (실습 사이트 통신을 30초 캡처한 뒤 분석)
"""

import argparse
import base64
import json
import re
import struct
import sys
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from lab.detect import RULES
from lab.pcap_reader import ACK, SYN, CaptureError, Packet, read_packets

SEVERITY_ORDER = ("높음", "중간", "낮음")
PASSWORD_FIELD = re.compile(r"pass|pwd|^pw$|passcode|secret", re.I)
TOKEN_FIELD = re.compile(r"token|api_?key|^sess|session|^sid$|auth", re.I)
SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt", re.I)
WINDOW = 60  # 초. 이 시간 안에 몰린 시도를 한 묶음으로 본다
BRUTE_COUNT = 5
SCAN_PORTS = 15
SWEEP_COUNT = 20
MAX_VALUE = 2000  # 공격 문자열을 찾을 때 값 하나에서 보는 글자 수
MAX_FINDINGS = 100


@dataclass
class Finding:
    severity: str
    title: str
    where: str
    why: str
    fix: str
    filter: str
    frames: list[int] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    deep: str = ""  # 이어서 볼 공격 심화 편
    bad: str = ""  # 문제가 되는 코드와
    good: str = ""  # 고친 코드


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
    set_cookies: list[str] = field(default_factory=list)
    response_no: int = 0

    @property
    def url(self):
        """주소에 담긴 비밀 값은 가리고 보여 준다."""
        shown = "&".join(f"{k}={show(k, v)}" for k, v in self.query)
        return clean(self.path + ("?" + shown if shown else ""), 160)


@dataclass
class Report:
    name: str
    total: int
    seconds: float
    truncated: bool
    protocols: list[tuple[str, int]]
    talkers: list[tuple[str, str, int]]
    names: list[str]
    tls_hosts: list[str]
    messages: list[Message]
    findings: list[Finding]

    @property
    def local_only(self):
        """내 컴퓨터 안에서만 오간 통신인지."""
        return bool(self.talkers) and all(
            ip == "::1" or ip.startswith("127.") for a, b, _n in self.talkers for ip in (a, b))

    @property
    def counts(self):
        found = Counter(f.severity for f in self.findings)
        return [(s, found[s]) for s in SEVERITY_ORDER]


def clean(text: str, limit: int = 120) -> str:
    """캡처에 든 제어 문자가 화면이나 터미널을 망가뜨리지 않게 바꾸고 길이를 줄인다."""
    text = "".join(c if c.isprintable() else "·" for c in text[:limit + 1])
    return text[:limit] + "…" if len(text) > limit else text


def mask(value: str) -> str:
    """비밀 값은 있다는 사실과 길이만 남긴다."""
    return f"{'*' * min(len(value), 8)}({len(value)}글자)" if value else "(빈 값)"


def show(name: str, value: str) -> str:
    if PASSWORD_FIELD.search(name) or TOKEN_FIELD.search(name):
        return mask(value)
    return clean(value)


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
            body, pos = (b"", body_start) if no_body else _read_body(data, body_start, dict(headers))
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


def read_http(stream, chunks) -> list[Message]:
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
            headers, query))
    # 1xx는 중간 안내라 요청의 답이 아니다.
    replies = [r for r in http_messages(chunks[False], STATUS_LINE, [m.method for m in found])
               if r[0].group(1)[:1] != b"1"]
    # 응답은 요청 순서대로 온다. 중간이 빠진 캡처는 짝이 어긋날 수 있어 맞추지 않는다.
    if len(chunks[True]) == 1 and len(chunks[False]) == 1:
        for message, (line, headers, _body, packet) in zip(found, replies):
            message.status = int(line.group(1))
            message.response_no = packet.no
            message.set_cookies = [v for k, v in headers if k == "set-cookie"]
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


class Findings:
    """같은 곳에서 되풀이된 문제는 하나로 묶고 패킷 번호만 더한다."""

    def __init__(self):
        self.items, self.seen = {}, set()

    def add(self, key, frame, evidence, **detail):
        item = self.items.get(key)
        if item is None:
            item = self.items[key] = Finding(**detail)
        if (key, frame) not in self.seen:
            self.seen.add((key, frame))
            item.frames.append(frame)
        if evidence and evidence not in item.evidence and len(item.evidence) < 5:
            item.evidence.append(evidence)

    def sorted(self):
        return sorted(self.items.values(),
                      key=lambda f: (SEVERITY_ORDER.index(f.severity), f.frames[0]))


def burst(events, need, key=lambda e: e):
    """시간순 (시각, 값) 목록에서 WINDOW초 안에 서로 다른 값이 need개 이상 몰렸는지 본다."""
    seen, start = Counter(), 0
    for ts, value in events:
        seen[key(value)] += 1
        while ts - events[start][0] > WINDOW:
            old = key(events[start][1])
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            start += 1
        if len(seen) >= need:
            return True
    return False


HTTPS_FIX = "사이트 전체를 HTTPS로 바꾸고, HTTP로 온 접속은 HTTPS로 넘깁니다(HSTS 헤더 포함)."


def find_plaintext(m, out):
    """암호화 없이 지나간 비밀번호와 세션 쿠키."""
    where = f"{m.method} {m.host}{clean(m.path)}"
    names = {k for k, v in m.params if PASSWORD_FIELD.search(k) and v}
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
    for name, value in m.headers:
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


def filter_text(text):
    """Wireshark 필터의 따옴표 안에 넣을 글자."""
    return clean(text, 80).replace("\\", "\\\\").replace('"', '\\"')


def find_attacks(m, out):
    """요청의 입력값과 경로에서 공격 문자열을 찾는다. 규칙은 공격 탐지 로그(/logs)와 같다."""
    for name, value in [*m.params, ("주소 경로", m.path)]:
        for rule, pattern, severity, why in RULES:
            if name == "주소 경로" and rule == "명령어 주입 징후":
                continue  # 경로의 ;는 정상 주소에도 쓰인다
            if not pattern.search(value[:MAX_VALUE]):
                continue
            deep, bad, good, fix = ATTACK_HELP[rule]
            reply = f" → 응답 {m.status}" if m.status else ""
            out.add((rule, m.client, m.server, m.host, m.path, name), m.no,
                    f"{clean(name)} = {show(name, value)}{reply}",
                    severity=severity, title=rule.replace(" 징후", " 시도 의심"),
                    where=f"{m.client} → {m.method} {m.host}{clean(m.path)}",
                    why=why + " 요청이 있었다는 뜻이며, 공격이 통했는지는 응답 내용까지 봐야 압니다.",
                    fix=fix, filter=f"frame.number == {m.no}", deep=deep, bad=bad, good=good)
            break


def find_bruteforce(messages, out):
    groups = defaultdict(list)
    for m in messages:
        if m.method == "POST" and any(PASSWORD_FIELD.search(k) for k, _ in m.params):
            groups[m.client, m.server, m.host, m.path].append(m)
    for (client, server, host, path), tries in groups.items():
        tries.sort(key=lambda m: m.no)
        if not burst([(m.ts, m.no) for m in tries], BRUTE_COUNT):
            continue
        evidence = [f"로그인 시도 {len(tries)}번, 걸린 시간 {tries[-1].ts - tries[0].ts:.1f}초"]
        usual = tries[0].status
        changed = next((i for i, m in enumerate(tries) if m.status != usual), 0)
        # 계속 같던 응답이 바뀌면 성공했을 수 있다. 429는 시도가 막혔다는 뜻이라 뺀다.
        if usual and changed >= BRUTE_COUNT - 1 and tries[changed].status not in (0, 429):
            evidence.append(f"{changed}번 {usual}이던 응답이 패킷 {tries[changed].no}번 시도에서 "
                            f"{tries[changed].status}로 바뀜: 비밀번호를 맞혔을 수 있습니다")
        for m in tries:
            for line in evidence:
                out.add(("brute", client, server, host, path), m.no, line,
                        severity="높음", title="비밀번호 대입 공격 의심",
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
                        severity="중간", title="숨은 페이지 찾기 의심", where=f"{client} → {host}",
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
                    severity="높음", title="포트 스캔 의심", where=f"{src} → {dst}",
                    why=f"{WINDOW}초 안에 한 컴퓨터의 포트 {SCAN_PORTS}개 이상에 연결을 시도했습니다. "
                        "공격 전에 열린 문을 찾는 단계에서 자주 보입니다.",
                    fix="쓰지 않는 포트는 닫고, 방화벽에서 필요한 주소만 허용합니다.",
                    filter=f"{ip}.src == {src} && {ip}.dst == {dst} && "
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


def find_old_protocols(stream, chunks, out):
    """FTP·POP3·텔넷처럼 원래 암호화가 없는 프로토콜과 오래된 TLS."""
    server = "%s:%d" % stream.server
    port = stream.server[1]
    if port in (21, 110):
        for data, ends in chunks[True]:
            for hit in re.finditer(rb"(?:^|\r\n)PASS ([^\r\n]+)", data):
                no = packet_at(ends, hit.start(1)).no
                name = "FTP" if port == 21 else "POP3"
                out.add(("pass", server), no, f"PASS {mask(hit.group(1).decode('utf-8', 'replace'))}",
                        severity="높음", title=f"{name} 비밀번호가 암호화 없이 전송됨", where=server,
                        why=f"{name}는 비밀번호를 그대로 보냅니다.",
                        fix="SFTP나 FTPS로 바꿉니다." if port == 21 else "POP3S(995번 포트)를 씁니다.",
                        filter=f"frame.number == {no}")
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


def label(p, http_frames, tls_frames) -> str:
    if p.no in http_frames:
        return "HTTP"
    if p.no in tls_frames:
        return "TLS"
    if p.proto == "UDP" and 53 in (p.sport, p.dport):
        return "DNS"
    return p.proto


def analyze(data: bytes, name: str = "캡처") -> Report:
    packets, truncated = read_packets(data)
    if not packets:
        raise CaptureError("패킷이 하나도 없는 캡처 파일입니다.")
    out, messages, tls_hosts, tls_frames = Findings(), [], Counter(), set()
    for stream in build_streams(packets):
        chunks = {side: reassemble(segments) for side, segments in stream.sides.items()}
        found = read_http(stream, chunks)
        messages += found
        if chunks[True]:
            sni = tls_hello(chunks[True][0][0], 1)
            if sni is not None:
                tls_hosts[sni or stream.server[0]] += 1
                tls_frames.update(p.no for side in stream.sides.values() for p in side)
        find_old_protocols(stream, chunks, out)
    messages.sort(key=lambda m: m.no)
    for m in messages:
        find_plaintext(m, out)
        find_attacks(m, out)
    find_bruteforce(messages, out)
    find_path_sweep(messages, out)
    find_port_scan(packets, out)
    find_arp_spoof(packets, out)
    queries = [(p.no, q) for p in packets if p.proto == "UDP" and p.dport == 53
               and (q := dns_query_name(p.payload))]
    find_dns_tunnel(queries, out)

    http_frames = {m.no for m in messages} | {m.response_no for m in messages}
    times = [p.ts for p in packets]
    talkers = Counter(tuple(sorted((p.src, p.dst))) for p in packets if p.src)
    return Report(
        name=clean(name, 80), total=len(packets), seconds=max(times) - min(times),
        truncated=truncated,
        protocols=Counter(label(p, http_frames, tls_frames) for p in packets).most_common(),
        talkers=[(a, b, n) for (a, b), n in talkers.most_common(10)],
        names=list(dict.fromkeys(q for _no, q in queries))[:30],
        tls_hosts=[h for h, _n in tls_hosts.most_common(30)],
        messages=messages, findings=out.sorted()[:MAX_FINDINGS])


LOCAL_NOTE = ("내 컴퓨터 안에서만 오간 통신이라 지금은 밖에서 볼 수 없습니다. "
              "같은 사이트를 인터넷에 HTTP로 열면 아래 내용이 그대로 노출됩니다.")


def as_text(report: Report) -> str:
    lines = [f"패킷 자동 분석 보고서: {report.name}",
             f"패킷 {report.total}개, {report.seconds:.1f}초 동안의 통신",
             "프로토콜: " + ", ".join(f"{name} {count}" for name, count in report.protocols),
             "발견: " + ", ".join(f"{name} {count}" for name, count in report.counts), ""]
    if report.truncated:
        lines += ["주의: 패킷이 너무 많아 앞부분만 분석했습니다.", ""]
    if report.local_only:
        lines += [LOCAL_NOTE, ""]
    for number, f in enumerate(report.findings, 1):
        lines += [f"{number}. [{f.severity}] {f.title}", f"   위치: {f.where}",
                  f"   패킷: {frame_list(f.frames)}"]
        lines += [f"   근거: {line}" for line in f.evidence]
        lines += [f"   이유: {f.why}", f"   막는 법: {f.fix}", f"   Wireshark 필터: {f.filter}", ""]
    if not report.findings:
        lines += ["정해 둔 규칙에 걸린 것은 없습니다. 안전하다는 보증은 아닙니다.", ""]
    if report.tls_hosts:
        lines.append("암호화되어 내용을 볼 수 없는 접속: " + ", ".join(report.tls_hosts))
    return "\n".join(lines) + "\n"


def frame_list(frames) -> str:
    text = ", ".join(map(str, frames[:8]))
    return f"{text} 외 {len(frames) - 8}개" if len(frames) > 8 else text


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.pcap_auto", description="패킷 자동 분석")
    parser.add_argument("file", nargs="?", help="Wireshark에서 저장한 .pcap 또는 .pcapng 파일")
    parser.add_argument("--live", type=int, metavar="초", help="실습 사이트 통신을 이만큼 캡처한 뒤 분석")
    parser.add_argument("--port", type=int, default=5000, help="--live로 캡처할 실습 사이트 포트")
    parser.add_argument("--out", help="보고서를 저장할 텍스트 파일")
    args = parser.parse_args(argv)
    if bool(args.file) == bool(args.live):
        parser.error("파일 이름과 --live 중 하나를 정해 주세요.")
    try:
        if args.live:
            from lab.live_capture import capture_loopback
            print(f"{args.live}초 동안 캡처합니다. 지금 실습 사이트를 사용해 보세요.", flush=True)
            report = analyze(capture_loopback(args.live, args.port), "실시간 캡처")
        else:
            with open(args.file, "rb") as file:
                report = analyze(file.read(), args.file)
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
