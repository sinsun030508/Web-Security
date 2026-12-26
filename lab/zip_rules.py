"""ZIP 하나를 프로그램마다 어떤 파일들로 읽는지. 라이브러리를 부르지 않고 규칙만 옮겼다.

read(이름, 자료)는 (파일들, 중간에 멈췄는지)를 돌려주고, 아예 받지 않으면 Refused를 낸다. 파일은 (이름, 내용)이고, 내용을 읽지 못하면 None이다.
풀어서 저장하지 않고, 파일 하나에 LIMIT 바이트까지만 푼다.
"""

import re
import zlib
from dataclasses import dataclass
from struct import Struct, error as StructError

PROGRAMS = {
    "py": ("Python", "zipfile"), "js": ("JavaScript", "yauzl 3"), "go": ("Go", "archive/zip"), "php": ("PHP", "ZipArchive"), "jf": ("Java", "ZipFile"), "ji": ("Java", "ZipInputStream"),
}
PICKS = {"py": -1, "go": 0, "php": 0, "jf": -1}  # 이름으로 찾으면 같은 이름 가운데 몇 번째를 주는지
LIMIT, BUDGET, MAX_ENTRIES = 1_000_000, 20_000_000, 400
END, CENTRAL, LOCAL, DESCRIPTOR = b"PK\5\6", b"PK\1\2", b"PK\3\4", b"PK\7\x08"
END_REST, CENTRAL_REST, LOCAL_REST = Struct("<HHHHIIH"), Struct("<HHHHHHIIIHHHHHII"), Struct("<HHHHHIIIHH")
TAIL = 0xFFFF
LOW = dict(enumerate("\0☺☻♥♦♣♠•◘○◙♂♀♪♫☼►◄↕‼¶§▬↨↑↓→∟↔▲▼")) | {0x7F: "⌂"}


class Refused(Exception):
    pass


class TooBig(ValueError):
    pass


class Box(bytes):
    """읽은 양을 함께 세는 자료. 겹쳐 놓은 파일을 거듭 읽게 해 서버를 바쁘게 만드는 것을 막는다."""

    left = BUDGET

    def spend(self, n):
        self.left -= n
        if self.left < 0:
            raise TooBig(f"모두 풀면 {BUDGET:,}바이트가 넘습니다.")

    def part(self, at, n):
        self.spend(max(0, min(n, len(self) - at)))
        return self[at:at + n]


def few(found):
    if len(found) > MAX_ENTRIES:
        raise TooBig(f"파일 {MAX_ENTRIES}개까지 볼 수 있습니다.")


def need(ok, why):
    if not ok:
        raise Refused(why)


@dataclass
class End:
    at: int
    disks: tuple
    here: int
    count: int
    size: int
    offset: int
    comment: int


@dataclass
class Entry:
    raw: bytes
    flag: int
    method: int
    crc: int
    packed: int
    size: int
    offset: int
    extra: bytes
    note: bytes
    version: int
    time: tuple
    next: int = 0


def end_at(data, at):
    disk, start, here, count, size, offset, comment = END_REST.unpack_from(data, at + 4)
    return End(at, (disk, start), here, count, size, offset, comment)


def ends(data):
    """끝 표시가 있는 자리들. 앞에서부터."""
    low = max(0, len(data) - TAIL - 22)
    return [low + m.start() for m in re.finditer(re.escape(END), data[low:]) if low + m.start() + 22 <= len(data)]


def central_at(data, at):
    """at의 목록 한 줄. 모자라면 None."""
    if at < 0 or at + 46 > len(data) or data[at:at + 4] != CENTRAL:
        return None
    made, version, flag, method, time, day, crc, packed, size, n, x, k, _disk, _kind, _attr, offset = CENTRAL_REST.unpack_from(data, at + 4)
    start, stop = at + 46, at + 46 + n + x + k
    if stop > len(data):
        return None
    return Entry(data[start:start + n], flag, method, crc, packed, size, offset, data[start + n:start + n + x], data[start + n + x:stop], version, (time, day), stop)


def local_at(data, at, mark=True):
    if at < 0 or at + 30 > len(data) or mark and data[at:at + 4] != LOCAL:
        return None
    version, flag, method, time, day, crc, packed, size, n, x = LOCAL_REST.unpack_from(data, at + 4)
    start = at + 30
    return Entry(data[start:start + n], flag, method, crc, packed, size, at, data[start + n:start + n + x], b"", version, (time, day), start + n + x)


def inflate(data, box):
    """(푼 내용, 끝까지 풀었는지, 쓴 바이트, 깨졌는지)"""
    tool = zlib.decompressobj(-15)
    try:
        out = tool.decompress(data, LIMIT + 1)
    except zlib.error:
        return b"", False, 0, True
    if len(out) > LIMIT:
        raise TooBig(f"파일 하나가 {LIMIT:,}바이트보다 큽니다.")
    box.spend(len(out))
    return out, tool.eof, len(data) - len(tool.unused_data), False


def extras(raw):
    """덧붙은 칸들의 (끝, 남은 글). 길이가 넘으면 None."""
    at = 0
    while at + 4 <= len(raw):
        at += 4 + int.from_bytes(raw[at + 2:at + 4], "little")
        if at > len(raw):
            return None
    return raw[at:]


def cp437(raw, low=False):
    text = raw.decode("cp437")
    return text.translate(LOW) if low else text


# ---- 파이썬 ----

def py(data):
    end = None
    if len(data) >= 22 and data[-22:-18] == END and data[-2:] == b"\0\0":
        end = end_at(data, len(data) - 22)
    else:
        at = data.rfind(END, max(0, len(data) - TAIL - 23))
        need(at >= 0 and at + 22 <= len(data), "끝 표시가 없음")
        end = end_at(data, at)
    moved = end.at - end.size - end.offset
    start = end.at - end.size
    need(start >= 0, "목록의 자리가 맞지 않음")
    table, at, found = data[start:end.at], 0, []
    while at < end.size:
        e = central_at(table, at)
        if not e and at + 46 <= len(table) and table[at:at + 4] == CENTRAL:  # 끝이 잘린 이름도 그대로 받는다
            e = central_at(table + b"\0" * 200_000, at)
            n = int.from_bytes(table[at + 28:at + 30], "little")
            x = int.from_bytes(table[at + 30:at + 32], "little")
            e.raw, e.extra = table[at + 46:at + 46 + n], table[at + 46 + n:at + 46 + n + x]
        need(e, "목록이 깨짐")
        try:
            name = e.raw.decode("utf-8" if e.flag & 0x800 else "cp437")
        except UnicodeDecodeError:
            raise Refused("이름이 UTF-8이 아님") from None
        need(e.version <= 63, "모르는 버전")
        need(extras(e.extra) is not None, "덧붙은 칸이 깨짐")
        e.offset += moved
        found.append((name, e))
        few(found)
        at = e.next
    stops, stop = {}, start
    for _name, e in reversed(sorted(found, key=lambda pair: pair[1].offset)):
        stops[id(e)] = stop
        stop = e.offset
    return [(name.split("\0")[0], py_body(data, name, e, stops[id(e)])) for name, e in found], False


def py_body(data, name, e, stop):
    head = local_at(data, e.offset)
    if not head or e.flag & 0x61:
        return None
    try:
        if head.raw.decode("utf-8" if head.flag & 0x800 else "cp437") != name:
            return None
    except UnicodeDecodeError:
        return None
    if head.next + e.packed > stop and stop != e.offset:
        return None
    raw = data.part(head.next, e.packed)
    if e.method == 8:
        out, eof, _used, broken = inflate(raw, data)
        if broken:
            return None
    elif e.method == 0:
        out, eof = raw, False
    else:
        return None
    if len(raw) < e.packed and not eof and len(out) < e.size:
        return None
    out = out[:e.size]
    return out if zlib.crc32(out) == e.crc else None


# ---- yauzl ----

def js(data):
    low = max(0, len(data) - TAIL - 42)
    at = data.rfind(END, low)
    while at >= 0 and at + 22 > len(data):
        at = data.rfind(END, low, at + 3)
    need(at >= 0, "끝 표시가 없음")
    end = end_at(data, at)
    need(end.comment == len(data) - at - 22, "끝 표시 뒤에 남은 자료가 있음")
    need(not end.disks[0], "나뉜 압축")
    out, at = [], end.offset
    for _ in range(end.count):
        e = central_at(data, at)
        if not e or e.flag & 0x40 or extras(e.extra) is None:
            return out, True
        name = (e.raw.decode("utf-8", "replace") if e.flag & 0x800 else cp437(e.raw, True)).replace("\\", "/")
        if re.match(r"[a-zA-Z]:|/", name) or ".." in name.split("/") or e.method == 0 and e.packed != e.size + 12 * (e.flag & 1):
            return out, True
        out.append((name, js_body(data, e)))
        few(out)
        at = e.next
    return out, False


def js_body(data, e):
    head = local_at(data, e.offset)
    if not head or e.flag & 1 or e.method not in (0, 8) or head.next + e.packed > len(data):
        return None
    raw = data.part(head.next, e.packed)
    if e.method == 0:
        return raw
    out, eof, _used, broken = inflate(raw, data)
    return out if not broken and (eof or not raw) and len(out) == e.size else None


# ---- Go ----

def go(data):
    at = data.rfind(END, max(0, len(data) - 65 * 1024), len(data) - 18) if len(data) >= 22 else -1
    need(at >= 0, "끝 표시가 없음")
    end = end_at(data, at)
    need(at + 22 + end.comment <= len(data), "끝 표시의 길이가 맞지 않음")
    base = at - end.size - end.offset
    need(0 <= base + end.offset < len(data), "목록의 자리가 맞지 않음")
    if base > 0 and central_at(data, end.offset):
        base = 0
    out, at = [], base + end.offset
    while e := central_at(data, at):
        e.offset += base
        out.append((e.raw.decode("utf-8", "surrogateescape"), e))
        few(out)
        at = e.next
    need(len(out) % 65536 == end.count, "파일 수가 맞지 않음")
    return [(name, go_body(data, name, e)) for name, e in out], False


def go_body(data, name, e):
    head = local_at(data, e.offset)
    if not head:
        return None
    if name.endswith("/"):
        return None if e.size else b""
    raw = data.part(head.next, e.packed)
    if e.method == 8:
        out, eof, _used, broken = inflate(raw, data)
        if broken or not eof:
            return None
    elif e.method == 0:
        out = raw
    else:
        return None
    if len(out) != e.size:
        return None
    crc = zlib.crc32(out)
    if e.flag & 8:
        tail = data[head.next + e.packed:][:16]
        tail = tail[4:] if tail[:4] == DESCRIPTOR else tail
        return out if len(tail) >= 12 and int.from_bytes(tail[:4], "little") == e.crc == crc else None
    return out if not e.crc or crc == e.crc else None


# ---- PHP(libzip) ----

def php(data):
    need(len(data) >= 22, "끝 표시가 없음")
    low = max(0, len(data) - TAIL - 42)
    low += 20 if low else 0
    best, chosen, why = -1, None, "끝 표시가 없음"
    for at in ends(data):
        if at < low:
            continue
        try:
            new = php_list(data, end_at(data, at))
        except Refused as exc:
            why = str(exc)
            continue
        if chosen is None:
            best, chosen = 0, new
            continue
        if best <= 0:
            best = php_solid(data, *chosen)
        a = php_solid(data, *new)
        if best < a:
            best, chosen = a, new
    need(chosen is not None and best >= 0, why if chosen is None else "끝 표시가 둘인데 앞머리와 맞는 것이 없음")
    return [(php_name(e.raw), php_body(data, e)) for e in chosen[1]], False


def is_utf8(raw):
    """libzip이 UTF-8로 보는지. 표시가 아니라 글자를 보고 정한다. 되풀이해서 쓰므로 ASCII면 None."""
    at, seen = 0, None
    while at < len(raw):
        c = raw[at]
        if 31 < c < 128 or c in b"\r\n\t":
            at += 1
            continue
        seen = True
        n = 1 if c & 0xE0 == 0xC0 else 2 if c & 0xF0 == 0xE0 else 3 if c & 0xF8 == 0xF0 else 0
        if not n or at + n >= len(raw) or any(b & 0xC0 != 0x80 for b in raw[at + 1:at + 1 + n]):
            return False
        at += n + 1
    return seen


def php_name(raw):
    raw = raw.replace(b"\0", b" ")
    return cp437(raw, True) if is_utf8(raw) is False else raw.decode("utf-8", "surrogateescape")


def php_entry(e, why):
    need(e, why)
    raw = e.raw.replace(b"\0", b" ")
    need(not e.flag & 0x800 or is_utf8(raw) is not False and is_utf8(e.note) is not False, "이름이 UTF-8이 아님")
    left = extras(e.extra)
    need(left is not None and not left.strip(b"\0"), "덧붙은 칸이 깨짐")
    return e


def php_list(data, end):
    need(end.disks == (0, 0) and end.here == end.count, "나뉜 압축")
    need(end.offset + end.size <= end.at, "목록의 자리가 맞지 않음")
    need(end.at + 22 + end.comment <= len(data), "끝 표시의 길이가 맞지 않음")
    table, at, out = data[end.offset:end.offset + end.size], 0, []
    while at < len(table):
        out.append(php_entry(central_at(table, at), "목록이 깨짐"))
        few(out)
        at = out[-1].next
    need(len(out) == end.count, "파일 수가 맞지 않음")
    return end, out


def php_solid(data, end, found):
    """끝 표시가 둘 이상일 때 고르는 점수. 앞머리와 목록이 다르면 -1."""
    low = high = found[0].offset if found else 0
    for e in found:
        low, high = min(low, e.offset), max(high, e.offset + e.packed + len(e.raw) + 30)
        if low > end.offset or high > end.offset:
            return -1
        head = local_at(data, e.offset)
        try:
            php_entry(head if head and head.next <= len(data) else None, "")
        except Refused:
            return -1
        if e.version < head.version or e.method != head.method or e.time != head.time or e.raw.replace(b"\0", b" ") != head.raw.replace(b"\0", b" "):
            return -1
        if (e.crc, e.packed, e.size) != (head.crc, head.packed, head.size) and (not head.flag & 8 or head.crc or head.packed or head.size):
            return -1
    return high - low


def php_body(data, e):
    if not e.size:
        return b""
    if e.flag & 1:
        return None
    head = local_at(data, e.offset, False)
    if not e.packed:
        return b""
    if not head or e.method not in (0, 8):
        return None
    raw = data.part(head.next, e.packed)
    return (raw if e.method == 0 else partly(raw, data))[:e.size]


def partly(raw, box):
    """깨진 곳 앞까지 푼 내용."""
    tool, out = zlib.decompressobj(-15), b""
    for i in range(0, len(raw), 256):
        for step in (256, 1):
            keep = tool.copy()
            try:
                for j in range(i, min(i + 256, len(raw)), step):
                    out += tool.decompress(raw[j:j + step], LIMIT + 1)
                break
            except zlib.error:
                tool = keep
                if step == 1:
                    return out
        if len(out) > LIMIT:
            raise TooBig(f"파일 하나가 {LIMIT:,}바이트보다 큽니다.")
    box.spend(len(out))
    return out


# ---- 자바 ZipFile ----

def java_name(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("이름이 UTF-8이 아님") from None


def jf(data):
    for at in reversed(ends(data)):
        end = end_at(data, at)
        start = at - end.size
        first = start - end.offset
        if at + 22 + end.comment == len(data) or start >= 0 and first >= 0 and data[start:start + 4] == CENTRAL and data[first:first + 4] == LOCAL:
            break
    else:
        raise Refused("끝 표시가 없음")
    need(at + 22 + end.comment <= len(data), "끝 표시의 길이가 맞지 않음")
    if not at:
        return [], False
    need(start >= 0 and first >= 0, "목록의 자리가 맞지 않음")
    need(end.count <= end.size // 46, "파일 수가 맞지 않음")
    table, at, out = data[start:at], 0, []
    while at + 46 <= len(table):
        e = central_at(table, at)
        need(e, "목록이 깨짐")
        need(not e.flag & 1 and e.method in (0, 8), "모르는 압축 방법이나 암호")
        need(extras(e.extra) is not None, "덧붙은 칸이 깨짐")
        java_name(e.note)
        e.offset += first
        out.append((java_name(e.raw), e))
        few(out)
        at = e.next
    need(at == len(table), "목록이 깨짐")
    return [(name, jf_body(data, e)) for name, e in out], False


def jf_body(data, e):
    head = local_at(data, e.offset)
    if not head:
        return None
    raw = data.part(head.next, e.packed)
    if e.method == 0:
        return raw
    out, eof, _used, broken = inflate(raw + b"\0", data)
    return out if eof and not broken else None


# ---- 자바 ZipInputStream ----

def ji(data):
    """끝의 목록을 보지 않고 앞에서부터 읽는다."""
    out, at = [], 0
    while (e := local_at(data, at)):
        try:
            name = java_name(e.raw)
        except Refused:
            return out, True
        if len(data) < e.next or e.flag & 1 or e.flag & 8 and e.method != 8:
            return out, True
        at = e.next
        body = None
        if e.method == 0:
            body = data.part(at, e.size)
            at += e.size
            if len(body) < e.size or e.size and zlib.crc32(body) != e.crc:
                body = None
        elif e.method == 8:
            body, eof, used, broken = inflate(memoryview(data)[at:], data)
            at += used
            crc, packed, size = e.crc, e.packed, e.size
            if e.flag & 8:
                tail = data[at:at + 16]
                marked = tail[:4] == DESCRIPTOR
                at += 16 if marked else 12
                if len(tail) < 16:
                    eof = False
                else:
                    crc, packed, size = Struct("<III").unpack_from(tail, 4 if marked else 0)
            if broken or not eof or (crc, packed, size) != (zlib.crc32(body), used, len(body)):
                body = None
        out.append((name, body))
        few(out)
        if body is None:
            return out, True
    return out, False


READ = {"py": py, "js": js, "go": go, "php": php, "jf": jf, "ji": ji}


def read(name, data):
    try:
        return READ[name](Box(data))
    except StructError:
        raise Refused("자료가 모자람") from None
