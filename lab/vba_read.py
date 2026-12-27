"""오피스 문서에서 VBA 매크로의 글을 꺼낸다(MS-OVBA). 읽기만 하고 실행하지 않는다."""

import base64
import binascii
import io
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass

from lab.ole_read import MAGIC, Ole

MAX_TEXT, MAX_PART, MAX_MODULES = 2_000_000, 20_000_000, 400
MAX_LINES, MAX_LINE, MAX_JOINED = 60_000, 4000, 20_000
STRING = r'"(?:[^"\n]|"")*"'


@dataclass
class Module:
    name: str
    text: str
    where: str
    form: bool = False  # 표준 모듈이 아니라 문서, 클래스, 폼에 붙은 것
    compiled: int = 0  # 글 앞에 있는, 미리 번역해 둔 부분의 바이트 수


def unpack(data: bytes) -> bytes:
    """MS-OVBA 2.4.1의 압축을 푼다. 깨진 곳에서 멈추고 거기까지 돌려준다."""
    if data[:1] != b"\x01":
        raise ValueError("매크로의 압축이 깨졌습니다.")
    out, at = bytearray(), 1
    while at + 2 <= len(data) and len(out) < MAX_TEXT:
        head = data[at] | data[at + 1] << 8
        if head >> 12 & 7 != 3:
            break
        end, at, start = min(at + (head & 0xFFF) + 3, len(data)), at + 2, len(out)
        if not head >> 15:
            out += data[at:at + 4096]
            at += 4096
            continue
        while at < end:
            flags = data[at]
            at += 1
            for bit in range(8):
                if at >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[at])
                    at += 1
                    continue
                if at + 1 >= end:
                    return bytes(out)
                token, at = data[at] | data[at + 1] << 8, at + 2
                bits = max((len(out) - start - 1).bit_length(), 4)
                back, long = (token >> 16 - bits) + 1, (token & 0xFFFF >> bits) + 3
                if back > len(out) - start:
                    return bytes(out)
                for _ in range(long):
                    out.append(out[-back])
    return bytes(out)


def decode(raw: bytes, page: int) -> str:
    try:
        return raw.decode({65001: "utf-8", 10000: "mac-roman", 932: "cp932", 949: "cp949"}.get(page, f"cp{page}"), "replace")
    except LookupError:
        return raw.decode("latin-1")


def read_project(ole: Ole, root: tuple, where: str) -> list[Module]:
    """root 폴더 안의 VBA/dir을 보고 모듈의 글을 꺼낸다."""
    paths = {tuple(p.lower() for p in path): path for path in ole.entries}
    base = tuple(p.lower() for p in root) + ("vba",)
    raw = unpack(ole.read(paths[base + ("dir",)]))
    at, page, modules, now = 0, 1252, [], {}
    while at + 6 <= len(raw) and len(modules) < MAX_MODULES:
        kind, size = struct.unpack_from("<HI", raw, at)
        if kind == 0x09:  # 판 번호: 적힌 크기보다 두 바이트 길다
            size = 6
        body, at = raw[at + 6:at + 6 + size], at + 6 + size
        if kind == 0x03 and size == 2:
            page = body[0] | body[1] << 8
        elif kind == 0x19:
            now = {"name": body}
        elif kind in (0x1A, 0x32, 0x31, 0x22, 0x47):
            now[kind] = body
        elif kind == 0x2B and now:
            modules.append(now)
            now = {}
    found = []
    for one in modules:
        names = [decode(one.get(0x1A, one["name"]), page), one.get(0x32, b"").decode("utf-16-le", "replace"), decode(one["name"], page)]
        path = next((paths[base + (n.lower(),)] for n in names if base + (n.lower(),) in paths), None)
        title = one[0x47].decode("utf-16-le", "replace") if one.get(0x47) else names[2]
        if path is None:
            continue
        body = ole.read(path)
        spot = struct.unpack("<I", one[0x31])[0] if len(one.get(0x31, b"")) == 4 else 0
        try:
            text = decode(unpack(body[spot:]), page)
        except ValueError:
            text = ""
        found.append(Module(title, text.replace("\r\n", "\n").replace("\r", "\n"), where, 0x22 in one, spot))
    return found


def from_ole(data: bytes, where: str) -> list[Module]:
    ole = Ole(data)
    found = []
    for path in ole.entries:
        if len(path) >= 2 and path[-1].lower() == "dir" and path[-2].lower() == "vba":
            try:
                found += read_project(ole, path[:-2], where)
            except (ValueError, KeyError, struct.error):
                continue
    slides = ole.entries.get(("PowerPoint Document",))
    if slides:  # 옛 파워포인트는 매크로 상자를 한 번 더 압축해 넣는다
        body = ole.read(("PowerPoint Document",))
        for m in list(re.finditer(rb"\x10\x00\x11\x10....(?=....x)", body, re.S))[:20]:
            inner = inflate(body[m.end() + 4:])
            if inner.startswith(MAGIC):
                try:
                    found += from_ole(inner, where)
                except (ValueError, struct.error):
                    continue
    return found


def inflate(data: bytes) -> bytes:
    """끝의 확인 값이 틀린 것도 풀린 데까지 돌려준다."""
    box, out = zlib.decompressobj(), bytearray()
    try:
        for at in range(0, len(data), 256):
            out += box.decompress(data[at:at + 256])
            if box.eof or len(out) > MAX_PART:
                break
    except zlib.error:
        pass
    return bytes(out)


def from_active(data: bytes, where: str) -> list[Module]:
    """XML이나 웹 페이지로 저장한 문서 속의 ActiveMime 상자."""
    found = []
    for m in list(re.finditer(rb"QWN0aXZlTWltZQ[A-Za-z0-9+/=\s]{40,}", data))[:20]:
        packed = re.sub(rb"[^A-Za-z0-9+/]", b"", m[0])
        try:
            raw = base64.b64decode(packed + b"=" * (-len(packed) % 4))
        except (binascii.Error, ValueError):
            continue
        for spot in [i for i in range(10, min(len(raw), 1100)) if raw[i] == 0x78][:20]:
            inner = inflate(raw[spot:])
            if inner.startswith(MAGIC):
                found += from_ole(inner, where)
                break
    return found


def read_macros(data: bytes) -> list[Module]:
    """문서에서 매크로 모듈을 모두 꺼낸다. 문서가 아니거나 깨졌으면 ValueError."""
    try:
        if data.startswith(MAGIC):
            return from_ole(data, "")
        if data.startswith(b"PK"):
            found, seen = [], 0
            with zipfile.ZipFile(io.BytesIO(data)) as box:
                for entry in box.infolist()[:3000]:
                    if entry.filename.lower().endswith((".xml", ".rels", ".png", ".jpeg", ".jpg")) or entry.is_dir() or seen > 2 * MAX_PART:
                        continue
                    with box.open(entry) as part:
                        body = part.read(8)
                        if body == MAGIC:  # 이름을 바꿔 숨겨도 앞 여덟 글자로 찾는다
                            body += part.read(MAX_PART)
                            seen += len(body)
                            try:
                                found += from_ole(body, entry.filename)
                            except ValueError:
                                continue
            return found
        return from_active(data, "")
    except (zipfile.BadZipFile, struct.error, IndexError, KeyError, OSError, NotImplementedError, RuntimeError, EOFError, zlib.error, OverflowError) as e:
        raise ValueError("문서가 깨졌거나 암호가 걸려 있어 읽지 못했습니다.") from e


def split_lines(text: str) -> list[tuple[int, str]]:
    """[(줄 번호, 글)]. 밑줄로 이은 줄은 하나로 모으고, 설명과 Attribute는 뺀다."""
    out, wait, start = [], "", 0
    for number, line in enumerate(text.split("\n")[:MAX_LINES], 1):
        line = line[:MAX_LINE]
        if not wait:
            start = number
        if re.search(r"[ \t]_[ \t]*$", line) and len(wait) < MAX_JOINED:
            wait += line.rstrip()[:-1]
            continue
        line, wait = wait + line, ""
        if re.match(r"[ \t]*(?:Attribute VB_|Rem(?:\s|$))", line, re.I):
            continue
        at, quoted = 0, False
        for at, letter in enumerate(line):
            if letter == '"':
                quoted = not quoted
            elif letter == "'" and not quoted:
                line = line[:at]
                break
        if line.strip():
            out.append((start, line))
    return out


def is_macro_text(text: str) -> bool:
    text = text[:200_000]
    if re.search(r'(?m)^Attribute VB_Name = "', text):
        return True
    return bool(re.search(r"(?im)^[ \t]*(?:(?:private|public)[ \t]+)?(?:sub|function)[ \t]+\w{1,100}[ \t]*\([^\n{]{0,300}$", text) and re.search(r"(?im)^[ \t]*end (?:sub|function)[ \t]*(?:'|$)", text))
