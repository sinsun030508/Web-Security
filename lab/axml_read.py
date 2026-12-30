"""안드로이드 앱 안의 이진 XML(AndroidManifest.xml)과 글 표(resources.arsc)를 읽는다.

칸의 이름은 글자가 아니라 번호로 안다. 글자는 앱을 만든 쪽이 마음대로 바꿔 적을 수 있고, 안드로이드도 번호만 본다.
"""

import re
import struct
from dataclasses import dataclass, field

MAX_TAGS, MAX_TEXTS = 50_000, 400_000
NAMES = {
    0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission", 0x01010009: "protectionLevel", 0x0101000B: "sharedUserId", 0x0101000E: "enabled", 0x0101000F: "debuggable", 0x01010010: "exported", 0x01010018: "authorities", 0x01010021: "targetPackage",
    0x01010024: "value", 0x01010025: "resource", 0x01010026: "mimeType", 0x01010027: "scheme", 0x01010028: "host", 0x0101020C: "minSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName",
    0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion", 0x01010272: "testOnly", 0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig",
}


@dataclass
class Tag:
    name: str
    values: dict = field(default_factory=dict)  # 이름 → 글, 숫자, True/False, Ref
    kids: list = field(default_factory=list)

    def get(self, name, default=None):
        return self.values.get(name, default)

    def all(self, name):
        return [k for k in self.kids if k.name == name]


class Ref(int):
    """resources.arsc 안의 자리를 가리키는 번호."""


def read_length(data, at, wide):
    if wide:
        n = struct.unpack_from("<H", data, at)[0]
        return (((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, at + 2)[0], at + 4) if n & 0x8000 else (n, at + 2)
    n = data[at]
    return (((n & 0x7F) << 8) | data[at + 1], at + 2) if n & 0x80 else (n, at + 1)


class Texts:
    """글 묶음(string pool). 부를 때 하나씩 읽는다."""

    def __init__(self, data, at):
        kind, head, size, self.count, _styles, flags, start, _s = struct.unpack_from("<HHIIIIII", data, at)
        if kind != 1:
            raise ValueError("글 묶음이 아닙니다.")
        self.count = min(self.count, MAX_TEXTS, max(0, (len(data) - at - head) // 4))
        self.data, self.end, self.start, self.utf8 = data, min(at + size, len(data)), at + start, bool(flags & 0x100)
        self.where = struct.unpack_from(f"<{self.count}I", data, at + head)

    def __getitem__(self, i):
        if not 0 <= i < self.count:
            return ""
        at = self.start + self.where[i]
        try:
            n, at = read_length(self.data, at, not self.utf8)
            if self.utf8:
                n, at = read_length(self.data, at, False)
                return self.data[at:min(at + n, self.end)].decode("utf-8", "replace")
            return self.data[at:min(at + n * 2, self.end)].decode("utf-16-le", "replace")
        except (IndexError, struct.error):
            return ""


def value_of(kind, raw, texts):
    if kind == 3:
        return texts[raw]
    if kind in (1, 7):
        return Ref(raw)
    if kind == 0x12:
        return raw != 0
    if 0x10 <= kind <= 0x1F:
        return raw - (1 << 32) if raw >= 1 << 31 else raw
    if kind == 4:
        return struct.unpack("<f", struct.pack("<I", raw))[0]
    return ""


def read_axml(data: bytes) -> Tag:
    """이진 XML의 뿌리 태그."""
    if len(data) < 16:
        raise ValueError("매니페스트가 비어 있습니다.")
    texts, ids, root, stack, tags = None, (), None, [], 0
    at = struct.unpack_from("<H", data, 2)[0]
    try:
        while at + 8 <= len(data):
            kind, head, size = struct.unpack_from("<HHI", data, at)
            if size < 8:
                break
            if kind == 1 and texts is None:
                texts = Texts(data, at)
            elif kind == 0x0180:
                ids = struct.unpack_from(f"<{(size - head) // 4}I", data, at + head)
            elif kind == 0x0102 and texts is not None:
                tags += 1
                if tags > MAX_TAGS or len(stack) > 200:
                    raise ValueError("매니페스트의 태그가 너무 많습니다.")
                tag = read_tag(data, at + head, texts, ids)
                if stack:
                    stack[-1].kids.append(tag)
                elif root is None:
                    root = tag
                stack.append(tag)
            elif kind == 0x0103 and stack:
                stack.pop()
            at += size
    except (struct.error, IndexError):
        pass  # 끝이 잘렸다. 앞에서 읽은 것만 쓴다
    if root is None:
        raise ValueError("매니페스트를 읽지 못했습니다.")
    return root


def read_tag(data, at, texts, ids):
    _ns, name, start, step, count = struct.unpack_from("<IIHHH", data, at)
    tag = Tag(texts[name])
    for i in range(count):
        ns, key, raw_text, _size, _zero, kind, raw = struct.unpack_from("<IIIHBBI", data, at + start + i * step)
        number = ids[key] if key < len(ids) else 0
        label = NAMES.get(number) if number else None
        if label is None:
            if ns != 0xFFFFFFFF or number:  # 우리가 보지 않는 안드로이드의 칸
                continue
            label = texts[key]  # package, split처럼 번호가 없는 칸
        got = value_of(kind, raw, texts)
        tag.values.setdefault(label, texts[raw_text] if got == "" and raw_text != 0xFFFFFFFF else got)
    return tag


# ---- resources.arsc ----


class Table:
    """앱의 이름처럼 매니페스트가 번호로 적은 글을 찾는다."""

    def __init__(self, data):
        self.data, self.texts, self.types = data, None, {}  # (꾸러미, 종류) → [(말, 칸의 시작)]
        if len(data) < 12 or struct.unpack_from("<H", data)[0] != 2:
            raise ValueError("글 표가 아닙니다.")
        for kind, at, head, size in self.chunks(struct.unpack_from("<H", data, 2)[0], len(data)):
            if kind == 1 and self.texts is None:
                self.texts = Texts(data, at)
            elif kind == 0x0200:
                number = struct.unpack_from("<I", data, at + 8)[0]
                for inner, where, inner_head, _n in self.chunks(at + head, at + size):
                    if inner == 0x0201:
                        self.types.setdefault((number, data[where + 8]), []).append((self.language(where), where, inner_head))

    def chunks(self, at, end):
        while at + 8 <= min(end, len(self.data)):
            kind, head, size = struct.unpack_from("<HHI", self.data, at)
            if size < 8:
                return
            yield kind, at, head, size
            at += size

    def language(self, at):
        """이 묶음이 어떤 휴대전화의 것인지: 기본은 "", 한국어는 "ko", 그 밖은 "?"."""
        size = struct.unpack_from("<I", self.data, at + 20)[0]
        config = self.data[at + 24:at + 20 + min(size, 64)]
        words = config[4:6]
        if not any(config):
            return ""
        return "ko" if words == b"ko" and not any(config[:4]) and not any(config[8:]) else "?"

    def entry(self, where, head, index):
        flags, count, start = self.data[where + 9], *struct.unpack_from("<II", self.data, where + 12)
        spot = where + head
        if flags & 1:  # 드문드문 적은 표
            for i in range(min(count, 65536)):
                key, offset = struct.unpack_from("<HH", self.data, spot + i * 4)
                if key == index:
                    return where + start + offset * 4
            return None
        if index >= count:
            return None
        offset = struct.unpack_from("<H", self.data, spot + index * 2)[0] if flags & 2 else struct.unpack_from("<I", self.data, spot + index * 4)[0]
        if offset == (0xFFFF if flags & 2 else 0xFFFFFFFF):
            return None
        return where + start + (offset * 4 if flags & 2 else offset)

    def find(self, ref, language="", depth=0):
        """그 번호의 값. 없으면 None."""
        other = None
        for said, where, head in self.types.get((ref >> 24, (ref >> 16) & 0xFF), []):
            if said != language and (language or other is not None):
                continue
            got = self.value(where, head, ref & 0xFFFF)
            if isinstance(got, Ref):
                got = self.find(got, language, depth + 1) if depth < 8 and got != ref else None
            if got is None:
                continue
            if said == language:
                return got
            other = got
        return other

    def value(self, where, head, index):
        try:
            at = self.entry(where, head, index)
            if at is None:
                return None
            size, flags = struct.unpack_from("<HH", self.data, at)
            if flags & 8:  # 짧게 적은 칸
                return value_of(flags >> 8, struct.unpack_from("<I", self.data, at + 4)[0], self.texts)
            if flags & 1:  # 묶음(style, plurals)
                return None
            kind, raw = struct.unpack_from("<xxxBI", self.data, at + size)
        except (struct.error, IndexError):
            return None
        return value_of(kind, raw, self.texts)


def is_axml(data):
    return data[:4] in (b"\x03\0\x08\0", b"\0\0\x08\0", b"\x01\0\x08\0") or bool(re.match(rb"..\x08\0.{4}\x01\0\x1c\0", data[:12], re.S))


# ---- 연습용으로 만들기 ----


def write_axml(root) -> bytes:
    """(이름, {칸: 값}, [안의 태그]) 모양의 나무를 이진 XML로."""
    ids = {name: number for number, name in NAMES.items()}
    words, used = [], []

    def collect(tag):
        for key in tag[1]:
            if key in ids and key not in used:
                used.append(key)
        for kid in tag[2]:
            collect(kid)

    collect(root)
    used.sort(key=ids.get)
    words += used

    def word(text):
        if text not in words[len(used):]:
            words.append(text)
        return words.index(text, len(used))

    space, out = word("http://schemas.android.com/apk/res/android"), []

    def write(tag):
        name, values, kids = tag
        rows = b""
        for key, value in sorted(values.items(), key=lambda kv: ids.get(kv[0], 1 << 32)):
            ns, spot = (space, used.index(key)) if key in ids else (0xFFFFFFFF, word(key))
            if isinstance(value, bool):
                rows += struct.pack("<IIIHBBI", ns, spot, 0xFFFFFFFF, 8, 0, 0x12, 0xFFFFFFFF if value else 0)
            elif isinstance(value, int):
                rows += struct.pack("<IIIHBBI", ns, spot, 0xFFFFFFFF, 8, 0, 0x10, value)
            else:
                rows += struct.pack("<IIIHBBI", ns, spot, word(value), 8, 0, 3, word(value))
        out.append(struct.pack("<HHIII", 0x0102, 16, 36 + len(rows), 1, 0xFFFFFFFF) + struct.pack("<IIHHHHHH", 0xFFFFFFFF, word(name), 20, 20, len(values), 0, 0, 0) + rows)
        for kid in kids:
            write(kid)
        out.append(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, word(name)))

    write(root)
    prefix = word("android")
    body = struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, prefix, space) + b"".join(out) + struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, prefix, space)
    where, texts = [], b""
    for text in words:
        where.append(len(texts))
        texts += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0\0"
    texts += b"\0" * (-len(texts) % 4)
    start = 28 + 4 * len(words)
    pool = struct.pack("<HHIIIIII", 1, 28, start + len(texts), len(words), 0, 0, start, 0) + struct.pack(f"<{len(words)}I", *where) + texts
    numbers = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(used)) + struct.pack(f"<{len(used)}I", *(ids[u] for u in used))
    return struct.pack("<HHI", 3, 8, 8 + len(pool) + len(numbers) + len(body)) + pool + numbers + body
