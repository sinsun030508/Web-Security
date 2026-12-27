"""PDF의 구조를 읽는다: 개체, 압축, 빈 암호로 잠근 것. 그리거나 스크립트를 실행하지 않는다."""

import base64
import hashlib
import re
import struct
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAX_STREAM, MAX_TOTAL, MAX_OBJECTS, DEEP = 20_000_000, 150_000_000, 200_000, 60
SPACE = b" \t\r\n\f\0"
WHITE = re.compile(rb"(?:[ \t\r\n\f\0]+|%[^\r\n]*)*")
PLAIN = re.compile(rb"[^ \t\r\n\f\0()<>\[\]{}/%]+")
NUMBER = re.compile(rb"[+-]?(?:\d{1,30}\.?\d{0,30}|\.\d{1,30})")
REF = re.compile(rb"(\d{1,10})[ \t\r\n\f\0]+(\d{1,5})[ \t\r\n\f\0]+R(?![^ \t\r\n\f\0()<>\[\]{}/%])")
START = re.compile(rb"(?<![0-9])(\d{1,10})[ \t\r\n\f\0]{1,20}(\d{1,5})[ \t\r\n\f\0]{1,20}obj\b")
ESCAPE = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
PAD = bytes.fromhex("28BF4E5E4E758A4164004E56FFFA01082E2E00B6D0683E802F0CA9FE6453697A")


class Name(str):
    """`/`로 시작하는 이름."""


class Word(str):
    """그리기 명령 같은 맨 낱말."""


class Ref(tuple):
    """다른 개체를 가리키는 번호."""


class Stream(dict):
    """사전 뒤에 자료가 붙은 개체. raw는 아직 풀지 않은 것이다."""
    raw = b""


class Reader:
    """글자를 앞에서부터 읽어 값을 만든다."""

    def __init__(self, data, at=0, refs=True):
        self.data, self.at, self.refs = data, at, refs

    def skip(self):
        self.at = WHITE.match(self.data, self.at).end()

    def value(self, deep=0):
        """다음 값. 끝이면 Word("")를 준다."""
        self.skip()
        data, at = self.data, self.at
        if at >= len(data):
            return Word("")
        sign = data[at]
        if deep > DEEP:
            self.at = len(data)
            return None
        if sign == 0x2F:
            m = PLAIN.match(data, at + 1)
            self.at = m.end() if m else at + 1
            raw = m[0] if m else b""
            if b"#" in raw:
                raw = re.sub(rb"#([0-9A-Fa-f]{2})", lambda x: bytes([int(x[1], 16)]), raw)
            return Name(raw.decode("utf-8", "replace"))
        if sign == 0x28:
            return self.string()
        if sign == 0x3C:
            if data[at + 1:at + 2] == b"<":
                self.at += 2
                return self.mapping(deep)
            end = data.find(b">", at)
            end = end if end >= 0 else len(data)
            self.at = end + 1
            word = re.sub(rb"[^0-9A-Fa-f]", b"", data[at + 1:end])
            return bytes.fromhex((word + b"0" * (len(word) % 2)).decode())
        if sign == 0x5B:
            self.at += 1
            out = []
            while True:
                self.skip()
                if self.at >= len(data) or data[self.at] == 0x5D:
                    self.at += 1
                    return out
                item = self.value(deep + 1)
                if isinstance(item, Word):
                    if item in ("endobj", "endstream", ">>", ""):
                        return out
                    continue
                out.append(item)
        if sign in b"]>){}":
            self.at += 2 if data[at:at + 2] == b">>" else 1
            return Word(data[at:self.at].decode())
        if self.refs and 0x30 <= sign <= 0x39 and (m := REF.match(data, at)):
            self.at = m.end()
            return Ref((int(m[1]), int(m[2])))
        m = PLAIN.match(data, at)
        self.at = m.end()
        word = m[0]
        if n := NUMBER.fullmatch(word):
            return float(n[0]) if b"." in word else int(word)
        if sign in b"+-.0123456789" and (n := re.match(rb"[+-]*(\d*\.?\d*)", word)) and n[1].strip(b"."):
            return -float(n[1]) if word[0] == 0x2D else float(n[1])
        return {b"true": True, b"false": False, b"null": None}[word] if word in (b"true", b"false", b"null") else Word(word.decode("latin-1"))

    def string(self):
        data, at, deep, out = self.data, self.at + 1, 1, bytearray()
        while at < len(data):
            m = re.compile(rb"[^()\\\r]+").match(data, at)
            if m:
                out += m[0]
                at = m.end()
                continue
            c = data[at]
            at += 1
            if c == 0x28:
                deep += 1
            elif c == 0x29:
                deep -= 1
                if not deep:
                    break
            elif c == 0x0D:
                at += data[at:at + 1] == b"\n"
                c = 10
            elif c == 0x5C:
                if m := re.compile(rb"[0-7]{1,3}").match(data, at):
                    out.append(int(m[0], 8) & 255)
                    at = m.end()
                elif data[at:at + 1] in (b"\r", b"\n"):
                    at += 2 if data[at:at + 2] == b"\r\n" else 1
                elif at < len(data):
                    out.append(ESCAPE.get(data[at], data[at]))
                    at += 1
                continue
            out.append(c)
        self.at = at
        return bytes(out)

    def mapping(self, deep):
        out = {}
        while True:
            self.skip()
            if self.at >= len(self.data) or self.data[self.at:self.at + 2] == b">>":
                self.at += 2
                return out
            key = self.value(deep + 1)
            if not isinstance(key, Name):
                if isinstance(key, Word) and key in ("endobj", "stream", ""):
                    return out
                continue
            self.skip()
            if self.data[self.at:self.at + 2] == b">>":
                continue
            value = self.value(deep + 1)
            if isinstance(value, Word):
                if value in ("endobj", "stream", ""):
                    return out
                continue
            out[str(key)] = value


def predict(data, kind, colors, bits, columns):
    """PNG와 TIFF의 앞 줄과 견주는 셈을 되돌린다."""
    step, size = max(1, colors * bits // 8), (colors * bits * columns + 7) // 8
    if kind == 2:
        if bits != 8:
            return data
        out = bytearray(data)
        for start in range(0, len(out), size):
            for i in range(start + step, min(start + size, len(out))):
                out[i] = out[i] + out[i - step] & 255
        return bytes(out)
    out, before = bytearray(), bytes(size)
    for at in range(0, len(data), size + 1):
        way, row = data[at], bytearray(data[at + 1:at + 1 + size].ljust(size, b"\0"))
        if way == 1:
            for i in range(step, size):
                row[i] = row[i] + row[i - step] & 255
        elif way == 2:
            row = bytearray((a + b) & 255 for a, b in zip(row, before))
        elif way == 3:
            for i in range(size):
                row[i] = row[i] + ((row[i - step] if i >= step else 0) + before[i]) // 2 & 255
        elif way == 4:
            for i in range(size):
                a, b, c = row[i - step] if i >= step else 0, before[i], before[i - step] if i >= step else 0
                p, q, r = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                row[i] = row[i] + (a if p <= q and p <= r else b if q <= r else c) & 255
        out += row
        before = row
    return bytes(out)


def lzw(data, early=1):
    out, table, bits, held, count, last = bytearray(), None, 9, 0, 0, None
    start = [bytes([i]) for i in range(256)] + [b"", b""]
    table = list(start)
    for byte in data:
        held, count = held << 8 | byte, count + 8
        if count < bits:
            continue
        count -= bits
        code, held = held >> count, held & (1 << count) - 1
        if code == 256:
            table, bits, last = list(start), 9, None
            continue
        if code == 257 or len(out) > MAX_STREAM:
            break
        word = table[code] if code < len(table) else last + last[:1] if last is not None else b""
        out += word
        if last is not None and len(table) < 4096:
            table.append(last + word[:1])
        last = word
        bits = 12 if len(table) + early >= 2048 else 11 if len(table) + early >= 1024 else 10 if len(table) + early >= 512 else 9
    return bytes(out)


def inflate(data, limit=MAX_STREAM):
    """확인 값이 틀리거나 뒤가 잘린 것도 풀린 데까지 준다."""
    for way in (15, -15):
        box, out = zlib.decompressobj(way), bytearray()
        try:
            for at in range(0, len(data), 4096):
                out += box.decompress(data[at:at + 4096], limit - len(out))
                if box.eof or len(out) >= limit:
                    break
        except zlib.error:
            if not out and way == 15:
                box = zlib.decompressobj(way)
                for at in range(0, min(len(data), 4096)):  # 한 글자씩 넣어 깨진 자리의 앞까지 살린다
                    try:
                        out += box.decompress(data[at:at + 1])
                    except zlib.error:
                        break
        if out:
            return bytes(out)
    return b""


def ascii85(data):
    data = re.sub(rb"[^!-uz~]", b"", data).split(b"~")[0]
    try:
        return base64.a85decode(data)
    except ValueError:
        return b""


def run_length(data):
    out, at = bytearray(), 0
    while at < len(data) and data[at] != 128 and len(out) < MAX_STREAM:
        n = data[at]
        if n < 128:
            out += data[at + 1:at + 2 + n]
            at += n + 2
        else:
            out += data[at + 1:at + 2] * (257 - n)
            at += 2
    return bytes(out)


def rc4(key, data):
    box, j = list(range(256)), 0
    for i in range(256):
        j = j + box[i] + key[i % len(key)] & 255
        box[i], box[j] = box[j], box[i]
    out, i, j = bytearray(len(data)), 0, 0
    for n, byte in enumerate(data):
        i = i + 1 & 255
        j = j + box[i] & 255
        box[i], box[j] = box[j], box[i]
        out[n] = byte ^ box[box[i] + box[j] & 255]
    return bytes(out)


def aes(key, vector, data, encrypt=False):
    box = Cipher(algorithms.AES(key), modes.CBC(vector))
    box = box.encryptor() if encrypt else box.decryptor()
    return box.update(data[:len(data) // 16 * 16]) + box.finalize()


class Lock:
    """빈 암호로 열리는 잠금. 열리지 않으면 key가 None이다. 암호를 맞혀 보지 않는다."""

    def __init__(self, info, first):
        self.key, self.way, self.version = None, "rc4", info.get("V", 0)
        rank, size = info.get("R", 2), int(info.get("Length", 40) or 40)
        if info.get("Filter") != "Standard" or self.version not in (1, 2, 4, 5):
            return
        if self.version in (4, 5):
            kind = (info.get("CF") or {}).get(info.get("StmF", "Identity")) or {}
            self.way = {"V2": "rc4", "AESV2": "aes", "AESV3": "aes256", None: "none"}.get(kind.get("CFM"), "none")
            size = kind.get("Length", 16)  # 바이트로도 비트로도 적는다
            size = size * 8 if isinstance(size, int) and 5 <= size <= 16 else 128
        owner, user, allowed = info.get("O", b""), info.get("U", b""), info.get("P", 0)
        if self.version == 5:
            if self.hash5(rank, user[32:40]) == user[:32]:
                self.key = aes(self.hash5(rank, user[40:48]), bytes(16), info.get("UE", b"")[:32])
            return
        size = size // 8 if rank >= 3 else 5
        key = PAD + owner[:32] + struct.pack("<I", int(allowed) & 0xFFFFFFFF) + first
        if rank >= 4 and info.get("EncryptMetadata") is False:
            key += b"\xff" * 4
        key = hashlib.md5(key).digest()
        for _ in range(50 if rank >= 3 else 0):
            key = hashlib.md5(key[:size]).digest()
        key = key[:size]
        if rank >= 3:
            check = hashlib.md5(PAD + first).digest()
            for i in range(20):
                check = rc4(bytes(b ^ i for b in key), check)
            fits = check == user[:16]
        else:
            fits = rc4(key, PAD) == user[:32]
        self.key = key if fits else None

    @staticmethod
    def hash5(rank, salt):
        key = hashlib.sha256(salt).digest()
        n = 0
        while rank >= 6:
            block = aes(key[:16], key[16:32], key * 64, True)
            key = (hashlib.sha256, hashlib.sha384, hashlib.sha512)[sum(block[:16]) % 3](block).digest()
            n += 1
            if n >= 64 and block[-1] <= n - 32:
                break
        return key[:32]

    def open(self, data, number):
        if self.way == "none" or not data:
            return data
        key = self.key
        if self.way != "aes256":
            key = hashlib.md5(key + struct.pack("<I", number[0])[:3] + struct.pack("<I", number[1])[:2] + (b"sAlT" if self.way == "aes" else b"")).digest()[:min(len(key) + 5, 16)]
        if self.way == "rc4":
            return rc4(key, data)
        if len(data) < 32:
            return b""
        out = aes(key, data[:16], data[16:])
        return out[:-out[-1]] if out and out[-1] <= 16 else out


class Pdf:
    """개체를 번호로 찾는다. 차례표가 깨졌으면 파일을 처음부터 훑는다."""

    def __init__(self, data: bytes):
        at = data[:2000].find(b"%PDF-")
        if at < 0:
            raise ValueError("PDF 파일이 아닙니다.")
        self.data, self.spots, self.packs, self.trailer, self.kept, self.packed = data, {}, {}, {}, {}, {}
        self.left, self.lock, self.locked, self.rebuilt = MAX_TOTAL, None, False, False
        self.shift = at
        found = list(re.finditer(rb"startxref[ \t\r\n\0]{1,20}(\d{1,12})", data[-3000:]))
        ok = False
        if found:
            try:
                self.table(int(found[-1][1]))
                ok = isinstance(self.get(self.trailer.get("Root")), dict) and isinstance(self.get(self.get(self.trailer["Root"]).get("Pages")), dict)
            except (ValueError, KeyError, IndexError, struct.error, TypeError, AttributeError):
                ok = False
        if not ok:
            self.rebuild()
        info = self.get(self.trailer.get("Encrypt"))
        if isinstance(info, dict) and info:
            info = {k: self.get(v) for k, v in info.items()}
            if isinstance(info.get("CF"), dict):
                info["CF"] = {k: self.get(v) for k, v in info["CF"].items()}
            first = self.get(self.trailer.get("ID"))
            try:
                self.lock = Lock(info, first[0] if first and isinstance(first[0], bytes) else b"")
            except (ValueError, TypeError, IndexError, AttributeError):
                self.lock = None
            self.locked = not (self.lock and self.lock.key)
            self.lock = None if self.locked else self.lock
            self.secret = self.trailer.get("Encrypt")
            self.kept.clear()
            self.packed.clear()

    def table(self, spot):
        seen = set()
        while isinstance(spot, int) and spot not in seen and len(seen) < 500:
            seen.add(spot)
            at = spot + (self.shift if self.data[spot:spot + 4] != b"xref" and self.data[spot + self.shift:spot + self.shift + 4] == b"xref" else 0)
            at = WHITE.match(self.data, at).end()
            if self.data[at:at + 4] == b"xref":
                info = self.old_table(at + 4)
                if isinstance(info.get("XRefStm"), int):
                    self.new_table(info["XRefStm"])
            else:
                info = self.new_table(at)
            for key, value in info.items():
                self.trailer.setdefault(key, value)
            spot = info.get("Prev")
            spot = int(spot) if isinstance(spot, float) else spot

    def old_table(self, at):
        head = re.compile(rb"[ \t\r\n\0]*(\d{1,10})[ \t]+(\d{1,10})[ \t\r\n\0]*")
        row = re.compile(rb"(\d{1,10})[ \t]+(\d{1,5})[ \t]+([nf])[ \t\r\n\0]*")
        while m := head.match(self.data, at):
            first, count, at = int(m[1]), int(m[2]), m.end()
            for number in range(first, first + min(count, MAX_OBJECTS)):
                m = row.match(self.data, at)
                if not m:
                    break
                at = m.end()
                if m[3] == b"n" and int(m[1]):
                    self.spots.setdefault(number, int(m[1]))
                else:
                    self.spots.setdefault(number, None)
        reader = Reader(self.data, at)
        if reader.value() != "trailer":
            raise ValueError("차례표가 깨졌습니다.")
        info = reader.value()
        if not isinstance(info, dict):
            raise ValueError("차례표가 깨졌습니다.")
        return info

    def new_table(self, at):
        info = self.parse(at, None)
        if not isinstance(info, Stream) or info.get("Type") != "XRef":
            raise ValueError("차례표가 깨졌습니다.")
        wide, body = [int(w) for w in info["W"]], self.decode(info)
        index, size, at = info.get("Index") or [0, info.get("Size", 0)], sum(wide), 0
        if size <= 0 or size > 40:
            raise ValueError("차례표가 깨졌습니다.")
        for first, count in zip(index[::2], index[1::2]):
            for number in range(first, first + min(count, MAX_OBJECTS)):
                row = body[at:at + size]
                if len(row) < size:
                    break
                at += size
                a, b, c = (int.from_bytes(row[sum(wide[:i]):sum(wide[:i + 1])], "big") for i in range(3))
                a = a if wide[0] else 1
                if number not in self.spots:
                    self.spots[number] = b if a == 1 else (b, c) if a == 2 else None
        return dict(info)

    def rebuild(self):
        self.rebuilt, self.spots, self.kept, self.packed = True, {}, {}, {}
        old, self.trailer = self.trailer, {}
        for m in list(START.finditer(self.data))[:MAX_OBJECTS]:
            self.spots[int(m[1])] = m.start()
        for m in list(re.finditer(rb"\btrailer\b", self.data))[-50:]:
            info = Reader(self.data, m.end()).value()
            if isinstance(info, dict):
                self.trailer.update({k: v for k, v in info.items() if v is not None})
        packs = []
        for number in list(self.spots):
            one = self.parse(self.spots[number], None)
            if isinstance(one, Stream) and one.get("Type") == "XRef":
                self.trailer.update({k: v for k, v in one.items() if k in ("Root", "Info", "Encrypt", "ID")})
            elif isinstance(one, Stream) and one.get("Type") == "ObjStm":
                packs.append(number)
            elif isinstance(one, dict) and one.get("Type") == "Catalog" and "Pages" in one and not isinstance(self.trailer.get("Root"), Ref):
                self.trailer["Root"] = Ref((number, 0))
        for number in packs:
            for i, inner in enumerate(self.unpack(number)):
                self.spots.setdefault(inner, (number, i))
        root = self.get(self.trailer.get("Root"))
        if not isinstance(root, dict) or "Pages" not in root:
            for number in list(self.spots):
                one = self.get(Ref((number, 0)))
                if isinstance(one, dict) and one.get("Type") == "Catalog":
                    self.trailer["Root"] = Ref((number, 0))
        for key, value in old.items():
            self.trailer.setdefault(key, value)

    def parse(self, at, number):
        """at에 있는 `번호 세대 obj` 하나."""
        m = None
        for spot in (at, at + self.shift):
            spot = WHITE.match(self.data, max(0, spot)).end()
            m = START.match(self.data, spot)
            if m and (number is None or int(m[1]) == number):
                break
            m = None
        if not m:
            raise ValueError("개체가 그 자리에 없습니다.")
        here = (int(m[1]), int(m[2]))
        reader = Reader(self.data, m.end())
        value = reader.value()
        if isinstance(value, Word):
            return None
        if isinstance(value, dict):
            reader.skip()
            if self.data.startswith(b"stream", reader.at):
                start = reader.at + 6
                start += 2 if self.data[start:start + 2] == b"\r\n" else 1 if self.data[start:start + 1] in (b"\n", b"\r") else 0
                size = value.get("Length")
                if isinstance(size, Ref):
                    try:
                        size = self.get(size) if size[0] != here[0] else None
                    except RecursionError:
                        size = None
                if not isinstance(size, int) or size < 0 or not re.match(rb"[ \t\r\n\0]{0,4}endstream", self.data[start + size:start + size + 20]):
                    end = self.data.find(b"endstream", start)
                    end = end if end >= 0 else self.data.find(b"endobj", start)
                    size = (end if end >= 0 else len(self.data)) - start
                    if self.data[start + size - 2:start + size] == b"\r\n":
                        size -= 2
                    elif self.data[start + size - 1:start + size] in (b"\n", b"\r"):
                        size -= 1
                value = Stream(value)
                value.raw = self.data[start:start + size]
        return self.unlock(value, here) if self.lock and here != self.secret else value

    def unlock(self, value, here):
        if isinstance(value, bytes):
            return self.lock.open(value, here)
        if isinstance(value, list):
            return [self.unlock(v, here) for v in value]
        if isinstance(value, dict):
            out = {k: self.unlock(v, here) for k, v in value.items()}
            if isinstance(value, Stream):
                new = Stream(out)
                plain = value.get("Type") == "XRef"
                new.raw = value.raw if plain else self.lock.open(value.raw, here)
                return new
            return out
        return value

    def unpack(self, number):
        """개체를 모아 압축한 묶음을 푼다. {번호: 값}을 적힌 차례로."""
        if number in self.packed:
            return self.packed[number]
        self.packed[number] = {}
        one = self.get(Ref((number, 0)))
        if isinstance(one, Stream):
            body, first = self.decode(one), one.get("First", 0)
            first = self.get(first)
            if isinstance(first, int):
                heads = [int(x) for x in re.findall(rb"\d{1,10}", body[:first])]
                for inner, spot in list(zip(heads[::2], heads[1::2]))[:MAX_OBJECTS]:
                    value = Reader(body, first + spot).value()
                    self.packed[number][inner] = None if isinstance(value, Word) else value
        return self.packed[number]

    def get(self, value):
        """가리키는 번호면 그 개체, 아니면 그대로."""
        for _ in range(20):
            if not isinstance(value, Ref):
                return value
            number = value[0]
            if number not in self.kept:
                self.kept[number] = None
                spot = self.spots.get(number)
                if isinstance(spot, tuple):
                    self.kept[number] = self.unpack(spot[0]).get(number)
                elif spot is not None:
                    try:
                        self.kept[number] = self.parse(spot, number)
                    except ValueError:
                        if not self.rebuilt and self.trailer.get("Root"):
                            hits = [m for m in re.finditer(rb"(?<![0-9])%d[ \t\r\n]+\d{1,5}[ \t\r\n]+obj\b" % number, self.data)]
                            self.kept[number] = self.parse(hits[-1].start(), number) if hits else None
            value = self.kept[number]
        return None

    def decode(self, one: Stream) -> bytes:
        """압축을 푼 자료. 그림의 압축(JPG 등)은 빈 글로 준다."""
        ways, notes = self.get(one.get("Filter", one.get("F"))), self.get(one.get("DecodeParms", one.get("DP")))
        ways = ways if isinstance(ways, list) else [ways] if isinstance(ways, Name) else []
        notes = notes if isinstance(notes, list) else [notes]
        data = one.raw
        for i, way in enumerate(ways[:8]):
            way, note = self.get(way), self.get(notes[i]) if i < len(notes) else None
            note = {k: self.get(v) for k, v in note.items()} if isinstance(note, dict) else {}
            if way in ("FlateDecode", "Fl"):
                data = inflate(data, max(0, min(MAX_STREAM, self.left)) + 1)
            elif way in ("LZWDecode", "LZW"):
                data = lzw(data[:MAX_STREAM], 0 if note.get("EarlyChange") == 0 else 1)
            elif way in ("ASCIIHexDecode", "AHx"):
                word = re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">")[0])
                data = bytes.fromhex((word + b"0" * (len(word) % 2)).decode())
            elif way in ("ASCII85Decode", "A85"):
                data = ascii85(data)
            elif way in ("RunLengthDecode", "RL"):
                data = run_length(data)
            elif way != "Crypt":
                return b""
            kind = note.get("Predictor", 1)
            if isinstance(kind, int) and kind > 1:
                sizes = [note.get(k, d) for k, d in (("Colors", 1), ("BitsPerComponent", 8), ("Columns", 1))]
                if all(isinstance(s, int) and 0 < s < 100_000 for s in sizes):
                    data = predict(data, kind, *sizes)
            self.left -= len(data)
        return data

    def pages(self, limit=2000):
        """[(쪽의 사전, 물려받은 것을 채운 사전)]"""
        out, seen = [], set()
        root = self.get(self.trailer.get("Root"))
        todo = [(root.get("Pages"), {})] if isinstance(root, dict) else []
        while todo and len(out) < limit:
            ref, held = todo.pop()
            key = ref if isinstance(ref, Ref) else id(ref)
            one = self.get(ref)
            if key in seen or not isinstance(one, dict):
                continue
            seen.add(key)
            held = {**held, **{k: one[k] for k in ("Resources", "MediaBox", "CropBox", "Rotate") if k in one}}
            kids = self.get(one.get("Kids"))
            if isinstance(kids, list) and one.get("Type") != "Page":
                todo += [(k, held) for k in reversed(kids)]
            else:
                out.append({**one, **held})
        return out


def words(value) -> str:
    """PDF의 글(제목, 주소)을 읽는다."""
    if isinstance(value, Name):
        return str(value)
    if not isinstance(value, bytes):
        return ""
    if value[:2] in (b"\xfe\xff", b"\xff\xfe"):
        return value.decode("utf-16", "replace")
    if value[:3] == b"\xef\xbb\xbf":
        return value[3:].decode("utf-8", "replace")
    try:
        return value.decode("ascii")
    except UnicodeDecodeError:
        pass
    for page in ("utf-8", "cp949", "cp1252"):
        try:
            return value.decode(page)
        except UnicodeDecodeError:
            continue
    return value.decode("latin-1")
