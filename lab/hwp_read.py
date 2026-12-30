"""한글 문서(.hwpx와 .hwp 5판)를 읽는다. 여는 프로그램을 쓰지 않고, 스크립트도 실행하지 않는다."""

import io
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from xml.etree import ElementTree

from lab.office_read import attr, child, tag
from lab.ole_read import MAGIC, Ole

MAX_PART, MAX_ALL, MAX_PARTS, MAX_DEEP = 40_000_000, 150_000_000, 5000, 400
WIDE = set(range(1, 9)) | {9} | set(range(11, 24)) - {13}  # 글자 여덟 칸을 차지하는 제어 문자
PARA_TEXT, RANGE, CTRL, MEMO, CHANGE, AUTHOR, PICTURE, BIN = 67, 70, 71, 93, 96, 97, 85, 18
FLAGS = {1: "비밀번호", 2: "배포용 문서", 4: "DRM", 8: "인증서 암호화", 10: "인증서 DRM"}
SUMMARY = {2: "제목", 3: "주제", 4: "만든 사람", 5: "핵심 낱말", 6: "설명", 8: "마지막에 고친 사람", 9: "프로그램", 20: "날짜"}


@dataclass
class Paper:
    kind: str = ""
    text: str = ""
    preview: str = ""
    memos: list = field(default_factory=list)  # (쓴 사람, 때, 글)
    deleted: list = field(default_factory=list)  # (지운 사람, 때, 글)
    inserted: int = 0
    comments: list = field(default_factory=list)  # 숨은 설명
    links: list = field(default_factory=list)  # (보이는 글, 가는 곳)
    script: str = ""
    objects: list = field(default_factory=list)  # (이름, 내용)
    crops: list = field(default_factory=list)  # (그림 이름, 보이는 넓이 %)
    outside: list = field(default_factory=list)  # 바깥에서 가져오는 그림의 위치
    info: list = field(default_factory=list)
    folder: str = ""  # 저장한 컴퓨터의 폴더
    history: int = 0
    locked: list = field(default_factory=list)
    skipped: list = field(default_factory=list)


def is_hwpx(data):
    return data[:4] == b"PK\x03\x04" and (b"application/hwp+zip" in data[:200] or b"Contents/section0.xml" in data)


def is_hwp(data):
    return data.startswith(MAGIC) and b"HWP Document File" in data


def read_paper(data: bytes) -> Paper:
    if is_hwpx(data):
        return Hwpx(data).paper
    if is_hwp(data):
        return Hwp(data).paper
    if data[:17] == b"HWP Document File":
        raise ValueError("한글 97까지 쓰던 옛 형식(3판)이라 읽지 못합니다. 한글에서 새 형식으로 저장한 뒤에 넣어 주세요.")
    raise ValueError("한글 문서(.hwpx, .hwp)가 아닙니다.")


class Hwpx:
    def __init__(self, data):
        self.paper, self.left = Paper("한글 문서(hwpx)"), MAX_ALL
        try:
            self.box = zipfile.ZipFile(io.BytesIO(data))
            self.parts = {e.filename: e for e in self.box.infolist()[:MAX_PARTS] if not e.is_dir()}
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, EOFError, RuntimeError):
            raise ValueError("문서의 압축이 깨져 있어 읽지 못했습니다.") from None
        p = self.paper
        if b"encryption-data" in self.read("META-INF/manifest.xml"):
            p.locked.append("비밀번호")
        self.changes, self.authors = {}, {}
        head = self.tree("Contents/header.xml")
        if head is not None:
            self.read_head(head)
        self.read_list()
        self.read_script()
        p.preview = self.text("Preview/PrvText.txt")
        p.history = sum(1 for n in self.parts if n.startswith("DocHistory/versionlog"))
        out = []
        for name in sorted((n for n in self.parts if re.fullmatch(r"Contents/section\d+\.xml", n)), key=lambda n: int(re.search(r"\d+", n)[0])):
            root = self.tree(name)
            if root is not None:
                self.walk(root, out)
        p.text = "".join(out)
        p.objects = [(n.rsplit("/", 1)[-1], self.read(n)) for n in self.parts if n.startswith("BinData/") and not re.search(r"(?i)\.(?:png|jpe?g|gif|bmp|wmf|emf|tiff?|svg)\Z", n)]

    def read(self, name):
        entry = self.parts.get(name)
        if entry is None:
            return b""
        size = min(MAX_PART, self.left)
        try:
            with self.box.open(entry) as part:
                data = part.read(size + 1)
        except (zipfile.BadZipFile, zlib.error, OSError, ValueError, NotImplementedError, RuntimeError, EOFError):
            data = b"\0" * (size + 1)
        if len(data) > size:
            self.paper.skipped.append(name)
            return b""
        self.left -= len(data)
        return data

    def text(self, name):
        data = self.read(name)
        return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-16-le" if data[1:2] == b"\0" else "utf-8-sig", "replace")

    def tree(self, name):
        data = self.read(name)
        head = data[:4000].replace(b"\0", b"")
        if not data or b"<!DOCTYPE" in head or b"<!ENTITY" in head:
            return None
        try:
            return ElementTree.fromstring(data)
        except (ElementTree.ParseError, ValueError, LookupError, RecursionError):
            self.paper.skipped.append(name)
            return None

    def read_head(self, head):
        for node in head.iter():
            name = tag(node)
            if name == "trackChange":
                self.changes[attr(node, "id")] = (attr(node, "type"), attr(node, "date")[:16].replace("T", " "), attr(node, "authorID"))
            elif name == "trackChangeAuthor":  # id가 0부터인 파일과 1부터인 파일이 있어 차례로 센다
                self.authors[str(len(self.authors) + 1)] = attr(node, "name")
            elif name == "linkinfo":
                self.paper.folder = attr(node, "path")

    def read_list(self):
        root, names = self.tree("Contents/content.hpf"), {"creator": "만든 사람", "lastsaveby": "마지막에 고친 사람", "subject": "주제", "description": "설명", "keyword": "핵심 낱말", "date": "날짜"}
        version = self.tree("version.xml")
        if root is None:
            return
        for node in root.iter():
            name, value = tag(node), (node.text or "").strip()
            if name == "title" and value:
                self.paper.info.append(("제목", value))
            elif name == "meta" and value and attr(node, "name") in names:
                self.paper.info.append((names[attr(node, "name")], value))
            elif name == "item" and attr(node, "isEmbeded") == "0" and attr(node, "href") not in self.parts and re.search(r"[\\/]", attr(node, "href")) and not attr(node, "href").startswith("BinData/"):
                self.paper.outside.append(attr(node, "href"))
        if version is not None and attr(version, "application"):
            self.paper.info.append(("프로그램", f"{attr(version, 'application')} {attr(version, 'appVersion')}"))

    def read_script(self):
        self.paper.script = "\n".join(self.text(n) for n in self.parts if n.startswith("Scripts/"))

    def walk(self, root, out):
        """글의 차례대로 지나간다. 메모와 숨은 설명 안의 글은 본문에 넣지 않는다."""
        p, cut, links = self.paper, {}, []  # cut: 지우는 중인 번호 → 모은 글
        todo = [(root, out, 0)]  # (칸, 담을 곳, 깊이)
        while todo:
            node, into, deep = todo.pop()
            if callable(node):
                node()
                continue
            if isinstance(node, str):
                if cut:
                    cut[next(reversed(cut))].append(node)
                else:
                    into.append(node)
                    for link in links:
                        link[0].append(node)
                continue
            if deep > MAX_DEEP:
                raise ValueError("문서의 칸이 너무 깊게 겹쳐 있어 읽지 않았습니다.")
            name = tag(node)
            after = [(node.tail, into, deep)] if node.tail and node.tail.strip("\r\n") else []
            if name == "p":
                after = [("\n", into, deep)]
            elif name in ("lineBreak", "tab", "nbSpace", "fwSpace"):
                into.append("\n" if name == "lineBreak" else " ")
            elif name == "deleteBegin":
                cut[attr(node, "TcId")] = []
            elif name == "deleteEnd":
                if (words := cut.pop(attr(node, "TcId"), None)) is not None and "".join(words).strip():
                    p.deleted.append((*self.who(attr(node, "TcId")), "".join(words)))
            elif name == "insertBegin":
                p.inserted += 1
            elif name == "hiddenComment":
                into = []
                after.append((lambda got=into: p.comments.append("".join(got).strip()), None, 0))
            elif name == "fieldBegin":
                value = {attr(x, "name"): x.text or "" for x in node.iter() if tag(x) in ("stringParam", "integerParam")}
                if attr(node, "type") == "MEMO":
                    into = []
                    after.append((lambda got=into, v=value: p.memos.append((v.get("Author", ""), v.get("CreateDateTime", "")[:16].replace("T", " "), "".join(got).strip())), None, 0))
                elif attr(node, "type") == "HYPERLINK":
                    links.append(([], link_target(value.get("Command", "")) or value.get("Path", ""), attr(node, "id")))
                node = [c for c in node if tag(c) != "parameters"]
            elif name == "fieldEnd":
                for link in [x for x in links if x[2] == attr(node, "beginIDRef")]:
                    links.remove(link)
                    p.links.append(("".join(link[0]).strip(), link[1]))
            elif name == "pic":
                self.read_crop(node)
            elif name in ("shapeComment", "script", "parameters"):
                node = ()
            own = [(node.text, into, deep)] if name in ("t", "markpenBegin") and getattr(node, "text", None) else []
            todo += reversed(own + [(c, into, deep + 1) for c in node] + after)
        p.links += [("".join(x[0]).strip(), x[1]) for x in links]
        p.deleted += [(*self.who(k), "".join(v)) for k, v in cut.items() if "".join(v).strip()]

    def who(self, number):
        _kind, when, author = self.changes.get(number, ("", "", ""))
        return self.authors.get(author, ""), when

    def read_crop(self, node):
        clip, size, image = child(node, "imgClip"), child(node, "imgDim"), child(node, "img")
        if clip is None or size is None:
            return
        try:
            l, r, t, b = (int(attr(clip, n, "0")) for n in ("left", "right", "top", "bottom"))
            w, h = int(attr(size, "dimwidth", "0")), int(attr(size, "dimheight", "0"))
        except ValueError:
            return
        if w > 0 and h > 0 and 0 <= l < r and 0 <= t < b:
            shown = min(r, w) - l, min(b, h) - t
            if shown[0] > 0 and shown[1] > 0 and shown[0] * shown[1] < w * h * 0.95:
                self.paper.crops.append((attr(image, "binaryItemIDRef") if image is not None else "", round(shown[0] * shown[1] * 100 / (w * h))))


def link_target(command):
    """`http\\://a.example;1;0;0;`에서 주소."""
    command, end = command[:4000], 0
    while end < len(command) and command[end] != ";":
        end += 2 if command[end] == "\\" else 1
    return re.sub(r"\\([:;?\\])", r"\1", command[:end]).partition("|")[0].strip()


def records(data):
    """(종류, 깊이, 내용)"""
    at = 0
    while at + 4 <= len(data):
        head = struct.unpack_from("<I", data, at)[0]
        at, size = at + 4, head >> 20
        if size == 0xFFF:
            if at + 4 > len(data):
                return
            size, at = struct.unpack_from("<I", data, at)[0], at + 4
        yield head & 1023, head >> 10 & 1023, data[at:at + size]
        at += size


def wide(data):
    return data.decode("utf-16-le", "replace")


def split_text(data):
    """[(자리, 글자)]. 자리는 바뀐 곳(RANGE)이 쓰는 번호와 같다."""
    at, out, units = 0, [], struct.unpack(f"<{len(data) // 2}H", data[:len(data) // 2 * 2])
    while at < len(units):
        c = units[at]
        if c >= 32:
            pair = 0xD800 <= c < 0xDC00 and at + 1 < len(units)
            out.append((at, struct.pack("<2H", c, units[at + 1]).decode("utf-16-le", "replace") if pair else chr(c)))
            at += 2 if pair else 1
        else:
            out.append((at, {9: " ", 10: "\n", 13: "\n", 24: "-", 30: " ", 31: " "}.get(c, "")))
            at += 8 if c in WIDE else 1
    return out


class Hwp:
    def __init__(self, data):
        self.ole, self.left = Ole(data), MAX_ALL
        self.paper = p = Paper("한글 문서(hwp)")
        head = self.ole.read(("FileHeader",)) if ("FileHeader",) in self.ole.entries else b""
        if len(head) < 40:
            raise ValueError("한글 문서의 머리말이 깨져 있어 읽지 못했습니다.")
        flags = struct.unpack_from("<I", head, 36)[0]
        self.packed = bool(flags & 1)
        p.locked = [name for bit, name in FLAGS.items() if flags >> bit & 1]
        self.read_summary()
        preview = self.raw(("PrvText",))
        p.preview = wide(preview).rstrip("\0")
        folder = self.raw(("DocOptions", "_LinkDoc"))
        p.folder = wide(folder[:520]).split("\0")[0] if folder[:2] != b"\0\0" else windows_path(wide(folder[2:520]))
        p.history = sum(1 for e in self.ole.entries if e[0] == "DocHistory" and "VersionLog" in e[-1])
        if set(p.locked) & {"비밀번호", "DRM", "인증서 암호화", "인증서 DRM"}:
            return
        self.changes, self.authors, bins = [], [], []
        for kind, _deep, x in records(self.open(("DocInfo",))):
            if kind == CHANGE and len(x) >= 18:
                self.changes.append(struct.unpack_from("<I6HI", x, 0) if len(x) >= 20 else (0,) * 8)
            elif kind == AUTHOR and len(x) >= 4:
                self.authors.append(wide(x[4:4 + 2 * min(struct.unpack_from("<I", x)[0], 200)]))
            elif kind == BIN and len(x) >= 4:
                bins.append(x)
        for x in bins:
            if x[0] & 15 == 0:  # 파일 안에 담지 않고 이은 그림
                size = struct.unpack_from("<H", x, 2)[0]
                if re.search(r"[\\/]", spot := wide(x[4:4 + 2 * size])):
                    p.outside.append(spot)
        self.read_script()
        out = []
        for path in sorted((e for e in self.ole.entries if e[0] == "BodyText" and re.fullmatch(r"Section\d+", e[-1])), key=lambda e: int(e[-1][7:])):
            self.walk(self.open(path), out)
        p.text = "".join(out)
        p.objects = [(e[-1], self.unpack(self.raw(e))) for e in self.ole.entries if e[0] == "BinData" and not re.search(r"(?i)\.(?:png|jpe?g|gif|bmp|wmf|emf|tiff?|svg)\Z", e[-1])]

    def raw(self, path):
        if path not in self.ole.entries:
            return b""
        return self.ole.read(path)

    def unpack(self, data):
        """묶음 안의 자료는 대부분 줄여(deflate) 두지만, 그대로 둔 것도 있다."""
        if not self.packed:
            return data
        try:
            out = zlib.decompressobj(-15).decompress(data, min(MAX_PART, self.left) + 1)
        except zlib.error:
            return data
        self.left -= len(out)
        return out

    def open(self, path):
        data = self.raw(path)
        if not self.packed or not data:
            return data
        worker = zlib.decompressobj(-15)
        try:
            out = worker.decompress(data, min(MAX_PART, max(self.left, 1)))
        except zlib.error:
            self.paper.skipped.append("/".join(path))
            return b""
        if worker.unconsumed_tail:
            self.paper.skipped.append("/".join(path) + "의 뒷부분")
        self.left -= len(out)
        return out

    def read_script(self):
        data = self.unpack(self.raw(("Scripts", "DefaultJScript")))
        at, found = 0, []
        for _ in range(2):  # 앞머리와 본문. 저마다 글자 수가 앞에 있다
            if at + 4 > len(data):
                break
            size = struct.unpack_from("<I", data, at)[0]
            if size > len(data) // 2:
                break
            found.append(wide(data[at + 4:at + 4 + 2 * size]))
            at += 4 + 2 * size
        self.paper.script = "\n".join(found)

    def read_summary(self):
        data = next((self.raw(e) for e in self.ole.entries if e[-1].endswith("HwpSummaryInformation")), b"")
        if len(data) < 56:
            return
        start = struct.unpack_from("<I", data, 44)[0]
        if start + 8 > len(data):
            return
        for i in range(min(struct.unpack_from("<I", data, start + 4)[0], 60)):
            if start + 16 + 8 * i > len(data):
                return
            number, off = struct.unpack_from("<II", data, start + 8 + 8 * i)
            at = start + off
            if number in SUMMARY and at + 8 <= len(data) and struct.unpack_from("<I", data, at)[0] == 31:
                size = min(struct.unpack_from("<I", data, at + 4)[0], 2000)
                if value := wide(data[at + 8:at + 8 + 2 * size]).split("\0")[0].strip():
                    self.paper.info.append((SUMMARY[number], value))

    def walk(self, data, out):
        p, names, links = self.paper, {}, []
        hidden = memo = None  # (깊이, 모은 글)
        rows = []
        for kind, deep, x in records(data):
            if hidden and deep <= hidden[0]:
                p.comments.append("".join(hidden[1]).strip())
                hidden = None
            if kind == MEMO:
                if memo:
                    p.memos.append((*names.get(memo[0], ("", "")), "".join(memo[1]).strip()))
                memo = (struct.unpack_from("<I", x)[0] if len(x) >= 4 else 0, [])
            elif kind == CTRL and len(x) >= 4:
                name = x[:4][::-1]
                if name == b"tcmt" and not hidden:
                    hidden = (deep, [])
                elif name[:1] == b"%" and len(x) >= 11:
                    size = struct.unpack_from("<H", x, 9)[0]
                    command = wide(x[11:11 + 2 * size])
                    if command.startswith("MEMO/"):
                        bits = command.split("/")
                        if len(bits) > 5 and bits[2].isdigit():
                            names[int(bits[2])] = bits[5], ""
                    elif name == b"%hlk":
                        links.append(link_target(command))
            elif kind == PARA_TEXT:
                rows = split_text(x)
                into = hidden[1] if hidden else memo[1] if memo else out
                into += [c for _at, c in rows]
            elif kind == RANGE and rows:
                self.read_range(x, rows)
        if hidden:
            p.comments.append("".join(hidden[1]).strip())
        if memo:
            p.memos.append((*names.get(memo[0], ("", "")), "".join(memo[1]).strip()))
        p.links += [("", x) for x in links]

    def read_range(self, x, rows):
        """바뀐 곳의 표시. 지운 글은 화면에 안 보일 뿐 본문에 그대로 있다."""
        for at in range(0, len(x) - 11, 12):
            begin, end, mark = struct.unpack_from("<III", x, at)
            number = (mark & 0xFFFFFF) - 1
            if mark >> 24 != 0x10 or not 0 <= number < len(self.changes):
                continue
            kind, y, mo, d, h, mi, _s, author = self.changes[number]
            if kind == 16:
                self.paper.inserted += 1
            elif kind == 17 and (words := "".join(c for i, c in rows if begin <= i < end)).strip():
                who = self.authors[author - 1] if 0 < author <= len(self.authors) else ""
                self.paper.deleted.append((who, f"{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}", words))


def windows_path(text):
    """앞의 드라이브 글자가 빠진 채로 남은 `:\\Users\\…`"""
    text = text.split("\0")[0]
    return text if re.match(r":\\[^\r\n]{3,}", text) and text.isprintable() else ""
