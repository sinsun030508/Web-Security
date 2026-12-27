"""워드, 엑셀, 파워포인트(.docx, .xlsx, .pptx) 파일의 안쪽을 읽는다. 여는 프로그램도, 바깥 연결도 쓰지 않는다."""

import io
import posixpath
import re
import zipfile
import zlib
from urllib.parse import unquote
from xml.etree import ElementTree

MAX_PART, MAX_ALL, MAX_PARTS = 40_000_000, 150_000_000, 5000
KINDS = (("wordprocessingml", "워드 문서"), ("spreadsheetml", "엑셀 문서"), ("ms-excel", "엑셀 문서"), ("presentationml", "파워포인트 문서"), ("ms-powerpoint", "파워포인트 문서"), ("ms-word", "워드 문서"))


def tag(node):
    """이름 공간을 뗀 이름."""
    return node.tag.rsplit("}", 1)[-1] if isinstance(node.tag, str) else ""


def attr(node, name, other=""):
    """이름 공간이 무엇이든 그 이름의 속성."""
    if name in node.attrib:
        return node.attrib[name]
    return next((v for k, v in node.attrib.items() if k.endswith("}" + name)), other)


def child(node, name):
    return next((c for c in node if tag(c) == name), None) if node is not None else None


def kids(node, name):
    """그 이름의 칸 안에 든 것들. 없으면 빈 목록."""
    found = child(node, name)
    return list(found) if found is not None else []


def off(value):
    return value.lower() in ("0", "false", "off", "none")


class Package:
    """parts: {경로: 압축 안의 칸}, types: {경로: 종류}"""

    def __init__(self, data: bytes):
        try:
            self.box = zipfile.ZipFile(io.BytesIO(data))
            entries = self.box.infolist()[:MAX_PARTS]
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, EOFError, RuntimeError):
            raise ValueError("문서의 압축이 깨져 있어 읽지 못했습니다.") from None
        self.parts, self.left, self.skipped, self.trees = {"/" + e.filename.replace("\\", "/").lstrip("/"): e for e in entries if not e.is_dir()}, MAX_ALL, [], {}
        self.low = {p.lower(): p for p in self.parts}
        self.types, shapes = {}, {}
        root = self.tree("/[Content_Types].xml")
        if root is None:
            raise ValueError("워드, 엑셀, 파워포인트 파일이 아닙니다. 옛 형식(.doc, .xls, .ppt)이면 새 형식으로 저장한 뒤에 넣어 주세요.")
        for one in root:
            if tag(one) == "Default":
                shapes[one.get("Extension", "").lower()] = one.get("ContentType", "")
            elif tag(one) == "Override":
                self.types[self.low.get(unquote(one.get("PartName", "")).lower(), "")] = one.get("ContentType", "")
        for path in self.parts:
            self.types.setdefault(path, shapes.get(path.rsplit(".", 1)[-1].lower(), ""))
        self.main = next((t for t in self.links("/").values() if t[0] == "officeDocument"), ("", "", False))[1]
        self.kind = next((title for mark, title in KINDS if mark in self.types.get(self.main, "")), "")
        if not self.kind:
            raise ValueError("워드, 엑셀, 파워포인트 파일로 보이지 않습니다.")

    def read(self, path) -> bytes:
        entry = self.parts.get(self.low.get(path.lower(), ""))
        if entry is None:
            return b""
        size = min(MAX_PART, self.left)
        try:
            with self.box.open(entry) as part:
                data = part.read(size + 1)
        except (zipfile.BadZipFile, zlib.error, OSError, ValueError, NotImplementedError, RuntimeError, EOFError):
            self.skipped.append(path)
            return b""
        self.left -= len(data)
        if len(data) > size:
            self.skipped.append(path)
            return b""
        return data

    def tree(self, path):
        """XML을 읽는다. 바깥 개체를 적을 수 있는 DOCTYPE이 있으면 읽지 않는다."""
        path = self.low.get(path.lower(), path)
        if path not in self.trees:
            data = self.read(path)
            self.trees[path] = None
            head = data[:4000].replace(b"\0", b"")
            if data and b"<!DOCTYPE" not in head and b"<!ENTITY" not in head:
                try:
                    self.trees[path] = ElementTree.fromstring(data)
                except (ElementTree.ParseError, ValueError, LookupError, RecursionError):
                    self.skipped.append(path)
            elif data:
                self.skipped.append(path)
        return self.trees[path]

    def links(self, path):
        """그 부분이 가리키는 것들. {번호: (종류, 경로나 주소, 바깥인지)}"""
        folder, name = posixpath.split(path)
        root, out = self.tree(posixpath.join(folder, "_rels", name + ".rels")), {}
        for one in root if root is not None else ():
            kind, target = one.get("Type", "").rsplit("/", 1)[-1], one.get("Target", "")
            if one.get("TargetMode") == "External":
                out[one.get("Id", "")] = (kind, target, True)
            else:
                spot = posixpath.normpath(posixpath.join(folder or "/", unquote(target)))
                out[one.get("Id", "")] = (kind, self.low.get(re.sub("^/+", "/", spot).lower(), spot), False)
        return out

    def of(self, *marks):
        """종류의 이름에 그 말이 들어간 부분들, 이름 차례로."""
        return sorted((p for p, kind in self.types.items() if p and any(m in kind for m in marks)), key=lambda p: [int(w) if w.isdigit() else w for w in re.split(r"(\d+)", p)])


def text_of(node, names=("t",)):
    """문단 사이에 빈칸을 넣은 글."""
    out = []
    for one in node.iter():
        name = tag(one)
        if name in names:
            out.append(one.text or "")
        elif name in ("p", "br", "tab", "cr", "tr"):
            out.append(" ")
    return re.sub(r"\s+", " ", "".join(out)).strip()


def column(word):
    """`AB12`의 열 번호."""
    number = 0
    for c in re.match(r"[A-Za-z]{0,3}", word)[0].upper():
        number = number * 26 + ord(c) - 64
    return number


class Sheet:
    """엑셀 시트 하나. hidden은 숨긴 줄이나 열에 있는 값, blank는 보이지 않는 표시 형식의 값."""

    def __init__(self, book, path, name, state):
        self.name, self.state, self.count, self.sample = name, state, 0, []
        self.hidden, self.rows, self.cols, self.blank, self.locked = [], 0, 0, [], False
        root = book.package.tree(path)
        if root is None:
            return
        shut = []
        for one in root:
            if tag(one) == "cols":
                shut = [(int(attr(c, "min", "0") or 0), int(attr(c, "max", "0") or 0)) for c in one if not off(attr(c, "hidden", "0"))]
            elif tag(one) == "sheetProtection":
                self.locked = not off(attr(one, "sheet", "0"))
        seen, rows = set(), child(root, "sheetData")
        for row in rows if rows is not None else ():
            closed = not off(attr(row, "hidden", "0"))
            at, filled = 0, False
            for cell in row:
                where = attr(cell, "r")
                at = column(where) if where else at + 1
                value = book.value(cell)
                if value == "":
                    continue
                self.count, filled = self.count + 1, True
                if len(self.sample) < 6:
                    self.sample.append(value)
                side = any(a <= at <= b for a, b in shut)
                if side:
                    seen.add(at)
                if (closed or side) and len(self.hidden) < 2000:
                    self.hidden.append(value)
                if attr(cell, "s") in book.silent and len(self.blank) < 200:
                    self.blank.append((where, value))
            self.rows += closed and filled
        self.cols = len(seen)


class Book:
    def __init__(self, package: Package):
        self.package, self.shared, self.silent, self.sheets = package, [], set(), []
        for path in package.of("sharedStrings+xml"):
            root = package.tree(path)
            for one in root if root is not None else ():
                self.shared.append("".join(t.text or "" for part in one for t in ([part] if tag(part) == "t" else part if tag(part) == "r" else ()) if tag(t) == "t"))
        for path in package.of("spreadsheetml.styles+xml"):
            root = package.tree(path)
            if root is not None:
                quiet = {attr(f, "numFmtId") for f in kids(root, "numFmts") if re.fullmatch(r";;;[; ]*", attr(f, "formatCode"))}
                self.silent = {str(i) for i, x in enumerate(kids(root, "cellXfs")) if attr(x, "numFmtId") in quiet}
        links, root = package.links(package.main), package.tree(package.main)
        for one in kids(root, "sheets"):
            path = links.get(next((v for k, v in one.attrib.items() if k.endswith("}id")), ""), ("", "", False))
            state = attr(one, "state") or "visible"
            self.sheets.append(Sheet(self, path[1] if path[0].lower() in ("worksheet", "xlmacrosheet", "xlintlmacrosheet") else "", attr(one, "name"), state))

    def value(self, cell):
        kind, v = attr(cell, "t"), child(cell, "v")
        if kind == "inlineStr":
            return text_of(cell)
        text = v.text or "" if v is not None else ""
        if kind == "s" and text.strip().isdigit():
            text = self.shared[int(text)] if int(text) < len(self.shared) else ""
        return text.strip()
