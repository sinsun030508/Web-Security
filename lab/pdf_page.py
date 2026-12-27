"""PDF 한 쪽에서 글자의 자리와 그 위를 덮은 네모를 셈한다. 그림으로 그리지는 않는다."""

import re
import unicodedata
from dataclasses import dataclass

from lab.pdf_read import Name, Pdf, Reader, Stream, Word

MAX_STEPS, MAX_GLYPHS = 300_000, 60_000
NAMES = {"space": " ", "period": ".", "comma": ",", "colon": ":", "semicolon": ";", "hyphen": "-", "minus": "-", "endash": "–", "emdash": "—", "parenleft": "(", "parenright": ")", "slash": "/", "at": "@", "underscore": "_", "quotesingle": "'",
         "quoteright": "’", "quoteleft": "‘", "quotedblleft": "“", "quotedblright": "”", "quotedbl": '"', "ampersand": "&", "percent": "%", "plus": "+", "equal": "=", "exclam": "!", "question": "?", "numbersign": "#", "dollar": "$", "asterisk": "*",
         "bracketleft": "[", "bracketright": "]", "braceleft": "{", "braceright": "}", "less": "<", "greater": ">", "bar": "|", "backslash": "\\", "bullet": "•", "fi": "fi", "fl": "fl", "ff": "ff", "ffi": "ffi", "ffl": "ffl", "nbspace": " ",
         **{n: str(i) for i, n in enumerate("zero one two three four five six seven eight nine".split())}}
PAGES = {"KSCms-UHC": "cp949", "KSC-EUC": "cp949", "KSCpc-EUC": "cp949", "KSCms-UHC-HW": "cp949", "90ms-RKSJ": "cp932", "90msp-RKSJ": "cp932", "EUC": "euc_jp", "GBK-EUC": "gbk", "GBKp-EUC": "gbk", "GB-EUC": "gbk", "GBK2K": "gb18030", "ETen-B5": "big5", "B5pc": "big5"}

# 어느 PDF 프로그램에나 있어 너비를 적지 않는 글꼴. 빈칸(32)부터 물결표(126)까지의 너비다.
WIDTHS = {name: dict(enumerate(map(int, row.split()), 32)) for name, row in {
    "sans": "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584",
    "sans bold": "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584",
    "serif": "250 333 408 500 500 833 778 180 333 333 500 564 250 333 250 278 500 500 500 500 500 500 500 500 500 500 278 278 564 564 564 444 921 722 667 667 722 611 556 722 722 333 389 722 611 889 722 722 556 722 667 556 611 722 722 944 722 722 611 333 278 333 469 500 333 444 500 444 500 444 333 500 500 278 278 500 278 778 500 500 500 500 333 389 278 500 500 722 500 500 444 480 200 480 541",
    "serif bold": "250 333 555 500 500 1000 833 278 333 333 500 570 250 333 250 278 500 500 500 500 500 500 500 500 500 500 333 333 570 570 570 500 930 722 667 722 722 667 611 778 778 389 500 778 667 944 722 778 611 778 722 556 667 722 722 1000 722 722 667 333 278 333 581 500 333 500 556 444 556 444 333 500 556 278 333 556 278 833 556 500 556 556 444 389 333 556 500 722 500 500 444 394 220 394 520",
}.items()}


@dataclass
class Glyph:
    text: str
    box: tuple  # x0, y0, x1, y1
    order: int
    color: tuple | None
    size: float
    mode: int
    clear: bool = False  # 투명하게 그림


@dataclass
class Patch:
    box: tuple
    order: int
    color: tuple | None


class Font:
    def __init__(self, pdf: Pdf, info: dict):
        self.map, self.wide, self.page, self.widths, self.missing = {}, info.get("Subtype") == "Type0", None, {}, 500
        self.scale = 0.001
        get = pdf.get
        if isinstance(told := get(info.get("ToUnicode")), Stream):
            self.read_map(pdf.decode(told))
        encoding = get(info.get("Encoding"))
        if self.wide:
            below = get((get(info.get("DescendantFonts")) or [None])[0])
            below = below if isinstance(below, dict) else {}
            self.missing = number(get(below.get("DW")), 1000)
            row, at = get(below.get("W")) or [], 0
            while at + 1 < len(row):
                first, second = get(row[at]), get(row[at + 1])
                if isinstance(second, list):
                    for i, w in enumerate(second):
                        self.widths[number(first) + i] = number(get(w))
                    at += 2
                else:
                    for i in range(int(number(first)), min(int(number(second)), 70_000) + 1):
                        self.widths[i] = number(get(row[at + 2])) if at + 2 < len(row) else 0
                    at += 3
            name = str(encoding) if isinstance(encoding, Name) else ""
            self.identity = name.startswith("Identity") or not name
            self.page = "utf-16-be" if "UCS2" in name or "UTF16" in name else PAGES.get(re.sub(r"-[HV]$", "", name))
        else:
            first = int(number(get(info.get("FirstChar"))))
            for i, w in enumerate(get(info.get("Widths")) or []):
                self.widths[first + i] = number(get(w))
            detail = get(info.get("FontDescriptor"))
            if isinstance(detail, dict):
                self.missing = number(get(detail.get("MissingWidth"))) or (0 if self.widths else 500)
            if not self.widths:
                name = str(get(info.get("BaseFont")) or "").lower()
                kind = "serif" if "times" in name else "" if "courier" in name else "sans"
                self.widths = dict(WIDTHS[kind + (" bold" if "bold" in name else "")]) if kind else {}
                self.missing = 500 if kind else 600
            if info.get("Subtype") == "Type3":
                matrix = [number(get(v)) for v in get(info.get("FontMatrix")) or []]
                self.scale = matrix[0] if len(matrix) == 6 else 0.001
            base = encoding.get("BaseEncoding") if isinstance(encoding, dict) else encoding
            self.table = {i: decode_one(i, "mac_roman" if base == "MacRomanEncoding" else "cp1252") for i in range(256)}
            if isinstance(encoding, dict):
                code = 0
                for item in get(encoding.get("Differences")) or []:
                    item = get(item)
                    if isinstance(item, Name):
                        self.table[code] = glyph_name(item)
                        code += 1
                    elif isinstance(item, (int, float)):
                        code = int(item)

    def read_map(self, body):
        for block in re.findall(rb"beginbfchar(.*?)endbfchar", body, re.S)[:3000]:
            for a, b in re.findall(rb"<([0-9A-Fa-f\s]{1,16})>\s*<([0-9A-Fa-f\s]{0,200})>", block):
                self.map[int(re.sub(rb"\s", b"", a) or b"0", 16)] = hex_text(b)
        for block in re.findall(rb"beginbfrange(.*?)endbfrange", body, re.S)[:3000]:
            for a, b, c, many in re.findall(rb"<([0-9A-Fa-f]{1,8})>\s*<([0-9A-Fa-f]{1,8})>\s*(?:<([0-9A-Fa-f\s]{0,200})>|\[([^\]]{0,60000})\])", block):
                first, last = int(a, 16), min(int(b, 16), int(a, 16) + 65_535)
                if many:
                    for i, one in enumerate(re.findall(rb"<([0-9A-Fa-f\s]{0,200})>", many)[:last - first + 1]):
                        self.map[first + i] = hex_text(one)
                elif text := hex_text(c):
                    for i in range(last - first + 1):
                        if ord(text[-1]) + i < 0x110000:
                            self.map[first + i] = text[:-1] + chr(ord(text[-1]) + i)

    def letters(self, raw):
        """[(글자, 너비, 한 바이트 빈칸인지)]"""
        if not self.wide:
            return [(self.map.get(c) or self.table.get(c, ""), self.widths.get(c, self.missing), c == 32) for c in raw]
        out, at = [], 0
        while at < len(raw):
            step = 2
            if self.page and self.page != "utf-16-be" and raw[at] < 0x80:
                step = 1
            code = int.from_bytes(raw[at:at + step], "big")
            text = self.map.get(code)
            if text is None:
                text = raw[at:at + step].decode(self.page, "replace") if self.page else "\ufffd"
            out.append((text, self.widths.get(code, self.missing) if self.identity else self.missing if step == 2 else 500, step == 1 and code == 32))
            at += step
        return out


def number(value, other=0):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and abs(value) < 1e9 else other


def hex_text(word):
    word = re.sub(rb"\s", b"", word)
    raw = bytes.fromhex((word + b"0" * (len(word) % 2)).decode())
    return raw.decode("latin-1") if len(raw) == 1 else raw.decode("utf-16-be", "replace")


def decode_one(code, page):
    return bytes([code]).decode(page, "replace")


def glyph_name(name):
    name = name.split(".")[0] or name
    if len(name) == 1:
        return name
    if name in NAMES:
        return NAMES[name]
    if m := re.fullmatch(r"uni([0-9A-Fa-f]{4})|u([0-9A-Fa-f]{4,6})", name):
        code = int(m[1] or m[2], 16)
        return chr(code) if code < 0x110000 else ""
    if m := re.fullmatch(r"([A-Za-z])(acute|grave|circumflex|dieresis|tilde|ring|cedilla|caron)", name):
        mark = {"acute": "\u0301", "grave": "\u0300", "circumflex": "\u0302", "dieresis": "\u0308", "tilde": "\u0303", "ring": "\u030a", "cedilla": "\u0327", "caron": "\u030c"}[m[2]]
        return unicodedata.normalize("NFC", m[1] + mark)
    return "\ufffd"


def times(a, b):
    return (a[0] * b[0] + a[1] * b[2], a[0] * b[1] + a[1] * b[3], a[2] * b[0] + a[3] * b[2], a[2] * b[1] + a[3] * b[3], a[4] * b[0] + a[5] * b[2] + b[4], a[4] * b[1] + a[5] * b[3] + b[5])


def corners(m, x0, y0, x1, y1):
    spots = [(x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5]) for x, y in ((x0, y0), (x1, y0), (x0, y1), (x1, y1))]
    return min(s[0] for s in spots), min(s[1] for s in spots), max(s[0] for s in spots), max(s[1] for s in spots)


def rgb(values):
    """칠하는 색을 빨강, 초록, 파랑으로. 무늬처럼 모르는 것은 None."""
    v = [min(1.0, max(0.0, float(x))) for x in values if isinstance(x, (int, float))]
    if len(v) == 1:
        return (v[0],) * 3
    if len(v) == 3:
        return tuple(v)
    if len(v) == 4:
        return tuple((1 - c) * (1 - v[3]) for c in v[:3])
    return None


class Page:
    """glyphs: 그린 글자, patches: 칠한 네모, pictured: 그림이나 네모가 아닌 무늬도 그렸는지. 자리는 PDF의 좌표(왼쪽 아래가 0)다."""

    def __init__(self, pdf: Pdf, page: dict, budget=MAX_STEPS):
        self.pdf, self.glyphs, self.patches, self.order, self.steps, self.fonts, self.pictured = pdf, [], [], 0, budget, {}, False
        body = pdf.get(page.get("Contents"))
        parts = [pdf.get(p) for p in body] if isinstance(body, list) else [body]
        data = b"\n".join(pdf.decode(p) for p in parts if isinstance(p, Stream))
        found = pdf.get(page.get("Resources"))
        self.run(data, found if isinstance(found, dict) else {}, (1, 0, 0, 1, 0, 0), 0)

    def pick(self, held, kind, name):
        """자원 사전에서 이름으로 찾는다."""
        group = self.pdf.get(held.get(kind))
        return self.pdf.get(group.get(str(name))) if isinstance(group, dict) else None

    def is_plain(self, held, name):
        """적힌 숫자가 곧 회색, 빨초파, 인쇄 잉크인 색인가. 별색이나 색 번호표는 아니다."""
        space = name if str(name).startswith("Device") else self.pick(held, "ColorSpace", name)
        kind = self.pdf.get(space[0]) if isinstance(space, list) and space else space
        return kind in ("DeviceGray", "DeviceRGB", "DeviceCMYK", "CalGray", "CalRGB", "ICCBased")

    def font(self, info):
        if id(info) not in self.fonts:
            try:
                self.fonts[id(info)] = (Font(self.pdf, info), info)
            except (ValueError, TypeError, IndexError, KeyError, AttributeError, OverflowError):
                self.fonts[id(info)] = (None, info)
        return self.fonts[id(info)][0]

    def run(self, data, held, matrix, deep):
        reader = Reader(data, 0, refs=False)
        now = {"m": matrix, "color": (0.0,) * 3, "alpha": 1.0, "font": None, "size": 1.0, "tc": 0.0, "tw": 0.0, "tz": 1.0, "tl": 0.0, "rise": 0.0, "mode": 0, "solid": True, "plain": True, "clip": (-1e9, -1e9, 1e9, 1e9)}
        saved, stack, rects, curved, cut = [], [], [], False, False
        text = line = (1, 0, 0, 1, 0, 0)
        while self.steps > 0:
            value = reader.value()
            if not isinstance(value, Word):
                stack.append(value)
                if len(stack) > 2000:
                    del stack[:1000]
                continue
            if value == "" and reader.at >= len(data):
                break
            self.steps -= 1
            op, args, stack = str(value), stack, []
            n = [number(a) for a in args]
            if op == "q":
                saved.append(dict(now))
                if len(saved) > 500:
                    break
            elif op == "Q":
                now = saved.pop() if saved else now
            elif op == "cm" and len(n) >= 6:
                now["m"] = times(n[-6:], now["m"])
            elif op == "gs":
                more = self.pick(held, "ExtGState", args[-1]) if args else None
                if isinstance(more, dict):
                    now["alpha"] = number(self.pdf.get(more.get("ca")), now["alpha"])
                    if "BM" in more or "SMask" in more:  # 섞어 칠하면 아래 글자가 비친다
                        blend, soft = self.pdf.get(more.get("BM", "Normal")), self.pdf.get(more.get("SMask", "None"))
                        now["solid"] = str(blend[0] if isinstance(blend, list) and blend else blend) in ("Normal", "Compatible") and not isinstance(soft, dict)
                    font = self.pdf.get(more.get("Font"))
                    if isinstance(font, list) and len(font) == 2 and isinstance(self.pdf.get(font[0]), dict):
                        now["font"], now["size"] = self.font(self.pdf.get(font[0])), number(self.pdf.get(font[1]), 1)
            elif op in ("g", "rg", "k"):
                now["color"], now["plain"] = rgb(args), True
            elif op in ("sc", "scn"):
                now["color"] = rgb(args) if now["plain"] and not any(isinstance(a, Name) for a in args) else None
            elif op == "cs" and args:
                now["plain"] = self.is_plain(held, args[-1])
                now["color"] = (0.0,) * 3 if now["plain"] else None
            elif op == "re" and len(n) >= 4:
                x, y, w, h = n[-4:]
                rects.append(corners(now["m"], x, y, x + w, y + h) if abs(now["m"][1]) + abs(now["m"][2]) < 1e-6 or abs(now["m"][0]) + abs(now["m"][3]) < 1e-6 else None)
            elif op in ("m", "l") and len(n) >= 2:
                rects.append((op, corners(now["m"], n[-2], n[-1], n[-2], n[-1])[:2]))
            elif op in ("c", "v", "y"):
                curved = True
            elif op in ("W", "W*"):
                cut = True
            elif op == "sh":
                self.pictured = True
            elif op in ("f", "F", "f*", "B", "B*", "b", "b*", "S", "s", "n"):
                self.pictured = self.pictured or curved and op not in ("S", "s", "n")
                if op not in ("S", "s", "n") and now["alpha"] >= 0.95 and now["solid"] and not curved and now["clip"]:
                    self.order += 1
                    for box in whole_boxes(rects):
                        if box := meet(box, now["clip"]):
                            self.patches.append(Patch(box, self.order, now["color"]))
                if cut:  # 네모가 아닌 모양으로 오려 냈으면 어디까지 칠하는지 모른다
                    boxes = whole_boxes(rects)
                    now["clip"] = meet(now["clip"], boxes[0]) if len(boxes) == 1 and not curved and now["clip"] else None
                rects, curved, cut = [], False, False
            elif op == "BT":
                text = line = (1, 0, 0, 1, 0, 0)
            elif op == "Tf" and len(args) >= 2:
                info = self.pick(held, "Font", args[-2])
                now["font"], now["size"] = self.font(info) if isinstance(info, dict) else None, n[-1]
            elif op in ("Tc", "Tw", "TL", "Ts", "Tr") and n:
                now[{"Tc": "tc", "Tw": "tw", "TL": "tl", "Ts": "rise", "Tr": "mode"}[op]] = n[-1]
            elif op == "Tz" and n:
                now["tz"] = n[-1] / 100
            elif op in ("Td", "TD") and len(n) >= 2:
                now["tl"] = -n[-1] if op == "TD" else now["tl"]
                text = line = times((1, 0, 0, 1, n[-2], n[-1]), line)
            elif op == "Tm" and len(n) >= 6:
                text = line = tuple(n[-6:])
            elif op == "T*":
                text = line = times((1, 0, 0, 1, 0, -now["tl"]), line)
            elif op in ("Tj", "'", '"', "TJ") and args:
                if op in ("'", '"'):
                    if op == '"' and len(n) >= 3:
                        now["tw"], now["tc"] = n[-3], n[-2]
                    text = line = times((1, 0, 0, 1, 0, -now["tl"]), line)
                text = self.show(args[-1] if isinstance(args[-1], list) else [args[-1]], now, text)
            elif op == "Do" and args and deep < 8:
                self.draw(self.pick(held, "XObject", args[-1]), held, now, deep)
            elif op == "BI":
                self.pictured = True
                end = re.compile(rb"\sEI(?=[\s]|$)").search(data, reader.at)
                reader.at = end.end() if end else len(data)

    def draw(self, one, held, now, deep):
        if not isinstance(one, Stream):
            return
        if one.get("Subtype") == "Image":
            self.pictured = True
        elif one.get("Subtype") == "Form":
            matrix = [number(self.pdf.get(v)) for v in self.pdf.get(one.get("Matrix")) or []]
            inner = self.pdf.get(one.get("Resources"))
            self.run(self.pdf.decode(one), inner if isinstance(inner, dict) else held, times(matrix, now["m"]) if len(matrix) == 6 else now["m"], deep + 1)

    def show(self, parts, now, text):
        self.order += 1
        font, size = now["font"], now["size"]
        for part in parts:
            if isinstance(part, (int, float)):
                text = times((1, 0, 0, 1, -part / 1000 * size * now["tz"], 0), text)
                continue
            if not isinstance(part, bytes) or font is None:
                continue
            for letter, wide, blank in font.letters(part):
                if len(self.glyphs) >= MAX_GLYPHS:
                    self.steps = 0
                    return text
                step = wide * font.scale * size
                here = times(text, now["m"])
                self.glyphs.append(Glyph(letter, corners(here, 0, now["rise"] - 0.2 * size, step * now["tz"], now["rise"] + 0.8 * size), self.order, now["color"], abs(size) * (here[2] ** 2 + here[3] ** 2) ** 0.5, int(now["mode"]), now["alpha"] < 0.05))
                text = times((1, 0, 0, 1, (step + now["tc"] + (now["tw"] if blank else 0)) * now["tz"], 0), text)
        return text


def meet(a, b):
    """겹치는 부분. 없으면 None."""
    box = max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3])
    return box if box[0] < box[2] and box[1] < box[3] else None


def whole_boxes(shapes):
    """`re`로 그린 네모와, 점 네 개를 이은 네모. 안에 다른 모양이 있으면 테두리만 칠한 것일 수 있어 뺀다."""
    out, spots, seen = [s for s in shapes if s and s[0] not in ("m", "l")], [], []
    seen += out
    for s in [s for s in shapes if s and s[0] in ("m", "l")] + [("m", None)]:
        if s[0] == "m":
            if len(spots) > 2:
                box = min(p[0] for p in spots), min(p[1] for p in spots), max(p[0] for p in spots), max(p[1] for p in spots)
                seen.append(box)
                xs, ys = {round(p[0], 1) for p in spots}, {round(p[1], 1) for p in spots}
                if len(spots) in (4, 5) and len(xs) == 2 and len(ys) == 2:
                    out.append(box)
            spots = []
        if s[1]:
            spots.append(s[1])
    if len(seen) > 1 and len(seen) <= 200:
        def holds(a, b):
            return a != b and b[0] >= a[0] and b[1] >= a[1] and b[2] <= a[2] and b[3] <= a[3]
        return [b for b in out if not any(holds(b, o) or holds(o, b) for o in seen)]
    return out


def lines_of(glyphs):
    """이어진 글자들을 줄로 묶는다. [(글, 글자들)]"""
    out, now = [], []
    for g in glyphs:
        if now:
            last = now[-1]
            tall = max(g.box[3] - g.box[1], 1)
            if abs(g.box[1] - last.box[1]) > tall * 0.6 or g.box[0] - last.box[2] > tall * 3 or g.box[0] < last.box[0] - tall:
                out.append(now)
                now = []
            elif g.box[0] - last.box[2] > tall * 0.18 and g.text != " " and last.text != " ":
                now.append(Glyph(" ", (last.box[2], g.box[1], g.box[0], g.box[3]), g.order, g.color, g.size, g.mode, g.clear))
        now.append(g)
    return [("".join(g.text for g in row).strip(), row) for row in (out + [now] if now else out)]


def text_in(glyphs, box):
    """네모 안에 가운데가 들어 있는 글."""
    x0, y0, x1, y1 = box
    return " ".join(t for t, _row in lines_of([g for g in glyphs if x0 - 1 <= (g.box[0] + g.box[2]) / 2 <= x1 + 1 and y0 - 1 <= (g.box[1] + g.box[3]) / 2 <= y1 + 1]) if t)
