"""파일 살펴보기: 파일의 진짜 종류, 사진에 남은 위치 정보, 문서와 압축 안에 숨은 위험한 것을 보여 준다.

파일을 실행하거나 디스크에 저장하지 않고 메모리에서 바이트만 읽는다.
"""

import hashlib
import io
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field

from flask import Response, render_template, request

from lab.deep import TOPICS
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.pcap_files import ACTIVE, DOUBLE_NAME, EXE, SERVER_CODE, SERVER_NAME, sniff
from lab.xml_entity import look_entities

LIMIT, MAX_ENTRIES, MAX_PART = 10_000_000, 2000, 2_000_000  # 모두 푼 크기, 압축 안의 파일 수, 하나에서 읽는 크기
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
KINDS = {  # 확장자 → 앞부분을 보고 알아낸 종류로 맞는 것
    **dict.fromkeys(("jpg", "jpeg"), {"JPEG 그림"}), "png": {"PNG 그림"}, "gif": {"GIF 그림"}, "webp": {"WebP 그림"}, "pdf": {"PDF"},
    **dict.fromkeys(("docx", "xlsx", "pptx", "docm", "xlsm", "pptm"), {"오피스 문서"}), **dict.fromkeys(("doc", "xls", "ppt", "msi"), {"옛 오피스 문서"}), "hwp": {"한글 문서", "옛 오피스 문서"},
    "hwpx": {"ZIP 압축", "한글 문서"}, "zip": {"ZIP 압축", "오피스 문서"}, "exe": {EXE}, "dll": {EXE}, "rar": {"RAR 압축"}, "7z": {"7z 압축"}, "gz": {"GZIP 압축"}, "svg": {"SVG 그림", "글"},
    **dict.fromkeys(("html", "htm"), {"HTML 페이지", "글"}), **dict.fromkeys(("txt", "csv", "md", "json", "xml"), {"글", "HTML 페이지", "SVG 그림"}), "lnk": {"바로가기"},
}
RUNS = re.compile(r"\.(exe|scr|com|bat|cmd|ps1|js|jse|vbs|vbe|wsf|hta|lnk|msi|jar|iso|img|reg|chm)$", re.I)
TURN = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f]")  # 글자가 보이는 방향을 뒤집는 글자
TIFF_NAMES = {0x010E: "설명", 0x010F: "카메라 만든 곳", 0x0110: "카메라", 0x0131: "프로그램", 0x0132: "고친 때", 0x013B: "만든 사람", 0x8298: "저작권",
              0x9003: "찍은 때", 0xA430: "카메라 주인", 0xA431: "카메라 일련번호", 0xA434: "렌즈", 0xA435: "렌즈 일련번호", 0x9C9D: "만든 사람(Windows)", 0x9C9B: "제목(Windows)"}
PRIVATE_TAGS = {"만든 사람", "만든 사람(Windows)", "카메라 주인", "카메라 일련번호", "렌즈 일련번호"}
SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
PDF_SIGNS = [
    ("/Launch", re.compile(rb"/Launch\b"), "높음", "PDF가 프로그램을 실행하려 함", "여는 순간이나 누르는 순간 컴퓨터의 프로그램을 실행하라는 명령이 들어 있습니다."),
    ("/JavaScript", re.compile(rb"/(?:JavaScript|JS)\b"), "중간", "PDF 안에 스크립트가 있음", "입력 칸을 계산하는 정상 문서에도 쓰이지만, PDF 프로그램의 약점을 공격할 때도 쓰입니다."),
    ("/EmbeddedFile", re.compile(rb"/EmbeddedFile\b"), "중간", "PDF 안에 다른 파일이 있음", "첨부된 파일이 실행 파일이나 다른 문서일 수 있습니다."),
    ("/SubmitForm", re.compile(rb"/(?:SubmitForm|ImportData)\b"), "낮음", "PDF가 입력을 바깥으로 보냄", "입력 칸에 적은 내용을 다른 서버로 보내는 기능이 있습니다."),
]
UPLOAD_CODE = '''from PIL import Image, ImageOps

image = Image.open(request.files["photo"].stream)
if image.format not in ("JPEG", "PNG"):
    abort(400)
image = ImageOps.exif_transpose(image).convert("RGB")
image.save(UPLOADS / f"{uuid4().hex}.jpg")  # 픽셀만 새로 저장하므로 숨은 정보와 코드가 사라진다'''


@dataclass
class Issue:
    severity: str
    title: str
    evidence: str
    why: str
    fix: str
    deep: str = ""


@dataclass
class Looked:
    name: str
    size: int
    sha256: str
    kind: str
    facts: list[tuple[str, str]] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    names: list[tuple[str, int]] = field(default_factory=list)  # 압축 안의 파일
    can_clean: bool = False

    def add(self, *args):
        if len(self.issues) < 40 and not any(i.title == args[1] and i.evidence == args[2] for i in self.issues):
            self.issues.append(Issue(*args))


# ---- 종류 ----

def find_kind(data: bytes) -> str:
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WebP 그림"
    if data.startswith(OLE):
        return "한글 문서" if b"HWP Document File" in data[:2_000_000] else "옛 오피스 문서"
    if data.startswith(b"L\0\0\0\x01\x14\x02\0"):
        return "바로가기"
    kind = sniff(data)
    if kind.startswith("ZIP"):
        return "오피스 문서" if b"[Content_Types].xml" in data[:4000] or b"[Content_Types].xml" in data[-200_000:] else "ZIP 압축"
    if kind:
        return kind
    head = data[:4000]
    if b"\0" in head:
        return "UTF-16 글" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "알 수 없는 바이너리"
    start = re.sub(rb"\A(?:\xef\xbb\xbf)?\s*(?:<\?xml[^>]{0,300}>)?(?:\s|<!--(?:(?!-->).){0,1000}-->|<!DOCTYPE svg[^>\[]{0,300}(?:\[[^\]]{0,3000}\]\s{0,9})?>)*", b"", head, flags=re.S).lower()
    if start.startswith(b"<svg"):
        return "SVG 그림"
    if re.match(rb"<(?:!doctype html|html|head|body|script|iframe|title)\b", start):
        return "HTML 페이지"
    return "글" if data else "빈 파일"


# ---- 사진 ----

def jpeg_parts(data):
    """(표시, 시작, 끝)과 그림이 끝나는 자리. 압축된 그림 부분에서는 끝 표시까지 건너뛴다."""
    parts, pos = [], 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        mark = data[pos + 1]
        if mark == 0xFF:
            pos += 1
            continue
        if mark == 0xD9:
            return parts, pos + 2
        size = int.from_bytes(data[pos + 2:pos + 4], "big")
        if size < 2:
            break
        end = pos + 2 + size
        if mark == 0xDA:
            m = re.compile(rb"\xff(?![\x00\xff\xd0-\xd7])").search(data, end)
            end = m.start() if m else len(data)
        parts.append((mark, pos, min(end, len(data))))
        pos = end
    if data[pos:pos + 2] == b"\xff\xd9":
        return parts, pos + 2
    return parts, len(data)


def png_parts(data):
    parts, pos = [], 8
    while pos + 12 <= len(data) and len(parts) < 100_000:
        size = int.from_bytes(data[pos:pos + 4], "big")
        end = pos + 12 + size
        if end > len(data):
            break
        parts.append((data[pos + 4:pos + 8], pos, end))
        pos = end
        if parts[-1][0] == b"IEND":
            return parts, end
    return parts, len(data)


def read_exif(tiff: bytes) -> dict[str, str]:
    """사진 정보(EXIF). 깨진 곳은 건너뛴다."""
    order = {b"II": "<", b"MM": ">"}.get(tiff[:2])
    if not order or len(tiff) < 8:
        return {}
    found, gps = {}, {}

    def values(kind, count, spot):
        size = SIZES.get(kind, 0) * count
        if not size or size > 2000:
            return None
        start = spot if size <= 4 else struct.unpack(order + "I", tiff[spot:spot + 4])[0]
        raw = tiff[start:start + size]
        if len(raw) < size:
            return None
        if kind in (5, 10):
            numbers = struct.unpack(order + ("I" if kind == 5 else "i") * (2 * count), raw)
            return [a / b if b else 0 for a, b in zip(numbers[::2], numbers[1::2])]
        if kind in (3, 4, 9):
            return list(struct.unpack(order + {3: "H", 4: "I", 9: "i"}[kind] * count, raw))
        return raw

    def folder(at, names, depth=0):
        if depth > 3 or at + 2 > len(tiff):
            return
        for i in range(min(struct.unpack(order + "H", tiff[at:at + 2])[0], 200)):
            spot = at + 2 + 12 * i
            if spot + 12 > len(tiff):
                return
            tag, kind, count = struct.unpack(order + "HHI", tiff[spot:spot + 8])
            value = values(kind, count, spot + 8)
            if value is None:
                continue
            if names is gps:
                gps[tag] = value
            elif tag in (0x8769, 0x8825) and isinstance(value, list):
                folder(value[0], gps if tag == 0x8825 else found, depth + 1)
            elif tag in TIFF_NAMES and isinstance(value, bytes):
                text = value.decode("utf-16-le" if tag >= 0x9C9B and tag <= 0x9C9F else "utf-8", "replace").strip("\0 \n\t")
                if text:
                    found[TIFF_NAMES[tag]] = clean(text, 200)
    try:
        folder(struct.unpack(order + "I", tiff[4:8])[0], found)
        if len(gps.get(2, ())) == 3 and len(gps.get(4, ())) == 3:
            spot = []
            for ref, number in ((1, 2), (3, 4)):
                degree = sum(v / 60 ** i for i, v in enumerate(gps[number]))
                spot.append(-degree if bytes(gps.get(ref, b""))[:1] in (b"S", b"W") else degree)
            if any(spot) and abs(spot[0]) <= 90 and abs(spot[1]) <= 180:
                found["찍은 곳"] = f"위도 {spot[0]:.2f}, 경도 {spot[1]:.2f} 근처"
    except (struct.error, TypeError, ValueError, OverflowError):
        pass
    return found


def look_photo(looked, data):
    exif, end, note = {}, len(data), []
    if looked.kind == "JPEG 그림":
        parts, end = jpeg_parts(data)
        for mark, start, stop in parts:
            body = data[start + 4:stop]
            if mark == 0xE1 and body[:6] == b"Exif\0\0":
                exif |= read_exif(body[6:])
            elif mark == 0xFE:
                note.append(body)
        looked.can_clean = bool(parts)
    elif looked.kind == "PNG 그림":
        parts, end = png_parts(data)
        for name, start, stop in parts:
            body = data[start + 8:stop - 4]
            if name == b"eXIf":
                exif |= read_exif(body)
            elif name == b"tEXt":
                note.append(body.replace(b"\0", b": ", 1))
            elif name == b"zTXt":
                word, _, packed = body.partition(b"\0")
                note.append(word + b": " + open_zlib(packed[1:], 20_000))
            elif name == b"iTXt":
                note.append(body[:20_000].replace(b"\0", b" "))
        looked.can_clean = bool(parts)
    elif looked.kind == "GIF 그림":
        end = data.rfind(b"\0;") + 2 if b"\0;" in data else len(data)
    elif looked.kind == "WebP 그림":
        end = min(len(data), 8 + int.from_bytes(data[4:8], "little"))
        pos = 12
        while pos + 8 <= end:
            size = int.from_bytes(data[pos + 4:pos + 8], "little")
            if data[pos:pos + 4] == b"EXIF":
                exif |= read_exif(data[pos + 8:pos + 8 + size].removeprefix(b"Exif\0\0"))
            pos += 8 + size + size % 2
    looked.facts += list(exif.items()) + [("사진에 적힌 글", clean(n.decode("utf-8", "replace"), 200)) for n in note[:10]]
    if "찍은 곳" in exif:
        looked.add("높음", "사진에 찍은 곳이 남아 있음", exif["찍은 곳"], "이 파일을 그대로 올리면 받은 사람이 집이나 학교의 위치를 알 수 있습니다. 여기서는 대강의 위치만 적었고, 파일에는 더 정확한 값이 있습니다.",
                   "올리기 전에 정보를 지웁니다. 사이트를 만든다면 받은 사진을 새로 저장해 정보를 없앱니다.")
    if hit := PRIVATE_TAGS & exif.keys():
        looked.add("중간", "사진에 누구의 것인지 남아 있음", ", ".join(sorted(hit)), "이름이나 기기 번호로 여러 사진이 같은 사람의 것임을 알 수 있습니다.", "올리기 전에 정보를 지웁니다.")
    rest = data[end:]
    if len(rest.strip(b"\0\r\n ")) > 16:
        inside = find_kind(rest.lstrip(b"\0\r\n "))
        risky = SERVER_CODE.search(rest) or inside.startswith(("ZIP", "오피스", EXE, "RAR", "HTML"))
        looked.add("높음" if risky else "낮음", "그림이 끝난 뒤에 다른 내용이 붙어 있음", f"{len(rest):,}바이트, {inside}", "그림으로도 열리고 다른 파일로도 열리게 만들어 검사를 피하는 방법입니다. 휴대폰의 움직이는 사진처럼 정상인 경우도 있습니다.",
                   "받은 그림은 그대로 두지 말고 픽셀만 새로 저장합니다.", "upload")


def strip_photo(data: bytes) -> bytes:
    """그림은 그대로 두고 정보와 뒤에 붙은 내용을 뺀다. 화질은 바뀌지 않는다."""
    kind = find_kind(data)
    if kind == "JPEG 그림":
        parts, end = jpeg_parts(data)
        if not any(mark == 0xDA for mark, _s, _e in parts):
            raise ValueError("깨진 사진이라 정보를 지우지 못했습니다.")
        # 색을 정하는 APP0, APP2(ICC), APP14는 남긴다.
        kept = [data[s:e] for mark, s, e in parts if not (0xE0 <= mark <= 0xEF and mark not in (0xE0, 0xE2, 0xEE) or mark == 0xFE or mark == 0xE2 and data[s + 4:s + 15] != b"ICC_PROFILE")]
        return b"\xff\xd8" + b"".join(kept) + b"\xff\xd9"
    if kind == "PNG 그림":
        parts, _end = png_parts(data)
        if not parts or parts[-1][0] != b"IEND":
            raise ValueError("깨진 사진이라 정보를 지우지 못했습니다.")
        return data[:8] + b"".join(data[s:e] for name, s, e in parts if name not in (b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"))
    raise ValueError("JPEG와 PNG 사진만 정보를 지울 수 있습니다.")


# ---- 문서와 압축 ----

def open_zlib(data, limit):
    try:
        return zlib.decompressobj().decompress(data, limit)
    except zlib.error:
        return b""


def look_pdf(looked, data):
    text, left = [data], LIMIT
    pos = 0
    while left > 0 and len(text) < MAX_ENTRIES and (pos := data.find(b"stream", pos)) >= 0:
        if data[pos - 3:pos] != b"end":
            start = pos + 6 + (2 if data[pos + 6:pos + 8] == b"\r\n" else 1)
            if b"FlateDecode" in data[max(0, pos - 500):pos]:
                part = open_zlib(data[start:start + MAX_PART], min(left, MAX_PART))
                left -= len(part) + 1000
                if b"obj" in part or b"/S" in part or b"/JS" in part:
                    text.append(part)
        pos += 6
    # 이름의 글자를 #xx로 바꿔 적어 검사를 피하기도 한다.
    text = [re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), part) for part in text]
    opens = any(re.search(rb"/(?:OpenAction|AA)\b", part) for part in text)
    for label, sign, severity, title, why in PDF_SIGNS:
        hits = sum(len(sign.findall(part)) for part in text)
        if hits:
            started = opens and severity != "낮음"
            looked.add("높음" if started and "스크립트" in title else severity, title, f"{label} {hits}곳" + (", 여는 순간 동작하는 설정 있음" if started else ""), why,
                       "모르는 사람이 보낸 것이면 열지 않습니다. 브라우저의 PDF 보기로 열면 대부분 실행되지 않습니다.")
    for name, label in ((b"Author", "만든 사람"), (b"Creator", "만든 프로그램"), (b"Producer", "PDF로 바꾼 프로그램"), (b"Title", "제목")):
        hit = next((m for part in text if (m := re.search(rb"/" + name + rb"\s{0,5}\(((?:[^()\\]|\\.){1,300})\)", part, re.S))), None)
        if hit:
            raw = re.sub(rb"\\([0-7]{1,3}|.)", lambda m: bytes([int(m[1], 8) & 255]) if m[1][:1] in b"01234567" else {b"n": b"\n", b"r": b"\r", b"t": b"\t"}.get(m[1], m[1]), hit[1], flags=re.S)
            looked.facts.append((label, clean(raw[2:].decode("utf-16-be", "replace") if raw[:2] == b"\xfe\xff" else raw.decode("utf-8", "replace"), 200)))
    if re.search(rb"/Encrypt\b", data):
        looked.facts.append(("암호", "암호화되어 있어 안쪽을 다 보지 못했습니다."))


def look_ole(looked, data):
    def has(word):
        return word.encode("utf-16-le") in data
    if has("_VBA_PROJECT") or has("Macros") and has("VBA"):
        looked.add("높음", "문서에 매크로가 있음", "VBA 매크로", "문서를 열고 '콘텐츠 사용'을 누르면 매크로가 프로그램처럼 실행됩니다. 악성 메일이 가장 많이 쓰는 방법입니다.",
                   "모르는 사람이 보낸 것이면 열지 않고, '콘텐츠 사용'을 누르지 않습니다.")
    if looked.kind == "한글 문서":
        if has("DefaultJScript"):
            looked.facts.append(("스크립트 칸", "있음(대부분의 한글 문서에 빈 칸으로 들어 있음)"))
        if re.search("(?:B\0I\0N\0)[0-9A-F\0]{8}\\.\0(?:e\0p\0s|p\0s)\0".encode(), data, re.I):
            looked.add("높음", "한글 문서에 EPS 그림이 있음", "BinData의 EPS", "EPS는 그림이 아니라 실행되는 코드입니다. 옛 한글 프로그램의 약점을 노린 공격에 많이 쓰였습니다.", "한글을 최신으로 올리고, 모르는 사람이 보낸 것이면 열지 않습니다.")
        if has("\x01Ole10Native"):
            looked.add("높음", "한글 문서에 다른 파일이 들어 있음", "OLE 개체", "문서 안의 그림이나 글을 누르면 숨은 프로그램이 실행될 수 있습니다.", "모르는 사람이 보낸 것이면 열지 않습니다.")


def look_zip(looked, data):
    try:
        box = zipfile.ZipFile(io.BytesIO(data))
        entries = box.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, struct.error, NotImplementedError, RuntimeError, EOFError):
        looked.facts.append(("압축", "깨져서 안쪽을 읽지 못했습니다."))
        return
    looked.facts.append(("안에 든 파일", f"{len(entries):,}개, 풀면 {sum(e.file_size for e in entries):,}바이트"))
    looked.names = [(clean(e.filename, 150), e.file_size) for e in entries[:100]]
    office = looked.kind == "오피스 문서"
    total, packed = sum(e.file_size for e in entries), sum(e.compress_size for e in entries)
    if total > 100_000_000 and total > 100 * max(packed, 1):
        looked.add("높음", "풀면 엄청나게 커지는 압축(압축 폭탄)", f"{packed:,}바이트 → {total:,}바이트", "서버가 끝까지 풀면 메모리나 디스크가 가득 차 멈춥니다.", "풀기 전에 모두 더한 크기를 확인하고, 푸는 동안에도 정한 크기를 넘으면 멈춥니다.", "zipslip")
    for e in entries[:MAX_ENTRIES]:
        name = e.filename
        if re.search(r"(?:^|[\\/])\.\.(?:[\\/]|$)|^[\\/]|^[A-Za-z]:", name):
            looked.add("높음", "폴더 밖에 쓰려는 이름(Zip Slip)", clean(name), "이름을 그대로 써서 풀면 정한 폴더 밖의 파일을 덮어씁니다.", "완성된 경로가 정한 폴더 안인지 확인하고 풉니다.", "zipslip")
        if e.external_attr >> 16 & 0o170000 == 0o120000:
            looked.add("높음", "다른 곳을 가리키는 링크가 들어 있음", clean(name), "링크를 먼저 풀고 그 이름으로 파일을 쓰면 폴더 밖에 닿습니다. 서버의 파일을 읽어 가는 데도 쓰입니다.", "링크는 풀지 않고 거부합니다.", "zipslip")
        check_name(looked, name.rsplit("/", 1)[-1], "압축 안의 ")
        if RUNS.search(name) and not office:
            looked.add("중간", "압축 안에 실행되는 파일이 있음", clean(name), "압축으로 묶으면 메일이나 브라우저의 검사를 피하기 쉽습니다.", "받을 이유가 없는 파일이면 열지 않습니다.")
        if e.flag_bits & 1:
            looked.add("낮음", "암호가 걸린 압축", clean(name), "백신이 안쪽을 볼 수 없습니다. 비밀번호를 메일 본문에 함께 적어 보냈다면 의심하세요.", "보낸 사람에게 다른 방법으로 확인합니다.")
            break
    if office:
        look_office(looked, box, entries)


def read_part(box, entry):
    try:
        with box.open(entry) as part:
            return part.read(MAX_PART)
    except (zipfile.BadZipFile, zlib.error, OSError, ValueError, NotImplementedError, RuntimeError, EOFError, struct.error):
        return b""


def look_office(looked, box, entries):
    seen = 0
    for e in entries[:MAX_ENTRIES]:
        name = e.filename.lower()
        if name.endswith("vbaproject.bin"):
            looked.add("높음", "문서에 매크로가 있음", clean(e.filename), "문서를 열고 '콘텐츠 사용'을 누르면 매크로가 프로그램처럼 실행됩니다. 악성 메일이 가장 많이 쓰는 방법입니다.",
                       "모르는 사람이 보낸 것이면 열지 않고, '콘텐츠 사용'을 누르지 않습니다.")
        elif "/embeddings/" in name and name.endswith(".bin"):
            looked.add("중간", "문서 안에 다른 파일이 들어 있음", clean(e.filename), "문서 안의 아이콘을 누르면 숨은 프로그램이 실행될 수 있습니다. 표나 수식을 넣은 정상 문서에도 있습니다.", "모르는 사람이 보낸 것이면 누르지 않습니다.")
        elif name.endswith(".rels") and seen < LIMIT:
            body = read_part(box, e)
            seen += len(body)
            for tag in re.findall(rb"<Relationship\s[^>]{1,3000}>", body)[:500]:
                kind, target = re.search(rb'Type="[^"]*/(\w+)"', tag), re.search(rb'Target="([^"]*)"', tag)
                if b'TargetMode="External"' in tag and kind and target and kind[1].lower() in (b"attachedtemplate", b"oleobject", b"frame", b"externallinkpath", b"image", b"subdocument"):
                    template = kind[1].lower() in (b"attachedtemplate", b"oleobject", b"frame", b"subdocument")
                    looked.add("높음" if template else "낮음", "문서가 바깥에서 내용을 받아 옴", f"{kind[1].decode()}: {clean(target[1].decode('utf-8', 'replace'))}",
                               "문서를 여는 순간 그 주소에 접속합니다. 매크로가 든 서식을 나중에 받아 오거나, 누가 열었는지 알아내는 데 쓰입니다.", "모르는 사람이 보낸 것이면 열지 않습니다.")
        elif name in ("docprops/core.xml", "docprops/app.xml"):
            body = read_part(box, e).decode("utf-8", "replace")
            for tag, label in (("dc:creator", "만든 사람"), ("cp:lastModifiedBy", "마지막에 고친 사람"), ("Company", "회사"), ("Application", "프로그램")):
                if m := re.search(rf"<{tag}>([^<]{{1,300}})</{tag}>", body):
                    looked.facts.append((label, clean(m[1])))
    who = [value for label, value in looked.facts if label in ("만든 사람", "마지막에 고친 사람", "회사")]
    if who:
        looked.add("낮음", "문서에 만든 사람의 정보가 있음", ", ".join(dict.fromkeys(who)), "바깥에 올리는 문서라면 이름이나 회사가 드러납니다.", "오피스의 파일 > 정보 > 문서 검사에서 지우고 저장합니다. 메모나 숨긴 시트까지 보려면 보낼 문서에 남은 것 살펴보기(`/tools/leftover`)에 넣습니다.")


def check_name(looked, name, where=""):
    if TURN.search(name):
        looked.add("높음", where + "이름이 거꾸로 보이게 꾸며짐", clean(name), "글자 방향을 바꾸는 글자를 넣어 `exe`로 끝나는 이름을 `jpg`로 끝나는 것처럼 보이게 합니다.", "열지 말고 지웁니다. 서버는 받은 이름을 쓰지 말고 새로 짓습니다.", "upload")
    if DOUBLE_NAME.search(name) or re.search(r"\s{5,}\.\w+$", name[-200:]):
        looked.add("높음", where + "이름이 진짜 확장자를 숨김", clean(name), "Windows는 아는 확장자를 숨기므로 `안내문.pdf.exe`가 `안내문.pdf`로 보입니다.", "열지 말고 지웁니다. 탐색기에서 '파일 확장명' 보기를 켭니다.", "upload")


def look_file(name: str, data: bytes) -> Looked:
    looked = Looked(clean(name, 200) or "(이름 없음)", len(data), hashlib.sha256(data).hexdigest(), find_kind(data))
    kind, end = looked.kind, name.rsplit(".", 1)[-1].lower() if "." in name else ""
    check_name(looked, name)
    wrong = end in KINDS and data and kind not in KINDS[end]
    if wrong:
        danger = kind in (EXE, "스크립트", "HTML 페이지", "바로가기")
        looked.add("높음" if danger else "중간", "확장자와 진짜 종류가 다름", f".{clean(end, 20)}인데 실제로는 {kind}", "이름만 보고 여는 사람이나 서버를 속일 수 있습니다. 잘못 바꾼 이름일 수도 있습니다.",
                   "서버는 확장자와 내용을 함께 확인합니다.", "upload")
    if kind == EXE and not wrong or RUNS.search(name) and kind != EXE:
        looked.add("중간", "실행되는 파일", kind, "열면 바로 프로그램이 돕니다. 악성인지는 모양만으로 알 수 없습니다.", "만든 곳이 알려 준 SHA-256과 비교하고 백신으로 검사합니다.")
    if SERVER_NAME.search(name):
        looked.add("높음", "서버에서 실행되는 이름", clean(name), "웹 폴더에 그대로 저장하면 주소를 여는 것만으로 서버에서 실행됩니다. `.php.jpg`처럼 가운데 있어도 실행하는 서버가 있습니다.", "서버가 새 이름을 짓고, 허용한 확장자만 붙입니다.", "upload")
    if kind not in ("글", "HTML 페이지") or SERVER_NAME.search(name) or end in ("html", "htm", "svg", "xml", "txt"):
        code = re.search(rb"<\?php|\$_(?:GET|POST|REQUEST)\s*\[" if kind not in ("글", "HTML 페이지", "SVG 그림") else SERVER_CODE.pattern, data, re.I)
        if code:
            looked.add("높음", "서버에서 실행되는 코드가 들어 있음", clean(data[code.start():code.start() + 60].decode("utf-8", "replace")), "그림 안에 숨겨도 서버가 PHP로 읽으면 실행됩니다(웹셸).", "웹에서 실행되지 않는 폴더에 새 이름으로 저장합니다.", "upload")
    if kind in ("글", "SVG 그림", "HTML 페이지") and data[:300].lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<"):
        for issue in look_entities(data[:2_000_000].decode("utf-8", "replace")):
            looked.add(*issue)
    if "그림" in kind and kind != "SVG 그림":
        look_photo(looked, data)
    elif kind in ("SVG 그림", "HTML 페이지"):
        text = data[:2_000_000]
        if m := ACTIVE.search(text):
            looked.add("높음" if kind == "SVG 그림" else "낮음", "스크립트가 들어 있음", clean(text[m.start():m.start() + 60].decode("utf-8", "replace")), "브라우저에서 이 파일의 주소를 직접 열면 스크립트가 내 사이트의 권한으로 실행됩니다.",
                       "SVG와 HTML은 받지 않거나, `Content-Disposition: attachment`로 내려받게만 합니다.", "upload")
    elif kind == "PDF":
        look_pdf(looked, data)
    elif kind in ("오피스 문서", "ZIP 압축"):
        look_zip(looked, data)
    elif kind in ("옛 오피스 문서", "한글 문서"):
        look_ole(looked, data)
    elif kind == "바로가기":
        looked.add("높음", "바로가기 파일", "명령을 담을 수 있음", "문서처럼 보이는 그림을 달고, 열면 숨은 명령을 실행하게 만들 수 있습니다.", "메일이나 압축으로 받은 바로가기는 열지 않습니다. 담긴 명령은 바로가기 살펴보기(`/tools/shortcut`)에서 봅니다.")
    looked.issues.sort(key=lambda i: SEVERITY_ORDER.index(i.severity))
    return looked


def sample() -> tuple[str, bytes]:
    """위치 정보와 PHP 코드를 숨긴 아주 작은 사진. 위치는 서울시청이다."""
    def entry(tag, kind, count, value):
        return struct.pack("<HHI", tag, kind, count) + value
    numbers = b"".join(struct.pack("<II", n, 100) for n in (3700, 3300, 5900, 12600, 5800, 4100))
    model = b"Phone X\0"
    base = 8 + 2 + 12 * 2 + 4
    gps = base + len(model)
    spot = gps + 2 + 12 * 4 + 4
    tiff = (b"II*\0" + struct.pack("<I", 8) + struct.pack("<H", 2) + entry(0x0110, 2, len(model), struct.pack("<I", base)) + entry(0x8825, 4, 1, struct.pack("<I", gps)) + b"\0" * 4 + model
            + struct.pack("<H", 4) + entry(1, 2, 2, b"N\0\0\0") + entry(2, 5, 3, struct.pack("<I", spot)) + entry(3, 2, 2, b"E\0\0\0") + entry(4, 5, 3, struct.pack("<I", spot + 24)) + b"\0" * 4 + numbers)

    def chunk(name, body):
        return struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))
    picture = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + chunk(b"eXIf", tiff)
               + chunk(b"IDAT", zlib.compress(b"\0\x43\x38\xca")) + chunk(b"IEND", b""))
    return "여행사진.png", picture + b"<?php system($_GET['c']); ?>"


def register(app):
    @app.route("/tools/file", methods=["GET", "POST"])
    def file_tool():
        looked = error = None
        if request.method == "POST":
            sent = request.files.get("file")
            pasted = request.form.get("text", "")
            if request.form.get("sample"):
                looked = look_file(*sample())
            elif pasted.strip() and not (sent and sent.filename):  # 도구 안내와 사건의 단서에서 넘어온 글
                looked = look_file("붙여 넣은 글.xml" if pasted.lstrip().startswith("<") else "붙여 넣은 글.txt", pasted.encode())
            elif not sent or not sent.filename:
                error = "살펴볼 파일을 골라 주세요."
            elif request.form.get("clean"):
                try:
                    data = strip_photo(sent.read())
                    png = data.startswith(b"\x89PNG")
                    return Response(data, content_type="image/png" if png else "image/jpeg",
                                    headers={"Content-Disposition": f"attachment; filename=clean.{'png' if png else 'jpg'}"})
                except ValueError as exc:
                    error = str(exc)
            else:
                looked = look_file(sent.filename, sent.read())
        return render_template("file_tool.html", looked=looked, error=error, topics=TOPICS, upload_code=UPLOAD_CODE)
