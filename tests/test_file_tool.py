import io
import random
import struct
import time
import zipfile
import zlib

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.file_tool import find_kind, look_file, sample, strip_photo


def titles(name, data):
    return [i.title for i in look_file(name, data).issues]


def pack(files, **extra):
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in files.items():
            z.writestr(name, body)
    return box.getvalue()


def jpeg(*parts, scan=b"\x12\xff\x00\x34\xff\xd0\x56", after=b""):
    body = b"".join(b"\xff" + bytes([mark]) + struct.pack(">H", len(data) + 2) + data for mark, data in parts)
    return b"\xff\xd8" + body + b"\xff\xda\0\x04ab" + scan + b"\xff\xd9" + after


@pytest.mark.parametrize("data,kind", [
    (b"\xff\xd8\xff\xe0", "JPEG 그림"), (b"RIFF\0\0\0\0WEBPVP8 ", "WebP 그림"), (b"MZ\x90", "실행 파일"), (b"<?xml version='1.0'?>\n<!-- a --><svg xmlns=''>", "SVG 그림"), (b"\n<!DOCTYPE html><p>", "HTML 페이지"),
    ("안녕".encode(), "글"), (b"a\0b", "알 수 없는 바이너리"), (b"", "빈 파일"), (b"L\0\0\0\x01\x14\x02\0", "바로가기"), (pack({"[Content_Types].xml": "", "word/document.xml": ""}), "오피스 문서"), (pack({"a.txt": ""}), "ZIP 압축"),
])
def test_kinds(data, kind):
    assert find_kind(data) == kind


def test_sample_photo_and_cleaning():
    looked = look_file(*sample())
    assert dict(looked.facts)["찍은 곳"] == "위도 37.57, 경도 126.98 근처"
    assert {i.title for i in looked.issues} == {"사진에 찍은 곳이 남아 있음", "서버에서 실행되는 코드가 들어 있음", "그림이 끝난 뒤에 다른 내용이 붙어 있음"}
    cleaned = look_file("a.png", strip_photo(sample()[1]))
    assert not cleaned.issues and not cleaned.facts and cleaned.kind == "PNG 그림"


def test_cleaning_a_jpeg_keeps_the_picture_and_colors():
    data = jpeg((0xE0, b"JFIF\0"), (0xE1, b"Exif\0\0II*\0"), (0xE2, b"ICC_PROFILE\0\1\1abc"), (0xE2, b"MPF\0"), (0xED, b"Photoshop"), (0xFE, b"secret"), (0xDB, b"q" * 65), after=b"PK\x03\x04" + b"a" * 30)
    cleaned = strip_photo(data)
    assert cleaned == jpeg((0xE0, b"JFIF\0"), (0xE2, b"ICC_PROFILE\0\1\1abc"), (0xDB, b"q" * 65))
    assert "그림이 끝난 뒤에 다른 내용이 붙어 있음" in titles("a.jpg", data) and titles("a.jpg", cleaned) == []
    with pytest.raises(ValueError):
        strip_photo(b"\xff\xd8\xff\xe0")
    with pytest.raises(ValueError):
        strip_photo(b"GIF89a")


@pytest.mark.parametrize("name,data,title", [
    ("a.png", b"MZ\x90\0", "확장자와 진짜 종류가 다름"), ("안내문.pdf.exe", b"MZ\x90\0", "이름이 진짜 확장자를 숨김"), ("cod\u202egpj.exe", b"MZ", "이름이 거꾸로 보이게 꾸며짐"),
    ("shell.php.jpg", jpeg(), "서버에서 실행되는 이름"), ("a.gif", b"GIF89a<?php system($_GET[1]);", "서버에서 실행되는 코드가 들어 있음"), ("a.svg", b"<svg onload=alert(1)>", "스크립트가 들어 있음"),
    ("a.svg", b"<!DOCTYPE svg [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><svg>", "서버의 파일을 읽게 함"), ("a.lnk", b"L\0\0\0\x01\x14\x02\0", "바로가기 파일"),
    ("a.zip", pack({"../../app.py": "x"}), "폴더 밖에 쓰려는 이름(Zip Slip)"), ("a.zip", pack({"문서.pdf.scr": "x"}), "압축 안의 이름이 진짜 확장자를 숨김"), ("a.zip", pack({"a.vbs": "x"}), "압축 안에 실행되는 파일이 있음"),
    ("a.docm", pack({"[Content_Types].xml": "", "word/vbaProject.bin": "x"}), "문서에 매크로가 있음"),
    ("a.docx", pack({"[Content_Types].xml": "", "word/_rels/settings.xml.rels": '<Relationship Id="1" Type="http://x/attachedTemplate" Target="http://a.test/t.dotm" TargetMode="External"/>'}), "문서가 바깥에서 내용을 받아 옴"),
    ("a.docx", pack({"[Content_Types].xml": "", "docProps/core.xml": "<dc:creator>홍길동</dc:creator>"}), "문서에 만든 사람의 정보가 있음"),
    ("a.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + "_VBA_PROJECT".encode("utf-16-le"), "문서에 매크로가 있음"),
    ("a.hwp", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1HWP Document File" + "BIN0001.eps".encode("utf-16-le"), "한글 문서에 EPS 그림이 있음"),
    ("a.pdf", b"%PDF-1.7 << /S /J#61vaScript /JS (x) >>", "PDF 안에 스크립트가 있음"), ("a.pdf", b"%PDF-1.7 << /S /Launch >>", "PDF가 프로그램을 실행하려 함"),
    ("a.pdf", b"%PDF-1.7 << /Filter /FlateDecode >>\nstream\n" + zlib.compress(b"1 0 obj << /S /JavaScript /JS (x) >>") + b"\nendstream", "PDF 안에 스크립트가 있음"),
])
def test_dangers(name, data, title):
    assert title in titles(name, data)


@pytest.mark.parametrize("name,data", [
    ("a.jpg", jpeg()), ("a.txt", "안녕하세요".encode()), ("a.zip", pack({"a/b.txt": "x", "a..b/c": "y"})), ("a.pdf", b"%PDF-1.7 << /Type /Page >>"), ("a.svg", b"<svg><path d='M0 0'/></svg>"), ("a.csv", b"a,b\n"), ("파일", b"a"),
    ("a.docx", pack({"[Content_Types].xml": "", "word/_rels/document.xml.rels": '<Relationship Id="1" Type="http://x/hyperlink" Target="http://a.test/" TargetMode="External"/>'})),
])
def test_ordinary_files_are_quiet(name, data):
    assert titles(name, data) == []


def test_zip_link_and_bomb():
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("link")
        info.external_attr = 0o120777 << 16
        z.writestr(info, "/etc/passwd")
        for n in range(3):
            z.writestr(f"{n}", b"\0" * 40_000_000)
    found = titles("a.zip", box.getvalue())
    assert "다른 곳을 가리키는 링크가 들어 있음" in found and "풀면 엄청나게 커지는 압축(압축 폭탄)" in found


def test_pdf_author_in_octal():
    assert ("만든 사람", "홍") in look_file("a.pdf", rb"%PDF-1.7 << /Author (\376\377\326M) >>").facts


def test_broken_and_large():
    dice = random.Random(7)
    for name, base in (sample(), ("a.docx", pack({"[Content_Types].xml": "a", "docProps/core.xml": "b"})), ("a.jpg", jpeg((0xE1, b"Exif\0\0" + sample()[1][53:180]))), ("a.pdf", b"%PDF /FlateDecode stream\n" + zlib.compress(b"obj") + b" /Author (a)")):
        for _ in range(300):
            data = bytearray(base)
            for _ in range(dice.randint(1, 8)):
                data[dice.randrange(4, len(data))] = dice.randrange(256)
            look_file(name, bytes(data))
            try:
                strip_photo(bytes(data))
            except ValueError:
                pass
    began = time.perf_counter()
    for name, data in (("a.pdf", b"%PDF" + b"stream" * 500_000), ("a.pdf", b"%PDF" + b"/Author (" * 300_000), ("a.jpg", b"\xff\xd8" + b"\xff\xe1\0\x02" * 700_000), ("a.jpg", b"\xff\xd8" + b"\xff" * 3_000_000), ("a.svg", b"<!--" * 700_000),
                       ("a.svg", b"<svg " + b" on" * 900_000), ("a.pdf", b"%PDF /FlateDecode stream\n" + zlib.compress(b"obj" + b"\0" * 9_000_000) * 200), ("a" + " " * 100_000 + "x", b"a"), ("a.webp", b"RIFF\xff\xff\xff\xffWEBP" + b"\0" * 3_000_000)):
        look_file(name, data)
    assert time.perf_counter() - began < 12


def test_page(client):  # noqa: F811
    page = send(client, "/tools/file", sample="1").text
    assert "위도 37.57" in page and "카메라" in page
    page = send(client, "/tools/file", file=(io.BytesIO(b"MZ\x90"), "<b>.png")).text
    assert "확장자와 진짜 종류가 다름" in page and "<b>.png" not in page
    cleaned = send(client, "/tools/file", clean="1", file=(io.BytesIO(sample()[1]), "a.png"))
    assert cleaned.mimetype == "image/png" and b"<?php" not in cleaned.data and "attachment" in cleaned.headers["Content-Disposition"]
    assert "골라 주세요" in send(client, "/tools/file").text and "/tools/file" in client.get("/tools").text
    assert "JPEG와 PNG" in send(client, "/tools/file", clean="1", file=(io.BytesIO(b"GIF89a"), "a.gif")).text
