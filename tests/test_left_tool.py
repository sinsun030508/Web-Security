"""보낼 문서에 남은 것 살펴보기와, 숨겨서 내보내는 코드 검사를 확인한다. 공개 문서 3,520개와 견주는 일은 openpyxl, python-docx, python-pptx로 따로 했다."""

import base64
import io
import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.code_base import HELP
from lab.code_check import check_code
from lab.left_tool import OPEN, REL, S, from_base64, look_document, make_excel, make_word, pack, sample_excel, sample_word
from lab.office_read import Book, Package, column

P = f'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="{REL}"'


def titles(data):
    return {f.title: f.severity for f in look_document(data).findings}


def run(text, look="", kind="t"):
    return f"<w:p><w:r>{'<w:rPr>' + look + '</w:rPr>' if look else ''}<w:{kind}>{text}</w:{kind}></w:r></w:p>"


def book(extra=None, links=(), sheets=(("표", "visible", [["a", 1]], ()),)):
    return make_excel(sheets, extra=extra, links=links)


def slides(shapes="", show="", notes="", more=None, links=()):
    parts = {"ppt/presentation.xml": (OPEN + "presentationml.presentation.main+xml", f'<p:presentation {P}><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/></p:presentation>'),
             "ppt/slides/slide1.xml": (OPEN + "presentationml.slide+xml", f"<p:sld {P} {show}><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld></p:sld>"), **(more or {})}
    rows = [("ppt/presentation.xml", "rId1", "slide", "slides/slide1.xml"), *links]
    if notes:
        parts["ppt/notesSlides/notesSlide1.xml"] = (OPEN + "presentationml.notesSlide+xml", f'<p:notes {P}><p:cSld><p:spTree>{shape(notes)}<p:sp><p:nvSpPr><p:nvPr><p:ph type="sldNum"/></p:nvPr></p:nvSpPr><a:t>12</a:t></p:sp></p:spTree></p:cSld></p:notes>')
        rows.append(("ppt/slides/slide1.xml", "rId2", "notesSlide", "../notesSlides/notesSlide1.xml"))
    return pack("ppt/presentation.xml", parts, rows)


def shape(text, x=0):
    return f'<p:sp><p:spPr><a:xfrm><a:off x="{x}" y="0"/><a:ext cx="100" cy="100"/></a:xfrm></p:spPr><p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>'


def test_samples():
    word, excel = titles(sample_word()), titles(sample_excel())
    assert word == {"지운 글이 변경 내용으로 남아 있음": "높음", "받아들이지 않은 고침이 남아 있음": "중간", "메모가 남아 있음": "중간", "만든 사람이 적혀 있음": "낮음"}
    assert excel == {"숨긴 시트에 자료가 있음": "높음", "만든 사람이 적혀 있음": "낮음"}
    shown = str([f.proof for f in look_document(sample_word()).findings] + [f.proof for f in look_document(sample_excel()).findings])
    assert "380" not in shown and "010-0000" not in shown and "다온" in shown


@pytest.mark.parametrize("body, found", [
    (run("그냥 글"), {}), (run("숨긴 글", "<w:vanish/>"), {"숨긴 글자가 있음": "중간"}), (run("보이는 글", '<w:vanish w:val="0"/>'), {}), (run("|", "<w:vanish/>"), {}),
    ('<w:p><w:del w:author="a"><w:r><w:delText>x y</w:delText></w:r></w:del></w:p>', {"지운 글이 변경 내용으로 남아 있음": "높음"}), ('<w:p><w:del w:author="a"/></w:p>', {}),
    ('<w:p><w:moveFrom w:author="a"><w:r><w:t>x</w:t></w:r></w:moveFrom></w:p>', {"받아들이지 않은 고침이 남아 있음": "중간"}),
])
def test_word_text(body, found):
    assert titles(make_word(body)) == found


def test_settings_of_word():
    w = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    parts = {"word/document.xml": (OPEN + "wordprocessingml.document.main+xml", f"<w:document {w}/>"), "word/settings.xml": (OPEN + "wordprocessingml.settings+xml", f'<w:settings {w}><w:documentProtection w:edit="readOnly" w:enforcement="1"/></w:settings>')}
    links = [("word/document.xml", "rId1", "settings", "settings.xml"), ("word/settings.xml", "rId1", "attachedTemplate", "file:///C:/Users/kim/a.dotx")]
    found = look_document(pack("word/document.xml", parts, links)).findings
    assert [f.title for f in found] == ["편집을 막은 것은 자물쇠가 아님", "내 컴퓨터나 사내망의 경로가 남아 있음"] and "Users/kim" in found[1].proof[0]


@pytest.mark.parametrize("sheets, found", [
    ([("a", "visible", [["x"]], ()), ("b", "hidden", [], ())], {}), ([("a", "visible", [["x"]], ()), ("b", "hidden", [["y"]], ())], {"숨긴 시트에 자료가 있음": "높음"}),
    ([("a", "visible", [["x"], ["y"]], (2,))], {"숨긴 줄이나 열에 값이 있음": "중간"}), ([("a", "visible", [["x"], []], (2,))], {}),
])
def test_hidden_cells(sheets, found):
    assert titles(make_excel(sheets)) == found


def test_very_hidden_is_told_apart():
    looked = look_document(make_excel([("a", "visible", [["x"]], ()), ("b", "veryHidden", [["y"]], ())]))
    assert "아주 숨김" in looked.findings[0].why and looked.sheets[1][1] == "아주 숨김"


@pytest.mark.parametrize("path, kind, body, links, title, severity", [
    ("xl/pivotCache/pivotCacheRecords1.xml", "spreadsheetml.pivotCacheRecords+xml", f"<pivotCacheRecords {S}><r/><r/></pivotCacheRecords>", (), "피벗 표의 원본 자료가 함께 들어 있음", "중간"),
    ("xl/connections.xml", "spreadsheetml.connections+xml", f'<connections {S}><connection id="1"><dbPr connection="Server=db;User ID=a;Password=Zq7CanaryX9k2Lm4"/></connection></connections>', (), "데이터베이스에 붙는 비밀번호가 적혀 있음", "높음"),
    ("xl/connections.xml", "spreadsheetml.connections+xml", f'<connections {S}><connection id="1"><dbPr connection="Server=db;Integrated Security=SSPI"/></connection></connections>', (), "바깥 자료에 붙는 방법이 적혀 있음", "낮음"),
    ("xl/externalLinks/externalLink1.xml", "spreadsheetml.externalLink+xml", f'<externalLink {S}><externalBook><sheetDataSet><sheetData><row r="1"><cell r="A1"><v>77</v></cell></row></sheetData></sheetDataSet></externalBook></externalLink>', (("xl/externalLinks/externalLink1.xml", "rId1", "externalLinkPath", "file:///C:/Users/kim/a.xlsx"),), "다른 파일에서 가져온 값과 그 경로가 남아 있음", "중간"),
    ("xl/comments1.xml", "spreadsheetml.comments+xml", f'<comments {S}><authors><author>kim</author></authors><commentList><comment ref="A1" authorId="0"><text><t>too high</t></text></comment></commentList></comments>', (), "메모가 남아 있음", "중간"),
    ("xl/media/old.png", "", b"\x89PNG", (), "쓰지 않는 그림이 파일에 남아 있음", "낮음"),
])
def test_parts_of_excel(path, kind, body, links, title, severity):
    data = book({path: (OPEN + kind if kind else "", body)}, links)
    assert titles(data) == {title: severity} and "Zq7CanaryX9k2Lm4" not in str(look_document(data))


def test_blank_format_and_protection():
    style = f'<styleSheet {S}><numFmts><numFmt numFmtId="170" formatCode=";;;"/></numFmts><cellXfs><xf numFmtId="0"/><xf numFmtId="170"/></cellXfs></styleSheet>'
    sheet = f'<worksheet {S}><sheetData><row r="1"><c r="B1" s="1"><v>5</v></c></row></sheetData><sheetProtection sheet="1"/></worksheet>'
    data = book({"xl/styles.xml": (OPEN + "spreadsheetml.styles+xml", style), "xl/worksheets/sheet1.xml": (OPEN + "spreadsheetml.worksheet+xml", sheet)})
    assert titles(data) == {"보이지 않게 꾸민 칸이 있음": "중간", "시트 보호는 자물쇠가 아님": "낮음"}


@pytest.mark.parametrize("data, title", [
    (slides(shape("hello")), ""), (slides(shape("hello"), 'show="0"'), "숨긴 슬라이드가 있음"), (slides(shape("hello"), notes="say this"), "발표자 노트가 남아 있음"), (slides(shape("hello"), notes=" "), ""), (slides(shape("hello", 9_200_000)), "슬라이드 바깥에 둔 것이 있음"),
])
def test_slides(data, title):
    assert list(titles(data)) == ([title] if title else [])


@pytest.mark.parametrize("edge, found", [('l="30000" r="20000"', True), ('l="100"', False), ("", False)])
def test_cropped_picture(edge, found):
    picture = f'<p:pic><p:blipFill><a:blip r:embed="rId5"/><a:srcRect {edge}/></p:blipFill><p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="9" cy="9"/></a:xfrm></p:spPr></p:pic>'
    looked = look_document(slides(picture, more={"ppt/media/image1.png": ("", b"\x89PNG")}, links=[("ppt/slides/slide1.xml", "rId5", "image", "../media/image1.png")]))
    assert [f.title for f in looked.findings] == (["잘라 낸 그림의 나머지가 남아 있음"] if found else [])
    assert not found or looked.findings[0].proof == ["image1.png: 50%를 가림"]


def test_book_behind_a_chart():
    small, big = make_excel([("a", "visible", [["x"]], ())]), make_excel([("a", "visible", [["x"]], ()), ("b", "visible", [["y"], ["z"]], ())])
    for inside, severity in ((small, "낮음"), (big, "중간")):
        found = look_document(slides(shape("a"), more={"ppt/embeddings/Book1.xlsx": ("", inside)})).findings
        assert [(f.title, f.severity) for f in found] == [("표나 차트 뒤에 원본 파일이 들어 있음", severity)]
    assert "시트 2개, 값 3개" in found[0].proof[0]


def test_reading():
    assert [column(w) for w in ("A1", "Z9", "AA1", "XFD1", "1")] == [1, 26, 27, 16384, 0]
    got = Book(Package(sample_excel()))
    assert [(s.name, s.state, s.count) for s in got.sheets] == [("부서별 인원", "visible", 6), ("원본", "hidden", 12), ("작업용", "veryHidden", 2)]


def test_entities_are_not_read():
    data = pack("word/document.xml", {"word/document.xml": (OPEN + "wordprocessingml.document.main+xml", '<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>')})
    looked = look_document(data)
    assert not looked.findings and "읽지 못한 부분이 1개" in looked.notes[0]


def test_broken_files():
    rng = random.Random(3)
    for data in (sample_word(), sample_excel(), slides(shape("a"), notes="b")):
        for _ in range(80):
            broken = bytearray(data)
            for _ in range(rng.randint(1, 8)):
                broken[rng.randrange(len(broken))] = rng.randrange(256)
            try:
                look_document(bytes(broken))
            except ValueError:
                pass
    for data in (b"hello", b"PK\x03\x04", b"\xd0\xcf\x11\xe0" + bytes(600), b""):
        with pytest.raises(ValueError):
            look_document(data)


@pytest.mark.parametrize("data", [
    make_word("<w:p>" * 20_000 + "</w:p>" * 20_000), make_word(run("a", "<w:vanish/>") * 30_000), make_excel([("a", "hidden", [["x"] * 26] * 8000, range(1, 8000))]), make_word("<w:p/>" * 1_000_000),
])
def test_never_slow(data):
    start = time.perf_counter()
    look_document(data)
    assert time.perf_counter() - start < 6


def test_known_by_any_tool():
    assert tool_for_text(base64.encodebytes(sample_word()).decode()) == tool_for_text(base64.encodebytes(sample_excel()).decode()) == "left_tool"


@pytest.mark.parametrize("cut", range(3))
def test_every_byte_of_pasted_text_is_kept(cut):
    """끝을 채우는 `=`까지 읽는다. 마지막 한두 바이트가 빠지면 ZIP의 목록을 못 찾는다."""
    data = make_word(run("a" * 50 + "b" * cut))[:]
    for extra in range(3):
        whole = data[:-2] + bytes([extra, 0]) + b"x" * extra  # 뒤에 붙는 설명의 길이
        assert from_base64(base64.encodebytes(whole).decode()) == whole and Package(whole).kind == "워드 문서"


def test_screen():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/leftover").status_code == 200
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    for name in ("word", "excel"):
        assert "sev-높음" in client.post("/tools/leftover", data={"csrf_token": "t", "sample": name}).text
    page = client.post("/tools/leftover", data={"csrf_token": "t", "file": (io.BytesIO(slides(shape("a"), notes="secret plan")), "a.pptx")}).text
    assert "발표자 노트" in page and "secret" not in page


def flagged(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.title == HELP["hidesheet"][0]]


@pytest.mark.parametrize("lang, code, lines", [
    ("python", "from openpyxl import Workbook\nraw = book.create_sheet('원본')\nraw.sheet_state = 'hidden'\n", [3]), ("python", "from openpyxl import Workbook\nsheet.column_dimensions['D'].hidden = True  # 전화번호\n", [2]),
    ("python", "from openpyxl import Workbook\nlists = book.create_sheet('codes')\nlists.sheet_state = 'hidden'\n", []), ("python", "from openpyxl.worksheet.datavalidation import DataValidation\nraw = book.create_sheet('원본')\nraw.sheet_state = 'hidden'\n", []),
    ("python", "raw.sheet_state = 'hidden'  # 원본\n", []), ("python", "import xlsxwriter\nws = book.add_worksheet('customers')\nws.very_hidden()\n", [3]),
    ("js", "import ExcelJS from 'exceljs';\nconst c = [\n  { header: 'a', key: 'cost', hidden: true },\n];\n", [3]), ("js", "import ExcelJS from 'exceljs';\nconst raw = book.addWorksheet('rawData', { state: 'veryHidden' });\n", [2]), ("js", "const c = [{ key: 'cost', hidden: true }];\n", []),
    ("php", "<?php\nuse PhpOffice\\PhpSpreadsheet\\Spreadsheet;\n$sheet->setCellValue('D1', '전화');\n$sheet->getColumnDimension('D')->setVisible(false);\n", [4]),
    ("java", "import org.apache.poi.ss.usermodel.*;\nclass A { void b() {\n  Sheet s = book.createSheet(\"salary\");\n  book.setSheetHidden(1, true);\n} }\n", [4]), ("kotlin", "import org.apache.poi.ss.usermodel.*\nfun a() {\n  sheet.setColumnHidden(PHONE, true)\n}\n", [3]),
    ("cs", "using OfficeOpenXml;\nclass A { void B() {\n  sheet.Cells[1, 4].Value = \"원가\";\n  sheet.Column(4).Hidden = true;\n} }\n", [4]), ("ruby", "require 'caxlsx'\nPackage = Axlsx::Package\nbook.add_worksheet(name: 'salary', state: :hidden)\n", [3]),
    ("go", "package a\nimport \"github.com/xuri/excelize/v2\"\nfunc b() {\n\tf.SetColVisible(\"Sheet1\", \"D\", false) // phone\n}\n", [4]),
])
def test_hiding_instead_of_leaving_out(lang, code, lines):
    assert flagged(code, lang) == lines


@pytest.mark.parametrize("lang", HELP["hidesheet"][4])
def test_good_examples(lang):
    assert not check_code(HELP["hidesheet"][4][lang], lang=lang).issues
