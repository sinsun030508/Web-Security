"""한글 문서 살펴보기와, 문서 서식에 받은 값을 그대로 끼워 넣는 코드 찾기."""

import base64
import zipfile
from io import BytesIO

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study120 import paper
from lab.code_base import HELP
from lab.code_check import check_code
from lab.hwp_read import read_paper
from lab.hwp_tool import line, link, look_paper, make_paper, memo, sample_get, sample_send


def titles(data):
    return {f.title: f.severity for f in look_paper(data).findings}


def script(code):
    return make_paper(line("<hp:t>글</hp:t>"), extra={"Scripts/sourceScripts.js": code.encode("utf-16-le")})


def test_samples():
    assert titles(sample_get()) == {"컴퓨터의 다른 것을 다루는 스크립트가 있음": "높음", "누르면 프로그램이나 명령이 실행되는 링크": "높음", "보이는 주소와 진짜 주소가 다름": "높음", "유명한 주소를 흉내 낸 링크": "높음", "만든 사람이 적혀 있음": "낮음"}
    got = titles(sample_send())
    assert got["지운 글이 변경 내용으로 남아 있음"] == "높음"
    assert got["메모가 남아 있음"] == got["미리 보기에 본문과 다른 글이 있음"] == "중간"


def test_reading():
    p = read_paper(sample_send())
    assert "보라" in p.text and "소득" not in p.text and "소득" in p.deleted[0][2]
    assert p.memos[0][0] == "다온" and "전화로만" in p.memos[0][2] and "전화로만" not in p.text
    assert read_paper(make_paper(line(link("https://a.example/", "여기")))).links == [("여기", "https://a.example/")]


def test_normal_papers_are_quiet():
    text = "마을 도서관은 월요일에 쉽니다."
    assert titles(make_paper(line(f"<hp:t>{text}</hp:t>") + line(link("https://library.example/a", "안내")), preview=f"<{text}>\r\n")) == {}
    # 한글이 처음부터 넣어 두는 빈 함수
    assert titles(script("var Documents = XHwpDocuments;\nfunction OnDocument_New()\n{\n\t//todo : \n}\n")) == {}
    # 글자가 깨진 미리 보기는 본문과 견주지 않는다
    assert titles(make_paper(line("<hp:t>글</hp:t>"), preview="\u4100\u6200\u6300\u6400\u6500\u6600\u6700\u6800")) == {}


@pytest.mark.parametrize("data, title, severity", [
    (make_paper(line(link("\\\\files.example\\a\\b.hwp", "열기"))), "누르면 윈도우 로그인이 나가는 링크", "높음"),
    (script("function OnDocument_Open()\n{\n\tHAction.Run('Print');\n}\n"), "스크립트가 있음", "중간"),
    (make_paper(line("<hp:t>글</hp:t>"), extra={"BinData/image1.eps": "%!PS-Adobe-3.0"}), "EPS 그림이 있음", "높음"),
])
def test_finds(data, title, severity):
    assert titles(data).get(title) == severity


def test_left_words_are_covered():
    shown = str(look_paper(make_paper(line(memo("다온", "2029", "가람에게는비밀")), preview="하람의전화번호는공개금지", who="다온")))
    assert "가람에게는비밀" not in shown and "하람의전화번호는공개금지" not in shown
    assert "하람" not in str(look_paper(base64.b64decode(paper())).findings)


@pytest.mark.parametrize("data", [b"", b"PK\x03\x04", b"PK\x03\x04application/hwp+zip", sample_send()[:900], b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"HWP Document File" * 100, b"HWP Document File V3.00"])
def test_broken(data):
    with pytest.raises(ValueError):
        look_paper(data)


def test_routes():
    box = base64.b64encode(sample_send()).decode()
    assert tool_for_text(box) == tool_for_text(paper()) == "hwp_tool" and tool_for_file("공고.hwpx", sample_send()) == "hwp_tool"
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/hangul").status_code == 200
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/hangul", data={"csrf_token": "t", "sample": "get"}).text
    assert "ActiveXObject" in page and "연습용이라" not in page  # 주석은 빼고 보여 준다
    assert "sev-높음" in client.post("/tools/hangul", data={"csrf_token": "t", "file": (BytesIO(sample_send()), "a.hwpx")}).text
    assert "한글 문서(.hwpx, .hwp)를 고르거나" in client.post("/tools/hangul", data={"csrf_token": "t", "text": "안녕"}).text


def test_remake_code_empties_the_preview(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "원본.hwpx").write_bytes(sample_send())
    exec(next(f.good for f in look_paper(sample_send()).findings if f.good), {})
    with zipfile.ZipFile("보낼것.hwpx") as new:
        assert new.read("Preview/PrvText.txt") == b"" and new.namelist()[0] == "mimetype"
        assert "보라" in new.read("Contents/section0.xml").decode()


OPEN = {"python": 'page = box.read("word/document.xml").decode()\n', "js": "let page = await zip.file('word/document.xml').async('string');\n", "php": "<?php\n$page = $zip->getFromName('word/document.xml');\n",
        "java": 'String page = read(zip, "word/document.xml");\n', "kotlin": 'var page = read(zip, "word/document.xml")\n', "cs": 'var page = Read(archive, "word/document.xml");\n', "ruby": 'page = zip.read("word/document.xml")\n', "go": 'page := files["word/document.xml"]\n'}


@pytest.mark.parametrize("lang, row", [
    ("python", 'page = page.replace("{{이름}}", name)'), ("js", "page = page.replace(/{{name}}/g, req.body.name);"), ("js", "page = page.replace('{name}', name);"), ("php", "$page = str_replace('{{name}}', $row['name'], $page);"),
    ("java", 'page = page.replace("${name}", form.getName());'), ("kotlin", 'page = page.replace("{{name}}", form.name)'), ("cs", 'page = page.Replace("{{name}}", form.Name);'),
    ("ruby", 'page = page.gsub("{{name}}", params[:name])'), ("go", 'page = strings.ReplaceAll(page, "{{name}}", name)')])
def test_code(lang, row):
    assert "docfill" in [i.key for i in check_code(OPEN[lang] + row, lang=lang).issues]


@pytest.mark.parametrize("lang, row", [
    ("python", 'page = page.replace("{{이름}}", escape(name))'), ("python", 'name = escape(name)\npage = page.replace("{{이름}}", name)'), ("python", 'page = page.replace("{{이름}}", "없음")'), ("python", 'page = page.replace("a b", name)'),
    ("php", "$page = str_replace('{{hours}}', (string) (int) $row['hours'], $page);"), ("go", 'page = strings.ReplaceAll(page, "{{n}}", strconv.Itoa(n))')])
def test_code_quiet(lang, row):
    assert "docfill" not in [i.key for i in check_code(OPEN[lang] + row, lang=lang).issues]


def test_code_needs_a_document():
    assert "docfill" not in [i.key for i in check_code('page = page.replace("{{이름}}", name)', lang="python").issues]


def test_help_examples_are_quiet():
    for lang, good in HELP["docfill"][4].items():
        assert not check_code(good, lang=lang).issues, lang
