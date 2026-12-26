"""파일 이름의 규칙과 살펴보기, 확장자를 허술하게 보는 코드. 서버와 내려받기의 기대값은 진짜 Apache 2.4, nginx 1.24, 크로미움 159에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study84 import NAMES
from lab.code_base import HELP
from lab.code_check import check_code
from lab.filename_tool import SAMPLE, checks_of, look_names, marked, names_in
from lab.name_rules import apache_runs_any, apache_runs_last, apache_type, download_name, nginx_runs, nginx_type, seen, windows_name

RLO, ZERO = "\u202e", "\u200b"


@pytest.mark.parametrize("name, in_any, in_last, in_nginx", [
    ("a.php", True, True, True), ("a.php.jpg", True, False, False), ("a.PHP", True, False, False), ("a.phtml", False, True, False), ("a.php.", True, False, False), ("a.php5", False, False, False), (".php", False, False, True), ("..php", False, True, True),
    ("a.php ", False, False, False), ("a.php\n", False, False, True), ("a.jpg\n.php", True, True, True), ("a.p" + RLO + "hp", False, False, False), ("php", False, False, False), ("a.php;.jpg", False, False, False),
])
def test_who_runs_it(name, in_any, in_last, in_nginx):
    assert (apache_runs_any(name), apache_runs_last(name), nginx_runs(name)) == (in_any, in_last, in_nginx)


@pytest.mark.parametrize("name, apache, nginx", [
    ("a.html.abc", "text/html", ""), ("a.html.jpg", "image/jpeg", "image/jpeg"), ("a.JPG", "image/jpeg", "image/jpeg"), (".html", "", ""), ("...jpg", "", ""), ("a.svg.", "image/svg+xml", ""), ("a.csv", "text/csv", ""), ("a", "", ""),
])
def test_kinds(name, apache, nginx):
    assert (apache_type(name), nginx_type(name)) == (apache, nginx)


@pytest.mark.parametrize("name, saved", [
    ("a.txt", "a.txt"), ("../../a.txt", "_.._a.txt"), ("a.", "a"), ("a ", "a_"), (" a.txt", "_a.txt"), ("a. . ", "a. ._"), ("photo" + RLO + "gnp.exe", "photo_gnp.exe"), ("a" + ZERO + ".txt", "a_.txt"), ("~a.txt", "_a.txt"), (".bashrc", "bashrc"), ("...", "download"), ("a:b*?.txt", "a_b__.txt"),
])
def test_download_names(name, saved):
    assert download_name(name) == saved


@pytest.mark.parametrize("name, saved", [
    ("a.php.", "a.php"), ("a.php . .", "a.php"), ("a.php::$DATA", "a.php"), ("a.php:b.jpg", "a.php"), ("..\\..\\web.config", "web.config"), ("CON", None), ("nul.txt", None), ("com1.jpg", None), ("CONSOLE.txt", "CONSOLE.txt"), ("a?.txt", None), ("...", None), ("a.txt", "a.txt"),
])
def test_windows_names(name, saved):
    assert windows_name(name)[0] == saved


def test_how_it_looks_and_checks():
    assert seen("이력서_" + RLO + "fdp.scr") == "이력서_rcs.pdf" and seen("a" + RLO + "cba\u202cd") == "aabcd" and marked("a" + RLO + ZERO + "\n") == "a‹U+202E›‹U+200B›‹U+000A›"
    assert [[c[1] for c in checks_of(n)] for n in ("a.jpg", "a.jpg.php", "a.php.jpg", "a")] == [[True] * 4, [False, True, True, False], [True, False, True, True], [False, False, False, True]]
    assert names_in('Content-Disposition: form-data; name="f"; filename="a \\"b\\".php"\nx; filename=b.jpg') == ['a "b".php', "b.jpg"]


def found(*names):
    return {f.title: f.severity for f in look_names("\n".join(names)).findings}


@pytest.mark.parametrize("name, title, severity", [
    ("a" + RLO + "fdp.scr", "보이는 이름과 진짜 이름이 다름", "높음"), ("a" + ZERO + ".jpg", "보이지 않는 문자가 든 이름", "중간"), ("../a.jpg", "폴더 밖으로 나가는 이름", "높음"), (".htaccess", "서버의 설정이 되는 이름", "높음"), ("web.config.", "서버의 설정이 되는 이름", "높음"), ("a.jpg.php", "서버가 실행할 수 있는 확장자", "높음"),
    ("a.aspx", "서버가 실행할 수 있는 확장자", "높음"), ("a.php.jpg", "가운데에 숨은 실행 확장자", "중간"), ("a.php::$DATA", "윈도우에 저장하면 달라지는 확장자", "높음"), ("aux.jpg", "윈도우에서 만들 수 없는 이름", "낮음"), ("a.pdf.exe", "문서인 척하는 실행 파일", "높음"), ("setup.exe", "누르면 실행되는 파일", "중간"),
    ("a.html.abc", "브라우저가 페이지로 여는 이름", "중간"), ("a.svg", "브라우저가 페이지로 여는 이름", "중간"),
])
def test_findings(name, title, severity):
    assert found(name).get(title) == severity


def test_quiet_names():
    assert not found("가족사진.jpg", "report v1.2.pdf", "my.photo.2028.png", "이력서 최종.hwp", "README", "a.php_.jpg")
    with pytest.raises(ValueError):
        look_names(" \n")


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/filename").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/filename", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "지원서_rcs.pdf" in page and "sev-높음" in page and RLO not in page.split("</form>")[-1]
    assert tool_for_text(SAMPLE) == tool_for_text(NAMES) == tool_for_file("a.txt", SAMPLE.encode()) == "filename_tool"
    assert tool_for_text("www.shop.example\napi.shop.example") != "filename_tool"


BAD = {
    "python": 'def up():\n    f = request.files["photo"]\n    if ".jpg" not in f.filename:\n        abort(400)\n', "js": "app.post('/u', (req, res) => {\n  if (!/\\.(jpg|png)/i.test(req.file.originalname)) return res.sendStatus(400);\n});\n",
    "php": "<?php\n$ext = explode('.', $_FILES['p']['name'])[1];\n", "java": 'void up(MultipartFile file) {\n    String name = file.getOriginalFilename();\n    if (!name.contains(".jpg")) return;\n}\n', "go": 'func up(w http.ResponseWriter, r *http.Request) {\n\t_, h, _ := r.FormFile("p")\n\text := strings.Split(h.Filename, ".")[1]\n}\n',
    "ruby": 'def up\n  name = params[:photo].original_filename\n  return unless name =~ /\\.(jpg|png)/\nend\n', "cs": 'public IActionResult Up(IFormFile file) {\n    if (!file.FileName.Contains(".jpg")) return BadRequest();\n}\n',
}


@pytest.mark.parametrize("lang", BAD)
def test_loose_ending_checks(lang):
    assert [i.key for i in check_code(BAD[lang], lang=lang).issues].count("extcheck") == 1
    assert "extcheck" not in [i.key for i in check_code(HELP["extcheck"][4][lang], lang=lang).issues]


@pytest.mark.parametrize("lang, code", [
    ("js", "if (!/\\.(jpg|png)$/i.test(req.file.originalname)) return;\n"), ("python", 'f = request.files["p"]\nif not f.filename.endswith(".jpg"):\n    abort(400)\n'), ("js", "if (link.name.includes('.jpg')) show(link);\n"), ("js", "const a = file.originalname.split('.').pop();\n"),
    ("js", "const f = req.files[0];\nif (/<img.*\\.gif/.test(clip.getData('text/html'))) x();\n"),
])
def test_code_that_is_fine(lang, code):
    assert "extcheck" not in [i.key for i in check_code(code, lang=lang).issues]
