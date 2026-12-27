"""ZIP을 프로그램마다 읽는 규칙과 살펴보기. 기대값은 진짜 파이썬 3.13, yauzl 3.4, Go 1.27, PHP 8.3, 자바 21에서 본 것이다."""

import base64
import io
import zipfile

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study96 import BOX
from lab.code_base import HELP
from lab.code_check import check_code
from lab.zip_rules import PROGRAMS, Refused, TooBig, read
from lab.zip_tool import SAMPLE, from_text, look_zip, pack_zip

X = "거절"


def everyone(data):
    out = []
    for name in PROGRAMS:
        try:
            files, stopped = read(name, data)
        except Refused:
            out.append(X)
        else:
            out.append([(n, b and b.decode()) for n, b in files] + ["멈춤"] * stopped)
    return out


ONE = [("a.txt", "one")]
PLAIN = pack_zip(ONE)


@pytest.mark.parametrize("data, told", [
    (PLAIN, [ONE] * 6), (b"GIF89a" + PLAIN, [ONE, ["멈춤"], ONE, X, ONE, []]), (PLAIN + b"tail", [ONE, X, ONE, ONE, ONE, ONE]), (pack_zip(ONE * 2), [ONE * 2] * 6),
    (pack_zip([("a.txt", "one", "b.txt")]), [[("a.txt", None)], ONE, ONE, ONE, ONE, [("b.txt", "one")]]), (pack_zip([*ONE, (None, "two", "b.txt")]), [ONE] * 5 + [[*ONE, ("b.txt", "two")]]),
    (PLAIN + pack_zip([("b.txt", "two")]), [[("b.txt", "two")], ONE, ONE, ONE, [("b.txt", "two")], ONE]), (pack_zip([("../a", "x")]), [[("../a", "x")], ["멈춤"], *[[("../a", "x")]] * 4]), (pack_zip([("a\\b", "x")]), [[("a\\b", "x")], [("a/b", "x")], *[[("a\\b", "x")]] * 4]),
    (PLAIN.replace(b"one", b"two"), [[("a.txt", None)], [("a.txt", "two")], [("a.txt", None)], [("a.txt", "two")], [("a.txt", "two")], [("a.txt", None), "멈춤"]]), (PLAIN[:-1], [X] * 5 + [ONE]), (b"", [X] * 5 + [[]]),
])
def test_what_each_program_reads(data, told):
    got = everyone(data)
    assert got == told


def test_real_zip_reads_the_same():
    """압축까지 한 보통 ZIP은 모두 똑같이 읽는다."""
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("글/a.txt", "가나다" * 500)
        z.writestr("b.bin", bytes(range(256)))
        z.writestr("dir/", "")
    looked = look_zip(box.getvalue())
    assert looked.findings == [] and len(looked.groups) == 1 and len(looked.groups[0].files) == 3


def titles(data):
    return {f.title: f.severity for f in look_zip(data).findings}


def test_findings():
    assert titles(from_text(SAMPLE)) == {"같은 이름의 파일이 둘 이상 있음": "높음", "목록과 파일 앞머리의 이름이 다름": "높음", "목록에 없는 파일이 들어 있음": "높음", "윈도우와 맥에서 한 파일이 되는 이름": "중간"}
    assert titles(PLAIN) == {} and titles(b"GIF89a" + PLAIN)["ZIP 앞에 다른 자료가 붙어 있음"] == "중간" and titles(PLAIN + pack_zip([("b.txt", "two")]))["끝 표시가 둘 이상 있음"] == "높음"
    assert titles(PLAIN.replace(b"one", b"two")) == {"확인값(CRC)이 내용과 다름": "중간"}
    looked = look_zip(pack_zip([("a.env", "password=hunter2hunter2"), ("a.env", "TOKEN=hunter3hunter3")]))
    assert "hunter" not in str(looked)
    for data in (b"", b"hello", PLAIN + b"PK\6\7" + bytes(16), b"PK\5\6" * 30, bytes(2_000_001)):
        with pytest.raises(ValueError):
            look_zip(data)


def test_limits():
    """겹쳐 놓거나 크게 풀리는 ZIP에 오래 매이지 않는다."""
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a", bytes(1_500_000))
    with pytest.raises(TooBig):
        look_zip(box.getvalue())
    with pytest.raises(TooBig):
        look_zip(pack_zip([(f"{n}", "") for n in range(401)]))
    with pytest.raises(TooBig):
        look_zip(overlapped())


def overlapped():
    """자료 하나를 목록의 서른 줄이 함께 가리킨다."""
    one = pack_zip([("a", "a" * 900_000)])
    start = one.rindex(b"PK\1\2")
    line, end = one[start:-22], one[-22:]
    table = line * 30
    return one[:start] + table + end[:8] + (30).to_bytes(2, "little") * 2 + len(table).to_bytes(4, "little") + end[16:]


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/zip").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/zip", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "hidden.js" in page and "ZipInputStream" in page
    sent = client.post("/tools/zip", data={"csrf_token": "t", "file": (io.BytesIO(PLAIN), "a.zip")}).get_data(as_text=True)
    assert "갈리는 곳을 찾지 못했습니다" in sent
    assert tool_for_text(SAMPLE) == tool_for_text(BOX) == tool_for_file("a.zip", base64.b64decode(BOX)) == "zip_tool"
    assert tool_for_file("a.zip", PLAIN) == "file_tool"


def found(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "unpackall"]


@pytest.mark.parametrize("lang, line, code", [
    ("python", 4, "import zipfile\n\ndef add():\n    zipfile.ZipFile(request.files['f']).extractall('x')\n"), ("python", 5, "import zipfile\n\ndef add():\n    with zipfile.ZipFile(request.files['f']) as box:\n        text = box.read('a.txt')\n"), ("python", 4, "import gzip\n\ndef add():\n    return json.loads(gzip.decompress(request.data))\n"),
    ("js", 2, 'app.post("/a", (req, res) => {\n  const text = zlib.gunzipSync(req.body);\n});\n'), ("js", 3, 'app.post("/a", (req, res) => {\n  const zip = new AdmZip(req.file.buffer);\n  zip.extractAllTo("x");\n});\n'),
    ("go", 4, 'func add(w http.ResponseWriter, r *http.Request) {\n\tzr, _ := gzip.NewReader(r.Body)\n\n\tdata, _ := io.ReadAll(zr)\n}\n'), ("java", 3, "void add(MultipartFile file) throws IOException {\n    var zip = new ZipInputStream(file.getInputStream());\n    byte[] data = zip.readAllBytes();\n}\n"),
    ("cs", 3, "public void Add(IFormFile file) {\n    using var zip = new ZipArchive(file.OpenReadStream());\n    zip.ExtractToDirectory(folder);\n}\n"), ("php", 4, "<?php\n$zip = new ZipArchive();\n$zip->open($_FILES['f']['tmp_name']);\n$zip->extractTo('x');\n"),
])
def test_unpacks_without_a_limit(lang, line, code):
    assert found(code, lang) == [line]


@pytest.mark.parametrize("lang, code", [
    *HELP["unpackall"][4].items(), ("python", "import zipfile\n\ndef add():\n    zipfile.ZipFile('a.zip').extractall('x')\n"), ("cs", "public async Task Add(IFormFile file) {\n    if (ZipFile.OpenRead(p).Entries.Count > 3) return;\n    await file.CopyToAsync(stream);\n}\n"),
    ("go", 'func add(w http.ResponseWriter, r *http.Request) {\n\tzr, _ := gzip.NewReader(r.Body)\n\tdata, _ := io.ReadAll(io.LimitReader(zr, 1000))\n}\n'), ("js", 'app.post("/a", (req, res) => {\n  save(user.getData(1));\n});\n'),
])
def test_unpacks_with_a_limit(lang, code):
    assert found(code, lang) == []
