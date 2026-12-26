"""받은 파일을 여는 방법과, 올린 사람이 적은 종류를 돌려주는 코드. 규칙의 기대값은 진짜 크로미움 159에서 본 것이다."""

import io

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study81 import TRAFFIC
from lab.code_base import HELP
from lab.code_check import check_code
from lab.mime_rules import HTML, IMAGE, SAVE, TEXT, XML, called, halted, kind_of, opened, pictured, saved
from lab.mime_tool import SAMPLE, look_mime, split

PAGE, GIF, NO = b"<html><script>1</script>", b"GIF89a\x01\x00", "nosniff"


@pytest.mark.parametrize("given, sniff, body, how, kind", [
    (None, None, PAGE, HTML, "text/html"), (None, NO, PAGE, TEXT, "text/plain"), ("", None, b" \n<!-- x -->", HTML, "text/html"), ("foo", None, b"<P>x", HTML, "text/html"), ("*/*", NO, PAGE, TEXT, "text/plain"),
    ("unknown/unknown", NO, PAGE, SAVE, "application/octet-stream"), ("text/plain", None, PAGE, TEXT, "text/plain"), ("text/plain", None, PAGE + b"\0", SAVE, "application/octet-stream"), ("text/plain", NO, b"\0", TEXT, "text/plain"),
    ("text/plain", None, b"\x89PNG\r\n\x1a\n\0", IMAGE, "image/png"), (None, None, GIF + PAGE, IMAGE, "image/gif"), (None, None, b"hello <b>x</b>", TEXT, "text/plain"), (None, None, b"<svg onload=1>", TEXT, "text/plain"),
    (None, None, b"<?xml version='1.0'?><svg/>", XML, "text/xml"), (None, None, b"<?XML?>", TEXT, "text/plain"), (None, None, b"<img src=x>", TEXT, "text/plain"), (None, None, b" " * 600 + PAGE, TEXT, "text/plain"),
    ("image/png", None, PAGE, IMAGE, "image/png"), ("image/svg+xml", NO, PAGE, XML, "image/svg+xml"), ("application/octet-stream", None, PAGE, SAVE, "application/octet-stream"), ("text/csv", None, PAGE, SAVE, "text/csv"),
    ("text/foo", None, PAGE, TEXT, "text/foo"), ("application/problem+json", None, b"{}", TEXT, "application/problem+json"), ("application/vnd.foo+xml", None, PAGE, SAVE, "application/vnd.foo+xml"), (None, None, b"MZ\0", SAVE, "application/x-msdownload"),
])
def test_what_the_browser_opens(given, sniff, body, how, kind):
    page = opened(given, sniff, None, body)
    assert (page.how, page.kind) == (how, kind)


def test_reading_the_three_headers():
    assert [kind_of(v) for v in ("Text/HTML; a=b", "text/html charset=x", "text/html, text/plain", "text/html, foo", "text/html, */*", "text /html", None)] == ["text/html", "text/html", "text/plain", "text/html", "text/html", "", ""]
    assert [saved(v) for v in ("attachment", " ATTACHMENT ; x", "attachement", "form-data; name=x")] == [True] * 4
    assert not any(saved(v) for v in (None, "", "inline", "inline; attachment", "filename=a", '"attachment"', "; attachment", "é"))
    for good, bad in ((" NoSniff ", '"nosniff"'), ("nosniff, foo", "foo, nosniff"), (NO, "nosniff;")):
        assert opened(None, good, None, PAGE).how == TEXT and opened(None, bad, None, PAGE).how == HTML


def test_calling_it_as_a_script_or_a_picture():
    assert [called(k, None)[0] for k in (None, "text/html", "application/json", "text/css", "image/png", "audio/x", "text/csv")] == [True] * 4 + [False] * 3
    assert called("text/javascript", NO)[0] and not called("text/plain", NO)[0] and not called("text/plain", None, True)[0] and called("application/javascript", NO, True)[0]
    assert pictured("text/html", GIF)[0] and not pictured("image/svg+xml", GIF)[0] and pictured("image/svg+xml", b"<svg/>")[0] and not pictured("image/png", PAGE)[0]


@pytest.mark.parametrize("policy, stops", [
    ("sandbox", True), ("sandbox allow-scripts", False), ("default-src 'none'", True), ("script-src 'unsafe-inline'", False), ("script-src 'nonce-a' 'unsafe-inline'", True), ("img-src 'none'", False),
    ("script-src-elem 'unsafe-inline'; script-src 'none'", False), ("default-src 'unsafe-inline'; script-src 'self'", True), ("default-src 'none', script-src 'unsafe-inline'", True),
])
def test_policies(policy, stops):
    assert bool(halted([policy])) is stops


def found(headers, body="<script>alert(1)</script>", path=""):
    return {f.title: f.severity for f in look_mime((f"GET {path} HTTP/1.1\n\n" if path else "") + "HTTP/1.1 200 OK\n" + headers + "\n" + body).findings}


SVG = "<svg xmlns='http://www.w3.org/2000/svg'><script>1</script></svg>"


@pytest.mark.parametrize("args, title, severity", [
    (("Cache-Control: no-store\n",), "종류를 적지 않은 파일이 문서로 열려 스크립트가 돎", "높음"), (("Content-Type: text/html\n", "<script>1</script>", "/uploads/1"), "올린 파일을 HTML로 줌", "높음"),
    (("Content-Type: image/svg+xml\n", SVG), "SVG나 XML 안의 스크립트가 돎", "중간"), (("Content-Type: text/plain\n", "alert(1)"), "글이나 자료를 스크립트로 불러 쓸 수 있음", "중간"),
    (("Content-Type: text/css\nX-Content-Type-Options: no-sniff\n", "a{}"), "듣지 않는 `nosniff`", "낮음"), (('Content-Type: text/html\nContent-Disposition: filename="a"\n',), "내려받게 하지 못하는 `Content-Disposition`", "중간"),
    (("Content-Type: image/png\n",), "그림이라고 적었지만 내용은 문서", "낮음"), (("Content-Type: image/gif\n", "GIF89a<script>1</script>"), "그림의 표시로 시작하는데 스크립트가 섞임", "낮음"), (("Content-Type: foo\nX-Content-Type-Options: nosniff\n", "x"), "종류를 알 수 없는 응답", "낮음"),
])
def test_findings(args, title, severity):
    assert found(*args).get(title) == severity


@pytest.mark.parametrize("args", [
    ("Content-Type: text/html\nX-Content-Type-Options: nosniff\n",), ("Content-Type: text/html\nContent-Disposition: attachment\n", "<script>1</script>", "/files/1"), ("Content-Type: image/svg+xml\nContent-Security-Policy: sandbox\n", SVG),
    ("Content-Type: image/svg+xml\n", "<svg><script>1</script></svg>"), ("Content-Type: application/json\n", '{"a": 1}'), ("Content-Type: text/javascript\n", "alert(1)"), ("Content-Type: text/plain\nX-Content-Type-Options: nosniff\n", "alert(1)"),
])
def test_quiet_ones(args):
    assert not found(*args)


def test_splitting():
    assert split("Content-Type: image/png\nhello\nX: y")[1:] == ([("content-type", "image/png")], "hello\nX: y")
    assert split("GET /a?b=c HTTP/1.1\r\nHost: x\r\n\r\nHTTP/1.1 200 OK\r\nA: b\r\n\r\n\r\nx")[1:] == ([("a", "b")], "\nx")
    for text in ("", "안녕하세요"):
        with pytest.raises(ValueError):
            look_mime(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/mime").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/mime", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "스크립트가 돎" in page and "sev-높음" in page and "<script>" not in page
    page = client.post("/tools/mime", data={"csrf_token": "t", "text": "Content-Type: text/html", "file": (io.BytesIO(b"\x89PNG\r\n\x1a\n<script>"), "a.png")}).get_data(as_text=True)
    assert "그림의 표시로 시작하는데" in page
    assert tool_for_text(SAMPLE) == tool_for_text(TRAFFIC) == tool_for_file("a.txt", SAMPLE.encode()) == "mime_tool"
    assert tool_for_text("GET /files/1 HTTP/1.1\nHost: a.example\n") != "mime_tool"


BAD = {
    "python": "@app.get('/files/<int:n>')\ndef show(n):\n    row = find(n)\n    return send_file(row.path, mimetype=row.content_type)\n",
    "js": "app.get('/files/:id', async (req, res) => {\n  const file = await find(req.params.id);\n  res.set('Content-Type', file.mimetype);\n  res.send(file.data);\n});\n",
    "php": "<?php\nfunction show($id) {\n  $file = find_file($id);\n  header('Content-Type: ' . $file['mime_type']);\n  readfile_safe($file);\n}\n",
    "java": "@GetMapping(\"/files/{id}\")\npublic ResponseEntity<byte[]> file(@PathVariable long id) {\n    Attachment a = repo.find(id);\n    return ResponseEntity.ok().contentType(MediaType.parseMediaType(a.getContentType())).body(a.getData());\n}\n",
    "go": "func show(w http.ResponseWriter, r *http.Request) {\n\tfile := find(r)\n\tw.Header().Set(\"Content-Type\", file.ContentType)\n\tw.Write(file.Data)\n}\n",
    "ruby": "def show\n  file = current_user.files.find(params[:id])\n  send_data file.data, type: file.content_type, disposition: \"inline\"\nend\n",
    "cs": "[HttpGet(\"/files/{id}\")]\npublic IActionResult Show(int id) {\n    var file = Find(id);\n    return File(file.Bytes, file.ContentType);\n}\n",
}


@pytest.mark.parametrize("lang", BAD)
def test_code_that_trusts_the_sender(lang):
    keys = [i.key for i in check_code(BAD[lang], lang).issues]
    assert keys.count("usermime") == 1, keys
    assert "usermime" not in [i.key for i in check_code(HELP["usermime"][4][lang], lang).issues]


@pytest.mark.parametrize("lang, fine", [
    ("python", "def read(f):\n    content_type = f.content_type\n    return parse(f.file, content_type)\n"),
    ("python", "def show(n):\n    row = find_file(n)\n    return send_file(row.path, mimetype=row.content_type, as_attachment=True)\n"),
    ("js", "app.get('/f/:id', async (req, res) => {\n  const file = await find(req.params.id);\n  if (!ALLOWED.has(file.mimetype)) return res.sendStatus(415);\n  res.set('Content-Type', file.mimetype);\n  res.send(file.data);\n});\n"),
    ("ruby", "def show\n  file = find(params[:id])\n  send_data file.data, type: file.content_type, disposition: \"attachment\"\nend\n"),
])
def test_code_that_is_fine(lang, fine):
    assert "usermime" not in [i.key for i in check_code(fine, lang).issues]
