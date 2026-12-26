import io
import random
import time
import zipfile

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import any_tool, cert_tool, code_check, mail_check, regex_check, request_tool, url_tool
from lab.any_tool import GROUPS, TOOLS, tool_for_file, tool_for_text
from lab.file_tool import sample as photo
from lab.log_check import sample_log

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"


@pytest.mark.parametrize("tool,texts", [
    ("url_tool", [t for _l, t in url_tool.SAMPLES.values()] + ["naver.com", "https://a.test/?a=b;c", "[Web발신] 택배 확인 http://bit.ly/a", "hxxps://a[.]test", "javascript:alert(1)"]),
    ("mail_check", [mail_check.SAMPLE]),
    ("request_tool", [s[1] for s in request_tool.SAMPLES.values()]),
    ("regex_tool", [v for v in regex_check.SAMPLES.values()] + [r"^(\w+\s?)*$", r"[a-z]+@[a-z]+\.com"]),
    ("cert_tool", [cert_tool.samples()["bad"][1]]),
    ("log_checker", [sample_log(), '127.0.0.1 - - [02/Mar/2026:09:01:00 +0900] "GET / HTTP/1.1" 200 5']),
    ("token_tool", [JWT, f"Bearer {JWT}", "Cookie: a=b; session=1234", "session=abc123; role=admin", f"token={JWT}"]),
    ("password_tool", ["5f4dcc3b5aa765d61d8327deb882cf99", "$2b$12$" + "a" * 53]),
    ("code_checker", list(code_check.SAMPLES.values()) + ['db.execute(f"SELECT {x}")', 'import os\nos.system(request.args["c"])', "requests==2.19.0\nflask==0.5"]),
    ("page_analyzer", ["<!doctype html><title>a</title>", "<a href=x>y</a>"]),
    ("", ["안녕하세요", "correct horse battery", "Passw0rd!", "%3Cb%3E", ""]),
])
def test_text(tool, texts):
    for text in texts:
        assert tool_for_text(text) == tool, text[:80]


def zipped(name):
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w") as z:
        z.writestr(name, "x")
    return box.getvalue()


@pytest.mark.parametrize("name,data,tool", [
    ("a.bin", b"\xd4\xc3\xb2\xa1\2\0", "packets_auto"), ("a.pcapng", b"\x0a\x0d\x0d\x0a", "packets_auto"), ("a.har", b"{}", "packets_auto"), ("a.json", b'{ "log": {"entries": []}}', "packets_auto"),
    ("a.eml", b"hi", "mail_check"), ("a.txt", mail_check.SAMPLE.encode(), "mail_check"), ("a.crt", b"\x30\x82", "cert_tool"), ("a.txt", cert_tool.samples()["good"][1].encode(), "cert_tool"),
    ("access.log", sample_log().encode(), "log_checker"), ("access.log.1.gz", b"\x1f\x8b\x08", "log_checker"), ("app.py", b"x = 1", "code_checker"), ("Dockerfile", b"FROM a", "code_checker"), ("a.zip", zipped("src/app.py"), "code_checker"),
    ("a.zip", zipped("photo.jpg"), "file_tool"), ("a.png", photo()[1], "file_tool"), ("a.py", b"MZ\0\0", "file_tool"), ("a.svg", b"<svg/>", "file_tool"), ("a", b"", "file_tool"), ("a.zip", b"PK\x03\x04broken", "file_tool"),
])
def test_files(name, data, tool):
    assert tool_for_file(name, data) == tool


def follow(client, **form):  # noqa: F811
    """브라우저처럼 307을 따라 같은 내용을 다시 보낸다."""
    first = send(client, "/tools/any", **form)
    assert first.status_code == 307
    return first.headers["Location"], send(client, first.headers["Location"], **{k: v() if callable(v) else v for k, v in form.items()})


@pytest.mark.parametrize("text,path,words", [
    ("https://google.com@evil.test/", "/tools/url", "주소 앞부분으로 속임"), ("5f4dcc3b5aa765d61d8327deb882cf99", "/tools/password", "MD5"), ('import os\nos.system(request.args["c"])', "/code", "request.args"), (JWT, "/tools/token", "HS256"),
    ("<!doctype html><script src='http://a.test/x.js'></script>", "/page", "a.test"), (sample_log(), "/logs/file", "붙여 넣은 기록"), (r"^(\w+\s?)*$", "/tools/regex", "느려"),
])
def test_the_tool_understands_what_it_is_given(client, text, path, words):  # noqa: F811
    where, page = follow(client, text=text)
    assert where == path and page.status_code == 200 and words in page.text


def test_files_reach_the_tool(client):  # noqa: F811
    for name, data, words in (("a.png", photo()[1], "찍은 곳"), ("a.py", b"import os\nos.system(input())\neval(input())", "a.py"), ("a.pem", cert_tool.samples()["bad"][1].encode(), "약한 키")):
        first = send(client, "/tools/any", file=(io.BytesIO(data), name))
        assert first.status_code == 307
        assert words in send(client, first.headers["Location"], file=(io.BytesIO(data), name)).text


def test_page(client):  # noqa: F811
    assert "골라 주세요" in send(client, "/tools/any").text
    page = send(client, "/tools/any", text="Passw0rd!").text
    assert "알아보지 못했습니다" in page and "Passw0rd!" not in page
    assert "&lt;b&gt;x" in send(client, "/tools/any", text="%3Cb%3Ex 안녕").text
    for path in ("/tools", "/tools/any"):
        page = client.get(path).text
        assert all(title in page for _n, title, _a in TOOLS)
    assert client.post("/tools/any", data={"text": "a.com"}).status_code == 400


def test_broken_and_large():
    dice = random.Random(2)
    bits = ["<", "{", "curl ", "=", ";", "eyJ", ".", "://", "From: a\n", "%41", "\\w", "(", ")+", "$2b$", "\0", "\ud800", " ", "\n", "a", "1"]
    for _ in range(3000):
        text = "".join(dice.choice(bits) for _ in range(dice.randint(0, 10)))
        tool_for_text(text)
        tool_for_file(text, text.encode("utf-8", "replace"))
    began = time.perf_counter()
    for text in ("a" * 400_000, "a=" * 200_000, "a." * 200_000, "GET " * 100_000, "a(" * 200_000, "<" * 400_000, "a=b;" * 100_000, " " * 400_000 + "a", "a\n" * 200_000, "[" * 400_000, "-----BEGIN " * 40_000):
        tool_for_text(text)
    assert time.perf_counter() - began < 15


def test_every_tool_is_in_one_group():
    grouped = [name for _key, _title, names in GROUPS for name in names]
    assert sorted(grouped) == sorted(name for name, _title, _about in TOOLS)


@pytest.mark.parametrize("name", sorted(n for n in vars(any_tool) if n.startswith(("is_", "looks_"))))
def test_guessing_is_quick(name):
    """어떤 도구가 맞는지 고르는 함수마다, 길이가 두 배면 네 배씩 느려지는 글이 없는지 본다."""
    for piece in (" ", "\t", "\n", '"', '\\"\\a', "a.", "a ", "{", "[", "# ", "- a\n", "a: b\n", "<a ", "'"):
        began = time.perf_counter()
        getattr(any_tool, name)(piece * (100_000 // len(piece)))
        assert time.perf_counter() - began < 4, piece
