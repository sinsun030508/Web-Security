"""요청을 끊는 규칙과 살펴보기. 기대값은 진짜 nginx 1.24, Apache 2.4.58, Node 22, Go 1.27, gunicorn 27, Tomcat 11에서 본 것이다. 요청을 보내지 않는다."""

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study98 import CODE, WIRE
from lab.code_base import HELP
from lab.code_check import check_code
from lab.framing_rules import PROGRAMS, split, split_by_hand
from lab.framing_tool import SAMPLE, look_framing, to_bytes

HEAD = b"POST /a HTTP/1.1\r\nHost: x\r\n"
END = b"GET /end HTTP/1.1\r\nHost: x\r\n\r\n"
HELLO = b"5\r\nhello\r\n0\r\n\r\n"
ALL, NONE = "nginx apache node go gunicorn tomcat", ""


@pytest.mark.parametrize("rest, both, first", [  # both: 두 요청을 모두 읽은 서버, first: 첫 요청만 읽은 서버
    (b"Content-Length: 5\r\n\r\nhello", ALL, NONE), (b"Transfer-Encoding: chunked\r\n\r\n" + HELLO, ALL, NONE), (b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n" + HELLO, "go", "apache tomcat"), (b"Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello", "go", NONE),
    (b"Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello", NONE, NONE), (b"Content-Length : 5\r\n\r\nhello", NONE, NONE), (b"Content-Length: +5\r\n\r\nhello", NONE, NONE), (b"Transfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n", "nginx", NONE), (b"Transfer-Encoding: chunked\n\n" + HELLO, "nginx go tomcat", NONE),
    (b"Transfer-Encoding: xchunked\r\n\r\n", NONE, NONE), (b"Transfer-Encoding: gzip, chunked\r\n\r\n" + HELLO, "node", "gunicorn"), (b"Transfer-Encoding:\r\n chunked\r\n\r\n" + HELLO, "apache go tomcat", NONE), (b"Transfer-Encoding: chunked\r\n\r\n5;a=b\r\nhello\r\n0\r\n\r\n", ALL, NONE), (b"Transfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n", NONE, NONE),
    (b"Transfer-Encoding: chunked\r\n\r\n5 \r\nhello\r\n0\r\n\r\n", "nginx apache go", NONE), (b"X: a\r\n b\r\nContent-Length: 0\r\n\r\n", "apache go tomcat", NONE), (b"Content_Length: 0\r\n\r\n", ALL, NONE), (b"Host: y\r\n\r\n", "node", NONE), (b"Transfer-Encoding: chunked\r\n\r\n5\r\nhelloX\r\n0\r\n\r\n", NONE, NONE),
])
def test_where_each_server_cuts(rest, both, first):
    body = b"" if b"0\r\n\r\n" == rest[-5:] and b"hello" not in rest else b"hello" if b"hello" in rest else b""
    for name in PROGRAMS:
        found, end = split(name, HEAD + rest + END)
        told = [(path, b) for _method, path, b, _at in found]
        assert told == ([(b"/a", body), (b"/end", b"")] if name in both.split() else [(b"/a", body)] if name in first.split() else []), name
        assert end == ("기다림" if name in both.split() else "닫음" if name in first.split() else "거절"), name


def test_old_version_and_waiting():
    old = b"POST /a HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" + HELLO
    assert {name: [b for *_r, b, _at in split(name, old)[0]] for name in PROGRAMS} == {"nginx": [], "apache": [b"hello"], "node": [b"hello"], "go": [b""], "gunicorn": [], "tomcat": []}
    assert all(split(name, HEAD + b"Content-Length: 9\r\n\r\nhello") == ([], "기다림") for name in PROGRAMS)
    assert [len(split_by_hand(way, to_bytes(SAMPLE))[0]) for way in ("length", "chunked")] == [2, 3]
    assert all(len(split(name, END * 200)[0]) == 40 for name in PROGRAMS)


def titles(text):
    return {f.title: f.severity for f in look_framing(text).findings}


def test_findings():
    head = "POST /a HTTP/1.1\nHost: x\n"
    assert titles(head + "Content-Length: 5\n\nhello") == {} == titles(head + "Transfer-Encoding: chunked\n\n5\nhello\n0\n\n") == titles("GET / HTTP/1.1\nHost: x")
    assert titles(SAMPLE) == {"직접 만든 코드와 서버가 요청을 다르게 끊음": "높음", "길이를 헷갈리게 적은 곳": "중간", "거절하는 서버와 받는 서버가 갈림": "낮음"}
    assert titles("POST /a HTTP/1.0\nHost: x\nTransfer-Encoding: chunked\n\n0\n\n")["첫 요청이 끝나는 자리가 다름"] == "높음"
    for row in ("Content-Length : 5", "Content_Length: 5", "Content-Length: 5, 5", "Transfer-Encoding: xchunked", "Transfer-Encoding:\\x0bchunked", "Content-Length: 5\nContent-Length: 5"):
        assert "길이를 헷갈리게 적은 곳" in titles(head + row + "\n\nhello"), row
    assert look_framing("GET / HTTP/1.1\nHost: x").added and to_bytes("a\n\\n\\x0b\\\\n") == b"a\r\n\n\x0b\\n"
    for text in ("", "hello", "a" * 20_001):
        with pytest.raises(ValueError):
            look_framing(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/framing").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/framing", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "GET /admin/orders" in page and "답하고 연결을 닫음" in page
    assert tool_for_text(SAMPLE) == tool_for_text(WIRE) == "framing_tool"
    assert tool_for_text("POST /a HTTP/1.1\nHost: x\nContent-Length: 5\n\nhello") == "request_tool"


def found(code, lang):
    return [(i.key, i.line) for i in check_code(code, lang=lang).issues if i.key in ("rawhttp", "loosehttp")]


@pytest.mark.parametrize("lang, code, told", [
    ("python", CODE, [("rawhttp", 14)]), ("js", 'net.createServer((s) => s.on("data", (d) => {\n  const n = /content-length: (\\d+)/i.exec(d);\n}));\n', [("rawhttp", 2)]), ("java", 'ServerSocket door = new ServerSocket(80);\nif (line.startsWith("Content-Length:")) n = 1;\n', [("rawhttp", 2)]),
    ("c", 'int c = accept(s, 0, 0);\nchar *p = strcasestr(buf, "Content-Length:");\n', [("rawhttp", 2)]), ("go", 'l, _ := net.Listen("tcp", ":80")\nif strings.HasPrefix(line, "Content-Length:") {\n}\n', [("rawhttp", 2)]),
    ("js", "http.createServer({ insecureHTTPParser: true }, handle);\n", [("loosehttp", 1)]), ("shell", "node --insecure-http-parser server.js\n", [("loosehttp", 1)]), ("python", "permit_obsolete_folding = True\n", [("loosehttp", 1)]), ("java", "connector.setRejectIllegalHeader(false);\n", [("loosehttp", 1)]),
])
def test_loose_reading(lang, code, told):
    assert found(code, lang) == told


@pytest.mark.parametrize("lang, code", [
    *HELP["rawhttp"][4].items(), *HELP["loosehttp"][4].items(), ("python", 'n = int(re.search(rb"content-length: (\\d+)", head)[1])\n'), ("js", 'net.createServer(f);\nconst n = /content-length: (\\d+)/i.exec(d);\nif (/transfer-encoding/i.test(d)) s.destroy();\n'),
    ("go", 'l, _ := net.Listen("tcp", ":80")\nw.Header().Set("Content-Length", "0")\n'), ("js", 'net.createServer(f);\nres.setHeader("Content-Length", n);\n'), ("js", "http.createServer({ insecureHTTPParser: false }, handle);\n"),
])
def test_strict_reading(lang, code):
    assert found(code, lang) == []


def test_apache_unsafe():
    assert [i.line for i in check_code("ServerTokens Prod\nHttpProtocolOptions Unsafe Allow0.9\n", lang="conf").issues if "규격" in i.title] == [2]
    assert not [i for i in check_code("ServerTokens Prod\nHttpProtocolOptions Strict\n", lang="conf").issues if "규격" in i.title]
