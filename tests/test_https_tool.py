"""HTTPS로 넘어가는 길과 HSTS의 규칙. 규칙의 기대값은 진짜 크로미움 159에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study80 import TRAFFIC
from lab.hsts_rules import YEAR, Memory, read
from lab.https_tool import SAMPLE, look_https

STS = "Strict-Transport-Security"


@pytest.mark.parametrize("value, seconds, deep", [
    ("max-age=600", 600, False), ("max-age=600; includeSubDomains", 600, True), ("INCLUDESUBDOMAINS ; Max-Age = 600 ;", 600, True), ('max-age="600"; preload', 600, False), (";;max-age=600;; ;", 600, False),
    ("max-age=99999999999999", YEAR, False), ('foo="a;b"; max-age=600; bar=1', 600, False), ("max-age=0", 0, False), ('max-age=600; x="max-age=5"', 600, False),
])
def test_lines_the_browser_reads(value, seconds, deep):
    order = read(value)
    assert (order.fine, order.seconds, order.deep) == (True, seconds, deep)


@pytest.mark.parametrize("value", [
    "", "includeSubDomains", "max-age", "max-age=", "max-age=-1", "max-age=+600", "max-age=6e2", "max-age=600s", "max-age='600'", 'max-age="600', 'max-age=""', "max-age=6 00", "max-age=1.5", "max-age:600",
    "max-age=600, includeSubDomains", "max-age=600 includeSubDomains", "max-age=600; includeSubDomains=1", "max-age=600; max-age=600", "max-age=600; includeSubDomains; includeSubDomains",
    "max-age=600; include SubDomains", 'max-age=600; "includeSubDomains"', "max-age=600; =", "max-age=600; foo bar",
])
def test_lines_the_browser_throws_away(value):
    order = read(value)
    assert not order.fine and order.why


def test_what_a_browser_remembers():
    m = Memory()
    assert not m.hear("http", "a.test", ["max-age=600"])[0] and not m.hear("https", "127.0.0.1", ["max-age=600"])[0] and not m.hear("https", "a.test", ["x", "max-age=600"])[0]
    assert m.hear("https", "a.test", ["max-age=600; includeSubDomains"])[0] and m.hear("https", "b.a.test", ["max-age=600"])[0]
    assert [m.covers(n) for n in ("a.test", "b.a.test", "c.b.a.test", "xa.test", "test")] == ["a.test", "b.a.test", "a.test", "", ""]
    assert not m.covers("a.test", 601)
    m.hear("https", "a.test", ["max-age=0"])
    assert [m.covers(n) for n in ("a.test", "b.a.test", "c.b.a.test")] == ["", "b.a.test", ""]


def chain(*parts, start="http://shop.example"):
    """(상태, 헤더들)이 차례로 온 것"""
    return f"$ curl -sIL {start}\n" + "\n".join(f"HTTP/1.1 {status} X\n" + "".join(h + "\n" for h in headers) for status, headers in parts)


def found(text, start=""):
    return {f.title: f.severity for f in look_https(text, start).findings}


GOOD = f"{STS}: max-age=31536000; includeSubDomains"
UP, WWW = "Location: https://shop.example/", "Location: https://www.shop.example/"


@pytest.mark.parametrize("text, title, severity", [
    (chain((301, [WWW]), (200, [GOOD])), "처음 이름은 HSTS를 배우지 못함", "중간"),
    (chain((301, [UP]), (200, [])), "https로 고정하지 않음", "낮음"),
    (chain((200, ["Content-Type: text/html"])), "끝까지 평문", "중간"),
    (chain((301, ["Location: http://www.shop.example/"]), (301, [WWW]), (200, [GOOD])), "평문인 채로 다른 이름에 보냄", "낮음"),
    (chain((301, [UP]), (302, ["Location: http://shop.example/login"]), (200, [])), "https에서 평문으로 되돌림", "중간"),
    (chain((301, [UP]), (301, [UP])), "같은 곳을 맴돎", "중간"),
    (chain((301, [UP]), (200, [f"{STS}: max-age=600 includeSubDomains"])), "브라우저가 버리는 HSTS", "중간"),
    (chain((301, [UP]), (200, [GOOD, f"{STS}: max-age=1"])), "HSTS가 두 줄", "낮음"),
    (chain((301, [UP]), (200, [f"{STS}: max-age=600; preload"])), "`preload`의 조건이 모자람", "낮음"),
    (chain((301, ["Set-Cookie: sid=a; HttpOnly", UP]), (200, [GOOD])), "로그인 쿠키를 평문으로 줌", "중간"),
    (chain((301, [UP]), (200, ["Set-Cookie: sid=a; HttpOnly"])), "로그인 쿠키가 평문으로 나감", "높음"),
    (chain((301, ["Location: https://shop.example/reset"]), (200, [GOOD]), start="http://shop.example/reset?token=abc"), "주소에 든 비밀 값이 평문으로 나감", "중간"),
    ("> POST /login HTTP/1.1\n> Host: shop.example\n>\n< HTTP/1.1 307 X\n< Location: https://shop.example/login\n", "폼을 평문으로 보냄", "높음"),
    ("GET /a HTTP/1.1\nHost: shop.example\nCookie: sid=a\n\nHTTP/1.1 301 X\nLocation: https://shop.example/a\n", "로그인 쿠키가 평문으로 나감", "높음"),
])
def test_findings(text, title, severity):
    assert found(text).get(title) == severity


@pytest.mark.parametrize("text", [
    chain((301, [UP]), (301, [GOOD, WWW]), (200, [GOOD, "Set-Cookie: sid=a; Secure; HttpOnly"])), chain((301, [UP]), (200, [GOOD, "Set-Cookie: sid=a; HttpOnly"])),
    chain((200, []), start="http://127.0.0.1:5000/"), chain((200, []), start="http://192.168.0.1/"), chain((200, [GOOD]), start="https://shop.example/"), chain((301, [UP]), (200, [GOOD, "Set-Cookie: theme=a"])),
])
def test_quiet_ones(text):
    assert not found(text)


def test_who_starts_and_which_names_are_covered():
    looked = look_https(chain((301, [WWW]), (200, [GOOD])))
    assert [(r.plain, r.status) for r in looked.rows] == [(True, 301), (False, 200)] and looked.plain == 1
    assert dict((n, by) for n, by, _ in looked.names) == {"shop.example": False, "www.shop.example": True, "아무이름.shop.example": False}
    bare = "HTTP/1.1 301 X\nLocation: https://shop.example/\n\nHTTP/1.1 200 OK\n"
    assert "시작한 주소가 글에 없어" in look_https(bare).notes[0] and not look_https(bare, "www.shop.example").notes
    assert "다른 사이트" in look_https(chain((301, ["Location: https://other.example/"]), (200, []))).notes[0]
    proxied = "HTTP/1.1 301 X\nLocation: https://shop.example/\n\nHTTP/1.1 200 Connection Established\n\nHTTP/2 200\n" + GOOD
    assert len(look_https(proxied).rows) == 2
    for text, start in (("", ""), ("안녕", ""), ("HTTP/1.1 200 OK\n", "ftp://a"), ("HTTP/1.1 200 OK\n", "http://[")):
        with pytest.raises(ValueError):
            look_https(text, start)


def test_values_are_hidden():
    text = "GET /a?token=topsecretvalue HTTP/1.1\nHost: shop.example\nCookie: sid=othersecret\n\nHTTP/1.1 301 X\nSet-Cookie: sid=thirdsecret\nLocation: https://user:fourthsecret@shop.example/?token=topsecretvalue\n\nHTTP/1.1 200 OK\n"
    assert not any(s in repr(look_https(text)) for s in ("topsecretvalue", "othersecret", "thirdsecret", "fourthsecret"))


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/https").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/https", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "또 평문" in page and "sev-중간" in page
    assert tool_for_text(SAMPLE) == tool_for_text(TRAFFIC) == tool_for_file("a.txt", SAMPLE.encode()) == "https_tool"
    assert tool_for_text("HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=60\n") != "https_tool"
