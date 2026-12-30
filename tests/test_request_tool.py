import random
import shlex
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.request_tool import SAMPLES, read_request, split_shell


def titles(text):
    return [f.title for f in read_request(text).findings]


def everything(asked):
    return str(asked.parts) + str(asked.forms) + str(asked.notes) + str([(f.title, f.evidence) for f in asked.findings])


def test_raw_request():
    asked = read_request("POST /a/b?q=%ED%95%9C&x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=bob&n=%26")
    m = asked.message
    assert (m.method, m.host, m.path, m.params) == ("POST", "a.test", "/a/b", [("q", "한"), ("x", "1"), ("name", "bob"), ("n", "&")])
    assert asked.version == "1.1" and "name=bob&n=%26" in asked.forms[0][1] and "/a/b?q=%ED%95%9C&x=1" in asked.forms[0][1]


@pytest.mark.parametrize("text,method,params", [
    ("curl http://a.test/x?a=1", "GET", [("a", "1")]), ("curl -sXPUT a.test/x -d a=1 -d b=2", "PUT", [("a", "1"), ("b", "2")]),
    ("curl.exe -G http://a.test/x --data-urlencode 'q=a b&c'", "GET", [("q", "a b&c")]), ("curl --json '{\"a\": {\"b\": 1}}' a.test", "POST", [("a.b", "1")]),
    ("curl -F name=bob -F file=@a.png https://a.test/up", "POST", [("name", "bob")]), ("curl a.test -I", "HEAD", []), ("curl --request=DELETE a.test/3", "DELETE", []),
    ("curl $'http://a.test/x' --data-raw $'a=it\\'s\\u0021'", "POST", [("a", "it's!")]),
    ('curl ^"http://a.test/x?a=1^&b=2^" ^\r\n  -H ^"accept: */*^"', "GET", [("a", "1"), ("b", "2")]), ("curl a.test -o out.txt -m 5 | grep x", "GET", []),
])
def test_curl(text, method, params):
    m = read_request(text).message
    assert (m.method, m.host, m.params) == (method, "a.test", params)


def test_curl_we_write_reads_back_the_same():
    asked = read_request("POST https://a.test/x?q=it's+%22b%22 HTTP/1.1\nHost: a.test\nX-Note: a'b\"c$d\nContent-Type: application/json\n\n{\"a\": \"it's $5 \\\\ `x`\"}")
    again = read_request(asked.forms[1][1])
    assert again.message.params == asked.message.params and dict(again.message.headers)["x-note"] == "a'b\"c$d"
    assert split_shell(asked.forms[1][1]) == shlex.split(asked.forms[1][1].replace("\\\n", " "))
    compile(asked.forms[2][1], "x", "exec")


@pytest.mark.parametrize("text,title", [
    ("GET /s?q=<script>alert(1)</script> HTTP/1.1\nHost: a.test", "XSS 시도 의심"), ("GET /f?n=../../etc/passwd HTTP/1.1\nHost: a.test", "경로 조작 시도 의심"),
    ("POST /pay HTTP/1.1\nCookie: s=1\n\na=1", "다른 사이트에서도 보낼 수 있는 요청(CSRF)"), ("GET /post/delete?id=3 HTTP/1.1\nCookie: s=1", "주소만 열어도 바뀌는 요청일 수 있음"),
    ("GET /order?id=3 HTTP/1.1\nHost: a.test", "번호를 바꿔 볼 수 있는 값"), ("GET / HTTP/1.1\nHost: a\nContent-Length: 5\nTransfer-Encoding: chunked", "HTTP 요청 밀수 의심"),
    ('POST /graphql HTTP/1.1\nHost: a.test\nContent-Type: application/json\n\n{"query":"mutation { a1: verify(code: \\"1\\") a2: verify(code: \\"2\\") a3: verify(code: \\"3\\") }"}', "한 요청에서 같은 기능을 여러 번 부름"),
])
def test_findings(text, title):
    assert title in titles(text)


@pytest.mark.parametrize("text", [
    "GET / HTTP/1.1\nHost: a.test\nUser-Agent: Mozilla/5.0", "POST /pay HTTP/2\nHost: a.test\nCookie: a=1\nContent-Type: application/x-www-form-urlencoded\n\nto=bob&csrf_token=abcdefgh",
    "POST /pay HTTP/2\nHost: a.test\nCookie: a=1\nContent-Type: application/json\n\n{\"to\": \"bob\"}", "GET /updates?page=2 HTTP/1.1\nHost: a.test\nCookie: a=1",
    'POST /graphql HTTP/1.1\nHost: a.test\nContent-Type: application/json\n\n{"query":"query { mine: posts(first: 3) { title } others: posts(first: 5) { title } }"}',
])
def test_plain_requests_are_quiet(text):
    assert titles(text) == []


def test_secrets_are_hidden():
    for text in (
        "POST http://a.test/login?api_key=SECRETVALUE HTTP/1.1\nCookie: a=SECRETVALUE; b=SECRETVALUE\nAuthorization: Bearer SECRETVALUE\nX-Api-Key: SECRETVALUE\nX-CSRF-Token: SECRETVALUE\n"
        "Referer: http://a.test/?token=SECRETVALUE\nContent-Type: application/x-www-form-urlencoded\n\npw=SECRETVALUE&csrf_token=SECRETVALUE",
        "curl -u bob:SECRETVALUE http://a.test -d 'password=SECRETVALUE'", "curl http://bob:SECRETVALUE@a.test/", "curl -F password=SECRETVALUE http://a.test",
        "curl a.test --json '{\"user\": {\"password\": \"SECRETVALUE\"}, \"tokens\": [\"SECRETVALUE\"]}'", "POST / HTTP/1.1\nHost: a.test\n\npassword=SECRETVALUE",
    ):
        shown = everything(read_request(text))
        assert "SECRETVALUE" not in shown and "U0VDUkVU" not in shown and "****" in shown


@pytest.mark.parametrize("text", ["hello", "GET", "curl", "curl -H 'a: b'", "curl 'http://a.test", "GET http://[::1 HTTP/1.1"])
def test_unreadable_gives_a_message(text):
    with pytest.raises(ValueError, match="[가-힣]"):
        read_request(text)


def test_broken_and_large():
    dice = random.Random(6)
    for _name, base in SAMPLES.values():
        for _ in range(200):
            text = list(base)
            for _ in range(dice.randint(1, 15)):
                text[dice.randrange(len(text))] = dice.choice("'\"\\\n :$%&{}[]^\0")
            try:
                read_request("".join(text))
            except ValueError as exc:
                assert any("가" <= c <= "힣" for c in str(exc))
    began = time.perf_counter()
    for text in ("curl " + "'a' " * 25_000, "curl a.test " + "-d a=1 " * 14_000, "GET /" + "a" * 99_000, "GET /?" + "a=1&" * 24_000, "GET / HTTP/1.1\n" + "a: b\n" * 20_000,
                 "POST / HTTP/1.1\n\n" + "[" * 99_000, "curl a.test -d '" + "password=" * 10_000 + "'", "GET " + " " * 90_000 + "x", "curl " + "\\" * 99_000):
        try:
            read_request(text)
        except ValueError:
            pass
    assert time.perf_counter() - began < 10


def test_page(client):  # noqa: F811
    page = send(client, "/tools/request", sample="login").text
    assert "SQL 인젝션 시도 의심" in page and "같은 요청을 다른 모양으로" in page
    page = send(client, "/tools/request", text="curl http://a.test -b 'session=HIDEMEPLEASE'").text
    assert "HIDEMEPLEASE" not in page and "로그인 쿠키가 암호화 없이 전송됨" in page
    assert "첫 줄이" in send(client, "/tools/request", text="hello").text and "붙여 넣어 주세요" in send(client, "/tools/request").text
    assert "/tools/request" in client.get("/tools").text and "/tools/request" in client.get("/tools/any").text


def test_api_key_header_is_hidden_in_a_capture_too():
    from lab.pcap_auto import talk
    m = read_request("GET / HTTP/1.1\nHost: a.test\nX-Api-Key: SECRETVALUE").message
    assert "SECRETVALUE" not in talk(m)[0]
