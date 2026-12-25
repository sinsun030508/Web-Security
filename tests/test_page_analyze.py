import io
import time
from pathlib import Path

import pytest

from lab.app import create_app
from lab.deep import TOPICS
from lab.page_analyze import GUESSES, analyze_page

BAD = """<!doctype html>
<title>가게</title>
<!-- TODO: 관리자 password=hunter22 지우기 -->
<script src="https://cdn.example/a.js"></script>
<form action="http://pay.example/go">
  <input name="user"><input type="password" name="pw">
</form>
<form method="post"><input type="hidden" name="price" value="100"></form>
<a href="/item?id=3">상품</a><a href="https://other.example/x">밖</a>
<iframe src="https://ads.example/"></iframe>
<button onclick="go()">x</button>
<script>
var api_key = "k-1234567890";
box.innerHTML = location.hash;
</script>
"""


def by_title(page):
    return {i.title: i for i in page.issues}


def test_finds_problems_with_line_numbers():
    found = by_title(analyze_page(BAD))
    lines = {
        "주석에 내부 정보로 보이는 글이 있음": 3, "다른 사이트의 스크립트를 확인 없이 실행": 4,
        "비밀번호를 주소에 담아 보내는 폼": 5, "비밀번호가 암호화 없이 전송되는 폼": 5,
        "입력값이 다른 사이트로 전송됨": 5, "중요한 값이 숨은 칸에 들어 있음": 8, "CSRF 토큰이 없는 폼": 8,
        "다른 사이트 창에 제한이 없음": 10, "HTML 안에 스크립트가 섞여 있음": 11,
        "스크립트에 비밀번호나 키로 보이는 값이 있음": 13, "주소의 값이 HTML로 들어갈 수 있음(DOM XSS)": 14}
    assert {title: i.line for title, i in found.items()} == lines


def test_secrets_are_not_shown():
    text = repr(analyze_page(BAD).issues)
    assert "hunter22" not in text and "k-1234567890" not in text


def test_clean_page_has_no_issues():
    page = analyze_page("""<title>ok</title><script src="/a.js"></script><!-- 머리 -->
        <form method="post" action="/login"><input type="hidden" name="csrf_token" value="x">
        <input name="user"><input type="password" name="pw"></form>""", "https://shop.test/login")
    assert page.issues == [] and len(page.surface) == 3


def test_inputs_and_links():
    page = analyze_page(BAD, "http://shop.test/p?next=/home")
    assert [i.name for i in page.params] == ["next", "id"]
    assert page.inside == ["/item"] and page.outside == ["https://other.example"]
    topics = {i.name: [g[0] for g in i.guesses] for _w, i in page.surface}
    assert topics["next"] == ["redirect"] and topics["pw"] == ["brute"] and "price" in topics["price"]
    assert "access" in topics["id"] and "sqli" in topics["user"]


def test_mixed_content_only_on_https():
    html = '<img src="http://shop.test/a.png">'
    assert analyze_page(html, "https://shop.test/").issues
    assert not analyze_page(html, "http://shop.test/").issues


def test_guessed_topics_exist():
    assert {g[0] for g in GUESSES} | {"upload", "brute", "csrf", "errors", "xss"} <= set(TOPICS)


@pytest.mark.parametrize("html", [
    "", "<", "<form><form><input name=a", "<script>alert(1)", "<a href='http://[bad'>x</a><form action='//['>",
    "<!--", "<input name>" * 50, "\0<title>\x1b[31m", "<![CDATA[", "<!DOCTYPE", "<form method=post action='http://[x'><input type=password name=p>"])
def test_broken_html_does_not_crash(html):
    analyze_page(html)
    analyze_page(html, "http://a.test/")


@pytest.mark.parametrize("piece", ["<", "<a ", "<!--", "eyJ" + "a" * 20, "secret", "<script>", "<form><input name=a>", "a='"])
def test_large_page_is_fast(piece):
    began = time.monotonic()
    analyze_page("<script>" + piece * (400_000 // len(piece)))
    analyze_page(piece * (400_000 // len(piece)))
    assert time.monotonic() - began < 15


# ---- 화면 ----

@pytest.fixture
def client():
    app = create_app(progress_path=None)
    app.config["TESTING"] = True
    client = app.test_client()
    client.get("/page")
    with client.session_transaction() as s:
        client.token = s["csrf_token"]
    return client


def test_paste(client):
    page = client.post("/page", data={"csrf_token": client.token, "html": BAD}).text
    assert "CSRF 토큰이 없는 폼" in page and "헤더가 없어" in page
    assert "<iframe" not in page and "hunter22" not in page
    assert "Ctrl+U" in client.post("/page", data={"csrf_token": client.token, "html": "글자"}).text


def test_only_my_computer_is_fetched(client):
    for url in ("http://example.com/", "file:///etc/passwd", "http://127.0.0.1@example.com/"):
        assert "실습 사이트만" in client.get("/page", query_string={"url": url}).text


def test_real_lab_pages(client, live_server):
    bad = client.get("/page", query_string={"url": f"{live_server}/vulnerable/csrf-none"}).text
    assert "404 오류" in bad
    price = client.get("/page", query_string={"url": f"{live_server}/vulnerable/price"}).text
    assert "중요한 값이 숨은 칸에 들어 있음" in price and "이 페이지에 값을 넣어 점검하기" in price
    safe = client.get("/page", query_string={"url": f"{live_server}/safe/login"}).text
    assert "CSRF 토큰이 없는 폼" not in safe


def test_page_from_capture(client):
    data = Path("lab/captures/sample-attack.pcap").read_bytes()
    report = client.post("/packets/auto", data={
        "csrf_token": client.token, "file": (io.BytesIO(data), "a.pcap")}).location
    assert "이 페이지 분석하기" in client.get(report + "/talk/148").text
    page = client.get(report + "/page/148")
    assert page.status_code == 200 and "패킷 149번" in page.text
    assert "<script>alert(1)" not in page.text
    assert client.get(report + "/page/1").status_code == 404
