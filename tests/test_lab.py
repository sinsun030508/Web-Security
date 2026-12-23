from pathlib import Path

import pytest

from lab import lessons
from lab.app import create_app

XSS = "<img src=x onerror=alert(1)>"


@pytest.fixture
def client():
    return create_app().test_client()


def login(client, version, username, password):
    data = {"username": username, "password": password}
    return client.post(f"/{version}/login", data=data).text


@pytest.mark.parametrize("version", ["vulnerable", "safe"])
def test_normal_login(client, version):
    assert "로그인 성공: alice" in login(client, version, "alice", "alice-pass")
    assert "로그인 실패" in login(client, version, "alice", "wrong")
    assert "로그인 실패" in login(client, version, "nobody", "dummy")


def test_sql_injection_works_only_on_vulnerable_login(client):
    assert "로그인 성공: admin" in login(client, "vulnerable", "admin' --", "x")
    assert "로그인 실패" in login(client, "safe", "admin' --", "x")


def test_broken_sql_shows_db_error_only_on_vulnerable_login(client):
    assert "DB 오류" in login(client, "vulnerable", "'", "x")
    assert "로그인 실패" in login(client, "safe", "'", "x")


def test_reflected_xss_works_only_on_vulnerable_search(client):
    assert XSS in client.get("/vulnerable/search", query_string={"q": XSS}).text
    assert XSS not in client.get("/safe/search", query_string={"q": XSS}).text


def test_stored_xss_works_only_on_vulnerable_board(client):
    for version in ("vulnerable", "safe"):
        client.post(f"/{version}/board", data={"body": XSS})
    assert XSS in client.get("/vulnerable/board").text
    assert XSS not in client.get("/safe/board").text


def test_csp_only_on_safe_pages(client):
    assert "Content-Security-Policy" in client.get("/safe/search").headers
    assert "Content-Security-Policy" not in client.get("/vulnerable/search").headers


def test_unknown_host_is_rejected(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


HIDDEN = "미공개 신제품"
SQLI = "' OR 1=1 --"


def test_get_only_filter_is_bypassed_by_post(client):
    blocked = client.get("/vulnerable/filter", query_string={"name": SQLI}).text
    assert "필터가 차단했습니다" in blocked and HIDDEN not in blocked
    assert HIDDEN in client.post("/vulnerable/filter", data={"name": SQLI}).text


def test_safe_filter_page_resists_both_methods(client):
    assert HIDDEN not in client.get("/safe/filter", query_string={"name": SQLI}).text
    assert HIDDEN not in client.post("/safe/filter", data={"name": SQLI}).text
    assert "요청 결과: 노트북" in client.post("/safe/filter", data={"name": "노트북"}).text


@pytest.mark.parametrize("version", ["vulnerable", "safe"])
@pytest.mark.parametrize("page", ["login", "search", "board", "filter"])
def test_every_page_explains_the_code(client, version, page):
    text = client.get(f"/{version}/{page}").text
    assert "취약한 코드" in text and "고친 코드" in text


@pytest.mark.parametrize("lesson", [lessons.LOGIN, lessons.SEARCH, lessons.BOARD, lessons.FILTER])
def test_lesson_code_matches_real_code(lesson):
    for snippet in (lesson.vulnerable, lesson.fixed):
        source = {line.strip() for line in Path(snippet.file).read_text("utf-8").splitlines()}
        code = snippet.code.splitlines()
        for number in snippet.marks:
            assert code[number - 1].strip() in source


def test_wireshark_page(client):
    assert client.get("/wireshark").status_code == 200


def test_search_page_shows_the_html_sent_to_the_browser(client):
    shown = {v: client.get(f"/{v}/search", query_string={"q": "<b>"}).text for v in ("vulnerable", "safe")}
    assert "<pre>검색어: &lt;b&gt;</pre>" in shown["vulnerable"]
    assert "<pre>검색어: &amp;lt;b&amp;gt;</pre>" in shown["safe"]
