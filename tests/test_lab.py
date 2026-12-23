import pytest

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
