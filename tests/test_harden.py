import ast

import pytest
from test_pcap_auto import client  # noqa: F401

from lab.code_check import check_code
from lab.harden import SERVERS, WHY, make, read_options
from lab.page_headers import header_problems


def options(**given):
    return read_options({"server": "nginx", **given})[0]


@pytest.mark.parametrize("server", SERVERS)
def test_generated_settings(server):
    headers, files, notes = make(options(server=server, https="1", hosts="https://cdn.example.com", login="/account/login"))
    assert not header_problems(headers) and {name for name, _v in headers} == set(WHY) and notes
    text = "\n".join(code for _name, code in files)
    assert "https://cdn.example.com" in text and "frame-ancestors 'none'" in text
    if server not in ("apache", "caddy", "django"):  # 이 셋은 로그인 제한을 따로 더하라고 안내한다
        assert "/account/login" in text
    if server in ("nginx", "apache", "caddy"):
        assert text.count("{") == text.count("}")
    for name, code in files:
        if name.endswith((".py", ".js")):
            result = check_code(code, name)
            assert not result.error and not result.issues, result.issues


def test_http_and_frame_options():
    headers = dict(make(options(frame="1", inline_style="1"))[0])
    assert "Strict-Transport-Security" not in headers and headers["X-Frame-Options"] == "SAMEORIGIN"
    assert "frame-ancestors 'self'" in headers["Content-Security-Policy"] and "style-src 'self' 'unsafe-inline'" in headers["Content-Security-Policy"]
    for server in SERVERS:
        assert "443" not in make(options(server=server))[1][0][1]


def test_flask_code_works(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "test")
    space = {"__name__": "lab"}
    exec(compile(ast.parse(make(options(server="flask", https="1"))[1][0][1]), "app.py", "exec"), space)
    site = space["app"].test_client()
    codes = [site.post("/login").status_code for _ in range(6)]
    assert codes == [404] * 5 + [429]
    assert site.get("/").headers["X-Content-Type-Options"] == "nosniff"


def test_only_expected_shapes_get_into_settings():
    chosen, problems = read_options({"server": "x", "hosts": "https://a.com/ https://b.com; evil http://c.com", "login": '/a" ;}'})
    assert chosen["server"] == "nginx" and chosen["hosts"] == ["https://a.com"] and chosen["login"] == "/login"
    assert len(problems) == 4


def test_page(client):  # noqa: F811
    page = client.get("/harden").text
    assert "limit_req_zone" in page and "Strict-Transport-Security" in page
    page = client.get("/harden", query_string={"server": "django", "hosts": "<script>"}).text
    assert "SECURE_CONTENT_TYPE_NOSNIFF" in page and "<script>" not in page
    home = client.get("/").text
    assert all(link in home for link in ('href="/code"', 'href="/logs/file"', 'href="/harden"'))
