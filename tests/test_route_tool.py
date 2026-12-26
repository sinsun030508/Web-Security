"""같은 주소를 서버마다 다르게 읽는 규칙과 살펴보기. 기대값은 진짜 nginx 1.24, Apache 2.4.58, Flask 3.1, Express 5.3, Go 1.27에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study85 import CONFIG
from lab.code_base import HELP
from lab.code_check import check_code
from lab.route_rules import MOVED, NONE, OPEN, apache_sees, apache_sends, express, flask, go, nginx_sees, nginx_sends, under, ways
from lab.route_tool import SAMPLE, look_route


@pytest.mark.parametrize("path, seen", [
    ("/admin", "/admin"), ("//admin", "/admin"), ("/%61dmin", "/admin"), ("/x/%2e%2e/admin", "/admin"), ("/x%2f..%2fadmin", "/admin"), ("/admin/.", "/admin/"), ("/admin;a", "/admin;a"), ("/%2561dmin", "/%61dmin"), ("/../admin", None), ("/a%zz", None), ("/a%00", None), ("/Admin", "/Admin"),
])
def test_what_nginx_matches(path, seen):
    assert nginx_sees(path) == seen


def test_what_nginx_sends():
    assert nginx_sends("/x/%2e%2e/admin", "/admin", "/", "") == "/x/%2e%2e/admin"
    assert nginx_sends("/in/%2561", "/in/%61", "/in/", "/x/") == "/x/%2561" and nginx_sends("/a^b", "/a^b", "/", "/") == "/a^b" and nginx_sends("/a%5eb", "/a^b", "/", "/") == "/a%5Eb"


def test_apache():
    assert [apache_sees(p) for p in ("//a/./b", "/a%2fb", "/a%2fb/../c", "/../a", "/a%zz", "/%61")] == ["/a/b", 404, "/c", 400, 400, "/a"]
    assert apache_sends("/a b") == "/a%20b" and under("/a", "/a/b") and not under("/a", "/ab")


@pytest.mark.parametrize("path, in_flask, in_express, in_go", [
    ("/admin", OPEN, OPEN, OPEN), ("/Admin", NONE, OPEN, NONE), ("/admin/", NONE, OPEN, NONE), ("/%61dmin", OPEN, NONE, OPEN), ("//admin", OPEN, NONE, MOVED), ("/%2fadmin", OPEN, NONE, NONE), ("/./admin", NONE, NONE, MOVED), ("/%2e/admin", NONE, NONE, NONE), ("/admin;a=1", NONE, NONE, NONE), ("/admin%zz", NONE, NONE, NONE),
])
def test_what_programs_open(path, in_flask, in_express, in_go):
    assert (flask("/admin", path)[0], express("/admin", path)[0], go("/admin", path)[0]) == (in_flask, in_express, in_go)


def test_inner_slashes_and_ways():
    assert flask("/a/b", "/a//b") == (MOVED, "/a/b") and go("/a/b", "/a//b") == (MOVED, "/a/b") and flask("/d/", "/d") == (MOVED, "/d/") and go("/d/", "/d") == (MOVED, "/d/")
    found = [p for p, _how in ways("/in/admin")]
    assert len(found) == len(set(found)) == 18 and found[0] == "/in/admin" and "/In/admin" in found and "/%69n/admin" in found


def opened(text):
    return {(name, r.path) for c in look_route(text).closed for r in c.rows for name, result, _m in r.apps if result == OPEN}


PROXY = "location / { proxy_pass http://a; }\n"


def test_nginx_configs():
    assert opened("location /admin { deny all; }\n" + PROXY) == {("Express", "/Admin")}
    assert {p for n, p in opened("location = /admin { deny all; }\n" + PROXY)} == {"/admin/", "/Admin"}
    assert not opened("location ~* ^/admin { deny all; }\n" + PROXY) and not opened("location /admin { deny all; }\nlocation / { root /srv; }\n")
    # 앞을 떼고 넘기는 길로도 같은 곳에 닿는다
    assert ("Express", "/Admin") in opened("location /admin { auth_basic x; proxy_pass http://a; }\n" + PROXY)
    titles = {f.title: f.severity for f in look_route("location = /a { deny all; }\nlocation /in/ { return 403; }\n" + PROXY).findings}
    assert titles["뒤가 Express이면 막은 곳이 열림"] == "높음" and titles["그 글자 그대로일 때만 막음"] == "중간" and titles["끝의 `/`가 없는 주소는 막지 않음"] == "낮음"
    assert ("Express", "/In/list") in opened("location /in/ { return 403; }\n" + PROXY)
    assert look_route("merge_slashes off;\nlocation /admin { deny all; }\n" + PROXY).notes


def test_apache_configs():
    assert opened('<Location "/admin">\nRequire all denied\n</Location>\nProxyPass "/" "http://a/"\n') == {("Express", "/Admin")}
    assert opened('<LocationMatch "^/admin$">\nRequire valid-user\n</LocationMatch>\nProxyPass / http://a/\n') == {("Express", "/Admin"), ("Express", "/admin/"), ("Express", "/admin/.")}


def test_what_cannot_be_read():
    for text in ("", "x", PROXY, "GET /a HTTP/1.1"):
        with pytest.raises(ValueError):
            look_route(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/route").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/route", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "열림" in page and "sev-높음" in page and "넣은 요청" in page
    assert tool_for_text(SAMPLE) == tool_for_text(CONFIG) == tool_for_file("a.txt", SAMPLE.encode()) == "route_tool"
    assert tool_for_text("GET /a HTTP/1.1\nHost: a.example\n\n") != "route_tool"


BAD = {
    "js": 'const app = express();\napp.use((req, res, next) => {\n  if (req.path.startsWith("/admin") && !req.session.isAdmin) return res.sendStatus(403);\n  next();\n});\n',
    "java": 'String uri = request.getRequestURI();\nif (uri.startsWith("/admin/")) {\n    response.sendError(403);\n}\n', "kotlin": 'val uri = request.requestURI\nif (uri.startsWith("/admin/")) {\n    response.sendError(403)\n}\n',
}


@pytest.mark.parametrize("lang", BAD)
def test_gate_by_letters(lang):
    assert [i.key for i in check_code(BAD[lang], lang=lang).issues].count("pathgate") == 1
    assert "pathgate" not in [i.key for i in check_code(HELP["pathgate"][4][lang], lang=lang).issues]


@pytest.mark.parametrize("code", [
    BAD["js"].replace("req.path.", "req.path.toLowerCase()."), BAD["js"].replace("/admin", "/public"), BAD["js"].replace("return res.sendStatus(403)", "log(1)").replace("!req.session.isAdmin", "on"), BAD["js"].replace("  if", "  // if"),
])
def test_code_that_is_fine(code):
    assert "pathgate" not in [i.key for i in check_code(code, lang="js").issues]
