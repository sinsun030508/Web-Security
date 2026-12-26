"""확인이 한 곳만 빠진 주소, nginx에서만 막은 주소, 옛 코드와 견주기, 남의 번호를 넣어 보는 테스트."""

import http.client
import io
import shutil
import subprocess
import threading
import time

import pytest
from flask import Flask, abort, request, session
from werkzeug.serving import make_server

from lab import case_study29, code_routes
from lab.code_check import check_code
from lab.code_conf import read_nginx
from lab.code_routes import Route, find_routes, main
from lab.code_routes_front import Picker, look
from lab.code_routes_use import difference, make_tests, named
from tests.test_code_check import client, send  # noqa: F401

GO = '''package main
import "github.com/gin-gonic/gin"
func main() {
	r := gin.Default()
	r.GET("/admin/list", RequireAdmin(), list)
	r.POST("/admin/refund", refund)
}
func refund(c *gin.Context) { c.JSON(200, 1) }
'''


def lines(code, name):
    return [i.line for i in check_code(code, name).issues if i.key == "noguard"]


def test_one_missing_guard():
    assert lines(GO, "main.go") == [6]
    assert lines("<?php\nRoute::get('/admin/list', $f)->middleware('auth');\nRoute::post('/admin/refund', function () { return 1; });\n", "web.php") == [3]
    code = '@app.get("/admin/a")\n@admin_required\ndef a(): ...\n\n@app.post("/admin/b")\ndef b(): ...\n'
    assert lines(code, "a.py") == [5]
    assert lines(code.replace("def b(): ...", "def b():\n    if not current_user.is_admin: abort(403)"), "a.py") == []
    assert lines(code.replace("/admin/b", "/admin/login"), "a.py") == lines(code.replace("@admin_required\n", ""), "a.py") == lines(code.replace("/admin/b", "/list"), "a.py") == []


def test_admin_may_see_everyone():
    code = 'router.%s"/admin/orders/:id", requireAdmin, async (req, res) => {\n  res.json(await Order.findOne({ _id: String(req.params.id) }));\n});\n'
    assert check_code(code % "get(", "a.js").issues == []
    late = 'router.use("/admin", requireAdmin);\n' + (code % "get(").replace(", requireAdmin", "")
    assert check_code(late, "a.js").issues == []
    assert [i.key for i in check_code(late.replace("requireAdmin", "requireLogin"), "a.js").issues] == ["owner"]


def test_front_of_the_case():
    behind, _count = look(find_routes([("server.js", case_study29.CODE)]).routes, case_study29.NGINX)
    assert {b.route.path: [(way, where) for way, where, _line in b.detours] for b in behind} == {"/admin/export": [("/Admin/export", "/")], "/admin/notice": [("/Admin/notice", "/")]}


@pytest.mark.parametrize(("conf", "file", "ways"), [
    ("location = /admin { deny all; } location / { }", "a.js", ["/Admin", "/admin/"]), ("location = /admin { deny all; } location / { }", "a.rb", ["/admin/"]),
    ("location = /admin { deny all; } location / { }", "a.py", []), ("location ~* ^/admin { return 403; } location / { }", "a.js", []),
    ("location /admin { auth_basic x; } location ~* ^/admin { deny all; }", "a.js", []), ("deny all; location /admin { proxy_pass http://a; }", "a.js", []),
    ("location /admin { auth_request /check; location /admin/x { } }", "a.js", ["/Admin"]),
])
def test_front_ways(conf, file, ways):
    behind, _count = look([Route("GET", "/admin", file, 1, "f")], f"server {{ {conf} }}")
    assert [way for b in behind for way, _where, _line in b.detours] == ways and len(behind) == 1


def test_front_open_places():
    routes = [Route("GET", "/admin", "a.js", 1, "f"), Route("POST", "/list", "a.js", 1, "f"), Route("GET", "/list", "a.js", 1, "f"), Route("GET", "/safe", "a.js", 1, "f", "requireLogin")]
    conf = "server { auth_basic x; location /admin { auth_basic off; } location /list { auth_basic off; limit_except GET { deny all; } } location /safe { } }"
    assert [(b.route.method, b.how) for b in look(routes, conf)[0]] == [("POST", "limit_except GET")]
    with pytest.raises(ValueError, match="location"):
        look(routes, "hello")


@pytest.mark.skipif(not shutil.which("nginx"), reason="진짜 nginx가 있어야 견줄 수 있다")
def test_picks_like_nginx(tmp_path):
    places = ["/", "/admin", "= /admin", "^~ /admin/img/", "~ \\.csv$", "~* ^/ADMIN/x", "/admin/deep { return 200 7; location ~ z$ { return 200 8; } location /admin/deep/er { return 200 9; } }"]
    inside = " ".join(f"location {p}" if "{" in p else f"location {p} {{ return 200 {n}; }}" for n, p in enumerate(places))
    conf = tmp_path / "n.conf"
    temps = " ".join(f"{k}_temp_path {tmp_path}/{k};" for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    conf.write_text(f"daemon off; pid {tmp_path}/pid; error_log {tmp_path}/err; events {{ }} http {{ access_log off; {temps} server {{ listen 127.0.0.1:18931; {inside} }} }}")
    run = subprocess.Popen(["nginx", "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        server = next(r for r in read_nginx(conf.read_text()).walk() if r.name == "server")
        for path in ("/", "/admin", "/admin/", "/Admin", "/admin/img/a.csv", "/admin/a.csv", "/admin/x", "/admin/deep", "/admin/deep/er", "/admin/deep/z", "/admin/deep/a.csv", "/admin/deep/er/z"):
            for _try in range(50):
                try:
                    ask = http.client.HTTPConnection("127.0.0.1", 18931, timeout=5)
                    ask.request("GET", path)
                    break
                except ConnectionRefusedError:
                    time.sleep(0.1)
            assert ask.getresponse().read().decode() == Picker().pick(server, path).first("return", 1), path
    finally:
        run.terminate()
        run.wait(10)


def test_slow_pattern_is_not_run():
    began = time.perf_counter()
    look([Route("GET", "/" + "a" * 60, "a.js", 1, "f")], "server { location ~ ^/(a+)+$ { deny all; } location / { } }")
    assert time.perf_counter() - began < 2


def test_difference():
    old = [Route("GET", "/orders/<int:n>", "a.py", 1, "a", "login_required"), Route("GET", "/old", "a.py", 2, "b"), Route("GET", "/list", "a.py", 3, "c"), Route("GET", "/x", "a.py", 4, "d")]
    new = [Route("GET", "/orders/<int:number>", "a.py", 1, "a"), Route("POST", "/new", "a.py", 2, "b"), Route("GET", "/list", "a.py", 3, "c", "login_required"), Route("GET", "/x", "a.py", 4, "d"), Route("GET", "/y", "a.py", 5, "e", "auth")]
    done = difference(old, new)
    assert [b.path for _a, b in done.lost] == ["/orders/<int:number>"] and [r.path for r in done.fresh] == ["/new"] and done.added == 2
    assert [r.path for r in done.gone] == ["/old"] and [b.path for _a, b in done.fixed] == ["/list"]


@pytest.mark.parametrize(("path", "want"), [
    ("/orders/<int:number>/x", ("/orders/{number}/x", ["number"])), ("/a/:id/b/:no", ("/a/{id}/b/{no}", ["id", "no"])), ("/a/{id:int}", ("/a/{id}", ["id"])), ("/a/[slug]", ("/a/{slug}", ["slug"])),
    ("/a/<path:rest>", ("", [])), ("/a/{id}.json", ("", [])), ("/a", ("/a", [])),
])
def test_named(path, want):
    assert named(path) == want


SHOP = '''from flask import Flask
@app.get("/orders/<int:number>")
@login_required
def order(number): return find(number)
@app.get("/notes/<int:number>")
@login_required
def note(number): return find(number)
@app.get("/admin/orders/<int:number>")
@admin_required
def every(number): return find(number)
'''


def shop():
    app = Flask("shop")
    app.secret_key = "test"

    def login():
        session["name"] = request.form["name"]
        return ""

    def order(number):
        if session.get("name") != "bob":
            abort(404)
        return "bob"
    app.add_url_rule("/login", "login", login, methods=["POST"])
    app.add_url_rule("/orders/<int:number>", "order", order)
    app.add_url_rule("/notes/<int:number>", "note", lambda number: "누구나")
    return app


def owner_tests():
    made = dict(make_tests(find_routes([("app.py", SHOP)]), [("app.py", SHOP)]))
    return made["남의 번호를 넣어 보는 pytest"], made["남의 번호를 넣어 보는 Node 테스트"]


def test_made_owner_pytest_works():
    space = {}
    exec(compile(owner_tests()[0], "made", "exec"), space)  # noqa: S102 - 방금 만든 코드가 정말 맞게 판정하는지 본다
    assert space["NOT_MINE"] == [("GET", "/orders/{number}"), ("GET", "/notes/{number}")] and space["BOBS"] == {"number": 1002}
    test, app = space["test_other_members_things_are_closed"], shop()
    test(app.test_client(), "GET", "/orders/{number}")
    with pytest.raises(AssertionError, match="/notes/{number} -> 200"):
        test(app.test_client(), "GET", "/notes/{number}")
    space["test_bob_can_see_his_own"](app.test_client(), "/orders/{number}")


@pytest.mark.skipif(not shutil.which("node"), reason="Node가 있어야 돌려 볼 수 있다")
def test_made_owner_node_works(tmp_path):
    server = make_server("127.0.0.1", 0, shop())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        path = tmp_path / "not-mine.test.mjs"
        path.write_text(owner_tests()[1].replace(":3000", f":{server.port}"), encoding="utf-8")
        done = subprocess.run(["node", "--test", str(path)], capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
    finally:
        server.shutdown()
    assert "pass 1" in done.stdout and "fail 1" in done.stdout and "/notes/{number}" in done.stdout, done.stdout


def test_screen(client):  # noqa: F811
    page = send(client, "/code/routes", sample="1").text
    assert "nginx 설정과 견준 결과" in page and "/shop/orders/" in page
    page = send(client, "/code/routes", code=case_study29.CODE, nginx=case_study29.NGINX).text
    assert "/Admin/export" in page and "옛 코드와 견준" not in page
    page = send(client, "/code/routes", files=(io.BytesIO(GO.encode()), "a.go"), before=(io.BytesIO(GO.replace('refund", ', 'refund", RequireAdmin(), ').encode()), "a.go")).text
    assert "확인이 사라짐" in page and "예전에는 RequireAdmin" in page
    assert "묶음을 찾지 못했습니다" in send(client, "/code/routes", code=code_routes.SAMPLE, nginx="hello").text


def test_command(tmp_path, capsys):
    for name, code in (("now", case_study29.CODE), ("old", case_study29.CODE.replace('"/admin/export", ', '"/admin/export", requireLogin, '))):
        (tmp_path / name).mkdir()
        (tmp_path / name / "server.js").write_text(code, encoding="utf-8")
    (tmp_path / "n.conf").write_text(case_study29.NGINX, encoding="utf-8")
    now, old, conf = (str(tmp_path / n) for n in ("now", "old", "n.conf"))
    assert main([now, "--nginx", conf, "--before", old]) == 1
    said = capsys.readouterr().out
    assert "[돌아갈 수 있음] GET /admin/export" in said and "[확인이 사라짐] GET /admin/export" in said
    assert main([now, "--before", now]) == 0 and main([now, "--before", old + "x"]) == main([now, "--nginx", conf + "x"]) == 2


def test_csv_and_report(client):  # noqa: F811
    page = send(client, "/code/routes", code='app.post("/admin/x", (req, res) => { res.send("") });', format="csv")
    assert page.mimetype == "text/csv" and page.data.startswith(b"\xef\xbb\xbf") and ",POST,/admin/x," in page.text
    assert "'=1+1" in code_routes.as_csv([Route("GET", "=1+1", "a.js", 1, "f")])
    assert 'name="kind" value="noguard"' in send(client, "/code/routes", sample="1").text
    made = send(client, "/tools/report", kind="noguard", where="POST /admin/x", steps="a\nb", seen="c").text
    assert "test_admin_pages_need_admin" in made


def test_csharp_siblings():
    def lines(delete="", base="ControllerBase", second='[Authorize(Roles = "admin")]'):
        code = f'''[Route("api/vpn")]
public class VpnController(StaffDb db) : {base}
{{
    [Authorize(Roles = "admin")]
    [HttpPost("devices")]
    public IActionResult Add(NewDevice d) {{ return Ok(); }}

    {second}
    [HttpGet("devices")]
    public IActionResult All() {{ return Ok(); }}

    {delete}
    [HttpDelete("devices/{{id:int}}")]
    public IActionResult Remove(int id) {{ return Ok(); }}
}}
'''
        return [i.line for i in check_code(code, lang="cs").issues if i.key == "noguard"]
    assert lines() == [13] and lines('[Authorize(Roles = "admin")]') == lines("[Authorize]") == lines("[AllowAnonymous]") == []
    assert lines(base="BaseApiController") == [] and lines(second="") == [] and lines(second="[Authorize]") == []
