"""주소 목록: Go, C#, Next.js, 접속 기록과 견주기, 테스트 코드 만들기."""

import shutil
import subprocess
import textwrap
import threading
import time

import pytest
from flask import Flask, redirect
from werkzeug.serving import make_server

from lab import code_routes
from lab.code_routes import OPEN, SEEN, UNSEEN, Route, find_routes, main
from lab.code_routes_use import Finder, compare, make_tests
from tests.test_code_check import client, send  # noqa: F401
from tests.test_code_routes import states, table

LINE = '{ip} - - [26/Jul/2027:10:00:01 +0900] "{asked} HTTP/1.1" {status} 10 "-" "Mozilla/5.0"\n'


def log(*rows):
    return "".join(LINE.format(ip=ip, asked=asked, status=status) for ip, asked, status in rows)


def test_gin_group_and_use():
    code = '''import "github.com/gin-gonic/gin"
func main() {
	r := gin.Default()
	r.POST("/login", login)
	api := r.Group("/api")
	api.Use(AuthRequired())
	{
		api.GET("/me", me)
		r.POST("/export", exportAll)
	}
	admin := r.Group("/admin", RequireAdmin)
	admin.DELETE("/users/:id", drop)
	r.GET("/orders/:id", RequireLogin(), order)
	r.GET("/token", func(c *gin.Context) { c.Header.Get("/x", "y") })
}
func exportAll(c *gin.Context) { c.JSON(200, all()) }
'''
    found = table(("main.go", code))
    assert found["GET", "/api/me"][0] == found["DELETE", "/admin/users/:id"][0] == found["GET", "/orders/:id"][0] == SEEN
    assert found["POST", "/export"][0] == UNSEEN and found["POST", "/login"][0] == OPEN and len(found) == 6


def test_chi_blocks_combo_and_plain_go():
    code = '''import "net/http"
func routes(r chi.Router) {
	r.Route("/shop/{name}", func(r chi.Router) {
		r.Get("/list", list)
		r.Group(func(r chi.Router) {
			r.Use(mustBeLoggedIn)
			r.Post("/orders", order)
		})
		r.Post("/open", list)
	})
	m.Group("/keys", func() {
		m.Combo("/{id}").Get(showKey).Delete(bind(form{}), dropKey)
	}, reqToken())
	m.Combo("/free").Post(list)
	mux.HandleFunc("PUT /items/{id}", save)
	mux.HandleFunc("/mine", mine).Methods(http.MethodGet, "POST")
	mux.Handle("/wrapped", requireAuth(http.HandlerFunc(list)))
	r.With(auth.Required).Get("/with", list)
	http.Header.Get("/x")
}
func save(w http.ResponseWriter, r *http.Request) { if user == nil { http.Error(w, "", http.StatusUnauthorized) } }
func mine(w http.ResponseWriter, r *http.Request) { }
func list(w http.ResponseWriter, r *http.Request) { }
'''
    assert states(("a.go", code)) == {
        "GET /shop/{name}/list": UNSEEN, "POST /shop/{name}/orders": SEEN, "POST /shop/{name}/open": UNSEEN, "GET /keys/{id}": SEEN, "DELETE /keys/{id}": SEEN,
        "POST /free": UNSEEN, "PUT /items/{id}": SEEN, "GET, POST /mine": UNSEEN, "모두 /wrapped": SEEN, "GET /with": SEEN}


def test_csharp():
    code = '''[ApiController]
[Route("api/[controller]")]
[Authorize]
public class OrdersController : ControllerBase
{
    [HttpGet("{id}")]
    public IActionResult Show(int id) { return Ok(id); }

    [AllowAnonymous]
    [HttpPost("quote")]
    public IActionResult Quote([FromBody] Ask ask) { return Ok(1); }
}
public class ItemsController : Controller
{
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> Save(Item item) { return View(); }
    [HttpPost]
    [Authorize(Roles = "Admin")]
    public IActionResult Drop(int id) => Ok();
    [HttpGet]
    public IActionResult Mine() { return View(Of(User.Identity.Name)); }
}
'''
    small = '''var shop = app.MapGroup("/shop").RequireAuthorization();
shop.MapPost("/orders", (Order o) => Save(o));
app.MapGet("/items", () => All());
app.MapDelete("/items/{id}", Drop).RequireAuthorization("Admin");
shop.MapGet("/free", () => 1).AllowAnonymous();
'''
    assert states(("A.cs", code), ("Program.cs", small)) == {
        "GET /api/Orders/{id}": SEEN, "POST /api/Orders/quote": UNSEEN, "POST /Items/Save": UNSEEN, "POST /Items/Drop": SEEN, "GET /Items/Mine": SEEN,
        "POST /shop/orders": SEEN, "GET /items": UNSEEN, "DELETE /items/{id}": SEEN, "GET /shop/free": UNSEEN}
    assert set(states(("A.cs", code), ("Startup.cs", "options.FallbackPolicy = policy;")).values()) == {SEEN, UNSEEN}


def test_next():
    route = 'export async function GET() { return Response.json(all()) }\nexport async function DELETE(req, { params }) {\n  const session = await auth();\n  if (!session) return new Response("", { status: 401 });\n}\nexport const runtime = "edge";\n'
    actions = '"use server";\nexport async function addPoint(id, amount) { await db.add(id, amount) }\nexport async function rename(name) { const user = await requireUser(); }\n'
    page = 'export default async function handler(req, res) { res.json(1) }\n'
    found = states(("src/app/(shop)/api/orders/[id]/route.ts", route), ("app/actions.ts", actions), ("pages/api/pay/index.ts", page))
    assert found == {"GET /api/orders/[id]": UNSEEN, "DELETE /api/orders/[id]": SEEN, "POST 서버 액션 addPoint": UNSEEN, "POST 서버 액션 rename": SEEN, "모두 /api/pay": UNSEEN}
    note = find_routes([("middleware.ts", 'import { NextResponse } from "next/server";\nexport function middleware(req) { req.cookies.get("session") }'), ("app/actions.ts", actions)]).notes
    assert any("middleware" in n for n in note)


@pytest.mark.parametrize(("written", "file", "asked", "same", "odd"), [
    ("/orders/<int:n>/cancel", "a.py", "/orders/7/cancel", True, False), ("/orders/:id", "a.js", "/Orders/7", True, True), ("/orders/{id}", "a.py", "/Orders/7", False, False),
    ("/files/<path:name>", "a.py", "/files/a/b/c", True, False), ("/docs/[...slug]", "a.tsx", "/docs/a/b", True, False), ("/a/{b}", "a.go", "/a", False, False),
    ("/a", "a.py", "//a/", True, True), ("/", "a.py", "/", True, False), ("/api/{**}", "a.go", "/api/x/y", True, False),
])
def test_find_route(written, file, asked, same, odd):
    route, strange = Finder([Route("GET", written, file, 1, "f")]).find("GET", asked)
    assert (route is not None, strange) == (same, odd)


def test_exact_route_comes_first():
    routes = [Route("GET", "/orders/<n>", "a.py", 1, "one"), Route("GET", "/orders/export", "a.py", 2, "all"), Route("POST", "/orders/<n>", "a.py", 3, "save")]
    finder = Finder(routes)
    assert [finder.find(m, p)[0].name for m, p in [("GET", "/orders/export"), ("HEAD", "/orders/3"), ("POST", "/orders/export")]] == ["all", "one", "save"]


def test_compare():
    routes = [Route("POST", "/admin/refund", "a.js", 1, "refund"), Route("GET", "/list", "a.js", 2, "list"), Route("GET", "/me", "a.js", 3, "me", "requireLogin"), Route("POST", "/quiet", "a.js", 4, "quiet")]
    used = compare(routes, log(("203.0.113.9", "POST /admin/refund", 403), ("203.0.113.9", "POST /Admin/refund", 204), ("198.51.100.3", "GET /list?page=2", 200), ("198.51.100.3", "GET /me", 200),
                               ("203.0.113.9", "GET /old/77/dump", 200), ("203.0.113.9", "GET /old/78/dump", 200), ("203.0.113.9", "GET /nothing", 404), ("203.0.113.9", "GET /static/a.css", 200)) + "이상한 줄\n")
    assert [(u.route.name, u.calls, u.passed, u.lines) for u in used.uses] == [("refund", 2, 1, [1, 2]), ("list", 1, 1, [3])]
    assert used.total == 8 and used.quiet == 1 and used.unknown == [("GET", "/old/…/dump", 2)] and used.odd[0].odd == [(2, "203.0.113.9", "/Admin/refund", 204)]
    with pytest.raises(ValueError, match="읽을 수 있는 줄"):
        compare(routes, "x\n")


def test_compare_many_is_fast():
    routes = [Route("GET", f"/{{a}}/{{b}}/x{n}", "a.js", n, "f") for n in range(2000)]
    began = time.perf_counter()
    compare(routes, log(*(("203.0.113.9", f"GET /{n}/{n}/z", 200) for n in range(20_000))) + "a" * 100_000)
    assert time.perf_counter() - began < 8


APP = '''from flask import Flask
@app.get("/open/<int:n>")
def open_one(n): return all()
@app.post("/closed")
@login_required
def closed(): return ""
@app.get("/moved")
@login_required
def moved(): return ""
'''


def small_app():
    app = Flask("small")
    app.add_url_rule("/open/<int:n>", "a", lambda n: "all")
    app.add_url_rule("/closed", "b", lambda: ("", 401), methods=["POST"])
    app.add_url_rule("/moved", "c", lambda: redirect("/login"))
    return app


def test_made_pytest_works(tmp_path):
    (name, code), *_rest = make_tests(find_routes([("app.py", APP)]), [("app.py", APP)])
    assert name == "pytest"
    space = {}
    exec(compile(code, "made", "exec"), space)  # noqa: S102 - 방금 만든 코드가 정말 맞게 판정하는지 본다
    assert sorted(space["NEEDS_LOGIN"]) == [("GET", "/moved"), ("GET", "/open/1"), ("POST", "/closed")]
    test = space["test_needs_login"]
    app = small_app()
    test(app.test_client(), "POST", "/closed")
    test(app.test_client(), "GET", "/moved")
    with pytest.raises(AssertionError, match="/open/1 -> 200"):
        test(app.test_client(), "GET", "/open/1")


@pytest.mark.skipif(not shutil.which("node"), reason="Node가 있어야 돌려 볼 수 있다")
def test_made_node_test_works(tmp_path):
    code = make_tests(find_routes([("app.py", APP)]))[1][1]
    server = make_server("127.0.0.1", 0, small_app())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        path = tmp_path / "login-needed.test.mjs"
        path.write_text(code.replace(":3000", f":{server.port}"), encoding="utf-8")
        done = subprocess.run(["node", "--test", str(path)], capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
    finally:
        server.shutdown()
    assert "pass 2" in done.stdout and "fail 1" in done.stdout and "응답 200" in done.stdout


def test_made_tests_fit_the_framework():
    fast = "from fastapi import FastAPI\n@app.post('/a')\ndef a(): ...\n"
    assert "follow_redirects=False" in make_tests(find_routes([("a.py", fast)]), [("a.py", fast)])[0][1]
    django = "from django.urls import path\nurlpatterns = [path('a/', a)]\n"
    assert "generic(method, path)" in make_tests(find_routes([("a.py", django)]), [("a.py", django)])[0][1]
    assert [n[:4] for n, _c in make_tests(find_routes([("a.go", 'import "net/http"\nfunc a() { http.HandleFunc("/a", b) }')]))] == ["어느 언"]
    assert make_tests(find_routes([("a.py", "@app.get('/login')\ndef login(): ...\n")])) == []


def test_screen_with_log(client):  # noqa: F811
    page = send(client, "/code/routes", sample="1").text
    assert "3번, 성공 3번" in page and "/old/export" in page and "test_needs_login" in page and "/shop/orders/1/cancel" in page
    page = send(client, "/code/routes", code=textwrap.dedent(code_routes.SAMPLE)).text
    assert "견준 결과" not in page
    assert "읽을 수 있는 줄이 없습니다" in send(client, "/code/routes", code=code_routes.SAMPLE, log_text="hello").text


def test_command_with_log(tmp_path, capsys):
    (tmp_path / "app").mkdir()
    (tmp_path / "app/app.py").write_text(code_routes.SAMPLE, encoding="utf-8")
    (tmp_path / "access.log").write_text(code_routes.SAMPLE_LOG, encoding="utf-8")
    assert main([str(tmp_path / "app"), "--log", str(tmp_path / "access.log")]) == 0
    said = capsys.readouterr().out
    assert "/shop/orders/<int:number>/cancel  3번, 성공 3번" in said and "[코드에서 찾지 못함] GET /old/export" in said
    assert main([str(tmp_path / "app"), "--log", str(tmp_path / "none.log")]) == 2
