import io
import time
import zipfile

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import code_routes
from lab.code_routes import OPEN, SEEN, UNSEEN, find_routes, main


def table(*files):
    return {(r.method, r.path): (r.state, r.guard) for r in find_routes(files).routes}


def states(*files):
    return {f"{m} {p}": s for (m, p), (s, _g) in table(*files).items()}


def test_flask_sample():
    assert states(("a.py", code_routes.SAMPLE)) == {
        "POST /shop/orders/<int:number>/cancel": UNSEEN, "GET /shop/products": UNSEEN, "POST /shop/login": OPEN, "POST /admin/refund": SEEN, "GET /shop/me": SEEN, "GET /shop/cart/clear": SEEN}
    assert find_routes([("a.py", code_routes.SAMPLE)]).routes[0].path.endswith("cancel")


def test_fastapi():
    code = '''router = APIRouter(prefix="/items", dependencies=[Depends(get_current_user)])
app = FastAPI()
@router.delete("/{n}")
def remove(n: int): ...
@app.put("/a")
def a(user: Annotated[User, Depends(get_current_active_user)]): ...
@app.put("/b")
def b(db=Depends(get_db)): ...
@app.patch("/c", dependencies=[Security(verify_token)])
def c(): ...
@app.get("/d")
@cache_page
def d(author: str): ...
'''
    assert states(("main.py", code)) == {"DELETE /items/{n}": SEEN, "PUT /a": SEEN, "PUT /b": UNSEEN, "PATCH /c": SEEN, "GET /d": UNSEEN}


def test_django():
    urls = '''urlpatterns = [
    path("orders/", views.orders), path("cancel/<int:n>/", views.cancel), path("box/", login_required(views.box)), path("mine/", MineView.as_view()), path("open/", OpenView.as_view()),
    path("api/", include([path("x/", views.cancel)])), path("shop/", include("shop.urls")), path("admin/", admin.site.urls),
]
router.register("carts", CartViewSet)
'''
    views = '''@login_required
def orders(request): ...
@require_POST
def cancel(request, n): ...
def box(request): ...
class MineView(LoginRequiredMixin, ListView): ...
class OpenView(CreateView): ...
class Base(ModelViewSet):
    permission_classes = [IsAuthenticated]
class CartViewSet(Base): ...
'''
    assert states(("shop/urls.py", urls), ("shop/views.py", views)) == {
        "GET /orders/": SEEN, "POST /cancel/<int:n>/": UNSEEN, "GET /box/": SEEN, "GET /mine/": SEEN, "GET, POST /open/": UNSEEN, "POST /api/x/": UNSEEN, "모두 /admin/": SEEN, "모두 /carts": SEEN}


def test_express():
    server = '''const express = require("express");
const orders = require("./routes/orders");
app.use("/orders", requireLogin, orders);
app.post("/refund", requireRole("admin"), (req, res) => res.end());
app.post("/points", (req, res) => { give(req.body); });
app.post("/note", (req, res) => { if (!req.session.user) return res.sendStatus(401); save(req.body); });
app.post("/mail", mail.send);
app.route("/both").get(show).post(requireLogin, save);
// app.post("/old", nothing);
axios.post("/not-mine", data);
app.get("env");
'''
    controller = "exports.send = async (req, res) => {\n  if (!req.user) return res.sendStatus(401);\n};\n"
    assert states(("server.js", 'const mail = require("./controllers/mail");\n' + server), ("routes/orders.js", 'const router = require("express").Router();\nrouter.delete("/:id", remove);\n'), ("controllers/mail.js", controller)) == {
        "DELETE /orders/:id": SEEN, "POST /refund": SEEN, "POST /points": UNSEEN, "POST /note": SEEN, "POST /mail": SEEN, "GET /both": UNSEEN, "POST /both": SEEN}


def test_laravel():
    web = '''<?php
Route::middleware(['auth'])->prefix('admin')->group(function () {
    Route::post('/refund', [RefundController::class, 'store']);
});
Route::post('/points', [PointController::class, 'give']);
Route::post('/mine', [PointController::class, 'mine']);
Route::delete('/x', [PointController::class, 'x'])->middleware('can:delete');
Route::post('/guest', [LockedController::class, 'go'])->middleware('throttle:public');
'''
    php = "<?php\nclass PointController extends Controller {\n  public function give(Request $r) { add($r->all()); }\n  public function mine(Request $r) { add($r->user()); }\n}\nclass LockedController extends Controller {\n  function __construct() { $this->middleware('auth')->except('show'); }\n  function go() { }\n}\n"
    assert states(("routes/web.php", web), ("app/C.php", php)) == {"POST /admin/refund": SEEN, "POST /points": UNSEEN, "POST /mine": SEEN, "DELETE /x": SEEN, "POST /guest": SEEN}


def test_spring():
    code = '''@RestController
@RequestMapping("/api")
class OrderController {
    @PostMapping("/refund")
    @PreAuthorize("hasRole('ADMIN')")
    public void refund(@RequestBody Refund r) { }

    @DeleteMapping(value = "/orders/{id}", produces = "text/plain")
    public void remove(@PathVariable long id) { repo.deleteById(id); }

    @GetMapping("/mine")
    public List<Order> mine(Principal who) { return repo.of(who.getName()); }
}
'''
    assert states(("OrderController.java", code)) == {"POST /api/refund": SEEN, "DELETE /api/orders/{id}": UNSEEN, "GET /api/mine": SEEN}
    rules = 'http.authorizeHttpRequests(a -> a.requestMatchers("/api/orders/**").permitAll().anyRequest().authenticated());'
    found = table(("OrderController.java", code), ("SecurityConfig.java", rules))
    assert found["DELETE", "/api/orders/{id}"][0] == UNSEEN and found["GET", "/api/mine"] == (SEEN, "보안 설정의 anyRequest()")


def test_rails():
    base = "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\n  before_action :set_locale_from_user\nend\n"
    pages = "class PagesController < ApplicationController\n  skip_before_action :authenticate_user!, only: [:list]\n  def list\n  end\n  def create\n  end\n  private\n  def secret\n  end\nend\nclass FreeController < ActionController::Base\n  def update\n  end\nend\n"
    assert states(("a/application_controller.rb", base), ("a/pages_controller.rb", pages)) == {"GET pages#list": UNSEEN, "POST pages#create": SEEN, "POST free#update": UNSEEN}


def test_screen(client, tmp_path):  # noqa: F811
    page = send(client, "/code/routes", sample="1").text
    assert "먼저 볼 곳 1개" in page and "before_request의 only_staff" in page
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as box:
        box.writestr("p/app.py", '@app.post("/a<b>")\ndef a(): ...\n')
        box.writestr("p/tests/test_a.py", '@app.post("/t")\ndef a(): ...\n')
        box.writestr("p/broken.py", "def (")
    page = send(client, "/code/routes", files=(io.BytesIO(data.getvalue()), "p.zip")).text
    assert "/a&lt;b&gt;" in page and "주소 1개" in page and "broken.py" in page
    assert "읽을 수 없습니다" in send(client, "/code/routes", files=(io.BytesIO(data.getvalue()[:50]), "p.zip")).text
    assert "찾지 못했습니다" in send(client, "/code/routes", code="x = 1").text and "/code/routes" in client.get("/code").text


def test_command(tmp_path, capsys):
    (tmp_path / "app.py").write_text(code_routes.SAMPLE, encoding="utf-8")
    assert main([str(tmp_path)]) == 0
    said = capsys.readouterr().out
    assert "주소 6개" in said and "/shop/me" not in said and main([str(tmp_path / "none")]) == 2


@pytest.mark.parametrize("name", ["a.js", "a.php", "A.java", "a_controller.rb", "a.py", "a.go", "A.cs", "app/a/route.ts"])
def test_large_input_is_fast(name):
    began = time.perf_counter()
    for piece in ('app.post("/a", auth, (req, res) => {\n', "Route::middleware('auth')->group(function () {\n", "Route::", '@Controller class A { @PostMapping("/a") public void a( {\n', "class AController < BController\n  before_action :login\n  def a\n",
                  "app.route('/a')", ".get(", "requestMatchers(", "import {", "@app.post('/a')\ndef a(): pass\n", "path('a', f(", "(", 'r.Group("/a", func() {\n', 'r.Combo("/a")', '.Get("/a", b)', '[HttpGet("a")]', "[HttpGet]\npublic A b(", 'app.MapGet("/a", [Authorize] (', "[Authorize,", "class A : B\n", "export async function GET(", "r.Use("):
        find_routes([(name, "express Route:: @Controller net/http ControllerBase\n" * (name != "a.py") + piece * (60_000 // len(piece)))])
    assert time.perf_counter() - began < 12
