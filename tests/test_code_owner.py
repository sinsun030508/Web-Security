import time

import pytest

from lab.code_check import check_code

ONE = 'row = db.execute("SELECT * FROM orders WHERE id = ?", (number,)).fetchone()'


def keys(body, route='@app.get("/orders/<int:number>")', args="number"):
    code = f"{route}\ndef show({args}):\n" + "".join(f"    {row}\n" for row in body.split("\n"))
    result = check_code(code, lang="python")
    assert not result.error
    return [i.key for i in result.issues]


@pytest.mark.parametrize("body", [
    f"{ONE}\nreturn jsonify(dict(row))",
    'db.execute("DELETE FROM shop_messages WHERE message_id=%s", [number])\nreturn "ok"',
    'return jsonify(Order.query.get_or_404(number).to_dict())',
    'return db.session.get(Invoice, number).to_dict()',
    f"me = jwt.decode(bearer(), KEY, algorithms=['HS256'])\n{ONE}\nreturn jsonify(dict(row))",
])
def test_finds_lookup_without_owner(body):
    assert keys(body, '@app.post("/orders/<int:number>")') == ["owner"]


@pytest.mark.parametrize("body", [
    f'{ONE}\nif row["user_id"] != session["user_id"]:\n    abort(404)\nreturn jsonify(dict(row))',
    f"{ONE}\ncheck_owner(row)\nreturn jsonify(dict(row))",
    'row = db.execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (number, me)).fetchone()\nreturn row["x"]',
    'row = db.execute("SELECT * FROM products WHERE id = ?", (number,)).fetchone()\nreturn row["x"]',
    'row = db.execute("SELECT * FROM users WHERE id = ?", (session["id"],)).fetchone()\nreturn row["x"]',
    "return db.session.get(Order, g.order_id).name",
    "return Product.query.get_or_404(number).name",
])
def test_quiet_when_checked_or_public(body):
    assert "owner" not in keys(body)


def test_guards_and_plain_functions():
    body = f"{ONE}\nreturn row['x']"
    assert "owner" not in keys(body, '@app.get("/orders/<number>")\n@admin_required')
    assert "owner" not in keys(body, '@app.get("/orders/{number}")', "number: int, who=Depends(require_admin)")
    assert "owner" not in keys(body, "@cached")
    assert "owner" in keys(body, '@app.get("/orders/<number>")\n@login_required')  # 로그인했는지만 본다


def test_short_signing_key():
    def found(code, lang="python"):
        return "weakkey" in [i.key for i in check_code(code, lang=lang).issues]
    assert found('KEY = "shop"\njwt.encode(body, KEY, algorithm="HS256")') and found('jwt.decode(t, key="abc", algorithms=["HS256"])')
    assert not found('KEY = os.environ["KEY"]\njwt.encode(body, KEY)') and not found(f'jwt.encode(body, "{"a1" * 20}")')
    assert not found('def f(key):\n    return jwt.decode(t, key, algorithms=["HS256"])')
    assert found('const t = jwt.sign({ id: 1 }, "shop");', "js") and not found("jwt.sign({ id: 1 }, process.env.KEY);", "js")


def js(body, route='app.get("/orders/:id", login, async (req, res) => {'):
    return [i.key for i in check_code(f"{route}\n{body}\n}});", lang="js").issues if i.key == "owner"]


@pytest.mark.parametrize("body", [
    "res.json(await Order.findById(req.params.id));",
    "const id = Number(req.params.id);\nres.json(await Order.findByPk(id));",
    "const { id } = req.params;\nres.json(await prisma.order.findUnique({ where: { id } }));",
    "res.json(await Message.findOne({ _id: String(req.params.id) }));",
    'const rows = await db.query("SELECT * FROM orders WHERE id = $1", [req.params.id]);\nres.json(rows[0]);',
    "const me = jwt.verify(token(req), KEY);\nres.json(await Order.findById(req.params.id));",
])
def test_express_lookup_without_owner(body):
    assert js(body) == ["owner"]


@pytest.mark.parametrize("body", [
    "res.json(await Order.findOne({ _id: String(req.params.id), userId: req.user.id }));",
    "const o = await Order.findById(req.params.id);\nif (o.buyer !== req.session.id) return res.sendStatus(404);\nres.json(o);",
    "res.json(await Product.findById(req.params.id));",
    "res.json(await Order.findById(req.user.lastOrder));",
    'const rows = await db.query("SELECT * FROM orders WHERE id = $1 AND user_id = $2", [req.params.id, me]);\nres.json(rows);',
    "const o = await Order.findById(req.params.id);\nif (!canView(o, req)) return res.sendStatus(404);\nres.json(o);",
])
def test_express_quiet_when_checked_or_public(body):
    assert not js(body)


def test_express_guard_and_position():
    body = "res.json(await Order.findById(req.params.id));"
    assert not js(body, 'router.get("/orders/:id", requireAdmin, async (req, res) => {')
    issue, = check_code('// 주문\napp.get("/a", f);\napp.get("/orders/:id", login, async (req, res) => {\n  ' + body + "\n});", lang="js").issues
    assert issue.line == 4 and "userId" in issue.good
    assert not [i for i in check_code("app.get(" * 3000 + "Order.findById(" * 3000, lang="js").issues if i.key == "owner"]


def rails(body, head="class OrdersController < ApplicationController\n  before_action :authenticate_user!\n", rest=""):
    code = head + "  def show\n" + "".join(f"    {row}\n" for row in body.split("\n")) + "  end\n" + rest + "end\n"
    return [i.key for i in check_code(code, "orders_controller.rb").issues if i.key == "owner"]


@pytest.mark.parametrize("body", [
    "@order = Order.find(params[:id])",
    "render json: Shop::Order.includes(:items).find(params[:order_id])",
    "@user = User.find_by(id: params[:id])\nrender json: @user",
    "id = params[:id]\nOrder.find(id).destroy\nredirect_to orders_path",
    "@order = Order.where(id: params[:id]).first",
])
def test_rails_lookup_without_owner(body):
    assert rails(body) == ["owner"]


@pytest.mark.parametrize("body", [
    "@order = current_user.orders.find(params[:id])",
    "@order = Order.find(params[:id])\nauthorize @order",
    "@order = Order.find(params[:id])\nhead :not_found unless @order.user_id == session[:user_id]",
    "@order = Order.find_by(id: params[:id], user: current_user)",
    "@product = Product.find(params[:id])",
    "@order = Order.find(cart.order_id)",
])
def test_rails_quiet_when_checked_or_public(body):
    assert not rails(body)


def test_rails_guards_and_loaders():
    body = "@order = Order.find(params[:id])"
    assert not rails(body, "class Admin::OrdersController < ApplicationController\n")
    assert not rails(body, "class OrdersController < ApplicationController\n  before_action :require_admin\n")
    loader = "class OrdersController < ApplicationController\n  before_action :show, only: :edit\n"
    assert rails(body, loader) == ["owner"]
    assert not rails(body, loader, "  def edit\n    authorize @order\n  end\n")
    assert not check_code("class Report\n  def show(params)\n    Order.find(params[:id])\n  end\nend\n", "report.rb").issues


def sharp(body, marks="[HttpGet(\"{id}\")]", klass="[Authorize]\npublic class OrdersController : Controller", inputs="int id"):
    code = f"{klass}\n{{\n    {marks}\n    public async Task<IActionResult> Show({inputs})\n    {{\n        {body}\n    }}\n\n    [Authorize(Roles = \"Admin\")]\n    public IActionResult All() => View();\n}}\n"
    return [(i.key, i.line) for i in check_code(code, "a.cs").issues if i.key == "owner"]


@pytest.mark.parametrize("body", [
    "return Ok(await db.Orders.FindAsync(id));",
    "var user = await db.Users.FindAsync(id);\n        return Ok(user);",
    "return Ok(await db.Orders.Include(o => o.Items).FirstOrDefaultAsync(o => o.Id == id));",
    "return Ok(db.Orders.Where(o => o.OrderId == id).Single());",
    "return Ok(await db.Orders.FindAsync(new object[] { id }, token));",
])
def test_sharp_lookup_without_owner(body):
    assert sharp(body) == [("owner", 7)]


@pytest.mark.parametrize("body", [
    "return Ok(await db.Orders.FirstOrDefaultAsync(o => o.Id == id && o.UserId == me));",
    "var order = await db.Orders.FindAsync(id);\n        if (order.UserId != User.GetId()) return NotFound();\n        return Ok(order);",
    "return Ok(await db.Products.FindAsync(id));",
    "return Ok(await db.Orders.FindAsync(basket.OrderId));",
])
def test_sharp_quiet_when_checked_or_public(body):
    assert not sharp(body)


def test_sharp_guards_and_mapped():
    body = "return Ok(await db.Orders.FindAsync(id));"
    assert not sharp(body, '[HttpGet("{id}"), Authorize(Roles = "Admin")]') and not sharp(body, '[HttpGet("{id}")]\n    [Authorize(Policy = "Owner")]')
    assert not sharp(body, klass='[Authorize(Roles = "Admin")]\npublic class OrdersController : Controller') and not sharp(body, klass="public class AdminOrdersController : Controller")
    assert not sharp(body, klass="public class OrderReader")
    mapped = 'var app = WebApplication.CreateBuilder(args).Build();\napp.MapGet("/orders/{id}", async (int id, ShopDb db) => { return await db.Orders.FindAsync(id); })'
    assert [i.key for i in check_code(mapped + ".RequireAuthorization();\n", "a.cs").issues] == ["owner"]
    assert not check_code(mapped + '.RequireAuthorization("Admin");\n', "a.cs").issues


def test_many_lookups_are_fast():
    began = time.perf_counter()
    assert len(check_code("class O < ApplicationController\n" + "  def a\n    Order.find(params[:id])\n  end\n" * 2000, "a.rb").issues) == 2000
    assert len(check_code("public class O : Controller {\n" + "  public X A(int id) { return db.Orders.Find(id); }\n" * 2000, "a.cs").issues) == 2000
    assert time.perf_counter() - began < 10
