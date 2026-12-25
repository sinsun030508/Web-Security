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
    assert keys(body) == ["owner"]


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
