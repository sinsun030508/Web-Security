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
