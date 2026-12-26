import time

import pytest

from lab.code_check import check_code

PY = '''@app.post("/webhook/payment")
def paid():
    event = request.get_json()
{check}    db.execute("UPDATE orders SET status = 'paid' WHERE id = ?", (event["order"],))
    return "", 204
'''
JS = '''app.post("/webhooks/toss", async (req, res) => {{
{check}  const {{ orderId, status }} = req.body;
  if (status === "DONE") await Order.updateOne({{ _id: orderId }}, {{ paid: true }});
  res.sendStatus(200);
}});

app.get("/sign-in", verify, (req, res) => res.render("signature"));
'''
PHP = '''<?php
$event = json_decode(file_get_contents('php://input'), true);
{check}$db->prepare("UPDATE orders SET paid = 1 WHERE id = ?")->execute([$event['order_id']]);
'''


def keys(code, lang):
    return [(i.key, i.line) for i in check_code(code, lang=lang).issues if i.key in ("webhook", "sigcompare")]


@pytest.mark.parametrize("code, lang, line, checks", [
    (PY, "python", 1, ["    if not good_signature(request):\n        abort(400)\n", "    paid = requests.get(f'{API}/payments/{int(event[\"id\"])}', timeout=5).json()\n"]),
    (JS, "js", 1, ["  if (!verify(req)) return res.sendStatus(400);\n", "  const real = await axios.get(API + Number(req.body.id));\n"]),
    (PHP, "php", 2, ["if (!hash_equals($made, $sent)) exit;\n"]),
])
def test_unsigned_hooks(code, lang, line, checks):
    assert keys(code.format(check=""), lang) == [("webhook", line)]
    note = "    # 서명 확인 signature\n" if lang == "python" else "// 서명 확인 signature\n"
    assert keys(code.format(check=note), lang) == [("webhook", line)]
    for check in checks:
        assert keys(code.format(check=check), lang) == []


@pytest.mark.parametrize("code, lang", [
    ('@app.get("/webhook")\ndef a():\n    x = request.json\n    x.save()\n', "python"),
    ('@app.route("/webhooks")\ndef a():\n    x = request.json\n    x.save()\n', "python"),
    ('@app.post("/webhooks/<int:number>")\ndef a(number):\n    x = request.json\n    x.save()\n', "python"),
    ('@app.post("/webhooks")\n@login_required\ndef a():\n    x = request.json\n    x.save()\n', "python"),
    ('@app.post("/webhook")\ndef a():\n    print(request.json)\n    return ""\n', "python"),
    ('app.post("/webhooks", requireAdmin, (req, res) => {\n  Hook.create(req.body);\n});\n', "js"),
    ('app.post("/orders", (req, res) => {\n  Order.create(req.body);\n});\n', "js"),
])
def test_other_routes_are_quiet(code, lang):
    assert keys(code, lang) == []


@pytest.mark.parametrize("code, lang, line", [
    ("made = hmac.new(KEY, body, hashlib.sha256).hexdigest()\nif made != request.headers['X-Signature']:\n    abort(400)\n", "python", 2),
    ("const expected = crypto.createHmac('sha256', KEY).update(body).digest('hex');\nif (expected !== sent) return;\n", "js", 2),
    ("<?php\n$made = hash_hmac('sha256', $raw, $key);\nif ($_SERVER['HTTP_X_SIGNATURE'] == $made) { ok(); }\n", "php", 3),
])
def test_plain_comparison(code, lang, line):
    assert keys(code, lang) == [("sigcompare", line)]


@pytest.mark.parametrize("code, lang", [
    ("made = hmac.new(KEY, body, hashlib.sha256).hexdigest()\nif not hmac.compare_digest(made, sent):\n    abort(400)\n", "python"),
    ("signature = request.headers.get('X-Signature')\nmade = hmac.new(KEY, body, 'sha256')\nif signature == None or signature == '':\n    abort(400)\n", "python"),
    ("const made = crypto.createHmac('sha256', KEY).digest();\nif (sig.length !== made.length || !crypto.timingSafeEqual(sig, made)) return;\n", "js"),
    ("digest = hashlib.sha256(data).hexdigest()\nif digest != expected:\n    raise ValueError\n", "python"),
])
def test_careful_comparison_is_quiet(code, lang):
    assert keys(code, lang) == []


def test_large_input_is_fast():
    began = time.perf_counter()
    for piece in ('@app.post("/webhook")\n', "signature", 'hmac signature == a\n', 'app.post("/webhook", (\n', "expected[\"a\"] "):
        for lang in ("python", "js", "php"):
            check_code(piece * (100_000 // len(piece)), lang=lang)
    assert time.perf_counter() - began < 12


def test_one_endless_word_is_fast():
    from lab.code_check import LANGS
    began = time.perf_counter()
    for lang in LANGS:
        check_code("x = 1\n" + "signature" * 20_000 + "\ny = 2\n", lang=lang)
    assert time.perf_counter() - began < 6


def test_signing_the_body_is_not_saving_it():
    assert "mass" not in [i.key for i in check_code('const made = crypto.createHmac("sha256", process.env.KEY).update(req.body).digest();', lang="js").issues]
    assert "mass" in [i.key for i in check_code('await User.query().update(req.body);', lang="js").issues]
