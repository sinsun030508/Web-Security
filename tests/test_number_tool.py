"""같은 글자를 언어마다 다른 수로 읽는 규칙과 살펴보기. 기대값은 진짜 Node.js, PHP 8.3, Go 1.27에서 본 것이다."""

import math

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study87 import CODE, VALUES
from lab.code_base import HELP
from lab.code_check import check_code
from lab.number_rules import BAD, go_atoi, go_float, js_number, js_parse_float, js_parse_int, php_int, php_is_numeric, php_more, sqlite
from lab.number_tool import SAMPLE, look_number, shown


@pytest.mark.parametrize("text, number, parse_int, parse_float, php, atoi, parse_go", [
    ("1e9", "1000000000", "1", "1000000000", 10 ** 9, BAD, "1000000000"), ("0x10", "16", "16", "0", 0, BAD, BAD), ("0b11", "3", "0", "0", 0, BAD, BAD), ("", "0", "NaN", "NaN", 0, BAD, BAD), (" 12 ", "12", "12", "12", 12, BAD, BAD), ("1abc", "NaN", "1", "1", 1, BAD, BAD),
    ("5,000", "NaN", "5", "5", 5, BAD, BAD), ("NaN", "NaN", "NaN", "NaN", 0, BAD, "NaN"), ("inf", "NaN", "NaN", "NaN", 0, BAD, "Infinity"), ("Infinity", "Infinity", "NaN", "Infinity", 0, BAD, "Infinity"), ("1_000", "NaN", "1", "1", 1, BAD, "1000"), ("１０", "NaN", "NaN", "NaN", 0, BAD, BAD),
    ("1e400", "Infinity", "1", "Infinity", 0, BAD, BAD), ("1e20", "100000000000000000000", "1", "100000000000000000000", 2 ** 63 - 1, BAD, "100000000000000000000"), ("9223372036854775808", "9223372036854775808", "9223372036854775808", "9223372036854775808", 2 ** 63 - 1, BAD, "9223372036854775808"),
    ("-0", "-0", "-0", "-0", 0, 0, "-0"), ("+5", "5", "5", "5", 5, 5, "5"), (".5", "0.5", "NaN", "0.5", 0, BAD, "0.5"), ("0x1p4", "NaN", "1", "0", 0, BAD, "16"), ("\u300012", "12", "12", "12", 0, BAD, BAD), ("--1", "NaN", "NaN", "NaN", 0, BAD, BAD),
])
def test_what_languages_read(text, number, parse_int, parse_float, php, atoi, parse_go):
    assert (shown(js_number(text)), shown(js_parse_int(text)), shown(js_parse_float(text)), php_int(text), go_atoi(text), shown(go_float(text))) == (number, parse_int, parse_float, php, atoi, parse_go)


def test_php_compares_letters():
    assert [php_is_numeric(t) for t in ("5", " 5", "5 ", "5a", "1e3", "0x5", "", ".")] == [True, True, True, False, True, False, False, False]
    assert php_more("5000원", ">", 5000) and php_more("abc", ">", 5000) and not php_more("10000원", ">", 5000) and php_more("0.0", "==", 0) and not php_more("", "==", 0)


def test_sqlite_and_nan():
    assert sqlite("1e3") == (1, 1000.0) and sqlite("5a") == (5, 5.0) and sqlite("x") == (0, 0.0) and math.isnan(go_float("nan"))


def titles(text, limit=5000):
    return {f.title: f.severity for f in look_number(text, limit).findings}


def test_findings():
    assert not titles("3000") and not titles("1\n5000\n12.0") and not titles("90000")
    assert titles("1e9") == {"한도 안으로 읽는 곳과 넘는 것으로 읽는 곳이 갈림": "높음"} and titles("-1") == {"0보다 작은 수로 읽힘": "중간"} and titles("9007199254740993") == {"자바스크립트에서 다른 수가 됨": "중간"}
    assert titles("5,000") == {"거절하는 조건을 모두 지나가는 `NaN`": "높음", "앞부분만 읽고 나머지를 버림": "낮음"}
    assert titles("²")["`isdigit()`은 참인데 `int()`는 오류"] == "중간" and titles("５０")["파이썬만 읽는 다른 나라의 숫자"] == "낮음"
    assert not titles("9000", 10_000) and [r.stops for r in look_number("NaN").values[0].reads][:3] == ["읽지 못함", "통과", "통과"]


def test_what_cannot_be_read():
    for text in ("", "\n\n", "1" * 501, "1\n" * 20_000):
        with pytest.raises(ValueError):
            look_number(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/number").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/number", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "1000000000" in page and "sev-높음" in page
    for limit in ("abc", "0", "-5", "９", "9" * 30):
        assert "한도는" in client.post("/tools/number", data={"csrf_token": "t", "text": "1", "limit": limit}).get_data(as_text=True)
    assert tool_for_text(SAMPLE) == tool_for_text(VALUES) == tool_for_text("1e9") == tool_for_file("a.txt", SAMPLE.encode()) == "number_tool"
    for text in ("12345", "0xdeadbeef", "hello", "192.0.2.1", "1700000000"):
        assert tool_for_text(text) != "number_tool"


NAN = {
    "js": 'app.post("/pay", async (req, res) => {\n  const amount = Number(req.body.amount);\n  if (amount <= 0 || amount > LIMIT) return res.sendStatus(400);\n  user.balance -= amount;\n});\n',
    "python": '@app.post("/pay")\ndef pay():\n    amount = float(request.form["amount"])\n    if amount <= 0 or amount > LIMIT:\n        abort(400)\n    user.balance -= amount\n',
    "go": 'func pay(w http.ResponseWriter, r *http.Request) {\n\tamount, err := strconv.ParseFloat(r.FormValue("amount"), 64)\n\tif err != nil || amount <= 0 || amount > limit {\n\t\treturn\n\t}\n\tuser.Balance -= amount\n}\n',
    "java": '    double amount = Double.parseDouble(request.getParameter("amount"));\n    if (amount <= 0 || amount > LIMIT) {\n        throw new BadRequest();\n    }\n    user.balance -= amount;\n',
    "kotlin": '    val amount = request.getParameter("amount").toDouble()\n    if (amount <= 0 || amount > limit) {\n        throw BadRequest()\n    }\n    user.balance -= amount\n',
    "cs": '    double amount = double.Parse(Request.Form["amount"]);\n    if (amount <= 0 || amount > Limit)\n        return BadRequest();\n    user.Balance -= amount;\n',
}
RAW = {
    "js": 'app.post("/buy", async (req, res) => {\n  if (parseInt(req.body.count) > 4) {\n    return res.sendStatus(400);\n  }\n  await db.query("INSERT INTO orders (seats) VALUES (?)", [req.body.count]);\n});\n',
    "php": "<?php\n$count = (int) $_POST['count'];\nif ($count > 4) {\n    exit;\n}\n$order->execute([$_POST['count']]);\n",
}


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues]


@pytest.mark.parametrize("lang", NAN)
def test_nan_passes_the_check(lang):
    assert keys(NAN[lang], lang).count("nancheck") == 1 and "nancheck" not in keys(HELP["nancheck"][4][lang], lang)


@pytest.mark.parametrize("lang", RAW)
def test_checked_number_and_raw_text(lang):
    assert keys(RAW[lang], lang).count("rawnumber") == 1 and "rawnumber" not in keys(HELP["rawnumber"][4][lang], lang)


def test_code_that_is_fine():
    for old, new in (("if (amount <= 0", "if (Number.isNaN(amount) || amount <= 0"), ("amount <= 0", "!amount"), ("Number(req.body.amount)", "Number(req.body.amount) || 0"), ("if (amount <= 0 || amount > LIMIT)", "if (!(amount > 0 && amount <= LIMIT))"), ("  user.balance -= amount;\n", "")):
        assert "nancheck" not in keys(NAN["js"].replace(old, new), "js")
    assert "nancheck" not in keys(NAN["python"].replace("if amount <= 0 or amount > LIMIT", "if not 0 < amount <= LIMIT"), "python") and "nancheck" in keys(CODE, "js")
    assert "rawnumber" not in keys(RAW["js"].replace("[req.body.count]", "[parseInt(req.body.count)]"), "js")
