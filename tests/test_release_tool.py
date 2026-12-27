"""라이브러리가 나온 기록 살펴보기와 금액을 요청에서 받는 코드 검사를 확인한다. 모양은 2026-12-27에 받은 진짜 npm과 PyPI의 기록에서 옮긴 것이다."""

import json
import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study113 import record
from lab.code_base import HELP
from lab.code_check import check_code
from lab.release_tool import as_text, is_release, look_releases, packument, person, sample_npm, sample_pypi


def rows(n=8, who="sodam", proof=True):
    return [(f"2.{i}.0", f"2028-0{i + 1}-10T03:00:00.000Z", who, {}, proof, {"kleur": "^4"}) for i in range(n)]


def found(extra, gone=(), name="ribbon-date", base=None):
    return {f.title: f.severity for f in look_releases(packument(name, (base or rows()) + extra, gone)).findings}


def test_ordinary_releases_are_quiet():
    assert found([]) == {} and found([("2.7.1", "2028-09-01T00:00:00.000Z", "sodam", {}, True, {"kleur": "^4", "x": "1"})]) == {}


@pytest.mark.parametrize("last, title, severity", [
    (("2.8.0", "2028-09-01T00:00:00.000Z", "sodam", {"postinstall": "node a.js"}, True, {}), "설치할 때 실행되는 명령이 새로 생김", "중간"), (("2.8.0", "2028-09-01T00:00:00.000Z", "sodam", {}, False, {}), "어디에서 지었는지의 증명이 사라짐", "중간"),
    (("2.8.0", "2028-09-01T00:00:00.000Z", "newone", {}, True, {}), "처음 보는 계정이 올린 판", "낮음"), (("2.8.0", "2031-09-01T00:00:00.000Z", "sodam", {}, True, {}), "두 해 넘게 멈췄다가 나온 판", "낮음"),
    (("2.8.0", "2028-09-01T00:00:00.000Z", "newone", {"install": "node a.js"}, True, {}), "평소와 다른 점이 한 판에 겹침", "높음"), (("2.7.1", "2029-06-01T00:00:00.000Z", "sodam", {}, True, {"kleur": "^4", "x": "1"}), "오랜만에 나온 고친 판이 새 라이브러리를 부름", "낮음"),
])
def test_one_odd_release(last, title, severity):
    assert found([last]) == {title: severity}


def test_old_line_without_proof_is_quiet():
    old = [(f"1.{i}.0", f"2027-0{i + 1}-10T03:00:00.000Z", "sodam", {}, False, {}) for i in range(4)]
    assert found([("1.3.1", "2028-09-01T00:00:00.000Z", "sodam", {}, False, {})], base=old + rows()) == {}


def test_removed_and_known_bad():
    assert found([], {"2.7.1": "2028-08-11T00:00:00.000Z"}) == {"올렸다가 지운 판이 있음": "중간"}
    assert found([], {"3.3.6": "2028-08-11T00:00:00.000Z"}, name="event-stream") == {"나쁜 코드가 들어 있던 것으로 알려진 판이 있음": "높음"}


def test_real_npm_corners():
    empty = {"name": "flat-x", "dist-tags": {"latest": "0.0.1-security"}, "versions": {"0.0.1-security": {"_npmUser": {"name": "npm"}}}, "time": {"created": "2018-11-26T00:00:00.000Z", "0.0.1-security": "2018-11-26T00:00:00.000Z", "0.1.1": "2018-09-05T00:00:00.000Z"}}
    assert look_releases(json.dumps(empty)).findings[0].title == "npm이 나쁜 코드로 보고 비운 이름"
    gone = {"name": "x", "time": {"created": "2020-01-01T00:00:00.000Z", "unpublished": {"time": "2021-01-01T00:00:00.000Z", "versions": ["1.0.0"]}}}
    assert look_releases(json.dumps(gone)).findings[0].title == "이름만 남고 모든 판이 지워짐"
    assert person({"name": "GitHub Actions", "email": "npm-oidc-no-reply@github.com", "trustedPublisher": {}}) == ("GitHub Actions", True)
    assert person("sodam <sodam@mail.example>") == ("sodam", False)


def test_pypi():
    looked = look_releases(sample_pypi())
    assert looked.place == "PyPI" and [f.severity for f in looked.findings] == ["중간", "낮음"] and looked.latest == "1.6.0"


@pytest.mark.parametrize("text", ["", "{", "[]", "{}", '{"versions": {}, "time": {}}', '{"versions": {"1.0.0": {}}}', "[" * 100_000, '{"files": [1, null, {"filename": 3}]}'])
def test_wrong_input(text):
    with pytest.raises(ValueError):
        look_releases(text)


def test_odd_types_do_not_break():
    look_releases('{"name": 3, "dist-tags": [], "versions": {"1.0.0": null, "1.0.1": {"dist": 3, "scripts": [], "_npmUser": 5, "dependencies": null, "deprecated": true}}, "time": {"1.0.0": 3, "1.0.1": "x", "1.0.2": null}}')
    look_releases('{"files": [{"filename": "a-1.0.zip", "size": "x", "upload-time": 5, "yanked": true}]}')


def test_known_by_any_tool():
    for text in (sample_npm(), sample_pypi(), record()):
        assert tool_for_text(text) == "release_tool" and tool_for_file("npm.json", text.encode()) == "release_tool"
    assert not is_release('{"name": "a", "version": "1.0.0", "files": ["dist"]}')


def test_mail_is_not_shown():
    assert "@mail" not in as_text(look_releases(sample_npm()))


def test_long_input_is_quick():
    many = [(f"{i}.0.0", "2028-01-01T00:00:00.000Z", f"user{i}", {}, True, {f"d{j}": "1" for j in range(20)}) for i in range(4000)]
    text = packument("a", many)
    start = time.perf_counter()
    look_releases(text)
    is_release("{" + '"files" ' * 200_000)
    assert time.perf_counter() - start < 4


def test_screen():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/release").status_code == 200
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/release", data={"csrf_token": "t", "sample": "npm"}).text
    assert "sev-높음" in page and "지워짐" in page and "node lib/setup.js" in page
    assert "처음 받을" not in page and "모름" in client.post("/tools/release", data={"csrf_token": "t", "sample": "pypi"}).text
    assert "JSON으로 읽지" in client.post("/tools/release", data={"csrf_token": "t", "text": "안녕"}).text


def prices(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.title == HELP["clientprice"][0]]


@pytest.mark.parametrize("lang, code, lines", [
    ("js", "const p = await stripe.paymentIntents.create({\n  amount: req.body.amount,\n  currency: 'krw',\n});", [2]), ("js", "const { amount, name } = req.body;\nawait stripe.paymentIntents.create({ amount, currency: 'krw' });", [2]),
    ("js", "const { items, total } = req.body;\nconst o = await Order.create({\n  items,\n  total: Number(total),\n});", [4]), ("js", "const order = new Order({\n  items,\n  totalPrice: req.body.totalPrice,\n});", [3]),
    ("python", "stripe.PaymentIntent.create(\n    amount=int(request.json['amount']),\n    currency='krw')", [2]), ("python", "price = request.form['price']\ndb.add(Order(member=me, price=price))", [2]),
    ("php", "<?php\nOrder::create([\n 'item' => $id,\n 'total' => $request->total,\n]);", [4]), ("ruby", "Stripe::Charge.create(\n  amount: params[:amount],\n  currency: 'krw'\n)", [2]), ("ruby", "current_user.orders.create!(item: item, price: params[:order][:price])", [1]),
])
def test_price_from_request(lang, code, lines):
    assert prices(code, lang) == lines


@pytest.mark.parametrize("lang, code", [
    *HELP["clientprice"][4].items(), ("js", "const { total } = req.body;\nconst sum = await cost(items);\nif (sum !== total) return res.sendStatus(400);\nawait Order.create({ total });"), ("js", "// donation\nstripe.charges.create({ amount: req.body.amount })"),
    ("js", "const { id } = req.body;\nconst item = await Item.findById(id);\nawait Order.create({ total: item.price });"), ("js", "await Product.create({ price: req.body.price });"), ("python", "price = item.price\ndb.add(Order(member=me, price=price))"),
])
def test_price_from_server(lang, code):
    assert prices(code, lang) == []
