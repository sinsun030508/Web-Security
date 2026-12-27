"""두 글을 언어와 DB마다 같다고 보는 규칙과 살펴보기. 기대값은 진짜 Node.js, PHP 8.3, Go 1.27, Java, Ruby 3.3, MySQL 8.0, MariaDB 10.11에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study90 import CODE, PAIR
from lab.code_base import HELP
from lab.code_check import check_code
from lab.same_rules import ROWS, compare, from_json
from lab.same_tool import SAMPLE, look_same

ALWAYS = {"exact", "php", "php7", "php_lower", "lower", "folded", "go", "java", "nfc", "nfkc", "sqlite", "nocase", "mysql", "mariadb"}


def same(a, b):
    """같다고 보는 규칙의 이름. 알 수 없으면 앞에 ?가 붙는다."""
    return {key if hit else "?" + key for *_x, hit, key in compare(a, b) if hit is not False}


def test_all_rules_agree_on_the_same_text():
    assert {key for *_x, key in ROWS} == ALWAYS == same("mina", "mina")


@pytest.mark.parametrize("a, b, who", [
    ("0e1234", "0e9999", {"php", "php7"}), ("1000", "1e3", {"php", "php7"}), ("1", "1 ", {"php", "mariadb"}), (" 1", "1", {"php", "php7"}), ("1", "1a", set()), ("9223372036854775807", "9223372036854775808", set()), ("9223372036854775808", "9223372036854775809", set()), ("1e400", "2e400", set()),
    ("a", "A", {"php_lower", "lower", "folded", "go", "java", "nfkc", "nocase", "mysql", "mariadb"}), ("é", "É", {"lower", "folded", "go", "java", "nfkc", "mysql", "mariadb"}), ("é", "e", {"mysql", "mariadb"}), ("e\u0301", "é", {"nfc", "nfkc", "mysql"}), ("a ", "a", {"mariadb"}),
    ("\u212a", "k", {"lower", "folded", "go", "java", "nfkc", "?mysql", "?mariadb"}), ("ſ", "s", {"folded", "go", "java", "nfkc", "mysql", "mariadb"}), ("ß", "ss", {"folded", "nfkc", "mysql"}), ("ß", "s", {"mariadb"}), ("İ", "i", {"java", "mysql", "mariadb"}), ("ı", "i", {"java", "mariadb"}),
    ("ø", "o", {"mysql"}), ("Ａ", "a", {"nfkc", "mysql"}), ("a\u00ad", "a", {"mysql"}), ("가", "나", set()), ("가", "\u1100\u1161", {"nfc", "nfkc", "?mysql", "?mariadb"}),
])
def test_who_says_same(a, b, who):
    assert same(a, b) == who


@pytest.mark.parametrize("literal, text, who", [
    ("0", "abc", (False, True, False)), ("0", "", (False, True, True)), ("0", "0e5", (True, True, True)), ("26", "0x1A", (False, False, True)), ("1", "1a", (False, True, False)), ("1", "1 ", (True, True, True)), ("true", "abc", (True, True, False)), ("true", "1", (True, True, True)),
    ("true", "0", (False, False, False)), ("false", "", (True, True, True)), ("false", "0", (True, True, True)), ("null", "", (True, True, False)), ("null", "0", (False, False, False)),
])
def test_json_values(literal, text, who):
    assert from_json(literal, text) == who


def titles(text):
    return {f.title: f.severity for f in look_same(text).findings}


def test_findings():
    assert titles(SAMPLE) == titles(PAIR) == {"DB는 같은 사람으로 봄": "높음"} and titles("a\nA") == titles("a\na ") == {"DB는 같은 사람으로 봄": "중간"}
    assert titles("0e1234\n0e9999") == {"PHP의 `==`가 다른 글을 같은 수로 봄": "높음"} and "언제나 0입니다" in look_same("0e1\n0e2").findings[0].why and "언제나 0입니다" not in look_same("1000\n1e3").findings[0].why
    assert titles("true\nabc") == {"JSON으로 온 참, 거짓이 글과 같아짐": "높음"} and titles("0\nadmin") == {"JSON으로 온 수가 다른 글과 같아짐": "중간"}
    assert "대소문자를 접는 방법이 언어마다 다름" in titles("ſa\nsa") and "눈으로는 똑같은 글인데 다른 값" in titles("가\n\\u1100\\u1161") and titles("a\nb") == titles("a\na") == {}
    looked = look_same("ab\na\\u00adb")
    assert looked.chars[0] == (2, "b U+0062 LATIN SMALL LETTER B", "U+00AD SOFT HYPHEN") and look_same("\\u212a\nk").unknown
    for text in ("", "a", "a\nb\nc", "a" * 201 + "\nb"):
        with pytest.raises(ValueError):
            look_same(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/same").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/same", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "utf8mb4_0900_ai_ci" in page and "LATIN SMALL LETTER E WITH ACUTE" in page
    assert tool_for_text(SAMPLE) == tool_for_text(PAIR) == tool_for_text("0e1234\n0e9999") == tool_for_file("a.txt", SAMPLE.encode()) == "same_tool"
    assert tool_for_text("hello\nworld") != "same_tool" and tool_for_text("a b\nA B") != "same_tool"


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues]


HEAD = "<?php\n$body = json_decode(file_get_contents('php://input'));\n"


def test_loose_json():
    for row in ("if ($body->token == $row['token']) {\n", "if ($kiosk['device_token'] != $body->token) {\n", "if (($body->api_key ?? '') == $key) {\n"):
        assert keys(HEAD + row + "    go();\n}\n", "php").count("jsonloose") == 1
    for row in ("if ($body->token === $row['token']) {\n", "if ($body->token == '') {\n", "if ($body->kind == 'token') {\n", "if ($other->token == $row['token']) {\n", "// $body->token == $row['token']\nif (true) {\n"):
        assert "jsonloose" not in keys(HEAD + row + "    go();\n}\n", "php")
    assert "jsonloose" not in keys(HEAD + HELP["jsonloose"][4]["php"], "php")


MAIL = {
    "python": '@app.post("/forgot")\ndef forgot():\n    email = request.form["email"]\n    user = User.query.filter_by(email=email).first()\n    if user:\n        send_mail(email, "hi", link(user))\n', "js": 'app.post("/forgot", async (req, res) => {\n  const { email } = req.body;\n  const user = await User.findOne({ where: { email } });\n  if (user) await mailer.sendMail({ to: email, text: link(user) });\n});\n',
    "php": "<?php\nfunction forgot($request) {\n    $email = $request->input('email');\n    $user = User::where('email', $email)->first();\n    if ($user) {\n        Mail::to($email)->send(new ResetLink($user));\n    }\n}\n", "ruby": "def forgot\n  user = User.find_by(email: params[:email])\n  ResetMailer.with(email: params[:email], user: user).link.deliver_later if user\nend\n",
}
FIXED = {"python": ("send_mail(email", "send_mail(user.email"), "js": ("to: email", "to: user.email"), "php": ("to($email)", "to($user->email)"), "ruby": ("with(email: params[:email]", "with(email: user.email")}


@pytest.mark.parametrize("lang", MAIL)
def test_mail_goes_to_the_typed_address(lang):
    assert keys(MAIL[lang], lang).count("mailback") == 1
    assert "mailback" not in keys(MAIL[lang].replace(*FIXED[lang]), lang) and "mailback" not in keys(HELP["mailback"][4][lang], lang)
    assert "mailback" not in keys(MAIL[lang].replace("forgot", "signup").replace("Reset", "Hello"), lang)


def test_case_code():
    assert [i.line for i in check_code(CODE, lang="python").issues if i.key == "mailback"] == [14]
    assert "mailback" not in keys(CODE.replace("send_mail(email", 'send_mail(seller["email"]'), "python")
    assert "mailback" not in keys(CODE.replace("    link =", '    email = seller["email"]\n    link ='), "python")
