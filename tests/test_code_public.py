"""공개된 프로젝트를 읽혀 보고 고친, 잘못 알리던 모양과 그 옆의 진짜 문제."""

import pytest

from lab.code_check import check_code


def found(code, name):
    return [(i.key, i.severity) for i in check_code(code, name).issues]


def php(code):
    return found("<?php\n" + code, "a.php")


@pytest.mark.parametrize("code", [
    "echo '<b>' . esc_html($_GET['q']) . esc_attr($_GET['a']) . '</b>';",
    "echo $_GET['a'] ? 'x' : 'y';", "echo 'all' === $_GET['tab'] ? 'on' : 'off';", "echo isset($_GET['a']) ? esc_attr($_GET['a']) : '';",
    "function a() { $m = $_GET['m']; }\nfunction b($m) { echo $m; }",
    "$wpdb->query($wpdb->prepare(\"UPDATE {$wpdb->posts} SET title = %s\", $_POST['t']));",
    "$body = file_get_contents('php://input');", "$a = array('include' => $_GET['x'], 'echo' => $_GET['y']);", "$this->_password = \"\";\n$a = array('password' => 'FTP_PASS');",
])
def test_quiet(code):
    assert php(code) == []


@pytest.mark.parametrize("code, key", [
    ("echo $_GET['a'] ?: 'y';", "xss"), ("echo $_GET['a'] ?? 'y';", "xss"), ("echo isset($_GET['a']) ? $_GET['a'] : '';", "xss"), ("echo 'a' === $_GET['t'] ? 'q' : $_GET['z'];", "xss"),
    ("class A { function f(): string { $x = $_GET['q'];\n echo \"<b>{$x}</b>\"; } }", "xss"), ("$m = $_GET['m'];\nfunction b() { global $m;\n echo $m; }", "xss"),
    ("$x = $_GET['q'];\nfunction z() {}\necho $x;", "xss"), ("function o() { $q = $_GET['q']; return array_map(function($r) use ($q) { echo $q; }, $a); }", "xss"),
    ("$wpdb->query(\"UPDATE $wpdb->posts SET a = '\" . $_GET['a'] . \"'\");", "sqli"), ("$wpdb->query($wpdb->prepare(\"UPDATE t SET a = '\" . $_GET['a'] . \"'\"));", "sqli"),
    ("include $_GET['page'];", "traversal"), ("$password = 'VerySecretPassword9';", "secret"),
])
def test_still_finds(code, key):
    assert (key, "높음") in php(code)


def test_functions_inside_text_do_not_split():
    assert php("$a = 'function x() {';\n$b = $_GET['b'];\necho $b;") == [("xss", "높음")]
    assert php("function a() { if (1) { echo '}'; } echo $_GET['q']; }\nfunction b() { echo 1; }") == [("xss", "높음")]


def test_translated_words_are_not_secrets():
    code = "<?php\nreturn ['password' => 'Passwort', 'token_secret' => 'AKIAABCDEFGHIJKLMNOP'];"
    assert found(code.replace("AKIAABCDEFGHIJKLMNOP", "Geheimnis"), "shop/lang/de/auth.php") == [] and found(code, "lang/de/auth.php") == [("secret", "높음")]
    assert found("<?php\n$x = ['password' => '비밀번호를 적으세요'];", "a.php") == []


def test_test_files_are_low():
    code = "import os\nfrom flask import request\n\ndef f():\n    os.system('ping ' + request.args['h'])\n"
    assert found(code, "app.py") == [("cmdi", "높음")] and found(code, "tests/test_app.py") == [("cmdi", "낮음")]


def test_blade_form_with_an_include():
    form = '<form method="POST" action="{{ url(\'/books\') }}">%s<button>ok</button></form>'
    assert found(form % "", "a.blade.php") == [("csrf", "중간")] and found(form % "@include('books.form')", "a.blade.php") == [("csrf", "낮음")]


def test_fork_name_cannot_carry_a_command():
    flow = "on: pull_request\njobs:\n  a:\n    runs-on: ubuntu-latest\n    permissions: {contents: read}\n    steps:\n      - run: echo \"${{ github.event.pull_request.%s }}\"\n"
    assert not [i for i in found(flow % "head.repo.full_name", ".github/workflows/a.yml") if i[1] == "높음"]
    assert [i for i in found(flow % "title", ".github/workflows/a.yml") if i[1] == "높음"]
