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


@pytest.mark.parametrize("code, spots", [
    ("$html .= '<pre>Hello ' . $_GET['name'] . '</pre>';", [("xss", "중간")]), ("function f() { $n = $_GET['n']; return \"<b>{$n}</b>\"; }", [("xss", "높음")]),
    ("$html .= '<pre>' . htmlspecialchars($_GET['name']) . '</pre>';", []), ("$name = str_replace('<script>', '', $_GET['name']);", []), ("$q = $_GET['q'];\nwhile ($row = next_row($q)) { $a = '<br>'; }", []),
    ("$q = $_GET['q'];\nf($a = , 1);\ng($b =);", []),
    ("setcookie('dvwaSession', time());", [("token", "중간")]), ("$_SESSION['n']++;\n$value = md5(mt_rand() . time());\nsetcookie('session', $value);", [("token", "중간")]), ("setcookie('session', bin2hex(random_bytes(16)));", []),
])
def test_php_from_practice_sites(code, spots):
    assert [i for i in php(code) if i[0] in ("xss", "token")] == spots


@pytest.mark.parametrize("code, key", [
    ("app.get('/', (req, res) => { needle.get(req.query.url, done); });", "ssrf"), ("find({ $where: `this.user == '${name}'` });", "nosql"), ("find({ $where: \"this.a == '\" + a + \"'\" });", "nosql"),
    ("res.render('calc', { out: mathjs.eval(req.body.eqn) });", "code"), ("app.get('/', (req, res) => { res.send('<b>' + req.query.q); });", "xss"),
])
def test_node_from_practice_sites(code, key):
    assert key in [i[0] for i in found(code, "a.js")]


@pytest.mark.parametrize("code", [
    "app.get('/', (req, res) => { res.status(404).send({ message: 'no ' + req.query.q }); });", "find({ $where: 'this.a > this.b' });", "import icon from './a.svg';\nbutton.innerHTML = icon;",
    "const user = jwt.verify(req.headers.authorization, process.env.KEY);\nUser.findOne({ name: user.name });",
])
def test_node_quiet(code):
    assert found(code, "a.js") == []


LDAP_LINES = {"a.py": 'f"(uid={name})"', "a.php": '"(uid=$name)"', "A.java": '"(uid=" + name + ")"', "a.js": "`(&(objectClass=person)(uid=${name}))`", "a.go": 'fmt.Sprintf("(uid=%s)", name)', "a.cs": '$"(uid={name})"', "a.rb": '"(uid=#{name})"'}


@pytest.mark.parametrize("name", LDAP_LINES)
def test_ldap_filter(name):
    line = f"{'$' if name == 'a.php' else ''}filter = {LDAP_LINES[name]}{'' if name[-2:] in ('py', 'rb') else ';'}\n"
    start = "<?php\n" if name == "a.php" else ""
    assert ("ldap", "중간") in found(start + line, name)
    assert found(f"{start}{'#' if name[-2:] in ('py', 'rb') else '//'} escapeFilter\n{line}", name) == []
    assert found(start + line.replace(LDAP_LINES[name], '"(uid=admin)"'), name) == []


def test_ldap_template_in_settings_is_quiet():
    assert php("return ['user_filter' => env('F', '(&(uid={user}))')];") == []


def test_xpath():
    assert found("found = tree.xpath(\".//user[name/text()='%s']\" % name)\n", "a.py") == [("xpath", "중간")]
    assert found("found = tree.xpath('//user[name = $name]', name=name)\n", "a.py") == found("rows = tree.xpath(\"//user[name='kim']\")\n", "a.py") == []
    assert found('NodeList n = (NodeList) xpath.evaluate("//user[@id=\'" + id + "\']", doc);\n', "A.java") == [("xpath", "중간")]


def test_plain_http_server():
    code = "import http.server\nimport urllib.parse\n\n\nclass Page(http.server.BaseHTTPRequestHandler):\n    def do_GET(self):\n        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)\n        %s\n"
    assert found(code % "open('files/' + query['f'][0])", "a.py") == [("traversal", "높음")] and found(code % "self.wfile.write(('<b>' + query['f'][0]).encode())", "a.py") == [("xss", "높음")]
    assert found((code % "open('files/' + query['f'][0])").replace("http.server.BaseHTTPRequestHandler", "Thing"), "a.py") == []


def test_go_sql_made_of_placeholders():
    code = '''package a
func list(db *sql.DB, ids []string, name string) {
	holders, args := []string{}, []any{}
	for _, id := range ids {
		holders = append(holders, "?")
		args = append(args, id)
	}
	where := []string{"1 = 1"}
	where = append(where, "id IN ("+strings.Join(holders, ",")+")")
	%s
	db.Query("SELECT id FROM memo WHERE "+strings.Join(where, " AND "), args...)
	db.Exec("DELETE FROM memo WHERE id = "+placeholder(1), name)
}
'''
    assert found(code % "", "a.go") == [] and found(code % 'where = append(where, "name = \'"+name+"\'")', "a.go") == [("sqli", "중간")]
