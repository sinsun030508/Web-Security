import time
import io
import textwrap

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import code_check
from lab.code_check import SAMPLES, as_text, check_code, guess_lang


def found(code, lang="python"):
    result = check_code(textwrap.dedent(code), lang=lang)
    assert not result.error, result.error
    return {(i.key, i.severity) for i in result.issues}


def in_route(body):
    return "from flask import *\nimport os, subprocess, requests, pickle\n@app.route('/x/<name>')\ndef view(name):\n" + textwrap.indent(
        textwrap.dedent(body).strip(), "    ")


BAD_PYTHON = {
    "sqli": ["""q = request.args["q"]; db.execute(f"SELECT * FROM t WHERE a = '{q}'")""",
             """db.execute("SELECT * FROM t WHERE a = '%s'" % name)""",
             """sql = "SELECT * FROM t WHERE a = '{}'".format(request.form.get("a", "").strip())\ndb.execute(sql)""",
             """sql = "SELECT * FROM t WHERE 1=1"\nif request.args.get("a"):\n    sql += " AND a = '" + request.args["a"] + "'"\ndb.execute(sql)"""],
    "cmdi": ["""os.system("ping " + request.args["h"])""", """subprocess.run(f"ping {name}", shell=True)"""],
    "code": ["eval(request.args['x'])"],
    "deserialize": ["pickle.loads(request.data)", "import yaml\nyaml.load(request.data, Loader=yaml.Loader)"],
    "ssti": ["""render_template_string("hi " + name)"""],
    "xss": ["""return f"<p>{name}</p>" """, "Markup(request.args['x'])"],
    "traversal": ["""open("files/" + name)""", """send_file(os.path.join("files", request.args["f"]))"""],
    "upload": ["""f = request.files["f"]\nf.save(os.path.join("up", f.filename))"""],
    "redirect": ["""return redirect(request.args.get("next"))"""],
    "ssrf": ["""requests.get(request.args["url"])""", """requests.get("http://" + name + "/a")"""],
    "mass": ["""User(**request.json)"""],
}
SAFE_PYTHON = [
    """db.execute("SELECT * FROM t WHERE a = ?", (request.args["q"],))""",
    """ids = request.args.getlist("id"); marks = ",".join("?" for _ in ids)\ndb.execute(f"SELECT * FROM t WHERE id IN ({marks})", ids)""",
    """n = int(request.args["n"]); db.execute(f"SELECT * FROM t LIMIT {n}")""",
    """ORDER = {"a": "name"}\ncol = ORDER.get(request.args["o"], "name"); db.execute(f"SELECT * FROM t ORDER BY {col}")""",
    """col = request.args["o"]\nif col not in ("name", "price"):\n    abort(400)\ndb.execute(f"SELECT * FROM t ORDER BY {col}")""",
    """subprocess.run(["ping", "-c", "1", name])""",
    """import shlex\nsubprocess.run("ping " + shlex.quote(name), shell=True)""",
    """from markupsafe import escape\nreturn f"<p>{escape(name)}</p>" """,
    """from werkzeug.utils import secure_filename\nopen("files/" + secure_filename(name))""",
    """send_from_directory("files", name)""", """return redirect(url_for("index", q=name))""", """return redirect("/user/" + name)""",
    """requests.get("https://api.example.com/items/" + name)""", """return render_template("a.html", q=name)""",
    """app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]\npassword = request.form["password"]\npassword_label = "비밀번호" """,
]


@pytest.mark.parametrize("key,body", [(k, b) for k, rows in BAD_PYTHON.items() for b in rows])
def test_python_input_reaches_danger(key, body):
    assert (key, "높음") in found(in_route(body))


@pytest.mark.parametrize("body", SAFE_PYTHON)
def test_python_safe_code_is_quiet(body):
    assert found(in_route(body)) == set()


def test_python_unknown_source_is_only_a_warning():
    code = """
    def find(db, name):
        return db.execute(f"SELECT * FROM t WHERE a = '{name}'")
    def query(db, sql, args=()):
        return db.execute(sql, args)
    """
    result = check_code(textwrap.dedent(code), lang="python")
    assert [(i.key, i.severity, i.line) for i in result.issues] == [("sqli", "중간", 3)]
    assert "확인하세요" in result.issues[0].why
    # 검사 함수를 거친 값은 얼마나 엄격한지 몰라서 '확인 필요'로 남긴다.
    checked = "if not is_ok(name):\n    abort(400)\ndb.execute(f\"SELECT * FROM t WHERE a = '{name}'\")"
    assert found(in_route(checked)) == {("sqli", "중간")}


def test_python_settings_and_secrets():
    code = '''
    import hashlib, random, jwt, tarfile, requests
    API_KEY = "a8f5f167f44f4964e6c998dee827110c"
    URL = "postgres://shop:hunter22@db/shop"
    CONFIG = {"password": "hunter2hunter2", "password_hint": "8글자 이상"}
    token = "".join(random.choice("abc") for _ in range(8))
    dice = random.randint(1, 6)
    h = hashlib.sha256(password.encode())
    etag = hashlib.md5(body)
    jwt.decode(t, options={"verify_signature": False})
    requests.get(URL, verify=False)
    tarfile.open("a.tar").extractall("x")
    resp.set_cookie("session", v); resp.set_cookie("theme", v)
    app.run(debug=True)
    '''
    result = check_code(textwrap.dedent(code), lang="python")
    assert sorted((i.line, i.key) for i in result.issues) == [
        (3, "secret"), (4, "secret"), (5, "secret"), (6, "token"), (8, "storage"), (10, "jwt"), (11, "tls"), (12, "zipslip"),
        (13, "cookie"), (14, "debug")]
    text = as_text([result]) + str(result.source)
    assert "a8f5f167" not in text and "hunter2" not in text


JS = "const { exec } = require('child_process');\n"


def test_javascript():
    assert found(SAMPLES["js"], "js") >= {("sqli", "높음"), ("nosql", "높음"), ("cmdi", "높음"), ("xss", "높음"), ("redirect", "높음")}
    for code in ('db.query("SELECT * FROM t WHERE a = ?", [req.query.q]);', 'const m = /a(b)/.exec(req.query.q);',
                 'res.redirect("/user/" + req.params.id);', 'const n = parseInt(req.query.n, 10);\ndb.query(`SELECT * FROM t LIMIT ${n}`);',
                 'res.sendFile(req.params.name, { root: "files" });', 'items.find(i => i.id === req.params.id);',
                 '// db.query("SELECT * FROM t WHERE a = " + req.query.q)\nconst u = "http://x"; // exec(req.query.q)',
                 'User.findOne({ id: String(req.body.id) });', 'fetch(`https://api.example.com/items/${req.params.id}`);',
                 'const q = "req.query.q"; res.send(q);', 'res.cookie("sid", v, { httpOnly: true });', 'res.cookie("sid", v, cookieOptions);'):
        assert found(JS + code, "js") == set(), code
    for key, code in (("sqli", 'let sql = "SELECT * FROM t WHERE a = \'"\n  + req.query.q + "\'";\ndb.query(sql);'),
                      ("mass", "User.create(req.body);"), ("proto", "_.merge(config, req.body);"), ("tls", "new Agent({ rejectUnauthorized: false })"),
                      ("cors", "app.use(cors({ origin: true, credentials: true }));"), ("token", "const token = Math.random().toString(36);"),
                      ("storage", 'crypto.createHash("md5").update(password)'), ("traversal", 'fs.readFile("files/" + req.query.f, done);')):
        assert key in {k for k, _s in found(JS + code, "js")}, code
    assert not found("strictSsl: secure ? !!options.rejectUnauthorized : false; a = process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0'", "js")


def test_php_and_java():
    assert found(SAMPLES["php"], "php") == {("sqli", "높음"), ("xss", "높음"), ("traversal", "높음"), ("upload", "높음"),
                                            ("redirect", "높음"), ("mass", "중간"), ("owner", "중간")}
    for code in ('$s = $db->prepare("SELECT * FROM t WHERE a = ?"); $s->execute([$_GET["a"]]);', '$n = (int)$_GET["n"]; $db->query("SELECT * FROM t LIMIT $n");',
                 'system("ping " . escapeshellarg($_GET["h"]));', 'include "pages/home.php";', 'header("Location: /home");',
                 "# $db->query(\"SELECT * FROM t WHERE a = $_GET[a]\");"):
        assert found("<?php\n" + code, "php") == set(), code
    # 용도가 다른 처리는 안전하지 않다.
    assert found('<?php $n = htmlspecialchars($_GET["n"]); system("ping " . $n);', "php") == {("cmdi", "높음")}
    assert found('<?php $password = "hunter2hunter2"; $h = md5($_POST["password"]);', "php") == {("secret", "높음"), ("storage", "중간")}
    java = '''
    String name = request.getParameter("name");
    ResultSet r = st.executeQuery("SELECT * FROM t WHERE a = '" + name + "'");
    out.println("<p>" + name);
    Runtime.getRuntime().exec("ping " + name);
    new ObjectInputStream(in).readObject();
    '''
    assert found(java, "java") == {("sqli", "높음"), ("xss", "높음"), ("cmdi", "높음"), ("deserialize", "중간")}
    assert found('PreparedStatement s = c.prepareStatement("SELECT * FROM t WHERE a = ?"); s.setString(1, request.getParameter("a"));', "java") == set()


def test_every_problem_has_help_and_topic():
    from lab.code_base import HELP
    from lab.deep import TOPICS
    for key, (title, why, fix, deep, _good) in HELP.items():
        assert title and why and fix and (not deep or deep in TOPICS), key


def test_fixed_examples_are_clean():
    """보여 주는 고친 코드가 다시 문제로 잡히면 안 된다."""
    from lab.code_base import HELP
    for key, (*_rest, good) in HELP.items():
        for lang, code in good.items():
            code = "def f():\n" + textwrap.indent(code, "    ") if lang == "python" else code
            assert key not in {k for k, _s in found(code, lang)}, (key, lang)


def test_language_guess_and_errors():
    assert {lang: guess_lang(code) for lang, code in SAMPLES.items()} == {lang: lang for lang in SAMPLES}
    assert guess_lang("public class A { String b = c.getParameter(); }") == "java"
    assert "2행" in check_code("a = 1\nb = = 2", lang="python").error
    assert check_code("(" * 5000, lang="python").error and check_code("x" * 500_000).error
    assert not check_code("    a = 1\n    b = 2", lang="python").error  # 함수 안쪽만 잘라 붙인 코드
    for text in ("", "`" * 999, "exec(" * 999, "$_GET" * 999, '"' * 999, "\x00"):
        for lang in ("js", "php", "java", "python"):
            check_code(text, lang=lang)


def test_page(client):  # noqa: F811
    page = send(client, "/code", sample="python").text
    assert "SQL 문장에 값을 이어 붙임" in page and "소스에서 보기" in page and "my-shop-2024" not in page
    page = send(client, "/code", code="x = eval(input())  # <script>alert(1)</script>").text
    assert "글자를 코드로 실행함" in page and "<script>alert" not in page
    page = send(client, "/code", files=[(io.BytesIO(b"<?php echo $_GET['a'];"), "a.php"), (io.BytesIO(b"a = 1"), "b.py")]).text
    assert "a.php" in page and "b.py" in page and "문제 1가지" in page
    assert "붙여 넣거나 파일을 골라" in send(client, "/code", code=" ").text
    text = send(client, "/code", code="eval(input())", format="txt")
    assert "attachment" in text.headers["Content-Disposition"] and "[높음]" in text.text
    assert "<h1>서버 코드 검사 보고서</h1>" in send(client, "/code", code="eval(input())", format="html").text
    assert "아직 기록이 없습니다" in client.get("/logs").text or "/code" not in client.get("/logs").text


def test_command_line(tmp_path, capsys):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("eval(req.query.a)", "utf-8")
    (tmp_path / "app.py").write_text("eval(input())", "utf-8")
    (tmp_path / "ok.min.js").write_text("eval(req.query.a)", "utf-8")
    assert code_check.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "파일 1개, 높음 1" in out and "app.py:1" in out
    assert code_check.main([str(tmp_path), "--out", str(tmp_path / "r.txt")]) == 0 and "eval" in (tmp_path / "r.txt").read_text("utf-8")
    assert code_check.main([str(tmp_path / "none")]) == 1


def test_api_key_header_value_is_hidden():
    result = check_code('fetch(url, { headers: { "X-Api-Key": "abcd1234efgh" } });\neval(req.query.a);', "a.js")
    assert result.issues and "abcd1234efgh" not in as_text([result]) + str(result.source)


def test_many_blank_lines_are_fast():
    began = time.perf_counter()
    for part in ("\n", " \n", "\t", "a\n\n\n"):
        guess_lang(part * (300_000 // len(part)))
    assert time.perf_counter() - began < 5


@pytest.mark.parametrize("name,value,found", [("JWT_KEY", "b00kshop-7f2e91c4", True), ("TOKEN_KEY", "auth_token_2024", False), ("TOKEN_KEY", "access_token", False), ("signingKey", "9f8e7d6c5b4a39281706", True), ("SESSION_KEY", "app.session.2024", False), ("COOKIE_KEY", "sid", False)])
def test_signing_keys(name, value, found):
    from lab.code_base import is_secret
    assert is_secret(name, value) == found
    for code, lang in ((f'{name} = "{value}"\n', "python"), (f'const {name} = "{value}";\n', "js")):
        checked = check_code(code, lang=lang)
        assert bool(checked.issues) == found and (not found or value not in str([i.source for i in checked.issues]))


@pytest.mark.parametrize("look, sure", [("not os.path.isfile(path)", True), ("not os.path.exists(path)", True), ("len(path) > 200", True), ("not is_inside(path)", False)])
def test_file_being_there_is_not_a_check(look, sure):
    """있는 파일인지만 본 것은 폴더 밖의 이름을 막지 못한다."""
    code = f'import os\nfrom flask import request, abort, send_file\n@app.get("/m")\ndef manual():\n    path = os.path.join("/srv/m", request.args.get("name", ""))\n    if {look}:\n        abort(404)\n    return send_file(path)\n'
    found = [(i.key, i.severity) for i in check_code(code).issues]
    assert (("traversal", "높음") in found) == sure
