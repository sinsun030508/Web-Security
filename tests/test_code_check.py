import ast
import io
import random
from pathlib import Path

import pytest
from test_pcap_auto import client  # noqa: F401

from lab.code_check import SAMPLE, read_code

LAB = Path(__file__).parent.parent / "lab"


def route(body, args=""):
    lines = "\n".join("    " + line for line in body.split("\n"))
    return read_code(f'@app.route("/x")\ndef view({args}):\n{lines}\n')


def titles(body, args=""):
    return [(i.severity, i.title) for i in route(body, args).issues]


def test_sample():
    found = {(i.line, i.title): i for i in read_code(SAMPLE).issues}
    assert sorted(line for line, _t in found) == [5, 12, 13, 25, 26, 31, 32, 37]
    assert found[12, "SQL 인젝션"].good == 'db.execute("SELECT name FROM items WHERE name LIKE ?", (f"%{word}%",))'
    assert found[25, "명령어 주입"].good.startswith('subprocess.run(["ping", "-c", "1", host])')
    assert "escape(word)" in found[13, "XSS"].good and "escape(len" not in found[13, "XSS"].good


@pytest.mark.parametrize("code", [
    "db.execute(\"SELECT * FROM t WHERE a = '%s'\" % request.args['a'])",
    "db.execute(\"SELECT * FROM t WHERE a = '{}'\".format(request.args['a']))",
    "db.execute(\"SELECT * FROM t WHERE a = '{a}'\".format(a=request.args['a']))",
    "db.execute(\"SELECT * FROM t WHERE a = '\" + request.args['a'] + \"'\")",
    "sql = 'SELECT * FROM t WHERE a = '\nsql += request.args['a']\ndb.execute(sql)",
])
def test_every_way_of_building_sql_gets_the_same_fix(code):
    issue, = route(code).issues
    assert issue.title == "SQL 인젝션" and issue.good == "db.execute(\"SELECT * FROM t WHERE a = ?\", (request.args['a'],))"


def test_column_name_needs_a_list():
    issue, = route("db.execute(f\"SELECT * FROM t ORDER BY {request.args['by']}\")").issues
    assert "ALLOWED_NAMES" in issue.good and "?" not in issue.good.split("\n")[-1]


@pytest.mark.parametrize("body,expected", [
    ("return request.args['a']", ("높음", "XSS")),
    ("return render_template_string('<p>' + request.args['a'])", ("높음", "템플릿 인젝션(SSTI)")),
    ("return send_file('files/' + request.args['a'])", ("높음", "경로 조작")),
    ("return requests.get(request.args['url']).text", ("높음", "SSRF")),
    ("requests.get('https://a.test/x', verify=False)", ("중간", "인증서 확인을 끔")),
    ("f = request.files['f']\nf.save('up/' + f.filename)", ("높음", "올린 파일의 이름을 그대로 씀")),
    ("pickle.loads(request.data)", ("높음", "안전하지 않은 역직렬화")),
    ("eval(request.form['a'])", ("높음", "글자를 코드로 실행")),
    ("jwt.decode(token, options={'verify_signature': False})", ("높음", "JWT 서명을 확인하지 않음")),
    ("r.set_cookie('session', x, httponly=True)", ("중간", "로그인 쿠키의 보호 속성 빠짐")),
    ("subprocess.run(f\"ls {request.args['a']}\", shell=True)", ("높음", "명령어 주입")),
])
def test_dangerous(body, expected):
    assert titles(body) == [expected]


@pytest.mark.parametrize("body", [
    "return escape(request.args['a'])", "return {'a': request.args['a']}", "return f\"{int(request.args['a'])}\"",
    "return render_template('a.html', a=request.args['a'])", "return redirect(url_for('home'))",
    "return redirect('/user/' + request.args['a'])", "return PRICES[request.args['a']]", "return NAMES.get(request.args['a'], '')",
    "requests.get('https://api.test/v1/' + request.args['a'])", "subprocess.run(['ping', request.args['a']])",
    "f = request.files['f']\nf.save(os.path.join(UP, secure_filename(f.filename)))", "open(safe_join(UP, request.args['a']))",
    "db.execute('SELECT * FROM t WHERE a = ?', (request.args['a'],))", "TABLE = 'users'\ndb.execute(f'SELECT * FROM {TABLE}')",
    "r.set_cookie('session', x, httponly=True, samesite='Lax')", "password = os.environ['PASSWORD']", "color = random.choice(COLORS)",
])
def test_safe_code_is_quiet(body):
    assert titles(body) == []


def test_checked_value_is_only_a_note():
    issue, = route("to = request.args['next']\nif not is_internal_path(to):\n    abort(400)\nreturn redirect(to)").issues
    assert issue.severity == "낮음" and "4번째 줄" in issue.flow
    issue, = route("to = request.args['next']\nif not to:\n    return ''\nreturn redirect(to)").issues
    assert issue.severity == "중간"
    assert titles("a = request.args['a']\nif x:\n    a = 'b'\ndb.execute('SELECT ' + a)") == [("높음", "SQL 인젝션")]


def test_route_and_function_values():
    assert not read_code('@app.get("/<int:n>")\ndef v(n):\n    db.execute(f"SELECT {n}")').issues
    assert read_code('@app.get("/<n>")\ndef v(n):\n    db.execute(f"SELECT {n}")').issues[0].severity == "높음"
    assert read_code('def find(n):\n    db.execute(f"SELECT {n}")').issues[0].severity == "중간"


def test_secrets_are_masked():
    report = read_code('SECRET_KEY = "hunter2-hunter2"\nconnect(password="p4ssw0rd!")\n')
    assert [i.title for i in report.issues] == ["코드에 적힌 비밀 값"] * 2
    assert "hunter2" not in str(report) and "p4ssw0rd" not in str(report)
    report = read_code('가 = 1; API_KEY = "it\\"s-mine" ; b = 2\nTOKEN = ("abc"\n  "defgh")\nif x == "abcdefgh":\n    pass\n')
    text = str(report)
    assert len(report.issues) == 2 and "mine" not in text and "defgh" not in text and "; b = 2" in text and "가 = 1" in text
    assert [no for no, _t, _m in report.source] == [1, 2, 3, 4, 5]


def test_labs_are_the_answer_sheet():
    """실습의 취약한 함수에서는 찾고, 안전한 함수에서는 확인을 거쳤다는 메모보다 센 것이 없어야 한다."""
    found = {}
    for path in LAB.glob("*.py"):
        code = path.read_text(encoding="utf-8")
        if not code.strip():
            continue
        functions = [n for n in ast.walk(ast.parse(code)) if isinstance(n, ast.FunctionDef)]
        for issue in read_code(code).issues:
            inside = [n for n in functions if n.lineno <= issue.line <= n.end_lineno]
            name = max(inside, key=lambda n: n.lineno).name if inside else ""
            found.setdefault(name, set()).add((issue.severity, issue.title))
    for name in ("vulnerable_login", "vulnerable_filter", "vulnerable_union", "blind"):
        assert ("높음", "SQL 인젝션") in found[name]
    assert ("중간", "오픈 리다이렉트") in found["vulnerable_redirect"]
    assert not [name for name, issues in found.items() if "safe_" in name[:5] and any(s != "낮음" for s, _t in issues)]


def test_broken_code_does_not_crash():
    dice = random.Random(3)
    pieces = SAMPLE.split("\n")
    for _ in range(400):
        lines = pieces[:]
        for _ in range(dice.randint(1, 4)):
            i = dice.randrange(len(lines))
            lines[i] = dice.choice([lines[i][:dice.randrange(len(lines[i]) + 1)], "", dice.choice(pieces), lines[i].replace("(", "", 1)])
        try:
            read_code("\n".join(lines))
        except ValueError:
            pass
    for code in ("", "def f(:", "(" * 5000, "x = " + "-" * 50000 + "1", "a\0b", "x = " + "1+" * 20000 + "1"):
        with pytest.raises(ValueError):
            read_code(code)


def test_page(client):  # noqa: F811
    def send(**data):
        return client.post("/tools/code", data={"csrf_token": client.token, **data})
    page = send(sample="1").text
    assert "고칠 곳 8군데" in page and "my-shop-key" not in page
    assert "SQL 인젝션" in send(file=(io.BytesIO(SAMPLE.encode()), "a.py")).text
    assert send(code="def f(:").status_code == 400 and client.get("/tools/code").status_code == 200
