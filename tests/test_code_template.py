import ast
import io
import random
import time
import zipfile
from pathlib import Path

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import code_template
from lab.code_check import SAMPLES, check_code, guess_lang, read_zip

TEMPLATES = Path(__file__).parent.parent / "lab" / "templates"
SHOW = ("높음", "자동 이스케이프를 끔")


def read(text):
    return check_code(text, lang="html")


def titles(text):
    return [(i.severity, i.title) for i in read(text).issues]


@pytest.mark.parametrize("text,expected,good", [
    ("<p>{{ q|safe }}</p>", SHOW, "{{ q }}"),
    ("<p>{{ q | trim | safe }}</p>", SHOW, "{{ q | trim }}"),
    ("{% autoescape off %}{{ q }}{% endautoescape %}", SHOW, "{% autoescape true %}"),
    ("<script>let a = '{{ q }}';</script>", ("높음", "스크립트 안에 값을 그대로 넣음"), "{{ q | tojson }}"),
    ("<input value={{ q }}>", ("높음", "따옴표 없는 속성에 값을 넣음"), 'value="{{ q }}"'),
    ("<a onclick=\"go('{{ q }}')\">x</a>", ("높음", "이벤트 속성에 값을 넣음"), 'data-value="{{ q }}"'),
    ('<a href="{{ link }}">x</a>', ("낮음", "주소 전체를 값으로 정함"), "startswith"),
    ('<form class="a" method="POST"><input name=a></form>', ("중간", "POST 폼에 CSRF 토큰이 없음"), "csrf_token"),
    ("<script>box.innerHTML = '<b>' + name;</script>", ("중간", "스크립트가 값을 HTML로 넣음"), "textContent"),
])
def test_dangerous(text, expected, good):
    issue, = read("<html>\n\n" + text).issues
    assert (issue.severity, issue.title, issue.line) == (*expected, 3) and good in issue.good


@pytest.mark.parametrize("text", [
    "<p>{{ q }}</p>", '<input value="{{ q }}" class="a {{ b }}">', "<script>let a = {{ q|tojson }};</script>",
    "{# {{ q|safe }} #}<!-- {{ q|safe }} -->{% raw %}{{ q|safe }}{% endraw %}", "<code>{{ '{{ q|safe }}' }}</code>",
    '<a href="{{ url_for(\'home\') }}">x</a><a href="/u/{{ id }}">y</a>', '<form method="post">{{ csrf_token() }}</form>', '<form method="get"></form>',
    "<script>box.innerHTML = ''; box.innerHTML = '<b>hi</b>';</script>", "<a title='{{ a }}' onclick='go({{ q|tojson }})'>x</a>",
])
def test_safe_templates_are_quiet(text):
    assert titles(text) == []


def test_lab_templates_are_the_answer_sheet():
    found = {p.name for p in TEMPLATES.glob("*.html") if any(s == "높음" for s, _t in titles(p.read_text(encoding="utf-8")))}
    assert found == {"board.html", "search.html"}


def test_script_file_and_pasted_text():
    assert [i.title for i in check_code("el.innerHTML = location.hash", "a.js").issues] == ["스크립트가 값을 HTML로 넣음"]
    assert guess_lang("\n<p>{{ q }}</p>") == guess_lang("{% extends 'a' %}") == "html" and guess_lang("<?php echo 1;") == "php"


def test_large_templates_stay_fast():
    began = time.perf_counter()
    for text in ("{{" * 90_000, "<form " * 33_000, "<form method=post>" * 11_000, "<script>" * 25_000, "{#" * 99_000, "{% raw %}" * 22_000, "<a " + "x= " * 66_000):
        code_template.find(text)
    assert time.perf_counter() - began < 10


def pack(**files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as box:
        for name, text in files.items():
            box.writestr(name, text)
    return data.getvalue()


def test_zip():
    code = SAMPLES["python"]
    reports, notes = read_zip(pack(**{
        "shop/app.py": code, "shop/templates/a.html": "{{ q|safe }}", "shop/ok.py": "a = 1", "shop/bad.py": "def (", "shop/empty.py": "",
        "shop/.env": "KEY=hunter2", "shop/venv/x.py": code, "shop/.git/x.py": code, "shop/logo.png": "x", "shop/a.min.js": "eval(req.body.x)"}))
    assert [r.name for r in reports] == ["shop/app.py", "shop/templates/a.html", "shop/bad.py"] and reports[-1].error
    assert "5개" in notes[0] and ".env" in notes[1] and "hunter2" not in str(notes) and len(notes) == 2


def test_zip_limits():
    reports, notes = read_zip(pack(**{f"{i}.py": "x = '" + "a" * 5_000_000 + "'" for i in range(20)}))
    assert all(r.error for r in reports) and any("앞의" in n for n in notes)
    good, dice = pack(**{"a.py": "eval(input())"}), random.Random(1)
    for _ in range(300):
        data = bytearray(good)
        for _ in range(dice.randint(1, 5)):
            data[dice.randrange(len(data))] = dice.randrange(256)
        try:
            read_zip(bytes(data[:dice.randrange(len(data))] if dice.random() < .2 else data))
        except ValueError:
            pass
    for data in (b"", b"PK", pack(**{"a.txt": "x"})):
        with pytest.raises(ValueError):
            read_zip(data)


def test_page(client):  # noqa: F811
    page = send(client, "/code", files=(io.BytesIO(pack(**{"app.py": "eval(input())", "a.html": "<p>{{ q|safe }}</p>"})), "shop.zip")).text
    assert "문제 2가지" in page and "{{ q|safe }}" in page and "코드 파일 2개" in page
    assert "압축 파일을 읽을 수 없습니다" in send(client, "/code", files=(io.BytesIO(b"no"), "a.zip")).text
    assert "문제 0가지" in send(client, "/code", files=(io.BytesIO(pack(**{"a.py": "a = 1"})), "a.zip")).text
    assert "자동 이스케이프를 끔" in send(client, "/code", sample="html").text


# ---- 검사한 코드에 맞춘 고친 줄 ----

def fixed(body):
    code = "@app.route('/x')\ndef view():\n" + "\n".join("    " + line for line in body.split("\n"))
    issue, = check_code(code, lang="python").issues
    return issue.good


@pytest.mark.parametrize("code", [
    "db.execute(\"SELECT * FROM t WHERE a = '%s'\" % request.args['a'])",
    "db.execute(\"SELECT * FROM t WHERE a = '{}'\".format(request.args['a']))",
    "db.execute(\"SELECT * FROM t WHERE a = '{a}'\".format(a=request.args['a']))",
    "db.execute(\"SELECT * FROM t WHERE a = '\" + request.args['a'] + \"'\")",
    "sql = 'SELECT * FROM t WHERE a = '\nsql += request.args['a']\ndb.execute(sql)",
])
def test_every_way_of_building_sql_gets_the_same_fix(code):
    assert fixed(code) == "db.execute(\"SELECT * FROM t WHERE a = ?\", (request.args['a'],))"


def test_fixes_use_the_names_in_the_code():
    assert fixed("q = request.args['q']\ndb.execute(f\"SELECT * FROM t WHERE a LIKE '%{q}%'\")") == 'db.execute("SELECT * FROM t WHERE a LIKE ?", (f"%{q}%",))'
    assert fixed("h = request.args['h']\nos.system('ping -c 1 ' + h)").startswith('subprocess.run(["ping", "-c", "1", h])')
    assert fixed("n = request.args['n']\nreturn f'<p>{n} {len(n)}</p>'").endswith('return f"<p>{escape(n)} {len(n)}</p>"')
    assert fixed("n = request.args['n']\nreturn render_template_string('<p>' + n)") == "render_template_string('<p>{{ n }}', n=n)"
    by = fixed("by = request.args['by']\ndb.execute(f'SELECT * FROM t ORDER BY {by}')")
    assert "by not in ALLOWED" in by and "?" not in by
    # 셸 기능을 쓰는 명령처럼 자동으로 고칠 수 없으면 예시를 보여 준다.
    assert fixed("h = request.args['h']\nos.system('ping ' + h + ' | grep ms')") == 'subprocess.run(["ping", "-c", "1", host])'


@pytest.mark.parametrize("body", [
    "q = request.args['q']\ndb.execute(f\"SELECT * FROM t WHERE a LIKE '%{q}%' AND b = {q}\")", "h = request.args['h']\nos.system('ping -c 1 ' + h)",
    "n = request.args['n']\nreturn f'<p>{n}</p>'", "n = request.args['n']\nreturn render_template_string('<p>' + n)"])
def test_the_fixed_line_passes_the_same_check(body):
    start, last = body.rsplit("\n", 1)
    again = "@app.route('/x')\ndef view():\n    " + start + "\n    " + fixed(body).replace("\n", "\n    ")
    assert last and not check_code(again, lang="python").issues


def test_labs_are_the_answer_sheet():
    """실습의 취약한 함수에서는 SQL 인젝션을 찾고, 안전한 함수에서는 '높음'이 없어야 한다."""
    found = {}
    for path in (TEMPLATES.parent).glob("*.py"):
        code = path.read_text(encoding="utf-8")
        functions = [n for n in ast.walk(ast.parse(code)) if isinstance(n, ast.FunctionDef)]
        for issue in check_code(code, path.name).issues:
            inside = [n for n in functions if n.lineno <= issue.line <= n.end_lineno]
            found.setdefault(max(inside, key=lambda n: n.lineno).name if inside else "", set()).add((issue.key, issue.severity))
    for name in ("vulnerable_login", "vulnerable_filter", "vulnerable_union", "blind"):
        assert ("sqli", "높음") in found[name]
    assert not [name for name, issues in found.items() if name.startswith("safe_") and any(s == "높음" for _k, s in issues)]


def test_unclosed_form_with_many_values_is_quick():
    began = time.perf_counter()
    check_code("<form " + "{{a}}" * 2000, "a.html")
    check_code("<form " + "{% a %}" * 2000, "a.html")
    assert time.perf_counter() - began < 3
