import io
import random
import zipfile
from pathlib import Path

import pytest
from test_pcap_auto import client  # noqa: F401

from lab.code_check import SAMPLE, main, read_code, read_one, read_template, read_zip

TEMPLATES = Path(__file__).parent.parent / "lab" / "templates"
SHOW = ("높음", "자동 이스케이프를 끔")


def titles(text, **more):
    return [(i.severity, i.title) for i in read_template(text, **more).issues]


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
    issue, = read_template("<html>\n\n" + text).issues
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
    assert titles("el.innerHTML = location.hash", script=True) == [("중간", "스크립트가 값을 HTML로 넣음")]
    assert read_one("a.js", "document.write(x)").issues and read_one("", "<p>{{ q|safe }}</p>").issues and read_one("", SAMPLE).issues


def pack(**files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as box:
        for name, text in files.items():
            box.writestr(name, text)
    return data.getvalue()


def test_zip():
    reports, notes = read_zip(pack(**{
        "shop/app.py": SAMPLE, "shop/templates/a.html": "{{ q|safe }}", "shop/ok.py": "a = 1", "shop/bad.py": "def (", "shop/empty.py": "",
        "shop/.env": "KEY=hunter2", "shop/venv/x.py": SAMPLE, "shop/.git/x.py": SAMPLE, "shop/logo.png": "x", "shop/a.min.js": "document.write(x)"}))
    assert [r.name for r in reports] == ["shop/app.py", "shop/templates/a.html"]
    assert notes[0] == "파일 5개를 살펴봤습니다." and ".env" in notes[1] and "bad.py" in notes[2] and "hunter2" not in str(notes)


def test_zip_limits():
    reports, notes = read_zip(pack(**{f"{i}.py": "x = '" + "a" * 5_000_000 + "'" for i in range(20)}))
    assert not reports and "살펴봤습니다" in notes[0] and any("앞의" in n for n in notes)
    good = pack(**{"a.py": SAMPLE})
    dice = random.Random(1)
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


def test_command(tmp_path, capsys):
    (tmp_path / "app.py").write_text(SAMPLE, encoding="utf-8")
    assert main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "SQL 인젝션  app.py:12" in out and "my-shop-key" not in out
    (tmp_path / "app.py").write_text("a = 1", encoding="utf-8")
    assert main([str(tmp_path / "app.py")]) == 0 and main([]) == 2 and main([str(tmp_path / "없음")]) == 2


def test_page(client):  # noqa: F811
    def send(name, data):
        return client.post("/tools/code", data={"csrf_token": client.token, "file": (io.BytesIO(data), name)})
    page = send("shop.zip", pack(**{"app.py": SAMPLE, "a.html": "<p>{{ q|safe }}</p>"})).text
    assert "고칠 곳 9군데" in page and 'href="#f2"' in page and "{{ q|safe }}" in page
    assert send("a.zip", b"no").status_code == 400
    assert "고칠 곳 1군데" in send("a.html", b"<p>{{ q|safe }}</p>").text
    assert "눈에 띄는 문제 없음" in send("a.py", b"a = 1").text


def test_same_result_in_one_file():
    assert len(read_code(SAMPLE).issues) == len(read_one("app.py", SAMPLE).issues) == 8
