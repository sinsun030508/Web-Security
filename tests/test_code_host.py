"""메일 링크의 주소를 요청에서 읽는 곳과, 결과를 골라 보는 화면."""

import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.code_check import GROUPS, LANGS, SAMPLES, check_code
from lab.code_practice import TASKS
from lab.code_quiz import PUZZLES


def links(text, lang):
    return [i.line for i in check_code(text, lang=lang).issues if i.key == "hostlink"]


@pytest.mark.parametrize("body, lines", [
    ('link = f"https://{request.host}/reset?token={token}"', [2]), ('link = f"{request.host_url}reset/{token}"', [2]), ('link = f"{SITE}/reset?token={token}"', []), ('link = f"https://{request.host}/orders"', []),
    ('host = request.headers.get("X-Forwarded-Host", "a")\n    link = "https://" + host + "/verify?t=" + token', [3]), ('host = request.get_host()\n    if host not in ALLOWED:\n        abort(400)\n    link = f"https://{host}/reset?token={token}"', []),
    ('host = request.host\n    host = "shop.example"\n    link = f"https://{host}/reset?token={token}"', []), ('# link = f"https://{request.host}/reset?token={token}"', []),
])
def test_python(body, lines):
    assert links(f"def forgot():\n    {body}\n", "python") == lines


@pytest.mark.parametrize("body, lines", [
    ("const link = `https://${req.headers.host}/reset?token=${token}`;", [2]), ("const link = `https://${req.get('host')}/reset?token=${token}`;", [2]), ("const link = `${SITE}/reset?token=${token}`;", []),
    ("const host = req.hostname;\n  const link = `https://${host}/reset/${token}`;", [3]), ("const host = req.hostname;\n  if (!ALLOWED.includes(host)) return res.sendStatus(400);\n  const link = `https://${host}/reset/${token}`;", []),
])
def test_js(body, lines):
    assert links(f'app.post("/forgot", (req, res) => {{\n  {body}\n}});\n', "js") == lines


@pytest.mark.parametrize("lang, row, clean", [
    ("php", "$link = 'https://' . $_SERVER['HTTP_HOST'] . '/reset?token=' . $token;", "$_SERVER['HTTP_HOST']"), ("ruby", 'link = "https://#{request.host}/reset?token=#{token}"', "#{request.host}"), ("go", 'link := fmt.Sprintf("https://%s/reset?token=%s", r.Host, token)', "r.Host"),
    ("java", 'String link = "https://" + request.getHeader("Host") + "/reset?token=" + token;', 'request.getHeader("Host")'), ("cs", 'var link = $"https://{Request.Host}/reset?token={token}";', "Request.Host"),
])
def test_other_languages(lang, row, clean):
    assert links(f"\n{row}\n", lang) == [2] and links(f"\n{row.replace(clean, 'SITE')}\n", lang) == []
    name = {"php": "$host = $_SERVER['HTTP_HOST'];", "ruby": "host = request.host", "go": "host := r.Host", "java": 'String host = request.getServerName();', "cs": "var host = Request.Host;"}[lang]
    assert links(f"{name}\n{row.replace(clean, {'php': '$host', 'ruby': '#{host}'}.get(lang, 'host'))}\n", lang) == [2]


def test_large_input():
    for piece in ("request.host ", "host = request.host\n", "if ", "reset/", "a = b\n", " "):
        start = time.time()
        check_code("host = request.host\n" + piece * (200_000 // len(piece)), lang="python")
        check_code("host = req.hostname;\n" + piece * (200_000 // len(piece)), lang="js")
        check_code("host := r.Host\n" + piece * (200_000 // len(piece)), lang="go")
        assert time.time() - start < 6, piece


def test_every_language_is_in_one_group():
    keys = [key for _title, keys in GROUPS for key in keys]
    assert sorted(keys) == sorted(LANGS) and set(SAMPLES) <= set(keys)


@pytest.mark.parametrize("path, items", [("/code/quiz", PUZZLES), ("/code/practice", TASKS)])
def test_lists_show_every_item(client, path, items):  # noqa: F811
    page = client.get(path).text
    assert all(page.count(f'<li><a href="{path}/{n}"') == 1 for n in range(1, len(items) + 1)) and f"연습 문제 {len(items)}개" in page
    assert f'href="{path}"' in client.get(f"{path}/1").text and f"{len(items)}개" in client.get("/code").text


def test_results_can_be_narrowed(client):  # noqa: F811
    page = send(client, "/code", sample="c").text
    assert 'id="show-높음"' in page and 'id="show-낮음"' not in page and "문제 종류별로 보기 (4가지)" in page
    for n in range(1, 5):
        assert f'id="f1-{n}"' in page and f'href="#f1-{n}"' in page
    assert "심각도 골라 보기" not in client.get("/code").text
