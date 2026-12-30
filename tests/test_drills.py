"""연습 문제와 사건의 해결 기록, 캐시 설정 검사."""

import json

import pytest
from test_code_quiz import ANSWERS
from test_pcap_auto import send

from lab.app import create_app
from lab.case_study import CASES
from lab.code_check import check_code
from lab.code_practice import TASKS
from lab.code_quiz import PUZZLES
from lab.header_tool import look_headers
from lab.log_check import analyze_log
from lab.missions import Missions
from lab.today import choose, pick_new


@pytest.fixture
def client():
    client = create_app(progress_path=None).test_client()
    client.get("/code")
    with client.session_transaction() as s:
        client.token = s["csrf_token"]
    return client


def drills(client):
    return client.application.jinja_env.globals["missions"].drills


def test_old_files_are_read_and_answers_are_not_kept(tmp_path):
    path = tmp_path / "progress.json"
    path.write_text('["login", "quiz/2", 3, null, "case/x"]', "utf-8")
    kept = Missions(str(path))
    assert kept.solved == {"login"} and kept.finished("quiz") == {2} and kept.finished("case") == set()
    kept.finish("practice", 1)
    assert json.loads(path.read_text("utf-8")) == ["case/x", "login", "practice/1", "quiz/2"] and Missions(str(path)).finished("practice") == {1}
    kept.reset()
    assert json.loads(path.read_text("utf-8")) == []
    for broken in ("{", "3", "[[1]]"):
        path.write_text(broken, "utf-8")
        assert not Missions(str(path)).solved


def test_only_right_answers_count(client):
    send(client, "/code/quiz/1", line=1)
    send(client, "/code/practice/1", code=TASKS[0].code)
    case = {f"a{n}": q[1][0] for n, q in enumerate(CASES[0].questions)}
    client.get("/tools/case/1", query_string=case | {"show": "1"})
    client.get("/tools/case/1", query_string=case | {"a0": "x"})
    assert drills(client) == set()
    send(client, "/code/quiz/1", line=ANSWERS[0])
    send(client, "/code/practice/1", code=TASKS[0].solution)
    client.get("/tools/case/1", query_string=case)
    assert drills(client) == {"quiz/1", "practice/1", "case/1"}
    for path, size in (("/code/quiz", len(PUZZLES)), ("/code/practice", len(TASKS)), ("/tools/case/2", len(CASES))):
        page = client.get(path).text
        assert f"{size}개 중 1개 해결" in page and "해결</span>" in page
    assert 'class="lab-cta" href="/code/quiz/2">이어서 하기' in client.get("/code/quiz").text
    path = client.get("/path").text
    assert f"{len(CASES)}개 중 1개" in path and 'href="/tools/case/2"' in path and "실습 0개와 연습 문제 3개의 기록" in client.get("/").text


def test_everything_done(client):
    missions = client.application.jinja_env.globals["missions"]
    for kind, items in (("quiz", PUZZLES), ("practice", TASKS), ("case", CASES)):
        for n in range(1, len(items) + 1):
            missions.finish(kind, n)
    assert "모두 풀었습니다" in client.get("/code/quiz").text and client.get("/path").text.count("모두 해결") == 3 and client.get("/today").status_code == 200


def test_today_prefers_new_ones():
    assert {pick_new("a", 9, 700, t, {1, 2, 3}) for t in range(20)} == set(range(3, 9))
    assert {pick_new("a", 3, 700, t, {1, 2, 3}) for t in range(20)} == {0, 1, 2}
    assert choose(set(), 700)["line"] == pick_new("line", len(PUZZLES), 700, 0, ())


CONF = "server {{\n  server_name a.test;\n  location {} {{\n    proxy_cache files;\n    proxy_ignore_headers {};\n    proxy_pass http://127.0.0.1:1;\n  }}\n}}\n"


@pytest.mark.parametrize("where, ignored, severity", [
    ("~* \\.(css|js|png)$", "Cache-Control", "높음"), ("/", "Set-Cookie", "중간"), ("/", "X-Accel-Expires Vary", ""), ("/static/", "Cache-Control Expires", "중간"),
])
def test_cache_settings(where, ignored, severity):
    found = [i.severity for i in check_code(CONF.format(where, ignored), lang="conf").issues if "저장하지" in i.title]
    assert found == ([severity] if severity else [])
    assert not [i for i in check_code(CONF.format(where, ignored).replace("proxy_cache files", "proxy_cache off"), lang="conf").issues if "저장하지" in i.title]


@pytest.mark.parametrize("cache, stored, bad", [("private, no-store", "X-Cache: HIT", True), ("no-store", "CF-Cache-Status: HIT", True), ("private", "X-Cache: MISS", False), ("public, max-age=60", "X-Cache: HIT", False)])
def test_stored_response(cache, stored, bad):
    issues = look_headers(f"HTTP/1.1 200 OK\nContent-Type: text/html\nCache-Control: {cache}\n{stored}\n").issues
    assert any("저장되어 있음" in i.title for i in issues) is bad


def test_pages_that_look_like_files_in_the_log():
    row = '{} - - [24/Mar/2027:12:09:31 +0900] "GET {} HTTP/1.1" {} 9 "-" "a"\n'
    titles = lambda text: [f.title for f in analyze_log(text).findings]  # noqa: E731
    page = "/me/orders/a.css"
    assert any("파일처럼" in t for t in titles(row.format("203.0.113.9", page, 302) + row.format("198.51.100.1", page, 200)))
    for quiet in (row.format("203.0.113.9", page, 200) * 3, row.format("203.0.113.9", page, 302) * 3, row.format("203.0.113.9", "/me", 302) + row.format("203.0.113.9", "/me", 200)):
        assert not any("파일처럼" in t for t in titles(quiet))
