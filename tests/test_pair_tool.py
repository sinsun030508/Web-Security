"""앞뒤 서버 짝 맞추기: 셈한 답이 진짜 프로그램에서 본 답과 같은지, 모든 짝의 화면이 열리는지 확인한다."""

import pytest

from lab.app import create_app
from lab.case_study101 import NAMES
from lab.dns_log import look_dns
from lab.pair_tool import ALSO, PROGRAMS, TOPICS, look_pair, visible

BY_TOOL = {t.tool: t for t in TOPICS}


@pytest.fixture(scope="module")
def client():
    return create_app(progress_path=None).test_client()


# Node 22, PHP 8.3, 루비 3.3, Django 6.1에서 본 값
@pytest.mark.parametrize("tool, text, program, seen", [
    ("param_tool", "to=kim&to=lee", "django", '"lee"'), ("param_tool", "to=kim&to=lee", "express", '["kim", "lee"]'), ("param_tool", "to[]=kim", "php", '["kim"]'), ("param_tool", "to=kim;x", "go", "없음"),
    ("number_tool", "1e3", "express", "1000"), ("number_tool", "7abc", "php", "7"), ("number_tool", "0x10", "php", "0"), ("number_tool", "9223372036854775808", "php", "9223372036854775807"),
    ("length_tool", "😀", "php", "4"), ("length_tool", "😀", "rack", "1"), ("length_tool", "😀", "express", "2"),
    ("when_tool", "2029-01-02", "express", "2029-01-02 00:00:00 (UTC)"), ("when_tool", "01/02/2029", "rack", "2029-01-31 15:00:00 (UTC)"), ("when_tool", "2029-02-30", "php", "2029-03-01 15:00:00 (UTC)"),
    ("json_tool", '{"id":9007199254740993}', "express", "id = 9007199254740992"), ("json_tool", '/* x */{"a":1}', "rack", "a = 1"), ("json_tool", '{"s":"\\ud800"}', "php", "거절"),
    ("route_tool", "/ADMIN", "express", "/admin이 맞음"), ("route_tool", "/ADMIN", "nginx", "/admin이 아님"),
])
def test_seen_as_real_programs_do(tool, text, program, seen):
    assert text in BY_TOOL[tool].inputs and BY_TOOL[tool].read(program, text) == seen


def test_every_input_splits_someone():
    for topic in TOPICS:
        for text in topic.inputs:
            answers = {topic.read(p, text) for p in topic.who}
            assert all(answers)
            assert len(answers) > 1 or (topic.tool, text) in (("param_tool", "to"), ("when_tool", "2029-01-02T03:04:05Z")), (topic.tool, text)


def test_sorting_the_topics():
    looked = look_pair("nginx", "express")
    assert [t.tool for t, _rows, _same in looked.parts] == ["framing_tool", "route_tool"]
    assert "json_tool" in {t.tool for t in looked.unknown} and not looked.same
    first = looked.parts[1][1][0]
    assert first == ("/ADMIN", "/admin이 아님", "/admin이 맞음", False)  # 앞에서 막지 못하고 뒤에서 열리는 것이 먼저
    assert not look_pair("flask", "flask").parts
    assert {t.tool for t, *_ in look_pair("flask", "express").parts} >= {"param_tool", "cookieread_tool", "json_tool"}


def test_shown_text():
    assert visible("") == "(빈 글자)" and visible("a\rb") == "a\\rb" and visible("a\r\nb") == "a\\r\\n\nb"


def test_all_pairs_open(client):
    for front in PROGRAMS:
        for back in PROGRAMS:
            got = client.get(f"/tools/pair?front={front}&back={back}")
            assert got.status_code == 200
    page = client.get("/tools/pair?front=go&back=java").get_data(as_text=True)
    assert '<option value="go" selected>' in page and "Go net/http 뒤에 자바" in page


def test_wrong_choice_and_list(client):
    page = client.get("/tools/pair?front=<b>&back=php").get_data(as_text=True)
    assert "골라 주세요" in page and "<b>" not in page
    page = client.get("/tools/pair").get_data(as_text=True)
    with client.application.test_request_context():
        from flask import url_for
        assert all(f'href="{url_for(name)}"' in page for name in [*BY_TOOL, *ALSO])


def test_names_in_the_case():
    looked = look_dns(NAMES)
    assert [(f.severity, f.title) for f in looked.findings] == [("중간", "바깥의 이름이 안쪽 주소를 가리킴")]


def test_flask_refuses_other_names():
    from flask import Flask
    app = Flask(__name__)
    app.config["TRUSTED_HOSTS"] = ["nas.home.arpa"]
    app.add_url_rule("/", "home", lambda: "ok")
    asked = app.test_client()
    assert asked.get("/", headers={"Host": "nas.home.arpa"}).status_code == 200
    assert asked.get("/", headers={"Host": "recipe.pancake-day.example"}).status_code == 400
