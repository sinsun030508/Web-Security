"""JSON을 라이브러리마다 읽는 규칙과 살펴보기, 글로 이어 붙인 JSON. 기대값은 진짜 파이썬 3.13, Node 22, Go 1.27, PHP 8.3, json 2.7.2, Jackson 2.18, Gson 2.13에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study93 import CODE, TICKET
from lab.code_base import HELP
from lab.code_check import check_code
from lab.json_rules import PROGRAMS, Refused, read
from lab.json_tool import SAMPLE, look_json

INF = float("inf")


def everyone(text):
    out = []
    for name in PROGRAMS:
        try:
            out.append(read(name, text))
        except Refused:
            out.append("거절")
    return out


X = "거절"


@pytest.mark.parametrize("text, told", [
    ('{"a":1,"a":2}', [{"a": 2}] * 7), ("[9007199254740993]", [[9007199254740993], [9007199254740992.0], [9007199254740992.0], [9007199254740993], [9007199254740993], [9007199254740993], [9007199254740992.0]]),
    ("1e999", [INF, INF, X, INF, INF, INF, INF]), ("Infinity", [INF, X, X, X, X, X, "Infinity"]), ("[1,]", [X] * 6 + [[1, None]]), ('{"a":1,}', [X] * 7), ("/*x*/1", [X] * 4 + [1, X, 1]), ("//x\n1", [X] * 4 + [1, X, 1]), ("1 //x\n", [X] * 4 + [1, 1, X]), ("#x\n1", [X] * 6 + [1]),
    ('"\\ud800"', ["\ud800", "\ud800", "\ufffd", X, X, "\ud800", "\ud800"]), ('"\\udc00a"', ["\udc00a", "\udc00a", "\ufffda", X, "\udc00a", "\udc00a", "\udc00a"]), ('"\\ud83d\\ude00"', ["😀"] * 7), ('"\\ud800\\u0041"', ["\ud800A", "\ud800A", "\ufffdA", X, "\U00010041", "\ud800A", "\ud800A"]),
    ("\ufeff1", [X] * 6 + [1]), ("{a:1}", [X] * 6 + [{"a": 1}]), ("{'a'=>1;b=2}", [X] * 6 + [{"a": 1, "b": 2}]), ('"a\tb"', [X] * 6 + ["a\tb"]), ('"\\a"', [X] * 4 + ["a", X, X]), ("01", [X] * 6 + ["01"]), ("{} x", [X] * 5 + [{}, X]), ("1,2", [X] * 7), ("", [X] * 6 + [None]), ("TRUE", [X] * 6 + [True]),
    ("null x", [X] * 5 + [None, None]), (")]}'\n1", [X] * 6 + [1]), ("184467440737095516161", [184467440737095516161, 184467440737095516161.0, 184467440737095516161.0, 184467440737095516161.0, 184467440737095516161, 184467440737095516161, "184467440737095516161"]),
])
def test_how_each_reads(text, told):
    assert everyone(text) == told


def titles(text):
    return {f.title: f.severity for f in look_json(text).findings}


def test_findings():
    assert set(titles(SAMPLE)) == {"같은 열쇠가 두 번 있음", "대소문자만 다른 열쇠", "받는 곳과 거절하는 곳이 갈림", "큰 수가 다른 수가 됨", "수가 무한이 됨"}
    assert titles('{"a": 1, "b": ["c", 1.5, null, true]}') == {} and set(titles('{"a": "\\ud800"}')) == {"받는 곳과 거절하는 곳이 갈림", "짝이 없는 서로게이트"}
    assert set(titles('{"x": {"__proto__": {"admin": true}}}')) == {"`__proto__` 열쇠"} and set(titles('{"user": 1, "u\u017fer": 2}')) == {"대소문자만 다른 열쇠"}
    looked = look_json('{"password": "hunter2", "password": "hunter3"}')
    assert "hunter" not in str(looked) and looked.findings
    rows = look_json('{"id": 9007199254740993}').rows
    assert rows == [("$.id", ["9007199254740993", "9007199254740992", "9007199254740992", "9007199254740993", "9007199254740993", "9007199254740993", "9007199254740992"])]
    for text in ("", "hello", "[" + "1," * 20_000):
        with pytest.raises(ValueError):
            look_json(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/json").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/json", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "Jackson 2.18" in page and "9007199254740992" in page
    assert client.post("/tools/json", data={"csrf_token": "t", "text": '{"\\ud800": "\\ud800"}'}).status_code == 200
    assert tool_for_text(SAMPLE) == tool_for_text(TICKET) == tool_for_file("ticket.json", TICKET.encode()) == "json_tool"
    assert tool_for_text('{"name": "shop", "scripts": {"start": "node a.js"}}') != "json_tool"


def lines(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "jsonglue"]


@pytest.mark.parametrize("lang, code", [
    ("python", 'body = f\'{{"role": "guest", "name": "{name}"}}\'\n'), ("python", 'body = \'{"name": "%s"}\' % request.form["name"]\n'), ("python", 'body = \'{"name": "\' + name + \'"}\'\n'), ("js", 'const b = `{"role":"guest","name":"${req.body.name}"}`;\n'), ("java", 'String b = "{\\"name\\":\\"" + name + "\\"}";\n'),
    ("java", 'String b = String.format("{\\"name\\":\\"%s\\"}", name);\n'), ("kotlin", 'val b = "{\\"name\\":\\"$name\\"}"\n'), ("php", '<?php $b = "{\\"name\\":\\"$name\\"}";\n'), ("ruby", 'b = "{\\"name\\":\\"#{params[:name]}\\"}"\n'), ("go", 'b := `{"name":"` + r.FormValue("name") + `"}`\n'),
    ("cs", 'var b = $"{{\\"name\\":\\"{name}\\"}}";\n'), ("rust", 'let b = format!("{{\\"name\\":\\"{}\\"}}", name);\n'), ("swift", 'let b = "{\\"name\\":\\"\\(name)\\"}"\n'),
])
def test_json_made_by_hand(lang, code):
    assert lines(code, lang) == [1]


@pytest.mark.parametrize("lang, code", [
    *HELP["jsonglue"][4].items(), ("python", 'row = {"name": "Run " + target_name, "title": "%s" % title}\n'), ("js", 'const b = `{"name":${JSON.stringify(name)}}`;\n'), ("js", 'const row = { "id": "context" + name };\n'), ("go", 'b := fmt.Sprintf(`{"count":%d,"host":"%s"}`, n, hostname)\n'),
    ("php", '<?php $b = \'{"name":"\' . $safeName . \'"}\';\n'), ("python", '# body = \'{"name": "\' + name + \'"}\'\n'),
])
def test_json_made_well(lang, code):
    assert lines(code, lang) == []


def test_case_code():
    assert lines(CODE, "php") == [11]
