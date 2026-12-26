"""같은 값을 서버마다 다르게 읽는 규칙과 살펴보기. 기대값은 진짜 Flask 3.1, Express 5.3, PHP 8.3, Go 1.27에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study86 import ACCESS, REQUEST
from lab.code_base import HELP
from lab.code_check import check_code
from lab.log_check import analyze_log
from lab.param_rules import express_body, extended, flask, go, php, php_mixed, simple
from lab.param_tool import SAMPLE, look_params


@pytest.mark.parametrize("query, in_flask, in_simple, in_extended, in_php, in_go", [
    ("a=1&a=2", {"a": ["1", "2"]}, {"a": ["1", "2"]}, {"a": ["1", "2"]}, {"a": "2"}, {"a": ["1", "2"]}),
    ("a[]=1", {"a[]": ["1"]}, {"a[]": "1"}, {"a": ["1"]}, {"a": ["1"]}, {"a[]": ["1"]}),
    ("a[$ne]=", {"a[$ne]": [""]}, {"a[$ne]": ""}, {"a": {"$ne": ""}}, {"a": {"$ne": ""}}, {"a[$ne]": [""]}),
    ("a=1;b=2", {"a": ["1;b=2"]}, {"a": "1;b=2"}, {"a": "1;b=2"}, {"a": "1;b=2"}, {}),
    ("a=%zz", {"a": ["%zz"]}, {"a": "%zz"}, {"a": "%zz"}, {"a": "%zz"}, {}),
    ("a=%ff", {"a": ["%FF"]}, {"a": "\ufffd"}, {"a": "%ff"}, {"a": "\ufffd"}, {"a": ["\ufffd"]}),
    ("a.b=1&a b=2", {"a.b": ["1"], "a b": ["2"]}, {"a.b": "1", "a b": "2"}, {"a.b": "1", "a b": "2"}, {"a_b": "2"}, {"a.b": ["1"], "a b": ["2"]}),
])
def test_what_programs_read(query, in_flask, in_simple, in_extended, in_php, in_go):
    assert (flask(query), simple(query), extended(query), php(query), go(query)) == (in_flask, in_simple, in_extended, in_php, in_go)


@pytest.mark.parametrize("query, seen", [
    ("a=1&a[b]=2", {"a": ["1", {"b": "2"}]}), ("a[b]=1&a=2", {"a": [{"b": "1"}, "2"]}), ("a[1]=x&a[0]=y", {"a": ["y", "x"]}), ("a[0]=x&a[b]=y", {"a": {"0": "x", "b": "y"}}), ("a[25]=x&a=y", {"a": {"25": "x", "26": "y"}}), ("[a]=1", {"a": "1"}),
    ("a[b][c][d][e][f][g]=1", {"a": {"b": {"c": {"d": {"e": {"f": {"[g]": "1"}}}}}}}), ("a[__proto__][x]=1", {"a": {}}), ("a[b=1", {"a": {"[b": "1"}}),
])
def test_extended(query, seen):
    assert extended(query) == seen


@pytest.mark.parametrize("query, seen", [
    ("a[b]=1&a=2", {"a": "2"}), ("a=1&a[b]=2", {"a": {"b": "2"}}), ("a[b=1", {"a_b": "1"}), ("%20a=1", {"a": "1"}), ("[a]=1", {}), ("a[5]=1&a[]=2", {"a": {"5": "1", "6": "2"}}), ("a%00b=1", {"a": "1"}), ("a[b.c]=1", {"a": {"b.c": "1"}}),
])
def test_php(query, seen):
    assert (php(query) or {}) == seen


def test_body_and_mixed():
    assert express_body("a[b]=1&[c]=2") == {"a[b]": "1", "c": "2"} and express_body("a[b]=1", deep=True) == {"a": {"b": "1"}}
    assert php_mixed(php("a[x]=1&b=1"), php("a[y]=2&b=2")) == {"a": {"x": "1", "y": "2"}, "b": "2"}


def titles(text):
    return {f.title: f.severity for f in look_params(text).findings}


def test_findings():
    found = titles(SAMPLE)
    assert found["서버마다 다른 값을 고름"] == "높음" and found["주소와 본문에 같은 이름이 있음"] == found["글자를 기다리는 자리에 객체나 배열이 들어옴"] == "중간"
    assert titles("password[$ne]=")["글자를 기다리는 자리에 객체나 배열이 들어옴"] == titles('{"password": {"$ne": ""}}')["글자를 기다리는 자리에 객체나 배열이 들어옴"] == "높음"
    assert titles("a.b=1") == {"PHP에서는 이름이 바뀜": "낮음"} and titles("a.b=1&a_b=2") == {"PHP에서는 이름이 바뀜": "중간"}
    assert titles("a=1&a=1") == {"같은 이름이 같은 값으로 거듭됨": "낮음"} and titles("a=1;b=2") == {"Go가 버리는 조각이 있음": "낮음"}
    assert not titles("a=1&b=2") and not titles('{"a": 1, "b": [1, 2]}') and not titles("curl 'http://a.example/x?a=1' -d b=2")
    assert set(titles("curl 'http://a.example/x?a=1' -d a=2")) == {"주소와 본문에 같은 이름이 있음"}


def test_json():
    assert titles('{"role": "user", "Role": "admin"}') == {"대소문자만 다른 이름을 Go가 합침": "높음"} and set(titles('{"a": 1, "a": 2}')) == {"JSON에 같은 이름이 두 번 있음"}
    assert set(titles('{"amount": NaN}')) == {"표준에 없는 수"} and set(titles('{"b": {"__proto__": {}}}')) == {"`__proto__`라는 이름"}
    looked = look_params('{"id": 9007199254740993, "role": "user", "Role": "admin"}')
    assert [c.text for c in looked.json_rows[0][1:]] == ["9007199254740993", "9007199254740992", "9007199254740993", "9007199254740993"]
    assert looked.json_rows[1][4].text == '"admin"' and looked.json_rows[1][1].text == '"user"'


def test_nothing_to_read():
    for text in ("", "hello", "GET /a HTTP/1.1", "{bad", "GET http://[/?a=1 HTTP/1.1"):
        with pytest.raises(ValueError):
            look_params(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/params").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/params", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "mallory" in page and "sev-높음" in page and "섞어 읽을 때" in page
    assert tool_for_text(SAMPLE) == tool_for_text(REQUEST) == tool_for_file("a.txt", SAMPLE.encode()) == "param_tool"
    assert tool_for_text("GET /a?b=1 HTTP/1.1\nHost: a.example\n\n") != "param_tool"


def test_doubles_in_access_log():
    found = [f for f in analyze_log(ACCESS).findings if f.title == "하나만 와야 할 값이 다르게 두 번 옴"]
    assert sorted((f.severity, len(f.frames)) for f in found) == [("낮음", 1), ("중간", 3)]
    line = '198.51.100.7 - - [03/Nov/2028:12:40:11 +0900] "GET /list?{} HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    assert not any("두 번" in f.title for q in ("tag=a&tag=b", "id=1&id=2", "point=1&point=1") for f in analyze_log(line.format(q)).findings)


BAD = {
    "js": 'const app = express();\napp.post("/pay", async (req, res) => {\n  const { to } = req.query;\n  if (!friends.has(to)) return res.sendStatus(403);\n  await fetch(`${PAY}${req.originalUrl}`);\n});\n',
    "python": '@app.post("/pay")\ndef pay():\n    to = request.args.get("to")\n    if to not in FRIENDS:\n        abort(403)\n    requests.post(f"{PAY}?{request.query_string.decode()}")\n',
    "php": '<?php\nfunction send() {\n  $to = $_GET["to"];\n  if (!in_array($to, FRIENDS)) { http_response_code(403); exit; }\n  $r = file_get_contents(PAY . "?" . $_SERVER["QUERY_STRING"]);\n}\n',
    "go": 'func send(w http.ResponseWriter, r *http.Request) {\n\tto := r.URL.Query().Get("to")\n\tif !friends[to] {\n\t\thttp.Error(w, "no", 403)\n\t\treturn\n\t}\n\treply, err := client.Post(pay+"?"+r.URL.RawQuery, "", nil)\n}\n',
    "java": '@PostMapping("/pay")\npublic String pay(HttpServletRequest request) {\n    String to = request.getParameter("to");\n    if (!friends.contains(to)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);\n    return restTemplate.postForObject(PAY + "?" + request.getQueryString(), null, String.class);\n}\n',
    "ruby": 'def pay\n  return head :forbidden unless FRIENDS.include?(params[:to])\n  Net::HTTP.post(URI("#{PAY}?#{request.query_string}"), "")\nend\n',
}


@pytest.mark.parametrize("lang", BAD)
def test_checked_one_and_sent_all(lang):
    assert [i.key for i in check_code(BAD[lang], lang=lang).issues].count("manyvals") == 1
    assert "manyvals" not in [i.key for i in check_code(HELP["manyvals"][4][lang], lang=lang).issues]


NAME = 'const app = express();\napp.get("/f", (req, res) => {\n  const { name } = req.query;\n  if (name.includes("..")) return res.sendStatus(400);\n  res.json(find(name));\n});\n'


def test_text_that_may_be_an_array():
    assert "manyvals" in [i.key for i in check_code(NAME, lang="js").issues]
    for code in (NAME.replace("if (", "if (typeof name !== 'string' || "), NAME.replace("{ name } = req.query", "name = String(req.query.name)"), NAME.replace('includes("..")', 'includes("kim")'),
                 BAD["python"].replace("if to not in FRIENDS:\n        abort(403)\n    ", ""), BAD["python"].replace('get("to")', 'getlist("to")')):
        assert "manyvals" not in [i.key for i in check_code(code, lang="js" if "express" in code else "python").issues]
