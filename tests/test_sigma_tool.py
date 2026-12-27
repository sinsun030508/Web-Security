"""탐지 규칙(Sigma) 읽기와 맞추기, 짚는 곳."""

import json

import pytest

from lab import case_study73
from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.sigma_rule import Event, read_rule, read_yaml, try_rule
from lab.sigma_tool import SAMPLE, SAMPLE_LOG, look_sigma, read_events

HEAD = "title: t\nlogsource:\n    product: windows\n"


def rule(detection):
    return HEAD + "detection:\n" + "\n".join("    " + row for row in detection.strip("\n").split("\n")) + "\n"


def titles(text):
    return {f.title for f in look_sigma(text).findings}


def hit(detection, **data):
    return try_rule(read_rule(rule(detection)), Event(1, data, json.dumps(data)))[0]


@pytest.mark.parametrize("text, value", [
    ("a: 1\nb: 'x''y'\nc: \"\\t\\\\\"\n", {"a": 1, "b": "x'y", "c": "\t\\"}),
    ("a:\n- 1\n- b: 2\n  c: null\n", {"a": [1, {"b": 2, "c": None}]}),
    ("a: |\n  x\n  y\nb: [1, 'two', true]\n", {"a": "x\ny\n", "b": [1, "two", True]}),
    ("a: x # 주석\nb: 'C:\\*'\n", {"a": "x", "b": "C:\\*"}),
])
def test_yaml(text, value):
    assert read_yaml(text)[0] == value


@pytest.mark.parametrize("detection, data, expected", [
    ("s:\n    A: 'x'\ncondition: s", {"A": "X"}, True),
    ("s:\n    A|endswith: '\\cmd.exe'\ncondition: s", {"A": "C:\\cmd.exe"}, True),
    ("s:\n    A|contains|all:\n        - 'x'\n        - 'y'\ncondition: s", {"A": "ax"}, False),
    ("s:\n    A: 'x*z'\ncondition: s", {"A": "xyyz"}, True),
    ("s:\n    A|cased: 'x'\ncondition: s", {"A": "X"}, False),
    ("s:\n    A|cidr: '10.0.0.0/8'\ncondition: s", {"A": "10.2.3.4"}, True),
    ("s:\n    A|re: '^a+$'\ncondition: s", {"A": "aaa"}, True),
    ("s:\n    A|gte: 5\ncondition: s", {"A": "7"}, True),
    ("s:\n    A|windash|contains: ' -x'\ncondition: s", {"A": "b /x"}, True),
    ("s:\n    A: null\ncondition: s", {"B": "1"}, True),
    ("s:\n    - A: '1'\n    - B: '1'\ncondition: s", {"B": "1"}, True),
    ("s:\n    A: '1'\nf:\n    B: '1'\ncondition: s and not f", {"A": "1", "B": "1"}, False),
    ("s1:\n    A: '1'\ns2:\n    B: '1'\ncondition: all of s*", {"A": "1"}, False),
    ("s1:\n    A: '1'\ns2:\n    B: '1'\ncondition: 1 of them", {"A": "1"}, True),
    ("k:\n    - 'boom'\ncondition: k", {"msg": "big BOOM"}, True),
])
def test_matching(detection, data, expected):
    assert hit(detection, **data) is expected


def test_slow_pattern_is_not_run():
    assert hit("s:\n    A|re: '^(a+)+$'\ncondition: s", A="a" * 40 + "b") is None


@pytest.mark.parametrize("detection, title", [
    ("s:\n    Image: 'cmd.exe'\ncondition: s", "전체 경로가 적히는 칸에 파일 이름만 적음"),
    ("s:\n    A: 'x'\ncondition: sel", "조건식이 없는 이름을 가리킴"),
    ("s:\n    A: 'x'\nfilter:\n    B: 'y'\ncondition: s", "적어 놓고 쓰지 않은 묶음"),
    ("s:\n    A: 'x'\n    A: 'y'\ncondition: s", "같은 이름을 두 번 적음"),
    ("s:\n    A: '*'\ncondition: s", "무엇이든 맞는 묶음"),
    ("s:\n    A: 'x'\nf:\n    B: 'y'\ncondition: s or not f", "or 옆에 not만 있음"),
    ("s:\n    A|all:\n        - 'x'\n        - 'y'\ncondition: s", "한 칸이 두 값과 동시에 같아야 함"),
    ("s:\n    A|contain: 'x'\ncondition: s", "모르는 바꿈 표시"),
    ("s_a:\n    A: 'x'\ns_b:\n    B: 'x'\ncondition: s_a and 1 of s_*", "언제나 맞는 '가운데 하나'"),
    ("s:\n    A: 'x'\nt:\n    A: 'y'\nf:\n    B: 'y'\ncondition: s or t and not f", "and와 or를 괄호 없이 섞음"),
    ("s:\n    A: 'x'\nf:\n    CommandLine|contains: 'backup'\ncondition: s and not f", "빼는 조건을 상대가 적을 수 있음"),
])
def test_mistakes(detection, title):
    assert title in titles(rule(detection))


def test_good_rule_is_quiet():
    good = rule("selection:\n    ParentImage|endswith: '\\w3wp.exe'\n    Image|endswith:\n        - '\\cmd.exe'\n        - '\\powershell.exe'\nfilter_main_known:\n    ParentImage: 'C:\\x\\w3wp.exe'\n    User: 'SYSTEM'\ncondition: selection and not 1 of filter_main_*")
    assert titles(good) == set()


def test_reading_events():
    assert [e.get("a") for e in read_events('{"a": 1}{"a": 2}\n[{"a": 3}]')] == [1, 2, 3]
    assert read_events('{"Records": [{"eventName": "x"}]}')[0].get("eventname") == "x"
    assert read_events('type=EXECVE exe="/bin/sh" uid=33')[0].get("exe") == "/bin/sh"
    web = read_events('203.0.113.9 - - [01/Aug/2028:09:00:00 +0900] "GET /a?q=1 HTTP/1.1" 200 12 "-" "sqlmap/1.8"')[0]
    assert (web.get("cs-method"), web.get("cs-uri-query"), web.get("cs-user-agent")) == ("GET", "q=1", "sqlmap/1.8")
    windows = read_events('{"Event": {"System": {"Provider": {"Name": "MsiInstaller"}, "EventID": 1}}}')[0]
    assert windows.get("Provider_Name") == "MsiInstaller"
    with pytest.raises(ValueError):
        read_events('{"a": ')


def test_sample_and_filtered_row():
    looked = look_sigma(SAMPLE, SAMPLE_LOG)
    assert (looked.total, looked.matched) == (3, 1)
    assert any("filter_backup 때문에" in w for h in looked.hits for w in h.why)


def test_missing_field_is_named():
    looked = look_sigma(rule("s:\n    CommandLine: 'x'\ncondition: s"), '{"command_line": "x"}')
    assert looked.missing == [("CommandLine", "command_line")]


def test_case_rule():
    looked = look_sigma(case_study73.RULE, case_study73.EVENTS)
    assert looked.matched == 0
    fixed = case_study73.RULE.replace("            - '--config'\n        CommandLine", "            - '--config'\n    by_word2:\n        CommandLine", 1).replace("CommandLine|contains: 'backup'", "User: 'NT AUTHORITY\\SYSTEM'\n        Image: 'C:\\Tools\\rclone.exe'")
    assert {h.no for h in look_sigma(fixed, case_study73.EVENTS).hits if h.result} == {4, 5}


def test_secrets_are_hidden():
    secret = "Zq7CanaryX9k2Lm4"
    text = rule(f"s:\n    CommandLine|contains: 'tool --password {secret} https://a:{secret}@b.example/'\ncondition: s")
    assert secret not in repr(look_sigma(text, json.dumps({"CommandLine": f"tool --password {secret} https://a:{secret}@b.example/", "password": secret})))


def test_routing_and_page():
    assert tool_for_text(SAMPLE) == "sigma_tool" == tool_for_file("rule.yml", SAMPLE.encode())
    client = create_app(progress_path=None).test_client()
    client.get("/tools/sigma")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    page = client.post("/tools/sigma", data={"csrf_token": token, "sample": "1"}).get_data(as_text=True)
    assert "기록 3개 가운데 1개가 걸림" in page and "언제나 맞는" in page
    for text in ("", "a: b", "detection: 1\n", "- x", "a:\n  - b\n c: d", "detection:\n  s: {a: [\n  condition: s"):
        assert client.post("/tools/sigma", data={"csrf_token": token, "text": text, "log": "x"}).status_code == 200
