import ast
import importlib
import re
import sys
import time
from pathlib import Path

import pytest
from test_pcap_auto import client, send  # noqa: F401

import lab
from lab.code_check import check_code
from lab.log_check import analyze_log
from lab.regex_check import LOOKS, SAMPLES, judge, read_pattern
from lab.request_tool import read_request


# 되돌아가지 않는 묶음과 반복. 파이썬 3.11부터 쓸 수 있다.
NEWER = [r"^(?>(a+)+)b$", r"^a++a$"] if sys.version_info >= (3, 11) else []


@pytest.mark.parametrize("pattern", [
    r"^(a+)+$", r"(a*)*b", r"^(a|b|ab)*$", r"^(\w+\s?)*$", r"(x+x+)+y", r"^(?:(?:a{2,3})*)*c$", r"^(?=(a+)+b)a", r"^(([a-z])+.)+[A-Z]([a-z])+$", r"(?i)^(ab|A|b)*$",
    r"^(a{1,60})+$", r"^(.*)*x", SAMPLES["이메일"],
])
def test_exponential(pattern):
    risk = judge(pattern)
    assert risk.level == "높음" and risk.exponential and risk.attack


@pytest.mark.parametrize("pattern,level", [
    (r"^a*a*$", "중간"), (r"^\d+\.?\d+$", "중간"), (r"^.*,.*,.*x$", "중간"), (r"^(.*?,){11}P", "높음"), (r"(a+)+", "중간"), (r"\s+$", "낮음"), (r"\w+@\w+", "낮음"),
])
def test_slower(pattern, level):
    assert judge(pattern).level == level


@pytest.mark.parametrize("pattern", [
    r"^(a|a)*$", r"^\w+$", r"^(\w+\.)*\w+$", r"^[^,]*,[^,]*$", r"^(\d{40}\s?)+$", r"^(\d{99}\s?)+$", *NEWER, r"^a{1,30}a{1,30}$", r"^\s*(\S+)\s*$", r"", r"a", r"(a?)*", "^(?:[^\"\\\\]|\\\\.)*$",
    r"^(?:ab|cd)+$", SAMPLES["안전한 모양"],
])
def test_safe(pattern):
    assert judge(pattern).level == "안전"


def test_search_only_problem_disappears_with_match():
    assert judge(r"\s+$").level == "낮음" and judge(r"\s+$", search=False).level == "안전" and judge(r"^\s+$").level == "안전"


@pytest.mark.parametrize("pattern", [r"^(a+)+$", r"^(\w+\s?)*$", r"(x+x+)+y", r"^(?:a|b|ab)*$", r"^(?:(?:(?:a|[ab]))+?|(?:..){1,3})+$"])
def test_attack_really_slows_the_engine(pattern):
    risk = judge(pattern)
    for times in range(1, 40):
        text = eval(risk.attack.replace("* 30", f"* {times}"))
        began = time.perf_counter()
        assert not re.match(pattern, text)
        if time.perf_counter() - began > 0.02:
            assert len(text) < 60
            return
    pytest.fail("느려지지 않음")


@pytest.mark.parametrize("pattern,fixed,same", [
    (r"^(\w+\s?)*$", r"^(?:\w+(?:\s\w+)*\s?)?$", ["", "a", "a b", "a b ", " a", "a  b"]), (r"^(a+)+$", r"^a+$", ["", "a", "aa", "b"]), (r"^(a*)+$", r"^a*$", ["", "aa", "b"]),
    (r"^(\w+\s*)+$", r"^(?:\w+(?:\s+\w+)*\s*)$", ["", "a", "a  b", "a b  ", " a"]),
])
def test_fixes_mean_the_same(pattern, fixed, same):
    assert judge(pattern).fixes == [fixed]
    assert all(bool(re.match(pattern, text)) == bool(re.match(fixed, text)) for text in same)


def test_reading():
    assert read_pattern(r"/^(?<n>a\/b)\k<n>$/i") == (r"^(?P<n>a/b)(?P=n)$", re.I, ["자바스크립트 정규식으로 읽었습니다."])
    assert read_pattern(r'r"\d+"')[0] == r"\d+" and read_pattern("a'b")[0] == "a'b"


def test_broken_and_big_ones_end_quickly():
    for text in ("(", "[", "a" * 2000, "(?P<a>", "a{99999999999999}", "*"):
        with pytest.raises(re.error):
            judge(text)
    began = time.perf_counter()
    for text in ("(a{1,50}){1,50}$", "(a|" * 150 + "a" + ")*" * 150 + "$", "(" * 200 + "a" + ")*" * 200, "(?:.*a|.*b)*" * 60 + "$", ".*" * 390 + "$", "(?=(?=(?=a*)*)*)*" * 25, "[^a]*" * 150 + "$", "(?:a{0,50}b{0,50})*c",
                 "".join(f"[{chr(0x4E00 + i)}-{chr(0x4E10 + i)}]" for i in range(0, 190))):
        try:
            judge(text)
        except re.error as exc:
            assert "너무" in str(exc)
    assert time.perf_counter() - began < 20


def test_code_check_uses_it():
    result = check_code('import re\nA = re.compile(r"^(a+)+$")\nB = re.compile(r"^a+$")\nif re.fullmatch(r"(\\w+)*", text):\n    pass\nre.search(r"\\s+$", text)\n', "a.py")
    assert [(i.line, i.key) for i in result.issues] == [(2, "redos"), (4, "redos")]
    assert result.issues[0].good == 're.compile(r"^a+$")'


def test_page(client):  # noqa: F811
    page = send(client, "/tools/regex", sample=SAMPLES["겹친 반복"]).text
    assert "짧은 글로 멈추게 할 수 있음" in page and "(?:\\s\\w+)*" in page
    assert "읽지 못했습니다" in send(client, "/tools/regex", text="(").text and "넣어 주세요" in send(client, "/tools/regex").text
    assert "느려지는 모양을 찾지 못했습니다" in send(client, "/tools/regex", text="/^a+$/").text
    assert "/tools/regex" in client.get("/tools").text and "/tools/regex" in client.get("/tools/any").text


def test_our_own_patterns_do_not_explode():
    """이 사이트의 정규식을 이 사이트의 도구로 본다."""
    slow = []
    for path in Path(lab.__file__).parent.glob("[a-z]*.py"):
        for name, value in list(vars(importlib.import_module(f"lab.{path.stem}")).items()):  # 도는 동안 경고 기록이 생길 수 있어 베껴 둔다
            if isinstance(value, re.Pattern):
                raw = isinstance(value.pattern, bytes)
                risk = judge(value.pattern.decode("latin1") if raw else value.pattern, value.flags if raw else value.flags & ~re.U, search=False)
                if risk.level == "높음" and LOOKS not in risk.notes:
                    slow.append(f"{path.name} {name}: {risk.attack}")
    assert not slow


def test_patterns_written_inside_our_functions():
    slow = []
    for path in Path(lab.__file__).parent.glob("[a-z]*.py"):
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(call, ast.Call) and ast.unparse(call.func) in {f"re.{n}" for n in ("match", "fullmatch", "search", "sub", "subn", "split", "findall", "finditer")}):
                continue
            if not (call.args and isinstance(call.args[0], ast.Constant)):
                continue
            pattern, full = call.args[0].value, call.func.attr == "fullmatch"
            risk = judge(pattern.decode("latin1") if isinstance(pattern, bytes) else pattern, search=False)
            if LOOKS not in risk.notes and (risk.level == "높음" or risk.level == "중간" and full):
                slow.append(f"{path.name}:{call.lineno} {risk.attack}")
    assert not slow


def test_our_own_tools_survive_slow_input():
    began = time.process_time()  # 다른 테스트와 함께 돌면 시계로는 느려 보인다
    check_code("a" + "<=a " * 400 + "~\n", "requirements.txt")
    check_code('x.innerHTML = "a' + " " * 280 + "!;\n" * 50, "a.js")
    check_code("x", "a" + "-CONSTRAINTS-a" * 5000 + "!")
    check_code("<FilesMatch a" * 5000 + "\nHeader set A b\n" + "\n" * 20_000 + "!", "a.conf")
    check_code('{"dependencies": {' + '\\"\\a' * 20_000, "package.json")
    read_request("GET /?a=" + "%0a" * 3000 + " HTTP/1.1\nHost: a.test")
    read_request("GET /a" + "_changea" * 5000 + " HTTP/1.1\nHost: a.test\nCookie: a=1")
    analyze_log("".join(f'1.2.3.4 - - [25/Dec/2026:10:00:{n:02} +0900] "GET /a{"dumpa" * 3500} HTTP/1.1" 200 5\n' for n in range(30)))
    assert time.process_time() - began < 8
