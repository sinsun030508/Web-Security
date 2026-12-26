import html
import re
from pathlib import Path

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.code_base import HELP
from lab.cvss_tool import read_vector, score
from lab.report_tool import KINDS, OTHER, SAMPLE, write


@pytest.mark.parametrize("kind", KINDS)
def test_every_kind_makes_a_report(kind):
    text, missing = write({**SAMPLE, "kind": kind})
    assert text.startswith(f"# {HELP[kind][0]}: /orders/1002\n") and score(read_vector(KINDS[kind][1])[0]) > 0
    assert "1. 시험용 계정으로 로그인합니다." in text and "3. 주소의" in text and len(missing) == 1


def test_secrets_are_hidden_and_marks_are_kept_whole():
    form = {**SAMPLE, "steps": "1. password=hunter2-abc 로 로그인\n2) 엶", "seen": "```\ntoken: abcdef123456", "where": "https://a.example/x?token=abcdef123456"}
    text, _missing = write(form)
    assert "hunter2" not in text and "abcdef123456" not in text
    assert "````\n```\n" in text and "2. 엶" in text


def test_page(client):  # noqa: F811
    assert client.get("/tools/report").status_code == 200
    page = send(client, "/tools/report", sample="1").text
    assert "다시 해 보는 순서" in page and "6.5점" in page
    page = send(client, "/tools/report", kind="xss", where="<script>x", vector="").text
    assert "<script>x" not in page and "더 적으면 좋은 것" in page
    assert "종류를 골라" in send(client, "/tools/report", kind="none").text
    assert "읽지 못했습니다" in send(client, "/tools/report", kind="xss", vector="hello").text
    saved = send(client, "/tools/report", kind="xss", format="md")
    assert saved.content_type.startswith("text/markdown") and "attachment" in saved.headers["Content-Disposition"]


def test_code_check_hands_over_a_problem(client):  # noqa: F811
    page = send(client, "/code", code='name = request.args["q"]\ndb.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n', lang="python").text
    form = page[page.index('action="/tools/report"'):].split("</form>")[0]
    given = {name: html.unescape(value) for name, value in re.findall(r'name="(\w+)" value="([^"]*)"', form) if name != "csrf_token"}
    assert given["kind"] == "sqli" and given["where"].endswith("2행") and "SELECT" in given["code"] and "?" in given["good"] and given["draft"] == "code"
    draft = send(client, "/tools/report", **given).text
    assert "옮겨 왔습니다" in draft and "만든 보고서" not in draft and '<option value="sqli" selected>' in draft
    given.pop("draft")
    text = send(client, "/tools/report", **given, format="md").text
    assert text.index("## 까닭") < text.index(given["code"].strip("\n")) < text.index("## 고치는 법") < text.index(given["good"].strip("\n"))
    assert "옮겨" not in send(client, "/tools/report", kind="none", draft="code").text


def test_handed_over_code_is_masked():
    text, _missing = write({**SAMPLE, "code": 'password = "pX93kd02ks"\n```'})
    assert "pX93kd02ks" not in text and "````" in text


@pytest.mark.parametrize("path", ["/logs/file", "/packets/auto"])
def test_attacks_are_handed_over(client, path):  # noqa: F811
    page = send(client, path, sample="1")
    page = (client.get(page.location) if page.location else page).text
    forms = [part.split("</form>")[0] for part in page.split('action="/tools/report"')[1:]]
    assert forms
    for form in forms:
        given = {name: html.unescape(value) for name, value in re.findall(r'name="(\w+)" value="([^"]*)"', form) if name != "csrf_token"}
        draft = send(client, "/tools/report", **given).text
        assert "취약한 것은 아닙니다" in draft and f'<option value="{given["kind"]}" selected>' in draft and given["where"] and given["seen"]


def test_titles_left_out_still_exist():
    code = "".join(path.read_text("utf-8") for path in Path("lab").glob("*.py") if path.name != "report_tool.py")
    assert all(f'"{title}"' in code for title in OTHER)
