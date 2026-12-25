import html
import re

from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.case_study import CLUES, CODE, HEADERS, MAIL, QUESTIONS
from lab.code_check import check_code
from lab.header_tool import look_headers
from lab.log_check import analyze_log
from lab.mail_check import read_mail
from lab.pcap_leak import site

ANSWER = [answers[0] for _q, answers, _h, _e in QUESTIONS]


def test_answers_agree_with_the_tools():
    mail = read_mail(MAIL.encode())
    assert site(re.search(r'href="https://([^/]+)', MAIL)[1]) == ANSWER[0] and mail.links[0][2] and ("DMARC", ANSWER[1]) in mail.checks
    found = {f.title: f for f in analyze_log(CLUES[1][2], "a").findings}
    shell, leak = found["올린 파일 폴더에서 스크립트가 실행됨"], found["숨겨야 할 파일이 열림"]
    assert shell.actor == leak.actor == ANSWER[2] and ANSWER[4] in shell.evidence[0] and ANSWER[5] in shell.evidence[1] and ANSWER[7] in leak.evidence[0]
    row = next(r for r in CLUES[1][2].split("\n") if ANSWER[2] in r and "POST /login" in r)
    assert ANSWER[3] in row and " 302 " in row
    assert [str(i.line) for i in check_code(CODE).issues] == [ANSWER[6]]
    issue, = look_headers(HEADERS).issues
    assert "HttpOnly" in issue.why and "httponly" not in HEADERS.lower()


def test_each_clue_opens_in_its_tool(client):  # noqa: F811
    page = client.get("/tools/case").text
    for _title, _about, text, tool in CLUES:
        assert tool_for_text(text) == tool
    forms = re.findall(r'<form method="post" action="([^"]+)">.*?name="text" value="([^"]*)"', page, re.S)
    assert len(forms) == len(CLUES)
    for path, text in forms:
        shown = send(client, path, text=html.unescape(text))
        assert shown.status_code == 200 and "sev-" in shown.text


def test_marking(client):  # noqa: F811
    page = client.get("/tools/case").text
    assert "사건의 흐름" not in page and "정답:" not in page
    page = client.get("/tools/case", query_string={f"a{i}": a for i, a in enumerate(ANSWER)}).text
    assert "9개</strong> 맞혔습니다" in page and "사건의 흐름" in page
    assert "정답: 203.0.113.77" in client.get("/tools/case?show=1").text and "아직 아닙니다" in client.get("/tools/case?a0=naver.com").text
    assert "/tools/case" in client.get("/").text and "/tools/case" in client.get("/tools").text
