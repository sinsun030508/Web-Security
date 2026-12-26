import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.code_base import HELP
from lab.cvss_tool import read_vector, score
from lab.report_tool import KINDS, SAMPLE, write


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
