import pytest
from test_pcap_auto import client  # noqa: F401

from lab.trick_quiz import QUESTIONS, judge, mark


@pytest.mark.parametrize("kind,shown,data,risky,_lesson", QUESTIONS)
def test_answers_agree_with_the_tools(kind, shown, data, risky, _lesson):
    assert bool(judge(kind, shown, data)) is risky


def answers(flip=False):
    return {f"q{i}": "risky" if q[3] is not flip else "ok" for i, q in enumerate(QUESTIONS)}


def test_marking():
    assert mark(answers())["score"] == len(QUESTIONS) and mark(answers(True))["score"] == 0
    empty = mark({"q0": "<b>", "q99": "ok"})
    assert empty["tried"] == empty["score"] == 0 and not any(i["found"] for i in empty["items"])
    assert 0.3 < sum(q[3] for q in QUESTIONS) / len(QUESTIONS) < 0.7


def test_page(client):  # noqa: F811
    page = client.get("/tools/quiz").text
    assert "account-check.example" in page and "러시아 글자" not in page and "quiz-ok" not in page
    page = client.get("/tools/quiz", query_string=answers()).text
    assert "22개</strong> 맞혔습니다" in page and "러시아 글자" in page and "quiz-no" not in page
    assert "/tools/quiz" in client.get("/").text and "/tools/quiz" in client.get("/tools").text
