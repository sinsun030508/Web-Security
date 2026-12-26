import re

import pytest
from test_pcap_auto import client  # noqa: F401

from lab import exam


def right_answers(app, number):
    with app.test_request_context():
        return {f"a{n}": min(exam.answer(kind, i)["right"]) for n, (kind, i) in enumerate(exam.paper(number))}


def test_papers_are_fixed_and_differ():
    assert exam.paper(7) == exam.paper(7) != exam.paper(8)
    for number in range(1, 200):
        paper = exam.paper(number)
        assert len(set(paper)) == 20 and [sum(k == kind for k, _i in paper) for kind, *_rest in exam.SHARE] == [9, 6, 5]


def test_every_question_has_an_answer_among_the_choices(client):  # noqa: F811
    with client.application.test_request_context():
        for kind, _count, items in exam.SHARE:
            for i in range(len(items)):
                shown, told = exam.ask(kind, i), exam.answer(kind, i)
                assert told["right"] <= {value for value, _text in shown.get("options", shown.get("rows"))}
                assert told["why"] and told["topic"] and told["answer"]
                assert not {"right", "why", "answer"} & set(shown)
                for _title, link in told["links"]:
                    assert client.get(link).status_code in (200, 302)


@pytest.mark.parametrize("number", [1, 42, 999])
def test_marking(client, number):  # noqa: F811
    page = client.get(f"/exam/{number}").text
    assert "정답" not in page and "quiz-ok" not in page and 'class="mark"' not in page and "주제별" not in page
    given = right_answers(client.application, number)
    page = client.get(f"/exam/{number}", query_string={**given, "done": 1}).text
    assert "<strong>20개</strong>" in page and "quiz-no" not in page
    page = client.get(f"/exam/{number}?done=1&a0=zzz&a1=<script>").text
    assert "<strong>0개</strong>" in page and "<script>" not in page and "다시 볼 곳" in page
    assert len(re.findall("<fieldset", page)) == 20


def test_start(client):  # noqa: F811
    assert "시험지 받기" in client.get("/exam").text
    assert client.get("/exam?number=42").location == "/exam/42"
    for bad in ("0", "1000", "abc", "²"):
        assert "1부터 999까지" in client.get("/exam", query_string={"number": bad}).text
    assert client.get("/exam/0").status_code == client.get("/exam/1000").status_code == 404
