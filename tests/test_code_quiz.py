import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.code_quiz import PUZZLES, answers

ANSWERS = [6, 9, 6, 8, 3, 8, 5, 5, 6, 5, 4, 9, 11, 11, 9, 6, 15, 24, 19, 24, 26, 10, 10, 10, 13, 15, 18, 17, 17, 14, 7, 15, 14, 9, 20, 11, 32, 13, 13, 17, 14, 33, 15, 13, 15, 10, 10, 14, 6, 10, 20, 13, 18, 31, 15, 23, 27, 23, 25, 20, 21, 22, 27, 24, 34, 34, 29, 33, 32, 22, 21, 18, 23, 22, 28, 27, 16, 19, 26, 27, 34, 28, 30, 30, 31, 29, 30, 29, 19, 32, 19, 10, 28, 23, 23, 9, 21, 15, 17, 25, 11, 4, 29, 13, 22, 9, 20, 16, 12, 13, 23, 20, 10, 21, 15, 19, 14, 19, 22, 41, 34, 28, 27, 27, 29, 27, 19, 12, 16, 26, 25, 26, 18, 22, 26, 20, 21, 35, 13, 26, 27, 25, 10]


@pytest.mark.parametrize("number", range(1, len(PUZZLES) + 1))
def test_one_answer_each(client, number):  # noqa: F811
    """문제마다 답이 하나이고, 헷갈리게 넣은 안전한 줄은 답이 아니다."""
    assert [i.line for i in answers(PUZZLES[number - 1])] == [ANSWERS[number - 1]]
    path = f"/code/quiz/{number}"
    fresh = client.get(path).text
    assert "해설" not in fresh and 'class="mark"' not in fresh
    assert "맞았습니다" in send(client, path, line=ANSWERS[number - 1]).text
    wrong = send(client, path, line=1).text
    assert "1행은 괜찮습니다" in wrong and "해설" in wrong


def test_edges(client):  # noqa: F811
    assert client.get("/code/quiz/0").status_code == client.get("/code/quiz/999").status_code == 404
    assert "고르지 않았습니다" in send(client, "/code/quiz/1").text
    assert '"/code/quiz"' in client.get("/code").text
