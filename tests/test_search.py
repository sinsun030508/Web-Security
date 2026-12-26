import re

import pytest
from test_pcap_auto import client  # noqa: F401

from lab import case_study, pcap_challenge, pcap_challenge2, search
from lab.pcap_auto import analyze

CASE_ANSWERS = [q[1][0] for c in case_study.CASES for q in c.questions]


@pytest.mark.parametrize("word,link", [
    ("메일", "/tools/mail"), ("와이어샤크", "/packets/filters"), ("jwt", "/tools/token"), ("링크 피싱", "/tools/url"),
    ("SQL", "/deep/sqli"), ("쿠폰", "/tools/case/18"), ("CSRF", "/glossary"), ("도커", "/code"),
])
def test_search_finds_more_than_labs(client, word, link):  # noqa: F811
    page = client.get("/", query_string={"q": word}).text
    others = page.partition('id="others"')[2].partition('id="tools"')[0]
    assert f'href="{link}"' in others


def test_search_without_result_or_word(client):  # noqa: F811
    assert 'id="others"' not in client.get("/").text
    page = client.get("/?q=없는말zzz").text
    assert 'id="others"' not in page and "다른 말로" in page
    assert "<script>x" not in client.get("/?q=<script>x").text


def test_every_screen_is_listed_and_opens(client):  # noqa: F811
    rules = {r.endpoint: str(r) for r in client.application.url_map.iter_rules() if "GET" in r.methods}
    names = [end for _name, end, _what, _more in search.TOOLS]
    assert len(names) == len(set(names))
    missing = {end for end, rule in rules.items() if re.fullmatch(r"/tools/[a-z]+|/logs/[a-z]+|/code/[a-z]+", rule)} - set(names) - {"case_study"}
    assert not missing
    for end in names:
        assert client.get(rules[end].replace("<int:number>", "1"), follow_redirects=True).status_code == 200


def test_search_does_not_match_case_answers(client):  # noqa: F811
    with client.application.test_request_context():
        for answer in CASE_ANSWERS:
            if re.fullmatch(r"[\d.]{7,}|/[\w/.-]{8,}", answer):
                assert not any(title == "사고 조사 연습" for title, _rows in search.find(answer)), answer


def test_second_challenge_answers_are_in_the_capture():
    messages = analyze(pcap_challenge2.capture()).messages
    answers = [q[1][0] for q in pcap_challenge2.QUESTIONS]
    assert {m.client for m in messages if m.method == "POST"} == {answers[0]}
    reset = next(m for m in messages if "forgot" in m.path)
    assert dict(reset.headers)["x-forwarded-host"] == answers[1]
    ask = next(m for m in messages if m.path == "/graphql")
    assert ask.body.count(b"checkCoupon") == int(answers[2])
    alias = re.search(rb'"(c\d+)": \{"valid": true', ask.reply_body)[1]
    assert re.search(alias + rb': checkCoupon\(code: \\"([\w-]+)', ask.body)[1].decode() == answers[3]
    redeem = [m for m in messages if m.path == "/coupon/redeem"]
    assert sum(m.status == 200 for m in redeem) == int(answers[4]) and redeem[-1].ts - redeem[0].ts < 1
    kept = [m for m in messages if m.path == answers[5]]
    assert [dict(m.reply_headers)[answers[6].lower()] for m in kept] == ["MISS", "HIT"]
    assert int(dict(next(m for m in messages if m.path == "/preview").query)["url"].split("/")[2].split(":")[0]) == 127 << 24 | 1


def test_second_capture_shows_every_new_rule():
    report = analyze(pcap_challenge2.capture())
    titles = {f.title for f in report.findings}
    assert {"재설정 링크의 주소를 바꾸려는 요청", "요청 하나에 여러 번의 시도를 담음(GraphQL)", "같은 순간에 같은 기능을 여러 번 부름",
            "파일처럼 꾸민 주소로 회원의 화면을 엶", "서버에게 내부 주소를 열게 하는 요청(SSRF) 의심"} <= titles
    assert "practice-member-session" not in str([(f.title, f.evidence) for f in report.findings])


def test_second_challenge_page(client):  # noqa: F811
    page = client.get("/packets/challenge/2", query_string={"a0": "203.0.113.9"}).text
    assert "맞았습니다" in page and "SPRING-0417" not in page
    assert "SPRING-0417" in client.get("/packets/challenge/2?show=1").text
    assert client.get("/packets/challenge/4").status_code == 404
    assert client.get("/captures/sample-shop.pcap").data == pcap_challenge2.capture()
    assert len(pcap_challenge.QUESTIONS) == 10
