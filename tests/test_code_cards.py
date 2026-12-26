"""한 줄 정리 화면과, 내부 주소를 열게 하는 요청 찾기."""

import json

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.case_study20 import CLOUD, SERVER, THIEF
from lab.cloud_log import look_cloud
from lab.code_base import HELP
from lab.code_cards import GROUPS, examples, find
from lab.log_check import analyze_log, inner_address


def test_every_problem_is_in_one_group_and_most_have_code():
    keys = [key for _title, keys in GROUPS for key in keys]
    assert sorted(keys) == sorted(HELP)
    assert not [key for key in keys if not examples(key) and key not in ("link", "publickey")]


def test_search(client):  # noqa: F811
    page = client.get("/code/cards").text
    assert all(page.count(f'id="{key}"') == 1 for key in HELP)
    assert [key for _t, cards in find("쿠폰") for key, *_ in cards] == ["race"]
    assert all([k for k, _c in good] == ["go"] for _t, cards in find("", "go") for *_, good in cards)
    assert "찾는 문제가 없습니다" in client.get("/code/cards?q=없는말없는말").text and "<script>x" not in client.get("/code/cards?q=<script>x").text
    assert 'href="/code/cards#sqli"' in send(client, "/code", sample="python").text


@pytest.mark.parametrize("value, ip", [
    ("http://127.0.0.1/", "127.0.0.1"), ("http://2130706433/", "127.0.0.1"), ("http://0x7f.1/", "127.0.0.1"), ("http://[::1]/", "::1"), ("http://[::ffff:169.254.169.254]/", "169.254.169.254"), ("http://localhost:8080/", "127.0.0.1"), ("HTTP://10.0.0.5/a", "10.0.0.5"),
    ("http://example.org/", ""), ("http://8.8.8.8/", ""), ("http://999999999999/", ""), ("http://[::1", ""), ("127.0.0.1", ""), ("http://", ""), ("http://203.0.113.9/", ""),
])
def test_inner_address(value, ip):
    assert inner_address(value) == ip


def test_inner_address_in_the_log():
    row = '203.0.113.9 - - [28/Mar/2027:13:41:20 +0900] "GET /p?{} HTTP/1.1" {} 9 "-" "a"\n'
    look = lambda text: [(f.title, f.severity) for f in analyze_log(text).findings if "내부 주소" in f.title]  # noqa: E731
    assert look(row.format("u=http%3A%2F%2F2130706433%2F", 200)) == [("서버에게 내부 주소를 열어 보게 함", "높음")]
    assert look(row.format("u=http://127.0.0.1/", 400)) == [("서버에게 내부 주소를 열게 하려다 막힘", "중간")]
    assert look(row.format("u=https%3A%2F%2Fa.example", 200)) == []


def test_server_key_used_elsewhere():
    titles = lambda text: [f.title for f in look_cloud(text).findings]  # noqa: E731
    assert "서버의 열쇠를 다른 곳에서 씀" in titles(CLOUD)
    assert "서버의 열쇠를 다른 곳에서 씀" not in titles(CLOUD.replace(THIEF, SERVER)) + titles(CLOUD.replace("/i-0a1b2c3d4e5f60718", "/mina")) + titles(CLOUD.replace(THIEF, "10.0.0.7"))
    assert json.loads(CLOUD)["Records"]
