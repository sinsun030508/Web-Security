import re

from test_pcap_auto import client  # noqa: F401

from lab import learn_path
from lab.learn_path import STEPS, build
from lab.lessons import LABS


def test_every_lab_appears_once():
    steps, after = build(set())
    keys = [lab.key for _t, _w, labs, _m, _n in steps for lab in labs]
    assert sorted(keys) == sorted(lab.key for lab in LABS)
    assert after.key == STEPS[0][2][0]


def test_new_lab_is_not_lost(monkeypatch):
    monkeypatch.setattr(learn_path, "STEPS", [("첫 단계", "", ["login"], []), STEPS[-1]])
    steps, _after = build({"login"})
    assert steps[0][4] == 1 and steps[1][0] == "그 밖의 실습" and len(steps[1][2]) == len(LABS) - 1


def test_next_and_finished():
    first, second = STEPS[0][2][:2]
    assert build({first})[1].key == second
    assert build({lab.key for lab in LABS})[1] is None


def test_page_links_work(client):  # noqa: F811
    page = client.get("/path").text
    assert "시작하기" in page and f"{len(LABS)}개 중 0개 해결" in page and 'href="/path"' in client.get("/").text
    for link in set(re.findall(r'href="(/[^"#]*)"', page)):
        assert client.get(link).status_code == 200, link
    client.post("/vulnerable/login", data={"username": "admin' --", "password": "x"})
    page = client.get("/path").text
    assert "1개 해결" in page and "이어서 하기" in page
