import re

import pytest
from test_pcap_auto import client  # noqa: F401

from lab.lessons import LABS
from lab.today import choose, pick


@pytest.mark.parametrize("size", [1, 2, 3, 16, 20, 61])
def test_no_repeat_until_a_full_round(size):
    assert sorted(pick("a", size, 1000 + d, 0) for d in range(size)) == list(range(size))
    assert sorted(pick("a", size, 1000, t) for t in range(size)) == list(range(size))
    assert size == 1 or all(pick("a", size, d, 0) != pick("a", size, d, 1) for d in range(size))


def test_same_day_same_set_and_solved_labs_are_skipped():
    first = choose(set(), 740000)
    assert first == choose(set(), 740000) and first != choose(set(), 740001)
    after = choose({first["lab"].key}, 740000)
    assert after["lab"].key != first["lab"].key and (after["line"], after["fix"], after["trick"]) == (first["line"], first["fix"], first["trick"])
    everything = choose({lab.key for lab in LABS}, 740000)
    assert everything["review"] and everything["lab"]


def test_every_link_opens(client):  # noqa: F811
    seen = set()
    for turn in range(100):
        page = client.get(f"/today?turn={turn}")
        assert page.status_code == 200
        seen |= set(re.findall(r'class="lab-cta" href="([^"]+)"', page.text))
    assert len(seen) > 100
    quiz = client.get("/tools/quiz").text
    for link in seen:
        path, _, spot = link.partition("#")
        assert f'id="{spot}"' in quiz if spot else client.get(path).status_code == 200, link


def test_turn_and_index(client):  # noqa: F811
    for turn in ("-5", "x", "9" * 30, "100"):
        assert client.get(f"/today?turn={turn}").status_code == 200
    assert client.get("/today").text != client.get("/today?turn=1").text and "/today" in client.get("/").text
