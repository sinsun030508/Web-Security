import re

import pytest
from test_pcap_auto import client  # noqa: F401

from lab.any_tool import TOOLS
from lab.respond import CASES, KEYS, NOW, TODAY, WEEK


def test_data_is_consistent():
    same = {}
    for _key, _name, steps in CASES:
        assert len({s.key for s in steps}) == len(steps) and any(s.when == NOW for s in steps)
        for s in steps:
            assert s.when in (NOW, TODAY, WEEK) and s.what.endswith(".") and s.how.endswith(".") and (not s.tool or s.tool in {t[0] for t in TOOLS})
            assert same.setdefault(s.key, s) == s  # 같은 키는 어디서나 같은 일이다


@pytest.mark.parametrize("key", KEYS)
def test_each_case_and_link_opens(client, key):  # noqa: F811
    page = client.get(f"/tools/respond?c={key}").text
    assert "지금 바로" in page and 'aria-current="page"' in page
    assert all(client.get(path).status_code == 200 for path in set(re.findall(r'href="(/[^"#]*)"', page.split('id="list"')[1])))


def test_marks_and_text(client):  # noqa: F811
    first = client.get("/tools/respond").text
    assert "표시 담기" not in first and "118" in first and "1394" in first
    page = client.get("/tools/respond?c=phish&ok=samepw&ok=mfa&ok=cut&ok=<b>").text
    assert "<strong>2가지</strong>를 했습니다" in page and "<b>" not in page
    got = client.get("/tools/respond?c=privacy&ok=clock&format=txt")
    assert "attachment" in got.headers["Content-Disposition"] and "[v] 알게 된 시각" in got.text and "24시간" in got.text and "72시간" in got.text and "`" not in got.text
    assert client.get("/tools/respond?c=nope&format=txt").text.startswith("<!") and all("/tools/respond" in client.get(p).text for p in ("/", "/tools"))
