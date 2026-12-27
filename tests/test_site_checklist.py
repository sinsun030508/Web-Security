import re

from test_pcap_auto import client  # noqa: F401

from lab.deep import TOPICS
from lab.site_checklist import FEATURES, KEYS, TOOL_NAMES

CHECKS = [c for _key, _name, checks in FEATURES for c in checks]


def test_data_is_consistent():
    assert len({c.key for c in CHECKS}) == len(CHECKS) and len(set(KEYS)) == len(KEYS)
    assert all(set(c.deep) <= set(TOPICS) and (not c.tool or c.tool in TOOL_NAMES) for c in CHECKS)
    assert all(c.what.endswith("?") and c.how.endswith(".") for c in CHECKS)
    assert all(any(c.must for c in checks) for _key, _name, checks in FEATURES)


def test_page_shows_only_chosen_features(client):  # noqa: F811
    first = client.get("/tools/checklist").text
    assert "점검표 만들기" in first and "확인할 것" not in first.split("<form")[1]
    page = client.get("/tools/checklist?f=login&f=nope&ok=hash&ok=owner&ok=https").text
    assert "<h3>로그인</h3>" in page and "<h3>모든 사이트</h3>" in page and "<h3>결제와 쿠폰</h3>" not in page
    assert "<strong>2가지</strong>를 확인했습니다" in page  # 고르지 않은 묶음의 표시는 세지 않는다
    assert "<b>굵게</b>" not in client.get("/tools/checklist?f=board").text


def test_every_link_opens(client):  # noqa: F811
    page = client.get("/tools/checklist", query_string={"f": KEYS}).text
    links = set(re.findall(r'href="(/[^"#]*)"', page.split('id="list"')[1].split("</form>")[0]))
    assert len(links) > 40 and all(client.get(path).status_code == 200 for path in links)


def test_text(client):  # noqa: F811
    got = client.get("/tools/checklist?f=pay&ok=price&format=txt")
    assert "attachment" in got.headers["Content-Disposition"] and "[v] (먼저) 금액을" in got.text and "[ ] (먼저) 결제가" in got.text
    assert "확인함 1 /" in got.text and "`" not in got.text
    assert "/tools/checklist" in client.get("/").text and "/tools/checklist" in client.get("/tools").text
