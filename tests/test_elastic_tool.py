"""검색 서버 설정 살펴보기(/tools/elastic)."""

import pytest

from lab.app import create_app
from lab.elastic_tool import SAMPLES, is_elastic, look_elastic


def titles(text):
    return [f.title for f in look_elastic(text).findings]


def test_weak_sample_flags_the_open_server():
    found = titles(SAMPLES["weak"][1])
    assert "보안 기능이 꺼져 있음" in found
    assert "인증 없이 바깥 주소에 열림" in found
    assert "재색인이 아무 주소나 읽을 수 있음" in found
    assert "모든 웹 사이트에서 데이터 요청을 허용" in found


def test_good_sample_is_quiet():
    assert titles(SAMPLES["good"][1]) == []


def test_comments_are_not_settings():
    assert titles("# xpack.security.enabled: false\ncluster.name: x\n") == []


def test_quotes_and_inline_comments():
    text = 'xpack.security.enabled: false   # 나중에 켬\nnetwork.host: "0.0.0.0"\n'
    found = titles(text)
    assert "보안 기능이 꺼져 있음" in found and "인증 없이 바깥 주소에 열림" in found


def test_security_on_but_public_is_middle_risk():
    text = "xpack.security.enabled: true\nnetwork.host: 0.0.0.0\n"
    findings = look_elastic(text).findings
    assert [f.severity for f in findings] == ["중간"]


def test_not_elastic_is_refused():
    with pytest.raises(ValueError):
        look_elastic("user_pref(\"a\", 1);\n")
    assert not is_elastic("hello: world\n")


def test_empty_is_refused():
    with pytest.raises(ValueError):
        look_elastic("   ")


def test_screen():
    app = create_app(progress_path=None)
    app.config["TESTING"] = True
    with app.test_client() as client:
        client.get("/tools/elastic")
        with client.session_transaction() as session:
            token = session["csrf_token"]
        page = client.post("/tools/elastic", data={"csrf_token": token, "sample": "weak"}).text
        assert "보안 기능이 꺼져 있음" in page
