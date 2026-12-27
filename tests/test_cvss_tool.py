import pytest
from test_pcap_auto import client  # noqa: F401

from lab.cvss_tool import EXAMPLES, explain, level, read_vector, score, vector_of


def points(text):
    return score(read_vector(text)[0])


@pytest.mark.parametrize("vector, expected", [  # 공개된 취약점과 명세의 예에 나오는 점수
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4), ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1), ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0.0), ("av:n/ac:l/pr:n/ui:n/s:u/c:n/i:n/a:h", 7.5),
])
def test_scores(vector, expected):
    assert points(vector) == expected
    assert vector_of(read_vector(vector)[0]).lower().endswith(vector.lower().removeprefix("cvss:3.1/"))


def test_reading():
    full = EXAMPLES[0][1]
    assert "기본 점수" in read_vector(full + "/E:F/RL:O")[1] and not read_vector(f"({full})")[1]
    for bad, word in (("CVSS:4.0/AV:N/AC:L", "4.0"), ("AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0"), (full[:-4], "빠진"), (full + "/AV:L", "두 번"), ("hello", "읽지 못")):
        with pytest.raises(ValueError, match=word):
            read_vector(bad)


def test_levels_and_steps():
    assert [level(n)[0] for n in (10, 9, 8.9, 7, 6.9, 4, 3.9, .1, 0)] == ["매우 높음", "매우 높음", "높음", "높음", "중간", "중간", "낮음", "낮음", "없음"]
    rows = {r.key: r for r in explain(read_vector(EXAMPLES[1][1])[0])}
    assert rows["PR"].lower == 6.5 and rows["PR"].easier == "보통 회원" and rows["I"].lower is None


def test_page(client):  # noqa: F811
    first = client.get("/tools/cvss").text
    assert "Log4Shell" in first and "한 칸 막으면" not in first
    page = client.get("/tools/cvss", query_string={"vector": EXAMPLES[0][1]}).text
    assert "10.0점" in page and "매우 높음" in page
    picked = client.get("/tools/cvss?AV:N").text + client.get("/tools/cvss?AV=N&AC=L&PR=N&UI=N&S=U&C=H&I=H&A=H").text
    assert "9.8점" in picked and "모두 골라" in client.get("/tools/cvss?AV=N").text
    assert "<script>" not in client.get("/tools/cvss?vector=<script>alert(1)</script>").text
    assert "/tools/cvss" in client.get("/").text and "/tools/cvss" in client.get("/tools").text
