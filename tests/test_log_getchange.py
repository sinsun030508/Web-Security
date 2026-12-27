"""지우는 주소를 GET으로 연 흔적."""

import pytest

from lab.log_check import analyze_log

SWEEP, IMAGE = "지우는 주소를 GET으로 잇달아 엶", "글을 열자마자 지우는 주소가 저절로 열림"
SITE = "https://cook.example"


def row(second, target, status=302, referer="-", ip="10.0.0.5", method="GET"):
    return f'{ip} - - [16/Jul/2028:03:{second // 60:02}:{second % 60:02} +0900] "{method} {target} HTTP/1.1" {status} 10 "{referer}" "LinkCheck/3.2"'


def titles(*rows):
    return {f.title: f for f in analyze_log("\n".join(rows)).findings if f.title in (SWEEP, IMAGE)}


def test_program_that_opens_every_link():
    item = titles(row(0, "/admin/recipes", 200), *[row(1 + n, f"/admin/recipes/{n}/delete") for n in range(12)])[SWEEP]
    assert item.actor == "10.0.0.5" and len(item.frames) == 12 and "알 수 없음" in item.why
    assert SWEEP in titles(*[row(n, f"/post.php?action=delete&id={n}") for n in range(12)])


def test_picture_in_a_comment():
    item = titles(row(5, "/recipes/88", 200), row(6, "/admin/recipes/57/delete", referer=SITE + "/recipes/88"))[IMAGE]
    assert item.where == "/recipes/88" and "1행" in item.why and item.frames == [2]


@pytest.mark.parametrize("rows", [
    [row(n, f"/admin/recipes/{n}/delete", 200) for n in range(12)],  # 확인 화면
    [row(n, f"/admin/recipes/{n}/delete", 403) for n in range(12)],
    [row(n, f"/admin/recipes/{n}/delete", method="POST") for n in range(12)],
    [r for n in range(12) for r in (row(n, f"/admin/recipes/{n}/delete"), row(n, "/login", 200))],  # 로그인하지 않음
    [row(n, f"/admin/recipes/{n}/delete") for n in range(4)],
    [row(5, "/recipes/88", 200), row(20, "/admin/recipes/57/delete", referer=SITE + "/recipes/88")],  # 사람이 누름
    [row(n, f"/recipes/{n}") for n in range(12)],
])
def test_ordinary_visits_are_quiet(rows):
    assert not titles(*rows)
