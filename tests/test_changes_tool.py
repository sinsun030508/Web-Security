import os
import random
import shutil
import subprocess

import pytest
from test_broken_input import SECRET, broken
from test_pcap_auto import client, send  # noqa: F401

from lab.changes_tool import SAMPLES, look_changes
from lab.perm_tool import SAMPLES as PERM


def names(changes):
    return [(c.severity, c.title) for c in changes]


def test_startup():
    looked = look_changes(*SAMPLES["startup"][1:])
    assert names(looked.new) == [("높음", "자동 실행: Updater"), ("높음", "예약 작업: \\OneDrive Sync")] and looked.changed == []
    assert names(looked.gone) == [("중간", "서비스: WinDefend")] and looked.same == 5
    cron = look_changes("0 3 * * * /usr/local/bin/a.sh\n", "0 4 * * * /usr/local/bin/a.sh\n@reboot /tmp/x\n")
    assert cron.changed[0].before.startswith("0 3") and cron.changed[0].now.startswith("0 4") and len(cron.new) == 1


def test_ports():
    looked = look_changes(*SAMPLES["ports"][1:])
    assert names(looked.new) == [("중간", "4444/tcp (정해진 쓰임이 없음)")] and names(looked.changed) == [("높음", "6379/tcp (Redis)")]
    assert "이 컴퓨터만" in looked.changed[0].before and "모든 곳" in looked.changed[0].now and looked.gone == []
    row = "  TCP    0.0.0.0:445    0.0.0.0:0    LISTENING   {}\n"
    assert look_changes(row.format(4), row.format(912)).same == 1  # PID만 바뀐 것은 바뀐 것이 아니다


def test_perm():
    looked = look_changes(*SAMPLES["perm"][1:])
    assert names(looked.new) == [("높음", "계정 support")]
    assert names(looked.changed) == [("높음", "/srv/shop/backup.sh"), ("중간", "계정 www-data")] and looked.changed[0].before == "755 root:root"
    rule = "kim ALL=(ALL:ALL) ALL\n"
    looked = look_changes(rule, rule + "kim ALL=(ALL) NOPASSWD: ALL\n")
    assert names(looked.new) == [("중간", "규칙: kim ALL=(ALL) NOPASSWD: ALL")]
    secret = look_changes(f"kim:x:1:1::/:/bin/sh\nkim:$6${SECRET}:1:0:9:7:::", f"kim:{SECRET}:1:1::/:/bin/sh\nkim:$6$b{SECRET}:1:0:9:7:::")
    assert SECRET not in repr(secret) and secret.changed[0].severity == "높음"


@pytest.mark.parametrize("key", SAMPLES)
def test_same_list_has_no_changes(key):
    looked = look_changes(SAMPLES[key][2], SAMPLES[key][2])
    assert looked.new == looked.changed == looked.gone == [] and looked.same > 3


def test_hashes():
    looked = look_changes(*SAMPLES["hash"][1:])
    assert names(looked.new) == [("높음", "./uploads/thumb.php"), ("", "./uploads/dog.jpg")] and names(looked.changed) == [("중간", "./index.php")] and looked.same == 2


@pytest.mark.skipif(os.name == "nt" or not shutil.which("sha256sum"), reason="sha256sum이 없음")
def test_real_hash_list(tmp_path):
    (tmp_path / "a b.txt").write_text("1", "utf-8")
    command = ["sh", "-c", "find . -type f -exec sha256sum {} + | sort -k 2"]
    first = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, encoding="utf-8").stdout
    (tmp_path / "a b.txt").write_text("2", "utf-8")
    looked = look_changes(first, subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, encoding="utf-8").stdout)
    assert names(looked.changed) == [("", "./a b.txt")]


def test_long_lists_say_what_was_left_out():
    rows = "".join(f"-rw-r--r-- 1 a a 1 Dec 1 2025 /srv/{i}\n" for i in range(5001))
    assert "5,000줄" in look_changes(rows, rows).notes[0]


def test_wrong_input():
    for before, now, word in (("", "a", "모두"), ("hello", PERM["sudo"][1], "예전 목록이"), (SAMPLES["ports"][1], PERM["sudo"][1], "서로 다른")):
        with pytest.raises(ValueError, match=word):
            look_changes(before, now)


def test_page(client):  # noqa: F811
    page = send(client, "/tools/changes", sample="perm").text
    assert "새로 생긴 것 1개" in page and "예전: 755 root:root" in page and "/tools/changes" in client.get("/tools").text
    assert "모두 붙여 넣어" in send(client, "/tools/changes").text
    dice = random.Random(3)
    for _ in range(80):
        _name, before, now = dice.choice(list(SAMPLES.values()))
        page = send(client, "/tools/changes", before=broken(before, dice), now=broken(now, dice) + f"\nkim:{SECRET}:1:1::/:/bin/sh\n0 1 * * * curl -u a:{SECRET} http://a.example\n")
        assert page.status_code == 200 and "<script>" not in page.text and SECRET not in page.text


def test_two_versions_of_an_extension():
    from lab.changes_tool import EXTENSION, SAMPLES, look_changes
    looked = look_changes(*SAMPLES["extension"][1:])
    names = [c.title for c in looked.new]
    assert looked.kind == EXTENSION and looked.new[0].severity == "높음"
    assert {"권한 cookies", "권한 tabs", "사이트 <all_urls>", "코드에 적힌 주소 api.coupon-helper.example", "모든 사이트의 로그인 쿠키를 읽을 수 있음"} <= set(names)
    assert [c.title for c in looked.changed] == ["이름과 판"] and "조용히" in looked.notes[-1]
    same = look_changes(SAMPLES["extension"][1], SAMPLES["extension"][1])
    assert not same.new and not same.notes


def test_accounts_and_firewall():
    looked = look_changes(*SAMPLES["accounts"][1:])
    assert [c.issues[0][1] for c in [*looked.new, *looked.changed]] == ["관리자가 새로 생김", "2단계 인증이 꺼짐", "관리자로 바뀜"] and looked.same == 1
    assert "minsu" not in str(looked) and "help-desk" not in str(looked)
    again = look_changes("메일,권한,상태\nminsu@a.example,관리자,퇴사\nx@a.example,상담,사용 중", "메일,권한,상태\nminsu@a.example,관리자,사용 중\nx@a.example,상담,사용 중")
    assert "멈춘 계정이 다시 켜짐" in [i[1] for i in again.changed[0].issues]
    walls = look_changes(*SAMPLES["firewall"][1:])
    assert walls.new[0].title == "인터넷에서 닿는 곳: 9200/tcp Elasticsearch" and walls.new[0].severity == "높음" and not walls.gone
