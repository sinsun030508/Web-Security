"""백업과 복구 살펴보기."""

import json
import re
from datetime import datetime

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import backup_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.backup_tool import SAMPLES, is_backup, look_backup, read_row
from lab.code_check import check_code
from lab.regex_check import LOOKS, judge

TODAY = datetime(2028, 3, 27, 9)
EMPTY, DROP, GROW, GAP, STOP, SHORT, LOCK = "비어 있는 백업", "백업이 갑자기 작아짐", "백업이 갑자기 커짐", "빠진 백업이 있음", "백업이 멈춤", "오래된 백업이 없음", "백업까지 잠김"
PASS, WEB, PIPE, MUTE, MIRROR, HERE, PLAIN, CRON, SAME = "비밀번호를 명령에 적음", "웹에서 받을 수 있는 폴더에 둠", "덤프가 실패해도 성공한 것으로 남음", "오류를 버림", "지워진 것까지 따라 지움", "백업이 같은 컴퓨터에만 있음", "암호화하지 않고 밖으로 보냄", "크론이 명령을 중간에서 끊음", "늘 같은 이름에 덮어씀"


def titles(text):
    return {f.title for f in look_backup(text, TODAY).findings}


def listing(rows):
    return "".join(f"-rw------- 1 root root {size} 2028-03-{d:02} 03:00 shop-2028-03-{d:02}.sql.gz\n" for d, size in rows)


@pytest.mark.parametrize("row, at, size, name", [
    ("-rw-r--r-- 1 root root 300000 Mar  1  2028 a.sql", "2028-03-01 00:00", 300000, "a.sql"), ("-rw-r--r-- 1 root root 5 Dec 26 09:06 a.sql", "2027-12-26 09:06", 5, "a.sql"),
    ("-rw-r--r--. 1 root root 293K 2028-03-01 03:00 a b.sql", "2028-03-01 03:00", 293 * 1024, "a b.sql"), ("-rw-r--r-- 1 root root 7 2028-03-01 03:00:00.000000000 +0000 a.sql", "2028-03-01 03:00", 7, "a.sql"),
    ("-rw-r--r-- 1 root root 5  3월  1 09:06 a.sql", "2028-03-01 09:06", 5, "a.sql"), ("2013-09-02 21:37:53    2863288 foo.zip", "2013-09-02 21:37", 2863288, "foo.zip"),
    ("2013-09-02 21:37:53    2.7 MiB foo.zip", "2013-09-02 21:37", int(2.7 * 1024 ** 2), "foo.zip"), ("d664028a  2028-03-01 03:00:00  shop                    /tmp/bk/src", "2028-03-01 03:00", -1, "restic shop"),
    ("d664028a  2028-03-01 03:00:00  shop        daily       /srv/a  1.500 GiB", "2028-03-01 03:00", int(1.5 * 1024 ** 3), "restic shop"),
    ("Monday                               Mon, 2016-02-15 19:15:11", "2016-02-15 19:15", -1, "borg Monday"), ("2028-03-01  오후 03:00       1,024 a.bak", "2028-03-01 15:00", 1024, "a.bak"),
    ("2028-03-01  12:05 AM       1,024 a.bak", "2028-03-01 00:05", 1024, "a.bak"),
])
def test_rows(row, at, size, name):
    copy = read_row(row, 1, TODAY)
    assert (f"{copy.at:%Y-%m-%d %H:%M}", copy.size, copy.name) == (at, size, name)


@pytest.mark.parametrize("row", ["total 12", "drwxr-xr-x 2 root root 4096 Mar  1  2028 a", "2028-13-41 03:00:00  5 a.sql", "-rw-r--r-- 1 root root 5 Foo  1  2028 a.sql", "", "4 snapshots"])
def test_other_rows(row):
    assert read_row(row, 1, TODAY) is None


@pytest.mark.parametrize("rows, expected", [
    ([(d, 9_000_000 + d) for d in range(1, 28)], set()), ([(d, 9_000_000 + d if d < 20 else 20) for d in range(1, 28)], {EMPTY}), ([(d, 9_000_000 + d if d != 20 else 3_000_000) for d in range(1, 28)], {DROP}),
    ([(d, 9_000_000 + d if d < 26 else 40_000_000) for d in range(1, 28)], {GROW}), ([(d, 9_000_000 + d) for d in range(1, 28) if d not in (10, 11)], {GAP}), ([(d, 9_000_000 + d) for d in range(1, 21)], {STOP}),
    ([(d, 9_000_000 + d) for d in range(20, 28)], {SHORT}), ([(d, 9_000_000 + d) for d in (5, 12, 19, 26)], set()),
])
def test_listing(rows, expected):
    assert titles(listing(rows)) == expected


def test_locked_and_restic_json():
    assert LOCK in titles(listing([(1, 9), (2, 9)]).replace(".gz\n", ".gz.locked\n"))
    rows = [{"time": f"2028-03-{d:02}T03:00:00.1Z", "hostname": "shop", "paths": ["/srv"], "short_id": "d664028a", "summary": {"total_bytes_processed": 5000 + d if d != 15 else 2000}} for d in range(1, 28)]
    assert titles(json.dumps(rows)) == {DROP} and is_backup(json.dumps(rows))


@pytest.mark.parametrize("text, there, missing", [
    ("mysqldump -u root -pBread7Oven shop > /srv/a-$(date +%F).sql", {PASS, HERE}, {PIPE, WEB, SAME}), ('mysqldump -u root -p"$PW" shop > /srv/a.sql', {HERE, SAME}, {PASS}),
    ("mysqldump --defaults-extra-file=/etc/a shop | gzip > /var/www/html/a.gz", {PIPE, WEB}, {PASS}), ("set -euo pipefail\npg_dump shop | gzip > /srv/a.gz", {HERE}, {PIPE}),
    ("export PGPASSWORD=Bread7Oven\npg_dump shop > /srv/a.sql 2>/dev/null", {PASS, MUTE}, set()), ("export PGPASSWORD=$(cat /run/pw)\npg_dump shop > /srv/a.sql", {HERE}, {PASS, MUTE}),
    ("tar czf /srv/a.tgz /srv/up\naws s3 cp /srv/a.tgz s3://bk/", {PLAIN}, {HERE, MIRROR}), ("tar czf /srv/a.tgz /srv/up\nage -r age1x -o a.age /srv/a.tgz\nscp a.age bk@b.example:", set(), {HERE, PLAIN}),
    ("restic -r s3:s3.amazonaws.com/bk backup /srv\nrestic check", set(), {HERE, PLAIN, PASS}), ("restic -r /mnt/usb/r backup /srv", {HERE}, {PLAIN}), ("tar cf a.tar b\nrsync -a --delete /srv/ bk@b.example:/srv/", {MIRROR}, {HERE}),
    ("0 3 * * * pg_dump shop > /srv/a-$(date +%F).sql", {CRON}, set()), ("0 3 * * * pg_dump shop > /srv/a-$(date +\\%F).sql", {HERE}, {CRON, SAME}), ("pg_dump \\\n  shop | \\\n  gzip > /srv/a.gz", {PIPE}, set()),
    ("D=/var/www/html\npg_dump shop > $D/a.sql", {WEB}, set()), ("mysqldump -pBread7Oven a | ssh bk@b.example 'cat > a.sql'", {PASS, PIPE, PLAIN}, {HERE}),
])
def test_script(text, there, missing):
    found = titles(text)
    assert there <= found and not missing & found


def test_comments_and_secrets():
    looked = look_backup("# mysqldump -pOldPass99 shop\nmysqldump -u root -pBread7Oven shop > /srv/a.sql\npg_dump postgres://app:Warm8Loaf@db/app > /srv/b.sql")
    assert "Bread7Oven" not in repr(looked) and "Warm8Loaf" not in repr(looked) and "OldPass99" not in repr(looked)
    looked = look_backup("restic backup /srv")
    assert HERE not in {f.title for f in looked.findings} and any("어디에 두는지" in n for n in looked.notes)


@pytest.mark.parametrize("text", ["", "안녕하세요", "ls -l", "print(1)"])
def test_nothing(text):
    with pytest.raises(ValueError):
        look_backup(text)


def test_routes(client):  # noqa: F811
    for key, (_, sample) in SAMPLES.items():
        assert tool_for_text(sample) == "backup_tool" and tool_for_file("a.txt", sample.encode()) == "backup_tool"
        page = send(client, "/tools/backup", sample=key).get_data(as_text=True)
        assert "sev-높음" in page and "Bread7Oven" not in page
    assert tool_for_text("import os\nos.system('mysqldump shop')\n") == "code_checker"
    assert tool_for_text("-rw-r--r-- 1 root root 5 2028-03-01 03:00 app.py\n-rwxrwxrwx 1 root root 5 2028-03-01 03:00 b.py\n-rw-r--r-- 1 root root 5 2028-03-01 03:00 c.py") == "perm_tool"
    assert "찾지 못했습니다" in send(client, "/tools/backup", text="안녕").get_data(as_text=True)


def test_shell_argument_kept_in_a_name():
    def found(text):
        return [(i.key, i.line, i.severity) for i in check_code("#!/bin/bash\n" + text, lang="shell").issues]
    assert found('T="$1"\neval "ls $T"') == [("cmdi", 3, "중간")] and found('T=${1:-a}\neval "ls $T"') == [("cmdi", 3, "중간")]
    assert found('T="$1"\nls "$T"') == [] and found('T="$1"\ncase "$T" in a) ;; *) exit 1 ;; esac\neval "ls $T"') == []


def test_patterns_do_not_explode():
    rules = [p for v in vars(backup_tool).values() for p in (v if isinstance(v, list) else [v]) if isinstance(p, re.Pattern)]
    assert len(rules) > 20
    for rule in rules:
        risk = judge(rule.pattern, search=False)
        assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern


def test_large_input_is_fast():
    import time
    start = time.time()
    for text in ("-rw-r--r-- 1 a a 5 2028-03-01 03:00 a.sql\n" * 20_000, "mysqldump " * 90_000, "tar czf a b " * 80_000, "a=$a$a$a\n" * 1000 + "pg_dump x > $a", "restic " * 100_000, "pg_dump a > $b\n" * 20_000, "[{" * 100_000):
        try:
            look_backup(text)
        except ValueError:
            pass
        is_backup(text)
    assert time.time() - start < 15
