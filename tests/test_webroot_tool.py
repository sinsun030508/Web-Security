"""웹 서버 폴더 살펴보기."""

import io
import re
import time
from datetime import datetime

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import webroot_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.regex_check import LOOKS, judge
from lab.webroot_tool import listing, look_webroot, read_files, sample_list

TODAY = datetime(2028, 4, 5, 9)
UP, DOUBLE, MASK, DOT, NAME, PIC, SWITCH, TOOL = "올리는 폴더에 실행 파일이 있음", "그림이나 문서인 척하는 실행 파일", "실행 파일의 이름에 다른 확장자를 덧붙임", "이름을 숨긴 실행 파일", "널리 알려진 웹셸의 이름", "그림이나 꾸밈새 폴더에 실행 파일이 있음", "올리는 폴더에 서버의 설정 파일이 있음", "점검하고 남은 관리 도구"
GIT, ENV, COPY, DUMP, PACK, SOURCE, STORE = [title for _, title, *_ in webroot_tool.LEFT]
LONE, FAKED, MADE = "혼자 다른 때에 바뀐 코드", "고친 때를 다른 파일에 맞춰 놓음", "웹 서버가 만든 코드"


def titles(text):
    return {f.title for f in look_webroot(text, TODAY).findings}


# 진짜 find, ls, PowerShell 7.6이 낸 모양
@pytest.mark.parametrize("text, path, at, size", [
    ("2028-02-14 10:20|2028-03-31 02:44|1874|644|www-data|/var/www/html/inc/a.php", "/var/www/html/inc/a.php", "2028-02-14 10:20", 1874), ("/var/www/html/inc:\ntotal 8\n-rw-r--r-- 1 root root 5203 Feb 14 10:20 a b.php", "/var/www/html/inc/a b.php", "2028-02-14 10:20", 5203),
    ("/var/www/html:\n-rw-r--r-- 1 root root 1.5K Dec  1  2027 'a b.php'", "/var/www/html/a b.php", "2027-12-01 00:00", 1536), ("/var/www/html:\n-rw-r--r-- 1 root root 5 Dec 26 09:36 a.php", "/var/www/html/a.php", "2027-12-26 09:36", 5),
    ("  1315143      4 -rw-r--r--   1 root     root         1234 Dec 26 02:20 /var/www/html/a.php", "/var/www/html/a.php", "2027-12-26 02:20", 1234), ("./uploads/a.php", "/uploads/a.php", None, -1),
    ("2026-12-26 09:36|2026-12-26 09:36|2|000|IIS APPPOOL\\shop|C:\\inetpub\\wwwroot\\up loads\\a b.aspx", "/inetpub/wwwroot/up loads/a b.aspx", "2026-12-26 09:36", 2),
    ("    Directory: C:\\inetpub\\wwwroot\n\nMode                 LastWriteTime         Length Name\n----                 -------------         ------ ----\n-a----        12/26/2026   9:36 PM             22 a.aspx", "/inetpub/wwwroot/a.aspx", "2026-12-26 21:36", 22),
    ("    디렉터리: C:\\inetpub\\wwwroot\n\n-a----      2026-12-26   오후 9:36             22 a.aspx", "/inetpub/wwwroot/a.aspx", "2026-12-26 21:36", 22),
])
def test_shapes(text, path, at, size):
    file, = read_files(text, TODAY)
    assert (file.path, file.at and f"{file.at:%Y-%m-%d %H:%M}", file.size) == (path, at, size)


@pytest.mark.parametrize("path, expected", [
    ("uploads/a.jpg", set()), ("uploads/a.php", {UP}), ("wp-content/uploads/2028/03/x.phtml", {UP}), ("uploads/a.jpg.php", {DOUBLE}), ("a.php.jpg", {MASK}), ("a.php.", {MASK}), ("inc/.x.php", {DOT}), (".php-cs-fixer.php", set()), (".../a.php", {DOT}), (".well-known/acme-challenge/a.php", {DOT}),
    ("c99.php", {NAME}), ("wp-includes/Text/Diff/Engine/shell.php", set()), ("shell.php", {NAME}), ("images/a.php", {PIC}), ("wp-includes/fonts/a.php", set()), ("uploads/.htaccess", {SWITCH}), (".htaccess", set()), ("phpinfo.php", {TOOL}), ("adminer-4.8.1.php", {TOOL}),
    (".git/HEAD", {GIT}), (".git/objects/ab/cd", set()), (".gitignore", set()), (".env", {ENV}), (".env.production", {ENV}), (".env.example", set()), ("wp-config.php.bak", {COPY}), ("wp-config.php~", {COPY}), ("inc/.config.php.swp", {COPY}), ("wp-config.php", set()), ("wp-config-sample.php", set()),
    ("db.sql", {DUMP}), ("shop-2028.sql.gz", {DUMP}), ("install/schema.sql", set()), ("migrations/001_add.sql", set()), ("backup.zip", {PACK}), ("download/manual.zip", set()), ("board.php.old", {SOURCE}), (".DS_Store", {STORE}), ("vendor/a/tests/uploads/a.php", set()),
])
def test_names(path, expected):
    assert titles(f"/var/www/html/{path}\n") == expected


def rows(count=30, at="2028-02-14 10:20", owner="deploy"):
    return [(at, at, 900, 644, owner, f"/var/www/html/p{n}.php") for n in range(count)]


@pytest.mark.parametrize("extra, expected", [
    ([], set()), ([("2028-03-31 02:44", "2028-03-31 02:44", 5, 644, "deploy", "/var/www/html/inc/a.php")], {LONE}), ([("2028-02-14 10:20", "2028-03-31 02:44", 5, 644, "deploy", "/var/www/html/inc/a.php")], {FAKED}),
    ([("2028-02-14 10:20", "2028-02-14 10:20", 5, 644, "www-data", "/var/www/html/inc/a.php")], {MADE}), ([("2028-03-31 02:44", "2028-03-31 02:44", 5, 644, "deploy", f"/var/www/html/n{n}.php") for n in range(6)], set()),
    ([("2028-03-31 02:44", "2028-03-31 02:44", 5, 644, "www-data", "/var/www/html/uploads/a.jpg")], set()), ([("2028-03-31 02:44", "2028-03-31 02:44", 28, 644, "deploy", "/var/www/html/uploads/index.php")], {LONE}),
])
def test_times_and_owners(extra, expected):
    assert titles(listing(rows() + extra)) == expected


def test_everything_owned_by_the_web_server_is_not_strange():
    assert titles(listing(rows(owner="www-data"))) == set()


def test_frameworks_that_open_only_public():
    base = "/srv/app/artisan\n/srv/app/public/index.php\n/srv/app/app/Uploads/Service.php\n/srv/app/.env\n"
    assert titles(base) == set() and titles(base + "/srv/app/public/.env\n") == {ENV} and titles(base + "/srv/app/public/uploads/a.php\n") == {UP}


def test_routes(client):  # noqa: F811
    text = sample_list()
    assert tool_for_text(text) == "webroot_tool" and tool_for_file("files.txt", text.encode()) == "webroot_tool"
    assert tool_for_text("/srv/shop:\ntotal 8\n-rwxrwxrwx 1 a a 5 Dec 20 11:04 .env\n-rw-r--r-- 1 a a 5 Dec 20 11:04 a.sh\n") == "perm_tool"
    page = send(client, "/tools/webroot", sample="1").get_data(as_text=True)
    assert FAKED in page and "sev-높음" in page
    assert DOUBLE in send(client, "/tools/webroot", file=(io.BytesIO(text.encode("utf-16")), "files.txt")).get_data(as_text=True)
    assert "찾지 못했습니다" in send(client, "/tools/webroot", text="안녕").get_data(as_text=True)


@pytest.mark.parametrize("text", ["", "안녕하세요", "total 8"])
def test_nothing(text):
    with pytest.raises(ValueError):
        look_webroot(text)


def test_rules_do_not_explode():
    found = [r for v in vars(webroot_tool).values() for r in (v if isinstance(v, list) else [v])]
    for rule in [r[2] if isinstance(r, tuple) else r for r in found]:
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern


def test_large_input_is_fast():
    start = time.time()
    for text in (listing(rows(60_000)), "/var/www/html/uploads/a.jpg.php\n" * 100_000, "/a" * 900 + "\n" + ("/" + "a." * 900 + "\n") * 500, "/var/www/html/" + "." * 100_000):
        try:
            look_webroot(text)
        except ValueError:
            pass
    assert time.time() - start < 30
