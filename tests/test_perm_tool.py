import os
import subprocess
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.perm_tool import SAMPLES, look_perm, octal


def titles(text):
    return [i.title for i in look_perm(text).issues]


@pytest.mark.parametrize("mode, number", [("rwxr-xr-x", "755"), ("rw-------", "600"), ("rwsr-xr-x", "4755"), ("rwxrwxrwt", "1777"), ("rwxr-sr-x", "2755"), ("rwSr--r--", "4644"), ("---------", "000")])
def test_octal(mode, number):
    assert octal(mode) == number


@pytest.mark.parametrize("line", [
    "-rw-r--r-- 1 root root 5120 Dec 27 18:30 /srv/shop/app.py", "drwxrwxrwt 12 root root 4096 Dec 28 09:00 /tmp", "lrwxrwxrwx 1 root root 7 Dec 1 2025 /bin -> usr/bin", "crw-rw-rw- 1 root root 1, 3 Dec 28 09:00 /dev/null",
    "srw-rw-rw- 1 root root 0 Dec 28 09:00 /run/a.sock", "-rw-r----- 1 root shadow 1200 Dec 1 2025 /etc/shadow", "-rw-r--r-- 1 kim kim 100 Dec 1 2025 /home/kim/.ssh/id_ed25519.pub",
    "-rw-r--r-- 1 root root 100 Dec 1 2025 /srv/.env.example", "-rw-r--r-- 1 root root 100 Dec 1 2025 /etc/ssl/certs/fullchain.pem", "-rwsr-xr-x. 1 root root 72072 2025-05-30 10:00 /usr/bin/passwd",
    "%sudo ALL=(ALL:ALL) ALL", "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop", "root ALL=(ALL) NOPASSWD: ALL", "Defaults env_reset", "sync:x:4:65534:sync:/bin:/bin/sync", "postgres:x:113:118::/var/lib/postgresql:/bin/bash",
    "uid=33(www-data) gid=33(www-data) groups=33(www-data)", "uid=1000(kim) gid=1000(kim) groups=1000(kim),27(sudo)", "docker:x:999:",
])
def test_ordinary_lines(line):
    assert titles(line) == []


@pytest.mark.parametrize("line, severity, title", [
    ("-rw-rw-rw- 1 root root 1 Dec 1 2025 /srv/data.txt", "높음", "누구나 고칠 수 있는 파일"),
    ("-rw-rw-rw- 1 kim kim 1 Dec 1 2025 notes.txt", "중간", "누구나 고칠 수 있는 파일"),
    ("-rw-r--r-- 1 kim kim 1 Dec 1 2025 /home/kim/.ssh/id_rsa", "높음", "누구나 읽을 수 있는 열쇠"),
    ("-rw-r--r-- 1 root root 1 12월 25 10:00 /srv/.env.production", "중간", "누구나 읽을 수 있는 비밀 값"),
    ("-rwsr-xr-x 1 root root 1 Dec 1 2025 /usr/bin/python3.12", "높음", "무엇이든 할 수 있는 프로그램에 SUID"),
    ("-rwsr-xr-x 1 root root 1 Dec 1 2025 /usr/local/bin/helper", "중간", "모르는 SUID 프로그램"),
    ("/home/kim/a", "높음", "낯선 자리의 SUID 프로그램"),
    ("kim ALL=(ALL) NOPASSWD:ALL", "중간", "비밀번호 없이 관리자가 됨"),
    ("    (root) NOPASSWD: /usr/bin/less /var/log/syslog", "높음", "한 명령만 허용했지만 관리자와 같음"),
    ("kim ALL=(root) NOPASSWD: /home/kim/deploy.sh", "높음", "사용자가 바꿀 수 있는 파일을 관리자로 실행"),
    ("kim ALL=(root) /usr/bin/systemctl restart *", "중간", "값에 별표를 허용함"),
    ("Defaults env_keep += \"LD_PRELOAD\"", "높음", "사용자의 환경 변수를 관리자에게 넘김"),
    ("support:x:0:0::/home/support:/bin/bash", "높음", "이름만 다른 관리자 계정"),
    ("kim::1001:1001::/home/kim:/bin/bash", "높음", "비밀번호가 없는 계정"),
    ("www-data:x:33:33::/var/www:/bin/bash", "중간", "프로그램이 쓰는 계정으로 로그인할 수 있음"),
    ("uid=33(www-data) gid=33(www-data) groups=33(www-data),999(docker)", "높음", "프로그램이 쓰는 계정이 관리자 그룹에 있음"),
    ("docker:x:999:kim", "중간", "관리자와 같은 그룹"),
])
def test_finds(line, severity, title):
    issue, = look_perm(line).issues
    assert (issue.severity, issue.title) == (severity, title)


@pytest.mark.skipif(os.name == "nt", reason="윈도우에는 리눅스식 파일 권한이 없다")
def test_the_fix_really_fixes(tmp_path):
    """보여 준 명령을 진짜 파일에 실행하고 다시 보면 문제가 없어야 한다."""
    for name, mode in (("run it's.sh", 0o777), (".env", 0o644), ("id_rsa", 0o664), ("-x.sh", 0o757), ("open", 0o777)):
        path = tmp_path / name
        path.mkdir() if name == "open" else path.write_text("x", "utf-8")
        path.chmod(mode)

    def listed():
        return subprocess.run(["ls", "-la"], cwd=tmp_path, capture_output=True, text=True, encoding="utf-8", env={**os.environ, "LC_ALL": "C"}).stdout

    before = look_perm(listed()).issues
    assert len(before) == 5
    for issue in before:
        subprocess.run(["sh", "-c", issue.good.split("\n")[0]], cwd=tmp_path, check=True)
    assert look_perm(listed()).issues == []


def test_folders_and_secrets():
    looked = look_perm("/srv/shop:\ntotal 4\n-rw-rw-rw- 1 a a 1 Dec 1 2025 b c.txt\n\n/srv/shop/in:\n-rw-r--r-- 1 a a 1 Dec 1 2025 d\n")
    assert [f.path for f in looked.files] == ["/srv/shop/b c.txt", "/srv/shop/in/d"] and "chmod o-w '/srv/shop/b c.txt'" in looked.issues[0].good
    looked = look_perm("kim:$1$abc$SECRETHASH:19000:0:99999:7:::\nold:SECRETHASH:7:7::/:/bin/sh")
    assert "SECRETHASH" not in repr(looked) and "shadow" in looked.notes[0] and len(looked.issues) == 2
    assert look_perm("hello\n") is None


def test_page(client):  # noqa: F811
    page = send(client, "/tools/perm", sample="files").text
    assert "확인할 곳 3개" in page and "chmod o-w /srv/shop/backup.sh" in page and ">4755<" in send(client, "/tools/perm", sample="suid").text
    assert "찾지 못했습니다" in send(client, "/tools/perm", text="x").text and "/tools/perm" in client.get("/tools").text
    assert all(tool_for_text(text) == "perm_tool" for _n, text in SAMPLES.values())


def test_large_input_is_fast():
    began = time.perf_counter()
    for piece in ("-rwsrwxrwx 1 a a 1 Dec 1 2025 /tmp/a\n", "a:", "a ALL=(a) NOPASSWD: ", "a,", "/a", "uid=1(a) ", "- ", "a ALL=(a) /bin/a, /tmp/b *\n", "drwxrwxrwx 1 a a 1 "):
        look_perm(piece * (300_000 // len(piece)))
    assert time.perf_counter() - began < 10
