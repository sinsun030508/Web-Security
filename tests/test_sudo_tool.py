"""sudo 설정 살펴보기."""

import re
import shutil
import subprocess
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import sudo_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.key_tool import letters
from lab.regex_check import LOOKS, judge
from lab.sudo_tool import GOOD, is_sudo, look_sudo, read_sudo, sample_sudo

SHELL, EDIT, PAGE, RUN, WRITE, READ, MANAGE = (kind[1] for kind in sudo_tool.KINDS)
APP, FREE, PEOPLE, STAR, FOLDER, MINUS, NOT_ROOT, ALL = "프로그램이 쓰는 계정에 모든 권한을 줌", "비밀번호 없이 관리자가 됨", "다른 사람이 고칠 수 있는 파일을 실행함", "별표가 빈칸까지 맞춤", "폴더 안의 모든 프로그램을 허용함", "빼는 규칙으로 막으려 함", "root만 빼고 모두 허용함", "서버의 모든 사람에게 허용함"
ENV, KEEP, SETENV, NO_ASK, LONG, GLOBAL, PATH, NO_PATH = "위험한 환경 변수를 넘겨줌", "환경 변수를 지우지 않음", "부르는 사람이 환경 변수를 정함", "비밀번호를 묻지 않게 꺼 둠", "한 번 넣은 비밀번호를 너무 오래 기억함", "한 창에서 넣은 비밀번호가 다른 창에도 통함", "명령을 찾는 폴더에 다른 사람의 폴더가 있음", "명령을 찾는 폴더를 정하지 않음"
SKIPPED, IGNORED, BROKEN, UNKNOWN, INCLUDE, AGAIN, QUIET, EDITED = "이름 때문에 읽히지 않는 파일", "권한 때문에 쓰이지 않는 파일", "sudo가 읽지 못하는 줄", "정의하지 않은 별칭", "다른 사람의 폴더에서 설정을 읽음", "뒤의 줄이 앞에서 뺀 것을 다시 허용함", "뒤의 줄이 비밀번호를 묻지 않게 바꿈", "sudoedit으로 관리자의 설정을 고침"
PASS = letters(16, 7)
SECURE = 'Defaults secure_path="/usr/bin:/bin"\n'


def titles(text):
    return {f.title: f.severity for f in look_sudo(text).findings}


@pytest.mark.parametrize("command, expected", [
    ("/usr/bin/systemctl restart shop", {}), ("/usr/local/sbin/a", {}), ('/usr/local/sbin/a ""', {}), ("sudoedit /etc/shop/a.conf", {}), ("ALL", {}), ("NOPASSWD: ALL", {FREE: "중간"}),
    ("/bin/bash", {SHELL: "중간"}), ("NOPASSWD: /usr/bin/python3.12", {SHELL: "높음"}), ("(www-data) NOPASSWD: /bin/bash", {SHELL: "낮음"}), ("/usr/bin/python3 /usr/local/lib/a.py", {}), ("/usr/bin/python3 /home/kim/a.py", {PEOPLE: "중간"}), ("/bin/su -", {SHELL: "중간"}), ("/usr/bin/env FOO=1 /usr/local/bin/a", {}),
    ("/usr/bin/vim.basic /etc/hosts", {EDIT: "중간"}), ("NOEXEC: /usr/bin/vim /etc/hosts", {}), ("NOEXEC: /usr/bin/vim", {EDIT: "중간"}), ("/usr/bin/less /var/log/a", {PAGE: "중간"}), ("NOEXEC: /usr/bin/less /var/log/a", {}), ("/usr/bin/journalctl --no-pager -u shop", {}), ("/usr/bin/journalctl -u shop", {PAGE: "중간"}),
    ("NOPASSWD: /usr/bin/find", {RUN: "높음"}), ("/usr/bin/tar czf /backup/a.tgz /srv/a", {}), ("/usr/bin/tee", {WRITE: "중간"}), ("/usr/bin/tee /etc/shop/a", {}), ("/bin/cat", {READ: "중간"}), ("/usr/bin/tail /var/log/a.log", {}), ("/usr/bin/systemctl", {MANAGE: "중간"}), ("/usr/bin/passwd", {MANAGE: "중간"}),
    ("/usr/bin/tail /var/log/*", {STAR: "중간"}), ("NOPASSWD: /bin/chown * /srv/a", {STAR: "높음"}), ("/usr/sbin/smartctl -x /dev/*", {STAR: "중간"}), ("/usr/bin/nova-rootwrap /etc/nova/rootwrap.conf *", {}), (r"/usr/bin/tail ^/var/log/[a-z]+\.log$", {}), (r"/usr/bin/tail ^/var/log/.*$", {STAR: "중간"}), (r"/usr/bin/a x\*", {}),
    ("/opt/tools/*", {FOLDER: "중간"}), ("/opt/tools/", {FOLDER: "중간"}), ("/home/kim/a.sh", {PEOPLE: "중간"}), ("NOPASSWD: /tmp/a.sh", {PEOPLE: "높음"}), (f"sha256:{'A' * 43}= /home/kim/a.sh", {}), ("sudoedit /etc/sudoers", {EDITED: "중간"}),
    ("ALL, !/bin/su", {MINUS: "중간"}), ("(ALL, !root) /usr/bin/id", {NOT_ROOT: "중간"}), ("SETENV: /usr/local/bin/a", {SETENV: "중간"}), ("NOPASSWD /usr/bin/a", {BROKEN: "중간"}), ("ls", {BROKEN: "중간"}), ("SHOP_RUN", {UNKNOWN: "낮음"}), ("(:adm) /usr/bin/less", {PAGE: "낮음"}),
])
def test_commands(command, expected):
    assert titles(SECURE + f"kim ALL={command}\n") == expected


@pytest.mark.parametrize("text, expected", [
    (GOOD, {}), ("www-data ALL=(ALL) ALL", {APP: "높음"}), ("ALL ALL=/usr/bin/id", {ALL: "중간"}), ("ALL ALL=(ALL) NOPASSWD: ALL", {ALL: "높음", FREE: "중간"}), ("root ALL=(ALL:ALL) ALL", {NO_PATH: "낮음"}), (SECURE + "root ALL=(ALL:ALL) ALL", {}),
    ('Defaults env_keep += "http_proxy LANG"', {}), ('Defaults env_keep += "LD_PRELOAD"', {ENV: "높음"}), ('Defaults env_keep="A PYTHONPATH"', {ENV: "높음"}), ('Defaults env_keep -= "LD_PRELOAD"', {}), ("Defaults !env_reset", {KEEP: "높음"}), ("Defaults setenv", {SETENV: "중간"}), ("Defaults !setenv", {}), ("Defaults !authenticate", {NO_ASK: "높음"}), ("Defaults:kim !authenticate", {NO_ASK: "중간"}),
    ("Defaults timestamp_timeout=-1", {LONG: "중간"}), ("Defaults timestamp_timeout=15", {}), ("Defaults !tty_tickets", {GLOBAL: "중간"}), ("Defaults secure_path=/usr/bin:/home/kim/bin", {PATH: "높음"}), ('Defaults secure_path="/usr/bin:/snap/bin"', {}),
    ("kim ALL=ALL, !/bin/su\nkim ALL=/bin/su", {MINUS: "중간", SHELL: "중간", AGAIN: "중간"}), ("kim ALL=/usr/local/bin/a\nkim ALL=NOPASSWD: /usr/local/bin/a", {QUIET: "중간"}), ("kim ALL=NOPASSWD: /usr/local/bin/a\nkim ALL=/usr/local/bin/a", {}),
    ("==> /etc/sudoers.d/a.conf <==\nkim ALL=(ALL) NOPASSWD: ALL\n", {SKIPPED: "중간"}), ("==> /etc/sudoers.d/a <==\nkim ALL=(ALL) NOPASSWD: ALL\n", {FREE: "중간"}), ("#includedir /home/kim/rules\nkim ALL=/usr/bin/id", {INCLUDE: "높음"}), ("#includedir /etc/sudoers.d\nkim ALL=/usr/bin/id", {}),
    ("-rw-rw-rw- 1 root root 20 Apr  1 10:00 /etc/sudoers.d/a\nkim ALL=/usr/bin/id", {IGNORED: "중간"}), ("-r--r----- 1 kim kim 20 Apr  1 10:00 a\nkim ALL=/usr/bin/id", {IGNORED: "중간"}), ("-r--r----- 1 root root 20 Apr  1 10:00 a\nkim ALL=/usr/bin/id", {}),
])
def test_settings(text, expected):
    assert titles(text) == expected


def test_reads_like_sudo():
    """cvtsudoers 1.9.15가 읽은 결과와 같다."""
    text = r'''kim ALL=/bin/a --x\=y, /bin/b ^[a-z]{1,3}$ , NOEXEC: /bin/c x\, y
"domain users" web,db = (www-data : adm) NOPASSWD:SETENV: /bin/d : mail = (root) /bin/e, !/bin/f
Runas_Alias DB = postgres, mysql : WEB = www-data
Cmnd_Alias A=/bin/a:B=/bin/b, !/bin/q
lee H1=(DB,WEB) A,!B
#1005 ALL=/usr/bin/x # note
choi ALL=(root)NOPASSWD:/usr/bin/vi, PASSWD: \
   /bin/z a b \
   c
'''
    rows = [(r.who, r.host, r.runas, r.command, r.denied, r.free, r.noexec, r.setenv) for r in read_sudo(text).rules]
    assert rows == [
        ("kim", "ALL", "root", r"/bin/a --x\=y", False, False, False, False), ("kim", "ALL", "root", "/bin/b ^[a-z]{1,3}$", False, False, False, False), ("kim", "ALL", "root", r"/bin/c x\,y", False, False, True, False),
        ("domain users", "web,db", "www-data : adm", "/bin/d", False, True, False, True), ("domain users", "mail", "root", "/bin/e", False, False, False, False), ("domain users", "mail", "root", "/bin/f", True, False, False, False),
        ("lee", "H1", "postgres, mysql, www-data", "/bin/a", False, False, False, False), ("lee", "H1", "postgres, mysql, www-data", "/bin/b", True, False, False, False), ("lee", "H1", "postgres, mysql, www-data", "/bin/q", False, False, False, False),
        ("#1005", "ALL", "root", "/usr/bin/x", False, False, False, False), ("choi", "ALL", "root", "/usr/bin/vi", False, True, False, False), ("choi", "ALL", "root", "/bin/z a b c", False, False, False, False)]


@pytest.mark.skipif(not shutil.which("visudo"), reason="visudo가 없음")
def test_visudo_accepts_the_examples(tmp_path):
    for i, text in enumerate((GOOD, *re.split(r"==> .* <==\n", sample_sudo())[1:])):
        path = tmp_path / f"s{i}"
        path.write_text(text)
        done = subprocess.run(["visudo", "-c", "-f", str(path)], capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stderr


def test_sudo_l():
    looked = look_sudo("""Matching Defaults entries for kim on web1:
    env_reset, secure_path=/usr/sbin\\:/usr/bin,
    env_keep+="LANG PYTHONPATH", use_pty

Runas and Command-specific defaults for kim:
    Defaults!/usr/bin/x !use_pty

User kim may run the following commands on web1:
    (root) NOPASSWD: /usr/bin/find, /usr/bin/systemctl restart shop,
        /usr/bin/journalctl -u shop
    (www-data) /usr/bin/vi
""")
    assert [(r[1], r[3]) for r in looked.rows] == [("root", "안 물음")] * 3 + [("www-data", "물음")] and {f.title for f in looked.findings} == {RUN, PAGE, ENV, EDIT}


def test_secrets_are_never_shown(client):  # noqa: F811
    page = send(client, "/tools/sudo", text=f"kim ALL=(root) /srv/a --password={PASS} --token {PASS} postgres\\://a\\:{PASS}@db/x\nlee ALL=ls --password={PASS}\n").get_data(as_text=True)
    assert "/srv/a" in page and PASS not in page


def test_routes(client):  # noqa: F811
    for text in (sample_sudo(), GOOD, "kim ALL=(root) NOPASSWD: /usr/bin/id\n", "Matching Defaults entries for kim on a:\n    env_reset\n\nUser kim may run the following commands on a:\n    (ALL) ALL\n"):
        assert is_sudo(text) and tool_for_text(text) == tool_for_file("sudoers", text.encode()) == "sudo_tool"
    assert not is_sudo("const MAX = LIMIT;\nlet x = /a/;\n") and not is_sudo("root:x:0:0:root:/root:/bin/bash\nkim ALL=(ALL) ALL\nuid=0(root) gid=0(root) groups=0(root)\n") and not is_sudo("ALL = 1\nkim = 2\n")
    page = send(client, "/tools/sudo", sample="1").get_data(as_text=True)
    assert all(t in page for t in (PEOPLE, ENV, PAGE, STAR, EDIT, QUIET, MINUS, SKIPPED))
    assert "찾지 못했습니다" in send(client, "/tools/sudo", text="안녕").get_data(as_text=True)


def test_rules_do_not_explode():
    for rule in vars(sudo_tool).values():
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern


def test_large_input_is_fast():
    start = time.time()
    for text in ("kim ALL=(root) /bin/a\n" * 9000, "kim ALL=" + "/bin/a," * 30_000, "kim ALL=" + "(" * 100_000, "kim ALL=/a " + "^" * 100_000, "kim " * 60_000, "Cmnd_Alias A=" + "B," * 5000 + "\nCmnd_Alias B=" + "A," * 5000 + "\nkim ALL=A\n", "a ALL=" + "NOPASSWD:" * 20_000, "a ALL=/b" + " : c = /d" * 20_000, "#" * 200_000, "Defaults " + "env_keep=" * 20_000):
        is_sudo(text)
        try:
            look_sudo(text)
        except ValueError:
            pass
    assert time.time() - start < 40
