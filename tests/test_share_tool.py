"""공유 폴더 설정 살펴보기."""

import re
import shutil
import subprocess
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import share_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.key_tool import letters
from lab.regex_check import LOOKS, judge
from lab.share_tool import GOOD_NFS, GOOD_SMB, Look, is_share, look_share, sample_share, wide

GUEST_W, GUEST_R, SMB1, WEAK, EMPTY, SIGN, WRONG, USERSHARE, RUNS, FORCE, ADMIN, OPENED, LIMIT, MAGIC, LINKS, VITAL, PLAIN = "비밀번호 없이 누구나 고칠 수 있음", "비밀번호 없이 누구나 읽음", "옛 SMB1을 받아 줌", "금방 풀리는 로그인 방식을 받아 줌", "빈 비밀번호로 들어올 수 있음", "오가는 것에 서명하지 않음", "비밀번호가 틀려도 손님으로 들여보냄", "직원이 손님 공유를 만들 수 있음", "접속할 때 서버에서 명령을 실행함", "쓰는 사람을 모두 root로 바꿈", "공유 안에서 root가 되는 사람을 둠", "서버의 모든 계정이 고칠 수 있게 저장함", "공유가 전체의 주소 제한을 풀어 줌", "올린 파일을 서버가 실행함", "공유 밖의 파일까지 따라감", "서버의 중요한 폴더를 통째로 내보냄", "암호화를 끔"
TYPO, NOTE, SWITCH, PLACE, CHANGED = "이름이 틀려서 쓰이지 않는 설정", "뒤에 붙인 설명이 값이 됨", "켜고 끄는 값이 아님", "쓰이지 않는 자리에 적은 설정", "아래의 줄이 위의 값을 바꿈"
SPACE, ANY_W, ANY_R, ROOT, ANON, INSECURE, BY_NAME, STOP, TWICE = "빈칸 하나 때문에 모두에게 열림", "아무 컴퓨터나 고칠 수 있음", "아무 컴퓨터나 읽을 수 있음", "다른 컴퓨터의 root를 그대로 믿음", "이름 없는 사람을 root로 바꿈", "root가 아닌 프로그램의 요청도 받음", "이름으로 컴퓨터를 허용함", "여기서 읽기를 멈추는 줄", "두 번 적어서 무시되는 줄"
PASS = letters(16, 9)


def titles(text):
    return {f.title: f.severity for f in look_share(text).findings}


@pytest.mark.parametrize("whole, share, expected", [
    ("", "", {}), ("", "writable = yes", {}), ("", "guest ok = yes", {GUEST_R: "중간"}), ("", "PUBLIC = 1\nWriteable = On", {GUEST_W: "높음"}), ("", "guestok = yes\nwrite ok = yes\nvalid users = @a", {}), ("guest ok = yes", "read only = no", {GUEST_W: "높음"}), ("guest ok = yes", "guest ok = no", {}), ("", "guest ok = yes\nprintable = yes", {}), ("", "guest ok = yes\navailable = no", {}),
    ("server min protocol = NT1", "", {SMB1: "중간"}), ("min protocol = LANMAN2", "", {SMB1: "중간"}), ("min protocol = SMB2", "", {}), ("client min protocol = NT1", "", {}), ("ntlm auth = yes\nlanman auth = no", "", {WEAK: "중간"}), ("ntlm auth = ntlmv2-only", "", {}), ("null passwords = yes", "", {EMPTY: "중간"}), ("server signing = disabled", "", {SIGN: "중간"}), ("server signing = auto", "", {}),
    ("map to guest = Bad Password", "", {WRONG: "중간"}), ("map to guest = Bad User", "", {}), ("usershare allow guests = yes", "", {USERSHARE: "낮음"}), ("username map script = /a %u", "", {RUNS: "중간"}), ("smb encrypt = off", "", {PLAIN: "낮음"}),
    ("", "force user = root", {FORCE: "높음"}), ("", "force user = shop", {}), ("", "admin users = kim", {ADMIN: "중간"}), ("", "create mask = 0777\nread only = no", {OPENED: "낮음"}), ("", "create mask = 0777", {}), ("", "create mask = 0660\nread only = no", {}),
    ("hosts allow = 10.0.0.", "allow hosts = ALL", {LIMIT: "중간"}), ("hosts allow = 10.0.0.", "", {}), ("", "hosts allow = ALL", {}), ("", "root preexec = /a", {RUNS: "중간"}), ("", "preexec = /a", {RUNS: "낮음"}), ("", "magic script = a.sh\nwritable = yes", {MAGIC: "높음"}), ("", "wide links = yes", {}), ("unix extensions = no", "wide links = yes", {LINKS: "중간"}),
    ("", "path = /etc", {VITAL: "중간"}), ("", "path = /\nwritable = yes", {VITAL: "높음"}), ("", "vaild users = kim", {TYPO: "중간"}), ("", "write list = kim\nread list = lee\nforce create mode = 0660", {}), ("", "path = /srv/a ; 사진", {NOTE: "중간"}), ("", "comment = a ; b", {}), ("", "guest ok = maybe", {SWITCH: "중간"}), ("", "map to guest = Bad User", {PLACE: "중간"}),
    ("", "read only = yes\nwritable = yes", {CHANGED: "중간"}), ("", "read only = no\nwritable = yes", {}), ("", "read only = yes\n[s]\nread only = no", {CHANGED: "중간"}),
])
def test_samba(whole, share, expected):
    assert titles(f"[global]\n{whole}\n[S]\npath = /srv/s\n{share}\n") == expected


@pytest.mark.parametrize("text, expected", [
    ("/srv/a 10.0.0.1(rw,sync)", {}), ("/srv/a 10.0.0.1 (rw)", {SPACE: "높음"}), ("/srv/a 10.0.0.1 (ro)", {SPACE: "중간"}), ("/srv/a 10.0.0.1(rw) (ro)", {ANY_R: "중간"}), ("/srv/a *(rw)", {ANY_W: "높음"}), ("/srv/a", {ANY_R: "중간"}), ("/srv/a 0.0.0.0/0(ro)", {ANY_R: "중간"}), ("/srv/a *(rw,sec=krb5p)", {}), ("/srv/a -rw 10.0.0.1 10.0.0.2(ro)", {}), ("/srv/a -rw *", {ANY_W: "높음"}),
    ("/srv/a 10.0.0.1(rw,no_root_squash)", {ROOT: "높음"}), ("/srv/a 10.0.0.1(ro,no_root_squash)", {ROOT: "중간"}), ("/srv/a 10.0.0.1(rw,no_root_squash,all_squash)", {}), ("/srv/a 10.0.0.1(rw,all_squash,anonuid=0)", {ANON: "높음"}), ("/etc 10.0.0.1(ro)", {VITAL: "중간"}), ("/ 10.0.0.1(rw)", {VITAL: "높음"}), ("/srv/a 10.0.0.1(rw,insecure)", {INSECURE: "낮음"}), ("/srv/a *.shop.example(rw)", {BY_NAME: "낮음"}),
    ("/srv/a 10.0.0.1(rw, sync)", {STOP: "중간"}), ("/srv/a 10.0.0.1(rw,no_rootsquash)\n/srv/b *(rw)", {STOP: "중간"}), ("/srv/a 10.0.0.1(rw)(ro)", {STOP: "중간"}), ("/srv/a 10.0.0.1(rw)\n/srv/a 10.0.0.1(ro)", {TWICE: "낮음"}), ("/srv/a 10.0.0.1(rw) # 설명", {}), ('"/srv/a b" 10.0.0.1(rw)', {}), ("/srv/a 10.0.0.1(rw) \\\n  10.0.0.2 (rw)", {SPACE: "높음"}), ("/srv/a 1.0.0.0/8(rw)", {ANY_W: "높음"}),
])
def test_exports(text, expected):
    assert titles(text + "\n") == expected


def test_hosts():
    assert [wide(h) for h in ("", "*", "0.0.0.0/0", "::/0", "10.0.0.0/8", "8.0.0.0/8", "8.8.8.8", "192.168.0.", "@grp", "gss/krb5")] == [2, 2, 2, 2, 0, 1, 0, 0, 0, 0]


@pytest.mark.skipif(not shutil.which("testparm"), reason="testparm이 없음")
def test_agrees_with_samba(tmp_path):
    """이름의 다른 꼴, 물려받기, 뒤에 적은 것이 이기는 것."""
    path = tmp_path / "smb.conf"
    for text in ("[a]\npath=/a\nPublic=1\nwriteable = yes \n[global]\nguest ok = no\nread only=no\n[b]\npath=/b\nguest ok = YES\n[A]\nwritable=no\n", "guest ok = yes\n[a]\npath = /a\nallow hosts = 10.0.0.1\nhosts allow = ALL\ncreate mode = 0600\n", GOOD_SMB):
        path.write_text(text)
        done = subprocess.run(["testparm", "-sv", str(path)], capture_output=True, text=True, timeout=60)
        real, at = {}, None
        for row in done.stdout.split("\n"):
            if m := re.fullmatch(r"\[(.*)\]", row):
                at = real.setdefault(m[1].lower(), {})
            elif at is not None and "=" in row:
                name, _, value = row.strip().partition(" =")
                at[name] = value.strip().lower()
        look = Look()
        look.read(text)
        for name, share in look.shares.items():
            told = lambda key: real[name].get(key, real["global"].get(key, ""))  # noqa: B023, E731
            assert (told("guest ok") == "yes") == share.get("guestok").on and (told("read only") == "no") == share.written and share.get("hostsallow").text.lower() == told("hosts allow")


def test_secrets_are_never_shown(client):  # noqa: F811
    page = send(client, "/tools/share", text=f"[a]\npath = /srv/a\nroot preexec = /srv/x --password={PASS} smb://a:{PASS}@h/x\nvaild users = --token {PASS}\n").get_data(as_text=True)
    assert RUNS in page and PASS not in page


def test_routes(client):  # noqa: F811
    for text in (sample_share(), GOOD_SMB, GOOD_NFS, "/srv/a *(rw)\n"):
        assert is_share(text) and tool_for_text(text) == "share_tool"
    assert tool_for_file("smb.conf", GOOD_SMB.encode()) == tool_for_file("exports", GOOD_NFS.encode()) == "share_tool"
    assert not any(is_share(t) for t in ("[Unit]\npath = /a\n", "/usr/bin/a\n/usr/bin/b\n", "/api/a (GET)\n", "[section]\nuser = kim\npath = /a\nx = 1\n", "[mysqld]\nport = 3306\n"))
    page = send(client, "/tools/share", sample="1").get_data(as_text=True)
    assert all(t in page for t in (GUEST_W, SPACE, ROOT, TYPO, LIMIT, SMB1, CHANGED))
    assert "찾지 못했습니다" in send(client, "/tools/share", text="안녕").get_data(as_text=True)


def test_rules_do_not_explode():
    for rule in vars(share_tool).values():
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern


def test_large_input_is_fast():
    start = time.time()
    for text in (GOOD_SMB * 1000, "[a]\n" + "guest o = yes\n" * 9000, "/srv/a" + " 10.0.0.1(rw)" * 20_000, "".join(f"/srv/{i} *(rw)\n" for i in range(9000)), "/a " + "(" * 200_000, "/a " + " " * 200_000 + "x", "[" * 200_000, "[a]\nx" + " " * 200_000, "[a]\npath = " + " ;" * 50_000, "".join(f"[s{i}]\npath=/a\nguest ok=yes\n" for i in range(3000))):
        is_share(text)
        try:
            look_share(text)
        except ValueError:
            pass
    assert time.time() - start < 40
