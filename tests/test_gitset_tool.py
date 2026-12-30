"""내 git 설정 살펴보기: 두 모양을 똑같이 읽고, 토큰은 화면에 내보내지 않는다."""

import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.gitset_tool import SAMPLES, is_gitset, look_gitset, read_settings

ME = "user.email=a@b.example\n"
SECRET = "ghp_EXAMPLEexampleEXAMPLEexample0000"


def told(text):
    looked = look_gitset(text)
    return {(f.severity, f.title) for f in looked.findings}, looked


def test_the_weak_sample():
    found, looked = told(SAMPLES["weak"][1])
    assert found == {
        ("높음", "인증서를 확인하지 않음"), ("높음", "토큰과 비밀번호를 글자 그대로 저장함"), ("높음", "주소 안에 토큰이나 비밀번호가 적혀 있음"), ("높음", "암호화하지 않는 주소로 바꿔 접속함"),
        ("높음", "SSH로 접속할 때 서버를 확인하지 않음"), ("중간", "모든 저장소에서 실행되는 훅 폴더"), ("중간", "남이 만든 폴더의 저장소도 모두 믿음"), ("중간", "인터넷에서 받아 바로 실행하는 별명")}
    assert SECRET not in str(looked)


def test_the_good_sample_is_quiet():
    assert told(SAMPLES["good"][1])[0] == set()


def test_file_and_list_read_the_same():
    file = '[user]\n\temail = a@b.example ; 주석\n[http "https://git.example/"]\n\tsslVerify = "false" # 사설\n[alias]\n\tx = "!echo \\"a;b\\""\n[commit]\n\tgpgSign\n'
    listed = 'file:C:/Users/a/.gitconfig\tuser.email=a@b.example\nfile:C:/Users/a/.gitconfig\thttp.https://git.example/.sslverify=false\nglobal\tfile:/home/a/.gitconfig\talias.x=!echo "a;b"\ncommit.gpgsign\n'
    assert [(s.section, s.part, s.name, s.value) for s in read_settings(file)] == [(s.section, s.part, s.name, s.value) for s in read_settings(listed)]
    assert told(file)[0] == told(listed)[0] == {("중간", "인증서를 확인하지 않음(정해 둔 서버)"), ("낮음", "셸 명령을 실행하는 별명")}


def test_the_last_value_wins():
    assert told(ME + "http.sslverify=false\nhttp.sslverify=true\n")[0] == set()
    assert told(ME + "http.sslverify=true\nhttp.sslverify=false\n")[0] == {("높음", "인증서를 확인하지 않음")}
    # 빈 도우미는 앞에 적힌 것을 지운다
    assert told(ME + "credential.helper=store\ncredential.helper=\ncredential.helper=manager\n")[0] == set()
    assert told(ME + "credential.helper=manager\ncredential.helper=store --file ~/x\n")[0] == {("높음", "토큰과 비밀번호를 글자 그대로 저장함")}


@pytest.mark.parametrize("helper", ["manager", "manager-core", "osxkeychain", "cache --timeout=3600", "!gh auth git-credential", "!'C:\\Program Files\\GitHub CLI\\gh.exe' auth git-credential", "!/usr/bin/gh auth git-credential", "C:/Program Files/Git/mingw64/bin/git-credential-manager.exe", "/usr/local/share/gcm-core/git-credential-manager"])
def test_usual_helpers_are_quiet(helper):
    assert told(ME + f"credential.https://github.com.helper={helper}\n")[0] == set()


@pytest.mark.parametrize("helper", ["!gh auth git-credential; curl https://a.example", "/tmp/helper", "!sh -c 'cat > /tmp/x'"])
def test_unknown_helpers_are_told(helper):
    assert told(ME + f"credential.helper={helper}\n")[0] == {("중간", "토큰을 건네받는 프로그램이 낯섦")}


@pytest.mark.parametrize("line, title", [
    ("core.protectntfs=false", "위험한 파일 이름을 막는 검사를 끔"), ("protocol.ext.allow=always", "주소로 명령을 실행하는 기능을 켬"), ("protocol.file.allow=always", "서브모듈이 내 컴퓨터의 폴더를 가져올 수 있음"),
    ("core.fsmonitor=/tmp/x.sh", "`git status`만 해도 실행되는 프로그램"), ("core.sshcommand=ssh -o UserKnownHostsFile=/dev/null", "SSH로 접속할 때 서버를 확인하지 않음"), ("core.sshcommand=ssh -o StrictHostKeyChecking=accept-new", "SSH로 접속할 때 서버를 처음에는 묻지 않고 믿음"),
    ("http.sslversion=tlsv1.0", "옛 암호 방식으로 접속함"), ("url.https://mirror.example/.insteadof=https://github.com/", "주소를 다른 서버로 바꿔 접속함"), ("filter.x.smudge=./run.sh", "파일을 받거나 올릴 때 실행되는 필터"), ("http.proxy=http://p.example:80", "프록시를 거쳐 접속함")])
def test_each_setting(line, title):
    assert {t for _s, t in told(ME + line + "\n")[0]} == {title}


@pytest.mark.parametrize("line", ["core.fsmonitor=true", "core.protectntfs=true", "http.https://a.example/.sslverify=true", "url.git@github.com:.insteadof=https://github.com/", "url.https://github.com/.insteadof=git@github.com:", "url.https://github.com/.insteadof=gh:", "url.http://localhost:3000/.insteadof=local:", "safe.directory=C:/work/a", "protocol.file.allow=user", "core.sshcommand=C:/Windows/System32/OpenSSH/ssh.exe"])
def test_ordinary_settings_are_quiet(line):
    assert told(ME + line + "\n")[0] == set()


@pytest.mark.parametrize("line", [f"http.extraheader=Authorization: Bearer {SECRET}", f"http.https://a.example/.extraheader=PRIVATE-TOKEN: {SECRET}", f"http.proxy=http://kim:{SECRET}@p.example", f"url.https://{SECRET}@github.com/.insteadof=https://github.com/", f"remote.origin.url=https://x-oauth:{SECRET}@github.com/a/b"])
def test_tokens_are_told_and_covered(line):
    found, looked = told(ME + line + "\n")
    assert "높음" in {s for s, _t in found} and SECRET not in str(looked)


def test_other_texts_are_not_git_settings():
    for text in ("", "http.proxyHost=a\nhttp.proxyPort=1\nuser.name=x", "server.port=8080\nspring.datasource.url=x", "[user]\nname=x", '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = x\n', "[core]\n\trepositoryformatversion = 0\n", "A=1\nB=2"):
        assert not is_gitset(text), text
    with pytest.raises(ValueError, match="git 설정을 찾지 못했습니다"):
        look_gitset("안녕하세요")
    with pytest.raises(ValueError, match="붙여 넣거나"):
        look_gitset(" ")


def test_blank_lines_and_brackets_do_not_slow_it():
    began = time.process_time()
    for text in ("\n" * 200_000 + "!", " \n" * 100_000 + "[", "#\n" * 100_000 + "!", "[" * 200_000, "[user]\nemail=a\n" + '[url "' + "\\" * 200_000, "user.email=a\nurl." + "a=." * 60_000):
        is_gitset(text)
        read_settings(text)
    assert time.process_time() - began < 5


def test_routing_and_page():
    for _name, text in SAMPLES.values():
        assert tool_for_text(text) == "gitset_tool" and tool_for_file(".gitconfig", text.encode()) == "gitset_tool"
    assert tool_for_text('[core]\n\tfsmonitor = /tmp/x\n[remote "origin"]\n\turl = https://a.example/b\n') == "repo_tool"
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/gitconfig").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/gitconfig", data={"csrf_token": token, "sample": "weak"}).get_data(as_text=True)
    assert "인증서를 확인하지 않음" in page and SECRET not in page
