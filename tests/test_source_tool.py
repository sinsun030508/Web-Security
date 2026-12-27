"""설치 저장소 설정 살펴보기와, 꾸러미의 서명을 확인하지 않는 코드 찾기."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study124 import SOURCES
from lab.code_base import HELP
from lab.code_check import check_code
from lab.source_read import read_conf, read_deb, read_sources
from lab.source_tool import BAD, GOOD, apt_check, dnf_checks, look_sources, sig_level

UNSIGNED, ANY_KEY = "서명을 확인하지 않고 설치하는 저장소", "바깥 저장소의 열쇠를 어디에나 믿음"


def titles(text):
    return {f.title: f.severity for f in look_sources(text).findings}


def test_samples():
    bad = titles(BAD)
    assert bad[UNSIGNED] == "높음" and bad[ANY_KEY] == bad["저장소 서버의 인증서를 확인하지 않음"] == bad["보안 업데이트를 받는 곳이 없음"] == "중간"
    assert titles(GOOD) == {}


# 서명이 없는 저장소를 진짜 apt 2.8에 넣어 본 결과
@pytest.mark.parametrize("option,conf,want", [
    ("", {}, "막음"), ("", {"acquire::allowinsecurerepositories": "true"}, "물음"), ("", {"apt::get::allowunauthenticated": "true"}, "막음"),
    ("", {"acquire::allowinsecurerepositories": "true", "apt::get::allowunauthenticated": "true"}, "그냥"), ("trusted=yes", {}, "그냥"), ("trusted=no", {}, "막음"),
    ("allow-insecure=yes", {}, "물음"), ("allow-insecure=yes", {"apt::get::allowunauthenticated": "true"}, "그냥"), ("allow-weak=yes", {}, "막음"),
])
def test_apt_like_the_real_one(option, conf, want):
    assert apt_check(read_deb(f"deb {f'[{option}] ' if option else ''}http://a.example ./"), conf) == want


def test_deb_rows():
    repo = read_deb('deb [ arch=amd64 trusted=yes ]http://a.example/x trixie main contrib # note')
    assert (repo.urls, repo.suite, repo.parts, repo.options["trusted"]) == (["http://a.example/x"], "trixie", ["main", "contrib"], "yes")
    assert read_deb("deb [trusted=yes]http://a.example x main") is None and read_deb("deb http://a.example stable") is None and read_deb("deb http://a.example ./ main") is None
    assert read_deb("deb-src http://a.example ./").source


def test_deb822():
    text = "Types: deb deb-src\nURIs: http://a.example/x\n https://b.example\nSuites: trixie\n# Trusted: yes\nComponents: main\n\nTypes: deb\nURIs: http://off.example\nSuites: x\nComponents: main\nEnabled: no\n"
    got = read_sources(text).repos
    assert [(r.urls, r.source, r.line) for r in got] == [(["http://a.example/x", "https://b.example"], False, 1), (["http://a.example/x", "https://b.example"], True, 1)] and "trusted" not in got[0].options


def test_conf():
    assert read_conf('Acquire { https { Verify-Peer "false"; }; }; // x\nAPT::Get::Assume-Yes "1"; # y\nA::B:: "p"; A::B:: "q";') == {"acquire::https::verify-peer": "false", "apt::get::assume-yes": "1", "a::b::": "p\nq"}


def test_dnf():
    text = "[main]\ngpgcheck=1\n\n[a]\nbaseurl=https://a.example/\n\n[b]\nbaseurl=http://b.example/\n  http://c.example/\ngpgcheck=False\nsslverify=0\ngpgkey=http://b.example/key\n\n[c]\nbaseurl=http://d.example/\ngpgcheck=0\nenabled=0\n"
    got = read_sources(text)
    assert [r.name for r in got.repos] == ["a", "b"] and got.repos[1].urls == ["http://b.example/", "http://c.example/"]
    assert dnf_checks(got.repos[0], got.main) == (True, False, True) and dnf_checks(got.repos[1], got.main) == (False, False, False)
    assert titles(text)[UNSIGNED] == "높음" and "열쇠를 HTTP로 받음" in titles(text)
    assert titles("[a]\nbaseurl=https://a.example/\ngpgcheck=0\nrepo_gpgcheck=1\n") == {"꾸러미의 서명은 보지 않고 목록의 서명만 봄": "낮음"}


@pytest.mark.parametrize("whole,one,want", [("Required DatabaseOptional", "", "Required"), ("Never", "Required", "Required"), ("Required", "Optional TrustAll", "Optional"), ("Required", "PackageNever", "Never"), ("Required", "DatabaseNever", "Required")])
def test_pacman(whole, one, want):
    text = f"[options]\nSigLevel = {whole}\n[core]\n" + (f"SigLevel = {one}\n" if one else "") + "Server = https://a.example/$repo\n"
    got = read_sources(text)
    assert sig_level(got.repos[0], got.main)["Package"][0] == want
    assert (UNSIGNED in titles(text)) == (want != "Required")


def test_old_and_mixed():
    assert titles("deb http://deb.debian.org/debian buster main\n")["지원이 끝난 배포판"] == "높음"
    assert titles("http://dl-cdn.alpinelinux.org/alpine/v3.10/main\nhttp://dl-cdn.alpinelinux.org/alpine/edge/testing\n") == {"지원이 끝난 배포판": "높음", "시험하는 판(edge)이 섞임": "중간"}
    assert ANY_KEY not in titles("deb http://mirror.school.example/ubuntu noble main\ndeb http://mirror.school.example/ubuntu noble-security main\n")
    assert titles("deb [trusted=yes] file:/srv/repo ./\n") == {}


def test_secret_is_hidden():
    shown = str(look_sources("deb [signed-by=/a.asc] https://kim:plum-tree@a.example/x stable main\n"))
    assert "주소에 적힌 아이디와 비밀번호" in shown and "plum-tree" not in shown


def test_guessing():
    assert tool_for_text(SOURCES) == tool_for_text(BAD) == tool_for_file("a.list", GOOD.encode()) == "source_tool"
    assert tool_for_text("FROM ubuntu:24.04\nRUN echo \"deb https://a.example stable main\" > /etc/apt/sources.list.d/a.list\n") != "source_tool"
    assert titles(SOURCES)[UNSIGNED] == "중간"
    with pytest.raises(ValueError):
        look_sources("안녕")


def test_page():
    client = create_app(progress_path=None).test_client()
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/sources", data={"csrf_token": "t", "sample": "bad"}).text
    assert UNSIGNED in page and "apt.camera-tools.example" in page
    assert "찾지 못했습니다" in client.post("/tools/sources", data={"csrf_token": "t", "text": "안녕"}).text


def keys(code, lang):
    return {i.key for i in check_code(code, lang=lang).issues}


@pytest.mark.parametrize("row", [
    'echo "deb [trusted=yes] http://a.example/x stable main" > /etc/apt/sources.list.d/a.list', "apt-get install -y --allow-unauthenticated foo", "dnf install -y --nogpgcheck foo",
    "apk add --allow-untrusted --repository https://a.example/alpine foo", "cat > /etc/yum.repos.d/a.repo <<X\n[a]\nbaseurl=https://a.example\ngpgcheck=0\nX",
])
def test_unsigned(row):
    assert "unsignedpkg" in keys("#!/bin/sh\n" + row + "\n", "shell")
    if "\n" not in row:
        assert "unsignedpkg" in keys(f"FROM debian:13\nRUN {row}\n", "deploy")


@pytest.mark.parametrize("row", ["wget -qO - https://a.example/key | apt-key add -", "curl -fsSL https://a.example/key | gpg --dearmor -o /etc/apt/trusted.gpg.d/a.gpg", "cp a.gpg /etc/apt/trusted.gpg.d/"])
def test_key_for_all(row):
    assert "keyall" in keys("#!/bin/sh\n" + row + "\n", "shell")


@pytest.mark.parametrize("row", ['echo "deb [trusted=yes] file:/srv/repo ./" > a.list', "apk add --allow-untrusted /tmp/made.apk", "rm -f /etc/apt/trusted.gpg.d/a.gpg", "# apt-key add -", "[a]\nrepo_gpgcheck=1\ngpgcheck=0"])
def test_code_quiet(row):
    assert not {"unsignedpkg", "keyall"} & keys("#!/bin/sh\n" + row + "\n", "shell")


def test_help_examples_are_quiet():
    for key in ("unsignedpkg", "keyall"):
        for lang, good in HELP[key][4].items():
            assert not {"unsignedpkg", "keyall"} & keys(good, lang)
