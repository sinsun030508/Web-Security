"""제외 목록 살펴보기와 세션 번호를 새로 만들지 않는 로그인을 확인한다. 셈한 값은 진짜 git, fsutil, npm과 견준 것이다."""

import re
import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study110 import LISTS
from lab.code_base import HELP
from lab.code_check import check_code
from lab.ignore_rules import BadRule, Npm, docker_out, git_out
from lab.ignore_tool import SAMPLE_DOCKER, SAMPLE_NOTE, SAMPLE_NPM, as_text, look_ignore


def npm_out(text, path, package=None, paths=()):
    return Npm({".npmignore": text}, package or {}, [path, *paths]).out(path)[0]


@pytest.mark.parametrize("rules, path, git, docker, npm", [
    (".env", ".env", True, True, True), (".env", "a/.env", True, False, True), ("**/.env", "a/.env", True, True, True), ("**/.env", ".env", True, True, True), ("/.env", "a/.env", False, False, False),
    ("*.pem", "KEY.PEM", False, False, True), ("*.pem", "a/k.pem", True, False, True), ("a/b", "a/b/c.txt", True, True, True), ("a/*/c.txt", "a/b/c.txt", True, True, True), ("a/*", "a/b/c.txt", True, True, True),
    ("config/\n!config/a.json", "config/a.json", True, False, False), ("config/*\n!config/a.json", "config/a.json", False, False, False), ("[!a].txt", "b.txt", True, False, True), ("[!a].txt", "a.txt", False, True, False),
    (".env # 비밀", ".env", False, False, False), ("# .env", ".env", False, False, False), ("\\#a", "#a", True, True, True), (".env  ", ".env", True, True, True), ("a**/*", "app.js", True, True, False), ("logs/", "logs", False, True, False),
    ("*\n!*.js", "a.js", False, False, False), ("*\n!*.js", "a/b.js", True, True, True), ("**\n!a/b.js", "a/b.js", True, False, False), ("", "a", False, False, False),
])
def test_three_readers(rules, path, git, docker, npm):
    assert (git_out(rules, path)[0], docker_out(rules, path)[0], npm_out(rules, path)) == (git, docker, npm)


def test_npm_own_rules():
    assert npm_out("", ".npmrc") and npm_out("", "node_modules/a/b.js") and npm_out("", "package-lock.json") and npm_out("", ".git/config") and npm_out("", "a.orig")
    assert not npm_out("*", "package.json") and not npm_out("*", "README.md") and not npm_out("*", "x.js", {"main": "x.js"}) and npm_out("*", "x.js")
    assert not npm_out("lib", "lib/a.js", {"files": ["lib"]}) and npm_out("", ".env", {"files": ["lib"]}, ["lib/a.js"]) and not npm_out("", "lib/.env", {"files": ["lib"]})
    assert Npm({".gitignore": ".env"}, {}, [".env"]).out(".env") == (True, 1)
    assert npm_out("*.{pem,key}", "a.key")


@pytest.mark.parametrize("line", ["!", "[a", "a["])
def test_docker_stops(line):
    with pytest.raises(BadRule):
        docker_out(line, "a")


def found(text):
    return {f.title: f.severity for f in look_ignore(text).findings}


def test_samples():
    assert found(SAMPLE_DOCKER) == {"비밀 파일이 도커 이미지에 담김": "중간"}
    assert found(SAMPLE_NPM) == {"비밀 파일이 npm 꾸러미에 담김": "높음", ".npmignore가 있어 npm은 .gitignore를 읽지 않음": "낮음"}
    assert found(SAMPLE_NOTE) == {"비밀 파일이 git에 올라감": "높음", ".gitignore: 규칙 뒤에 적은 설명까지 이름으로 읽음": "중간", ".gitignore: 다시 넣으려는 줄이 듣지 않음": "낮음"}
    assert "server/.env" in as_text(look_ignore(SAMPLE_DOCKER)) and ".env.example" not in as_text(look_ignore(SAMPLE_DOCKER))
    assert sum(not made["npm"][0] for _, _, made in look_ignore(LISTS).table) == 13


def test_other_cases():
    assert found("==> .gitignore <==\n.env*\n*.key\n*.sql\n==> .dockerignore <==\n**/.env\n**/*.key\n*.sql\n**/.env.*\n") == {}
    assert found("==> .gitignore <==\n.env\n==> .dockerignore <==\n.env\n") == {"이런 이름의 파일이 있으면 도커 이미지에 담김": "중간"}
    assert "도커가 읽지 못하는 줄이 있음" in found("==> .dockerignore <==\na\n[b\n")
    assert found('==> package.json <==\n{"private": true}\n==> files <==\n.env\n') == {}
    for text in ("안녕", "==> a.txt <==\n1\n", "==> package.json <==\n{", "==> files <==\n.env\n"):
        with pytest.raises(ValueError):
            look_ignore(text)


def test_known_by_any_tool():
    for text in (SAMPLE_DOCKER, SAMPLE_NPM, SAMPLE_NOTE, LISTS):
        assert tool_for_text(text) == "ignore_tool" == tool_for_file("a.txt", text.encode())
    assert tool_for_text("==> access.log <==\nabc") != "ignore_tool"


def test_long_input_is_quick():
    files = "==> files <==\n" + "\n".join(f"a/b/c/d/e/f{i}/.env" for i in range(20_000))
    began = time.perf_counter()
    for rules in ("\n".join(f"**/x{i}*/**/y?{i}" for i in range(2000)), "*" * 400, "\n".join(["**/a/**/b/**/c/**/d/**/*z"] * 50), "[a-" * 100, "*a" * 150, "{a,b}" * 60):
        look_ignore(f"==> .gitignore <==\n{rules}\n==> .dockerignore <==\n{rules}\n==> .npmignore <==\n{rules}\n{files}")
    assert time.perf_counter() - began < 20


def test_screen():
    client = create_app(progress_path=None).test_client()
    client.get("/tools/ignore")
    with client.session_transaction() as kept:
        token = kept["csrf_token"]
    for sample in ("docker", "npm", "note"):
        assert 'class="finding"' in client.post("/tools/ignore", data={"csrf_token": token, "sample": sample}).get_data(as_text=True)
    assert 'role="alert"' in client.post("/tools/ignore", data={"csrf_token": token, "text": "안녕"}).get_data(as_text=True)


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues if i.key == "sessfix"]


@pytest.mark.parametrize("lang", HELP["sessfix"][4])
def test_session_number(lang):
    good = HELP["sessfix"][4][lang]
    bad = re.sub(r".*(?:RenewToken|session_regenerate_id|changeSessionId|regenerate).*\n", "", good)
    if lang == "go":
        bad = 'import "github.com/alexedwards/scs/v2"\nfunc login() {\n\tif bcrypt.CompareHashAndPassword(u.Hash, p) != nil {\n\t\treturn\n\t}\n' + bad
    assert keys(good, lang) == [] and keys(bad, lang) == ["sessfix"]


@pytest.mark.parametrize("lang, code", [
    ("js", 'const session = require("cookie-session");\nif (await bcrypt.compare(a, b)) {\n  req.session.userId = user.id;\n}'), ("js", "if (await bcrypt.compare(a, b)) {\n  req.session.userId = null;\n}"), ("js", "await checkPasswordStrength(a);\nreq.session.userId = id;"),
    ("php", "$_SESSION['user_id'] = 3;"), ("java", 'session.setAttribute("memberId", id);'), ("go", 'if checkPassword(a, b) {\n\tcache.Put(ctx, "userID", 3)\n}'),
])
def test_other_sessions(lang, code):
    assert keys(code, lang) == []
