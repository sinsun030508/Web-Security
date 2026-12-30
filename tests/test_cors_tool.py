"""CORS의 규칙과 살펴보기, 출처를 허술하게 견주는 코드. 규칙의 기대값은 진짜 크로미움 159에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study78 import TRAFFIC
from lab.code_base import HELP
from lab.code_check import check_code
from lab.code_origin import loose
from lab.cors_rules import Answer, Ask, asking, granted, origin_of, readable
from lab.cors_tool import SAMPLE, look_cors

ME, API = "https://www.shop.example", "https://api.shop.example/api/me"
ALLOW, CREDS, METHODS, HEADERS = "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Allow-Methods", "Access-Control-Allow-Headers"


@pytest.mark.parametrize("method, headers, asked", [
    ("GET", [], False), ("post", [], False), ("HEAD", [], False), ("PUT", [], True), ("PATCH", [], True), ("DELETE", [], True),
    ("POST", [("Content-Type", "text/plain; charset=utf-8")], False), ("POST", [("Content-Type", "application/json")], True), ("GET", [("Authorization", "Bearer a")], True),
    ("GET", [("Accept", "text/html")], False), ("GET", [("Accept", 'a"b')], True), ("GET", [("Accept", "a" * 128)], False), ("GET", [("Accept", "a" * 129)], True),
    ("GET", [("Accept-Language", "ko, en;q=0.5")], False), ("GET", [("Accept-Language", "ko_KR")], True), ("GET", [("Range", "bytes=0-10")], False), ("GET", [("Range", "bytes=-5")], True), ("GET", [("Range", "bytes=5-1")], True),
    ("GET", [("Pragma", "no-cache")], True), ("GET", [("User-Agent", "x"), ("DNT", "1"), ("Sec-Fetch-Mode", "cors"), ("Cookie", "a=b"), ("Origin", ME)], False),
])
def test_when_the_browser_asks_first(method, headers, asked):
    assert bool(asking(Ask(ME, API, method, headers))[0]) is asked


@pytest.mark.parametrize("headers, cookies, fine", [
    ([], False, False), ([(ALLOW, "*")], False, True), ([(ALLOW, "*"), (CREDS, "true")], True, False), ([(ALLOW, ME)], False, True), ([(ALLOW, ME)], True, False),
    ([(ALLOW, ME), (CREDS, "true")], True, True), ([(ALLOW, ME), (CREDS, "True")], True, False), ([(ALLOW, ME + "/")], False, False), ([(ALLOW, "HTTPS://www.shop.example")], False, False),
    ([(ALLOW, ME), (ALLOW, ME)], False, False), ([(ALLOW, f"{ME}, https://b.example")], False, False), ([(ALLOW, f" {ME} ")], False, True), ([(ALLOW, "null")], False, False),
])
def test_who_reads_the_answer(headers, cookies, fine):
    assert readable(Ask(ME, API, cookies=cookies), Answer(200, headers))[0] is fine


@pytest.mark.parametrize("method, headers, status, more, cookies, fine", [
    ("PUT", [], 204, [(METHODS, "GET, PUT")], False, True), ("PUT", [], 204, [(METHODS, "put")], False, False), ("PUT", [], 204, [(METHODS, "*")], False, True), ("PUT", [], 204, [(METHODS, "*")], True, False),
    ("PUT", [], 401, [(METHODS, "PUT")], False, False), ("PUT", [], 302, [(METHODS, "PUT")], False, False), ("GET", [("X-A", "1")], 200, [(HEADERS, "Content-Type, x-a")], False, True), ("GET", [("X-A", "1")], 200, [], False, False),
    ("GET", [("X-A", "1")], 200, [(HEADERS, "*")], True, False), ("GET", [("Authorization", "a")], 200, [(HEADERS, "*")], False, True),
])
def test_whether_the_question_passes(method, headers, status, more, cookies, fine):
    assert granted(Ask(ME, API, method, headers, cookies), Answer(status, [(ALLOW, ME), (CREDS, "true"), *more]))[0] is fine


def test_origins_are_read():
    assert [origin_of(u) for u in ("https://A.example:443/x", "http://a.example:8080", "http://[::1]:5000/", "a.example", "https://[", "ftp://a")] == ["https://a.example", "http://a.example:8080", "http://[::1]:5000", "", "", ""]


def talk(origin=ME, *answer, ask="GET /api/me", host="api.shop.example", cookie=True, status=200, more=()):
    return "\n".join([f"{ask} HTTP/1.1", f"Host: {host}", f"Origin: {origin}", *(["Cookie: sid=abc"] if cookie else []), *more, "", f"HTTP/1.1 {status} X", *answer, "", ""])


def allow(origin, *more):
    return [f"{ALLOW}: {origin}", f"{CREDS}: true", *more]


def titles(text, **more):
    return {f.title for f in look_cors(text, **more).findings}


@pytest.mark.parametrize("text, title", [
    (talk("https://a.example", *allow("https://a.example", "Vary: Origin")) + talk("https://b.test", *allow("https://b.test", "Vary: Origin")), "아무 출처나 허락하는 것으로 보임"),
    (talk("https://a.example", *allow("https://a.example", "Vary: Origin")), "다른 사이트에 로그인한 답을 읽게 함"),
    (talk("https://evilshop.example", *allow("https://evilshop.example", "Vary: Origin")), "허술하게 견준 출처"),
    (talk("https://shop.example.evil.test", *allow("https://shop.example.evil.test", "Vary: Origin")), "허술하게 견준 출처"),
    (talk("null", *allow("null")), "`null`을 허락함"),
    (talk(ME, *allow("*")), "함께 쓸 수 없는 설정"),
    (talk(ME, *allow(ME + "/")), "모양이 틀린 허용 출처"),
    (talk(ME, *allow(ME), f"{ALLOW}: {ME}"), "모양이 틀린 허용 출처"),
    (talk(ME, *allow(ME)), "`Vary: Origin`이 없음"),
    (talk("http://www.shop.example", *allow("http://www.shop.example", "Vary: Origin")), "암호화하지 않은 출처를 허락함"),
    (talk("https://a.example", ask="POST /pay"), "못 읽어도 처리된 요청"),
    (talk("https://a.example", f"{ALLOW}: *", host="10.0.0.5", cookie=False), "안쪽 주소의 답을 바깥 사이트가 읽음"),
    (talk("https://a.example", f"{ALLOW}: *", host="wiki.corp:8080", cookie=False), "안쪽 주소의 답을 바깥 사이트가 읽음"),
    (talk(ME, ask="OPTIONS /api/me", status=401, cookie=False, more=("Access-Control-Request-Method: PUT",)), "미리 묻는 요청을 서버가 거절함"),
])
def test_what_is_wrong_is_pointed_out(text, title):
    assert title in titles(text)


@pytest.mark.parametrize("text", [
    talk(ME, *allow(ME, "Vary: Accept-Encoding, Origin")), talk("https://a.example"), talk("https://a.example", f"{ALLOW}: *", cookie=False), talk("https://api.shop.example", ask="POST /pay"),
    talk(ME, ask="POST /pay"), talk("https://a.example", ask="POST /pay", status=403), talk("http://10.0.0.7", f"{ALLOW}: *", host="10.0.0.5", cookie=False), talk("http://localhost:5173", *allow("http://localhost:5173", "Vary: Origin"), host="localhost:3000"),
])
def test_good_settings_are_left_alone(text):
    assert titles(text) == set()


def test_question_and_request_are_joined():
    rows = look_cors(SAMPLE).rows
    assert len(rows) == 3 and [s.fine for s in rows[0].steps] == ["예"] * 4
    assert rows[2].verdict == "보내지지만 답은 못 읽습니다"
    blocked = look_cors(talk(ME, *allow(ME), ask="OPTIONS /api/me", cookie=False, more=("Access-Control-Request-Method: PUT",)) + talk(ME, *allow(ME), ask="PUT /api/me"))
    assert len(blocked.rows) == 1 and blocked.rows[0].verdict == "보내지 못합니다"


def test_curl_and_answers_alone():
    curl = "* Connected\n> GET /api HTTP/1.1\n> Host: api.shop.example\n> Origin: https://a.example\n>\n< HTTP/1.1 200 OK\n< " + "\n< ".join(allow("https://a.example")) + "\n<\n"
    assert look_cors(curl).rows[0].verdict == "답을 읽습니다"
    alone = look_cors(f"HTTP/1.1 200 OK\n{ALLOW}: *\n")
    assert alone.rows[0].verdict == "답을 읽습니다" and "attacker.example" in alone.notes[0]
    assert look_cors(f"HTTP/1.1 200 OK\n{ALLOW}: *\n", "a.example", True).rows[0].verdict == "보내지지만 답은 못 읽습니다"


@pytest.mark.parametrize("text, origin", [("", ""), ("안녕", ""), ("GET /a HTTP/1.1\nHost: a.example\n", ""), (SAMPLE, "https://["), ("x" * 300_001, "")])
def test_what_cannot_be_read_is_refused(text, origin):
    with pytest.raises(ValueError):
        look_cors(text, origin)


def test_page_and_guess():
    client = create_app(progress_path=None).test_client()
    client.get("/tools/cors")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    page = client.post("/tools/cors", data={"csrf_token": token, "sample": "1"}).get_data(as_text=True)
    assert "허술하게 견준 출처" in page and "보내지지만 답은 못 읽습니다" in page
    assert tool_for_text(SAMPLE) == "cors_tool" == tool_for_file("a.txt", TRAFFIC.encode())


@pytest.mark.parametrize("pattern, how, bad", [
    (r"shop\.example$", "search", True), (r"\.shop\.example$", "search", False), (r"^https:\/\/shop\.example", "search", True), (r"^https:\/\/([a-z]+\.)?shop\.example$", "search", False),
    (r"^https:\/\/.*shop\.example$", "search", True), (r"^https:\/\/.*\.shop\.example$", "search", False), (r"^https:\/\/www.shop\.example$", "search", True), (r"^http:\/\/localhost:\d+$", "search", False),
    (r"https://.*shop\.example", "full", True), (r"https://(www|admin)\.shop\.example", "full", False), (".*", "full", True), ("https://*shop.example", "glob", True), ("https://*.shop.example", "glob", False), (r"^chrome-extension:", "search", False),
])
def test_loose_patterns(pattern, how, bad):
    assert loose(pattern, how) is bad


JS = 'const express = require("express");\napp.use((req, res, next) => {\n  const origin = req.headers.origin;\n  %s\n  res.setHeader("Access-Control-Allow-Origin", origin);\n  res.setHeader("Access-Control-Allow-Credentials", "true");\n  next();\n});\n'
PHP = '<?php\n$origin = $_SERVER["HTTP_ORIGIN"] ?? "";\n%s\nheader("Access-Control-Allow-Origin: $origin");\nheader("Access-Control-Allow-Credentials: true");\n'
PY = 'from flask import request\n@app.after_request\ndef cors(resp):\n    origin = request.headers.get("Origin", "")\n    %s\n        resp.headers["Access-Control-Allow-Origin"] = origin\n        resp.headers["Access-Control-Allow-Credentials"] = "true"\n    return resp\n'
GO = 'package main\nfunc cors(w http.ResponseWriter, r *http.Request) {\n\torigin := r.Header.Get("Origin")\n\t%s\n\t\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\t\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n\t}\n}\n'


@pytest.mark.parametrize("code, lang, expected", [
    (JS % "", "js", [(5, "cors")]), (JS % "if (!origin) return next();", "js", [(5, "cors")]), (JS % "if (!ALLOWED.includes(origin)) return next();", "js", []), (JS % "if (!known(origin)) return next();", "js", []),
    (JS % 'if (!origin.endsWith("shop.example")) return next();', "js", [(4, "weakorigin")]), (JS % 'if (!origin.endsWith(".shop.example")) return next();', "js", []), (JS % 'if (!origin?.includes("shop")) return next();', "js", [(4, "weakorigin")]),
    (JS % r"if (!/shop\.example$/.test(origin)) return next();", "js", [(4, "weakorigin")]), ((JS % "").replace('"true"', '"false"'), "js", []),
    ("const cors = require('cors');\napp.use(cors({ origin: /shop\\.example$/, credentials: true }));\n", "js", [(2, "weakorigin")]), ("const cors = require('cors');\napp.use(cors({ origin: /\\.shop\\.example$/, credentials: true }));\n", "js", []),
    ("const cors = require('cors');\napp.use(cors({\n  credentials: true,\n  origin(origin, done) {\n    done(null, origin.startsWith('https://shop.example'));\n  },\n}));\n", "js", [(5, "weakorigin")]),
    (PHP % "", "php", [(4, "cors")]), (PHP % "if (!in_array($origin, $ok, true)) exit;", "php", []), (PHP % 'if (strpos($origin, "shop.example") === false) exit;', "php", [(3, "weakorigin")]),
    (PY % 'if origin.startswith("https://shop.example"):', "python", [(5, "weakorigin")]), (PY % 'if "shop.example" in origin:', "python", [(5, "weakorigin")]), (PY % "if origin in ALLOWED:", "python", []), (PY % "if origin:", "python", [(6, "cors")]),
    (GO % 'if strings.HasSuffix(origin, "shop.example") {', "go", [(4, "weakorigin")]), (GO % 'if origin == "https://shop.example" {', "go", []),
    ('from fastapi import FastAPI\napp.add_middleware(CORSMiddleware, allow_origin_regex=r"https://.*shop\\.example", allow_credentials=True)\n', "python", [(2, "weakorigin")]),
    ('map $http_origin $ok {\n    "~shop\\.example$" $http_origin;\n}\nserver {\n    add_header Access-Control-Allow-Origin $ok;\n    add_header Access-Control-Allow-Credentials true;\n}\n', "conf", [(2, "weakorigin")]),
])
def test_code_that_answers_the_wrong_site(code, lang, expected):
    assert [(i.line, i.key) for i in check_code(code, lang=lang).issues if i.key in ("cors", "weakorigin")] == expected


def test_the_good_examples_pass():
    for lang, code in HELP["weakorigin"][4].items():
        assert not [i for i in check_code(code + "\nAccess-Control-Allow-Credentials: true", lang=lang).issues if i.key in ("cors", "weakorigin")]
