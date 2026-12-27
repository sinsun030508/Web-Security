"""Cookie 머리글을 읽는 규칙. 기대값은 진짜 Flask, Django, Express, PHP, Go, Tomcat, Rack에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study100 import CODE, HEADER
from lab.code_base import HELP
from lab.code_check import check_code
from lab.cookieread_rules import PROGRAMS, pick, read
from lab.cookieread_tool import SAMPLE, look_cookieread

ORDER = ("flask", "django", "express", "php", "go", "tomcat", "rack")


@pytest.mark.parametrize("raw, values", [  # a 쿠키를 ORDER 순서로 읽은 값
    (b"a=1; a=2", ["1", "2", "1", "1", "1", "1", "1"]), (b'a="x"', ["x", "x", "x", '"x"', "x", '"x"', '"x"']), (b'a="x;y"', ["x;y", '"x', '"x', '"x', None, '"x', '"x']), (b"a=%41+b", ["%41+b", "%41+b", "A+b", "A+b", "%41+b", "%41+b", "A b"]),
    (rb'a="\073"', [";", ";", r"\073", r'"\073"', None, None, r'"\073"']), (b"a=x y", [None, "x y", "x y", "x y", "x y", None, "x y"]), (b"a", ["", None, None, "", "", "", ""]), (b"a =1", ["1", "1", "1", None, "1", "1", None]), (b"a=%zz", ["%zz"] * 7),
    (b"a=j:[1]", ["j:[1]", "j:[1]", [1], "j:[1]", "j:[1]", "j:[1]", "j:[1]"]), (b"a[]=1", [None, None, None, ["1"], None, None, None]), (b"a[b]=1", [None, None, None, {"b": "1"}, None, None, None]), ("a=é".encode(), ["Ã©", "é", "Ã©", "é", None, "é", "é"]),
    (b"a=1,2", ["1,2", "1,2", "1,2", "1,2", "1,2", None, "1,2"]), (b"a==1", ["=1"] * 7),
])
def test_values(raw, values):
    assert [pick(p, read(p, raw)).get("a") for p in ORDER] == values


def test_names():
    def names(program, raw):
        return [name for name, _v in read(program, raw)]
    assert names("php", b"a.b=1; a b=2; c[=3; [d]=4; =5; ..Host-x=6; __Host-y=7") == ["a_b", "c_", "__Host-y"]
    assert names("django", "\u2000__Host-x=1; y".encode()) == ["__Host-x", ""]
    assert names("rack", b"a =1;b=2;  c=3") == ["a ", "b", "c"]
    assert names("go", b"a@b=1; ok=1; q=\"") == ["ok"] and names("tomcat", b"a@b=1; ok=1; q=\"x") == ["ok", "q"]
    assert names("express", b"a; b=1; __proto__=2") == ["b"]


def titles(text):
    return {f.title: f.severity for f in look_cookieread(text).findings}


def test_findings():
    assert titles("Cookie: sid=1; theme=dark") == {} == titles("a=1; a=1")
    assert titles("a=1; a=2") == {"같은 이름이 둘일 때 다른 값을 고름": "높음"}
    assert titles(r"\xc2\xa0__Secure-a=1")["다른 이름이 `__Host-` 쿠키로 읽힘"] == "높음"
    assert titles(HEADER)["따옴표 안의 글이 어떤 서버에서는 새 쿠키가 됨"] == "중간"
    assert titles("a[]=1")["글자를 기다리는 자리에 배열이나 객체가 들어옴"] == "중간" and "PHP에서는 이름이 바뀜" in titles("a.b=1") and titles("a=%41") == {"값을 다르게 풀어 읽음": "낮음"}
    assert "같은 이름이 둘일 때 다른 값을 고름" in titles("GET / HTTP/1.1\nHost: x\nCookie: a=1\nCookie: a=2\n\n") and "같은 이름이 둘일 때 다른 값을 고름" in titles("curl https://x.example -H 'Cookie: a=1; a=2'") and "같은 이름이 둘일 때 다른 값을 고름" in titles('curl https://x.example -b "a=1; a=2"')
    for text in ("", "hello", "a" * 20_001):
        with pytest.raises(ValueError):
            look_cookieread(text)


def test_values_are_covered():
    looked = look_cookieread("session=abcd1234; session=efgh5678; other=abcd1234efgh5678ijkl")
    assert [v for _n, v, _u in looked.rows[0].cookies] == ["****가", "****나", "****다"] and "abcd1234" not in str(looked)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/cookieread").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/cookieread", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "(고르지 않음)" in page and all(p[0] in page for p in PROGRAMS.values())
    assert tool_for_text(SAMPLE) == tool_for_text(HEADER) == "cookieread_tool"
    assert tool_for_text("Cookie: theme=dark; lang=ko") == "token_tool" and tool_for_text("Set-Cookie: a=1; Path=/") == "cookie_tool"


def found(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "cookietext"]


@pytest.mark.parametrize("lang, code, line", [
    ("python", CODE, 19), ("python", 'line = request.headers.get("Cookie", "")\nif "role=staff" in line:\n    show()\n', 2), ("python", 'm = re.search(r"sid=(\\w+)", environ["HTTP_COOKIE"])\n', 1), ("js", 'if (req.headers.cookie?.includes("admin=1")) show();\n', 1), ("js", 'const c = req.headers.cookie;\nconst m = /sid=(\\w+)/.exec(c);\n', 2),
    ("php", "<?php\nif (strpos($_SERVER['HTTP_COOKIE'], 'admin=1') !== false) { show(); }\n", 2), ("java", 'String line = request.getHeader("Cookie");\nif (line.contains("role=staff")) show();\n', 2), ("kotlin", 'if (request.getHeader("Cookie").contains("role=staff")) show()\n', 1),
    ("go", 'line := r.Header.Get("Cookie")\nif strings.Contains(line, "role=staff") {\n}\n', 2), ("cs", 'if (Request.Headers["Cookie"].ToString().Contains("role=staff")) Show();\n', 1), ("ruby", 'show if env["HTTP_COOKIE"].include?("role=staff")\n', 1),
])
def test_reading_the_line(lang, code, line):
    assert found(code, lang) == [line]


@pytest.mark.parametrize("lang, code", [
    *HELP["cookietext"][4].items(), ("js", 'if (document.cookie.includes("seen=1")) hide();\n'), ("python", 'cookies = parse_cookie(request.headers.get("Cookie", ""))\nif "sid" in cookies:\n    show()\n'), ("js", 'const jar = parse(req.headers.cookie ?? "");\nif (jar.sid) show();\n'), ("go", 'r.Header.Set("Cookie", "a=1")\n'),
])
def test_reading_by_name(lang, code):
    assert found(code, lang) == []
