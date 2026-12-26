"""주소가 새는 곳과, 토큰을 주소에 싣는 코드. 규칙의 기대값은 진짜 크로미움 159에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study82 import TRAFFIC
from lab.code_base import HELP
from lab.code_check import check_code
from lab.referrer_rules import FULL, NONE, ORIGIN, bare, carried, policy_of, tagged
from lab.referrer_tool import SAMPLE, hidden, look_referrer, secrets_in

PAGE = "https://user:pw@www.shop.example/p?token=abc#frag"
SAME, SITE, OUT, PLAIN = "https://www.shop.example/a", "https://cdn.shop.example/a", "https://evil.example/a", "http://evil.example/a"


@pytest.mark.parametrize("policy, same, site, out, plain", [
    ("", FULL, ORIGIN, ORIGIN, NONE), ("no-referrer", NONE, NONE, NONE, NONE), ("same-origin", FULL, NONE, NONE, NONE), ("origin", ORIGIN, ORIGIN, ORIGIN, ORIGIN), ("strict-origin", ORIGIN, ORIGIN, ORIGIN, NONE),
    ("origin-when-cross-origin", FULL, ORIGIN, ORIGIN, ORIGIN), ("strict-origin-when-cross-origin", FULL, ORIGIN, ORIGIN, NONE), ("no-referrer-when-downgrade", FULL, FULL, FULL, NONE), ("unsafe-url", FULL, FULL, FULL, FULL),
])
def test_what_each_policy_sends(policy, same, site, out, plain):
    assert [carried(PAGE, t, policy)[0] for t in (SAME, SITE, OUT, PLAIN)] == [same, site, out, plain]
    assert {carried(PAGE, t, policy)[1] for t in (SAME, SITE, OUT, PLAIN)} <= {"", "https://www.shop.example/", "https://www.shop.example/p?token=abc"}


def test_edges():
    assert bare("https://a.example:443?") == "https://a.example/?" and bare("http://a.example:8080/x#y") == "http://a.example:8080/x"
    long = "https://a.example/?q=" + "a" * 4080
    assert carried(long[:4096], "https://a.example/", "unsafe-url")[0] == FULL and carried(long[:4097], "https://a.example/", "unsafe-url")[0] == ORIGIN
    assert carried(PAGE, "http://127.0.0.1:5000/", "")[0] == NONE and carried(PAGE, "mailto:a@b.c", "")[0] == NONE
    assert carried("http://a.example/x", "https://b.example/", "strict-origin")[0] == ORIGIN


def test_reading_policies():
    assert [policy_of(v) for v in ("UNSAFE-URL", "unsafe-url, foo", "no-referrer, unsafe-url", " origin ,", "never", "origin same-origin", None)] == ["unsafe-url", "unsafe-url", "unsafe-url", "origin", "", "", ""]
    assert [tagged(v) for v in ("Unsafe-URL", "never", "unsafe-url, foo", " origin ", "")] == ["unsafe-url", "no-referrer", "", "", ""] and tagged("never", False) == ""


def test_secrets_in_addresses():
    assert secrets_in("https://a.example/reset/8f14e45fceea167a5a36dedd4bea2543?email=a@b.example&page=2&reset_token=x&q=010-1234-5678&code=") == [("email", "개인정보"), ("reset_token", "비밀 값"), ("q", "개인정보"), ("경로의 한 조각", "비밀 값")]
    assert not secrets_in("https://a.example/books/how-to-make-very-good-bread?page=3&sort=new")
    assert hidden("https://u:p@a.example/reset/8f14e45fceea167a5a36dedd4bea2543?token=abc&x#y") == "https://a.example/reset/…?token=…&x=…"


def found(body, headers="", page="https://www.shop.example/reset?token=abc"):
    return {f.title: f.severity for f in look_referrer(f"HTTP/1.1 200 OK\n{headers}Content-Type: text/html\n\n{body}", page).findings}


IMG = '<img src="https://ads.example/p.gif">'


@pytest.mark.parametrize("args, title, severity", [
    ((IMG, "Referrer-Policy: unsafe-url\n"), "주소에 든 값이 남의 사이트로 감", "높음"), ((IMG, "Referrer-Policy: unsafe-url\n", "https://a.example/?email=a@b.example"), "주소에 든 값이 남의 사이트로 감", "중간"),
    ((IMG, "Referrer-Policy: unsafe-url\n", "https://a.example/?page=1"), "주소 전체가 남의 사이트로 감", "낮음"), (('<meta name="referrer" content="always">' + IMG,), "주소에 든 값이 남의 사이트로 감", "높음"),
    (('<script src="//stats.example/s.js"></script>', "Referrer-Policy: no-referrer\n"), "남의 스크립트가 이 주소를 읽을 수 있음", "중간"), (('<img src="https://a.example/" referrerpolicy="unsafe-url">',), "태그 하나가 정책을 풀어 놓음", "낮음"),
    (('<img src="https://a.example/" referrerpolicy="origin, unsafe-url">',), "듣지 않는 `referrerpolicy`", "낮음"), (('<form action="https://a.example/" rel="noreferrer">',), "폼에 적은 `noreferrer`는 듣지 않음", "낮음"),
    ((IMG, "Referrer-Policy: never\n"), "브라우저가 모르는 정책", "낮음"),
])
def test_findings(args, title, severity):
    assert found(*args).get(title) == severity


@pytest.mark.parametrize("args", [
    (IMG,), ('<a href="https://b.example/" rel="noreferrer" referrerpolicy="same-origin">', "Referrer-Policy: unsafe-url\n"), ('<script src="/a.js"></script><script src="https://cdn.shop.example/a.js"></script>',),
    ('<script src="https://stats.example/s.js"></script>', "", "https://a.example/books?page=1"), ('<link rel="canonical" href="https://b.example/">', "Referrer-Policy: unsafe-url\n"), ('<script src="http://b.example/"></script>', "Referrer-Policy: unsafe-url\n", "https://a.example/?page=1"),
])
def test_quiet_ones(args):
    assert not found(*args)


def test_values_are_hidden_and_the_address_is_needed():
    looked = look_referrer("GET /r/topsecretvalue1234567890?token=othersecret HTTP/1.1\nHost: a.example\n\nHTTP/1.1 200 OK\nReferrer-Policy: unsafe-url\n\n" + IMG + '<a href="https://b.example/?k=thirdsecret">')
    assert not any(s in repr(looked) for s in ("topsecret", "othersecret", "thirdsecret")) and looked.rows[0].much == FULL
    for text, page in ((IMG, ""), (IMG, "ftp://a"), (IMG, "http://[")):
        with pytest.raises(ValueError):
            look_referrer(text, page)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/referrer").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/referrer", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "주소 전체" in page and "sev-높음" in page and "minji" not in page.split("이 주소에 든 것")[1]
    assert tool_for_text(SAMPLE) == tool_for_text(TRAFFIC) == tool_for_file("a.txt", SAMPLE.encode()) == "referrer_tool"
    assert tool_for_text("HTTP/1.1 200 OK\nReferrer-Policy: origin\n") != "referrer_tool"


BAD = {
    "python": 'def done(token):\n    return redirect(f"/welcome?token={token}")\n', "js": "app.get('/cb', (req, res) => {\n  res.redirect(`${FRONT}/login?access_token=${jwt}`);\n});\n",
    "php": "<?php\nheader('Location: /welcome?session=' . $token);\n", "java": 'public String done(String token) {\n    return "redirect:/welcome?token=" + token;\n}\n',
    "go": 'func done(w http.ResponseWriter, r *http.Request) {\n\thttp.Redirect(w, r, "/welcome#access_token="+token, 302)\n}\n', "ruby": 'def done\n  redirect_to "#{front}/welcome?token=#{token}"\nend\n', "cs": 'public IActionResult Done() {\n    return Redirect($"/welcome?token={token}");\n}\n',
}


@pytest.mark.parametrize("lang", BAD)
def test_code_that_puts_a_token_in_the_address(lang):
    assert [i.key for i in check_code(BAD[lang], lang).issues].count("urltoken") == 1
    assert "urltoken" not in [i.key for i in check_code(HELP["urltoken"][4][lang], lang).issues]


@pytest.mark.parametrize("lang, fine", [
    ("python", 'def ask(email, token):\n    send_mail(email, f"https://a.example/reset?token={token}")\n    return redirect("/sent")\n'), ("python", 'def bad():\n    return redirect("/login?token=expired")\n'),
    ("js", "res.redirect(`/list?page=${page}`);\n"), ("js", "// res.redirect(`/a?token=${t}`)\n"), ("ruby", 'redirect_to "/a?tokens_left=#{n}"\n'),
])
def test_code_that_is_fine(lang, fine):
    assert "urltoken" not in [i.key for i in check_code(fine, lang).issues]
