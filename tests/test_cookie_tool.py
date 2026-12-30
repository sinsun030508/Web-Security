"""쿠키의 규칙과 쿠키 살펴보기. 규칙의 기대값은 진짜 크로미움 159에서 본 것이다."""

import base64
import json

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study77 import COOKIES
from lab.cookie_rules import MAYBE, NO, YES, carried, in_order, keep, receive, scenes_for, site_of
from lab.cookie_tool import SAMPLE, SAMPLE_URL, look_cookies, opened

WWW = "https://www.shop.example/app/login"


def goes(line, url=WWW):
    cookie = receive(line, url)
    return {s.key: carried(cookie, s)[0] for s in scenes_for(url)}


@pytest.mark.parametrize("line, url", [
    ("__Host-sid=a; Path=/", WWW), ("__Host-sid=a; Secure", WWW), ("__host-sid=a; Secure; Path=/; Domain=shop.example", WWW), ("__Secure-sid=a; Path=/", WWW),
    ("__Http-a=b; Secure", WWW), ("__Host-Http-a=b; Secure; Path=/", WWW), ("a=b; SameSite=None", WWW), ("a=b; Partitioned", WWW), ("a=b; Secure", "http://www.shop.example/"),
    ("a=b; Domain=other.example", WWW), ("a=b; Domain=example", WWW), ("a=b; Domain=a.www.shop.example", WWW), ("a=b; Domain=co.kr", "https://shop.co.kr/"), ("a=b; Domain=github.io", "https://me.github.io/"),
    ("=", WWW), ("a=" + "b" * 4096, WWW), ("a=b\x01c", WWW), ("__Host-sid", WWW),
])
def test_what_the_browser_throws_away(line, url):
    assert receive(line, url).dropped


@pytest.mark.parametrize("line, url", [
    ("__Host-sid=a; Secure; Path=/", WWW), ("__Host-sid=a; Secure; Path=/; Domain=", WWW), ("a=b; Domain=.shop.example", WWW), ("a=b; Domain=github.io", "https://github.io/"),
    ("a=b; Secure", "http://localhost:5000/"), ("a", WWW), ("a=b; SameSite=foo", WWW), ("a=b; Path=app", WWW),
])
def test_what_the_browser_keeps(line, url):
    assert not receive(line, url).dropped


def test_where_a_cookie_goes():
    assert goes("a=b; Path=/; Secure; SameSite=Lax") == {"again": YES, "top": YES, "plain": NO, "under": NO, "root": NO, "beside": NO, "link": YES, "form": NO, "part": NO}
    wide = goes("a=b; Path=/; Domain=shop.example")
    assert wide["plain"] == wide["under"] == wide["root"] == wide["beside"] == YES and wide["form"] == wide["part"] == MAYBE
    assert goes("a=b")["top"] == NO and goes("a=b; Path=/app")["again"] == YES and goes("a=b; Path=/ap")["again"] == NO
    assert goes("a=b; Path=/; SameSite=Strict")["link"] == NO
    none = goes("a=b; Path=/; Secure; SameSite=None")
    assert (none["form"], none["part"]) == (YES, MAYBE)
    assert goes("a=b; Path=/; Secure; SameSite=None; Partitioned")["part"] == NO


def test_the_same_site():
    assert [site_of(h) for h in ("www.shop.co.kr", "a.b.shop.example", "me.github.io", "x.me.github.io", "127.0.0.1", "localhost")] == ["shop.co.kr", "shop.example", "me.github.io", "me.github.io", "127.0.0.1", "localhost"]


def test_later_ones_replace_and_zero_age_removes():
    held = keep([receive(x, WWW, n) for n, x in enumerate(["a=1; Path=/", "a=2; Path=/", "a=3; Path=/app", "b=1", "b=; Max-Age=0", "c=1; Path=/", "c=; Max-Age=0"])])
    assert [(c.name, c.value) for c in in_order(held)] == [("a", "3"), ("a", "2"), ("c", "1")]


def titles(text, url=WWW):
    return {f.title for f in look_cookies(text, url).findings}


def pack(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


@pytest.mark.parametrize("line, title", [
    (f"profile={pack({'user': {'role': 'member'}})}; Path=/", "고칠 수 있는 값에 권한이 적힘"),
    ("cart=%7B%22isAdmin%22%3Afalse%7D; Path=/", "고칠 수 있는 값에 권한이 적힘"),
    ("admin=0; Path=/", "고칠 수 있는 값에 권한이 적힘"),
    ("user_id=1184; Path=/", "고칠 수 있는 값에 누구인지 적힘"),
    ("last=mina%40shop.example; Path=/", "값에 개인정보가 든 쿠키"),
    ("sid=100234; Path=/; Secure; HttpOnly; SameSite=Lax", "짐작할 수 있는 로그인 값"),
    ("sid=Qm7xT2vLr9KpZ4sWc1HdYb6N; Path=/; Secure; HttpOnly; SameSite=Lax", "하위 도메인이 덮어쓸 수 있는 로그인 쿠키"),
    ("sid=Qm7xT2vLr9KpZ4sWc1HdYb6N; Path=/app; Secure; HttpOnly; SameSite=Lax", "경로로 나눈 로그인 쿠키"),
    ("sid=Qm7xT2vLr9KpZ4sWc1HdYb6N; Path=/", "로그인 쿠키의 보호 속성 빠짐"),
    ("a=b; SameSite=None", "브라우저가 버리는 쿠키"),
])
def test_what_is_wrong_is_pointed_out(line, title):
    assert title in titles("Set-Cookie: " + line)


@pytest.mark.parametrize("line", [
    "__Host-sid=Qm7xT2vLr9KpZ4sWc1HdYb6N; Path=/; Secure; HttpOnly; SameSite=Lax",
    "theme=dark; Path=/; Max-Age=31536000", "lang=ko", "_ga=GA1.1.1234567890.1766700000; Path=/; Domain=shop.example", "csrftoken=ab12; Path=/; SameSite=Lax; Secure; HttpOnly",
    "state=" + pack({"role": "member"}) + "." + "a" * 43 + "; Path=/",
])
def test_good_or_harmless_cookies_are_left_alone(line):
    assert titles("Set-Cookie: " + line) == set()


def test_values_are_never_shown():
    client = create_app(progress_path=None).test_client()
    client.get("/tools/cookie")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    page = client.post("/tools/cookie", data={"csrf_token": token, "url": WWW, "text": SAMPLE}).get_data(as_text=True)
    assert "7f3kQ0mZr1xv8LtN2bWc5yHd" not in page and "eyJuYW1l" not in page and "이름이 같은 쿠키가 여러 개" in page
    assert tool_for_text(SAMPLE) == "cookie_tool" == tool_for_file("a.txt", SAMPLE.encode())
    assert tool_for_text("HTTP/1.1 200 OK\nServer: nginx\n" + SAMPLE) == "header_tool"


def test_cookies_from_several_addresses():
    looked = look_cookies(COOKIES)
    assert looked.url == "https://www.dallim.example/pay/cards" and looked.order[0] == "sid(dallim.example/pay)"
    assert "이름이 같은 쿠키가 여러 개" in {f.title for f in looked.findings}


def test_signed_values_are_not_opened():
    assert opened(pack({"a": 1})) == {"a": 1} and opened("s:" + pack({"a": 1}) + "." + "b" * 43) is None and opened("그냥 글") is None


@pytest.mark.parametrize("text, url", [("", WWW), ("hello", WWW), (SAMPLE, "ftp://a/"), (SAMPLE, "https://"), (SAMPLE, "https://[::1"), ("Set-Cookie: a=b\n" * 20_000, WWW)])
def test_what_cannot_be_read_is_refused(text, url):
    with pytest.raises(ValueError):
        look_cookies(text, url)


def test_the_sample_shows_each_kind():
    looked = look_cookies(SAMPLE, SAMPLE_URL)
    assert looked.findings[0].severity == "높음" and looked.dropped and looked.good.startswith("Set-Cookie: __Host-sessionid=")
