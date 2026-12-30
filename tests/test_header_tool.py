import random
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.harden import security_headers
from lab.header_tool import SAMPLES, look_headers

SAFE = SAMPLES["good"][1]


def titles(text):
    return [i.title for i in look_headers(text).issues]


def changed(name, value):
    """잘된 응답에서 한 줄만 바꾸거나(None이면 빼고) 더한다."""
    rows = [r for r in SAFE.split("\n") if not r.lower().startswith(name + ":")]
    return "\n".join(rows + ([f"{name}: {value}"] if value is not None else []))


def test_good_response_is_quiet():
    assert titles(SAFE) == []
    made = security_headers({"hosts": [], "inline_style": False, "frame": False, "https": False})
    assert titles("content-type: text/html\n" + "\n".join(f"{n}: {v}" for n, v in made)) == ["HTTPS로 고정하지 않음"]


@pytest.mark.parametrize("name,value,wanted", [
    ("content-security-policy", None, ["CSP가 없음", "창 안에 넣기를 막지 않음"]), ("content-security-policy", "default-src 'self'; base-uri 'none'", ["창 안에 넣기를 막지 않음"]), ("x-content-type-options", None, ["파일 종류를 추측하게 둠"]), ("x-content-type-options", "sniff", ["파일 종류를 추측하게 둠"]),
    ("referrer-policy", "unsafe-url", ["주소 전체를 다른 사이트에 알려 줌"]), ("referrer-policy", "no-referrer, strict-origin", []), ("strict-transport-security", None, ["HTTPS로 고정하지 않음"]), ("strict-transport-security", "includeSubDomains", ["HSTS가 잘못 적힘"]),
    ("strict-transport-security", "max-age=0", ["HSTS를 끄고 있음"]), ("strict-transport-security", "max-age=86400", ["HSTS 기간이 짧음"]), ("cache-control", "public, max-age=60", ["로그인 쿠키가 든 응답을 모두가 저장함"]), ("server", "nginx/1.2", ["서버 프로그램의 버전이 보임"]), ("server", "nginx", []),
    ("set-cookie", "session=a; HttpOnly; Secure; SameSite=Lax", []), ("set-cookie", "session=a; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000", ["로그인 쿠키가 오래 살아 있음"]), ("set-cookie", "session=a; HttpOnly; Secure; SameSite=Lax; Max-Age=28800", []), ("set-cookie", "theme=dark", []), ("set-cookie", "session=a; HttpOnly; SameSite=Lax", ["로그인 쿠키의 보호 속성 빠짐"]), ("set-cookie", "theme=dark; SameSite=None", ["브라우저가 버리는 쿠키"]),
    ("set-cookie", "__Host-session=a; Secure; Path=/; Domain=a.test; HttpOnly; SameSite=Lax", ["브라우저가 버리는 쿠키"]), ("set-cookie", "session=a; HttpOnly; Secure; SameSite=None", ["로그인 쿠키가 다른 사이트에서도 보내짐"]), ("set-cookie", "session=a; HttpOnly; Secure; SameSite=Lax; Domain=a.test", ["하위 도메인 모두에 보내지는 로그인 쿠키"]),
])
def test_one_change(name, value, wanted):
    assert titles(changed(name, value)) == wanted


def test_cors_and_other_kinds():
    assert titles(SAFE + "\naccess-control-allow-origin: *\naccess-control-allow-credentials: true") == ["함께 쓸 수 없는 CORS 설정"]
    assert titles("content-type: application/json\nx-content-type-options: nosniff\nstrict-transport-security: max-age=31536000") == []
    assert "CSP가 없음" not in titles("HTTP/1.1 302 Found\nLocation: /home")
    assert "CSP가 알리기만 함" in titles("content-security-policy-report-only: default-src 'self'")


def test_the_fixed_headers_are_quiet():
    fixed = look_headers(SAMPLES["weak"][1]).good
    assert set(titles("content-type: text/html\n" + fixed.replace("...", "abc"))) == set() and fixed.count("Set-Cookie") == 1


def test_formats_people_paste():
    chrome = ":status:\n200\ncontent-type:\ntext/html\nserver:\nnginx/1.2\nx-frame-options:\nDENY"
    looked = look_headers(chrome)
    assert looked.status == "200" and ("server", "nginx/1.2", looked.rows[1][2]) == looked.rows[1] and "창 안에 넣기를 막지 않음" not in [i.title for i in looked.issues]
    verbose = "* Connected\n> GET / HTTP/1.1\n> Cookie: session=abc\n>\n< HTTP/1.1 200 OK\n< Server: a\n<\n<html>"
    assert [r[0] for r in look_headers(verbose).rows] == ["Server"]
    moved = look_headers("HTTP/1.1 301 Moved\nLocation: https://a.test/\n\nHTTP/2 200\nserver: b\n\n<a href=x:y>")
    assert (moved.skipped, moved.status, [r[0] for r in moved.rows]) == (1, "200", ["server"])
    assert look_headers("안녕") is None


def test_cookie_values_are_hidden():
    assert "s3cretvalue" not in repr(look_headers("set-cookie: session=s3cretvalue; Path=/\nset-cookie: a=s3cretvalue\nx-token: token=s3cretvalue"))


def test_broken_and_large():
    dice, bits = random.Random(8), ["HTTP/1.1 200", "\n", ":", "set-cookie:", "session=", ";", "< ", "content-security-policy:", "'self'", " ", "strict-transport-security:", "max-age=", "9" * 30, "\0", "é", "access-control-allow-origin:", "*", "x"]
    for _ in range(3000):
        text = "".join(dice.choice(bits) for _ in range(dice.randint(0, 14)))
        look_headers(text)
        tool_for_text(text)
    began = time.perf_counter()
    for text in ("a:" * 25_000, "a:\n" * 16_000, "HTTP/1.1 200\n" * 4000, "set-cookie: session=" + ";" * 49_000, "\n" * 50_000, "< a: b\n" * 7000, "content-security-policy: " + "a b;" * 12_000):
        look_headers(text)
    assert time.perf_counter() - began < 5


def test_page(client):  # noqa: F811
    page = send(client, "/tools/headers", sample="weak").text
    assert "고친 모양" in page and "8f14e45fceea167a; " in page.split("</textarea>")[0] and "8f14e45fceea167a" not in page.split("</textarea>")[1]
    assert "고칠 곳을 찾지 못했습니다" in send(client, "/tools/headers", sample="good").text and "찾지 못했습니다" in send(client, "/tools/headers", text="안녕").text
    assert "<b>x" not in send(client, "/tools/headers", text="a: <b>x</b>").text
    assert all(tool_for_text(text) == "header_tool" for _l, text in SAMPLES.values()) and tool_for_text("GET / HTTP/1.1\nHost: a.test") == "request_tool"
    assert "/tools/headers" in client.get("/tools").text
