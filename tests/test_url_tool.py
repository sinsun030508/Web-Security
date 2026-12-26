import random
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.mail_check import fake_brand
from lab.url_tool import SAMPLES, find_addresses, look_address, safe_target, split_address


def titles(url):
    return [i.title for i in look_address(url).issues]


# Node의 URL(브라우저와 같은 규칙)로 확인한 결과
@pytest.mark.parametrize("url,host", [
    ("https://a.test\\@b.test/", "a.test"), ("https:/\\a.test", "a.test"), ("http:a.test", "a.test"), ("https:///a.test", "a.test"), ("  HTTPS://A.Test", "a.test"), ("https://a.te\nst/", "a.test"),
    ("https://x@y@a.test", "a.test"), ("http://2130706433", "127.0.0.1"), ("http://0x7f.1", "127.0.0.1"), ("http://0177.0.0.1.", "127.0.0.1"), ("http://127.1", "127.0.0.1"), ("http://１２７.0.0.1", "127.0.0.1"),
    ("https://a%2Etest", "a.test"), ("https://a。test", "a.test"), ("https://a\u00ad.test", "a.test"), ("https://한글.kr", "xn--bj0bj06e.kr"), ("http://[::ffff:1.2.3.4]", "[::ffff:102:304]"), ("//a.test/x", "a.test"), ("localhost:5000/x", "localhost"), ("a.test/x", "a.test"),
])
def test_reads_like_a_browser(url, host):
    a = split_address(url)
    assert (a.host, a.wrong) == (host, "")


@pytest.mark.parametrize("url", ["http://256.1.1.1", "http://08.1", "http://1.2.3.4.5", "https://a b", "https://", "https://a%00", "http://[::1", "http://[::1]0", "http://a:99999", "http://a:b", "http://a|b"])
def test_what_a_browser_refuses(url):
    a = look_address(url)
    assert a.wrong and not a.issues and a.parts[0][1] == "없음"


@pytest.mark.parametrize("url,title", [
    ("https://www.google.com@evil.example/", "주소 앞부분으로 속임"), ("https://github.com∕a∕b@v1.example", "주소 앞부분으로 속임"), ("http://me:pw1234@a.test/", "주소에 비밀번호가 들어 있음"),
    ("https://аррle.com", "닮은 글자로 꾸민 이름"), ("https://xn--le-6kc8da.com", "닮은 글자로 꾸민 이름"), ("https://nаver-login.test", "유명한 이름을 흉내 냄"), ("https://naver.com.login.test", "유명한 이름을 흉내 냄"), ("https://paypa1.com", "유명한 이름을 흉내 냄"),
    ("https://goggle.com", "유명한 이름과 한 글자 차이"), ("https://nvaer.com", "유명한 이름과 한 글자 차이"), ("https://bit.ly/a", "줄인 주소"), ("http://a.test", "암호화하지 않는 연결"),
    ("http://0x7f000001/", "다르게 적은 IP 주소"), ("http://0177.0.0.1/", "다르게 적은 IP 주소"), ("http://169.254.169.254/latest", "클라우드의 비밀 정보 주소"), ("http://127.0.0.1.nip.io/", "내 컴퓨터나 내부망을 가리킴"), ("https://8.8.8.8/", "이름 없이 숫자로 된 주소"),
    ("java\tscript:alert(1)", "웹 주소가 아닌 코드나 파일"), ("java\tscript:alert(1)", "보이지 않는 글자가 들어 있음"), ("intent://x#Intent;end", "다른 프로그램을 여는 주소"), ("https://a.test\\@b.test", "프로그램마다 다르게 읽는 주소"),
    ("https://a.test/?next=//b.test", "열면 다른 곳으로 넘어갈 수 있음"), ("https://a.test/?next=/\\b.test", "열면 다른 곳으로 넘어갈 수 있음"), ("https://a.test/?url=https%253A%252F%252Fb.test", "열면 다른 곳으로 넘어갈 수 있음"), ("https://a.test/?next=javascript:alert(1)", "이동할 주소에 코드가 들어 있음"),
    ("https://a.test/#access_token=abcd1234", "주소에 비밀 값이 들어 있음"), ("https://a.test/?m=a@b.test", "주소에 개인정보가 들어 있음"), ("https://a.test/?q=%3Cscript%3E", "공격에 쓰는 글자: XSS"),
])
def test_tricks(url, title):
    assert title in titles(url)


@pytest.mark.parametrize("url", [
    "https://www.naver.com/", "https://naver.me/abc", "https://www.google.co.kr/search?q=hello", "https://한글.kr/경로", "https://news.example/a?page=2&author=kim", "https://a.test:8443/x#top", "https://www.a.test/?next=https://login.a.test/", "https://a.test/?next=/home",
    "https://back-office.example/", "https://google.github.io/x", "https://münchen.de/", "a.test/x", "https://a@a.test/",
])
def test_ordinary_addresses_are_quiet(url):
    assert titles(url) == []


def test_secrets_are_hidden():
    a = look_address("https://u:hunter2pw@a.test/?token=s3cretvalue&q=1#id_token=an0thersecret")
    text = repr((a.parts, a.issues, a.readers))
    assert not any(x in text for x in ("hunter2pw", "s3cretvalue", "an0thersecret")) and "token" in text


def test_finds_addresses_in_a_message():
    assert find_addresses("[Web발신] 확인: https://a.test/x. 또는 b.test/y (www.c.test)") == ["https://a.test/x", "b.test/y", "www.c.test"]
    assert find_addresses("hxxps://a[.]test/x") == ["https://a.test/x"]
    assert find_addresses("안녕하세요 반갑습니다") == [] and find_addresses("me@a.test 로 메일 주세요") == []
    assert find_addresses("//a.test\njava\tscript:alert(1)") == ["//a.test", "java\tscript:alert(1)"]


def test_official_names_are_not_fake():
    assert not any(map(fake_brand, ("naver.me", "www.google.co.kr", "amazon.co.jp", "about.google", "microsoft.github.io")))
    assert fake_brand("google.co.kr.evil.test") == fake_brand("google-login.github.io") == "google.com"


def test_safe_code_on_the_page():
    ok = {"a.test"}
    assert safe_target("https://a.test/x?y=1#z", ok) == "https://a.test/x?y=1"
    for bad in ("https://a.test.evil.test", "https://a.test@evil.test", "https://evil.test\\@a.test", "http://a.test", "//a.test", "https://a.test:22", "https://a.te\nst", "javascript:alert(1)", "https://[a", "https://a.test:x"):
        assert safe_target(bad, ok) is None


def test_broken_and_large():
    dice = random.Random(3)
    bits = ["https://", "[", "]", ":", "@", "/", "\\", "%", "%ff", "xn--", "xn--\u00e9", ".", "0x", "a", "?next=", "#", "=", "&", "\u202e", "ß", "1", "javascript:", "\ud800", "//"]
    for _ in range(3000):
        look_address("".join(dice.choice(bits) for _ in range(dice.randint(1, 9))))
    began = time.perf_counter()
    for text in ("a." * 10_000, "https://" + "1" * 19_000, "https://" + "a" * 19_000, "https://a/?" + "next=//b&" * 2000, "@" * 20_000, "a" * 20_000, "a:" * 10_000, "https://" + "é" * 9000, "https://a/?q=" + "eyJ" * 6000, "https://a/?q=" + "union " * 3000, " a" * 10_000):
        for url in find_addresses(text)[:10]:
            look_address(url)
    assert time.perf_counter() - began < 5


def test_page(client):  # noqa: F811
    for key in SAMPLES:
        assert "조심할 곳" in send(client, "/tools/url", sample=key).text
    page = send(client, "/tools/url", text="https://a.test/?q=<b>x</b>&token=s3cretvalue").text
    assert "<b>x" not in page and "s3cretvalue" not in page
    assert "찾지 못했습니다" in send(client, "/tools/url", text="안녕").text and "글자까지" in send(client, "/tools/url", text="a.test " * 9000).text
    assert "2개 더" in send(client, "/tools/url", text="\n".join(f"https://a{n}.test" for n in range(12))).text
    assert "/tools/url" in client.get("/tools").text and client.get("/tools/url").status_code == 200
