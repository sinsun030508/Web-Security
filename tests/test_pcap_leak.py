import base64
import gzip
import json

import pytest
from test_har import entry, har, titles
from test_pcap_auto import pcap, talk_packets
from test_pcap_web import answer, ask

from lab import unzip
from lab.pcap_auto import analyze, as_text, secret_values, talk
from lab.pcap_leak import site

COOKIE = "abcdef0123456789xyz"


def leak(url, method="GET", post=None, asked=()):
    login = entry("https://shop.co.kr/login", 1, "POST", asked=[("cookie", f"session={COOKIE}")],
                  post={"mimeType": "application/json", "text": '{"password": "hunter22x"}'})
    report = analyze(har(login, entry(url, 2, method, post=post, asked=asked)))
    words = as_text(report) + "".join(m.url + "".join(talk(m, secret_values(report))) for m in report.messages)
    assert COOKIE not in words and "hunter22x" not in words
    found = titles(report)
    assert "kim@a.test" not in words or "이메일 주소가 다른 사이트로 전송됨" not in found
    return found


def test_sites():
    assert site("www.shop.co.kr:443") == site("api.shop.co.kr") == "shop.co.kr" != site("evil.co.kr")
    assert site("a.b.example.com") == "example.com" and site("[::1]:5000") == "::1" and site("127.0.0.1:80") == "127.0.0.1"


@pytest.mark.parametrize("value", [f"session={COOKIE}", base64.b64encode(f"a=1; session={COOKIE}".encode()).decode()])
def test_stolen_cookie(value):
    title = "로그인 쿠키가 다른 사이트로 전송됨"
    assert title in leak(f"https://evil.test/c?c={value}")
    assert title in leak("https://evil.test/c", "POST", {"mimeType": "application/json", "text": json.dumps({"c": value})})
    assert title not in leak(f"https://api.shop.co.kr/c?c={value}")


def test_password_and_email():
    page = [("referer", "https://shop.co.kr/login")]
    assert "비밀번호가 다른 사이트로 전송됨" in leak("https://track.test/a?x=hunter22x", asked=page)
    assert "비밀번호가 다른 사이트로 전송됨" not in leak("https://www.shop.co.kr/a?x=hunter22x", asked=page)
    # 두 사이트에서 같은 비밀번호를 쓰는 것만으로는 새는 것이 아니다
    assert "비밀번호가 다른 사이트로 전송됨" not in leak(
        "https://other.test/login?password=hunter22x", asked=[("referer", "https://other.test/")])
    assert "이메일 주소가 다른 사이트로 전송됨" in leak("https://track.test/a?u=kim@a.test", asked=page)
    assert "이메일 주소가 다른 사이트로 전송됨" not in leak("https://shop.co.kr/a?u=kim@a.test", asked=page)


def test_referer():
    title = "주소에 담긴 비밀 값이 Referer로 새어 나감"
    assert title in leak("https://cdn.test/a.js", asked=[("referer", f"https://shop.co.kr/reset?token={COOKIE}")])
    assert title not in leak("https://shop.co.kr/a.js", asked=[("referer", f"https://shop.co.kr/reset?token={COOKIE}")])
    assert title not in leak("https://cdn.test/a.js", asked=[("referer", "https://shop.co.kr/reset?page=1234567")])


# ---- 압축 ----

def packed(encoding, data):
    head = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: {encoding}\r\nContent-Length: {len(data)}\r\n\r\n"
    return analyze(pcap(talk_packets(ask("/?q=<script>alert(1)</script>"), head.encode() + data)))


def test_unreadable_encoding_is_reported(monkeypatch):
    monkeypatch.setattr(unzip, "brotli", None)
    report = packed("br", b"xxxx")
    assert "pip install brotli" in "".join(report.notes)
    assert titles(report)["XSS 시도 의심"].verdict == "응답만으로는 알 수 없음"
    assert not analyze(pcap(talk_packets(ask(), answer(body="hi")))).notes


@pytest.mark.parametrize("encoding,tool", [("gzip", gzip), ("br", unzip.brotli), ("zstd", unzip.zstd)])
def test_reads_encoding(encoding, tool):
    if tool is None:
        pytest.skip("이 압축을 읽는 도구가 없음")
    page = b"<p><script>alert(1)</script></p>" * 50
    report = packed(encoding, tool.compress(page))
    assert titles(report)["XSS 시도 의심"].verdict == "통했을 가능성 큼" and not report.notes
    assert unzip.unzip(tool.compress(page), encoding, 10_000) == (page, True)
    bomb = unzip.unzip(tool.compress(bytes(50_000_000)), encoding, 1000)
    assert len(bomb[0]) == 1000 and not bomb[1]
    assert unzip.unzip(tool.compress(page)[:-5], encoding, 10_000)[1] is False
    assert unzip.unzip(b"\xff" * 50, encoding, 1000) is None


def test_cookie_posted_inside_the_same_site():
    title = "로그인 쿠키가 같은 사이트의 입력값으로 올라감"
    whole = f"theme=dark; session={COOKIE}"
    form = {"mimeType": "application/x-www-form-urlencoded", "text": "body=" + whole.replace("=", "%3D").replace("; ", "%3B+")}
    assert title in leak("https://shop.co.kr/reviews", "POST", form)
    assert title in leak(f"https://api.shop.co.kr/log?m={base64.b64encode(whole.encode()).decode()}")
    # 쿠키와 같은 값을 폼에도 넣는 CSRF 확인 방식은 알리지 않는다.
    assert title not in leak("https://shop.co.kr/reviews", "POST", {"mimeType": "application/json", "text": json.dumps({"csrf": COOKIE})})
    assert title not in leak(f"https://evil.test/c?c=session={COOKIE}")


def test_attack_evidence_hides_a_stolen_cookie():
    found = leak(f"https://shop.co.kr/r?b=%3Cscript%3Ealert(1)%3C/script%3E%3B%20session%3D{COOKIE}")
    assert "XSS 시도 의심" in found  # leak()이 쿠키 값이 보고서에 없는지 확인한다
    assert "명령어 주입 시도 의심" not in leak(f"https://shop.co.kr/r?b=a%3D1%3B%20cat%20%3B%20session%3D{COOKIE}")
