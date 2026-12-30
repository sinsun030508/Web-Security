import base64
import random
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.dns_tool import SAMPLES, look_dns, read_records


def key(size):
    made = rsa.generate_private_key(65537, size).public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(made).decode()


GOOD = key(2048)


def titles(text):
    return [i.title for r in look_dns(text)[0] for i in r.issues]


@pytest.mark.parametrize("text,wanted", [
    ("v=spf1 include:_spf.google.com -all", []), ("v=spf1 -all", []), ("v=spf1 mx a:mail.a.test ip4:8.8.8.0/24 ip6:2001:4860::/32 ~all", []), ("v=spf1 redirect=_spf.a.test", []), ("v=spf1 a/24 mx/28 exists:%{i}.a.test ~all", []),
    ("v=spf1 +all", ["누구나 보낼 수 있음"]), ("v=spf1 all", ["누구나 보낼 수 있음"]), ("v=spf1 mx ?all", ["막지 않는 설정"]), ("v=spf1 mx", ["끝이 없는 설정"]), ("v=spf1 ptr -all", ["쓰지 말라고 하는 ptr"]),
    ("v=spf1 ip4:0.0.0.0/0 -all", ["너무 넓은 범위"]), ("v=spf1 ip4:8.0.0.0/12 -all", ["너무 넓은 범위"]), ("v=spf1 ip4:192.168.0.5 -all", ["내부망 주소"]), ("v=spf1 ip4:300.1.1.1 -all", ["잘못 적은 부분"]), ("v=spf1 ip4:2001:db8::1 -all", ["잘못 적은 부분"]),
    ("v=spf1 includ:a.test -all", ["잘못 적은 부분"]), ("v=spf1 -all mx", ["all 뒤에 적은 것은 쓰이지 않음"]), ("v=spf1 " + "include:a.test " * 11 + "-all", ["조회가 너무 많음"]),
    ("v=DMARC1; p=reject; rua=mailto:a@a.test", []), ("v=DMARC1; p=none; rua=mailto:a@a.test", ["지켜보기만 하는 정책"]), ("v=DMARC1; p=reject", ["보고서를 받지 않음"]), ("v=DMARC1; rua=mailto:a@a.test", ["정책이 없거나 틀림"]),
    ("v=DMARC1; p=reject; sp=none; rua=mailto:a@a.test", ["하위 도메인이 더 약함"]), ("v=DMARC1; p=reject; pct=20; rua=mailto:a@a.test", ["일부에만 적용"]), ("v=DMARC1; p=reject; t=y; rua=mailto:a@a.test", ["시험 중"]),
    (f"v=DKIM1; k=rsa; p={GOOD}", []), ("v=DKIM1; p=", []), (f"k=rsa; p={key(1024)}", ["짧은 키"]), (f"v=DKIM1; p={GOOD[:200]}", ["읽을 수 없는 키"]), (f"v=DKIM1; h=sha1; t=y; p={GOOD}", ["SHA-1만 허락", "시험 중 표시"]),
    ("v=DKIM1; k=ed25519; p=" + base64.b64encode(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()).decode(), []),
], ids=map(str, range(31)))
def test_records(text, wanted):
    assert titles(text) == wanted


def test_fixed_records_are_fixed():
    for text in ("v=spf1 mx +all", "v=spf1 mx all", "v=spf1 mx ?all", "v=spf1 mx", "v=spf1 ptr mx -all", "v=DMARC1; p=none; rua=mailto:a@a.test", "v=DMARC1; p=reject; pct=20; rua=mailto:a@a.test", "v=DMARC1; p=reject", "v=DMARC1; p=x; rua=mailto:a@a.test"):
        issue, = look_dns(text)[0][0].issues
        assert titles(issue.good) == [], issue.good


NSLOOKUP = f'''서버:    dns.test
Address:  10.0.0.1

권한 없는 응답:
a.test\ttext =

\t"v=spf1 include:_spf.google.com "
\t"-all"
a.test\ttext =

\t"google-site-verification=abc"
s1._domainkey.a.test\ttext =

\t"v=DKIM1; k=rsa; p={GOOD[:200]}"
\t"{GOOD[200:]}"
'''


def test_reads_what_people_paste():
    assert read_records(NSLOOKUP) == [("a.test", "v=spf1 include:_spf.google.com -all"), ("s1._domainkey.a.test", f"v=DKIM1; k=rsa; p={GOOD}")] and titles(NSLOOKUP) == []
    assert read_records('a.test. 300 IN TXT "v=spf1 mx " "-all"') == [("a.test", "v=spf1 mx -all")]
    assert read_records('"v=spf1 -all"\n"google-site-verification=abc"\n"v=DMARC1; p=none"') == [("", "v=spf1 -all"), ("", "v=DMARC1; p=none")]
    assert read_records('_dmarc IN TXT ( "v=DMARC1; "\n "p=none" )') == [("_dmarc", "v=DMARC1; p=none")]
    assert read_records("; a.test. IN TXT\n안녕 v=spf1") == []


def test_two_records_and_caa():
    assert titles('a.test. IN TXT "v=spf1 -all"\na.test. IN TXT "v=spf1 mx -all"') == ["SPF가 2개"]
    records, results = look_dns('a.test. IN CAA 0 issue "letsencrypt.org"\na.test. IN CAA 0 issuewild ";"\na.test. IN CAA 0 iodef "mailto:a@a.test"')
    assert len(records) == 1 and results == [] and [f[1] for f in records[0].facts] == ["letsencrypt.org만 인증서를 발급할 수 있습니다.", "아무도 발급하지 못합니다.", "허락하지 않은 발급 신청이 오면 알릴 곳입니다."]


@pytest.mark.parametrize("policy,severity", [("reject", "낮음"), ("quarantine", "중간"), ("none", "높음")])
def test_verdict_joins_records_of_one_domain(policy, severity):
    _records, results = look_dns(f'a.test. IN TXT "v=spf1 -all"\n_dmarc.a.test. IN TXT "v=DMARC1; p={policy}"\nb.test. IN TXT "v=spf1 -all"')
    assert [(name, s) for name, s, _why in results] == [("a.test", severity), ("b.test", "")]


def test_broken_and_large():
    dice = random.Random(6)
    bits = ['"', "v=spf1 ", "v=DMARC1;", "v=DKIM1; p=", "p=", ";", "=", " IN TXT ", " text =\n", "\n", "a.test ", "ip4:", "/", "all", "+", "0 issue ", "é", "\0", "(", "\\", "1", "redirect="]
    for _ in range(4000):
        look_dns("".join(dice.choice(bits) for _ in range(dice.randint(0, 12))))
    began = time.perf_counter()
    for text in ('"' * 100_000, '\\"\\a' * 25_000, "v=spf1 " + "a " * 50_000, "a." * 50_000, "v=DMARC1;" * 11_000, "0 issue " * 12_000, "v=spf1 " * 14_000, "a text =\n" * 11_000, " " * 100_000):
        look_dns(text)
        tool_for_text(text)
    assert time.perf_counter() - began < 8


def test_page(client):  # noqa: F811
    page = send(client, "/tools/dns", sample="weak").text
    assert "막지 않습니다" in page and "p=quarantine" in page and "읽을 수 없는 키" in page
    page = send(client, "/tools/dns", sample="good").text
    assert "거부됩니다" in page and "고친 모양</span>" not in page
    assert "찾지 못했습니다" in send(client, "/tools/dns", text="안녕").text
    assert "<b>x" not in send(client, "/tools/dns", text="v=spf1 <b>x</b> -all").text
    assert all(tool_for_text(text) == "dns_tool" for _label, text in SAMPLES.values()) and tool_for_text(NSLOOKUP) == "dns_tool" and tool_for_text("v=spf1 -all") == "dns_tool"
    assert "/tools/dns" in client.get("/tools").text


def test_names_left_behind():
    text = "event.shop.example. 300 IN CNAME my-shop.github.io.\nwww.shop.example. 300 IN CNAME shop.example.\nold.shop.example canonical name = shop.azurewebsites.net.\n"
    assert [(r.name, bool(r.issues)) for r in look_dns(text)[0]] == [("event.shop.example", True), ("www.shop.example", False), ("old.shop.example", True)]
    assert tool_for_text(text) == "dns_tool" and look_dns(text)[1] == []
