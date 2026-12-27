"""DNS 질의 기록. dnsmasq 2.91, BIND 9.18, Unbound 1.19를 돌려 나온 줄로 형식을 맞췄다."""

import io
import json
from datetime import datetime, timezone

import pytest
from test_code_check import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.dns_log import dnsmasq_line, look_dns, looks_random, owner_of, sample_dns_log
from lab.fire_log import sample_fire_log, sample_flow_log
from lab.together import as_text, look_together

REAL = {
    "dnsmasq(Pi-hole, 공유기)": """\
Dec 26 05:02:20 dnsmasq[28060]: started, version 2.91 cachesize 150
Dec 26 05:02:22 dnsmasq[28060]: 1 127.0.0.1/35174 query[A] shop.example from 127.0.0.1
Dec 26 05:02:22 dnsmasq[28060]: 1 127.0.0.1/35174 forwarded shop.example to 127.0.0.1#5402
Dec 26 05:02:22 dnsmasq[28060]: 1 127.0.0.1/35174 reply shop.example is 192.168.0.9
Dec 26 05:02:22 dnsmasq[28060]: 2 127.0.0.1/56493 query[TXT] nope.shop.example from 127.0.0.1
Dec 26 05:02:22 dnsmasq[28060]: 2 127.0.0.1/56493 reply nope.shop.example is NXDOMAIN
Dec 26 05:02:22 dnsmasq[28060]: 3 127.0.0.1/40457 config error is REFUSED (EDE: not ready)
""",
    "BIND": """\
26-Dec-2026 05:02:22.027 client @0x7f79d8006c68 127.0.0.1#58951 (shop.example): query: shop.example IN A +E(0) (127.0.0.1)
26-Dec-2026 05:02:22.027 queries: info: client @0x7f79dc0033d8 127.0.0.1#55445 (nope.shop.example): query: nope.shop.example IN TXT +E(0) (127.0.0.1)
""",
    "Unbound": """\
Dec 26 05:02:20 unbound[28061:0] notice: init module 0: subnetcache
Dec 26 05:02:22 unbound[28061:0] info: 127.0.0.1 shop.example. A IN
Dec 26 05:02:22 unbound[28061:0] info: 127.0.0.1 shop.example. A IN NOERROR 0.000000 1 46
[1766725342] unbound[28061:0] info: 127.0.0.1 nope.shop.example. TXT IN
Dec 26 05:02:22 unbound[28061:0] info: 127.0.0.1 nope.shop.example. TXT IN NXDOMAIN 0.000000 1 35
""",
    "AWS Route 53": "\n".join(json.dumps({"version": "1.1", "query_timestamp": "2026-12-26T05:02:22Z", "query_name": name, "query_type": kind, "rcode": code, "srcaddr": "127.0.0.1"})
                              for name, kind, code in (("shop.example.", "A", "NOERROR"), ("nope.shop.example.", "TXT", "NXDOMAIN"))),
}


@pytest.mark.parametrize("source", REAL)
def test_real_shapes(source):
    looked = look_dns(REAL[source])
    assert looked.source == source and sorted((e.name, e.kind) for e in looked.events) == [("nope.shop.example", "TXT"), ("shop.example", "A")]
    assert looked.skipped == 0 and tool_for_text(REAL[source]) == "dns_log"
    assert source == "BIND" or ("없는 이름", 1) in looked.counts


def titles(rows):
    return {f.title: f.severity for f in look_dns("\n".join(rows)).findings}


CARRIED, RANDOM, INWARD, RHYTHM = "이름에 자료를 실어 내보내는 것으로 보임", "무작위로 만든 이름을 찾아다님", "바깥의 이름이 안쪽 주소를 가리킴", "한 기기만 같은 이름을 일정하게 물음"


def test_sample(client):  # noqa: F811
    assert [f.title for f in look_dns(sample_dns_log()).findings] == [CARRIED, RANDOM, "암호 화폐를 캐는 곳의 이름을 물음"]
    page = send(client, "/logs/dns", file=(io.BytesIO(sample_dns_log().encode()), "<i>.log")).text
    assert "sev-높음" in page and "<i>.log" not in page and "찾지 못했습니다" in send(client, "/logs/dns", text="hello").text
    assert "할 일" in send(client, "/logs/dns", sample="1", format="txt").text


def test_ordinary_names_are_quiet():
    def many(tail, make):
        return [dnsmasq_line(f"Dec 28 09:{n:02d}:0{n % 7}", make(n) + tail, "10.0.0.5", "198.51.100.1") for n in range(50)]
    assert titles(many(".avqs.mcafee.com", lambda n: f"{n:040x}")) == {}  # 백신은 파일을 이렇게 확인한다
    assert titles(many(".example", lambda n: f"shop-{n}-long-but-readable-name")) == {}
    assert titles(many(".shop.example", lambda n: f"page{n}")) == {}
    assert titles(many(".carry.example", lambda n: f"{n:040x}")) == {CARRIED: "높음"}


def test_random_names():
    assert all(looks_random(w) for w in ("blxngbxxbgnxl", "a8f3k2q9z1x7")) and not any(looks_random(w) for w in ("googleapis", "kakaocorp", "coupangcdn", "naverpay", "cloudflare-dns", "doubleclick", "googletagmanager", "xn--3e0b707e"))
    names = ["".join("bcdfghjklm"[(n * 3 + i * i + i * n) % 10] for i in range(14)) for n in range(12)]
    assert titles(dnsmasq_line("Dec 28 09:00:00", f"{w}.example", "10.0.0.5", "NXDOMAIN") for w in names) == {RANDOM: "높음"}
    assert titles(dnsmasq_line("Dec 28 09:00:00", f"{w}.example", "10.0.0.5") for w in names) == {RANDOM: "중간"}


def test_inward_and_rhythm():
    def told(name, *values):
        return [dnsmasq_line("Dec 28 09:00:00", name, "10.0.0.5", value) for value in values]
    assert titles(told("a.example", "203.0.113.5", "192.168.0.1")) == {INWARD: "중간"} and titles(told("a.example", "192.168.0.1")) == {INWARD: "낮음"}
    assert titles(told("nas.lan", "192.168.0.1")) == titles(told("ad.example", "0.0.0.0")) == titles(told("a.example", "203.0.113.5")) == {}
    steady = [dnsmasq_line(f"Dec 28 09:{n * 4:02d}:00", "beacon.example", "10.0.0.5") for n in range(14)]
    other = [dnsmasq_line("Dec 28 09:01:00", "shop.example", "10.0.0.6")]
    assert titles(steady + other) == {RHYTHM: "낮음"} and titles(steady + [dnsmasq_line("Dec 28 09:01:00", "beacon.example", "10.0.0.6")]) == {}


def test_owner():
    assert owner_of("a.b.shop.co.kr") == "shop.co.kr" and owner_of("a.shop.example") == "shop.example" and owner_of("nas") == "nas"


def test_together_with_the_firewall():
    looked = look_together([("ufw.log", sample_fire_log().encode()), ("dns.log", sample_dns_log().encode()), ("flow.log", sample_flow_log().encode())])
    assert not looked.problems and {kind for _n, kind, _a, _b in looked.files} == {"방화벽", "DNS"} and len(looked.notes) == 2 and "2026년" in looked.notes[0]
    thief = next(p for p in looked.people if p.ip == "203.0.113.91")
    texts = [s.text for s in thief.steps]
    assert texts.index("접속 1번 막힘") < texts.index("막히던 접속이 통과함") and "[방화벽] (높음) 접속 1번 통과 - 6379번(Redis)" in as_text(looked, 9)


def test_infected_machine_joins_by_its_inside_address():
    from lab import case_study36 as case
    person, = look_together([("wall.log", case.WALL.encode()), ("dns.log", case.NAMES.encode())]).people
    assert person.ip == case.PC and person.kinds == ["방화벽", "DNS"]


def test_written_times():
    from lab.login_log import Reader
    given = ("2026-12-26T05:02:22Z", "2026-12-26T05:02:22.123456789Z", "2026-12-26T14:02:22.5+0900", "2026-12-26T14:02:22+09:00", "2026-12-26 05:02:22")
    assert {Reader().time(t) for t in given} == {datetime(2026, 12, 26, 5, 2, 22, tzinfo=timezone.utc).timestamp()}
