import io

from test_pcap_auto import client, send  # noqa: F401

from lab.case_study3 import THIEF, capture
from lab.case_study4 import CLUES
from lab.together import as_text, clock, look_together

WEB, LOGIN = CLUES[0][2].encode(), CLUES[1][2].encode()


def test_joins_the_same_address():
    looked = look_together([("access.log", WEB), ("auth.log", LOGIN)])
    person, = looked.people
    assert person.ip == "203.0.113.77" and person.kinds == ["웹", "SSH"]
    texts = [s.text for s in person.steps]
    assert texts.index("숨겨야 할 파일이 열림") < texts.index("로그인 2번 틀림") < texts.index("deploy 계정으로 로그인") < texts.index("새 계정이 생김")
    assert clock(person.steps[-1].ts, 9) == "2026-12-29 02:14:50" and "2026년" in looked.notes[0]


def test_time_zone_and_year():
    utc = look_together([("access.log", WEB), ("auth.log", LOGIN)], 0)
    assert clock(utc.people[0].steps[-1].ts, 0) == "2026-12-29 02:14:50"
    january = LOGIN.replace(b"Dec 2", b"Jan  ").replace(b"Jan  9", b"Jan  9")
    web = WEB.replace(b"28/Dec/2026", b"08/Jan/2027")
    assert "2027년" in look_together([("a.log", web), ("auth.log", january)]).notes[0]
    dated = b"2026-12-28T00:01:44+00:00 web1 sshd[1]: Accepted password for root from 203.0.113.77 port 1 ssh2\n"
    looked = look_together([("access.log", WEB), ("auth.log", dated)], 0)
    assert not looked.notes and clock(looked.people[0].steps[-1].ts, 9) == "2026-12-28 09:01:44"
    assert look_together([("auth.log", LOGIN)]).files  # 견줄 기록이 없어도 된다


def test_capture_and_problems():
    looked = look_together([("a.pcap", capture()), ("x.txt", b"hello"), ("access.log", WEB)])
    assert {p.ip for p in looked.people} == {THIEF, "203.0.113.77"} and looked.problems[0][0] == "x.txt"
    assert any("떨어져" in n for n in looked.notes) and "b7e2f0a94c1d" not in as_text(looked, 9)
    assert look_together([("a.pcap", b"\xd4\xc3\xb2\xa1broken")]).problems


def test_page(client):  # noqa: F811
    page = send(client, "/logs/together", sample="1").text
    assert "기록 2곳에 나옴" in page and "숨겨야 할 파일이 열림" in page
    files = [(io.BytesIO(WEB + b"\n" * 600_000), "access.log"), (io.BytesIO(LOGIN), "auth.log")]
    text = send(client, "/logs/together", files=files, format="txt", zone="9")
    assert "attachment" in text.headers["Content-Disposition"] and "[SSH] (높음) 새 계정이 생김" in text.text
    assert "골라 주세요" in send(client, "/logs/together", zone="x").text and "/logs/together" in client.get("/tools").text
    big = send(client, "/logs/login", file=(io.BytesIO(LOGIN + b"\n" * 600_000), "auth.log"))
    assert big.status_code == 200 and "들어온 뒤에 한 일" in big.text
