import io
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from test_pcap_auto import ATTACK, client, pcap, post, talk_packets  # noqa: F401

from lab import detect
from lab.pcap_auto import analyze
from lab.pcap_block import RULES, attackers, nftables, suricata, windows
from lab.pcap_challenge import mark
from lab.pcap_from_lab import CASES, lab_capture
from lab.pcap_quiz import make_quiz


def test_block_rules_from_attack_sample():
    report = analyze(ATTACK)
    assert attackers(report) == ["10.0.0.66"]
    assert "-RemoteAddress 10.0.0.66 " in windows(["10.0.0.66"])[0] and "ip6 saddr ::2" in nftables(["::2"])[-1]
    rules = suricata(report)
    assert len({re.search(r"sid:(\d+)", r).group(1) for r in rules}) == len(rules) >= 8
    assert not nftables([])


@pytest.mark.skipif(not shutil.which("suricata"), reason="Suricata가 설치된 곳에서만 확인")
def test_suricata_accepts_and_matches(tmp_path):
    every = [rule for _word, rules in RULES for rule in rules]
    (tmp_path / "lab.rules").write_text("\n".join(
        f'alert {t} (msg:"LAB {n}"; {o} sid:{i + 1}; rev:1;)' for i, (t, n, o) in enumerate(every)), "utf-8")
    run = subprocess.run(["suricata", "-S", "lab.rules", "-r", str(Path("lab/captures/sample-attack.pcap").resolve()),
                          "-k", "none", "-l", "."], cwd=tmp_path, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert run.returncode == 0 and " E: " not in run.stderr + run.stdout, run.stderr + run.stdout
    log = (tmp_path / "fast.log").read_text("utf-8")
    for name in ("SQL injection", "XSS", "Path traversal", "Command injection", "Password guessing", "Port scan",
                 "Password sent over HTTP"):
        assert name in log, name


def test_quiz_answers_and_marking():
    report = analyze(ATTACK)
    quiz = make_quiz(report)
    assert len(quiz) == 10 and all(q[1] and q[1][0] for q in quiz)
    right = mark(quiz, {f"a{i}": q[1][-1] for i, q in enumerate(quiz)})
    assert right["score"] == 10 and mark(quiz, {})["score"] == 0
    assert "practice-pass" not in str(quiz)
    assert make_quiz(analyze(pcap([b"\0" * 30]))) == []


def test_pages(client):  # noqa: F811
    resp = client.post("/packets/auto", data={"csrf_token": client.token, "file": (io.BytesIO(ATTACK), "a.pcap")})
    assert "이 캡처로 문제 풀기" in client.get(resp.location).text
    assert "아직 아닙니다" in client.get(resp.location + "/quiz?a0=x").text
    page = client.get(resp.location + "/rules").text
    assert "New-NetFirewallRule" in page and "LAB SQL injection" in page
    rules = client.get(resp.location + "/rules?format=rules")
    assert "attachment" in rules.headers["Content-Disposition"] and rules.text.count("sid:") >= 8
    assert client.get("/packets/auto/report/x/quiz").status_code == client.get("/packets/auto/report/x/rules").status_code == 404


def test_page_diff(client):  # noqa: F811
    before = '<form method="post"></form>\n<button onclick="a()">x</button>'
    after = '<form method="post"><input type="hidden" name="csrf_token" value="x"></form>\n<script>eval(x)</script>\n<button onclick="a()">x</button>'
    page = client.post("/page/diff", data={"csrf_token": client.token, "before": before, "after": after}).text
    fixed, added, same = (page.index(f"<h2>{t}") for t in ("사라진 문제", "새로 생긴 문제", "그대로 남은 문제"))
    assert fixed < page.index("CSRF 토큰이 없는 폼") < added < page.index("글자를 코드로 실행함") < same < page.index("HTML 안에 스크립트가")
    assert "두 칸에 모두" in client.post("/page/diff", data={"csrf_token": client.token}).text
    assert client.get("/page/diff").status_code == 200


# 값만 봐서는 평소 요청과 다르지 않아 자동으로 찾지 못하는 실습
UNSEEN = {"order", "errors", "hpp", "logforge", "csvi", "ssrfip", "method", "enum", "tabnab", "cachepoison"}


@pytest.mark.parametrize("key", CASES)
def test_lab_captures(key):
    before = len(detect.EVENTS)
    report = analyze(lab_capture(key))
    count = 6 if key == "board" else 4
    assert len(report.messages) == count and all(200 <= m.status < 400 for m in report.messages)
    assert [m.path.split("/")[1] for m in report.messages] == ["vulnerable"] * (count // 2) + ["safe"] * (count // 2)
    assert "Scanner" not in str(report.messages) and len(detect.EVENTS) == before
    verdicts = {(f.title, "안" if "/safe/" in f.where else "취"): f.verdict for f in report.findings if f.actor}
    if key in ("search", "blacklist", "board"):
        assert verdicts == {("XSS 시도 의심", "취"): "통했을 가능성 큼", ("XSS 시도 의심", "안"): "막힌 것으로 보임"}
    elif key == "role":
        assert "권한이 쿠키에 그대로 적혀 있음" in {f.title for f in report.findings}
    elif key in UNSEEN:
        assert not verdicts
    else:
        assert verdicts
    assert ("통했을 가능성 큼" in [v for (_t, side), v in verdicts.items() if side == "안"]) is False


def test_lab_capture_pages(client):  # noqa: F811
    assert client.get("/packets/labs").text.count(">내려받기<") == len(CASES)
    assert client.get("/packets/labs/search.pcap").data[:4] == b"\xd4\xc3\xb2\xa1"
    assert client.get("/packets/labs/nope.pcap").status_code == 404
    resp = client.post("/packets/labs", data={"csrf_token": client.token, "lab": "search"})
    assert "XSS 시도 의심" in client.get(resp.location).text
    assert client.post("/packets/labs", data={"csrf_token": client.token, "lab": "x"}).status_code == 404


def test_id_sweep_and_hosts():
    def visit(name, count):
        raws = []
        for n in range(count):
            raws += talk_packets(f"GET /order?{name}={1000 + n} HTTP/1.1\r\nHost: t.test\r\n\r\n".encode(),
                                 b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", sport=50000 + n)
        return analyze(pcap(raws))
    found, = visit("id", 12).findings
    assert found.title == "번호를 바꿔 가며 자료 열기 의심" and len(found.frames) == 12
    assert visit("id", 5).findings == visit("page", 12).findings == []
    server = visit("id", 2).hosts[0]
    assert server[0] == "10.0.0.20" and server[1] == "안쪽 네트워크" and server[4] == [80]
