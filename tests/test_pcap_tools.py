import io
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from test_pcap_auto import ATTACK, client, pcap, post, talk_packets  # noqa: F401

from lab.pcap_auto import analyze
from lab.pcap_block import RULES, attackers, nftables, suricata, windows
from lab.pcap_challenge import mark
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
        f'alert {t} (msg:"LAB {n}"; {o} sid:{i + 1}; rev:1;)' for i, (t, n, o) in enumerate(every)))
    run = subprocess.run(["suricata", "-S", "lab.rules", "-r", str(Path("lab/captures/sample-attack.pcap").resolve()),
                          "-k", "none", "-l", "."], cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0 and " E: " not in run.stderr + run.stdout, run.stderr + run.stdout
    log = (tmp_path / "fast.log").read_text()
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
