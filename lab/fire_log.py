"""방화벽 기록 살펴보기: ufw와 iptables의 커널 기록, AWS VPC 흐름 기록, 윈도우의 pfirewall.log에서 두드린 주소와 수상하게 나간 접속을 찾는다.

기록에는 주소와 포트만 있고 내용은 없다. 그래서 무엇을 했는지는 말하지 않고, 확인할 곳을 알려 준다.
"""

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache

from flask import Response, render_template, request

from lab.log_check import MAX_LINES, MAX_LOG, line_list, unpack
from lab.login_log import Reader, inside
from lab.pcap_base import Findings, clean
from lab.pcap_block import nftables, windows
from lab.port_tool import PORTS

KERNEL = re.compile(r"(?:(?P<at>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S{0,20}) )?(?P<head>[^=]{0,300}?)\b(?P<fields>IN=\S{0,40} OUT=.{0,1500})")
FIELD = re.compile(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT|LEN)=(\S{0,60})")
BLOCKED, PASSED = re.compile(r"BLOCK|DROP|DENY|DENIED|REJECT", re.I), re.compile(r"ALLOW|ACCEPT|PASS", re.I)
FLOW = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status".split()
PROTO = {"6": "tcp", "17": "udp", "1": "icmp", "TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "58": "icmp", "ICMPv6": "icmp"}
MINING = {3333, 4444, 5555, 7777, 9999, 14433, 14444, 45700}
SWEEP, BIG = 10, 500_000_000
KST = timezone(timedelta(hours=9))


@dataclass
class Event:
    no: int
    ts: float
    at: str
    allowed: bool
    proto: str
    src: str
    dst: str
    sport: int
    dport: int
    size: int = 0


@dataclass
class Looked:
    name: str
    kind: str
    period: str
    findings: list
    counts: list
    knocked: list  # 많이 막힌 주소
    ports: list  # 많이 두드린 포트
    rules: list
    skipped: int = 0
    truncated: bool = False
    notes: list = field(default_factory=list)
    events: list = field(default_factory=list, repr=False)
    dated: bool = False  # 시간대까지 적힌 기록인지


@lru_cache(maxsize=50_000)
def within(ip):
    """안쪽 주소인지. 주소가 아니면 None."""
    try:
        return ipaddress.ip_address(ip).is_loopback or inside(ip)
    except ValueError:
        return None


def number(text):
    return int(text) if text.isascii() and text.isdigit() and len(text) < 16 else 0


def stamp(reader, text):
    """(초, 보여 줄 시각). 해가 없는 기록도 순서는 맞는다."""
    try:
        return reader.time(text), text[:19].replace("T", " ")
    except (ValueError, IndexError, OverflowError):
        return 0.0, clean(text, 25)


def read_kernel(reader, no, row):
    m = KERNEL.match(row)
    if not m:
        return None
    f = dict(FIELD.findall(m["fields"]))
    head = m["head"].rpartition("kernel:")[2]  # 앞에는 서버의 이름이 있다
    verdict = False if BLOCKED.search(head) else True if PASSED.search(head) else None
    if verdict is None or not f.get("SRC") or within(f["SRC"]) is None or within(f.get("DST", "")) is None:
        return None
    ts, at = stamp(reader, m["at"] or "")
    return Event(no, ts, at, verdict, PROTO.get(f.get("PROTO", ""), "기타"), f["SRC"], f["DST"], number(f.get("SPT", "")), number(f.get("DPT", "")), number(f.get("LEN", "")))


def read_table(reader, no, row, names):
    """AWS 흐름 기록과 윈도우 방화벽 기록. 첫 줄이나 #Fields가 칸의 이름이다."""
    f = dict(zip(names, row.split()))
    action = f.get("action", "").upper()
    src, dst = f.get("srcaddr") or f.get("src-ip", ""), f.get("dstaddr") or f.get("dst-ip", "")
    if action not in ("ACCEPT", "REJECT", "ALLOW", "DROP") or within(src) is None or within(dst) is None:
        return None
    if "start" in f:
        ts = float(number(f["start"]))
        at = datetime.fromtimestamp(ts, KST).strftime("%Y-%m-%d %H:%M:%S") if 0 < ts < 1e11 else ""
    else:
        ts, at = stamp(reader, f"{f.get('date', '')} {f.get('time', '')}")
    return Event(no, ts, at, action in ("ACCEPT", "ALLOW"), PROTO.get(f.get("protocol", ""), "기타"), src, dst, number(f.get("srcport") or f.get("src-port", "")), number(f.get("dstport") or f.get("dst-port", "")), number(f.get("bytes") or f.get("size", "")))


def read_log(text):
    """-> (종류, 사건들, 건너뛴 줄 수)"""
    names, kind, events, skipped, reader = None, "", [], 0, Reader()
    for no, row in enumerate(text[:MAX_LOG].splitlines()[:MAX_LINES], 1):
        row = row.strip()[:3000]
        if not row:
            continue
        if row.startswith("#"):
            if row.lower().startswith("#fields:"):
                names, kind = row[8:].split(), "윈도우 방화벽 기록"
            continue
        words = row.split()
        if "srcaddr" in words and "action" in words:
            names, kind = words, "AWS VPC 흐름 기록"
            continue
        event = None
        if "SRC=" in row:
            event = read_kernel(reader, no, row)
            kind = kind or "리눅스 방화벽 기록"
        elif names:
            event = read_table(reader, no, row, names)
        elif len(words) == 14 and words[0].isdigit() and words[13] in ("OK", "NODATA", "SKIPDATA"):
            event = read_table(reader, no, row, FLOW)
            kind = kind or "AWS VPC 흐름 기록"
        if event:
            events.append(event)
        else:
            skipped += 1
    events.sort(key=lambda e: (e.ts, e.no))
    return kind, events, skipped


def is_fire_log(text):
    rows = [row for row in text[:20_000].splitlines() if row.strip()][:40]
    _kind, events, _skipped = read_log("\n".join(rows))
    return bool(events) and len(events) * 3 >= len(rows) - 6


def name_of(port, proto="tcp"):
    known = PORTS.get(port)
    return f"{port}번({known.name})" if known else f"{port}번"


def is_reply(e):
    """먼저 건 접속이 아니라 답으로 나간 것인지. 흐름 기록에는 두 방향이 따로 적힌다."""
    return bool(e.sport and e.dport > e.sport and (e.sport < 1024 or e.sport in PORTS) and (e.dport >= 1024 and e.dport not in PORTS or e.dport > 32767))


def look_fire(text, name="붙여 넣은 기록"):
    kind, events, skipped = read_log(text)
    if not events:
        raise ValueError("방화벽 기록을 찾지 못했습니다. `[UFW BLOCK]`이 적힌 줄이나 AWS VPC 흐름 기록을 넣어 주세요. 방화벽의 규칙은 방화벽 규칙 도구에 넣으세요.")
    out, asked = Findings(), [e for e in events if not is_reply(e)]
    find_sweeps(asked, out)
    find_entries(asked, out)
    find_leaving(asked, events, out)
    find_rhythm(asked, out)
    findings = out.sorted()[:200]
    knocks = Counter(e.src for e in asked if not e.allowed and not within(e.src))
    spots = defaultdict(set)
    for e in asked:
        if not e.allowed and not within(e.src):
            spots[e.dport, e.proto].add(e.src)
    actors = [a for a in dict.fromkeys(f.actor for f in findings if f.actor) if not within(a)][:50]
    looked = Looked(name, kind, f"{events[0].at} ~ {events[-1].at}", findings, [("막음", sum(not e.allowed for e in events)), ("통과", sum(e.allowed for e in events))],
                    [(ip, n, len({e.dport for e in asked if e.src == ip})) for ip, n in knocks.most_common(15)],
                    [(name_of(port, proto), proto, len(who)) for (port, proto), who in sorted(spots.items(), key=lambda s: -len(s[1]))[:15] if port], [], skipped, len(text) > MAX_LOG or text.count("\n") >= MAX_LINES)
    if actors:
        looked.rules = [("윈도우 방화벽 (관리자 PowerShell)", "\n".join(windows(actors)))] if kind.startswith("윈도우") else [("리눅스 nftables", "\n".join(nftables(actors)))]
    looked.events, looked.dated = events, kind.startswith("AWS") or events[0].ts > 0 and bool(re.search(r"\d\dT\S{8,18}(?:Z|[+-]\d\d:?\d\d)", text[:5000]))
    if not any(e.allowed for e in events):
        looked.notes.append("막은 것만 적힌 기록입니다. 통과한 접속은 남지 않으므로, 뚫렸는지는 이 기록만으로는 알 수 없음. 통과한 것도 보려면 `sudo ufw logging medium`으로 바꿉니다.")
    if kind.startswith("AWS"):
        looked.notes.append("시각은 한국 시간으로 바꿔 적었습니다. 흐름 기록은 몇 분씩 모아 적어, 순서와 간격이 조금 다를 수 있습니다.")
    return looked


def find_sweeps(asked, out):
    """여러 포트나 여러 컴퓨터를 차례로 두드린 것. 바깥에서 온 것은 흔하지만, 안에서 시작한 것은 감염된 컴퓨터일 수 있다."""
    ports, hosts = defaultdict(dict), defaultdict(dict)
    for e in asked:
        if e.proto in ("tcp", "udp") and e.dport:
            ports[e.src, e.dst].setdefault(e.dport, e)
            hosts[e.src, e.dport].setdefault(e.dst, e)
    for (src, dst), seen in ports.items():
        if len(seen) >= SWEEP:
            mine = within(src)
            for e in seen.values():
                out.add(("ports", src, dst), e.no, None, severity="높음" if mine else "중간", title="안쪽 컴퓨터가 포트를 훑음" if mine else "포트를 훑음", where=f"{src} → {dst}", actor=src,
                        why=f"한 컴퓨터의 포트 {len(seen)}개를 두드렸습니다. " + ("안에서 시작했으니 이미 들어온 공격자나 감염된 기기일 수 있습니다. 관리용 점검 도구라면 괜찮습니다." if mine else "열린 문을 찾는 첫 단계로, 인터넷에서는 날마다 있는 일입니다. 막힌 것보다 통과한 접속이 있는지가 중요합니다."),
                        fix="그 컴퓨터를 네트워크에서 떼고, 무엇이 실행되고 있는지 봅니다." if mine else "필요한 포트만 열어 두었다면 할 일은 없습니다. 거듭하는 주소는 막습니다.", filter="")
            out.items["ports", src, dst].evidence.append("두드린 포트: " + ", ".join(map(str, sorted(seen)[:20])) + (" …" if len(seen) > 20 else ""))
    for (src, port), seen in hosts.items():
        if len(seen) >= SWEEP and port not in (53, 80, 123, 443):
            mine = within(src)
            for e in seen.values():
                out.add(("hosts", src, port), e.no, None, severity="높음" if mine else "중간", title="안쪽 컴퓨터가 여러 곳을 두드림" if mine else "한 포트로 여러 컴퓨터를 훑음", where=f"{src} → {name_of(port)}", actor=src,
                        why=f"컴퓨터 {len(seen)}대의 {name_of(port)}을 두드렸습니다. " + ("스스로 퍼지는 악성코드가 이렇게 보입니다." if mine else "그 포트의 약점을 노리는 프로그램입니다."),
                        fix="그 컴퓨터를 네트워크에서 떼고 조사합니다. 같은 종류의 기기도 함께 봅니다." if mine else "그 포트가 바깥에 열려 있지 않은지 확인합니다.", filter="")
            passed = sorted({e.dst for e in asked if e.allowed and (e.src, e.dport) == (src, port)})
            out.items["hosts", src, port].evidence.append("통과한 곳: " + (", ".join(passed[:10]) + (f" 외 {len(passed) - 10}곳" if len(passed) > 10 else "") if passed else "없음"))


def risky(e):
    """바깥에서 닿으면 안 되는 포트에 접속이 통과한 것."""
    known = PORTS.get(e.dport)
    return e.allowed and e.proto in ("tcp", "udp") and not within(e.src) and not is_reply(e) and (e.dport == 445 or bool(known and known.severity == "높음"))


def find_entries(asked, out):
    """바깥에서 안으로 들어온 것 가운데 막히다가 통과했거나, 바깥에 열려 있으면 안 되는 포트."""
    refused, told = {}, set()
    for e in asked:
        if within(e.src) or e.proto not in ("tcp", "udp"):
            continue
        spot = e.src, e.dst, e.dport, e.proto
        if not e.allowed:
            refused.setdefault(spot, e)
            continue
        known = PORTS.get(e.dport)
        if spot in refused and refused[spot].ts < e.ts and spot not in told:
            told.add(spot)
            out.add(("opened", *spot), e.no, f"{refused[spot].at} 막음\n{e.at} 통과", severity="높음" if known and known.severity == "높음" else "중간", title="막히던 접속이 통과함", where=f"{e.src} → {e.dst} {name_of(e.dport)}", actor=e.src,
                    why="같은 접속이 처음에는 막혔는데 나중에는 통과했습니다. 그 사이에 방화벽 규칙이 바뀌었다는 뜻입니다.", fix="누가 언제 규칙을 바꿨는지 찾습니다. 모르는 일이면 규칙을 되돌리고, 통과한 뒤에 한 일을 조사합니다.", filter="")
        if risky(e):
            out.add(("exposed", e.dst, e.dport), e.no, f"{e.at} {e.src}", severity="높음", title="인터넷에서 열면 안 되는 포트에 접속함", where=f"{e.dst} {name_of(e.dport)}",
                    why=f"{known.why} 접속이 통과했다는 것까지만 알 수 있고, 로그인했는지는 이 기록만으로는 알 수 없음.", fix="방화벽에서 이 포트를 회사나 VPN의 주소에만 엽니다. 그 프로그램의 로그인 기록에서 이 주소들을 찾습니다.", filter="")


def find_leaving(asked, events, out):
    for e in asked:
        if not e.allowed or not within(e.src) or within(e.dst):
            continue
        if e.dport == 445 and e.proto == "tcp":
            out.add(("smb-out", e.src, e.dst), e.no, e.at, severity="높음", title="인터넷의 파일 서버에 접속함", where=f"{e.src} → {e.dst} 445번", why="윈도우는 바깥의 파일 서버에 접속할 때 지금 로그인한 사람의 정보를 저절로 보냅니다. 메일의 그림이나 문서로 이렇게 만들 수 있습니다.",
                    fix="그 컴퓨터를 쓰는 사람의 비밀번호를 바꾸고, 인터넷으로 나가는 445번을 막습니다.", filter="")
        elif e.dport in MINING and e.proto == "tcp":
            out.add(("mining", e.src, e.dst, e.dport), e.no, e.at, severity="중간", title="채굴에 자주 쓰는 포트로 나감", where=f"{e.src} → {e.dst} {e.dport}번", why="암호 화폐를 캐는 프로그램이나 침투 도구가 자주 쓰는 번호입니다. 번호만으로는 확실하지 않습니다.",
                    fix="그 컴퓨터에서 `ss -tnp`로 어떤 프로그램이 접속했는지 봅니다. 모르는 프로그램이면 떼어 놓고 조사합니다.", filter="")
    sent, first = Counter(), {}
    for e in events:
        if e.allowed and within(e.src) and not within(e.dst):
            key = (e.src, e.dst, e.sport if is_reply(e) else 0)
            sent[key] += e.size
            first.setdefault(key, e)
    for (src, dst, served), size in sent.items():
        known = PORTS.get(served)
        data = bool(known and known.severity == "높음")
        if size >= (BIG // 10 if data else BIG) and served not in (80, 443):
            e = first[src, dst, served]
            out.add(("big", src, dst, served), e.no, f"{e.at}부터 모두 {size / 1_000_000:,.0f}MB", severity="높음" if data else "중간", title="데이터베이스에서 많은 자료가 나감" if data else "많은 자료가 바깥으로 나감", where=f"{src} → {dst}" + (f", {name_of(served)}의 답" if served else f" {name_of(e.dport)}"), actor=dst if data else "",
                    why="한 곳으로 나간 양이 평소보다 큰지 보세요. 백업이나 영상 올리기도 이렇게 보이므로, 받는 곳이 아는 곳인지가 중요합니다.", fix="받는 주소의 주인을 확인합니다. 모르는 곳이면 그 접속을 끊고, 어떤 자료가 나갔는지 찾습니다.", filter="")


def steady(times):
    """간격이 일정하면 그 간격(초), 아니면 0."""
    gaps = [b - a for a, b in zip(times, times[1:])]
    middle = sum(gaps) / max(len(gaps), 1)
    return middle if gaps and min(gaps) >= 20 and all(abs(g - middle) <= middle * 0.1 for g in gaps) else 0


def find_rhythm(asked, out):
    """같은 곳으로 일정한 간격을 두고 나가는 접속."""
    groups = defaultdict(list)
    for e in asked:
        if e.allowed and e.ts and within(e.src) and not within(e.dst) and e.dport not in (53, 123):
            groups[e.src, e.dst, e.dport].append(e)
    for (src, dst, port), rows in groups.items():
        if len(rows) >= 10 and (middle := steady([e.ts for e in rows])):
            out.add(("rhythm", src, dst, port), rows[0].no, f"{len(rows)}번, 약 {middle:,.0f}초마다", severity="낮음", title="일정한 간격으로 바깥에 접속함", where=f"{src} → {dst} {name_of(port)}",
                    why="악성코드가 명령을 받으러 가는 모습과 같지만, 업데이트 확인이나 감시 프로그램도 똑같이 보입니다.", fix="받는 주소가 아는 서비스인지 확인하고, 모르는 곳이면 어떤 프로그램이 접속하는지 봅니다.", filter="")


def as_text(looked):
    lines = [f"방화벽 기록 보고서: {looked.name}", f"{looked.kind}, {looked.period}", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}", f"   기록의 줄: {line_list(f.frames)}", *(f"   {row}" for part in f.evidence for row in part.split("\n")), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join([*lines, *(looked.findings and [] or ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]), *looked.notes]).replace("`", "")


def ufw_line(at, action, src, dst, dport, sport=51000, out=False, proto="TCP"):
    face = "IN= OUT=eth0" if out else "IN=eth0 OUT= MAC=02:42:ac:11:00:02:02:42:ac:11:00:01:08:00"
    return f"{at} web1 kernel: [UFW {action}] {face} SRC={src} DST={dst} LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=4242 DF PROTO={proto} SPT={sport} DPT={dport} WINDOW=64240 RES=0x00 SYN URGP=0"


def sample_fire_log():
    me, scanner, thief = "10.0.0.20", "198.51.100.77", "203.0.113.91"
    rows = [ufw_line(f"Dec 28 03:1{n // 6}:{n % 6}0", "BLOCK", scanner, me, port) for n, port in enumerate((21, 22, 23, 25, 110, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 9200))]
    rows += [ufw_line("Dec 28 04:02:11", "BLOCK", thief, me, 6379), ufw_line("Dec 28 09:30:40", "ALLOW", "192.0.2.10", me, 443), ufw_line("Dec 28 11:47:05", "ALLOW", thief, me, 6379), ufw_line("Dec 28 11:52:30", "ALLOW", me, "203.0.113.150", 3333, 40112, True)]
    return "\n".join(rows) + "\n"


def flow_line(start, src, dst, sport, dport, size, action="ACCEPT", proto=6, long=60):
    return f"2 111122223333 eni-0a1b2c3d4e5f {src} {dst} {sport} {dport} {proto} {max(size // 1200, 1)} {size} {start} {start + long} {action} OK"


def sample_flow_log():
    db, web, thief, at = "10.0.2.30", "10.0.1.20", "203.0.113.91", 1798416000
    rows = [flow_line(at + n * 5, thief, db, 40000 + n, port, 40, "REJECT") for n, port in enumerate((22, 23, 80, 443, 1433, 3306, 3389, 5432, 6379, 8080, 9200))]
    rows += [flow_line(at + 900, web, db, 41000, 5432, 9000), flow_line(at + 900, db, web, 5432, 41000, 88000), flow_line(at + 7200, thief, db, 42000, 5432, 21000), flow_line(at + 7200, db, thief, 5432, 42000, 734_000_000, long=600)]
    return " ".join(FLOW) + "\n" + "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/firewall", methods=["GET", "POST"])
    def fire_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_fire(sample_flow_log() if request.form["sample"] == "aws" else sample_fire_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_fire(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_fire(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=firewall-report.txt"})
        return render_template("fire_log.html", looked=looked, error=error, line_list=line_list)
