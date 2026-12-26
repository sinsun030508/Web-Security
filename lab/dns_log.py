"""DNS 질의 기록 살펴보기: dnsmasq(Pi-hole, 공유기), BIND, Unbound, AWS Route 53의 기록에서 이름만 보고도 알 수 있는 수상한 모습을 찾는다.

방화벽이 막아도 이름을 묻는 일은 대개 통과한다. 그래서 자료를 이름에 실어 내보내거나, 명령을 받을 곳을 이름으로 찾아다닌다.
"""

import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from flask import Response, render_template, request

from lab.fire_log import steady, within
from lab.docker_log import unwrap
from lab.log_check import MAX_LINES, MAX_LOG, line_list, unpack
from lab.login_log import Reader
from lab.pcap_base import Findings, clean

NAME = r"([\w.*/@:=+-]{1,255})"
SYSLOG = r"(?P<at>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S{0,20})(?: \S{1,255})? "
DNSMASQ = re.compile(SYSLOG + r"(?:dnsmasq|pihole-FTL)\[\d{1,10}(?::\d{1,10})?\]: (?:(?P<id>\d{1,10}) \S{1,60}/\d{1,5} )?(?P<said>[a-z][\w/\[\]. :-]{0,60}?) ?" + NAME + r" (?P<way>from|is|to) (?P<value>\S{1,255}.{0,100})")
UNBOUND = re.compile(r"(?:(?P<at>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S{0,20})(?: \S{1,255})? |\[(?P<epoch>\d{9,11})\] )unbound(?:\[\d{1,10}(?::\d{1,5})?\])?:? (?:\[\d{1,10}:\d{1,5}\] )?info: (?P<who>[\da-fA-F:.]{2,45}) (?P<name>\S{1,255}) (?P<kind>[A-Z]\w{0,15}) IN(?: (?P<code>[A-Z]{4,12}) .{0,80})?")
BIND = re.compile(r"(?P<at>\d\d-[A-Z][a-z]{2}-\d{4} \d\d:\d\d:\d\d)\.\d{1,6} (?:queries: )?(?:info: )?client (?:@0x[\da-f]{1,16} )?(?P<who>[\da-fA-F:.]{2,45})#\d{1,5} \(\S{1,255}\): (?:view \S{1,100}: )?query: (?P<name>\S{1,255}) IN (?P<kind>[A-Z]\w{0,15}) .{0,100}")
MONTHS = {name: n for n, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
SHARED = re.compile(r"(?:co|or|go|ac|re|pe|ne|com|net|org|gov|edu|gob)\.[a-z]{2}")  # 나라 이름 앞에 한 칸이 더 있는 것
# 긴 이름이나 무작위 이름을 원래 쓰는 곳: 백신의 파일 확인, 스팸 목록, 콘텐츠 배달망, 거꾸로 찾기
ORDINARY = re.compile(r"(?:^|\.)(?:arpa|sophosxl\.net|avqs\.mcafee\.com|avts\.mcafee\.com|e5\.sk|spamhaus\.org|spamcop\.net|barracudacentral\.org|surbl\.org|uribl\.com|akamaiedge\.net|akamai\.net|akadns\.net|edgekey\.net|cloudfront\.net|amazonaws\.com|azure\.com|windows\.net|trafficmanager\.net|googleusercontent\.com|1e100\.net|fastly\.net|local|lan|home|internal|test)$")
POOLS = re.compile(r"(?:^|\.)(?:minexmr\.com|supportxmr\.com|nanopool\.org|moneroocean\.stream|2miners\.com|f2pool\.com|hashvault\.pro|c3pool\.com|xmrpool\.eu|nicehash\.com|herominers\.com)$|(?:^|\.)(?:xmr|monero|stratum)[\w-]{0,20}\.")
HOUSE = re.compile(r"(?:^|\.)(?:local|lan|home|internal|intranet|corp|localdomain|arpa|test)$|^[^.]+$")
LONG, CARRIED, ODD_NAMES = 24, 20, 10


@dataclass
class Event:
    no: int
    ts: float
    at: str
    who: str
    name: str
    kind: str


@dataclass
class Looked:
    name: str
    source: str
    period: str
    findings: list
    counts: list
    asked: list  # 많이 물은 이름의 주인
    events: list = field(default_factory=list, repr=False)
    dated: bool = False
    skipped: int = 0
    truncated: bool = False
    notes: list = field(default_factory=list)


def owner_of(name):
    """이름을 산 사람이 다루는 부분: a.b.shop.co.kr이면 shop.co.kr"""
    parts = name.split(".")
    return ".".join(parts[-3:] if SHARED.fullmatch(".".join(parts[-2:])) else parts[-2:])


def tidy(name):
    return name.rstrip(".").lower()[:255]


class Log:
    def __init__(self):
        self.reader, self.events, self.refused, self.answers, self.skipped, self.blocked, self.source = Reader(), [], set(), [], 0, 0, ""

    def add(self, no, at, who, name, kind, epoch=None):
        if within(who) is None:
            return
        self.events.append(Event(no, float(epoch) if epoch else self.reader.time(at), at[:19].replace("T", " "), who, tidy(name), kind))

    def row(self, no, row):
        if m := DNSMASQ.fullmatch(row):
            self.source = "dnsmasq(Pi-hole, 공유기)"
            said, name = m["said"], tidy(m[4])
            if said.startswith("query[") and m["way"] == "from":
                self.add(no, m["at"], m["value"].split()[0], name, said[6:].rstrip("]"))
            elif said == "reply" and m["way"] == "is":
                if m["value"].startswith("NXDOMAIN"):
                    self.refused.add(name)
                else:
                    self.answers.append((no, name, m["value"].split()[0]))
            elif "blocked" in said or said.endswith("blacklist") or said.endswith("denied"):
                self.blocked += 1
        elif m := UNBOUND.fullmatch(row):
            self.source = "Unbound"
            if not m["code"]:
                self.add(no, m["at"] or "", m["who"], m["name"], m["kind"], m["epoch"])
            elif m["code"] == "NXDOMAIN":
                self.refused.add(tidy(m["name"]))
        elif m := BIND.fullmatch(row):
            self.source = "BIND"
            day, month, rest = m["at"].split("-", 2)
            self.add(no, f"{rest[:4]}-{MONTHS.get(month, 0):02d}-{day}T{rest[5:]}", m["who"], m["name"], m["kind"])
        elif row.startswith("{") and '"query_name"' in row:
            self.source, f = "AWS Route 53", json.loads(row)
            self.add(no, str(f["query_timestamp"]), str(f["srcaddr"]), str(f["query_name"]), str(f.get("query_type", "")))
            if f.get("rcode") == "NXDOMAIN":
                self.refused.add(tidy(f["query_name"]))
        elif not re.search(r"dnsmasq|unbound|named", row[:200]):
            self.skipped += 1


def read_log(text):
    log = Log()
    for no, row in enumerate(text[:MAX_LOG].splitlines()[:MAX_LINES], 1):
        if row.strip():
            try:
                log.row(no, row.strip()[:3000])
            except (ValueError, KeyError, OverflowError, RecursionError, TypeError):
                log.skipped += 1
    log.events.sort(key=lambda e: (e.ts, e.no))
    return log


def is_dns_log(text):
    rows = [row for row in text[:20_000].splitlines() if row.strip()][:40]
    log = read_log("\n".join(rows))
    return bool(log.events) and log.skipped * 2 <= len(rows)


def looks_random(word):
    """사람이 지은 이름 같지 않은지: 자음이 길게 이어지거나, 숫자가 글자 사이에 여러 번 섞였거나."""
    if len(word) < 10 or word.startswith("xn--") or "-" in word:
        return False
    vowels = sum(c in "aeiouy" for c in word)
    letters = sum(c.isalpha() for c in word)
    return bool(re.search(r"[bcdfghjklmnpqrstvwxz]{6}", word)) or letters and vowels / letters < 0.2 or len(re.findall(r"[a-z]\d", word)) >= 3


def look_dns(text, name="붙여 넣은 기록"):
    text = unwrap(text, is_dns_log)
    log = read_log(text)
    if not log.events:
        raise ValueError("DNS 질의 기록을 찾지 못했습니다. `query[A]`가 적힌 dnsmasq나 Pi-hole의 기록, BIND의 `query:`, Unbound의 기록을 넣어 주세요.")
    events, out = log.events, Findings()
    carrying = find_carried(events, out)
    find_random(events, log.refused, carrying, out)
    find_pools(events, out)
    find_inward(log.answers, events, out)
    find_rhythm(events, carrying, out)
    owners, people = Counter(owner_of(e.name) for e in events), defaultdict(set)
    for e in events:
        people[owner_of(e.name)].add(e.who)
    looked = Looked(name, log.source, f"{events[0].at} ~ {events[-1].at}", out.sorted()[:200], [("질의", len(events)), ("물은 기기", len({e.who for e in events})), ("없는 이름", len(log.refused)), *([("차단", log.blocked)] if log.blocked else [])],
                    [(clean(owner, 80), n, len(people[owner])) for owner, n in owners.most_common(15)], events, bool(re.match(r"\d{4}-\d\d-\d\d.*(?:Z|[+-]\d\d:?\d\d)$|\[?\d{9}", raw_time(text, events[0].no))), log.skipped, len(text) > MAX_LOG or text.count("\n") >= MAX_LINES)
    if not log.refused and log.source in ("BIND", "dnsmasq(Pi-hole, 공유기)"):
        looked.notes.append("답이 적혀 있지 않은 기록이거나 없는 이름을 묻지 않았습니다. 무작위 이름을 찾아다니는 프로그램은 답이 있어야 더 확실히 알 수 있습니다.")
    looked.notes.append("브라우저나 앱이 암호화된 DNS(DoH)를 쓰면 이 기록에 남지 않습니다.")
    return looked


def raw_time(text, no):
    row = text.splitlines()[no - 1].strip()
    if row.startswith("{"):
        return "2000-01-01T00:00:00Z"
    return row.split(" ", 1)[0]


def find_carried(events, out):
    """이름의 앞부분에 자료를 실어 보낸 것. 이름의 주인이 그 이름을 받아 적는다."""
    groups = defaultdict(dict)
    for e in events:
        owner = owner_of(e.name)
        front = e.name[:-len(owner) - 1]
        if front and not ORDINARY.search(e.name):
            groups[e.who, owner].setdefault(front, e)
    found = set()
    for (who, owner), fronts in groups.items():
        long = {front: e for front, e in fronts.items() if len(front.replace(".", "")) >= LONG}
        if len(long) < CARRIED or len(long) * 2 < len(fronts):
            continue
        found.add((who, owner))
        letters = sum(len(front.replace(".", "")) for front in long)
        share = 1 / 2 if all(re.fullmatch(r"[\da-f.-]+", front) for front in long) else 5 / 8  # 16진수와 base32
        kinds = Counter(e.kind for e in long.values())
        for e in long.values():
            out.add(("carried", who, owner), e.no, None, severity="높음", title="이름에 자료를 실어 내보내는 것으로 보임", where=f"{who} → {clean(owner, 80)}", actor=who,
                    why=f"길고 서로 다른 이름 {len(long):,}개를 물었습니다. 물은 이름은 그 도메인의 주인이 모두 받아 볼 수 있어, 방화벽이 막은 컴퓨터에서도 자료가 나갑니다. 백신이나 광고 도구가 이런 이름을 쓰기도 하니 누구의 도메인인지 확인하세요.",
                    fix="그 컴퓨터를 네트워크에서 떼고 어떤 프로그램이 물었는지 찾습니다. DNS 서버에서 이 도메인을 막고, 컴퓨터가 회사의 DNS 서버에만 묻게 방화벽에서 바깥의 53번을 막습니다.", filter="")
        out.items["carried", who, owner].evidence += [f"실린 글자 {letters:,}개, 자료로는 {letters * share / 1000:,.1f}KB쯤", "종류: " + ", ".join(f"{kind} {n}번" for kind, n in kinds.most_common(3))]
    return found


def find_random(events, refused, carrying, out):
    groups = defaultdict(dict)
    for e in events:
        owner = owner_of(e.name)
        if looks_random(owner.split(".")[0]) and not ORDINARY.search(e.name) and (e.who, owner) not in carrying:
            groups[e.who].setdefault(owner, e)
    for who, names in groups.items():
        missing = sum(1 for e in names.values() if e.name in refused)
        if len(names) < ODD_NAMES:
            continue
        sure = missing * 2 >= len(names)
        for e in names.values():
            out.add(("random", who), e.no, None, severity="높음" if sure else "중간", title="무작위로 만든 이름을 찾아다님", where=who, actor=who,
                    why=f"사람이 지은 것 같지 않은 도메인 {len(names)}개를 물었고, 그 가운데 {missing}개는 없는 이름이었습니다. 악성코드는 날마다 이름을 새로 만들어, 그 가운데 하나를 산 공격자를 찾아갑니다.",
                    fix="그 컴퓨터를 네트워크에서 떼고 조사합니다. 답이 있었던 이름이 하나라도 있으면 그곳과 주고받은 기록을 먼저 찾습니다.", filter="")
        out.items["random", who].evidence += [clean(owner, 80) for owner in list(names)[:4]]


def find_pools(events, out):
    for e in events:
        if POOLS.search(e.name):
            out.add(("pool", e.who, owner_of(e.name)), e.no, f"{e.at} {clean(e.name, 80)}", severity="높음", title="암호 화폐를 캐는 곳의 이름을 물음", where=e.who, actor=e.who, why="채굴 프로그램이 일감을 받는 곳입니다. 회사 컴퓨터나 서버에서 물었다면 누군가 몰래 돌리고 있을 수 있습니다.",
                    fix="그 컴퓨터에서 전기와 CPU를 많이 쓰는 프로그램을 찾고, 어떻게 들어왔는지 조사합니다.", filter="")


def find_inward(answers, events, out):
    """바깥의 이름이 안쪽 주소를 가리키는 답. 브라우저를 거쳐 공유기나 안쪽 서버에 닿게 하는 공격(DNS 리바인딩)에 쓰인다."""
    asked = defaultdict(list)
    for e in events:
        asked[e.name].append(e.who)
    told = defaultdict(dict)
    for no, name, value in answers:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        told[name].setdefault(address.is_private and not address.is_unspecified and str(address) not in ("127.0.0.1", "::1") and within(value), (no, value))
    for name, kinds in told.items():
        if True in kinds and not HOUSE.search(name):
            both = False in kinds
            no, value = kinds[True]
            out.add(("inward", name), no, f"{clean(name, 80)} → {value}", severity="중간" if both else "낮음", title="바깥의 이름이 안쪽 주소를 가리킴", where=clean(name, 80), actor="",
                    why=("같은 이름이 바깥 주소와 안쪽 주소를 번갈아 답했습니다. 브라우저를 속여 공유기나 안쪽 서버에 닿게 하는 공격(DNS 리바인딩)의 모습입니다. " if both else "회사의 이름을 안쪽 서버에 붙여 쓰는 곳도 많습니다. ") + "내가 만든 이름인지 확인하세요.",
                    fix="모르는 이름이면 막습니다. dnsmasq는 `stop-dns-rebind`, Unbound는 `private-address`로 바깥 이름의 안쪽 주소를 버립니다. 안쪽 서버는 `Host` 헤더를 확인하게 합니다.", filter="")


def find_rhythm(events, carrying, out):
    """한 기기만 같은 이름을 일정한 간격으로 묻는 것."""
    groups, people = defaultdict(list), defaultdict(set)
    for e in events:
        people[e.name].add(e.who)
        if not (groups[e.who, e.name] and e.ts - groups[e.who, e.name][-1].ts < 2):  # A와 AAAA를 함께 묻는다
            groups[e.who, e.name].append(e)
    for (who, name), rows in groups.items():
        if len(rows) >= 12 and len(people[name]) == 1 and len({e.who for e in events[:5000]}) > 1 and not HOUSE.search(name) and (who, owner_of(name)) not in carrying and (gap := steady([e.ts for e in rows])):
            out.add(("rhythm", who, name), rows[0].no, f"{len(rows)}번, 약 {gap:,.0f}초마다", severity="낮음", title="한 기기만 같은 이름을 일정하게 물음", where=f"{who} → {clean(name, 80)}", actor=who,
                    why="다른 기기는 묻지 않는 이름입니다. 악성코드가 명령을 받으러 가는 모습과 같지만, 프린터나 감시 프로그램도 똑같이 보입니다.", fix="이름의 주인이 아는 회사인지 확인하고, 모르는 곳이면 그 기기에서 어떤 프로그램이 묻는지 봅니다.", filter="")


def as_text(looked):
    lines = [f"DNS 질의 기록 보고서: {looked.name}", f"{looked.source}, {looked.period}", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}", f"   기록의 줄: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    if not looked.findings:
        lines += ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    return "\n".join([*lines, *looked.notes]).replace("`", "")


def dnsmasq_line(at, name, who, answer="", kind="A"):
    rows = [f"{at} dnsmasq[812]: query[{kind}] {name} from {who}"]
    if answer:
        rows += [f"{at} dnsmasq[812]: forwarded {name} to 192.0.2.53", f"{at} dnsmasq[812]: reply {name} is {answer}"]
    return "\n".join(rows)


def sample_dns_log():
    office, ill, robot = "192.168.0.21", "192.168.0.33", "192.168.0.40"
    rows = [dnsmasq_line(f"Dec 28 09:{n:02d}:12", name, office, "198.51.100.10") for n, name in enumerate(("shop.example", "mail.shop.example", "news.example", "map.example"))]
    letters = "abcdefghijklmnopqrstuvwxyz234567"
    for n in range(48):
        carried = "".join(letters[(n * 7 + i * i * 3 + i * n) % 32] for i in range(44))
        rows.append(dnsmasq_line(f"Dec 28 10:{n // 6:02d}:{n % 6}3", f"{n:03d}{carried}.t.cdn-metrics.example", ill, "NODATA-IPv4" if n % 5 else "", "TXT"))
    for n in range(14):
        word = "".join("bcdfghjklmnpqrstvwxz"[(n * 11 + i * 7 + i * i) % 20] for i in range(13))
        rows.append(dnsmasq_line(f"Dec 28 11:{n:02d}:20", f"{word}.example", robot, "NXDOMAIN" if n != 9 else "203.0.113.60"))
    rows.append(dnsmasq_line("Dec 28 11:40:01", "xmr.pool-work.example", robot, "203.0.113.61"))
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/dns", methods=["GET", "POST"])
    def dns_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_dns(sample_dns_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_dns(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_dns(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=dns-report.txt"})
        return render_template("dns_log.html", looked=looked, error=error, line_list=line_list)
