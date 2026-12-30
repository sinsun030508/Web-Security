"""나가는 웹 기록 살펴보기: Squid 프록시의 access.log에서 안쪽 컴퓨터가 바깥으로 보낸 요청 가운데 수상한 것을 찾는다.

웹 서버의 접속 기록은 들어온 요청을 적고, 이 기록은 나간 요청을 적는다. HTTPS는 어디로 갔는지만 남고 무엇을 했는지는 남지 않는다.
모양은 Squid 6.14가 실제로 적은 줄로 확인했다. 기본 형식에는 보낸 크기가 없어서, 보낸 크기를 덧붙인 형식(FORMAT)도 읽는다.
"""

import ipaddress
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from flask import Response, render_template, request

from lab.dns_log import MONTHS, owner_of
from lab.docker_log import unwrap
from lab.fire_log import within
from lab.log_check import MAX_LINES, MAX_LOG, line_list, unpack
from lab.pcap_base import Findings, clean
from lab.waf_log import address

RESULT = r"(?P<code>(?:TCP|UDP|NONE|TAG)[A-Z_]{0,60})"
NATIVE = re.compile(r"(?:\S{1,60} ){0,6}?(?P<epoch>\d{9,11}\.\d{3}) +(?P<took>-?\d{1,12}) (?P<who>\S{1,255}) " + RESULT + r"/(?P<status>\d{3}) (?:(?P<sent>\d{1,15})/)?(?P<got>\d{1,15}) (?P<way>[A-Z][A-Za-z_-]{0,30}) (?P<url>\S{1,8000}) (?P<user>\S{1,255}) \S{1,300}(?: (?P<mime>\S{1,200}))?.{0,500}")
COMMON = re.compile(r"(?P<who>\S{1,255}) \S{1,255} (?P<user>\S{1,255}) \[(?P<at>\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] \"(?P<way>[A-Z][A-Za-z_-]{0,30}) (?P<url>\S{1,8000}) [^\"\s]{1,20}\" (?P<status>\d{3}) (?P<got>\d{1,15})(?: \"[^\"]{0,2000}\" \"(?P<agent>[^\"]{0,2000})\")? " + RESULT + r":\S{1,300}.{0,500}")
FORMAT = """\
logformat updown %ts.%03tu %6tr %>a %Ss/%03>Hs %>st/%<st %rm %ru %[un %Sh/%<a %mt
access_log stdio:/var/log/squid/access.log updown"""
RUNS = re.compile(r"\.(?:exe|scr|msi|dll|ps1|psm1|hta|bat|cmd|vbs|vbe|jse|wsf|lnk|iso|img|jar|apk|dmg|pkg|elf)", re.I)
RUN_KIND = re.compile(r"application/(?:x-ms(?:download|dos-program|i)|x-dosexec|x-executable|vnd\.microsoft\.portable-executable|x-elf|hta|java-archive)", re.I)
LOOKS_ELSE = re.compile(r"\.(?:jpe?g|png|gif|ico|css|js|txt|woff2?|pdf|docx?|xlsx?|mp[34])", re.I)
# 운영체제와 브라우저는 업데이트를 HTTP로 받고 서명을 따로 확인한다
UPDATES = re.compile(r"(?:^|\.)(?:windowsupdate\.com|update\.microsoft\.com|delivery\.mp\.microsoft\.com|download\.microsoft\.com|download\.windowsupdate\.com|gvt1\.com|dl\.google\.com|swcdn\.apple\.com|archive\.ubuntu\.com|security\.ubuntu\.com|deb\.debian\.org|adobe\.com)")
DROPS = re.compile(r"(?:^|\.)(?:transfer\.sh|file\.io|gofile\.io|mega\.nz|mega\.co\.nz|catbox\.moe|0x0\.st|temp\.sh|tmpfiles\.org|bashupload\.com|pixeldrain\.com|wetransfer\.com|sendspace\.com|mediafire\.com|pastebin\.com|paste\.ee|hastebin\.com|dpaste\.com|rentry\.co|webhook\.site|pipedream\.net|requestbin\.com|api\.telegram\.org|ngrok\.io|ngrok-free\.app|ngrok\.app|trycloudflare\.com|serveo\.net|localhost\.run)")
TOOLS = re.compile(r"WindowsPowerShell|CertUtil|Microsoft-CryptoAPI/.{0,40}CertUtil|mshta", re.I)
BOT = re.compile(r"(/bot\d{1,20}:|/services/T\w{1,20}/B\w{1,20}/|/api/webhooks/\d{1,30}/)[\w-]{1,200}")
WEB = {443, 8443}
DOORS = {22: "SSH", 23: "텔넷", 25: "메일", 445: "파일 공유", 465: "메일", 587: "메일", 1433: "MSSQL", 3306: "MySQL", 3389: "원격 데스크톱", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9001: "토르", 1080: "SOCKS"}
BIG, DENIED, WRONG, BEATS = 20_000_000, 40, 10, 12


@dataclass
class Event:
    no: int
    ts: float  # 시작한 시각. 기본 형식은 끝난 시각과 걸린 시간을 적는다
    who: str
    code: str
    status: int
    sent: int  # 적혀 있지 않으면 -1
    got: int
    way: str
    host: str
    port: int
    url: str  # 비밀 값을 가린 주소
    path: str
    user: str
    mime: str
    agent: str

    @property
    def let(self):
        return "DENIED" not in self.code and self.status != 407

    @property
    def spot(self):
        return f"{self.host}:{self.port}"

    @property
    def said(self):
        return f"{stamp(self.ts)} {self.way} {self.url} → {self.status}"


@dataclass
class Looked:
    name: str
    period: str
    findings: list
    counts: list
    places: list  # (주인, 요청 수, 기기 수, 보낸 크기, 받은 크기)
    events: list = field(default_factory=list, repr=False)
    dated: bool = True
    skipped: int = 0
    truncated: bool = False
    notes: list = field(default_factory=list)
    place: str = "프록시"


def stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts))


def shown(url):
    return BOT.sub(r"\1****", address(url))


def size(n):
    return f"{n / 1e9:,.1f}GB" if n >= 1e9 else f"{n / 1e6:,.1f}MB" if n >= 1e6 else f"{n / 1e3:,.1f}KB"


def public(host):
    """바깥의 IP 주소를 바로 적었는지."""
    return within(host) is False


def read_row(no, row):
    m = NATIVE.fullmatch(row) or COMMON.fullmatch(row)
    if not m:
        return None
    f = m.groupdict()
    if f.get("epoch"):
        ts = float(f["epoch"]) - max(int(f["took"]), 0) / 1000
    else:
        at = f["at"]
        ts = datetime.fromisoformat(f"{at[7:11]}-{MONTHS[at[3:6]]:02d}-{at[:2]}T{at[12:20]}{at[21:24]}:{at[24:26]}").timestamp()
    url, way = f["url"], f["way"]
    parts = urlsplit(f"//{url}" if way == "CONNECT" else url)
    host = (parts.hostname or "").rstrip(".")
    port = parts.port or {"https": 443, "ftp": 21}.get(parts.scheme, 80)
    return Event(no, ts, f["who"], f["code"], int(f["status"]), int(f["sent"]) if f.get("sent") else -1, int(f["got"]), way, host, port, shown(url), parts.path, f["user"], f.get("mime") or "", f.get("agent") or "")


def read_log(text):
    events, skipped = [], 0
    for no, row in enumerate(text[:MAX_LOG].splitlines()[:MAX_LINES], 1):
        if not row.strip():
            continue
        try:
            event = read_row(no, row.strip()[:10_000])
        except (ValueError, KeyError, OverflowError):
            event = None
        if event:
            events.append(event)
        else:
            skipped += 1
    events.sort(key=lambda e: (e.ts, e.no))
    return events, skipped


def is_proxy_log(text):
    events, skipped = read_log("\n".join([row for row in text[:20_000].splitlines() if row.strip()][:20]))
    return bool(events) and skipped <= len(events)


def look_proxy(text, name="붙여 넣은 기록"):
    text = unwrap(text, is_proxy_log)
    events, skipped = read_log(text)
    if not events:
        raise ValueError("프록시의 기록을 찾지 못했습니다. `TCP_MISS/200`이나 `TCP_TUNNEL/200`이 적힌 Squid의 access.log를 넣어 주세요.")
    out = Findings()
    for find in (find_inside, find_strangers, find_sent, find_beats, find_programs, find_doors, find_bare, find_tools, find_denied, find_wrong):
        find(events, out)
    known = any(e.sent >= 0 for e in events)
    groups = defaultdict(list)
    for e in events:
        groups[place(e.host)].append(e)
    places = sorted(((clean(owner, 80), len(rows), len({e.who for e in rows}), size(sum(max(e.sent, 0) for e in rows)) if known else "모름", size(sum(e.got for e in rows))) for owner, rows in groups.items()), key=lambda r: -r[1])[:15]
    looked = Looked(name, f"{stamp(events[0].ts)} ~ {stamp(events[-1].ts)}", out.sorted()[:200], [("요청", len(events)), ("기기", len({e.who for e in events})), ("거절", sum("DENIED" in e.code for e in events))], places, events, True, skipped, len(text) > MAX_LOG or text.count("\n") >= MAX_LINES)
    if not known:
        looked.notes.append("이 형식에는 보낸 크기가 없어서 큰 파일이 나갔는지 알 수 없습니다. 아래의 설정으로 바꾸면 다음부터 남습니다.")
    if any(e.way == "CONNECT" for e in events):
        looked.notes.append("`CONNECT`는 HTTPS입니다. 어디로 갔는지만 남고, 어떤 주소를 열고 무엇을 보냈는지는 이 기록으로 알 수 없습니다.")
    looked.notes.append("시각은 UTC입니다. 한국 시각은 아홉 시간을 더합니다.")
    return looked


def place(host):
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return owner_of(host.lower())


def by(events, key):
    groups = defaultdict(list)
    for e in events:
        groups[key(e)].append(e)
    return groups.items()


def tell(out, key, rows, severity, title, where, why, fix, proof=()):
    for e in rows:
        out.add(key, e.no, None if proof else e.said, severity=severity, title=title, where=where, actor=rows[0].who, why=why, fix=fix, filter="")
    out.items[key].evidence += list(proof)


def find_inside(events, out):
    for (who, spot), rows in by([e for e in events if within(e.host) or e.host.lower() in ("localhost", "metadata.google.internal")], lambda e: (e.who, e.spot)):
        door = rows[0].host.startswith("169.254.") or rows[0].host == "metadata.google.internal"
        let = [e for e in rows if e.let]
        if not let and not door and not rows[0].host.startswith("127.") and rows[0].host != "localhost":
            continue
        serious = door or rows[0].host.startswith("127.") or rows[0].host in ("localhost", "::1")
        tell(out, ("inside", who, spot), let or rows, ("높음" if serious else "낮음") if let else "낮음", "프록시를 거쳐 안쪽으로 들어가려 함" if serious else "안쪽 서버로 가는 요청이 프록시를 거침", f"{who} → {clean(spot, 80)}",
             ("클라우드 서버의 임시 열쇠를 내주는 주소입니다. " if door else "프록시 서버 자신을 가리키는 주소입니다. 밖에서는 닿지 않는 관리 화면에 프록시의 이름으로 들어갑니다. " if serious else "대개는 설정에서 안쪽 주소를 빼지 않은 것입니다. 하지만 프록시만 닿는 곳이라면 막힌 곳에 돌아서 들어가는 길이 됩니다. ") + ("프록시가 이 요청을 들어주었습니다." if let else "프록시가 거절했습니다."),
             "`http_access deny to_localhost`와 `http_access deny to_linklocal`을 `allow`보다 먼저 적습니다. 안쪽 서버의 주소도 `dst`로 막습니다.")


def find_strangers(events, out):
    for who, rows in by([e for e in events if public(e.who) and e.let], lambda e: e.who):
        tell(out, ("stranger", who), rows, "높음", "바깥에서 이 프록시를 씀", who, "바깥의 주소가 보낸 요청을 대신 보내 주었습니다. 누구나 쓰는 프록시는 공격의 출발지로 쓰이고, 그 책임은 이 서버의 주인이 묻게 됩니다.",
             "`http_port`를 안쪽 주소에만 열고, `http_access allow localnet` 뒤에 `http_access deny all`을 둡니다. 방화벽에서도 바깥에서 오는 3128번을 막습니다.")


def find_sent(events, out):
    for (who, owner), rows in by([e for e in events if e.let and not within(e.host)], lambda e: (e.who, place(e.host))):
        sent, got = sum(max(e.sent, 0) for e in rows), sum(e.got for e in rows)
        drop = DROPS.search(rows[0].host.lower())
        where = f"{who} → {clean(owner, 80)}"
        if sent >= BIG and sent > got * 3:
            risky = drop or public(rows[0].host)
            top = max(rows, key=lambda e: e.sent)
            tell(out, ("sent", who, owner), [e for e in rows if e.sent * 20 >= sent][:200], "높음" if risky else "중간", "많은 자료를 바깥으로 보냄", where,
                 f"받은 것보다 보낸 것이 훨씬 많습니다. {'누구나 이름 없이 파일을 맡기는 곳입니다. ' if drop else 'IP 주소로 바로 보냈습니다. ' if risky else '회사가 쓰는 클라우드에 백업한 것일 수도 있습니다. '}HTTPS라면 무엇을 보냈는지는 이 기록에 남지 않습니다.",
                 "그 컴퓨터를 쓴 사람에게 묻고, 모르는 일이면 네트워크에서 뗍니다. 같은 시각에 압축 프로그램이나 파일 서버를 쓴 기록을 찾습니다.",
                 [f"보낸 것 {size(sent)}, 받은 것 {size(got)}, 요청 {len(rows):,}번", f"가장 큰 것: {top.said}, {size(top.sent)}"])
        elif drop:
            tell(out, ("drop", who, owner), rows, "낮음", "이름 없이 글이나 파일을 맡기는 곳에 접속함", where, "사람도 쓰는 곳이지만, 악성코드가 훔친 자료를 올리거나 다음 명령을 받는 곳으로도 자주 쓰입니다." + ("" if any(e.sent >= 0 for e in rows) else " 이 기록에는 보낸 크기가 없습니다."),
                 "그 컴퓨터를 쓴 사람에게 묻습니다. 일에 쓰지 않는 곳이면 `dstdomain`으로 막습니다.")


def beat(times):
    """대체로 일정한 간격이면 그 가운데 값(초). 악성코드는 들키지 않으려고 간격을 조금씩 흔든다."""
    gaps = [b - a for a, b in zip(times, times[1:])]
    if len(gaps) < BEATS - 1:
        return 0
    middle = sorted(gaps)[len(gaps) // 2]
    return middle if middle >= 20 and sum(abs(g - middle) <= middle * 0.3 for g in gaps) >= len(gaps) * 0.85 else 0


def find_beats(events, out):
    people = defaultdict(set)
    for e in events:
        people[e.host].add(e.who)
    if len({e.who for e in events}) < 2:  # 견줄 기기가 없으면 혼자만 가는 곳인지 알 수 없다
        return
    for (who, host), rows in by([e for e in events if e.let and not within(e.host)], lambda e: (e.who, e.host)):
        if len(people[host]) > 1 or not (gap := beat([e.ts for e in rows])):
            continue
        bare = public(host)
        sizes = Counter(round(e.got, -2) for e in rows).most_common(1)[0][1]
        tell(out, ("beat", who, host), rows, "높음" if bare else "중간", "한 기기만 같은 곳에 일정하게 접속함", f"{who} → {clean(host, 80)}",
             ("이름도 없이 IP 주소로 갑니다. " if bare else "") + "다른 기기는 가지 않는 곳입니다. 악성코드가 새 명령이 있는지 물으러 가는 모습과 같습니다. 메신저, 감시 프로그램, 업데이트 확인도 이렇게 보이므로 이름의 주인을 확인하세요.",
             "그 시각에 그 컴퓨터에서 어떤 프로그램이 접속하는지 봅니다. 밤과 휴일에도 이어졌는지 보면 사람이 한 일인지 알 수 있습니다.",
             [f"{len(rows)}번, 약 {gap:,.0f}초마다, {stamp(rows[0].ts)} ~ {stamp(rows[-1].ts)}", f"답의 크기가 거의 같은 것 {sizes}번"])


def find_programs(events, out):
    for e in events:
        if e.way == "CONNECT" or e.status not in (200, 206) or UPDATES.search(e.host.lower()) or within(e.host):
            continue
        name = e.path.rsplit("/", 1)[-1]
        kind = RUN_KIND.fullmatch(e.mime.split(";")[0])
        end = "." + name.rpartition(".")[2]
        if not kind and not RUNS.fullmatch(end) or kind and end == ".js":
            continue
        fake = kind and LOOKS_ELSE.fullmatch(end)
        why = "이름은 그림이나 문서인데 서버가 보낸 것은 실행 파일입니다. 검사를 피하려고 이름을 바꾼 모습입니다." if fake else "이름도 없는 서버에서 암호화하지 않고 실행 파일을 받았습니다. 공격자가 다음 단계의 프로그램을 내려받을 때 흔한 모습입니다." if public(e.host) else "암호화하지 않은 HTTP로 실행 파일을 받았습니다. 오는 길에 다른 파일로 바뀌어도 알 수 없습니다."
        out.add(("program", e.who, e.host, bool(fake)), e.no, f"{e.said}, {size(e.got)}", severity="높음" if fake or public(e.host) else "중간", title="그림인 척하는 실행 파일을 받음" if fake else "실행 파일을 HTTP로 받음", where=f"{e.who} → {clean(e.host, 80)}", actor=e.who, why=why,
                fix="그 컴퓨터에 파일이 남아 있으면 열지 말고 지문(SHA-256)을 구해 백신 회사의 자료와 견줍니다. 실행했는지는 실행한 프로그램의 기록에서 찾습니다.", filter="")


def find_doors(events, out):
    for (who, spot), rows in by([e for e in events if e.way == "CONNECT" and e.port not in WEB and not within(e.host)], lambda e: (e.who, e.spot)):
        let = [e for e in rows if e.let]
        if not let:
            continue
        door = DOORS.get(rows[0].port)
        tell(out, ("door", who, spot), let, "높음" if door and rows[0].port not in (465, 587) else "중간", "웹이 아닌 포트로 통로를 엶", f"{who} → {clean(spot, 80)}",
             f"`CONNECT`는 안을 들여다보지 않고 이어 주기만 합니다. {rows[0].port}번은 " + (f"{door}에 쓰는 포트입니다." if door else "HTTPS에 흔히 쓰는 포트가 아닙니다.") + " 방화벽이 막은 접속도 이 통로로는 나갑니다.",
             "`acl SSL_ports port 443`만 두고 `http_access deny CONNECT !SSL_ports`를 넣습니다. Squid의 기본 설정에 들어 있는 줄이니 지우지 않았는지 봅니다.")


def find_bare(events, out):
    told = {key[1:] for key in out.items if key[0] in ("sent", "beat")}
    for (who, host), rows in by([e for e in events if public(e.host) and e.let], lambda e: (e.who, e.host)):
        if (who, host) not in told and not any(("program", who, host, fake) in out.items for fake in (True, False)) and not any(k[0] == "door" and k[1] == who and k[2].rpartition(":")[0] == host for k in out.items):
            tell(out, ("bare", who, host), rows, "낮음", "이름 없이 IP 주소로 바로 나감", f"{who} → {host}", "사람은 이름을 치고 들어갑니다. IP 주소를 바로 적는 것은 대개 프로그램이고, DNS 기록에는 남지 않습니다. 화상 회의나 게임도 이렇게 접속합니다.",
                 "그 주소가 어느 회사의 것인지 `whois`로 찾아봅니다.")


def find_tools(events, out):
    for (who, host), rows in by([e for e in events if TOOLS.search(e.agent) and e.let and not within(e.host) and not UPDATES.search(e.host.lower())], lambda e: (e.who, e.host)):
        tell(out, ("tool", who, host), rows, "중간", "브라우저가 아니라 윈도우의 도구로 받음", f"{who} → {clean(host, 80)}", f"`{clean(rows[0].agent, 80)}`가 보낸 요청입니다. 메일의 첨부 파일이나 붙여 넣은 명령이 다음 단계를 내려받을 때 이 도구를 씁니다. 관리자가 만든 스크립트도 이렇게 보입니다.",
             "그 시각에 실행된 PowerShell 명령을 4104 이벤트나 명령 기록에서 찾습니다.")


def find_denied(events, out):
    for who, rows in by([e for e in events if "DENIED" in e.code and e.status != 407], lambda e: e.who):
        spots = {e.spot for e in rows}
        if len(rows) < DENIED:
            continue
        ports = max((len({e.port for e in mine}), host) for host, mine in by(rows, lambda e: e.host))
        many = ports[0] >= 10
        stranger = public(who)
        tell(out, ("denied", who), rows[:2000], "중간" if many else "낮음", "프록시로 포트를 두드려 봄" if many else "거절된 요청이 몰림", who, "한 곳의 포트를 차례로 물었습니다. 프록시가 거절하는 방식의 차이로 안쪽에 무엇이 열려 있는지 알아보려는 것입니다." if many else "바깥에서 쓸 수 있는 프록시인지 확인하려는 요청입니다. 거절했으므로 피해는 없습니다." if stranger else "막아 둔 곳에 거듭 가려 했습니다. 광고를 막은 것이 대부분이지만, 통하는 곳을 찾는 악성코드도 이렇게 보입니다.",
             "거절된 곳의 이름을 보고, 통과한 요청이 바로 뒤에 있는지 봅니다.", [f"{len(rows):,}번, 서로 다른 곳 {len(spots):,}군데"] + ([f"{clean(ports[1], 80)}의 포트 {ports[0]}개"] if many else [f"{clean(s, 80)} {n}번" for s, n in Counter(e.spot for e in rows).most_common(3)]))


def find_wrong(events, out):
    for who, rows in by([e for e in events if e.status == 407 and e.user != "-"], lambda e: e.who):
        if len(rows) >= WRONG:
            names = Counter(e.user for e in rows)
            tell(out, ("wrong", who), rows, "중간" if len(names) > 3 else "낮음", "프록시의 비밀번호를 거듭 틀림", who, "아이디를 적었는데 거절된 요청입니다. " + ("여러 아이디를 바꿔 가며 넣었으니 비밀번호를 맞혀 보는 모습입니다." if len(names) > 3 else "비밀번호를 바꾼 뒤 옛 비밀번호를 기억하는 프로그램이 있어도 이렇게 됩니다."),
                 "아이디의 주인에게 묻습니다. 프록시의 비밀번호는 암호화하지 않고 오가므로, 회사 로그인과 같은 비밀번호를 쓰지 않게 합니다.", [f"{len(rows):,}번, 아이디 {len(names)}개"])


def as_text(looked):
    lines = [f"나가는 웹 기록 보고서: {looked.name}", looked.period, ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}", f"   기록의 줄: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    if not looked.findings:
        lines += ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    return "\n".join([*lines, *looked.notes]).replace("`", "")


def line(at, who, way, url, code="TCP_MISS/200", sent=600, got=5000, mime="text/html", took=80):
    """연습용 한 줄. at은 UTC '2028-04-11 01:00:00'. sent가 None이면 기본 형식."""
    ts = datetime.fromisoformat(at).replace(tzinfo=timezone.utc).timestamp() + took / 1000
    if way == "CONNECT" and code == "TCP_MISS/200":
        code, mime = "TCP_TUNNEL/200", "-"
    host = urlsplit(f"//{url}" if way == "CONNECT" else url).hostname
    hop = "HIER_NONE/-" if "DENIED" in code else f"HIER_DIRECT/{host if within(host) is not None else '198.51.100.10'}"
    return f"{ts:.3f} {took:6d} {who} {code} {'' if sent is None else f'{sent}/'}{got} {way} {url} - {hop} {mime}"


def sample_proxy_log():
    desk, ill, server = "192.168.0.21", "192.168.0.33", "192.168.0.50"
    rows = [line(f"2028-04-11 00:{n:02d}:12", desk, "CONNECT", f"{name}:443", got=48_000) for n, name in enumerate(("mail.shop.example", "news.example", "map.example", "shop.example", "news.example"))]
    rows.append(line("2028-04-11 00:20:03", ill, "GET", "http://203.0.113.60/img/logo.png", got=412_300, mime="application/x-msdownload"))
    rows += [line(f"2028-04-11 {n // 60:02d}:{n % 60:02d}:{(n * 7) % 9:02d}", ill, "CONNECT", "cdn-status.example:443", sent=900, got=640) for n in range(25, 115, 5)]
    rows.append(line("2028-04-11 02:10:40", ill, "CONNECT", "gofile.io:443", sent=318_000_000, got=9_800, took=41_000))
    rows.append(line("2028-04-11 02:30:00", server, "CONNECT", "198.51.100.77:22", sent=8_000, got=9_000, took=900_000))
    rows.append(line("2028-04-11 02:41:12", server, "GET", "http://169.254.169.254/latest/meta-data/", got=310, mime="text/plain"))
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/proxy", methods=["GET", "POST"])
    def proxy_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_proxy(sample_proxy_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_proxy(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_proxy(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=proxy-report.txt"})
        return render_template("proxy_log.html", looked=looked, error=error, line_list=line_list, setup=FORMAT)
