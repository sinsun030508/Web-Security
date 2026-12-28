"""hosts 파일 살펴보기: 사이트 이름을 엉뚱한 서버로 보내는 줄, 백신과 업데이트를 막은 줄, 밀어서 숨긴 줄을 찾는다.

hosts 파일은 이름을 DNS에 묻기 전에 먼저 보는 목록이다. 넣은 글만 읽고, 이름을 조회하거나 컴퓨터의 파일을 고치지 않는다.
"""

import ipaddress
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.command_tool import covered
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_LISTED, MAX_ROWS = 20_000_000, 12, 200
NAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_-]{1,63})*\.?", re.I)
FILE_NAME = re.compile(r"hosts(?:\.(?:txt|bak|old|ics|deny|allow))?\Z", re.I)
MICROSOFT = "This is a sample HOSTS file used by Microsoft TCP/IP"
HOME_NAMES = ("localhost", "localhost.localdomain", "localhost4", "localhost6", "ip6-localhost", "ip6-loopback", "loopback")
# 비밀번호나 돈이 오가는 곳. 끝이 같으면(www.naver.com) 같은 곳으로 본다.
LOGIN = ("naver.com", "kakao.com", "daum.net", "google.com", "gmail.com", "youtube.com", "microsoft.com", "microsoftonline.com", "live.com", "office.com", "apple.com", "icloud.com", "facebook.com", "instagram.com", "github.com", "amazon.com", "paypal.com",
         "discord.com", "steampowered.com", "steamcommunity.com", "netflix.com", "x.com", "twitter.com", "coupang.com", "toss.im", "kbstar.com", "shinhan.com", "wooribank.com", "kebhana.com", "nonghyup.com", "ibk.co.kr", "kakaobank.com", "kbanknow.com",
         "epostbank.go.kr", "upbit.com", "bithumb.com", "binance.com", "coinbase.com", "gov.kr", "hometax.go.kr", "nexon.com", "plaync.com")
# 막히면 컴퓨터가 스스로 지키지 못하게 되는 곳
GUARD = ("windowsupdate.com", "windowsupdate.microsoft.com", "update.microsoft.com", "delivery.mp.microsoft.com", "definitionupdates.microsoft.com", "wdcp.microsoft.com", "wdcpalt.microsoft.com", "smartscreen.microsoft.com", "smartscreen-prod.microsoft.com",
         "safebrowsing.googleapis.com", "safebrowsing.google.com", "ahnlab.com", "estsecurity.com", "alyac.co.kr", "virustotal.com", "malwarebytes.com", "mbamupdates.com", "kaspersky.com", "kaspersky-labs.com", "avast.com", "avg.com", "avira.com", "eset.com",
         "bitdefender.com", "bitdefender.net", "symantec.com", "norton.com", "mcafee.com", "trendmicro.com", "sophos.com", "drweb.com", "krcert.or.kr", "boho.or.kr")
LICENSE = re.compile(r"(?:^|\.)(?:activate|activation|practivate|genuine|licen[sc]e|licensing|lcs-\w{1,20}|lm\.licenses|ereg|na1r\.services)[\w.-]{0,80}\.(?:adobe|autodesk|corel|jetbrains|microsoft|macromedia)\.(?:com|io|net)\Z|(?:^|\.)genuine-software\w{0,3}\.autodesk\.com\Z", re.I)
WINDOWS = r"Get-Content $env:windir\System32\drivers\etc\hosts"
PLACE = r"(Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters).DataBasePath"
REMOVE = "메모장을 **관리자 권한으로** 열어 `C:\\Windows\\System32\\drivers\\etc\\hosts`에서 그 줄을 지우고 저장합니다(맥과 리눅스는 `sudo nano /etc/hosts`). 지운 줄이 다시 생기면 그 줄을 넣는 프로그램이 남아 있는 것이니 백신으로 전체 검사를 합니다."


@dataclass(frozen=True)
class Entry:
    line: int
    ip: object
    name: str
    hidden: str = ""

    @property
    def blocked(self):
        """이 컴퓨터 자신이나 없는 주소로 보내 접속을 막은 줄."""
        return self.ip.is_loopback or self.ip.is_unspecified

    @property
    def outside(self):
        return not self.blocked and not self.ip.is_link_local and not self.ip.is_multicast and (self.ip.is_global or self.ip in EXAMPLES)

    def proof(self):
        return f"{self.line}번째 줄: {clean(self.name, 100)}  →  {self.ip}"


class Examples:
    """예제에 쓰는 문서용 주소. 파이썬은 이 주소를 바깥 주소로 세지 않는다."""

    nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]

    def __contains__(self, ip):
        return any(ip.version == n.version and ip in n for n in self.nets)


EXAMPLES = Examples()


@dataclass
class Looked:
    entries: list
    findings: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def read_ip(text):
    if text == "0":
        text = "0.0.0.0"
    try:
        ip = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def under(name, places):
    name = name.lower().rstrip(".")
    return any(name == p or name.endswith("." + p) for p in places)


def read_hosts(text):
    """([Entry], [듣지 않는 (줄 번호, 글, 까닭)]). 주석은 버린다."""
    entries, useless, blank = [], [], 0
    for no, row in enumerate(re.split(r"\r\n|\r|\n", text[:MAX_TEXT].lstrip("\ufeff")), 1):
        body = row.partition("#")[0]
        if not body.strip():
            blank = blank + 1 if not row.strip() else 0
            continue
        pushed = len(body) - len(body.lstrip())
        hidden = f"빈 줄 {blank}개 아래" if blank >= 30 else f"빈칸 {pushed}개 뒤" if pushed >= 60 else ""
        # 앞에서 밀어 숨긴 줄은 이어지는 줄도 함께 화면 밖에 있다
        blank = blank if hidden and blank >= 30 else 0
        first, *names = body.split()
        ip = read_ip(first)
        if not ip:
            useless.append((no, body.strip(), "앞에 IP 주소가 없음"))
            continue
        if not names:
            useless.append((no, body.strip(), "이름이 없음"))
        for name in names:
            if "*" in name:
                useless.append((no, f"{first} {name}", "`*`는 듣지 않음"))
            elif "/" in name or ":" in name:
                useless.append((no, f"{first} {name}", "이름만 적어야 함"))
            elif not name.isascii() or not NAME.fullmatch(name):
                useless.append((no, f"{first} {name}", "이름에 쓸 수 없는 글자"))
            else:
                entries.append(Entry(no, ip, name, hidden))
    return entries, useless


def look_hosts(text):
    if not text.strip():
        raise ValueError("`hosts` 파일을 올리거나 내용을 붙여 넣어 주세요. 있는 곳은 아래에 적혀 있습니다.")
    entries, useless = read_hosts(text)
    if not entries and not is_hosts(text):
        raise ValueError("`hosts` 파일이 아닌 것 같습니다. 줄마다 `127.0.0.1 localhost`처럼 IP 주소와 이름이 적힌 파일입니다.")
    out = Looked(entries)

    def add(severity, title, found, why, fix):
        proof = list(dict.fromkeys(e if isinstance(e, str) else e.proof() for e in found))
        if proof:
            out.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}개"] if len(proof) > MAX_LISTED else []), why, fix))

    home = [e for e in entries if e.name.lower().rstrip(".") in HOME_NAMES and not e.ip.is_loopback and not (e.ip.is_unspecified and e.name.lower() != "localhost")]
    rest = [e for e in entries if e not in home]
    away = [e for e in rest if not e.blocked and not under(e.name, GUARD) and under(e.name, LOGIN)]
    guard = [e for e in rest if under(e.name, GUARD)]
    listed = {*away, *guard}
    add(HIGH, "잘 알려진 사이트의 이름을 다른 서버로 보냄", away, "주소창에는 진짜 이름이 그대로 보이는데 접속은 적힌 서버로 갑니다. 가짜 로그인 화면을 띄우는 데 쓰는 방법(파밍)입니다. 인증서 경고가 나오면 **절대 넘어가지 마세요.** 경고가 없어도 안심할 수 없습니다. 가짜 인증서를 함께 깔았을 수 있습니다.",
        REMOVE + " 이 줄이 있는 동안 그 사이트에 로그인했다면 비밀번호를 **다른 기기에서** 바꿉니다.")
    add(HIGH, "백신이나 업데이트의 주소를 막거나 돌림", guard, "백신이 새 악성코드의 목록을 받지 못하고, 윈도우의 보안 업데이트도 멈출 수 있습니다. 악성코드가 들어온 뒤 들키지 않으려고 먼저 하는 일입니다. '윈도우 업데이트 끄기' 프로그램이 넣었을 수도 있습니다.",
        REMOVE + " 지운 뒤에 백신과 윈도우 업데이트가 되는지 확인합니다.")
    add(HIGH, "`localhost`가 이 컴퓨터를 가리키지 않음", home, "`localhost`는 언제나 이 컴퓨터여야 합니다. 개발 중인 서버나 데이터베이스에 보내는 값이 다른 곳으로 갑니다.", REMOVE)
    hidden = [e for e in entries if e.hidden and not (e.blocked and e.name.lower() in HOME_NAMES)]
    add(HIGH, "화면 밖으로 밀어 숨긴 줄이 있음", [f"{e.proof()}  ({e.hidden})" for e in hidden], "빈 줄이나 빈칸을 길게 넣어, 메모장으로 열었을 때 아무것도 없는 것처럼 보이게 했습니다. 실수로 이렇게 되기는 어렵습니다.", REMOVE)
    others = [e for e in rest if e.outside and e not in listed]
    add(MIDDLE, "바깥 서버로 보내는 이름", others, "이 이름들은 DNS에 묻지 않고 적힌 서버로 갑니다. 서버를 옮기기 전에 시험하려고 직접 넣었다면 정상입니다. 넣은 기억이 없으면 누가 접속을 돌린 것입니다.", "직접 넣은 줄인지 확인하고, 아니면 지웁니다. " + REMOVE)
    seen = {}
    for e in entries:
        seen.setdefault((e.name.lower().rstrip("."), e.ip.version), {}).setdefault(e.ip, e)
    add(LOW, "같은 이름에 서로 다른 주소를 적음", [f"{clean(name, 100)}  →  " + ", ".join(f"{e.ip}({e.line}번째 줄)" for e in list(found.values())[:5]) for (name, _v), found in seen.items() if len(found) > 1 and name not in HOME_NAMES],
        "어느 줄을 쓰는지는 운영체제와 프로그램마다 다릅니다. 고쳤다고 생각한 줄이 안 먹을 수 있습니다.", "쓰지 않는 줄을 지웁니다.")
    add(LOW, "정품 확인 주소를 막아 둠", [e for e in rest if e.blocked and LICENSE.search(e.name)], "불법으로 고친 프로그램(크랙)을 깔 때 흔히 들어가는 줄입니다. 줄 자체는 해롭지 않지만, **크랙에는 악성코드가 함께 든 일이 많습니다.**", "크랙을 쓴 적이 있으면 그 프로그램을 지우고 백신으로 전체 검사를 합니다.")
    add(LOW, "적었지만 듣지 않는 줄", [f"{no}번째 줄: {clean(covered(body[:2000]), 120)}  ({why})" for no, body, why in useless], "막았거나 돌렸다고 생각한 주소가 실제로는 그대로 열립니다. `hosts`에는 이름만 적을 수 있고, `*`나 `http://`는 쓸 수 없습니다.", "`0.0.0.0 ads.example.com`처럼 이름을 하나씩 적습니다. 아래 이름까지 한꺼번에 막으려면 DNS 필터를 씁니다.")
    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))

    stop = [e for e in rest if e.blocked and e.name.lower().rstrip(".") not in HOME_NAMES and e not in listed]
    near = [e for e in rest if not e.blocked and not e.outside and e not in listed]
    if not entries:
        out.notes.append("듣는 줄이 하나도 없습니다. 모두 주석(`#`)입니다. 윈도우의 `hosts`는 원래 이렇게 비어 있습니다.")
    if stop:
        out.notes.append(f"접속을 막아 둔 이름이 {len(stop)}개 있습니다. 광고를 막는 목록이라면 정상입니다.")
    if near:
        out.notes.append(f"집이나 회사 안의 주소로 보내는 이름이 {len(near)}개 있습니다. 공유기, 회사 서버, 도커가 흔히 씁니다.")
    if len(text) > MAX_TEXT:
        out.notes.append("파일이 커서 앞부분만 봤습니다.")
    order = sorted(entries, key=lambda e: (e not in listed and not e.hidden, not e.outside, e.blocked, e.line))
    out.rows = [(e.line, clean(e.name, 100), str(e.ip), "이 컴퓨터" if e.name.lower().rstrip(".") in HOME_NAMES and e.ip.is_loopback else "막음" if e.blocked else "바깥 서버" if e.outside else "안쪽 주소") for e in order[:MAX_ROWS]]
    return out


def is_hosts(text):
    """듣는 줄이 거의 모두 'IP 이름'이고, 그 가운데 hosts다운 줄이 있는가."""
    if not isinstance(text, str) or MICROSOFT in text[:5000]:
        return isinstance(text, str)
    good = bad = 0
    sure = False
    for row in text[:200_000].lstrip("\ufeff").splitlines()[:2000]:
        first, *names = row.partition("#")[0].split() or [""]
        if not first:
            continue
        ip = read_ip(first) if len(first) > 1 or first == "0" else None
        if ip and names and len(names) <= 20 and all(NAME.fullmatch(n) and not n.replace(".", "").isdigit() for n in names):
            good += 1
            sure = sure or names[0].lower() in HOME_NAMES or (ip.is_loopback or ip.is_unspecified) and "." in names[0] or len(names) == 1 and bool(re.search(r"\.[a-z]{2,}\Z", names[0], re.I)) and not row[:1].isspace()
        else:
            bad += 1
    return sure and good >= 9 * bad


def sample_bad():
    return ("# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n#\n#\t127.0.0.1       localhost\n\n"
            "192.168.0.20    nas.home\n0.0.0.0         ads.example.com\n0.0.0.0         *.tracker.example\n127.0.0.1       activate.adobe.com\n198.51.100.7    test.myshop.example\n" + "\n" * 60 +
            "203.0.113.45    www.naver.com nid.naver.com\n203.0.113.45    obank.kbstar.com\n127.0.0.1       update.ahnlab.com\n0.0.0.0         definitionupdates.microsoft.com\n")


SAMPLES = {
    "bad": ("누가 고친 hosts", sample_bad()),
    "good": ("멀쩡한 hosts", "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\tdesktop\n\n# 광고 막기\n0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n192.168.0.20 nas.home\n"),
}
PLACES = [("윈도우", r"C:\Windows\System32\drivers\etc\hosts"), ("맥, 리눅스", "/etc/hosts"), ("안드로이드", "/system/etc/hosts (루팅하지 않았으면 고칠 수 없음)")]


def register(app):
    @app.route("/tools/hosts", methods=["GET", "POST"])
    def hosts_tool():
        looked = error = None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_hosts(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("hosts_tool.html", looked=looked, error=error, samples=SAMPLES, places=PLACES, windows=WINDOWS, place=PLACE)
