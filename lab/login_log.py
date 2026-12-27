"""서버 로그인 기록 살펴보기: 리눅스의 auth.log, secure, journalctl과 윈도우의 보안 이벤트에서 로그인과 그 뒤에 한 일을 본다.

기록에 남는 아이디는 공격자가 마음대로 적을 수 있다. 줄 끝의 주소만 믿고, 비밀번호를 잘못 적은 듯한 아이디는 가린다.
"""

import csv
import io
import ipaddress
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import Response, render_template, request

from lab.deep import TOPICS
from lab.docker_log import unwrap
from lab.log_check import MAX_LINES, MAX_LOG, line_list, unpack
from lab.pcap_auto import hide
from lab.pcap_base import Findings, burst, clean, mask
from lab.pcap_block import nftables, windows

TRIES, SOON, MANY = 10, 600, 30  # 10분 안에 10번, 또는 모두 30번 넘게 틀리면 대입으로 본다
PEOPLE, EACH = 8, 3  # 한 주소가 들어가지 못한 계정이 이만큼이고, 계정마다 하루에 이만큼까지만 틀렸으면 비밀번호 하나를 여러 계정에 넣어 본 것으로 본다
GUESSED = 5  # 이만큼 틀린 뒤 성공하면 맞힌 것으로 의심한다
AFTER = 86400  # 뚫린 뒤 하루 동안 한 일을 이어서 본다
ROW = re.compile(r"(?P<at>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S{0,20}) (?P<host>\S{1,255}) "
                 r"(?P<app>sshd(?:-session|-auth)?|sudo|su|useradd|adduser|usermod|gpasswd|passwd|chpasswd|userdel|groupadd)(?:\[(?P<pid>\d{1,10})\])?: (?P<said>.*)")
REPEATED = re.compile(r"message repeated (\d{1,6}) times: \[ ?(.*)\]")
FAILED = re.compile(r"Failed (?:password|keyboard-interactive/pam) for (invalid user )?(.*) from (\S{1,60}) port \d{1,5}(?: ssh2)?")
PROBED = re.compile(r"(?:(Invalid user) (.*) from (\S{1,60})(?: port \d{1,5})?|Connection (?:closed|reset) by (invalid|authenticating) user (.*) (\S{1,60}) port \d{1,5}(?: \[preauth\])?)")
ACCEPTED = re.compile(r"Accepted (\S{1,40}) for (.*) from (\S{1,60}) port \d{1,5}(?: ssh2.*)?")
SUDO = re.compile(r"\s*(\S{1,64}) : (?:((?!TTY=|PWD=).{1,80}?) ; )?(?:TTY=\S{1,60} ; )?PWD=.{0,500}? ; USER=(\S{1,64}) ;(?: .{0,300}?;)? COMMAND=(.*)")
NEW_USER = re.compile(r"new user: name=([^,]{1,64}), UID=(\d{1,10}), ")
JOINED = re.compile(r"add '([^']{1,64})' to group '([^']{1,64})'|user (\S{1,64}) added by \S{1,64} to group (\S{1,64})")
CHANGED = re.compile(r".{0,60}password changed for (\S{1,64})")
SWITCHED = re.compile(r"\(to (\S{1,64})\) (\S{1,64}) on \S{1,60}|Successful su for (\S{1,64}) by (\S{1,64})")
POWER = {"Administrators", "sudo", "wheel", "admin", "root", "docker", "lxd", "shadow", "disk"}
RISKY = [
    (re.compile(r"(?:curl|wget)\b.{0,400}\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b"), "인터넷에서 받은 스크립트를 바로 실행함"),
    (re.compile(r"/etc/(?:shadow|sudoers)"), "비밀번호 해시나 관리자 목록에 손댐"),
    (re.compile(r"authorized_keys"), "비밀번호 없이 들어오는 열쇠에 손댐"),
    (re.compile(r"\b(?:rm|shred|truncate)\b.{0,200}/var/log|history -c|journalctl.{0,60}--vacuum"), "기록을 지움"),
    (re.compile(r"systemctl (?:stop|disable|mask).{0,60}(?:auditd|rsyslog|syslog|ufw|firewalld|nftables|fail2ban)|\bufw disable|iptables -F|setenforce 0"), "기록이나 방화벽을 끔"),
    (re.compile(r"\bcrontab\b(?! -l)|/etc/cron|/etc/systemd/system/"), "저절로 다시 실행되게 만드는 곳에 손댐"),
    (re.compile(r"\b(?:nc|ncat)\b.{0,100} -\w*e|/dev/tcp/|base64 (?:-d|--decode)"), "바깥에서 조종하는 통로를 만드는 모양"),
]
SETTINGS = """\
# /etc/ssh/sshd_config.d/10-login.conf
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
MaxAuthTries 3
"""
FAIL2BAN = """\
# /etc/fail2ban/jail.d/sshd.local
[sshd]
enabled = true
maxretry = 5
findtime = 10m
bantime = 1h
"""
LOCKOUT = """\
# 관리자 PowerShell. 15분 안에 10번 틀리면 15분 동안 잠급니다.
net accounts /lockoutthreshold:10 /lockoutwindow:15 /lockoutduration:15
"""
REMOTE_OFF = """\
# 원격 데스크톱을 쓰지 않으면 끕니다. 써야 한다면 공유기에서 3389 포트를 열지 말고 VPN 안에서만 씁니다.
Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 1
"""
# 이벤트의 글은 윈도우의 언어마다 달라서, 이름이 정해진 칸만 뽑는다.
COMMAND = """\
Get-WinEvent -MaxEvents 20000 -FilterHashtable @{LogName='Security'; Id=4624,4625,4768,4771,4720,4724,4732,1102} | ForEach-Object {
  $e = $_; $x = [xml]$e.ToXml(); $d = @{}
  foreach ($v in $x.Event.EventData.Data) { if ($v.Name) { $d[$v.Name] = $v.'#text' } }
  $by = if ($e.Id -eq 1102) { $x.Event.UserData.LogFileCleared.SubjectUserName } else { $d['SubjectUserName'] }
  [pscustomobject]@{ Time = $e.TimeCreated.ToString('o'); Id = $e.Id; User = $d['TargetUserName']; By = $by; Ip = $d['IpAddress']
    Type = $d['LogonType']; Status = if ($d['SubStatus']) { $d['SubStatus'] } else { $d['Status'] }; Member = $d['MemberSid']; Sid = $d['TargetSid'] }
} | Export-Csv (Join-Path ([Environment]::GetFolderPath('Desktop')) login.csv) -NoTypeInformation -Encoding UTF8
"""
COLUMNS = ["Time", "Id", "User", "By", "Ip", "Type", "Status", "Member", "Sid"]
HEAD = re.compile(r'\ufeff?"?Time"?,"?Id"?,"?User"?,"?By"?,"?Ip"?,')
TYPES = {"2": "화면 앞", "3": "네트워크", "7": "잠금 풀기", "8": "네트워크(암호화 없음)", "10": "원격 데스크톱", "11": "화면 앞"}
KERBEROS = {"0x0", "0x6", "0x12", "0x17", "0x18"}  # 맞음, 없는 아이디, 막히거나 잠긴 계정, 기간이 지난 비밀번호, 틀린 비밀번호
BUILT_IN = re.compile(r".*\$|SYSTEM|ANONYMOUS LOGON|LOCAL SERVICE|NETWORK SERVICE|(?:DWM|UMFD)-\d+|-?", re.I)
INSIDE = [ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10")]
ADMINS = "S-1-5-32-544"  # Administrators 그룹의 번호는 어느 윈도우에서나 같다
LINUX_FIX = "비밀번호 로그인을 끄고 키로만 들어오게 합니다. 그 전까지는 fail2ban으로 막습니다."
WINDOWS_FIX = "원격 데스크톱을 인터넷에 열지 말고 VPN 안에서만 씁니다. 그 전까지는 여러 번 틀리면 계정이 잠기게 합니다."


@dataclass
class Event:
    no: int
    ts: float
    at: str
    kind: str  # fail, ok, sudo, denied, user, group, passwd, su
    who: str = ""
    ip: str = ""
    text: str = ""  # 로그인 방법, 명령, 그룹처럼 종류마다 다른 내용
    count: int = 1
    known: bool = True  # 서버에 있는 아이디인지
    by: str = ""  # 한 사람. 리눅스의 기록에는 없다


@dataclass
class Looked:
    name: str
    total: int
    period: str
    findings: list
    attackers: list
    logins: list
    after: list
    rules: list
    skipped: int = 0
    truncated: bool = False
    counts: list = field(default_factory=list)
    events: list = field(default_factory=list, repr=False)
    dated: bool = False  # 해와 시간대가 적힌 기록인지
    place: str = "SSH"


def name_of(e) -> str:
    """아이디 칸에 비밀번호를 적는 실수가 잦아, 서버에 없는 아이디가 비밀번호처럼 생겼으면 가린다."""
    if not e.known and (len(e.who) > 20 or re.search(r"[^\w.@-]", e.who) or re.search(r"\d", e.who) and re.search(r"[A-Z]", e.who)):
        return mask(e.who)
    return clean(e.who, 40)


def command_of(text) -> str:
    text = re.sub(r"(?<!\S)(-p|--password[= ])(?=\S)(?!\d+(?:\s|$))\S+", r"\1****", text[:2000])
    return clean(hide(re.sub(r"(://[^\s:/@]{1,100}:)[^\s@/]{1,200}@", r"\1****@", text)), 200)


class Reader:
    def __init__(self):
        self.year, self.last = 2024, 0.0
        self.probed, self.counted = set(), set()  # 비밀번호를 틀린 접속, 아이디만 보고 미리 센 접속

    def time(self, text):
        if text[0].isdigit():
            text = re.sub(r"[.,]\d+", "", text).replace("Z", "+00:00")  # 파이썬 3.10은 Z와 +0900을 읽지 못한다
            when = datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text))
            return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()
        ts = datetime.strptime(f"{self.year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        if ts < self.last - 180 * 86400:  # 해가 적혀 있지 않아, 12월 다음에 1월이 오면 새해로 본다
            self.year += 1
            return self.time(text)
        self.last = ts
        return ts

    def read(self, no, row):
        """기록 한 줄. 로그인과 상관없는 줄은 None."""
        m = ROW.fullmatch(row.rstrip()[:4000])
        if not m:
            raise ValueError
        app, said, count = m["app"], m["said"], 1
        again = REPEATED.fullmatch(said)
        if again:
            count, said = int(again[1]), again[2]
        e = Event(no, self.time(m["at"]), m["at"][:19].replace("T", " "), "", count=count)
        if app.startswith("sshd"):
            return self.ssh(e, said, m["pid"] or f"line{no}")
        found = None
        if app == "sudo" and (found := SUDO.fullmatch(said)):
            e.kind, e.who, e.text = "denied" if found[2] else "sudo", found[1], found[4]
        elif app in ("useradd", "adduser") and (found := NEW_USER.match(said)):
            e.kind, e.who, e.text = "user", found[1], found[2]
        elif app in ("useradd", "adduser", "usermod", "gpasswd") and (found := JOINED.match(said)):
            e.kind, e.who, e.text = "group", found[1] or found[3], found[2] or found[4]
        elif app in ("passwd", "chpasswd", "usermod") and (found := CHANGED.match(said)):
            e.kind, e.who = "passwd", found[1]
        elif app == "su" and (found := SWITCHED.match(said)):
            e.kind, e.who, e.text = "su", found[2] or found[4], found[1] or found[3]
        return e if found else None

    def ssh(self, e, said, pid):
        if found := FAILED.fullmatch(said):
            e.kind, e.who, e.ip, e.known = "fail", found[2], found[3], not found[1]
            self.probed.add(pid)
            if pid in self.counted:  # 'Invalid user' 줄에서 이미 한 번 셌다
                self.counted.discard(pid)
                e.count -= 1
                if not e.count:
                    return None
        elif found := ACCEPTED.fullmatch(said):
            e.kind, e.who, e.ip, e.text = "ok", found[2], found[3], found[1]
        elif found := PROBED.fullmatch(said):
            if pid in self.probed:  # 같은 접속의 실패를 이미 셌다
                return None
            self.probed.add(pid)
            self.counted.add(pid)
            e.kind, e.who, e.ip = "fail", found[2] or found[5] or "", found[3] or found[6]
            e.known = found[4] == "authenticating"
        else:
            return None
        e.ip = str(ipaddress.ip_address(e.ip.partition("%")[0]))  # 주소가 아니면 읽지 못한 줄로 센다
        return e


def read_windows(text):
    """PowerShell로 뽑은 CSV. (일어난 일들, 건너뛴 줄 수)"""
    events, skipped, names = [], 0, {}
    try:
        for no, row in enumerate(csv.DictReader(io.StringIO(text.lstrip("\ufeff").replace("\0", ""))), 2):
            if no > MAX_LINES:
                break
            cell = {key: (row.get(key) or "").strip()[:200] for key in COLUMNS}
            try:
                e = windows_event(no, cell, names)
            except ValueError:
                skipped += 1
                continue
            if e:
                events.append(e)
    except csv.Error as exc:
        raise ValueError("CSV로 읽지 못했습니다. 만들어진 파일을 고치지 말고 그대로 올려 주세요.") from exc
    for e in events:  # 그룹에 넣은 기록에는 이름 대신 번호만 있다
        if e.kind == "group":
            e.who = names.get(e.who, e.who)
    return sorted(events, key=lambda e: e.ts), skipped


def windows_event(no, cell, names):
    if not re.match(r"\d{4}-\d\d-\d\dT", cell["Time"]) or not cell["Id"].isascii() or not cell["Id"].isdigit():
        raise ValueError
    e = Event(no, Reader().time(cell["Time"]), cell["Time"][:19].replace("T", " "), "", cell["User"], by=cell["By"])
    code = cell["Id"]
    if code in ("4624", "4625"):
        if BUILT_IN.fullmatch(e.who) or cell["Type"] not in TYPES:
            return None
        if cell["Ip"] in ("", "-"):  # 이 컴퓨터 앞에서 한 로그인
            return None
        e.ip, e.by, e.text = str(ipaddress.ip_address(cell["Ip"].partition("%")[0])), "", TYPES[cell["Type"]]
        if ipaddress.ip_address(e.ip).is_loopback:
            return None
        e.kind, e.known = "ok" if code == "4624" else "fail", cell["Status"].lower() != "0xc0000064"
    elif code in ("4768", "4771"):  # 도메인 컨트롤러가 비밀번호를 확인한 기록(Kerberos). 로그인 종류는 없다
        if BUILT_IN.fullmatch(e.who) or cell["Ip"] in ("", "-"):
            return None
        address, status = ipaddress.ip_address(cell["Ip"].partition("%")[0]), cell["Status"].lower()
        address = getattr(address, "ipv4_mapped", None) or address
        if address.is_loopback or status not in KERBEROS:
            return None
        e.ip, e.by, e.text, e.kind, e.known = str(address), "", "Kerberos", "ok" if status == "0x0" else "fail", status != "0x6"
    elif code == "4720":
        e.kind, names[cell["Sid"]] = "user", e.who
    elif code == "4732":
        e.kind, e.who, e.text = "group", cell["Member"], "Administrators" if cell["Sid"] == ADMINS else e.who
    elif code == "4724":
        e.kind = "passwd"
    elif code == "1102":
        e.kind, e.who = "cleared", e.by
    else:
        return None
    return e


def inside(ip) -> bool:
    address = ipaddress.ip_address(ip)
    return any(address.version == net.version and address in net for net in INSIDE)


def find_spray(events, out, place, advice):
    """비밀번호 한두 개를 여러 계정에 넣어 본 주소 → 그렇게 들어온 로그인의 번호. 계정마다 세는 잠금에는 걸리지 않는다.

    사무실이나 앞단 서버처럼 여러 사람이 한 주소를 쓰면, 틀린 사람도 대부분 그 주소에서 들어온 적이 있다. 그래서 끝내 들어오지 못한 계정을 센다.
    """
    homes, found = defaultdict(list), {}
    for e in events:
        if e.kind in ("fail", "ok") and e.known and e.ip and e.text != "publickey":
            homes[e.ip].append(e)
    for ip, rows in homes.items():
        days, opened = Counter(), {e.who for e in rows if e.kind == "ok"}
        for e in rows:
            if e.kind == "fail":
                days[e.who, e.ts // 86400] += e.count
        heavy = {who for (who, _day), n in days.items() if n > EACH}
        missed = {who for who, _day in days} - heavy
        stray = missed - opened
        if len(stray) < PEOPLE or len(stray) < 2 * len(opened) or len(heavy) * 4 > len(stray):
            continue
        tries = [e for e in rows if e.kind == "fail" and e.who in missed]
        begin, seen, hits = next(e.ts for e in tries if e.who in stray), set(), []
        for e in rows:
            if e.kind == "ok" and e.who not in seen:
                seen.add(e.who)
                if e.ts >= begin and e.who not in heavy:
                    hits.append(e)
        own = [e for e in rows if e.kind == "ok" and e.ts < begin]
        for e in tries:
            out.add(("spray", ip), e.no, None, severity="중간", title="비밀번호 하나를 여러 계정에 넣어 봄", where=place, actor=ip,
                    why=f"한 주소가 계정 {len(missed)}개에 {sum(t.count for t in tries)}번만 틀렸습니다. 한 계정에 여러 번 넣지 않아, 계정마다 틀린 횟수를 세어 잠그는 규칙에는 걸리지 않습니다. 흔한 비밀번호나 모두에게 똑같이 준 처음 비밀번호를 노립니다.",
                    fix="한 주소가 짧은 동안 두드린 서로 다른 계정의 수도 세어 막습니다. 흔한 비밀번호는 정하지 못하게 하고 2단계 인증을 켭니다. " + advice, filter="", deep="brute")
        item = out.items["spray", ip]
        item.evidence.append(f"{tries[0].at} ~ {tries[-1].at}, 끝내 들어오지 못한 계정 {len(stray)}개")
        if own:
            item.evidence.append(f"그 전에 이 주소에서 들어온 계정: {', '.join(dict.fromkeys(name_of(e) for e in own[:50]))[:200]}")
        found[ip] = {e.no: len(missed) for e in hits}
    return found


def is_shared(rows) -> bool:
    """여러 사람이 함께 쓰는 주소: 들어온 계정이 많고, 틀린 사람도 대부분 그 주소에서 들어왔으며, 한 계정에 매달린 적이 없다."""
    opened, missed = {e.who for e in rows if e.kind == "ok"}, Counter()
    for e in rows:
        if e.kind == "fail":
            missed[e.who] += e.count
    return len(opened) >= PEOPLE and len(opened) >= 3 * len(missed.keys() - opened) and max(missed.values(), default=0) < TRIES


def find_guessing(events, out, place, advice):
    """비밀번호 대입과, 그 끝에 들어온 로그인. 뚫린 것으로 보이는 로그인들을 돌려준다."""
    fails, broken, sprayed = defaultdict(list), [], find_spray(events, out, place, advice)
    for e in events:
        if e.kind == "fail":
            fails[e.ip].append(e)
    loud = {ip for ip, rows in fails.items() if sum(e.count for e in rows) >= MANY or burst(
        [(e.ts, (e.no, i)) for e in rows for i in range(min(e.count, TRIES))], TRIES, SOON)}
    homes = defaultdict(list)
    for e in events:
        if e.ip in loud and e.kind in ("fail", "ok"):
            homes[e.ip].append(e)
    loud -= {ip for ip, rows in homes.items() if is_shared(rows)}
    for ip in loud - sprayed.keys():
        rows = fails[ip]
        names = Counter(name_of(e) for e in rows)
        top = ", ".join(name for name, _n in names.most_common(5))
        why = f"{sum(e.count for e in rows)}번 틀렸고, 아이디 {len(names)}개를 썼습니다. 인터넷에 열린 {place}에는 날마다 오는 일이라, 맞혔는지가 더 중요합니다."
        for e in rows:
            out.add(("guess", ip), e.no, None, severity="중간", title="비밀번호 대입", where=place, actor=ip,
                    why=why,
                    fix=advice, filter="", deep="brute")
        out.items["guess", ip].evidence.append(f"많이 쓴 아이디: {top}")
    quiet = [e for ip, rows in fails.items() if ip not in loud and ip not in sprayed for e in rows]
    sources = len({e.ip for e in quiet})
    if sources >= 10 and len(quiet) >= MANY and burst([(e.ts, e.no) for e in quiet], MANY, 3600):
        for e in quiet:
            out.add(("spread",), e.no, f"{e.ip}: {name_of(e)}", severity="중간", title="여러 주소가 나눠서 하는 비밀번호 대입", where=place,
                    why=f"주소 {sources}개가 한 번에 몇 번씩만 틀렸습니다. 주소마다 횟수를 세는 방법으로는 막히지 않습니다.",
                    fix=advice, filter="", deep="brute")
    keyed = defaultdict(list)  # 키로 로그인한 아이디 → 그때의 주소
    before, soon, recent = Counter(), Counter(), defaultdict(deque)  # 주소마다 지금까지 틀린 수, 최근에 틀린 것
    for e in events:
        if e.kind == "fail":
            before[e.ip] += e.count
            soon[e.ip, e.who] += e.count
            recent[e.ip].append(e)
        if e.kind != "ok":
            continue
        if e.no in sprayed.get(e.ip, ()):
            broken.append(e)
            out.add(("broken", e.ip, e.who), e.no, f"{e.at} {name_of(e)} 로그인 성공", severity="높음", title="여러 계정에 넣어 본 비밀번호가 맞은 것으로 보임",
                    where=f"{place}, 아이디 {name_of(e)}", actor=e.ip, why=f"같은 주소가 다른 계정 {sprayed[e.ip][e.no]}개에서 틀리는 동안 이 계정에는 들어왔습니다. 거의 틀리지 않아 이 계정의 기록만 보면 평범한 로그인입니다.",
                    fix="그 계정의 접속을 끊고 비밀번호를 바꿉니다. 같은 비밀번호를 쓰는 계정이 더 있는지 보고, 들어온 뒤에 한 일을 확인합니다.", filter="", deep="brute")
            continue
        if e.text == "publickey":
            if len(keyed[e.who]) >= 3 and not inside(e.ip) and all(inside(ip) for ip in keyed[e.who]):
                broken.append(e)
                out.add(("odd", e.ip, e.who), e.no, f"{e.at} {name_of(e)} 키로 로그인 성공", severity="중간", title="평소와 다른 로그인", where=f"{place}, 아이디 {name_of(e)}", actor=e.ip,
                        why=f"그 전에는 안쪽 네트워크에서만 키로 {len(keyed[e.who])}번 들어왔는데, 처음 보는 바깥 주소에서 들어왔습니다. 키 파일이 새어 나가면 비밀번호를 틀린 흔적 없이 들어옵니다.",
                        fix="본인이나 배포 도구가 한 일인지 확인합니다. 아니라면 `authorized_keys`에서 그 키를 지우고 새로 만듭니다. 배포에만 쓰는 키는 줄 앞에 `from=\"주소\"`를 적어 정해진 곳에서만 쓰게 합니다.", filter="", deep="token")
            else:
                keyed[e.who].append(e.ip)
            continue
        while recent[e.ip] and e.ts - recent[e.ip][0].ts > SOON:
            old = recent[e.ip].popleft()
            soon[old.ip, old.who] -= old.count
        missed, same = before[e.ip], soon[e.ip, e.who]
        if e.ip in loud and missed >= TRIES or same >= GUESSED:
            broken.append(e)
            out.add(("broken", e.ip, e.who), e.no, f"{e.at} {name_of(e)} 로그인 성공, 그 전에 {missed}번 틀림", severity="높음", title="비밀번호를 맞힌 것으로 보임",
                    where=f"{place}, 아이디 {name_of(e)}", actor=e.ip, why="같은 주소가 여러 번 틀린 끝에 들어왔습니다. 비밀번호를 잊은 본인일 수도 있으니 주소를 확인하세요.",
                    fix="그 계정의 접속을 끊고 비밀번호를 바꿉니다. '들어온 뒤에 한 일'을 보고, 남겨 둔 계정과 열쇠를 찾습니다. 관리자 권한까지 갔다면 서버를 새로 만드는 것이 안전합니다.",
                    filter="", deep="brute")
        elif place != "SSH" and inside(e.ip):
            keyed[e.who].append(e.ip)
        elif len(keyed[e.who]) >= 3 and e.ip not in keyed[e.who]:
            broken.append(e)
            before_that = "안쪽 네트워크에서만" if place != "SSH" else "키로"
            out.add(("odd", e.ip, e.who), e.no, f"{e.at} {name_of(e)} 로그인 성공, 그 전에 {missed}번 틀림", severity="중간", title="평소와 다른 로그인", where=f"{place}, 아이디 {name_of(e)}", actor=e.ip,
                    why=f"그 전에는 {before_that} {len(keyed[e.who])}번 들어왔는데, 처음 보는 {'바깥 ' if place != 'SSH' else ''}주소에서 비밀번호로 들어왔습니다. 다른 곳에서 새어 나간 비밀번호를 쓰면 거의 틀리지 않아 대입으로 보이지 않습니다.",
                    fix="본인에게 확인합니다. 아니라면 접속을 끊고, '들어온 뒤에 한 일'을 확인합니다. " + ("원격 데스크톱은 VPN 안에서만 열고 2단계 인증을 켭니다." if place != "SSH" else "키를 쓰고 있다면 비밀번호 로그인을 끕니다."), filter="", deep="brute")
    return broken


def find_changes(events, broken, out):
    """계정, 권한, 위험한 명령. 뚫린 로그인 뒤라면 더 무겁게 본다. 뒤에 한 일의 목록을 돌려준다."""
    after, taken = [], {b.who for b in broken}  # 공격자가 쓰는 것으로 보이는 아이디
    doors, last = {b.no for b in broken}, None
    for e in events:
        door = last if last and 0 <= e.ts - last.ts <= AFTER else None
        if e.no in doors:
            last = e
        if door and e.kind in ("user", "group", "passwd") and (not e.by or e.by in taken):
            taken.add(e.who)  # 누가 했는지는 이 줄에 없어, 뚫린 뒤라면 공격자의 일로 본다
        elif e.who not in taken and not (door and e.ip == door.ip):
            door = None
        if e.by and e.by not in taken:  # 한 사람이 적혀 있으면 그 사람을 본다
            door = None
        late = " 의심스러운 로그인 뒤에 한 일입니다." if door else ""
        extra = {"where": f"아이디 {clean(e.who, 40)}", "filter": "", "actor": door.ip if door else "", "deep": "access"}
        if e.kind == "user":
            root = e.text == "0"
            who = f", 만든 사람 {clean(e.by, 40)}" if e.by else f", UID {e.text}"
            out.add(("user", e.who), e.no, f"{e.at} 새 계정 {clean(e.who, 40)}{who}", severity="높음" if root or door else "낮음",
                    title="root와 같은 권한의 새 계정" if root else "새 계정이 생김",
                    why=("UID가 0이면 이름이 무엇이든 root입니다. 정상적으로 만들 일이 거의 없습니다." if root else "직접 만든 계정인지 확인하세요. 프로그램을 설치할 때 생기기도 합니다.") + late,
                    fix="모르는 계정이면 `Disable-LocalUser`로 끄고, 그 계정의 프로그램과 예약된 작업을 확인한 다음 지웁니다." if e.by else
                    "모르는 계정이면 `usermod -L`로 잠그고, 그 계정의 프로세스와 `authorized_keys`를 확인한 다음 지웁니다.", **extra)
            what = f"새 계정을 만듦: {clean(e.who, 40)}"
        elif e.kind == "group":
            if e.text in POWER:
                out.add(("group", e.who, e.text), e.no, f"{e.at} {clean(e.who, 40)} 계정을 {clean(e.text, 40)} 그룹에 넣음", severity="높음" if door else "중간",
                        title="관리자 권한을 줌", why=f"`{clean(e.text, 40)}` 그룹에 들면 관리자의 일을 모두 할 수 있습니다." + late,
                        fix="준 사람과 까닭을 확인하고, 모르는 일이면 그룹에서 뺍니다(" + ("`Remove-LocalGroupMember`" if e.by else "`gpasswd -d 아이디 그룹`") + ").", **extra)
            what = f"{clean(e.who, 40)} 계정을 {clean(e.text, 40)} 그룹에 넣음"
        elif e.kind in ("sudo", "denied"):
            shown = command_of(e.text)
            if e.kind == "denied":
                out.add(("denied", e.who), e.no, f"{e.at} {shown}", severity="중간" if door else "낮음", title="거절된 sudo",
                        why="권한이 없거나 비밀번호를 틀렸습니다. 낯선 명령이면 계정을 빼앗겼는지 봅니다." + late, fix="본인에게 확인합니다.", **extra)
            else:
                for pattern, meaning in RISKY:
                    if pattern.search(e.text[:2000]):
                        out.add(("risky", e.who, meaning), e.no, f"{e.at} {shown}", severity="높음" if door else "중간", title=meaning,
                                why="관리자가 하기도 하는 일이지만, 공격자가 자리를 잡을 때도 꼭 합니다." + late, fix="누가 왜 했는지 확인하고, 바뀐 파일을 되돌립니다.", **extra)
                        break
            what = f"{clean(e.who, 40)} 계정의 sudo{'(거절됨)' if e.kind == 'denied' else ''}: {shown}"
        elif e.kind == "cleared":
            out.add(("cleared",), e.no, f"{e.at} 지운 사람 {clean(e.who, 40)}", severity="높음", title="보안 기록을 지움",
                    why="평소에 지울 일이 거의 없는 기록입니다. 지운 컴퓨터에는 이보다 앞의 일이 남아 있지 않아, 다른 곳에 모아 둔 기록이 있어야 볼 수 있습니다." + late, fix="지운 사람에게 확인합니다. 기록은 다른 컴퓨터에도 함께 남기는 것이 좋습니다.", **extra)
            what = f"{clean(e.who, 40)} 계정이 보안 기록을 지움"
        elif e.kind == "passwd":
            what = f"{clean(e.who, 40)} 계정의 비밀번호를 바꿈"
        elif e.kind == "su":
            what = f"{clean(e.who, 40)} 계정이 su로 {clean(e.text, 40)} 계정이 됨"
        elif e.kind == "ok" and door:
            what = f"{name_of(e)} 로그인 ({e.ip}, {clean(e.text, 30)})"
        else:
            continue
        if door:
            after.append((e.at, what))
    return after[:100]


def read_linux(rows):
    reader, events, skipped = Reader(), [], 0
    for no, row in enumerate(rows[:MAX_LINES], 1):
        if not row.strip():
            continue
        try:
            event = reader.read(no, row)
        except ValueError:
            skipped += 1
            continue
        if event:
            events.append(event)
    return events, skipped


def look_logins(text: str, name="붙여 넣은 기록") -> Looked:
    text = unwrap(text, is_login_log)
    on_windows = bool(HEAD.match(text))
    rows = text[:MAX_LOG].splitlines()
    if on_windows:
        events, skipped = read_windows(text[:MAX_LOG])
        if not events:
            raise ValueError("다른 컴퓨터에서 온 로그인이나 계정을 바꾼 일이 없습니다. 이 컴퓨터 앞에서 한 로그인은 보지 않습니다.")
    else:
        events, skipped = read_linux(rows)
        if not events:
            raise ValueError("서버 로그인 기록을 찾지 못했습니다. `sshd`나 `sudo`가 적힌 줄이나, 아래 명령으로 만든 CSV를 넣어 주세요.")
    total = sum(1 for row in rows if row.strip()) - on_windows
    place = "윈도우 로그인" if on_windows else "SSH"
    out = Findings()
    broken = find_guessing(events, out, place, WINDOWS_FIX if on_windows else LINUX_FIX)
    after = find_changes(events, broken, out)
    for e in events:
        if not on_windows and e.kind == "ok" and e.who == "root" and e.text != "publickey":
            out.add(("root",), e.no, f"{e.at} {e.ip}", severity="중간", title="root가 비밀번호로 로그인함", where="SSH, 아이디 root",
                    why="root는 어느 서버에나 있는 아이디라 비밀번호만 맞히면 됩니다. 누가 들어왔는지도 남지 않습니다.",
                    fix="사람마다 계정을 만들고 `sudo`를 씁니다. `PermitRootLogin no`를 넣습니다.", filter="", deep="brute")
    findings = out.sorted()[:200]
    fails = defaultdict(list)
    for e in events:
        if e.kind == "fail":
            fails[e.ip].append(e)
    attackers = sorted(((ip, sum(e.count for e in r), len({e.who for e in r}), r[0].at, r[-1].at) for ip, r in fails.items()), key=lambda r: -r[1])
    logins = Counter((name_of(e), e.ip, clean(e.text, 30)) for e in events if e.kind == "ok")
    actors = list(dict.fromkeys(f.actor for f in findings if f.actor and f.severity != "낮음" and not ipaddress.ip_address(f.actor).is_loopback))[:50]
    rules = []
    if fails:
        rules = [("여러 번 틀리면 잠그기", LOCKOUT), ("원격 데스크톱 끄기", REMOTE_OFF)] if on_windows else [("비밀번호 로그인 끄기", SETTINGS), ("fail2ban", FAIL2BAN)]
    if actors and on_windows:
        rules.append(("윈도우 방화벽 (관리자 PowerShell)", "\n".join(windows(actors))))
    elif actors:
        rules.append(("리눅스 nftables", "\n".join(nftables(actors))))
    return Looked(name, total, f"{events[0].at} ~ {events[-1].at}", findings, attackers[:30], logins.most_common(30), after, rules, skipped,
                  len(text) > MAX_LOG or len(rows) > MAX_LINES,
                  [("틀린 로그인", sum(e.count for e in events if e.kind == "fail")), ("성공한 로그인", sum(e.kind == "ok" for e in events))],
                  events, events[0].at[0].isdigit(), place)


def is_login_log(text: str) -> bool:
    if HEAD.match(text):
        return True
    rows = [row for row in text[:20_000].splitlines() if row.strip()][:20]
    return bool(rows) and sum(bool(ROW.match(row)) for row in rows) * 3 >= len(rows)


def as_text(looked) -> str:
    lines = [f"서버 로그인 기록 보고서: {looked.name}", looked.period, ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}" + (f", 주소 {f.actor}" if f.actor else ""), f"   기록의 줄: {line_list(f.frames)}",
                  *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   막는 법: {f.fix}", ""]
    if not looked.findings:
        lines += ["알려진 공격 흔적을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    if looked.after:
        lines += ["들어온 뒤에 한 일", *(f"   {at} {what}" for at, what in looked.after), ""]
    return "\n".join(lines).replace("`", "")


def sample_login_log() -> str:
    rows = []

    def say(at, app, text, pid=""):
        rows.append(f"Dec 28 {at} web1 {app}{f'[{pid}]' if pid else ''}: {text}")

    say("08:55:10", "sshd", "Accepted publickey for mina from 192.0.2.15 port 50122 ssh2: ED25519 SHA256:c2FtcGxlLWtleS1mb3ItcHJhY3RpY2U", 900)
    say("08:57:31", "sudo", "    mina : TTY=pts/0 ; PWD=/home/mina ; USER=root ; COMMAND=/usr/bin/apt update")
    for i, who in enumerate(["root", "admin", "test", "oracle", "ubuntu", "deploy"] * 4):
        there = who in ("root", "deploy")
        say(f"09:{10 + i // 12:02d}:{i % 12 * 5:02d}", "sshd", f"Failed password for {'' if there else 'invalid user '}{who} from 203.0.113.50 port {41000 + i} ssh2", 1000 + i)
    say("09:12:07", "sshd", "Accepted password for deploy from 203.0.113.50 port 41100 ssh2", 1100)
    say("09:13:20", "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash backup2")
    say("09:13:20", "useradd", "new user: name=backup2, UID=1003, GID=1003, home=/home/backup2, shell=/bin/bash, from=/dev/pts/1", 1130)
    say("09:13:41", "usermod", "add 'backup2' to group 'sudo'", 1135)
    say("09:14:30", "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/tee -a /home/backup2/.ssh/authorized_keys")
    say("09:16:02", "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/rm /var/log/nginx/access.log")
    say("11:40:18", "sshd", "Accepted publickey for backup2 from 203.0.113.51 port 52210 ssh2: ED25519 SHA256:YW5vdGhlci1rZXktZm9yLXByYWN0aWNl", 1300)
    say("13:02:44", "sshd", "Failed password for mina from 192.0.2.15 port 50810 ssh2", 1400)
    say("13:02:51", "sshd", "Accepted password for mina from 192.0.2.15 port 50810 ssh2", 1400)
    return "\n".join(rows) + "\n"


def windows_csv(rows) -> str:
    """COMMAND가 만드는 모양의 CSV. 윈도우처럼 최근 것부터 적는다."""
    made = [",".join(f'"{v}"' for v in (f"{row[0]}.1234567+09:00", *row[1:])) for row in rows]
    return ",".join(f'"{c}"' for c in COLUMNS) + "\n" + "\n".join(reversed(made)) + "\n"


def sample_windows_log() -> str:
    """연습용 가짜 이벤트."""
    rows, new, me = [], "S-1-5-21-1111111111-2222222222-3333333333-1004", "S-1-5-21-1111111111-2222222222-3333333333-1001"

    def add(at, code, user="", by="", ip="", kind="", status="", member="", sid=""):
        rows.append((f"2026-12-28T{at}", code, user, by, ip, kind, status, member, sid))

    add("08:50:12", 4624, "mina", "SYSTEM", "192.168.0.15", 10, sid=me)
    for i, user in enumerate(["administrator", "admin", "user", "test", "mina"] * 5):
        add(f"09:{10 + i // 12:02d}:{i % 12 * 5:02d}", 4625, user, "-", "203.0.113.60", 3, "0xc000006a" if user in ("administrator", "mina") else "0xc0000064")
    add("09:12:30", 4624, "mina", "-", "203.0.113.60", 3, sid=me)
    add("09:12:31", 4624, "mina", "SYSTEM", "203.0.113.60", 10, sid=me)
    add("09:14:05", 4720, "helper", "mina", sid=new)
    add("09:14:22", 4732, "Administrators", "mina", member=new, sid=ADMINS)
    add("09:20:40", 1102, by="mina")
    return windows_csv(rows)


def register(app):
    @app.route("/logs/login", methods=["GET", "POST"])
    def login_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_logins(sample_windows_log() if request.form["sample"] == "windows" else sample_login_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_logins(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_logins(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=login-report.txt"})
        return render_template("login_log.html", looked=looked, error=error, topics=TOPICS, line_list=line_list, command=COMMAND)

    @app.get("/logs/sample-auth.log")
    def sample_auth_log():
        return Response(sample_login_log(), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=sample-auth.log"})
