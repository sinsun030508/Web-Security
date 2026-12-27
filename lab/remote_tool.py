"""애니데스크, 팀뷰어, 윈도우 원격 데스크톱이 남긴 접속 기록에서, 누가 언제 어떻게 들어왔는지 살펴본다."""

import csv
import io
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
KST = timezone(timedelta(hours=9))
MAX_ROWS, MAX_LISTED, MAX_LINES = 200, 12, 300_000
ANY, TEAM, RDP = "애니데스크", "팀뷰어", "원격 데스크톱"

# 애니데스크 connection_trace.txt: 방향, 날짜와 시각(UTC), 허락한 방법, 별명, 번호
TRACE = re.compile(r"[ \t]*(Incoming|Outgoing)[ \t]+(\d{4}-\d\d-\d\d), (\d\d:\d\d)[ \t]+(\w{1,20})[ \t]+(\S{1,120})(?:[ \t]+(\S{1,120}))?[ \t]*")
# 애니데스크 file_transfer_trace.txt: 방법, 날짜와 시각, start나 finish, upload나 download, 이름
FILES = re.compile(r"[ \t]*(\w[\w ]{0,30}?)[ \t]+(\d{4}-\d\d-\d\d), (\d\d:\d\d)[ \t]+(start|finish|cancel)\w{0,4}[ \t]+(upload|download)[ \t]+'([^'\n]{1,300})'.{0,120}")
# 애니데스크 ad.trace, ad_svc.trace
LINE = re.compile(r"[ \t]*(?:info|warning|error)[ \t]+(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)\.\d{1,3}[ \t]+\w{1,12}[ \t][\d \t]{1,60}([\w.]{2,60}) - (.{0,600})")
LOGGED = re.compile(r"Logged in from (\[[0-9a-fA-F:.]{2,45}\]|[\d.]{7,15}):\d{1,5}\b")
ASKED = re.compile(r"Incoming session request: (.{0,120}?) \((\d{6,12})\)")
# 팀뷰어 Connections_incoming.txt: 번호, 이름, 시작, 끝(UTC), 윈도우 사용자, 종류, 접속 번호
TEAM_LINE = re.compile(r"[ \t]*(\d{6,12})[ \t]+(\S.{0,120}?)[ \t]+(\d\d-\d\d-\d{4} \d\d:\d\d:\d\d)[ \t]+(?:(\d\d-\d\d-\d{4} \d\d:\d\d:\d\d)[ \t]+)?(\S.{0,120}?)[ \t]+([A-Za-z]{3,30})[ \t]+(\{[0-9A-Fa-f-]{36}\})[ \t]*")
HEAD = re.compile(r'(?:#TYPE [^\n]{0,200}\n)?"?Time"?,"?Id"?,"?User"?,"?Ip"?,"?Session"?[ \t]*\r?(?:\n|\Z)')

HOW = {"user": "화면 앞의 사람이 수락", "passwd": "정해 둔 비밀번호로", "token": "저장해 둔 비밀번호로", "rejected": "거절함"}
EVENTS = {"21": "로그인", "22": "화면을 엶", "23": "로그아웃", "24": "연결을 끊음", "25": "끊어 둔 화면에 다시 들어옴", "1149": "접속만 이루어짐"}
COMMAND = """\
$logs = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
Get-WinEvent -FilterHashtable @{LogName=$logs; Id=21,23,24,25,1149} | ForEach-Object {
  $e = $_; $d = ([xml]$e.ToXml()).Event.UserData.EventXML
  $first = $e.Id -eq 1149
  [pscustomobject]@{ Time = $e.TimeCreated.ToString('o'); Id = $e.Id
    User = if ($first) { "$($d.Param2)\\$($d.Param1)" } else { $d.User }
    Ip = if ($first) { $d.Param3 } else { $d.Address }; Session = $d.SessionID }
} | Export-Csv (Join-Path ([Environment]::GetFolderPath('Desktop')) remote.csv) -NoTypeInformation -Encoding UTF8
"""
PLACES = [
    ("애니데스크: 들어온 사람", r"%ProgramData%\AnyDesk\connection_trace.txt"), ("애니데스크: 자세한 기록", r"%ProgramData%\AnyDesk\ad_svc.trace"), ("애니데스크: 설치하지 않고 썼을 때", r"%AppData%\AnyDesk\ad.trace"),
    ("애니데스크: 주고받은 파일", r"%AppData%\AnyDesk\file_transfer_trace.txt"), ("팀뷰어: 들어온 사람", r"C:\Program Files\TeamViewer\Connections_incoming.txt"),
]


@dataclass
class Visit:
    at: datetime
    app: str
    who: str
    how: str = ""
    where: str = ""
    end: datetime | None = None
    kind: str = ""  # passwd, token, user, rejected, 그리고 RDP는 사건 번호

    @property
    def night(self):
        return self.at.astimezone(KST).hour < 6

    @property
    def came(self):
        return self.kind not in ("rejected", "asked", "1149", "23", "24")

    def text(self):
        return f"{stamp(self.at)} {self.app} {self.who}" + (f" ({self.how})" if self.how else "") + (f", {self.where}" if self.where else "") + (f", {length(self.end - self.at)}" if self.end and self.end >= self.at else "")


@dataclass
class Looked:
    findings: list = field(default_factory=list)
    rows: list = field(default_factory=list)  # (때, 프로그램, 누구, 어떻게, 어디에서, 얼마나, 밤인가)
    notes: list = field(default_factory=list)


def sane(at):
    """이 프로그램들이 적었을 리 없는 해는 버린다."""
    return at if at and 2000 <= at.year < 2200 else None


def utc(day, clock):
    try:
        return sane(datetime.fromisoformat(f"{day}T{clock}").replace(tzinfo=timezone.utc))
    except ValueError:
        return None


def euro(text):
    """TeamViewer의 날-달-해 시각."""
    try:
        return sane(datetime.strptime(text, "%d-%m-%Y %H:%M:%S").replace(tzinfo=timezone.utc)) if text else None
    except ValueError:
        return None


def iso(text):
    """PowerShell의 ToString('o'). 소수점 아래 일곱 자리는 파이썬 3.10이 읽지 못해 뗀다."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?(Z|[+-]\d\d:\d\d)?", text.strip())
    try:
        at = sane(datetime.fromisoformat(m[1] + (m[2] or "").replace("Z", "+00:00"))) if m else None
    except ValueError:
        return None
    return at if at is None or at.tzinfo else at.replace(tzinfo=KST)


def stamp(at):
    return at.astimezone(KST).strftime("%Y-%m-%d %H:%M")


def length(gap):
    minutes = int(gap.total_seconds()) // 60
    return f"{minutes // 60}시간 {minutes % 60}분" if minutes >= 60 else f"{minutes}분" if minutes else "1분이 안 됨"


def place(text):
    """RDP 기록의 주소가 어디인가: public, private, loop, 빈 글(화면 앞이거나 모르는 값)."""
    text = text.strip().strip("[]")
    if re.fullmatch(r"::%\d{1,12}", text):
        return "loop"
    try:
        ip = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return ""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_loopback or ip.is_unspecified:
        return "loop"
    documents = any(ip in ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32") if ip.version == ipaddress.ip_network(net).version)
    return "public" if ip.is_global or documents else "private"


class Reader:
    def __init__(self):
        self.visits, self.files, self.out_going = [], [], 0
        self.last_ip = None  # ad.trace에서 방금 닿은 주소
        self.kinds = set()

    def text(self, rows):
        for row in rows:
            if len(row) > 1500:
                continue
            if m := TRACE.fullmatch(row):
                self.trace(m)
            elif m := TEAM_LINE.fullmatch(row):
                if at := euro(m[3]):
                    self.kinds.add("team")
                    kind = {"RemoteControl": "화면 조종", "FileTransfer": "파일 보내기", "VPN": "VPN", "RemoteSupport": "화면 조종"}.get(m[6], clean(m[6], 30))
                    self.visits.append(Visit(at, TEAM, f"{clean(m[2], 60)} ({m[1]})", kind, f"윈도우 사용자 {clean(m[5], 40)}", euro(m[4])))
            elif m := FILES.fullmatch(row):
                if at := utc(m[2], m[3]):
                    self.kinds.add("files")
                    self.files.append((at, m[4], m[5], clean(m[6], 80)))
            elif m := LINE.fullmatch(row):
                self.line(m)

    def trace(self, m):
        if not (at := utc(m[2], m[3])):
            return
        self.kinds.add("trace")
        if m[1] == "Outgoing":
            self.out_going += 1
            return
        kind, alias, number = m[4].lower(), clean(m[5], 60), clean(m[6] or m[5], 60)
        who = number if alias == number else f"{alias} ({number})"
        self.visits.append(Visit(at, ANY, who, HOW.get(kind, clean(m[4], 20)), kind=kind))

    def line(self, m):
        if not (at := utc(m[1], m[2])):
            return
        self.kinds.add("line")
        if ip := LOGGED.search(m[4]):
            self.last_ip = (at, ip[1].strip("[]"))
        elif asked := ASKED.search(m[4]):
            fresh = self.last_ip and timedelta(0) <= at - self.last_ip[0] <= timedelta(seconds=60)
            self.visits.append(Visit(at, ANY, f"{clean(asked[1], 60) or '이름 없음'} ({asked[2]})", "들어오려고 함", self.last_ip[1] if fresh else "", kind="asked"))

    def table(self, text):
        for row in csv.DictReader(io.StringIO(re.sub(r"\A#TYPE [^\n]{0,200}\n", "", text))):
            row = {k: v if isinstance(v, str) else "" for k, v in row.items() if isinstance(k, str)}
            at, code = iso(row.get("Time", "")), row.get("Id", "").strip()
            if at and code in EVENTS and code != "22":
                self.kinds.add("rdp")
                ip = row.get("Ip", "").strip()
                user = clean(row.get("User", "").strip("\\ "), 60) or "이름 없음"
                self.visits.append(Visit(at, RDP, user, EVENTS[code], ip if place(ip) else "화면 앞" if code != "1149" else "", kind=code))


def look_remote(text):
    if not text.strip():
        raise ValueError("원격 프로그램의 기록을 올리세요. 찾는 곳은 아래에 적혀 있습니다.")
    text, read = text.lstrip("\ufeff"), Reader()
    if HEAD.match(text):
        try:
            read.table(text[:20_000_000])
        except csv.Error:
            raise ValueError("CSV로 읽지 못했습니다. 아래 명령이 만든 `remote.csv`를 그대로 올려 주세요.") from None
    else:
        read.text(text.splitlines()[:MAX_LINES])
    if not read.kinds:
        raise ValueError("애니데스크나 팀뷰어의 접속 기록, 또는 아래 명령이 만든 `remote.csv`가 아닌 것 같습니다. 팀뷰어는 `TeamViewer15_Logfile.log`가 아니라 `Connections_incoming.txt`를 올려 주세요.")
    out = Looked()

    def add(severity, title, proof, why, fix):
        proof = list(dict.fromkeys(proof))
        out.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}가지"] if len(proof) > MAX_LISTED else []), why, fix))

    visits = sorted(read.visits, key=lambda v: v.at)
    join_ends(visits)
    look_apps([v for v in visits if v.app != RDP], add)
    look_files(read.files, visits, add)
    look_desktop([v for v in visits if v.app == RDP], add)
    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    shown = [v for v in visits if v.kind not in ("23", "24") and not (v.app == RDP and v.where == "화면 앞")]
    out.rows = [(stamp(v.at), v.app, v.who, v.how, v.where, length(v.end - v.at) if v.end and v.end >= v.at else "적혀 있지 않음", v.night) for v in reversed(shown[-MAX_ROWS:])]
    if len(shown) > MAX_ROWS:
        out.notes.append(f"표에는 가장 최근의 {MAX_ROWS}번만 보여 줍니다. 모두 {len(shown)}번입니다.")
    if read.kinds - {"rdp"}:
        out.notes.append("애니데스크와 팀뷰어의 기록에는 시간대가 적혀 있지 않습니다. **세계 표준시로 적는다**고 알려져 있어 9시간을 더해 한국 시각으로 바꾸었습니다. 내가 원격 지원을 받은 때와 맞는지 하나만 견주어 보세요.")
    if read.kinds == {"line"}:
        out.notes.append("이 파일에는 들어오려고 한 때만 있고, 수락했는지는 `connection_trace.txt`에 적힙니다. 그 파일도 올려 보세요.")
    if read.kinds & {"trace", "team"} and not visits:
        out.notes.append("이 파일에는 들어온 기록이 없습니다.")
    if read.out_going:
        out.notes.append(f"이 컴퓨터에서 **나간** 접속 {read.out_going}번은 표에 넣지 않았습니다.")
    return out


def join_ends(visits):
    """원격 데스크톱에서 들어온 때(21, 25)에 같은 사람의 다음 끊은 때(23, 24)를 붙인다."""
    open_ones = {}
    for v in visits:
        if v.app == RDP and v.kind in ("21", "25"):
            open_ones[v.who.lower()] = v
        elif v.app == RDP and v.kind in ("23", "24") and (first := open_ones.pop(v.who.lower(), None)):
            first.end = v.at


def look_apps(visits, add):
    unseen = {}
    for v in visits:
        if v.came:
            unseen.setdefault(v.who, v)
    alone = [v for v in visits if v.kind in ("passwd", "token")]
    dark = [v for v in alone if v.night]
    if dark:
        add(HIGH, "밤에 비밀번호만으로 들어옴", [v.text() + (", 이 번호로는 처음" if unseen[v.who] is v else "") for v in dark], "밤 12시에서 6시 사이에, 화면 앞의 사람이 수락하지 않았는데 들어왔습니다. 집에서 일하는 내가 들어온 것이면 괜찮습니다. **번호가 내 것이 아니면 비밀번호를 아는 다른 사람입니다.**",
            "**그 컴퓨터의 인터넷부터 끊고** 이 기록을 다른 곳에 복사해 둡니다. 애니데스크의 **설정 → 보안**에서 무인 접속을 끄고 비밀번호를 바꿉니다. 그 시각에 열려 있던 메일과 은행의 비밀번호는 다른 기기에서 바꿉니다.")
    if rest := [v for v in alone if not v.night]:
        add(MIDDLE, "앞에 사람이 없어도 들어올 수 있게 되어 있음", [v.text() for v in rest], "무인 접속 비밀번호를 정해 두면 화면에서 '수락'을 누르지 않아도 들어옵니다. 원격 지원을 해 주던 사람이 도중에 몰래 정해 두고, 며칠 뒤 다시 들어오기도 합니다.",
            "정한 기억이 없으면 **설정 → 보안**에서 무인 접속을 끕니다. 필요하면 허용 목록에 내 번호만 넣고 2단계 인증을 켭니다.")
    dark = [v for v in visits if v.night and v.came and v.kind not in ("passwd", "token")]
    if dark:
        add(MIDDLE, "밤에 들어온 원격 접속", [v.text() for v in dark], "밤 12시에서 6시 사이의 접속입니다. 이 기록만으로는 누가 허락했는지, 비밀번호로 들어왔는지 알 수 없습니다.", "그 시각에 원격 지원을 부탁한 적이 있는지 떠올려 봅니다. 없으면 인터넷을 끊고 프로그램을 지운 뒤 비밀번호를 바꿉니다.")
    refused = Counter(v.who for v in visits if v.kind == "rejected")
    later = [f"{who}: {refused[who]}번 거절한 뒤 {v.text()}" for who, v in unseen.items() if refused.get(who) and v.at >= min(x.at for x in visits if x.who == who and x.kind == "rejected")]
    if later:
        add(MIDDLE, "거절했던 번호가 뒤에 들어옴", later, "처음에는 거절했는데 나중에 들어왔습니다. 여러 번 묻다가 실수로 눌러 주기를 기다리기도 합니다.", "모르는 번호면 프로그램을 끄고, **설정 → 보안**의 허용 목록에 아는 번호만 남깁니다.")
    if only := [f"{who}: {n}번" for who, n in refused.items() if not any(line.startswith(f"{who}:") for line in later)]:
        add(LOW, "거절한 접속", only, "들어오지 못했습니다. 번호를 잘못 친 사람일 수도 있고, 아무 번호에나 걸어 보는 사람일 수도 있습니다.", "쓰지 않을 때는 프로그램을 꺼 둡니다.")
    asked = Counter(v.who for v in visits if v.kind == "asked")
    if asked:
        add(LOW, f"들어오려고 한 상대 {len(asked)}곳", [f"{who}: {n}번, 마지막 {next(v for v in reversed(visits) if v.who == who).text()}" for who, n in asked.most_common()], "이 줄만으로는 수락했는지, 거절했는지 알 수 없습니다. 이름은 상대가 정한 것이라 믿지 말고 번호와 주소를 보세요.", "아는 번호인지 보고, 같은 때의 `connection_trace.txt`에서 `User`인지 `REJECTED`인지 확인합니다.")
    came = Counter(v.who for v in visits if v.came)
    if came:
        add(LOW, f"들어온 적이 있는 상대 {len(came)}곳", [f"{who}: {n}번, 마지막 {stamp(max(v.at for v in visits if v.who == who and v.came))}" for who, n in came.most_common()],
            "상대가 정한 이름은 믿을 수 없습니다. **번호**가 내가 아는 사람의 것인지 보세요.", "아는 번호가 하나도 없으면 프로그램을 지웁니다. 지우기 전에 기록 파일을 복사해 두면 신고할 때 씁니다.")


def look_files(files, visits, add):
    names = {}
    for at, state, way, name in files:
        names.setdefault((way, name), []).append((at, state))
    for way, title, why in (("upload", "이 컴퓨터에서 상대에게 나간 파일", "애니데스크로 연결된 상대가 이 파일을 가져갔습니다. 복사해서 붙여 넣은 파일도 여기에 적힙니다."), ("download", "상대가 이 컴퓨터에 넣은 파일", "원격 지원을 가장한 사람은 여기서 나중에 다시 들어올 프로그램을 넣습니다.")):
        proof = [f"{stamp(states[0][0])} {name}" + ("" if any(s == "finish" for _a, s in states) else " (끝났다는 줄이 없음)") for (w, name), states in names.items() if w == way]
        if proof:
            risky = way == "download" and any(re.search(r"(?i)\.(?:exe|msi|bat|cmd|ps1|vbs|js|scr|lnk|hta)\b", name) for (w, name) in names if w == way)
            add(HIGH if risky else MIDDLE, title + (": 실행 파일이 있음" if risky else ""), proof, why, "내가 부탁한 일이 아니면 " + ("파일을 열지 말고 백신으로 검사합니다. 이미 실행했다면 인터넷을 끊습니다." if way == "download" else "그 파일에 적힌 비밀번호를 바꾸고, 다른 사람의 개인정보가 있었다면 72시간 안에 알려야 하는지 확인합니다."))


def look_desktop(visits, add):
    entered = [v for v in visits if v.kind in ("21", "25")]
    by = {name: [v for v in entered if place(v.where) == name] for name in ("public", "loop", "private")}
    if by["public"]:
        add(HIGH, "인터넷에서 원격 데스크톱으로 들어옴", [v.text() for v in by["public"]], "바깥의 주소에서 로그인까지 되었습니다. 3389 포트가 인터넷에 열려 있다는 뜻이고, 랜섬웨어가 가장 자주 쓰는 길입니다. 집에서 일하는 직원의 주소일 수도 있습니다.",
            "아는 주소가 아니면 **그 계정의 비밀번호를 바꾸고 로그아웃**시킨 뒤, 공유기와 방화벽에서 3389를 닫습니다. 밖에서 써야 하면 VPN 안에서만 열어 둡니다.")
    if by["loop"]:
        add(HIGH, "이 컴퓨터 안에서 온 것으로 적힌 원격 데스크톱", [v.text() for v in by["loop"]], "자기 자신에게 원격으로 접속하는 일은 드뭅니다. **ngrok이나 SSH 터널** 같은 통로로 바깥에서 들어오면 이렇게 적힙니다. 방화벽에서 3389를 닫아도 이 길은 막히지 않습니다.",
            "그 시각에 돌던 프로그램에서 `ngrok`, `ssh`, `plink`, `chisel`, `cloudflared`를 찾습니다. 관리자가 일부러 만든 통로인지도 물어보세요.")
    if dark := [v for v in by["private"] if v.night]:
        add(MIDDLE, "밤에 안쪽 주소에서 들어온 원격 데스크톱", [v.text() for v in dark], "회사 안의 다른 컴퓨터에서 왔습니다. 하나를 차지한 사람이 옆 컴퓨터로 옮겨 다닐 때도 이렇게 보입니다.", "그 주소의 컴퓨터를 누가 썼는지 확인하고, 그 컴퓨터의 기록도 봅니다.")
    first, moved = {}, []
    for v in entered:
        if v.kind == "21":
            first[v.who.lower()] = v
        elif (old := first.get(v.who.lower())) and v.where != old.where and place(v.where):
            moved.append(f"{v.text()} ← 처음 로그인한 곳은 {old.where}")
    if moved:
        add(MIDDLE, "끊어 둔 화면에 다른 곳에서 다시 들어옴", moved, "로그아웃하지 않고 창만 닫으면 화면이 그대로 남습니다. 다시 들어온 사람은 **열어 둔 프로그램과 파일을 그대로** 봅니다. 같은 사람이 자리를 옮긴 것일 수도 있습니다.", "창을 닫지 말고 로그아웃하게 하고, 끊긴 화면은 얼마 뒤에 끝나게 그룹 정책의 '연결이 끊긴 세션에 대한 시간 제한 설정'을 켭니다.")
    inside = {v.where for v in entered}
    knocks = Counter(v.where for v in visits if v.kind == "1149" and place(v.where) == "public" and v.where not in inside)
    if knocks:
        total = sum(knocks.values())
        add(MIDDLE, f"인터넷에서 원격 데스크톱에 닿은 접속 {total}번, 로그인은 없음", [f"{ip}: {n}번" for ip, n in knocks.most_common()], "이벤트 1149의 설명은 '사용자 인증 성공'이지만, **이것만으로는 들어왔다고 할 수 없습니다.** 화면까지 열렸다면 21이나 25가 뒤따르는데 이 기록에는 없습니다. 다만 바깥에서 닿는다는 것은 분명합니다.",
            "공유기와 방화벽에서 3389를 닫습니다. 정말 들어오지 못했는지는 **보안 기록**의 4624와 4625를 같은 시각과 견주어 봅니다.")


def is_remote(text):
    """원격 프로그램의 접속 기록이거나, 이 화면의 명령이 만든 CSV인가."""
    if not isinstance(text, str):
        return False
    text = text.lstrip("\ufeff")
    if HEAD.match(text[:400]):
        return True
    rows = [r for r in text[:20_000].splitlines() if r.strip()][:60]
    clear = sum(1 for r in rows if len(r) < 1500 and (TRACE.fullmatch(r) or TEAM_LINE.fullmatch(r) or FILES.fullmatch(r)))
    if rows and clear * 2 >= len(rows):
        return True
    return "AnyDesk" in text[:20_000] and sum(1 for r in rows if len(r) < 1500 and LINE.fullmatch(r)) * 2 >= len(rows) > 0


ID = "{%s-0A4B-4C5D-8E6F-0123456789AB}"
SAMPLES = {
    "anydesk": ("애니데스크: 지원이 끝난 뒤의 밤", """\
Incoming    2026-11-02, 05:10    User                              118224765    118224765
Incoming    2026-12-01, 06:32    User                              118224765    118224765
Incoming    2026-12-08, 04:50    REJECTED                          903117482    903117482
Incoming    2026-12-08, 04:52    User                              903117482    903117482
Incoming    2026-12-09, 17:41    Passwd                            903117482    903117482
Clipboard\t\t2026-12-09, 17:49\tstart  \tupload\t'거래처 계좌.xlsx' (~0 B out of 84.20 KiB)
Clipboard\t\t2026-12-09, 17:49\tfinish\tupload\t'거래처 계좌.xlsx' (~84.20 KiB out of 84.20 KiB)
"""),
    "teamviewer": ("팀뷰어: 관리 업체와 모르는 이름", "\n".join([
        "\t".join(["411820955", "HELPDESK-02", "03-11-2026 01:12:40", "03-11-2026 01:31:02", "front", "RemoteControl", ID % "1B0C2D3E"]),
        "\t".join(["411820955", "HELPDESK-02", "01-12-2026 02:04:11", "01-12-2026 02:20:47", "front", "RemoteControl", ID % "2B0C2D3E"]),
        "\t".join(["1620447318", "DESKTOP-7QK2", "12-12-2026 18:22:09", "12-12-2026 20:03:55", "front", "RemoteControl", ID % "3B0C2D3E"])]) + "\n"),
    "desktop": ("원격 데스크톱: 두드리기만 한 곳과 들어온 곳", "Time,Id,User,Ip,Session\n" + "".join(f"2026-12-14T{h:02d}:{m:02d}:09.1234567+09:00,1149,\\administrator,198.51.100.{n},\n" for h, m, n in ((1, 2, 20), (1, 9, 20), (2, 40, 77))) + """\
2026-12-14T09:01:12.4410000+09:00,1149,SHOP\\mina,192.168.0.21,
2026-12-14T09:01:14.0010000+09:00,21,SHOP\\mina,192.168.0.21,2
2026-12-14T18:03:40.5000000+09:00,24,SHOP\\mina,192.168.0.21,2
2026-12-15T03:12:31.0600000+09:00,25,SHOP\\mina,::%16777216,2
2026-12-15T04:40:02.7000000+09:00,24,SHOP\\mina,::%16777216,2
"""),
}


def register(app):
    @app.route("/tools/remote", methods=["GET", "POST"])
    def remote_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_remote(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("remote_tool.html", looked=looked, error=error, samples=SAMPLES, places=PLACES, command=COMMAND)
