"""서비스 권한 살펴보기: systemd의 .service 파일에서, 그 프로그램이 뚫렸을 때 피해가 커지는 설정을 찾는다.

무엇이 수상한 명령인지는 '저절로 실행되는 것 살펴보기'가 본다. 여기서는 프로그램이 가진 권한만 본다.
읽는 순서와 켜졌는지의 판단은 systemd 255의 `systemd-analyze verify`와 `systemd-analyze security --offline`으로 견주었다.
"""

import difflib
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.key_tool import letters
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.run_log import say
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.startup_tool import look_startup

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_UNITS = 500_000, 60
HEAD = re.compile(r"# (/\S{1,300}\.(?:service|conf))")
COMMAND = "systemctl cat shop.service"
MEASURE = "systemd-analyze security shop.service"
ON = {"yes", "true", "on", "1", "y", "t"}
# 이름 → (켰을 때 막는 것, 권하는 값). 앞의 여섯이 가장 크다
GUARDS = {
    "NoNewPrivileges": ("`sudo`나 SUID 파일로 권한을 높이는 것", "yes"),
    "ProtectSystem": ("`/usr`와 `/etc`의 프로그램과 설정을 바꾸는 것", "strict"),
    "ProtectHome": ("사람들의 홈 폴더와 SSH 열쇠를 읽는 것", "yes"),
    "PrivateTmp": ("다른 프로그램이 `/tmp`에 둔 파일을 건드리는 것", "yes"),
    "CapabilityBoundingSet": ("root가 되더라도 남는 힘(다른 프로그램 들여다보기, 네트워크 바꾸기)", ""),
    "SystemCallFilter": ("보통 프로그램이 쓰지 않는 커널 기능으로 빠져나가는 것", "@system-service"),
    "PrivateDevices": ("디스크 같은 장치에 바로 쓰는 것", "yes"),
    "ProtectKernelTunables": ("커널의 설정을 바꾸는 것", "yes"),
    "ProtectKernelModules": ("커널에 프로그램을 끼워 넣는 것", "yes"),
    "ProtectKernelLogs": ("커널의 기록을 읽는 것", "yes"),
    "ProtectControlGroups": ("다른 서비스의 자원 제한을 바꾸는 것", "yes"),
    "RestrictSUIDSGID": ("실행하면 권한이 높아지는 파일을 남기는 것", "yes"),
    "RestrictNamespaces": ("새 이름공간을 만들어 커널의 약한 곳에 닿는 것", "yes"),
    "RestrictAddressFamilies": ("드문 종류의 소켓을 여는 것", "AF_UNIX AF_INET AF_INET6"),
    "LockPersonality": ("옛 실행 방식으로 바꾸는 것", "yes"),
    "RestrictRealtime": ("CPU를 혼자 차지하는 것", "yes"),
    "ProtectClock": ("시계를 바꾸는 것", "yes"),
    "ProtectHostname": ("컴퓨터의 이름을 바꾸는 것", "yes"),
    "SystemCallArchitectures": ("옛 32비트 방식으로 검사를 피하는 것", "native"),
}
CORE = list(GUARDS)[:6]
YES_NO = {name for name, (_what, value) in GUARDS.items() if value == "yes"} - {"ProtectHome", "RestrictNamespaces"}
LISTS = {"Environment", "EnvironmentFile", "ReadWritePaths", "SupplementaryGroups", "AmbientCapabilities", "CapabilityBoundingSet", "SystemCallFilter", "RestrictAddressFamilies", "ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "BindPaths", "LoadCredential"}
KNOWN = [*GUARDS, "User", "Group", "DynamicUser", *sorted(LISTS), "MemoryDenyWriteExecute", "UMask", "WorkingDirectory", "ProtectProc", "ProcSubset", "PrivateUsers", "PrivateNetwork", "ReadOnlyPaths", "InaccessiblePaths", "StateDirectory", "Restart", "Type"]
SECRET_NAME = re.compile(r"pass(?:word|wd)?(?:$|_)|passwd|pwd$|secret|token|api_?key|private_?key|access_?key|credential", re.I)
IN_URL = re.compile(r"\b[a-z][a-z0-9+]{1,20}://[^\s:/@]{0,100}:([^\s@/]{3,200})@", re.I)
FAKE = re.compile(r"(?:change_?me|example|xxx+|your[_-].*|<.*>|\$\{?\w+\}?|%[a-z]|/.*|\*+|true|false|\d{1,5})", re.I)
SHIFT = re.compile(r"--?(?:password|passwd|secret|token|api-?key)[= ](\S{3,200})", re.I)
OF_PEOPLE = re.compile(r"/(?:home/[^/\s]{1,60}|var/www|srv/(?:www|http)|tmp|var/tmp|dev/shm)/")
OF_APPS = re.compile(r"/(?:srv|opt|usr/local|app|data)/")
RUNNER = re.compile(r"(?:.*/)?(?:python[\d.]*|node|nodejs|java|ruby|php[\d.]*|perl|bash|sh|dash|gunicorn|uvicorn|npm|npx|yarn|bun|deno|dotnet|flask|bundle)")
JUST_IN_TIME = re.compile(r"\b(?:node|nodejs|java|npm|npx|yarn|bun|deno|dotnet|php[\d.]*)\b")
ROOT_GROUPS = {"docker": "컨테이너를 만들어 서버의 디스크 전체를 열 수 있어", "lxd": "컨테이너로 서버의 디스크 전체를 열 수 있어", "disk": "디스크를 통째로 읽고 쓸 수 있어", "sudo": "", "wheel": "", "root": "", "shadow": "비밀번호 해시를 읽을 수 있어"}
STRONG = {"CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_SETUID", "CAP_SETGID", "CAP_SYS_RAWIO", "CAP_CHOWN", "CAP_FOWNER", "CAP_SETFCAP"}


@dataclass
class Row:
    no: int
    name: str
    value: str
    file: str
    section: str


@dataclass
class Unit:
    name: str
    rows: list = field(default_factory=list)
    files: list = field(default_factory=list)

    def last(self, name):
        """마지막에 적은 줄. 빈 값은 처음 상태로 되돌린 것이다."""
        rows = [r for r in self.rows if r.section == "Service" and r.name == name]
        return rows[-1] if rows and rows[-1].value else None

    def every(self, name):
        """목록으로 쌓이는 설정. 빈 값이 나오면 그 앞은 버린다."""
        out = []
        for r in self.rows:
            if r.section == "Service" and r.name == name:
                out = [*out, r] if r.value else []
        return out

    def value(self, name):
        row = self.last(name)
        return row.value if row else ""

    @property
    def dynamic(self):
        return self.value("DynamicUser").lower() in ON

    @property
    def user(self):
        return self.value("User")

    @property
    def root(self):
        return not self.dynamic and self.user in ("", "root", "0")

    def guarded(self, name):
        """이 보호가 켜져 있는가. DynamicUser가 함께 켜는 것도 본다."""
        value = self.value(name).lower()
        if self.dynamic and name in ("NoNewPrivileges", "PrivateTmp", "RestrictSUIDSGID", "ProtectSystem", "ProtectHome"):
            return True
        if name == "CapabilityBoundingSet":
            rows = [r for r in self.rows if r.section == "Service" and r.name == name]
            return bool(rows) and rows[-1].value != "~"  # `~`만 적으면 모든 힘을 돌려준다
        if name in ("ProtectSystem",):
            return value in ON | {"full", "strict"}
        if name == "ProtectHome":
            return value in ON | {"read-only", "tmpfs"}
        if name in YES_NO:
            return value in ON or name == "PrivateTmp" and value == "disconnected"
        return bool(value) and value not in ("no", "false", "off", "0")

    @property
    def missing(self):
        return [name for name in GUARDS if not self.guarded(name)]


@dataclass
class Looked:
    units: list  # (Unit, 실행하는 사람, 켜진 보호 수, 큰 여섯 가지의 표시)
    findings: list
    fixes: list  # (이름, 덧붙일 파일)
    notes: list


def read_units(text):
    units, unit, section, file = [], None, "", ""
    rows = text.split("\n")[:20_000]
    at = 0
    while at < len(rows):
        no, row = at + 1, rows[at].strip()[:5000]
        at += 1
        if m := HEAD.fullmatch(row):
            file, section = m[1], ""
            over = re.search(r"/([^/]+\.service)\.d/[^/]+\.conf$", file)
            if not (over and unit):
                if len(units) >= MAX_UNITS:
                    break
                unit = Unit(over[1] if over else file.rsplit("/", 1)[-1])
                units.append(unit)
            unit.files.append(file)
            continue
        if not row or row[0] in "#;":
            continue
        while row.endswith("\\") and at < len(rows) and len(row) < 20_000:  # 다음 줄로 이어 적은 것
            row = row[:-1].rstrip() + " " + rows[at].strip()[:5000]
            at += 1
        if m := re.fullmatch(r"\[([\w-]{1,40})\]", row):
            section = m[1]
            if unit is None:
                unit = Unit("붙여 넣은 서비스")
                units.append(unit)
        elif unit and section and (m := re.match(r"([A-Za-z][\w-]{0,60})\s{0,20}=\s{0,20}", row)):
            unit.rows.append(Row(no, m[1], row[m.end():].strip(), file, section))
    return [u for u in units if any(r.section == "Service" for r in u.rows)]


def pairs(value):
    """Environment= 한 줄에 여럿 적은 것을 (이름, 값)으로."""
    for m in re.finditer(r"\"((?:[^\"\\]|\\.){0,3000})\"|'([^']{0,3000})'|([^\s\"']{1,3000})", value):
        name, same, said = (m[1] or m[2] or m[3] or "").partition("=")
        if same:
            yield name, said


def told(row, hide=False):
    place = f"{clean(row.file.rsplit('/', 1)[-1], 60)}  " if row.file else ""
    return f"{row.no}번째 줄  {place if place.strip().endswith('.conf') else ''}{row.name}={'****' if hide else covered(row.value)}"


def covered(text):
    text = SHIFT.sub(lambda m: m[0][:-len(m[1])] + "****", text)
    return say(IN_URL.sub(lambda m: m[0][:m.start(1) - m.start()] + "****@", text), 200)


class Look:
    def __init__(self):
        self.found, self.notes = {}, []

    def tell(self, unit, severity, title, proof, why, fix, good=""):
        found = self.found.setdefault((severity, title), Finding(severity, title, [], why, fix, good))
        proof = f"{clean(unit.name, 60)}  {proof}"
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    def look(self, unit):
        self.look_user(unit)
        self.look_secrets(unit)
        self.look_written(unit)
        self.look_order(unit)
        self.look_guards(unit)

    # ---- 누구로 무엇을 실행하는가 ----

    def look_user(self, unit):
        for row in [r for name in ("ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost") for r in unit.every(name)]:
            marks = re.match(r"[-@:+!|]{0,5}", row.value)[0]
            line = row.value[len(marks):]
            program = line.split(" ", 1)[0].strip("\"'")
            runs = (OF_PEOPLE.search(line) or OF_APPS.search(line)) if RUNNER.fullmatch(program) else (OF_PEOPLE.match(program) or OF_APPS.match(program))
            if not runs:
                continue
            people = bool(OF_PEOPLE.fullmatch(runs[0]))
            if "+" in marks and not unit.root:
                self.tell(unit, MIDDLE, "맨 앞의 +로 root가 됨", told(row), "`+`를 붙인 명령은 `User=`와 모든 보호를 무시하고 root로 실행합니다. 이 파일을 고칠 수 있는 사람은 서비스를 다시 켤 때 root가 됩니다. 서비스가 자기 폴더에 쓸 수 있으면 뚫린 서비스도 그렇게 합니다.",
                          "`+`를 지웁니다. 폴더를 만드는 것이면 `StateDirectory=`가 대신하고, 꼭 root여야 하면 root만 고칠 수 있는 곳(`/usr/local/sbin`)에 둡니다.", "StateDirectory=shop\nRuntimeDirectory=shop")
            elif unit.root and people:
                self.tell(unit, HIGH, "root가 다른 사람의 폴더에 있는 프로그램을 실행함", told(row), "이 폴더의 주인은 root가 아닐 때가 많습니다. 파일을 고칠 수 있는 사람이나 그 계정으로 돌아가는 다른 프로그램이 내용을 바꾸면, 다음에 켤 때 root로 실행됩니다.",
                          "전용 계정으로 실행하고, 프로그램은 root만 고칠 수 있게 둡니다. `ls -l`로 주인을 확인하세요.", "[Service]\nUser=shop\nGroup=shop")
            elif unit.root:
                self.tell(unit, MIDDLE, "root로 실행함", told(row), "`User=`가 없으면 root입니다. 프로그램에 구멍이 하나만 있어도 서버 전체를 빼앗깁니다. 80번 포트 때문이라면 root가 아니어도 됩니다.",
                          "전용 계정을 만들어 실행합니다. 1024보다 낮은 포트가 필요하면 그 힘 하나만 줍니다.", "[Service]\nUser=shop\nGroup=shop\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE")
        for row in unit.every("SupplementaryGroups") + ([unit.last("Group")] if unit.last("Group") else []):
            for group in row.value.split():
                if group in ROOT_GROUPS and not unit.root:
                    self.tell(unit, HIGH if group != "shadow" else MIDDLE, "root나 다름없는 그룹에 넣음", told(row), f"`{group}` 그룹은 {ROOT_GROUPS[group] or '관리자가 되는 그룹이라'} 계정을 나눈 뜻이 없어집니다.", "그 그룹에서 뺍니다. 컨테이너를 다뤄야 하면 그 일만 하는 작은 프로그램을 따로 둡니다.")
        strong = [(row, cap) for row in unit.every("AmbientCapabilities") for cap in row.value.upper().split() if cap in STRONG and not row.value.startswith("~")]
        if not unit.root:
            for row, cap in strong:
                self.tell(unit, HIGH, "root가 아니어도 root만큼 셈", told(row), f"`{cap}`은(는) 이것 하나로 다른 사람의 파일을 읽거나 root가 될 수 있는 힘입니다.", "이 힘이 왜 필요한지 확인합니다. 포트 때문이면 `CAP_NET_BIND_SERVICE`만 남깁니다.", "AmbientCapabilities=CAP_NET_BIND_SERVICE")

    # ---- 비밀 값 ----

    def look_secrets(self, unit):
        why = "유닛 파일은 누구나 읽을 수 있고, 권한을 막아 두어도 `systemctl show`는 서버의 모든 계정에 이 값을 보여 줍니다. "
        fix = "값을 바꾸고, root만 읽는 파일로 옮깁니다. `LoadCredential=`은 그 서비스만 읽는 폴더에 넣어 주어 환경 변수보다도 덜 새어 나갑니다."
        good = "# chmod 600 /etc/shop/shop.env\nEnvironmentFile=/etc/shop/shop.env\n\n# 또는\nLoadCredential=db_password:/etc/shop/db_password"
        for row in unit.every("Environment"):
            for name, value in pairs(row.value):
                if len(value) >= 4 and (SECRET_NAME.search(name) and not re.search(r"_(?:file|path|url|name|ttl|age)$", name, re.I) and not FAKE.fullmatch(value) or (m := IN_URL.search(value)) and not FAKE.fullmatch(m[1])):
                    self.tell(unit, HIGH, "유닛 파일에 비밀 값을 적음", f"{row.no}번째 줄  Environment={clean(name, 60)}=****", why, fix, good)
        for name in ("ExecStart", "ExecStartPre", "ExecStartPost"):
            for row in unit.every(name):
                hit = SHIFT.search(row.value) or IN_URL.search(row.value)
                if hit and not FAKE.fullmatch(hit[1]):
                    self.tell(unit, HIGH, "명령에 비밀 값을 적음", told(row), "명령에 적은 값은 `ps`에 그대로 보입니다. 서버의 아무 계정이나 볼 수 있습니다.", fix, good)

    # ---- 쓰기 권한 ----

    def look_written(self, unit):
        for row in unit.every("ReadWritePaths"):
            for path in row.value.split():
                if path.lstrip("-+").rstrip("/") in ("", "/etc", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/root", "/boot", "/etc/systemd", "/home", "/var"):
                    self.tell(unit, LOW if row.file.startswith(("/usr/lib/", "/lib/")) else MIDDLE, "막아 놓고 다시 풀어 줌", told(row), f"`ProtectSystem=`이나 `ProtectHome=`으로 막은 것을 `{clean(path, 60)}`에서 통째로 풀었습니다. 여기에 쓸 수 있으면 다음에 켤 때 실행될 것을 심을 수 있습니다.", "정말 쓰는 폴더 하나만 적습니다.", "ReadWritePaths=/var/lib/shop")
        if (row := unit.last("UMask")) and re.fullmatch(r"[0-7]{1,4}", row.value) and not int(row.value, 8) & 2:
            self.tell(unit, MIDDLE, "누구나 고치는 파일을 만듦", told(row), "이 서비스가 만드는 파일을 서버의 모든 계정이 고칠 수 있습니다.", "`0027`이나 `0077`로 바꿉니다.", "UMask=0027")

    # ---- 적었지만 쓰이지 않는 것 ----

    def look_order(self, unit):
        for row in unit.rows:
            if row.section != "Service" and row.name in GUARDS:
                self.tell(unit, MIDDLE, "쓰이지 않는 자리에 적은 보호", f"{told(row)}  ([{clean(row.section, 30)}] 아래)", "`[Service]` 아래에 적어야 합니다. 다른 곳에 적으면 systemd는 기록에 한 줄 남기고 무시합니다.", "`[Service]` 아래로 옮기고 `systemd-analyze verify 파일`로 확인합니다.")
            elif row.section == "Service" and row.name not in KNOWN and (near := difflib.get_close_matches(row.name.lower(), [g.lower() for g in GUARDS], 1, 0.88)):
                real = next(g for g in GUARDS if g.lower() == near[0])
                self.tell(unit, MIDDLE, "이름이 틀려서 쓰이지 않는 보호", f"{told(row)}  (맞는 이름은 {real})", "systemd는 모르는 이름을 만나면 멈추지 않고 무시합니다. 서비스는 잘 켜지므로 보호가 없다는 것을 모르고 지냅니다. 큰 글자와 작은 글자도 가립니다.", "이름을 고치고 `systemd-analyze verify 파일`로 확인합니다.")
        for name in GUARDS:
            rows = [r for r in unit.rows if r.section == "Service" and r.name == name]
            before = Unit(unit.name, rows[:-1])
            if len(rows) > 1 and before.guarded(name) and not unit.guarded(name):
                self.tell(unit, MIDDLE, "뒤의 파일이 보호를 끔", f"{told(rows[-2])}\n{told(rows[-1])}", "같은 설정은 나중에 읽은 것을 씁니다. `.d` 폴더의 파일은 원래 파일보다 뒤에, 이름의 차례대로 읽습니다. 원래 파일만 보면 보호가 켜진 것처럼 보입니다.", "누가 왜 껐는지 확인하고 그 줄을 지웁니다. 하나가 막혀서 껐다면 그 폴더만 `ReadWritePaths=`로 엽니다.")
        people = [r for r in unit.rows if r.section == "Service" and r.name == "User"]
        if len(people) > 1 and unit.root and people[-2].value not in ("", "root", "0"):
            self.tell(unit, HIGH, "뒤의 파일이 root로 되돌림", f"{told(people[-2])}\n{told(people[-1])}", "원래 파일은 전용 계정으로 실행하지만, 나중에 읽은 파일이 root로 바꿨습니다. 원래 파일만 보는 점검은 이것을 놓칩니다.", "그 줄을 지웁니다. 저장하지 못하는 폴더가 있어서 바꿨다면 그 폴더의 주인을 바꾸거나 `StateDirectory=`를 씁니다.")
        starts = unit.every("ExecStart")
        if len(starts) > 1 and unit.value("Type") != "oneshot":
            self.tell(unit, LOW, "두 번 적은 ExecStart", "\n".join(told(r) for r in starts[:3]), "덧붙인 파일에서 명령을 바꾸려면 먼저 빈 `ExecStart=`로 앞의 것을 지워야 합니다. 지금은 systemd가 이 서비스를 켜지 않습니다.", "빈 줄을 하나 앞에 적습니다.", "[Service]\nExecStart=\nExecStart=/usr/bin/shop")

    def look_guards(self, unit):
        missing = unit.missing
        big = [name for name in CORE if name in missing]
        app = any(OF_APPS.search(r.value) or OF_PEOPLE.search(r.value) for r in unit.every("ExecStart"))
        if big and unit.every("ExecStart"):
            self.tell(unit, MIDDLE if len(big) >= 5 and app else LOW, "뚫렸을 때 막아 줄 것이 없음", f"켜지 않은 것: {', '.join(big)}" + (f" 외 {len(missing) - len(big)}가지" if len(missing) > len(big) else ""), "프로그램에 구멍이 있을 때 피해를 그 서비스 안에 가두는 설정입니다. 구멍을 막아 주지는 않지만, 들어온 사람이 할 수 있는 일을 줄입니다. 지금 막지 않는 것: " + ", ".join(GUARDS[name][0] for name in big) + ".",
                      "아래의 '덧붙일 파일'을 시험 서버에서 하나씩 켜 봅니다. 켜지지 않으면 `journalctl -u 서비스`에 까닭이 남습니다.")


def fix_for(unit):
    """덧붙일 파일. 원래 파일은 건드리지 않는다."""
    line = " ".join(r.value for r in unit.every("ExecStart"))
    rows = [f"# sudo systemctl edit {unit.name if unit.name.endswith('.service') else 'shop.service'}", "[Service]"]
    app = OF_APPS.search(line) or OF_PEOPLE.search(line)
    if unit.root and app:
        rows += ["# 먼저 계정을 만든다: sudo useradd --system --shell /usr/sbin/nologin shop", "User=shop", "Group=shop"]
    for name in unit.missing:
        if name == "CapabilityBoundingSet" and unit.root and not app:
            continue  # root로 도는 시스템 서비스는 어떤 힘이 필요한지 알 수 없다
        if name == "ProtectHome" and re.search(r"/home/|/root/", line):
            rows.append("# 프로그램이 홈 폴더에 있어서 read-only로 둔다. /srv나 /opt로 옮기면 yes로 바꾼다")
            rows.append("ProtectHome=read-only")
            continue
        rows.append(f"{name}={GUARDS[name][1]}")
        if name == "ProtectSystem":
            rows.append("# 서비스가 쓰는 폴더. /var/lib/shop을 만들고 여기에만 쓰게 한다")
            rows.append("StateDirectory=shop")
    if not JUST_IN_TIME.search(line) and not unit.value("MemoryDenyWriteExecute"):
        rows.append("MemoryDenyWriteExecute=yes")
    return "\n".join(rows) + "\n"


def look_units(text):
    units = read_units(text[:MAX_TEXT].replace("\0", "").replace("\r", ""))
    if not units:
        raise ValueError("서비스 파일을 찾지 못했습니다. `systemctl cat 이름`의 결과나 `[Service]`가 든 파일을 그대로 넣어 주세요.")
    look = Look()
    for unit in units:
        look.look(unit)
    started = look_startup(text)
    if started and (odd := [i for i in started.issues if i.severity == HIGH]):
        look.notes.append(f"실행하는 명령에도 수상한 것이 있습니다({clean(odd[0].title, 60)}). '저절로 실행되는 것 살펴보기'에 같은 글을 넣어 보세요.")
    look.notes.append(f"점수로 보려면 서버에서 `{MEASURE}`를 실행합니다. 0에 가까울수록 많이 막은 것입니다. 점수가 낮아도 프로그램의 구멍이 없어진 것은 아닙니다.")
    shown = [(u, "그때그때 만드는 계정" if u.dynamic else u.user or "root", len(GUARDS) - len(u.missing), [(name, u.guarded(name)) for name in CORE]) for u in units]
    return Looked(shown, sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), [(u.name, fix_for(u)) for u in units[:5] if u.missing and u.every("ExecStart")], look.notes)


def is_unit(text):
    """서비스 파일만 있고, 실행하는 명령이 수상하지 않은 것. 수상하면 '저절로 실행되는 것'이 먼저다."""
    text = text[:MAX_TEXT].replace("\r", "")
    if not re.search(r"^\[Service\][ \t]*$", text, re.M) or not (units := read_units(text)) or not any(u.every("ExecStart") for u in units):
        return False
    rows = [r for r in text.split("\n") if r.strip() and r.strip()[0] not in "#;["]
    if sum(bool(re.match(r"\s*[A-Za-z][\w-]{0,60}\s{0,20}=|.*\\$|\s", r)) for r in rows) < len(rows) * 0.9:
        return False
    started = look_startup(text)
    return not started or all(i.severity == LOW or i.title == "아무나 쓸 수 있는 폴더에서 실행함" for i in started.issues)


# ---- 예제 ----

def sample_unit():
    return f"""\
# /etc/systemd/system/shop.service
[Unit]
Description=Shop web app
After=network.target
ProtectHome=yes

[Service]
WorkingDirectory=/srv/shop
Environment=PORT=8080 DB_PASSWORD={letters(18, 58)}
ExecStart=/usr/bin/node /srv/shop/server.js
NoNewPriviledges=yes
PrivateTmp=yes
Restart=always

[Install]
WantedBy=multi-user.target

# /etc/systemd/system/shop.service.d/override.conf
[Service]
PrivateTmp=no
"""


GOOD = """\
[Service]
User=shop
Group=shop
WorkingDirectory=/srv/shop
EnvironmentFile=/etc/shop/shop.env
ExecStart=/usr/bin/node /srv/shop/server.js
Restart=always

StateDirectory=shop
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
SystemCallFilter=@system-service
"""


def register(app):
    @app.route("/tools/unit", methods=["GET", "POST"])
    def unit_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_units(sample_unit() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("unit_tool.html", looked=looked, error=error, command=COMMAND, good=GOOD, guards=GUARDS)
