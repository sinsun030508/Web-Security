"""실행 중인 프로그램 살펴보기: ps의 목록에서 지워진 파일로 도는 것, 임시 폴더에서 도는 것, 웹 서버가 띄운 셸, 명령줄에 드러난 비밀 값을 찾는다.

모양은 진짜 ps(procps-ng 4.0.4)의 `-eo`, `aux`, `auxf`, `-ef`, `-elf`, `axjf`와 `/proc/번호/exe`로 확인했다. 맥과 BusyBox의 ps는 머리글을 보고 읽지만 진짜 출력으로 확인하지 못했다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.history_log import MINER
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.run_log import SHELLS, WEB_PROGRAM, WEB_USER
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_ROWS, SHOWN = 4_000_000, 20_000, 200
COMMAND = """\
ps -eo pid,ppid,user:32,lstart,pcpu,args --sort=pid -ww > programs.txt
sudo ls -l /proc/[0-9]*/exe 2>/dev/null >> programs.txt"""
HEAD = re.compile(r"[ \t]*(?:[A-Z%][A-Z0-9%]{0,11}[ \t]+){0,18}PID[ \t]+(?:[A-Z%][A-Z0-9%]{0,11}[ \t]+){0,18}(?:COMMAND|CMD)[ \t]*")
LONG_DATE = re.compile(r"(?<!\S)(\S{1,4}) +(\S{1,4}) +(\d{1,2}) (\d\d:\d\d:\d\d) (\d{4})(?!\S)")
EXE = re.compile(r"(?:^|\s)/proc/(\d{1,10})/exe -> (.{1,4000}?)( \(deleted\))?$")
BRANCH = re.compile(r"((?:[| ]{0,400})\\_ )")
TEMP = re.compile(r"(?:/var/tmp|/tmp|/dev/shm|/run/shm)/(?!\.mount_|go-build|_MEI|pip-|npm-)\S{0,500}")
SYSTEM = re.compile(r"/(?:usr|bin|sbin|lib\d{0,2}|opt|snap|nix|gnu|app)/|/var/lib/(?:docker|containerd|snapd|flatpak)/")
RUNS_FILE = re.compile(r"(?:python[\d.]{0,5}|perl|ruby|php[\d.]{0,5}|node|bash|dash|sh|zsh)")
WEB_APP = re.compile(r"(?:gunicorn|uvicorn|hypercorn|waitress-serve|puma|unicorn|pm2|php-cgi|daphne)\d{0,2}")
APP_LINE = re.compile(r"\bmanage\.py runserver\b|\bflask\b.{0,60}\brun\b|\brails (?:s|server)\b|\bphp\d?[\d.]{0,4} (?:.{0,60} )?-S [\w.:\[\]]{3,60}|\bjava\b.{0,2000}\s-jar\s|\bcatalina\b|\bnode\b.{0,200}\b(?:server|app|index)\.[cm]?js\b|\bnext(?:-server| start)\b|\b(?:gunicorn|uvicorn|hypercorn|puma)\b", re.I)
REMOTE = re.compile(r"/dev/(?:tcp|udp)/|\bbash -i\b.{0,40}[>&]|\b(?:nc|ncat|netcat)\b.{0,120} -\w{0,4}[ec] \S{0,40}sh\b|\bsocat\b.{0,300}\bexec:|\bpty\.spawn\b|\bimport socket\b.{0,300}\b(?:dup2|subprocess)\b|\bfsockopen\b.{0,200}\bexec\b", re.I)
DEBUG = re.compile(r"--inspect(?:-brk)?=(?:0\.0\.0\.0|\[?::\]?)(?::\d+)?|jdwp=\S{0,200}address=(?:\*|0\.0\.0\.0)\S{0,20}|\bflask\b.{0,80}--debug.{0,80}--host[= ]0\.0\.0\.0|\bflask\b.{0,80}--host[= ]0\.0\.0\.0.{0,80}--debug|--remote-debugging-address=0\.0\.0\.0")
TUNNEL = re.compile(r"\bngrok (?:http|tcp|start)\b|\bcloudflared\b.{0,60}\btunnel\b.{0,100}--url\b|\bssh\b.{0,300}\s-\w{0,8}R[ \d]|\b(?:frpc|chisel|bore)\b(?! -h)|python[\d.]{0,5} -m (?:http\.server|SimpleHTTPServer)\b", re.I)
SECRET = [re.compile(p, f) for p, f in (
    (r"(--?(?:[\w-]{0,40}(?:password|passwd|secret|api-?key|access-?key|auth-?token|token)|pass|requirepass)[= ])(?!-)([^\s]{4,500})", re.I), (r"((?<![\w-])\w{0,40}(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY)=)([^\s]{4,500})", 0),
    (r"(\b(?:mysql|mysqldump|mariadb|mariadb-dump|mysqladmin)\b[^\n]{0,300}? -p)([^\s]{4,200})", 0), (r"(\bsshpass -p ?)([^\s]{3,200})", 0), (r"(\bcurl\b[^\n]{0,300}? (?:-u|--user)[= ][^\s:]{1,80}:)([^\s]{3,200})", 0),
    (r"(://[^\s:/@]{0,80}:)([^\s@/]{3,300})(?=@)", 0), (r"(\bAuthorization: ?(?:Bearer|Basic|token) )([^\s\"']{8,800})", re.I))]
LIKELY = re.compile(r"(?<![\w/.@:-])(?=[a-zA-Z_=-]{0,60}\d)(?=[a-z\d_=-]{0,60}[A-Z])(?=[A-Z\d_=-]{0,60}[a-z])[\w=-]{16,400}(?![\w/.@:])")  # 이름표가 없어도 열쇠처럼 뒤섞인 글
NOT_SECRET = re.compile(r"[*x]{3,}|\$.{0,200}|/.{0,400}|\w{0,20}://.{0,300}|(?:true|false|none|null|stdin|file|env|prompt|yes|no)|[<{%].{0,200}", re.I)


@dataclass
class Program:
    pid: str
    parent: str = ""
    user: str = ""
    started: str = ""
    cpu: float = 0.0
    memory: str = ""
    args: str = ""
    file: str = ""
    gone: bool = False
    flags: list = field(default_factory=list)

    @property
    def base(self):
        """실행한 이름. `/usr/sbin/nginx: worker`면 nginx."""
        first = self.args.split(" ", 1)[0].rstrip(":").lstrip("-")
        return first.rsplit("/", 1)[-1]


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list
    total: int = 0


def read_rows(text):
    """머리글의 이름으로 칸을 찾는다. 마지막 칸(명령)은 빈칸이 들어 있어도 그대로 둔다."""
    programs, names, stack = {}, None, []
    for row in text.split("\n"):
        row = row[:20_000].rstrip("\r")
        if HEAD.fullmatch(row[:400]) and "PID" in row.split():
            names, stack = row.split(), []
            continue
        if m := EXE.search(row[:5000]):
            found = programs.setdefault(m[1], Program(m[1]))
            found.file, found.gone = m[2], bool(m[3])
            continue
        if not names or not row.strip() or len(programs) >= MAX_ROWS:
            continue
        if "STARTED" in names:
            row = LONG_DATE.sub(lambda m: "_".join(m.groups()), row, count=1)
        cells = row.split(None, len(names) - 1)
        if len(cells) < len(names) or not cells[names.index("PID")].isdecimal():
            continue
        cell = dict(zip(names, cells))
        pid, args = cell["PID"], cells[-1]
        start = len(row) - len(args)
        if m := BRANCH.match(row, len(row.rstrip()) - len(row[start:].lstrip()) if args[:1] not in "|\\" else row.index(args, start)):  # 나무 모양
            args = row[m.end():]
            start = m.end()
        parent = cell.get("PPID", "")
        if not parent and names[-1] == "COMMAND":
            while stack and stack[-1][0] >= start:
                stack.pop()
            parent = stack[-1][1] if stack else ""
            stack.append((start, pid))
        old = programs.get(pid)
        cpu = re.fullmatch(r"\d{1,5}(?:\.\d{1,3})?", cell.get("%CPU", ""))
        programs[pid] = Program(pid, parent, cell.get("USER") or cell.get("UID") or "", " ".join((cell.get("STARTED") or cell.get("START") or cell.get("STIME") or "").split("_")[1:4]) if "_" in cell.get("STARTED", "") else cell.get("STARTED") or cell.get("START") or cell.get("STIME") or "",
                                float(cpu[0]) if cpu else 0.0, cell.get("RSS") or cell.get("SZ") or "", args.strip(), old.file if old else "", old.gone if old else False)
    return {pid: p for pid, p in programs.items() if p.args or p.file}


def hidden(args):
    """명령줄에서 비밀 값만 가린다."""
    for rule in SECRET:
        args = rule.sub(lambda m: m[0] if NOT_SECRET.fullmatch(m[2]) else m[1] + "****", args)
    return args


def shown(program, size=200):
    return clean(covered(LIKELY.sub("****", hidden(program.args[:6000]))) or program.file)[:size]


class Look:
    def __init__(self, programs):
        self.all, self.found, self.notes = programs, {}, []
        self.children = {}
        for each in programs.values():
            self.children.setdefault(each.parent, []).append(each)

    def tell(self, severity, title, program, why, fix, good="", more=""):
        found = self.found.get(title)
        if not found:
            found = self.found[title] = Finding(severity, title, [], why, fix, good)
        elif SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        program.flags.append(title)
        if len(found.proof) < 12:
            found.proof.append(clean(f"{program.pid}번  {program.user or '?'}  {program.started}  {shown(program)}{'  ' + more if more else ''}")[:320])

    def look(self):
        for each in self.all.values():
            if self.kernel(each):
                continue
            self.look_file(each)
            self.look_name(each)
            self.look_line(each)
        if not any(p.file for p in self.all.values()):
            self.notes.append("실행 파일의 자리(`/proc/번호/exe`)가 없습니다. 지워진 파일로 도는 것과 이름을 속인 것은 그것이 있어야 보입니다. 아래의 두 번째 명령을 함께 넣어 주세요.")
        if not any(p.parent for p in self.all.values()):
            self.notes.append("누가 띄웠는지(PPID)가 없어 웹 서버가 띄운 셸은 웹 서버의 계정으로 도는 것만 봅니다.")
        self.notes.append("서버를 완전히 차지한 공격자는 `ps`를 바꿔치기해 제 프로그램을 감출 수 있습니다. 목록이 깨끗하다고 안전한 것은 아닙니다. 접속은 `ss`와 방화벽 기록으로 따로 견주어 보세요.")

    def kernel(self, p):
        """진짜 커널 스레드. 2번(kthreadd)의 자식이고 실행 파일이 없다."""
        return p.args[:1] == "[" and p.user in ("root", "0", "") and not p.file and (p.parent in ("0", "2") or not p.parent and p.memory in ("0", "")) or p.args.endswith("<defunct>")

    def look_file(self, p):
        path = p.file
        if path.startswith("/memfd:"):
            if "runc" not in path[:60]:
                self.tell(MIDDLE, "파일 없이 메모리에서 도는 프로그램", p, "디스크에 두지 않고 메모리에만 올려 실행했습니다. 백신과 파일 검사를 피하려고 자주 쓰는 방법입니다. 컨테이너 도구나 일부 보안 프로그램도 정상으로 이렇게 돕니다.", "끄기 전에 `/proc/번호/exe`를 복사해 두고, 언제 누가 띄웠는지 봅니다. 껐다 켜면 증거가 사라집니다.", f"sudo cp /proc/{p.pid}/exe ./남긴-{p.pid}\nsha256sum ./남긴-{p.pid}", path[:80])
            return
        place = TEMP.match(path) or None if path else TEMP.match(p.args)
        script = "" if place or not RUNS_FILE.fullmatch(p.base) else next((w for w in p.args.split(" ")[1:4] if not w.startswith("-")), "") if not re.search(r"\s-[ec]\s", p.args[:200]) else ""
        if not place and (place := TEMP.match(script)):
            path = script
        if place:
            secret = place[0].startswith(("/dev/shm", "/run/shm")) or "/." in place[0]
            self.tell(HIGH if p.gone or secret else MIDDLE, "임시 폴더에서 도는 프로그램", p, "누구나 쓸 수 있는 폴더라, 웹 서버로 들어온 공격자가 받은 파일을 여기에 두고 실행합니다. 이름 앞에 점을 붙이거나 실행한 다음 지우는 것은 감추려는 것입니다.", "설치 프로그램이 잠깐 쓰는 것인지 봅니다. 모르는 것이면 끄기 전에 파일과 접속을 남기고, 누가 띄웠는지 부모를 따라 올라갑니다.", f"sudo cp /proc/{p.pid}/exe ./남긴-{p.pid}\nsudo ss -tnp | grep pid={p.pid},\npstree -aps {p.pid}", clean(f"{path[:80]}{' (지워짐)' if p.gone else ''}"))
        elif p.gone:
            self.tell(LOW, "지워지거나 바뀐 파일로 도는 프로그램", p, "대부분은 업데이트한 다음 다시 켜지 않은 것입니다. 파일은 새것이지만 메모리에는 구멍이 난 옛것이 돌고 있습니다. 업데이트한 적이 없다면 실행하고 지운 것입니다.", "업데이트한 날과 켠 날을 견주고, 다시 켭니다.", "sudo needrestart -r l   # 다시 켜야 하는 서비스 목록", clean(p.file[:80]))
        elif p.file and re.match(r"/(?:usr/)?s?bin/|\[", p.args) and not SYSTEM.match(p.file):
            self.tell(HIGH, "이름을 속인 프로그램", p, "목록에 보이는 이름과 실제로 도는 파일이 다릅니다. 이름은 프로그램이 마음대로 정할 수 있어서, 흔한 서비스인 척합니다.", "실제 파일을 남기고, 그 파일을 만든 때와 계정을 봅니다.", f"sudo ls -l --time-style=full-iso {p.file.split(' ')[0][:80]}", "실제 파일 " + clean(p.file[:80]))

    def look_name(self, p):
        parent = self.all.get(p.parent)
        if p.args[:1] == "[" and (p.file or p.parent not in ("", "0", "2") or p.user not in ("root", "0", "")):
            self.tell(HIGH, "커널인 척하는 프로그램", p, "대괄호는 커널이 띄운 것이라는 표시인데, 진짜 커널 스레드는 모두 root이고 2번(`kthreadd`)의 자식이며 실행 파일이 없습니다. 눈에 띄지 않으려고 이름을 바꾼 것입니다. 드물게 명령줄을 비운 정상 프로그램도 이렇게 보입니다.", "부모와 실행 파일을 확인하고, 파일을 남긴 다음 끕니다.", f"sudo ls -l /proc/{p.pid}/exe /proc/{p.pid}/cwd", f"부모 {p.parent or '?'}번" + (f", 파일 {p.file[:60]}" if p.file else ""))
        shell = SHELLS.fullmatch(p.base) or re.match(r"\S{0,100}(?:python|perl|ruby|php)[\d.]{0,5} -[ecr]\b", p.args)
        by_web = parent and (WEB_PROGRAM.fullmatch(parent.base) or WEB_APP.fullmatch(parent.base) or APP_LINE.search(parent.args[:3000]) and not SHELLS.fullmatch(parent.base))
        web_user = WEB_USER.fullmatch(p.user) or p.user == "www-dat+"
        if shell and (by_web or web_user):
            bare = re.fullmatch(r"\S{0,100}sh(?: -[il]{1,2})?", p.args) or REMOTE.search(p.args[:600])
            self.tell(HIGH if bare else MIDDLE, "웹 서버가 띄운 셸", p, "웹 서버는 보통 셸을 띄우지 않습니다. 명령어 주입이나 웹셸로 들어온 사람이 치고 있을 때 이렇게 보입니다. 사진을 바꾸거나 메일을 보내려고 앱이 잠깐 부르는 때도 있습니다.", "그 시각의 접속 기록에서 어느 주소를 부르고 있었는지 찾습니다. 앱이 셸을 쓴다면 셸 없이 프로그램을 바로 부르게 고칩니다.", f"pstree -aps {p.pid}\nsudo ls -l /proc/{p.pid}/cwd", f"부모 {parent.pid}번 {parent.base}" if parent else "")
        elif REMOTE.search(p.args[:600]):
            self.tell(HIGH, "바깥에서 조종하는 통로로 보임", p, "셸의 입력과 출력을 다른 컴퓨터로 잇는 모양입니다. 방화벽은 나가는 접속을 잘 막지 않아서 이 방법을 씁니다.", "상대 주소를 적어 두고 네트워크를 끊습니다. 다시 뜨게 해 둔 곳(cron, systemd)도 찾습니다.", f"sudo ss -tnp | grep pid={p.pid},")
        if MINER.search(p.args[:600]) or re.search(r"\b(?:kdevtmpfsi|kinsing|xmr-stak|--donate-level)\b", p.args[:600]):
            self.tell(HIGH, "암호화폐를 캐는 프로그램", p, "남의 서버로 돈을 버는 프로그램입니다. 들어온 구멍은 따로 있고, 지워도 몇 분 뒤에 다시 뜨게 해 두는 일이 많습니다.", "끄기 전에 부모와 다시 뜨게 하는 곳을 먼저 찾습니다. 들어온 구멍을 막은 다음 서버를 새로 만듭니다.", more=f"CPU {p.cpu:g}%" if p.cpu else "")

    def look_line(self, p):
        line = p.args[:6000]
        if APP_LINE.search(line[:3000]) and p.user in ("root", "0") and not SHELLS.fullmatch(p.base) and p.base not in ("sudo", "su", "runuser", "docker", "tini", "npm", "grep", "tail", "vi", "vim", "nano"):
            if not any(c.user not in ("root", "0") for c in self.children.get(p.pid, [])) and not (self.all.get(p.parent) and APP_LINE.search(self.all[p.parent].args[:3000]) and self.all[p.parent].user in ("root", "0")):
                self.tell(MIDDLE, "관리자(root)로 도는 웹 앱", p, "앱에 구멍이 하나 나면 공격자는 곧바로 서버의 관리자가 됩니다. 1024번보다 작은 포트를 열려고 root로 켰다면 그럴 필요가 없습니다.", "앱의 계정을 따로 만들고 서비스에 적습니다. 80번과 443번은 nginx가 받게 합니다.", "[Service]\nUser=shop\nNoNewPrivileges=yes")
        if DEBUG.search(line):
            self.tell(HIGH, "디버거를 바깥에 엶", p, "디버거에 붙은 사람은 프로그램 안에서 무엇이든 실행합니다. 로그인은 없습니다.", "`127.0.0.1`에서만 열고, 다른 컴퓨터에서는 SSH로 이어서 씁니다. 실제 서비스에서는 끕니다.", "ssh -L 9229:127.0.0.1:9229 서버")
        if TUNNEL.search(line) and not SHELLS.fullmatch(p.base):
            self.tell(MIDDLE, "바깥으로 길을 연 프로그램", p, "방화벽 안의 서버를 바깥에서 닿게 하거나, 폴더를 로그인 없이 보여 줍니다. 시험하려고 잠깐 켰다가 잊는 일이 많고, 들어온 공격자도 똑같이 씁니다.", "켠 사람을 찾습니다. 다 썼으면 끕니다.")
        if hidden(line) != line:
            self.tell(MIDDLE, "명령줄에 비밀 값이 보임", p, "실행 중인 명령줄은 같은 서버의 모든 계정이 `ps`로 읽습니다. 감시 도구와 기록에도 그대로 남습니다.", "환경 변수 파일이나 설정 파일로 넘기고, 그 값은 새로 바꿉니다. MySQL은 `--defaults-extra-file`, 서비스는 `LoadCredential`을 씁니다. 다른 계정의 프로그램을 못 보게 하려면 `/proc`을 `hidepid=2`로 붙입니다.")

    def table(self):
        rows = [p for p in self.all.values() if not self.kernel(p)]
        return [(p.pid, p.user, p.started, shown(p, 160), "살펴보기" if p.flags else "") for p in sorted(rows, key=lambda p: (not p.flags, int(p.pid)))]


def is_process(text):
    head = text[:300_000]
    lines = head.split("\n")
    for n, row in enumerate(lines):
        if len(row) < 400 and "PID" in row and HEAD.fullmatch(row.rstrip("\r")):
            return any(re.match(r"\s*(?:\S+\s+){0,18}?\d+\s", r[:400]) for r in lines[n + 1:n + 4])
    return sum(bool(EXE.search(r[:5000])) for r in lines[:300] if "/exe -> " in r) >= 3


def look_process(text):
    programs = read_rows(text[:MAX_TEXT].replace("\0", "").replace("\ufeff", ""))
    if not programs:
        raise ValueError("프로그램 목록을 찾지 못했습니다. `PID`와 `COMMAND`가 있는 머리글까지 넣어 주세요.")
    look = Look(programs)
    look.look()
    rows = look.table()
    return Looked(rows[:SHOWN], sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), look.notes, len(rows))


def listing(rows, files=()):
    """보기와 사건에 쓰는 목록. (번호, 부모, 계정, 켠 때, CPU, 명령)"""
    out = ["    PID    PPID USER                              STARTED %CPU COMMAND"]
    out += [f"{pid:>7} {ppid:>7} {user:<18} {start:>24} {cpu:>4} {args}" for pid, ppid, user, start, cpu, args in rows]
    out += [f"lrwxrwxrwx 1 {user} {user} 0 {when} /proc/{pid}/exe -> {path}" for pid, user, when, path in files]
    return "\n".join(out) + "\n"


def sample_process():
    """보기. 이름은 지어냈고 모양은 진짜 ps의 것이다."""
    old, new = "Mon Dec 14 09:12:03 2026", "Sat Dec 26 03:41:17 2026"
    return listing([
        (1, 0, "root", old, "0.0", "/sbin/init"), (2, 0, "root", old, "0.0", "[kthreadd]"), (11, 2, "root", old, "0.0", "[kworker/0:1-events]"), (702, 1, "root", old, "0.0", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
        (811, 1, "root", old, "0.0", "nginx: master process /usr/sbin/nginx"), (812, 811, "www-data", old, "0.1", "nginx: worker process"), (900, 1, "root", old, "0.3", "/usr/bin/python3 /srv/shop/venv/bin/gunicorn -b 127.0.0.1:8000 app:app"),
        (931, 1, "report", old, "0.1", "/usr/bin/python3 /srv/report/send.py --smtp-user report --smtp-password " + "Bada" + "2026!"), (4410, 900, "root", new, "0.0", "/bin/sh -i"), (4433, 1, "root", new, "97.4", "[kworker/1:2-mm]"),
    ], [(702, "root", "Dec 26 10:02", "/usr/sbin/sshd"), (811, "root", "Dec 26 10:02", "/usr/sbin/nginx (deleted)"), (900, "root", "Dec 26 10:02", "/usr/bin/python3.12"), (931, "root", "Dec 26 10:02", "/usr/bin/python3.12"), (4410, "root", "Dec 26 10:02", "/usr/bin/dash"), (4433, "root", "Dec 26 10:02", "/dev/shm/.x11 (deleted)")])


def register(app):
    @app.route("/tools/process", methods=["GET", "POST"])
    def process_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_process(sample_process() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("process_tool.html", looked=looked, error=error, command=COMMAND)
