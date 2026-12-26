"""sudo 설정 살펴보기: sudoers 파일과 `sudo -l`의 결과에서, 일부만 허용하려다 관리자를 통째로 준 줄을 찾는다.

여러 목록을 한꺼번에 훑는 것은 '서버 권한 살펴보기'가 한다. 여기서는 별칭을 풀고, 파일을 읽는 순서와 마지막 줄이 이기는 규칙까지 따진다.
줄을 나누는 방식은 sudo 1.9.15의 `cvtsudoers -f json`과, 읽지 않는 파일은 `visudo -c`와 견주었다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.perm_tool import FILE, SERVICE
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import OF_PEOPLE, covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_LINES, MAX_RULES, MAX_NAMES = 300_000, 10_000, 3000, 300
COMMAND = "sudo sh -c 'ls -l /etc/sudoers.d; tail -n +1 /etc/sudoers /etc/sudoers.d/*'"
HEAD = re.compile(r"(?:==> (/\S{1,300}) <==|# (/etc/sudoers(?:\.d/\S{1,200})?))")
MATCHING = re.compile(r"Matching Defaults entries for (\S{1,60}) on \S{1,200}:")
WHOSE = re.compile(r"User (\S{1,60}) may run the following commands on \S{1,200}:")
ALIAS = re.compile(r"(User|Runas|Host|Cmnd|Cmd)_Alias[ \t]{1,50}(.{1,20000})")
NAME = re.compile(r"[A-Z][A-Z0-9_]{0,100}")
DEFAULTS = re.compile(r"Defaults(?:([:@>!])[ \t]{0,9}(\S{1,300}))?[ \t]{1,50}(.{1,5000})")
SPEC = re.compile(r"((?:\"[^\"]{1,100}\"|\\.|[^\s\"\\=]){1,2000})[ \t]{1,50}((?:\\.|[^\s=\\]){1,500})[ \t]{0,50}=[ \t]{0,50}(.{1,20000})")
TAG = re.compile(r"(NO)?(PASSWD|EXEC|FOLLOW|LOG_INPUT|LOG_OUTPUT|MAIL|INTERCEPT|SETENV):[ \t]{0,20}")
OPTION = re.compile(r"(?:ROLE|TYPE|APPARMOR_PROFILE|PRIVS|LIMITPRIVS|NOTBEFORE|NOTAFTER|TIMEOUT|CWD|CHROOT)=(?:\"[^\"]{0,300}\"|\S{1,300})[ \t]{1,20}")
DIGEST = re.compile(r"sha(?:224|256|384|512)[ \t]{0,5}:[ \t]{0,5}[A-Za-z0-9+/=]{20,200}[ \t]{0,20}")
RUNAS = re.compile(r"\(([^()]{0,1000})\)[ \t]{0,20}")
PATTERN_END = re.compile(r"\$(?=[ \t,:]|$)")
WORD = re.compile(r"(?:list|sudoedit|ALL)\b")
SURE = re.compile(r"(?!Defaults|\w{1,9}_Alias)(?:\"[^\"]{1,60}\"|[%#+\w][\w.@#%+,\\-]{0,200})[ \t]{1,20}(?:ALL|[\w.,-]{1,60})[ \t]{0,9}=[ \t]{0,9}(?:\([\w#%:,!\" \t+.-]{0,200}\)[ \t]{0,9})?(?:[A-Z_]{4,20}:[ \t]{0,9}){0,5}(?:/|!|ALL\b|sudoedit\b|[A-Z][A-Z0-9_]{1,60}\b).{0,5000}")

SHELLS = set("bash sh dash zsh ksh fish busybox python perl ruby node nodejs php lua su env xargs nohup timeout nice ionice setsid stdbuf time watch script screen tmux expect flock chroot unshare nsenter runuser sudo doas systemd-run parallel".split())
EDITORS = set("vi vim vimdiff view nvim nano pico emacs ed ex joe mcedit".split())
PAGERS = set("less more most man journalctl mysql mariadb psql sqlite3 ftp sftp gdb".split())
RUNNERS = set("find awk gawk mawk nawk tar zip rsync ssh scp tcpdump nmap make cmake gcc cc git svn docker podman kubectl lxc lxd nerdctl ctr strace ltrace apt apt-get aptitude dpkg yum dnf rpm snap pip pip3 npm npx gem cargo go crontab at mount ansible-playbook ansible openvpn wg-quick logrotate socat nc ncat netcat certbot".split())
WRITERS = set("tee cp mv dd install chmod chown chgrp chattr setfacl ln sed curl wget unzip touch truncate patch mkfs losetup".split())
READERS = set("cat tac head tail grep egrep zgrep cut sort uniq base64 xxd od hexdump strings diff nl wc file".split())
MANAGERS = set("systemctl service passwd chpasswd usermod useradd adduser gpasswd groupadd visudo vipw vigr chsh update-alternatives insmod modprobe sysctl ip iptables nft".split())
# 무리 → (제목, 까닭, 고치는 법)
KINDS = [
    (SHELLS, "다른 명령을 그대로 실행하는 프로그램", "이 프로그램은 뒤에 적은 것을 그대로 실행합니다. 이름을 하나만 적었어도 `ALL`과 같습니다.", "실행할 일을 스크립트 하나에 고정하고, root만 고칠 수 있는 곳에 두어 그 스크립트만 허용합니다."),
    (EDITORS, "편집기를 관리자로 켬", "편집기는 다른 파일도 열고, 안에서 셸도 켭니다. 뒤에 파일 이름을 적어 두어도 마찬가지입니다.", "`sudoedit`으로 바꿉니다. 편집기는 내 권한으로 돌고, 저장한 내용만 관리자가 옮겨 줍니다."),
    (PAGERS, "켠 뒤에 셸을 열 수 있는 프로그램", "화면을 넘겨 보거나 명령을 주고받는 프로그램은 안에서 셸을 켤 수 있습니다. 보기만 하는 것 같아서 자주 놓칩니다.", "보기만 하면 되는 것은 결과를 바로 찍고 끝나게 적습니다(`--no-pager`). 바꿀 수 없으면 `NOEXEC:`를 붙입니다."),
    (RUNNERS, "옵션으로 다른 명령을 실행하는 프로그램", "이 프로그램에는 다른 명령을 실행하거나, 아무 곳에나 파일을 심는 옵션이 있습니다. 옵션을 고정하지 않으면 관리자와 같습니다.", "쓰는 옵션과 값까지 모두 적거나, 스크립트 하나에 고정합니다."),
    (WRITERS, "아무 파일이나 쓰는 프로그램", "어느 파일에 쓸지 정해 두지 않아서, 계정 목록이나 sudo 설정도 바꿀 수 있습니다.", "쓸 파일까지 고정합니다. 설정 파일을 고치는 일이면 `sudoedit`이 맞습니다."),
    (READERS, "아무 파일이나 읽는 프로그램", "비밀번호 해시(`/etc/shadow`)와 root의 SSH 열쇠까지 읽을 수 있습니다.", "읽을 파일을 정확히 적습니다. 로그를 보는 일이면 `adm` 그룹에 넣는 것으로 충분할 때가 많습니다."),
    (MANAGERS, "계정이나 서비스를 마음대로 바꾸는 프로그램", "뒤에 무엇을 붙일지 정해 두지 않았습니다. root의 비밀번호를 바꾸거나 새 서비스를 켜는 것도 됩니다.", "할 일과 대상까지 적습니다."),
]
GOOD_FOR = {"편집기를 관리자로 켬": "kim ALL=(root) sudoedit /etc/shop/shop.conf", "켠 뒤에 셸을 열 수 있는 프로그램": "kim ALL=(root) /usr/bin/journalctl --no-pager -u shop", "계정이나 서비스를 마음대로 바꾸는 프로그램": "kim ALL=(root) /usr/bin/systemctl restart shop", "아무 파일이나 읽는 프로그램": "kim ALL=(root) /usr/bin/tail -n 200 /var/log/shop.log"}
BAD_ENV = re.compile(r"\b(?:LD_\w{1,40}|PYTHON(?:PATH|HOME|STARTUP|INSPECT)|PERL5(?:LIB|OPT|DB)|PERLLIB|RUBY(?:LIB|OPT)|NODE_(?:OPTIONS|PATH)|BASH_ENV|ENV|IFS|SHELLOPTS|PS4|GIT_\w{1,40}|EDITOR|VISUAL|PAGER|LESSOPEN|JAVA_TOOL_OPTIONS|PATH)\b|(?<![\w])\*")
VITAL = re.compile(r"/etc/(?:sudoers|passwd|shadow|group|crontab|cron\.|systemd|ld\.so|pam\.d|profile|ssh)|/root/")
GOOD = """\
Defaults env_reset, use_pty, timestamp_timeout=5
Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"

Cmnd_Alias SHOP_RUN = /usr/bin/systemctl restart shop, /usr/bin/systemctl reload nginx
Cmnd_Alias SHOP_EDIT = sudoedit /etc/shop/shop.conf

root    ALL=(ALL:ALL) ALL
%admins ALL=(ALL:ALL) ALL
%shop   ALL=(root) SHOP_RUN, SHOP_EDIT
# 프로그램이 쓰는 계정에는 명령 하나를 값까지 적는다
backup  ALL=(root) NOPASSWD: /usr/local/sbin/shop-backup ""
"""


@dataclass
class Rule:
    no: int
    file: str
    who: str
    host: str
    runas: str  # 적지 않았으면 root
    command: str  # 별칭을 푼 것. 빼는 규칙의 !는 뗀다
    denied: bool = False
    free: bool = False  # 비밀번호를 묻지 않는다
    noexec: bool = False
    setenv: bool = False
    digest: bool = False

    @property
    def program(self):
        return re.split(r"[ \t]", self.command, maxsplit=1)[0]

    @property
    def args(self):
        return self.command[len(self.program):].strip()

    @property
    def name(self):
        name = self.program.rsplit("/", 1)[-1]
        return re.sub(r"(?:\.basic|\.tiny|\.nox|[\d.]+)$", "", name) or name

    @property
    def as_root(self):
        users = [u.strip().strip('"') for u in self.runas.split(":")[0].split(",")]
        return "root" in users or "#0" in users or "ALL" in users and "!root" not in users and "!#0" not in users

    @property
    def loose(self):
        """뒤에 다른 값을 더 붙일 수 있는가."""
        if self.command in ("ALL", "list"):
            return False
        if re.fullmatch(r"\^.*\$", self.args):
            return bool(re.search(r"(?<!\\)\.[*+]", self.args))
        return not self.args or bool(re.search(r"(?<!\\)\*", self.args))


@dataclass
class Settings:
    rules: list = field(default_factory=list)
    defaults: list = field(default_factory=list)  # (줄, 파일, 누구에게, 내용)
    files: list = field(default_factory=list)
    listed: list = field(default_factory=list)  # ls -l의 줄
    broken: list = field(default_factory=list)  # (줄, 파일, 내용, 까닭)
    includes: list = field(default_factory=list)
    unknown: list = field(default_factory=list)  # (줄, 파일, 별칭)
    skipped: list = field(default_factory=list)  # 이름 때문에 읽히지 않는 파일
    asked: bool = False  # sudo -l의 결과

    @property
    def whole(self):
        return any(r.who == "root" and r.command == "ALL" for r in self.rules) and not self.asked


@dataclass
class Looked:
    rows: list  # (누가, 누구로, 명령, 비밀번호, 판단)
    findings: list
    files: list
    notes: list


def cut(text, mark):
    """따옴표와 `\\`를 지키며 나눈다. 괄호와 정규식(`^…$`) 안의 쉼표도 나누지 않는다."""
    out, at, start, quoted, deep, ends = [], 0, 0, False, 0, True
    while at < len(text):
        c = text[at]
        if c == "\\":
            at += 2
            continue
        if c == '"':
            quoted = not quoted
        elif c == "^" and ends and not quoted and (at == start or text[at - 1] in " \t"):
            ends = PATTERN_END.search(text, at)
            at = ends.start() if ends else at
        elif not quoted:
            deep += (c == "(") - (c == ")")
            if c == mark and deep <= 0:
                out.append(text[start:at])
                start = at + 1
        at += 1
    return [*out, text[start:]]


def without_note(row):
    """`#` 뒤의 말을 지운다. `#1005`는 UID라서 남긴다."""
    return re.sub(r"(?:^|(?<=[ \t]))#(?!\d|include).*", "", row) if "#" in row else row


def lines_of(text):
    rows, at = text.split("\n")[:MAX_LINES], 0
    while at < len(rows):
        no, row = at + 1, rows[at][:5000]
        at += 1
        while row.endswith("\\") and at < len(rows) and len(row) < 20_000:
            row = row[:-1] + rows[at].strip()[:5000]
            at += 1
        yield no, row


def commands_of(text, no, file, broken):
    """`=` 뒤의 한 묶음을 (바꿀 권한, 표시, 명령)으로. 앞에 적은 권한과 표시는 뒤의 명령에도 이어진다."""
    runas, marks, digest = "root", {}, False
    for part in cut(text, ","):
        part = part.strip()
        if m := RUNAS.match(part):
            runas, part = m[1].strip() or "(자기 자신)", part[m.end():]
            if runas.startswith(":"):
                runas = "(자기 자신) " + runas
        while m := TAG.match(part) or OPTION.match(part):
            if m.re is TAG:
                marks[m[2]] = not m[1]
            part = part[m.end():]
        while m := DIGEST.match(part):
            digest, part = True, part[m.end():].strip()
        if not part:
            if not digest:
                broken.append((no, file, text, "쉼표 뒤가 비어 있습니다"))
            continue
        denied = False
        while part.startswith("!"):
            denied, part = not denied, part[1:].strip()
        if not (part.startswith(("/", "^")) or WORD.match(part) or NAME.fullmatch(part)):
            why = "`NOPASSWD` 뒤에 `:`이 없습니다" if re.match(r"(?:NO)?[A-Z]+[ \t]", part) else "명령은 `/usr/bin/…`처럼 전체 경로로 적어야 합니다"
            broken.append((no, file, part, why))
            continue
        yield runas, dict(marks), digest, denied, re.sub(r"[ \t]+", " ", part)
        digest = False


def read_sudo(text):
    s, aliases, specs = Settings(), {}, []
    file, who, listing, last = "", "", False, None
    for no, row in lines_of(text):
        bare = row.strip()
        if m := HEAD.fullmatch(bare):
            file, who, listing = m[1] or m[2], "", False
            s.files.append(file)
            base = file.rsplit("/", 1)[-1]
            if "/sudoers.d/" in file and ("." in base or base.endswith("~")):
                s.skipped.append(file)
            continue
        if file in s.skipped:
            continue
        if m := WHOSE.fullmatch(bare):
            who, s.asked, listing = m[1], True, False
            continue
        if m := MATCHING.fullmatch(bare):
            listing, s.asked = True, True
            continue
        if re.match(r"Runas and Command-specific defaults for ", bare):
            listing = True
            continue
        if m := FILE.fullmatch(bare):
            s.listed.append((no, m[1] + m[2], m[3], m[4], m[5]))
            continue
        if listing and bare:
            m = DEFAULTS.fullmatch(bare.rstrip(","))
            s.defaults.append((no, file, (m[1] or "") + (m[2] or ""), m[3]) if m else (no, file, "", bare.rstrip(",")))
            continue
        if not bare:
            listing = False
            continue
        if who and row[:1] in " \t":
            if bare.startswith("("):
                last = len(specs)
                specs.append((no, file, [who], "ALL", bare))
            elif last is not None:
                specs[last] = (*specs[last][:4], (specs[last][4] + " " + bare)[:20_000])
            continue
        who = ""
        if m := re.match(r"[#@]include(dir)?[ \t]+(\S{1,300})", bare):
            s.includes.append((no, file, bool(m[1]), m[2].strip('"')))
            continue
        bare = without_note(bare).strip()
        if not bare:
            continue
        if m := ALIAS.fullmatch(bare):
            for part in cut(m[2], ":"):
                name, same, said = part.partition("=")
                if same and NAME.fullmatch(name.strip()):
                    aliases[m[1][:3], name.strip()] = [v.strip() for v in cut(said, ",") if v.strip()]
                else:
                    s.broken.append((no, file, bare, "별칭은 큰 글자로 `이름 = 값`처럼 적습니다"))
        elif m := DEFAULTS.fullmatch(bare):
            s.defaults.append((no, file, (m[1] or "") + (m[2] or ""), m[3]))
        elif m := SPEC.fullmatch(re.sub(r"[ \t]{0,50},[ \t]{0,50}", ",", bare)):
            users = [u.strip().strip('"') for u in cut(m[1], ",")]
            host, rest = m[2], m[3]
            for part in hosts_of(rest):
                if part is not rest and (n := re.match(r"([^=\s]{1,200})[ \t]{0,9}=[ \t]{0,9}", part)):
                    host, part = n[1], part[n.end():]
                specs.append((no, file, users, host, part))
        else:
            s.broken.append((no, file, bare, "`누가 어디서=(누구로) 명령`의 모양이 아닙니다"))
    for no, file, users, host, part in specs:
        for runas, marks, digest, denied, command in commands_of(part, no, file, s.broken):
            for user in opened(users, "Use", aliases, s, no, file):
                for real, turned in opened_commands(command, aliases, s, no, file):
                    if len(s.rules) >= MAX_RULES:
                        return s
                    runner = ", ".join(opened([r.strip() for r in runas.split(",")], "Run", aliases, None, no, file))
                    s.rules.append(Rule(no, file, user, host, runner, real, denied != turned, marks.get("PASSWD") is False, marks.get("EXEC") is False, marks.get("SETENV") is True, digest))
    return s


def hosts_of(rest):
    """`명령 : 다른컴퓨터 = 명령`을 나눈다. 표시(`NOPASSWD:`)와 해시(`sha256:`)의 `:`은 나누지 않는다."""
    out, start = [], 0
    for m in re.finditer(r"(?<!\\):[ \t]{0,9}[\w.,-]{1,200}[ \t]{0,9}=[ \t]{0,9}(?=[(/!A-Z])", rest):
        before = rest[max(0, m.start() - 20):m.start()]
        if not re.search(r"(?:[A-Z_]{4,}|sha\d{3}[ \t]*)$", before) and before.count("(") <= before.count(")"):
            out.append(rest[start:m.start()].strip())
            start = m.start() + 1
    return [*out, rest[start:].strip()] if out else [rest]


def opened(names, kind, aliases, s, no, file, above=()):
    """별칭을 푼 이름들. 한 번 푼 것은 적어 두고, 서로를 부르는 별칭은 한 바퀴에서 멈춘다."""
    out = []
    for name in names[:MAX_NAMES]:
        inside = aliases.get((kind, name))
        if inside and name not in above:
            if ("풀이", kind, name) not in aliases:
                aliases["풀이", kind, name] = opened(inside, kind, aliases, s, no, file, (*above, name))
            out += aliases["풀이", kind, name]
        elif not inside:
            if s and NAME.fullmatch(name) and name != "ALL" and len(name) > 1:
                s.unknown.append((no, file, name))
            out.append(name.strip('"'))
    return out[:MAX_NAMES]


def opened_commands(command, aliases, s, no, file, above=()):
    """별칭을 푼 (명령, 빼는 것인가)들."""
    if command == "ALL" or not NAME.fullmatch(command):
        return [(command, False)]
    if ("풀이", "명령", command) in aliases:
        return aliases["풀이", "명령", command]
    inside = aliases.get(("Cmn", command)) or aliases.get(("Cmd", command))
    if not inside:
        s.unknown.append((no, file, command))
        return []
    if command in above:
        return []
    out = []
    for part in inside[:MAX_NAMES]:
        denied, part = part.startswith("!"), re.sub(r"^(?:sha\d{3}:\S{1,200}[ \t]+)", "", part.lstrip("! "))
        out += [(real, turned != denied) for real, turned in opened_commands(part, aliases, s, no, file, (*above, command))]
    aliases["풀이", "명령", command] = out[:MAX_NAMES]
    return out[:MAX_NAMES]


def is_sudo(text):
    """sudoers 파일이나 `sudo -l`의 결과인가. 다른 목록이 섞였으면 '서버 권한 살펴보기'가 본다."""
    rows = [r.strip() for r in text[:60_000].split("\n") if r.strip()]
    if any(WHOSE.fullmatch(r) for r in rows[:300]):
        return not any(re.match(r"uid=\d|[\w-]{1,40}:[^:]{0,100}:\d+:\d+:", r) for r in rows[:300])
    rows = [r for _no, row in lines_of(text[:60_000]) if (r := row.strip()) and (r[0] != "#" or re.match(r"#\d|#include", r))][:400]
    rules = sum(bool(SURE.fullmatch(r)) and bool(re.search(r"[ \t,]ALL[ \t]*=|NOPASSWD:", r)) for r in rows)
    others = sum(bool(re.match(r"Defaults\b|(?:User|Runas|Host|Cmnd)_Alias\b|@include|#include|==> /|total \d", r) or FILE.fullmatch(r)) for r in rows)
    settings = sum(bool(re.match(r"Defaults\b.{0,200}\b(?:env_reset|secure_path|env_keep|requiretty|use_pty|authenticate|timestamp_timeout)\b", r)) for r in rows)
    listed = sum(bool(FILE.fullmatch(r)) and "sudoers" not in r for r in rows)
    return (rules > 0 or settings > 0) and (rules + others) * 10 >= len(rows) * 8 and (listed == 0 or any(r.startswith("==> /etc/sudoers") for r in rows))


def unescaped(text):
    """설정 파일에서만 붙이는 `\\`를 뗀다. 그대로 두면 주소에 든 비밀번호를 알아보지 못한다."""
    return re.sub(r"\\([,:=\\#])", r"\1", text)


def shown(rule):
    """`passwd 이름`의 이름은 비밀번호가 아니므로 가리지 않는다."""
    command = unescaped(rule.command)
    return ("!" if rule.denied else "") + (clean(command, 200) if rule.name in ("passwd", "gpasswd") else covered(command))


def told(rule):
    place = f"{clean(rule.file.rsplit('/', 1)[-1], 60)}  " if rule.file else ""
    marks = "".join(name for name, on in (("NOPASSWD: ", rule.free), ("NOEXEC: ", rule.noexec), ("SETENV: ", rule.setenv)) if on)
    return f"{place}{rule.no}번째 줄  {clean(rule.who, 60)} → ({clean(rule.runas, 60)}) {marks}{shown(rule)}"


def path_run(rule):
    """실제로 실행되는 파일. `python3 /home/kim/a.py`면 스크립트다."""
    if rule.name in SHELLS and not rule.loose:
        inner = [w for w in rule.args.split() if w.startswith("/")]
        if inner:
            return inner[0]
    return rule.program


class Look:
    def __init__(self, s):
        self.s, self.found, self.words = s, {}, {}

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.get(title)
        if not found:
            found = self.found[title] = Finding(severity, title, [], why, fix, good)
        elif SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    def judge(self, rule):
        """한 줄을 보고 표에 적을 말을 돌려준다."""
        if rule.denied:
            return "뺌"
        if rule.who in ("root", "#0"):
            return "root는 원래 관리자"
        app = rule.who in SERVICE
        if rule.who == "ALL" or rule.who == "%users":
            self.tell(HIGH if rule.free and rule.command == "ALL" else MIDDLE, "서버의 모든 사람에게 허용함", told(rule), "프로그램이 쓰는 계정까지 모두 들어갑니다. 웹 서버가 뚫리면 그 계정으로도 이 명령을 쓸 수 있습니다.", "필요한 사람만 그룹으로 묶어 적습니다.", "%shop ALL=(root) /usr/bin/systemctl restart shop")
        level = (HIGH if rule.free or app else MIDDLE) if rule.as_root else LOW
        if rule.command == "ALL":
            if rule.runas.startswith("(자기"):
                return "내 권한 그대로"
            if not rule.as_root:
                return "그 계정으로 무엇이든"
            if app:
                self.tell(HIGH, "프로그램이 쓰는 계정에 모든 권한을 줌", told(rule), "이 계정으로 도는 프로그램에 구멍이 하나만 있어도 서버 전체를 빼앗깁니다.", "필요한 명령 하나를 값까지 적습니다.", f"{clean(rule.who, 40)} ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx")
            elif rule.free:
                self.tell(MIDDLE, "비밀번호 없이 관리자가 됨", told(rule), "이 계정에 들어온 사람은 비밀번호를 몰라도 관리자입니다. 자리를 비운 화면이나 훔친 SSH 열쇠 하나로 끝납니다. 클라우드 서버의 첫 계정은 처음부터 이렇게 되어 있습니다.", "`NOPASSWD:`를 지웁니다. 자동으로 도는 일이면 전용 계정에 그 명령만 허용합니다.", f"{clean(rule.who, 40)} ALL=(ALL:ALL) ALL")
            return "관리자와 같음"
        path = path_run(rule)
        if OF_PEOPLE.match(path) and not rule.digest:
            self.tell(level, "다른 사람이 고칠 수 있는 파일을 실행함", told(rule), "이 폴더의 주인은 root가 아닐 때가 많습니다. 파일을 고칠 수 있으면 무엇이든 관리자로 실행됩니다. 파일은 root의 것이어도 폴더가 내 것이면 바꿔 놓을 수 있습니다.", "root만 고칠 수 있는 곳으로 옮기고 `ls -ld`로 폴더의 주인도 확인합니다.", "sudo install -o root -g root -m 755 backup.sh /usr/local/sbin/shop-backup\nkim ALL=(root) /usr/local/sbin/shop-backup \"\"")
            return "파일을 바꾸면 무엇이든"
        if rule.program == "sudoedit":
            if VITAL.search(rule.args) or not rule.args:
                self.tell(level, "sudoedit으로 관리자의 설정을 고침", told(rule), "`sudoedit`은 안전한 방법이지만, 고치는 파일이 계정 목록이나 sudo 설정이면 스스로 관리자가 될 수 있습니다.", "그 프로그램의 설정 파일만 적습니다.", "kim ALL=(root) sudoedit /etc/shop/shop.conf")
                return "설정을 바꾸면 무엇이든"
            return "이 파일만 고침"
        if re.search(r"/$|(?<!\\)[*?\[]", rule.program) and not rule.program.startswith("^"):
            self.tell(level if level == LOW else MIDDLE, "폴더 안의 모든 프로그램을 허용함", told(rule), "지금 있는 것뿐 아니라 나중에 설치되는 것까지 허용합니다. 어떤 프로그램이 들어 있는지 아무도 다시 보지 않습니다.", "쓰는 프로그램을 하나씩 적습니다.")
            return "여러 프로그램"
        for names, title, why, fix in KINDS:
            if rule.name not in names or rule.digest and names is SHELLS and not rule.loose:
                continue
            opens = names in (EDITORS, PAGERS)
            if opens:
                if "--no-pager" in rule.args and not rule.loose or rule.noexec and (names is PAGERS or not rule.loose):
                    break
            elif names is SHELLS and rule.args and not rule.loose:
                if path != rule.program or rule.name not in ("su", "sudo", "env", "bash", "sh", "chroot", "runuser") or re.search(r"(?:^| )-\w*c ", rule.args):
                    break
            elif not rule.loose:
                break
            if rule.args and rule.loose and not opens and names is not SHELLS:
                break  # 아래의 별표에서 말한다
            self.tell(level, title, told(rule), why, fix, GOOD_FOR.get(title, "kim ALL=(root) /usr/local/sbin/shop-deploy \"\""))
            return "관리자와 같음" if level != LOW else "그 계정과 같음"
        if rule.args and rule.loose:
            strong = any(rule.name in names for names, *_ in KINDS)
            tail = re.search(r"\s\*$", rule.args) and rule.args.count("*") == 1
            if strong or not tail and not re.fullmatch(r"\*", rule.args):
                self.tell(level if strong else min(level, MIDDLE, key=lambda x: -SEVERITY_ORDER.index(x)), "별표가 빈칸까지 맞춤", told(rule), "sudo의 `*`는 셸의 `*`와 다릅니다. 빈칸과 `/`까지 맞추므로, 값을 하나 더 붙이거나 `../`로 다른 폴더의 파일을 넣어도 통과합니다.", "허용할 값을 하나씩 적습니다. 많으면 1.9.10부터 되는 정규식으로 글자를 좁힙니다.", "kim ALL=(root) /usr/bin/tail ^-n 200 /var/log/shop/[a-z]+\\.log$")
                return "값을 더 붙일 수 있음"
            return "아무 값이나 받음"
        return "아무 값이나 받음" if not rule.args else "이 명령만"

    # ---- 전체를 보아야 알 수 있는 것 ----

    def look_order(self):
        """마지막에 맞은 줄이 이긴다."""
        seen = {}
        for rule in self.s.rules:
            before = seen.setdefault(rule.who, [])
            for old in before[-300:] if not rule.denied else []:
                same = rule.command in ("ALL", old.command) or rule.program == old.command
                if not same or old.no == rule.no and old.file == rule.file:
                    continue
                if old.denied:
                    self.tell(MIDDLE, "뒤의 줄이 앞에서 뺀 것을 다시 허용함", f"{told(old)}\n{told(rule)}", "sudo는 위에서부터 끝까지 읽고 마지막에 맞은 줄을 씁니다. 앞에서 `!`로 뺀 것이 뒤의 줄 때문에 다시 됩니다.", "뒤의 줄을 지우거나 순서를 바꿉니다. 그보다 허용할 것만 적는 편이 낫습니다.")
                elif rule.free and not old.free and old.command != "ALL":
                    self.tell(MIDDLE, "뒤의 줄이 비밀번호를 묻지 않게 바꿈", f"{told(old)}\n{told(rule)}", "앞의 줄은 비밀번호를 묻지만, 같은 명령에 맞는 뒤의 줄이 이깁니다. 파일은 `sudoers.d` 안에서 이름의 차례대로 읽습니다.", "뒤의 줄에서 `NOPASSWD:`를 지웁니다.")
            before.append(rule)
        for rule in self.s.rules:
            if rule.denied and any(r.command == "ALL" and not r.denied and r.who == rule.who for r in seen[rule.who]):
                self.tell(MIDDLE if rule.who != "root" else LOW, "빼는 규칙으로 막으려 함", told(rule), "`ALL`에서 몇 개를 빼도 막히지 않습니다. 같은 일을 하는 다른 프로그램이 많고, 파일을 다른 이름으로 복사해도 실행됩니다. sudo의 설명서도 이 방법을 쓰지 말라고 합니다.", "허용할 것만 적습니다. 믿는 관리자라면 `!`를 지우고 `ALL`만 두는 편이 솔직합니다.")
            elif "!root" in rule.runas or "!#0" in rule.runas:
                self.tell(MIDDLE, "root만 빼고 모두 허용함", told(rule), "root는 아니어도 데이터베이스나 백업 계정이 되어 그 자료를 모두 읽습니다. 1.8.28보다 낮은 sudo에서는 이 규칙을 넘어 root가 되는 구멍(CVE-2019-14287)도 있었습니다.", "될 수 있는 계정을 적습니다.", "kim ALL=(www-data) /usr/bin/crontab -l")

    def look_defaults(self):
        path = False
        for no, file, whom, said in self.s.defaults:
            proof = (f"{clean(file.rsplit('/', 1)[-1], 60)}  " if file else "") + f"{no}번째 줄  Defaults{clean(whom, 60)} {covered(unescaped(said))}"
            path = path or "secure_path" in said and "!secure_path" not in said
            if m := re.search(r"env_(?:keep|check)[ \t]{0,9}\+?=[ \t]{0,9}(\"[^\"]{0,2000}\"?|\S{1,300})", said):
                if BAD_ENV.search(m[1]):
                    self.tell(HIGH, "위험한 환경 변수를 넘겨줌", proof, "프로그램이 무엇을 먼저 불러올지 정하는 변수입니다. 허용한 명령이 `ls` 하나뿐이어도, 부르는 사람의 코드가 관리자로 함께 실행됩니다.", "그 변수를 목록에서 뺍니다. 프록시 설정처럼 값만 넘기는 변수는 괜찮습니다.", "Defaults env_reset\nDefaults env_keep += \"http_proxy https_proxy\"")
            if re.search(r"!env_reset\b", said):
                self.tell(HIGH, "환경 변수를 지우지 않음", proof, "`env_reset`을 끄면 부르는 사람의 환경 변수가 거의 그대로 넘어갑니다. 위험한 이름 몇 가지만 지우는데, 그 목록은 완전하지 않습니다.", "이 줄을 지웁니다. 켜져 있는 것이 처음 상태입니다.", "Defaults env_reset")
            if re.search(r"(?<!!)\bsetenv\b", said):
                self.tell(MIDDLE, "부르는 사람이 환경 변수를 정함", proof, "`sudo -E`나 `이름=값`으로 어떤 변수든 넘길 수 있습니다. 명령을 좁혀 놓은 뜻이 없어집니다.", "지우고, 필요한 변수만 `env_keep`에 적습니다.")
            if re.search(r"!authenticate\b", said):
                self.tell(HIGH if not whom else MIDDLE, "비밀번호를 묻지 않게 꺼 둠", proof, "줄마다 `NOPASSWD:`가 없어도 비밀번호를 묻지 않습니다. 규칙만 읽어서는 보이지 않습니다.", "이 줄을 지웁니다.")
            if m := re.search(r"timestamp_timeout[ \t]{0,9}=[ \t]{0,9}(-?\d{1,6})", said):
                if m[1].startswith("-") and m[1] != "-0" or int(m[1]) > 60:
                    self.tell(MIDDLE, "한 번 넣은 비밀번호를 너무 오래 기억함", proof, "그동안은 이 계정으로 도는 다른 프로그램도 비밀번호 없이 관리자가 됩니다. 음수면 서버를 다시 켤 때까지입니다.", "5분쯤으로 둡니다. 중요한 서버는 0으로 두어 매번 묻게 합니다.", "Defaults timestamp_timeout=5")
            if re.search(r"timestamp_type[ \t]{0,9}=[ \t]{0,9}global|!tty_tickets\b", said):
                self.tell(MIDDLE, "한 창에서 넣은 비밀번호가 다른 창에도 통함", proof, "내 계정으로 들어온 다른 사람의 창에서도 비밀번호 없이 sudo가 됩니다.", "이 줄을 지웁니다. 창마다 따로 묻는 것이 처음 상태입니다.")
            if m := re.search(r"secure_path[ \t]{0,9}=[ \t]{0,9}(\"[^\"]{0,2000}\"?|\S{1,1000})", said):
                bad = [p for p in m[1].strip('"').replace("\\:", ":").split(":") if p in ("", ".") or OF_PEOPLE.match(p + "/")]
                if bad:
                    self.tell(HIGH, "명령을 찾는 폴더에 다른 사람의 폴더가 있음", proof, "관리자로 도는 스크립트가 경로 없이 `tar`라고만 적었다면, 이 폴더에 둔 가짜 `tar`가 먼저 실행될 수 있습니다.", "root만 고칠 수 있는 폴더만 적습니다.", 'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"')
        if self.s.whole and not path:
            self.tell(LOW, "명령을 찾는 폴더를 정하지 않음", "secure_path가 없음", "부르는 사람의 `PATH`를 그대로 씁니다. 관리자로 도는 스크립트가 경로 없이 명령을 부르면 가짜가 실행될 수 있습니다.", "한 줄을 더합니다.", 'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"')
        for rule in self.s.rules:
            if rule.setenv and rule.command != "ALL" and rule.who != "root" and rule.as_root:
                self.tell(MIDDLE, "부르는 사람이 환경 변수를 정함", told(rule), "`sudo -E`나 `이름=값`으로 어떤 변수든 넘길 수 있습니다. 명령을 좁혀 놓은 뜻이 없어집니다.", "`SETENV:`를 지우고, 필요한 변수만 `env_keep`에 적습니다.")

    def look_files(self):
        for file in self.s.skipped:
            self.tell(MIDDLE, "이름 때문에 읽히지 않는 파일", clean(file, 200), "`sudoers.d`에서는 이름에 `.`이 있거나 `~`로 끝나는 파일을 건너뜁니다. 오류도 나지 않습니다. 권한을 뺏으려고 적은 줄이면 지금도 뺏기지 않았습니다.", "이름에서 `.`을 뺍니다. 쓰지 않는 파일이면 지웁니다.", "sudo visudo -f /etc/sudoers.d/shop")
        for no, file, folder, path in self.s.includes:
            if OF_PEOPLE.match(path + "/"):
                self.tell(HIGH, "다른 사람의 폴더에서 설정을 읽음", f"{no}번째 줄  {clean(path, 200)}", "`#include`는 주석처럼 보이지만 실제로 읽는 줄입니다. 이 폴더에 파일을 둘 수 있으면 스스로에게 권한을 줍니다. sudo가 파일의 주인을 확인하지만, 폴더의 주인은 보지 않습니다.", "`/etc/sudoers.d`에서만 읽습니다.", "@includedir /etc/sudoers.d")
        for no, mode, owner, _group, path in self.s.listed:
            if mode[0] != "-":
                continue
            if mode[8] == "w" or owner not in ("root", "0") or mode[5] == "w" and _group not in ("root", "0"):
                self.tell(MIDDLE, "권한 때문에 쓰이지 않는 파일", f"{no}번째 줄  {mode} {clean(owner, 40)} {clean(_group, 40)} {clean(path, 200)}", "sudo는 root의 것이 아니거나 다른 사람이 고칠 수 있는 설정 파일을 쓰지 않습니다. 지금은 규칙이 빠져 있고, 누군가 고친 내용이 나중에 주인만 바꾸는 순간 살아납니다.", "내용을 먼저 확인한 뒤 주인과 권한을 되돌립니다.", "sudo chown root:root /etc/sudoers.d/shop\nsudo chmod 0440 /etc/sudoers.d/shop")
        for no, file, said, why in self.s.broken[:50]:
            place = f"{clean(file.rsplit('/', 1)[-1], 60)}  " if file else ""
            self.tell(MIDDLE, "sudo가 읽지 못하는 줄", f"{place}{no}번째 줄  {covered(unescaped(said))}  ({why})", "1.9부터는 이 줄만 건너뛰고, 그 전의 sudo는 설정 전체를 거부해서 아무도 sudo를 쓰지 못합니다. 막으려고 적은 줄이면 막히지 않습니다.", "`visudo -c`로 확인하고 고칩니다. 편집기로 바로 열지 말고 `visudo`로 여세요. 틀리면 저장하지 않습니다.")
        for no, file, name in self.s.unknown[:50]:
            place = f"{clean(file.rsplit('/', 1)[-1], 60)}  " if file else ""
            self.tell(LOW, "정의하지 않은 별칭", f"{place}{no}번째 줄  {clean(name, 100)}", "뜻이 정해지지 않은 이름은 아무것도 맞추지 않습니다. `!`를 붙여 막으려던 것이면 막히지 않습니다. 붙여 넣지 않은 파일에 있을 수도 있습니다.", "`visudo -c`로 확인합니다.")


def look_sudo(text):
    s = read_sudo(text[:MAX_TEXT].replace("\0", "").replace("\r", ""))
    if not (s.rules or s.defaults or s.skipped):
        raise ValueError("sudo 설정을 찾지 못했습니다. `/etc/sudoers`의 내용이나 `sudo -l`의 결과를 그대로 넣어 주세요.")
    look = Look(s)
    rows, seen = [], set()
    for rule in s.rules:
        said = look.judge(rule)
        row = (clean(rule.who, 60), clean(rule.runas, 60), shown(rule), "안 물음" if rule.free else "물음", said)
        if row not in seen and len(rows) < 300:
            seen.add(row)
            rows.append(row)
    look.look_order()
    look.look_defaults()
    look.look_files()
    notes = []
    if s.asked:
        notes.append("`sudo -l`은 그 계정에 맞는 줄만 보여 줍니다. 다른 계정의 것은 `sudo -l -U 이름`이나 설정 파일에서 봅니다.")
    if any(r.who.startswith("%") for r in s.rules):
        notes.append("`%`로 시작하는 것은 그룹입니다. 누가 들어 있는지는 `getent group 이름`으로 확인하세요. 설정을 고치지 않아도 그룹에 넣기만 하면 권한이 생깁니다.")
    findings = sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity))
    return Looked(rows, findings, s.files, notes)


def sample_sudo():
    return """\
==> /etc/sudoers <==
Defaults env_reset
Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
Defaults env_keep += "LANG LD_PRELOAD"
Cmnd_Alias SHOP = /usr/bin/systemctl restart shop, /usr/bin/less /var/log/shop.log
root ALL=(ALL:ALL) ALL
%admins ALL=(ALL:ALL) ALL
%shop ALL=(root) SHOP, /usr/bin/tail /var/log/shop/*
@includedir /etc/sudoers.d

==> /etc/sudoers.d/10-kim <==
kim ALL=(root) /usr/local/sbin/shop-deploy, /usr/bin/vim /etc/shop/shop.conf
park ALL=(ALL) ALL, !/usr/bin/passwd root

==> /etc/sudoers.d/90-backup <==
www-data ALL=(root) NOPASSWD: /home/kim/bin/backup.sh
kim ALL=(root) NOPASSWD: /usr/local/sbin/shop-deploy

==> /etc/sudoers.d/99-lee.leave <==
lee ALL=(ALL) !ALL
"""


def register(app):
    @app.route("/tools/sudo", methods=["GET", "POST"])
    def sudo_tool():
        text, looked, error = "", None, ""
        if request.method == "POST":
            text = sample_sudo() if request.form.get("sample") else sent_text()
            try:
                looked = look_sudo(text)
            except ValueError as problem:
                error = str(problem)
        return render_template("sudo_tool.html", looked=looked, error=error, command=COMMAND, good=GOOD, kinds=KINDS)
