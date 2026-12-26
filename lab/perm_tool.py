"""서버 권한 살펴보기: ls -l, SUID 목록, sudoers, /etc/passwd, id의 결과에서 너무 넓은 권한을 찾는다.

서버에 접속하지 않고 붙여 넣은 글만 읽는다. 고치는 명령은 보여 주기만 하고 실행하지 않는다.
"""

import re
import shlex
from dataclasses import dataclass, field

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean

MAX_TEXT, MAX_ROWS = 300_000, 5000
DATE = r"(?:\d{4}-\d\d-\d\d[ \t]{1,3}\d\d:\d\d(?::\d\d(?:\.\d{1,9})?)?(?:[ \t]{1,3}[+-]\d{4})?|\S{1,12}[ \t]{1,9}\S{1,12}[ \t]{1,9}[\d:]{4,8})"
FILE = re.compile(rf"(?:\d{{1,20}}[ \t]{{1,20}}\d{{1,20}}[ \t]{{1,9}})?([-dlbcps])([r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-])[.+@]?[ \t]{{1,20}}\d{{1,9}}[ \t]{{1,20}}(\S{{1,60}})[ \t]{{1,20}}(\S{{1,60}})[ \t]{{1,20}}(?:[\d.,]{{1,20}}[KMGTPB]?|\d{{1,5}},[ \t]{{1,9}}\d{{1,9}})[ \t]{{1,20}}{DATE}[ \t](.{{1,1000}})")
FOLDER = re.compile(r"(/[^:\n]{0,400}|\.{1,2}(?:/[^:\n]{0,400})?):")
ACCOUNT = re.compile(r"([A-Za-z_][\w.-]{0,60}\$?):([^:\s]{0,300}):(\d{1,10}):(\d{1,10}):([^:\n]{0,300}):([^:\n]{0,300}):([^:\n]{0,200})")
SHADOW = re.compile(r"([A-Za-z_][\w.-]{0,60}\$?):([^:\s]{0,300}):(\d{0,6}):(\d{0,6}):(\d{0,6}):(\d{0,6}):(\d{0,6}):(\d{0,6}):")
GROUP = re.compile(r"([A-Za-z_][\w.-]{0,60}):[^:\s]{0,100}:(\d{1,10}):([\w.,$-]{0,2000})")
IDENTITY = re.compile(r"uid=(\d{1,10})\(([^)\s]{1,60})\)[ \t]{1,5}gid=\S{1,100}(?:[ \t]{1,5}groups=(\S{1,2000}))?.{0,300}")
SUDO = re.compile(r"(%?[\w.@#%+-]{1,60}|ALL)[ \t]{1,20}[\w.,-]{1,100}[ \t]{0,5}=[ \t]{0,5}(\(.{1,100}?\))?[ \t]{0,5}((?:[A-Z_]{4,20}:[ \t]{0,5}){0,5})(.{1,2000})")
ALLOWED = re.compile(r"(\([\w#%:, \t+-]{1,100}\))[ \t]{0,5}((?:[A-Z_]{4,20}:[ \t]{0,5}){0,5})(.{1,2000})")
WHOSE = re.compile(r"User (\S{1,60}) may run the following commands")
DEFAULTS = re.compile(r"Defaults\S{0,60}[ \t]{1,20}(.{1,500})")
PATH = re.compile(r"/[\w./+@~-]{1,300}")

SERVICE = {"www-data", "nginx", "apache", "http", "nobody", "daemon", "postgres", "mysql", "redis", "mongodb", "node", "tomcat", "git", "jenkins"}
NO_LOGIN = SERVICE - {"postgres", "git", "jenkins", "node", "mysql"}
STRONG = {"docker": "컨테이너에 서버의 디스크를 통째로 붙일 수 있어, 관리자와 같습니다.", "lxd": "컨테이너에 서버의 디스크를 통째로 붙일 수 있어, 관리자와 같습니다.",
          "disk": "디스크를 직접 읽고 쓸 수 있어, 파일의 권한이 소용없습니다.", "shadow": "비밀번호 해시가 든 파일을 읽을 수 있습니다."}
ADMIN = {"sudo", "wheel", "admin", "root"}
# 관리자 권한으로 켜지면 다른 프로그램까지 실행하거나 아무 파일이나 고칠 수 있는 것들
FREE = set("bash sh dash zsh ksh fish busybox python python2 python3 perl ruby node php lua gdb find vi vim vim.basic view nano emacs ed less more man awk gawk mawk sed env xargs nmap tar zip rsync cp mv dd tee cat install chmod chown docker kubectl git make gcc ld.so strace socat nc ncat curl wget ssh scp screen tmux watch time timeout nice nohup flock script systemd-run apt apt-get dpkg yum dnf rpm pip pip3 npm mysql psql journalctl crontab".split())
SETUID = set("sudo sudoedit su passwd chfn chsh gpasswd newgrp newgidmap newuidmap mount umount fusermount fusermount3 ping ping6 traceroute6.iputils pkexec polkit-agent-helper-1 dbus-daemon-launch-helper ssh-keysign snap-confine at chage unix_chkpwd pam_timestamp_check "
             "crontab expiry doas mount.nfs mount.cifs mount.ntfs-3g ntfs-3g mtr-packet mtr chrome-sandbox chrome_crashpad_handler Xorg.wrap Xorg utempter userhelper usernetctl staprun exim4 pppd vmware-user-suid-wrapper sg pt_chown grub2-set-bootflag bwrap cockpit-session authopen login top quota security_authtrampoline".split())
SHAKY = re.compile(r"/(?:tmp|var/tmp|dev/shm|home|root|mnt|media)/|/\.[^/]{1,100}/")
CORE = re.compile(r"/(?:etc|usr|bin|sbin|lib\w{0,5}|boot|opt|srv|var/www|var/spool/cron|root)(?:/|$)")
KEY = re.compile(r"(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)\w{0,20}|[^/]{0,100}\.(?:key|p12|pfx|kdbx|jks)|(?!(?:cert|chain|fullchain|ca|public)[^/]{0,60}$)[^/]{0,100}\.pem|g?shadow-?|ssh_host_\w{1,30}_key)$", re.I)
SECRET = re.compile(r"(?:^|/)(?:\.env(?:\.(?!example|sample|template|dist)[\w-]{1,40})?|\.pgpass|\.my\.cnf|\.netrc|\.git-credentials|\.npmrc|\.aws/credentials|credentials(?:\.json)?|secrets?\.(?:json|ya?ml|toml|env)|wp-config\.php|[^/]{0,100}\.(?:sql|dump|bak)(?:\.gz)?|\.(?:bash|zsh)_history|sudoers)$", re.I)
SCRIPT = re.compile(r"\.(?:sh|py|pl|rb|php|js|service|timer|conf|cron)$", re.I)
CODE = re.compile(r"\.(?:php|py|js|rb|conf)$", re.I)


@dataclass
class Issue:
    severity: str
    title: str
    source: str
    why: str
    good: str = ""


@dataclass
class File:
    kind: str
    mode: str
    owner: str
    group: str
    path: str

    @property
    def octal(self):
        return octal(self.mode)


@dataclass
class Looked:
    files: list
    issues: list
    read: list  # (무엇을, 몇 줄)
    notes: list = field(default_factory=list)


def octal(mode: str) -> str:
    """rwxr-xr-x를 755로 바꾼다. SUID 같은 것이 있으면 네 자리."""
    digits = [sum(n for c, n in zip(mode[i:i + 3], (4, 2, 1)) if c not in "-ST") for i in (0, 3, 6)]
    special = 4 * (mode[2] in "sS") + 2 * (mode[5] in "sS") + (mode[8] in "tT")
    return (str(special) if special else "") + "".join(map(str, digits))


def quoted(path: str) -> str:
    return shlex.quote("./" + path if path.startswith("-") else path)


def in_words(f: File) -> str:
    def can(part):
        does = [word for c, word in zip(part, ("읽기", "쓰기", "들어가기" if f.kind == "d" else "실행")) if c not in "-ST"]
        return "·".join(does) or "없음"

    return f"주인 {can(f.mode[:3])}, 그룹 {can(f.mode[3:6])}, 나머지 {can(f.mode[6:])}"


def read_file(row, folder):
    m = FILE.fullmatch(row)
    if not m:
        return None
    name = m[5].partition(" -> ")[0] if m[1] == "l" else m[5]
    if folder and not name.startswith("/"):
        name = folder.rstrip("/") + "/" + name
    return File(m[1], m[2], m[3], m[4], name.strip())


def judge_file(f: File):
    found, name, path = [], f.path.rsplit("/", 1)[-1], clean(f.path, 200)
    line = f"{f.kind}{f.mode} {clean(f.owner, 40)} {clean(f.group, 40)} {path}"

    def add(severity, title, why, good=""):
        found.append(Issue(severity, title, line, why, good))

    if f.kind in "lbcps" or name in (".", "..") and f.mode[7] != "w":
        return found
    others_read, others_write = f.mode[6] == "r", f.mode[7] == "w"
    if f.kind == "-" and f.mode[2] == "s":
        if judged := judge_setuid(f.path):
            severity, title, why = judged
            add(severity, title, why + ("" if f.owner == "root" else f" 이 파일은 `{clean(f.owner, 40)}`의 권한으로 켜집니다."), f"chmod u-s {quoted(path)}")
    if others_write and not (f.kind == "d" and f.mode[8] in "tT"):
        if f.kind == "d":
            add("높음" if CORE.match(f.path) else "중간", "누구나 파일을 넣고 지울 수 있는 폴더", "이 폴더의 파일은 자기 권한이 좁아도 소용없습니다. 지우고 같은 이름으로 새로 만들면 되기 때문입니다.",
                f"chmod o-w {quoted(path)}\n# 여럿이 함께 쓰는 임시 폴더라면, 자기 파일만 지울 수 있게 합니다.\nchmod 1777 {quoted(path)}")
        else:
            runs = f.mode[2] in "xs" or bool(SCRIPT.search(name))
            add("높음" if runs or CORE.match(f.path) or KEY.search(f.path) else "중간", "누구나 고칠 수 있는 파일",
                "서버의 아무 계정이나 내용을 바꿀 수 있습니다. " + ("실행되거나 설정에 쓰이는 파일이라, 바꾼 내용이 이 파일을 쓰는 사람의 권한으로 실행됩니다. 관리자가 실행하면 관리자를 빼앗깁니다." if runs else "웹 프로그램 하나만 뚫려도 이 파일까지 바뀝니다."),
                f"chmod o-w {quoted(path)}")
    if f.kind == "-" and others_read:
        if KEY.search(f.path):
            add("높음", "누구나 읽을 수 있는 열쇠", "열쇠나 비밀번호 해시는 주인만 읽어야 합니다. 이미 여럿이 쓰는 서버라면 권한만 좁히지 말고 새로 만드세요.", f"chmod {'640' if 'shadow' in name else '600'} {quoted(path)}")
        elif SECRET.search(f.path):
            add("중간", "누구나 읽을 수 있는 비밀 값", "비밀번호나 자료가 든 파일로 보입니다. 서버의 다른 프로그램이 뚫리면 그대로 읽힙니다.", f"chmod 600 {quoted(path)}\n# 웹 서버가 읽어야 하면 그룹만 허용합니다.\nchown root:www-data {quoted(path)} && chmod 640 {quoted(path)}")
    if f.kind == "-" and name in ("authorized_keys", "config") and "/.ssh/" in f.path and f.mode[4] == "w":
        add("중간", "그룹이 고칠 수 있는 SSH 설정", "여기에 열쇠를 한 줄 넣으면 그 계정으로 들어올 수 있습니다. SSH도 이런 파일은 믿지 않고 무시합니다.", f"chmod 600 {quoted(path)}")
    if f.kind == "-" and f.owner in ("www-data", "nginx", "apache") and CODE.search(name) and f.mode[1] == "w" and not re.search(r"cache|tmp|upload", f.path):
        add("낮음", "웹 서버가 자기 코드를 고칠 수 있음", "사이트가 뚫렸을 때 코드에 뒷문을 심기 쉽습니다. 코드의 주인은 배포하는 계정으로 하고 웹 서버는 읽기만 하게 합니다.", f"chown deploy:www-data {quoted(path)} && chmod 640 {quoted(path)}")
    return found


def judge_setuid(path):
    """(심각도, 제목, 까닭). 처음부터 들어 있는 것이면 None."""
    name = path.rsplit("/", 1)[-1]
    if SHAKY.search(path):
        return "높음", "낯선 자리의 SUID 프로그램", "누가 켜든 주인의 권한으로 실행되는 프로그램입니다. 사용자 폴더나 임시 폴더에 있을 까닭이 없어, 다시 들어오려고 남긴 뒷문일 수 있습니다. 지우기 전에 만들어진 시각을 적어 두세요."
    if name in SETUID or path.startswith("/snap/"):
        return None
    if re.sub(r"[\d.]+$", "", name) in FREE or name in FREE:
        return "높음", "무엇이든 할 수 있는 프로그램에 SUID", "이 프로그램은 다른 명령을 실행하거나 아무 파일이나 다룰 수 있습니다. 관리자 권한으로 켜지면 서버의 모든 계정이 관리자가 됩니다. 처음부터 이렇게 설치되는 프로그램이 아닙니다."
    return "중간", "모르는 SUID 프로그램", "누가 켜든 주인의 권한으로 실행됩니다. 흔히 들어 있는 목록에 없으니, 어느 패키지의 것인지 확인하세요(`dpkg -S 경로`나 `rpm -qf 경로`). 패키지에 없으면 누군가 만든 것입니다."


def judge_sudo(who, tags, commands, line):
    found, service, free = [], who in SERVICE or who == "ALL", "NOPASSWD:" in tags or "NOPASSWD:" in commands
    if who == "root":
        return found
    commands = re.sub(r"\b[A-Z_]{4,20}:[ \t]{0,5}", "", commands)
    each = [c.strip() for c in re.split(r"(?<!\\),", commands) if c.strip()]
    if any(c == "ALL" for c in each):
        if service:
            found.append(Issue("높음", "프로그램이 쓰는 계정에 모든 권한을 줌", line, "이 계정으로 도는 프로그램이 뚫리면 곧바로 서버 전체를 빼앗깁니다.", "# 필요한 명령 하나만 정확히 적습니다(visudo로 고칩니다).\n" + f"{'www-data' if who == 'ALL' else who} ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx"))
        elif free:
            found.append(Issue("중간", "비밀번호 없이 관리자가 됨", line, "이 계정에 들어온 사람은 비밀번호를 몰라도 관리자가 됩니다. 클라우드 서버의 첫 계정은 처음부터 이렇게 되어 있습니다. 그 계정의 SSH 열쇠가 곧 관리자 열쇠라는 뜻입니다.", f"{who} ALL=(ALL:ALL) ALL"))
        return found
    for command in each:
        program = command.split()[0].lstrip("!")
        name = program.rsplit("/", 1)[-1]
        if command.startswith("!"):
            found.append(Issue("낮음", "빼는 규칙으로 막으려 함", line, "`!`로 명령 몇 개를 빼도 이름을 바꿔 복사하면 실행됩니다. 허용할 것만 적어야 합니다."))
        elif SHAKY.search(program):
            found.append(Issue("높음", "사용자가 바꿀 수 있는 파일을 관리자로 실행", line, "파일의 내용을 바꾸면 무엇이든 관리자 권한으로 실행됩니다.", "# 관리자만 고칠 수 있는 곳으로 옮깁니다.\nsudo install -o root -g root -m 755 스크립트 /usr/local/sbin/"))
        elif name in FREE or re.sub(r"[\d.]+$", "", name) in FREE:
            found.append(Issue("높음" if free or service else "중간", "한 명령만 허용했지만 관리자와 같음", line, f"`{clean(name, 40)}`은 다른 명령을 실행하거나 아무 파일이나 다룰 수 있는 프로그램입니다. 이것 하나만 허용해도 모든 권한을 준 것과 같습니다.",
                               "# 할 일을 스크립트에 고정해 두고 그 스크립트만 허용합니다." + (f"\n{who} ALL=(root) /usr/local/sbin/할-일.sh" if who else "")))
        elif "*" in command:
            found.append(Issue("중간", "값에 별표를 허용함", line, "sudo의 `*`는 빈칸과 `../`까지 맞춥니다. 뜻하지 않은 옵션이나 다른 폴더의 파일도 넣을 수 있습니다.", "# 허용할 값을 하나씩 적습니다."))
    return found


def judge_account(name, secret, uid, home, shell):
    line, found = f"{clean(name, 60)}:{'(가림)' if secret not in ('x', '*', '!', '') else secret}:{uid}:…:{clean(home, 80)}:{clean(shell, 60)}", []
    login = shell.rsplit("/", 1)[-1] not in ("nologin", "false", "sync", "halt", "shutdown")
    if int(uid) == 0 and name != "root" and not (name in ("toor", "sync", "shutdown", "halt", "operator") and not login):
        found.append(Issue("높음", "이름만 다른 관리자 계정", line, "리눅스는 이름이 아니라 UID로 권한을 정합니다. UID가 0이면 root와 똑같습니다. 침입한 뒤에 남기는 흔한 뒷문입니다.", f"# 이 계정으로 도는 것을 먼저 확인하고 잠급니다.\npasswd -l {quoted(clean(name, 60))}\nusermod -s /usr/sbin/nologin {quoted(clean(name, 60))}"))
    if secret == "":
        found.append(Issue("높음", "비밀번호가 없는 계정", line, "아무것도 넣지 않고 들어올 수 있습니다.", f"passwd {quoted(clean(name, 60))}"))
    elif secret not in ("x", "*", "!", "!!", "********"):
        found.append(Issue("높음", "누구나 읽는 파일에 비밀번호 해시가 있음", line, "`/etc/passwd`는 모든 계정이 읽습니다. 해시는 관리자만 읽는 `/etc/shadow`에 있어야 합니다.", "pwconv   # 해시를 /etc/shadow로 옮깁니다"))
    if name in NO_LOGIN and login and shell:
        found.append(Issue("중간", "프로그램이 쓰는 계정으로 로그인할 수 있음", line, "사람이 쓰지 않는 계정에는 셸이 필요 없습니다. 웹 서버가 뚫렸을 때 머물 자리를 줍니다.", f"usermod -s /usr/sbin/nologin {name}"))
    return found


def judge_groups(name, groups, line):
    found = []
    for group in groups:
        if name in SERVICE and group in ADMIN | set(STRONG) and not (name == "postgres" and group == "shadow"):
            found.append(Issue("높음", "프로그램이 쓰는 계정이 관리자 그룹에 있음", line, f"`{group}` 그룹에 들어 있습니다. 이 계정으로 도는 프로그램이 뚫리면 서버 전체를 빼앗깁니다.", f"gpasswd -d {name} {group}"))
        elif group in STRONG and name not in ("root", group):
            found.append(Issue("중간", "관리자와 같은 그룹", line, f"`{group}` 그룹은 {STRONG[group]} 편하려고 넣는 일이 많으니, sudo를 쓸 수 있는 사람만 넣었는지 확인하세요.", f"gpasswd -d {quoted(clean(name, 60))} {group}"))
    return found


def look_perm(text: str):
    files, issues, counts, notes, folder, who = [], [], {}, [], "", ""

    def count(name):
        counts[name] = counts.get(name, 0) + 1

    bare = []
    for row in text[:MAX_TEXT].replace("\0", "").splitlines()[:MAX_ROWS]:
        row = row.strip()
        line = clean(row, 300)
        if not row or row.startswith("#"):
            continue
        if f := read_file(row, folder):
            files.append(f)
            count("파일")
            issues += judge_file(f)
        elif m := FOLDER.fullmatch(row):
            folder = m[1]
        elif m := IDENTITY.fullmatch(row):
            count("id 결과")
            groups = re.findall(r"\d+\(([^)]{1,60})\)", m[3] or "")
            if m[1] == "0" and m[2] != "root":
                issues += judge_account(m[2], "x", "0", "", "")
            issues += judge_groups(m[2], groups, line)
        elif m := ACCOUNT.fullmatch(row):
            count("계정")
            issues += judge_account(m[1], m[2], m[3], m[6], m[7])
        elif m := SHADOW.fullmatch(row):
            count("비밀번호 해시 줄")
            if m[2] == "":
                issues.append(Issue("높음", "비밀번호가 없는 계정", f"{clean(m[1], 60)}::…", "아무것도 넣지 않고 들어올 수 있습니다.", f"passwd {quoted(m[1])}"))
            elif re.match(r"!{0,2}(?:\$1\$|[\w./]{13}$)", m[2]):
                issues.append(Issue("중간", "옛 방식의 비밀번호 해시", f"{clean(m[1], 60)}:(가림):…", "MD5나 DES로 만든 해시라 새어 나가면 금방 풀립니다. 비밀번호를 다시 정하면 새 방식으로 바뀝니다.", f"passwd {quoted(m[1])}"))
        elif m := GROUP.fullmatch(row):
            count("그룹")
            for name in filter(None, m[3].split(",")):
                issues += judge_groups(name, [m[1]], line)
        elif m := WHOSE.match(row):
            who = m[1]
        elif m := DEFAULTS.fullmatch(row):
            count("sudo 규칙")
            if "!authenticate" in m[1]:
                issues.append(Issue("중간", "sudo가 비밀번호를 묻지 않음", line, "sudo를 쓸 수 있는 모든 계정이 비밀번호 없이 관리자가 됩니다.", "# 이 줄을 지웁니다(visudo)."))
            if re.search(r"!env_reset|env_keep.{0,100}(?:LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|PERL5LIB|BASH_ENV)", m[1]):
                issues.append(Issue("높음", "사용자의 환경 변수를 관리자에게 넘김", line, "프로그램이 불러올 파일을 정하는 변수까지 넘어가면, 허용한 명령이 무엇이든 다른 코드를 끼워 넣을 수 있습니다.", "Defaults env_reset"))
        elif (m := SUDO.fullmatch(row)) and not row.startswith(("User_Alias", "Cmnd_Alias", "Host_Alias", "Runas_Alias")) and (m[2] or m[3] or m[4].startswith(("/", "ALL"))):
            count("sudo 규칙")
            issues += judge_sudo(m[1], m[3], m[4], line)
        elif m := ALLOWED.fullmatch(row):
            count("sudo 규칙")
            issues += judge_sudo(who, m[2], m[3], line)
        elif PATH.fullmatch(row):
            bare.append(row)
    if bare and not files:
        counts["SUID 목록"] = len(bare)
        notes.append("경로만 있는 줄은 SUID가 붙은 파일의 목록으로 읽었습니다. 아래 명령의 결과를 넣으면 권한과 주인까지 봅니다.")
        for path in bare:
            if judged := judge_setuid(path):
                issues.append(Issue(judged[0], judged[1], clean(path, 200), judged[2], f"chmod u-s {quoted(clean(path, 200))}"))
    if not counts:
        return None
    if counts.get("비밀번호 해시 줄"):
        notes.append("`/etc/shadow`의 내용이 들어 있습니다. 화면에는 가렸고 저장하지 않았지만, 이 파일은 어디에도 붙여 넣지 않는 것이 좋습니다.")
    kept = {(i.title, i.source): i for i in issues}
    issues = sorted(kept.values(), key=lambda i: SEVERITY_ORDER.index(i.severity))
    if len(issues) > 200:
        notes.append(f"문제가 {len(issues)}개라 급한 것부터 200개만 보여 줍니다.")
    return Looked(files, issues[:200], list(counts.items()), notes)


def is_perm_list(text: str) -> bool:
    rows = [row.strip() for row in text[:20_000].splitlines() if row.strip() and not row.lstrip().startswith("#")][:30]
    good = sum(bool(FILE.fullmatch(row) or ACCOUNT.fullmatch(row) or SHADOW.fullmatch(row) or IDENTITY.fullmatch(row) or re.search(r"\bNOPASSWD:", row) or re.match(r"%?[\w-]{1,60}\s{1,20}ALL\s{0,5}=", row)) for row in rows)
    return good > 0 and good * 3 >= len(rows)


SAMPLES = {
    "files": ("파일 권한", """\
/srv/shop:
total 28
drwxr-xr-x 5 deploy   deploy   4096 Dec 28 09:00 .
drwxr-xr-x 4 root     root     4096 Dec  1 10:12 ..
-rw-r--r-- 1 deploy   deploy    318 Dec 20 11:04 .env
-rw-r--r-- 1 deploy   deploy   5120 Dec 27 18:30 app.py
-rwxrwxrwx 1 root     root      412 Dec 12 15:41 backup.sh
drwxrwxrwx 2 www-data www-data 4096 Dec 28 08:12 uploads
"""),
    "suid": ("SUID 목록", """\
-rwsr-xr-x 1 root root  72072 May 30  2025 /usr/bin/passwd
-rwsr-xr-x 1 root root 277936 Jun 25  2025 /usr/bin/sudo
-rwsr-xr-x 1 root root 224848 Mar 31  2026 /usr/bin/find
-rwsr-xr-x 1 root root 1446024 Dec 28 09:04 /var/tmp/.x/bash
"""),
    "sudo": ("sudo와 계정", """\
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop, /usr/bin/vim /etc/nginx/nginx.conf
www-data ALL=(ALL) NOPASSWD: ALL
root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
support:x:0:0::/home/support:/bin/bash
uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),27(sudo),999(docker)
"""),
}


def register(app):
    @app.route("/tools/perm", methods=["GET", "POST"])
    def perm_tool():
        looked = error = None
        sample = SAMPLES.get(request.form.get("sample", ""))
        text = sample[1] if sample else request.form.get("text", "")
        if request.method == "POST":
            looked = look_perm(text)
            if not looked:
                error = "읽을 수 있는 줄을 찾지 못했습니다. 아래 명령의 결과를 그대로 붙여 넣어 주세요."
        rows = [(clean(f.path, 200), f.octal, f"{clean(f.owner, 40)}:{clean(f.group, 40)}", in_words(f)) for f in looked.files[:200]] if looked else []
        return render_template("perm_tool.html", looked=looked, rows=rows, error=error, samples=SAMPLES, given=text if sample else "")
