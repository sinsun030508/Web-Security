"""공유 폴더 설정 살펴보기: Samba의 smb.conf와 NFS의 /etc/exports에서 아무나 읽거나 고칠 수 있는 곳을 찾는다.

값이 겹칠 때 무엇이 남는지는 Samba 4.19의 `testparm -s`와, exports의 빈칸과 틀린 줄은 nfs-utils 2.6의 `exportfs -av`와 견주었다.
"""

import difflib
import ipaddress
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_LINES, MAX_SHARES = 300_000, 10_000, 300
COMMAND = "sudo tail -n +1 /etc/samba/smb.conf /etc/exports"
HEAD = re.compile(r"==> (/\S{1,300}) <==")
SAME = {"public": "guestok", "onlyguest": "guestonly", "browsable": "browseable", "createmode": "createmask", "directorymode": "directorymask", "allowhosts": "hostsallow", "denyhosts": "hostsdeny",
        "directory": "path", "exec": "preexec", "minprotocol": "serverminprotocol", "protocol": "servermaxprotocol", "maxprotocol": "servermaxprotocol", "printok": "printable", "user": "username", "users": "username"}
FLIPPED = {"writable", "writeable", "writeok"}
# 빈칸을 뺀 이름 → 보여 줄 이름. 켜고 끄는 것, 그 밖의 공유 설정, 전체에만 쓰는 것
SWITCHES = {"guestok": "guest ok", "guestonly": "guest only", "readonly": "read only", "browseable": "browseable", "printable": "printable", "widelinks": "wide links", "available": "available", "followsymlinks": "follow symlinks"}
SHARED = {"path": "path", "validusers": "valid users", "invalidusers": "invalid users", "writelist": "write list", "readlist": "read list", "adminusers": "admin users", "forceuser": "force user", "forcegroup": "force group", "createmask": "create mask", "directorymask": "directory mask",
          "hostsallow": "hosts allow", "hostsdeny": "hosts deny", "preexec": "preexec", "rootpreexec": "root preexec", "postexec": "postexec", "rootpostexec": "root postexec", "magicscript": "magic script", "smbencrypt": "smb encrypt", "serversmbencrypt": "server smb encrypt", "vfsobjects": "vfs objects", "comment": "comment"}
GLOBAL_SWITCHES = {"nullpasswords": "null passwords", "lanmanauth": "lanman auth", "usershareallowguests": "usershare allow guests", "unixextensions": "unix extensions", "allowinsecurewidelinks": "allow insecure wide links", "encryptpasswords": "encrypt passwords"}
WHOLE = {"maptoguest": "map to guest", "guestaccount": "guest account", "serverminprotocol": "server min protocol", "servermaxprotocol": "server max protocol", "ntlmauth": "ntlm auth", "serversigning": "server signing", "restrictanonymous": "restrict anonymous", "usernamemapscript": "username map script", "workgroup": "workgroup", "security": "security",
         "serverstring": "server string", "interfaces": "interfaces", "netbiosname": "netbios name", "passdbbackend": "passdb backend", "logfile": "log file", "serverrole": "server role"} | GLOBAL_SWITCHES
NAMES = SWITCHES | SHARED | WHOLE
GUARD = {"guestok", "guestonly", "readonly", "validusers", "invalidusers", "hostsallow", "hostsdeny", "serverminprotocol", "serversigning", "smbencrypt", "maptoguest", "restrictanonymous", "ntlmauth", "forceuser", "createmask", "writable"}
REAL = {"hostsequiv", "guestaccount", "writelist", "readlist", "clientsigning", "clientminprotocol", "clientntlmv2auth", "clientsmbencrypt", "createmode", "createkrb5conf", "serversmbencrypt", "forcegroup", "forcecreatemode", "adminusers", "inheritowner", "writeraw", "readraw"}
YES, NO = {"yes", "true", "1", "on"}, {"no", "false", "0", "off"}
OLD = {"core", "coreplus", "lanman1", "lanman2", "nt1"}
VITAL = re.compile(r"/(?:etc|root|boot|dev|proc|sys|usr|var|var/lib|var/log|home|bin|sbin|lib)?/?")
ENTRY = re.compile(r"([^\s()]{0,300})(?:\(([^()\n]{0,1000})\))?")
OPTIONS = set("ro rw sync async secure insecure root_squash no_root_squash all_squash no_all_squash hide nohide crossmnt nocrossmnt subtree_check no_subtree_check wdelay no_wdelay acl no_acl secure_locks insecure_locks auth_nlm no_auth_nlm pnfs no_pnfs security_label mp mountpoint tls mtls none".split())
OPTION = re.compile(r"(?:anonuid|anongid|sec|fsid|refer|replicas|mp|mountpoint|xprtsec|reexport)=[^\s,]{1,300}")
GOOD_SMB = """\
[global]
   workgroup = OFFICE
   server min protocol = SMB3
   server signing = mandatory
   map to guest = Never
   hosts allow = 192.168.0.0/24 127.0.0.1

[photos]
   path = /srv/photos
   valid users = @design
   read only = no
   create mask = 0660
   directory mask = 0770
"""
GOOD_NFS = """\
# 주소와 괄호 사이에 빈칸이 없다. root는 힘없는 계정으로 바꾼다(root_squash가 처음 상태)
/srv/photos  192.168.0.21(rw,sync,no_subtree_check) 192.168.0.22(ro,sync,no_subtree_check)
"""


@dataclass
class Value:
    text: str
    no: int = 0
    name: str = ""  # 적힌 그대로의 이름
    whole: bool = False  # [global]에서 물려받음

    @property
    def on(self):
        return self.text.lower() in YES


@dataclass
class Share:
    name: str
    no: int
    values: dict = field(default_factory=dict)

    def get(self, name, default=""):
        return self.values.get(name) or Value(default)

    @property
    def guest(self):
        return self.get("guestok").on and not self.get("validusers").text

    @property
    def written(self):
        return self.get("readonly", "yes").text.lower() in NO


@dataclass
class Mount:
    """exports의 한 폴더를 한 곳에 내보내는 것."""
    no: int
    path: str
    host: str  # 빈 글이면 이름 없이 괄호만 적은 것
    options: list
    after: str = ""  # 바로 앞에 적은 주소. 빈칸 때문에 나뉜 것을 알아본다

    def has(self, name, against):
        """둘 가운데 나중에 적은 것이 이긴다."""
        last = [o for o in self.options if o in (name, against)]
        return bool(last) and last[-1] == name

    @property
    def written(self):
        return self.has("rw", "ro")

    @property
    def everyone(self):
        return wide(self.host) == 2


@dataclass
class Looked:
    rows: list  # (폴더, 어디서, 누가, 할 수 있는 것)
    findings: list
    notes: list


def wide(host):
    """2: 모든 주소, 1: 인터넷의 넓은 대역, 0: 그 밖."""
    host = host.rsplit("/", 1)[0] if host.startswith("gss/") else host
    if host in ("", "*", "ALL", "all", "0.0.0.0/0.0.0.0"):
        return 2
    try:
        net = ipaddress.ip_network(host, strict=False)
    except ValueError:
        return 0
    if net.prefixlen <= 1:
        return 2
    return int(not net.is_private and net.prefixlen < (24 if net.version == 4 else 48))


def lines_of(text):
    rows, at = text.split("\n")[:MAX_LINES], 0
    while at < len(rows):
        no, row = at + 1, rows[at].strip()[:5000]
        at += 1
        while row.endswith("\\") and row[0] not in "#;" and at < len(rows) and len(row) < 20_000:
            row = row[:-1].rstrip() + " " + rows[at].strip()[:5000]
            at += 1
        yield no, row


def plain(name):
    """Samba는 이름의 빈칸과 큰 글자를 가리지 않는다. (이름, 값을 뒤집는가)"""
    name = re.sub(r"\s", "", name).lower()
    return ("readonly", True) if name in FLIPPED else (SAME.get(name, name), False)


class Look:
    def __init__(self):
        self.found, self.notes, self.rows = {}, [], []
        self.whole, self.shares, self.mounts = Share("global", 0), {}, []
        self.smb = self.nfs = False

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.get(title)
        if not found:
            found = self.found[title] = Finding(severity, title, [], why, fix, good)
        elif SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    # ---- 읽기 ----

    def read(self, text):
        share, exports, stopped = self.whole, False, False
        for no, row in lines_of(text):
            if m := HEAD.fullmatch(row):
                exports, share = "export" in m[1], self.whole
                continue
            if not row or row[0] in "#;":
                continue
            if m := re.fullmatch(r"\[([^\]\n]{1,200})\].{0,200}", row):
                exports, share = False, self.section(m[1].strip(), no)
                self.smb = True
            elif re.match(r"\"?/", row) and (exports or "=" not in row.split("(")[0]):
                exports = self.nfs = True
                if not stopped:
                    stopped = self.read_export(no, row)
            elif not exports and share is not None and (m := re.match(r"([A-Za-z][\w :-]{0,60}?)[ \t]{0,20}=[ \t]{0,20}", row)):
                self.setting(share, no, m[1], row[m.end():].strip())

    def section(self, name, no):
        if name.lower() in ("global", "globals"):
            return self.whole
        if name.lower() not in self.shares:
            if len(self.shares) >= MAX_SHARES:
                return None
            # 이 공유가 처음 나올 때까지 [global]에 적힌 값을 물려받는다
            self.shares[name.lower()] = Share(name, no, {k: Value(v.text, v.no, v.name, True) for k, v in self.whole.values.items() if k in SWITCHES or k in SHARED})
        return self.shares[name.lower()]

    def setting(self, share, no, written, value):
        name, flipped = plain(written)
        place = f"{no}번째 줄  [{clean(share.name, 60)}] {clean(written, 60)} = {covered(value)}"
        if name not in NAMES:
            near = difflib.get_close_matches(name, GUARD, 1, 0.86) if name not in REAL else []
            if near:
                self.tell(MIDDLE, "이름이 틀려서 쓰이지 않는 설정", f"{place}  (맞는 이름은 {NAMES.get(near[0], near[0])})", "Samba는 모르는 이름을 만나면 기록에 한 줄 남기고 지나갑니다. 공유는 잘 열리므로 막히지 않은 것을 모르고 지냅니다.", "이름을 고치고 `testparm -s`로 확인합니다. 결과에 그 줄이 보여야 적용된 것입니다.")
            return
        if m := re.search(r"[ \t][;#]", value):
            if name not in ("comment", "serverstring"):
                self.tell(MIDDLE, "뒤에 붙인 설명이 값이 됨", place, "Samba에서 `;`와 `#`은 줄의 맨 앞에 있을 때만 설명입니다. 뒤에 적으면 값의 일부가 되어, 폴더를 찾지 못하거나 이름이 맞지 않습니다.", "설명은 따로 한 줄에 적습니다.", f"# {clean(value[m.end():].strip(), 60) or '설명'}\n{clean(written, 60)} = {covered(value[:m.start()].strip())}")
        if name in SWITCHES or name in GLOBAL_SWITCHES:
            if value.lower() not in YES | NO:
                self.tell(MIDDLE, "켜고 끄는 값이 아님", place, "`yes`나 `no`가 아니면 Samba가 설정을 읽다가 멈춥니다. 켜져 있던 서버는 옛 설정으로 돌다가 다시 켤 때 켜지지 않습니다.", "`yes`나 `no`로 적습니다.")
                return
            if flipped:
                value = "no" if value.lower() in YES else "yes"
        if share is not self.whole and name in WHOLE:
            self.tell(MIDDLE, "쓰이지 않는 자리에 적은 설정", place, "서버 전체에만 쓰는 설정이라 공유 안에 적으면 무시합니다.", "`[global]` 아래로 옮깁니다.")
            return
        old = share.values.get(name)
        if old and old.no and not old.whole and name in ("guestok", "readonly", "validusers", "hostsallow", "serverminprotocol", "maptoguest") and old.text.lower() != value.lower():
            self.tell(MIDDLE, "아래의 줄이 위의 값을 바꿈", f"{old.no}번째 줄  {clean(old.name, 60)}\n{place}", "같은 뜻의 설정은 마지막에 적은 것만 남습니다. `read only`와 `writable`처럼 이름이 다른 것도, 같은 이름의 공유를 두 번 적은 것도 마찬가지입니다.", "하나만 남기고 `testparm -s`로 확인합니다.")
        share.values[name] = Value(value, no, f"{written} = {value if not flipped else ('yes' if value == 'no' else 'no')}")

    def read_export(self, no, row):
        """한 줄을 읽는다. 틀린 줄이면 참을 돌려준다. exportfs는 거기서 멈춘다."""
        place = f"{no}번째 줄  {covered(row)}"
        m = re.match(r"\"([^\"]{1,1000})\"|((?:\\\d{3}|[^\s\"]){1,1000})", row)
        path, rest = re.sub(r"\\(\d{3})", lambda x: chr(int(x[1], 8) & 127), m[1] or m[2]) if m else "", row[m.end():] if m else ""
        common, before, some = [], "", False
        at = 0
        while True:
            at += len(rest[at:at + 5000]) - len(rest[at:at + 5000].lstrip())
            if at >= len(rest) or rest[at] == "#":
                break
            m = ENTRY.match(rest, at)
            glued = m.end() < len(rest) and not rest[m.end()].isspace()
            options = [o for o in (m[2] or "").split(",") if o]
            if m[1].startswith("-") and m[2] is None:
                common = [o for o in m[1][1:].split(",") if o]
                options = common
            wrong = next((o for o in options if o not in OPTIONS and not OPTION.fullmatch(o)), None)
            if glued or wrong is not None or m.end() == at:
                said = f"  (모르는 말: {clean(wrong.strip(), 40)})" if wrong else ""
                self.tell(MIDDLE, "여기서 읽기를 멈추는 줄", place + said, "`exportfs`는 틀린 줄을 만나면 멈춥니다. 이 줄과 아래의 줄은 내보내지 않습니다. 쉼표 뒤의 빈칸이나 틀린 이름 하나로도 그렇게 됩니다. 급하게 고치다가 모두에게 여는 일이 여기서 자주 생깁니다.", "괄호 안의 빈칸을 지우고 이름을 확인한 뒤 `sudo exportfs -rav`로 결과를 봅니다.")
                return True
            at = m.end()
            if m[1].startswith("-") and m[2] is None:
                continue
            some = True
            if len(self.mounts) < 2000:
                same = next((x for x in self.mounts[-200:] if x.path == path and (x.host or "*") == (m[1] or "*")), None)
                mount = Mount(no, path, m[1], common + options, before if not m[1] else "")
                if same:
                    if same.options != mount.options:
                        self.tell(LOW, "두 번 적어서 무시되는 줄", f"{same.no}번째 줄  {shown(same)}\n{no}번째 줄  {shown(mount)}", "같은 폴더를 같은 곳에 두 번 내보내면 먼저 적은 것만 쓰고 뒤의 것은 버립니다. 나중에 좁혀 적은 줄이면 좁혀지지 않았습니다.", "앞의 줄을 고칩니다.")
                else:
                    self.mounts.append(mount)
            before = m[1] if m[2] is None else ""
        if not some and len(self.mounts) < 2000:
            self.mounts.append(Mount(no, path, "", common))
        return False

    # ---- 판단: Samba ----

    def look_whole(self):
        g = self.whole

        def told(name):
            value = g.get(name)
            return f"{value.no}번째 줄  [global] {covered(value.name)}"
        if g.get("serverminprotocol").text.lower() in OLD:
            self.tell(MIDDLE, "옛 SMB1을 받아 줌", told("serverminprotocol"), "SMB1은 암호화와 제대로 된 서명이 없습니다. 중간에서 바꾸는 것을 막지 못하고, 이름난 웜이 이 방식을 타고 퍼졌습니다. Samba는 4.11부터 꺼 두는데 이 줄이 다시 켰습니다.", "이 줄을 지우거나 `SMB3`로 올립니다. 오래된 스캐너 때문이라면 그 기계만 쓰는 공유를 따로 둡니다.", "server min protocol = SMB3")
        for name, bad in (("ntlmauth", YES | {"ntlmv1-permitted"}), ("lanmanauth", YES)):
            if g.get(name).text.lower() in bad:
                self.tell(MIDDLE, "금방 풀리는 로그인 방식을 받아 줌", told(name), "LANMAN과 NTLMv1은 오간 것을 엿듣기만 해도 비밀번호를 풀어낼 수 있을 만큼 약합니다.", "이 줄을 지웁니다. 처음 상태는 NTLMv2만 받습니다.", "ntlm auth = ntlmv2-only")
        if g.get("nullpasswords").on:
            self.tell(MIDDLE, "빈 비밀번호로 들어올 수 있음", told("nullpasswords"), "비밀번호를 정하지 않은 계정이 그대로 열립니다.", "이 줄을 지우고 `sudo pdbedit -L -w`로 비밀번호가 없는 계정을 찾습니다.")
        if g.get("serversigning").text.lower() in NO | {"disabled"}:
            self.tell(MIDDLE, "오가는 것에 서명하지 않음", told("serversigning"), "같은 네트워크에서 가운데에 끼어든 사람이 파일의 내용을 바꾸거나, 남의 로그인을 그대로 전달해 들어올 수 있습니다. SMB2부터는 서명을 완전히 끄지는 못하지만, 꼭 하라고 요구하지 않게 됩니다.", "꼭 서명하게 합니다.", "server signing = mandatory")
        if g.get("maptoguest").text.lower().replace(" ", "") in ("badpassword", "baduid"):
            self.tell(MIDDLE, "비밀번호가 틀려도 손님으로 들여보냄", told("maptoguest"), "틀린 비밀번호를 거절하지 않아서, 쓰는 사람은 들어왔는데 왜 파일이 안 보이는지 모르고, 기록에는 실패가 남지 않습니다.", "`Never`로 두거나, 손님 공유가 꼭 필요하면 `Bad User`까지만 씁니다.", "map to guest = Never")
        if g.get("usershareallowguests").on:
            self.tell(LOW, "직원이 손님 공유를 만들 수 있음", told("usershareallowguests"), "서버에 계정이 있는 사람이 `net usershare`로 비밀번호 없는 공유를 만들 수 있습니다. 이 파일에는 나타나지 않습니다. 데비안과 우분투는 처음부터 켜져 있습니다.", "`no`로 바꾸고, 이미 만든 것은 `sudo net usershare info`로 봅니다.", "usershare allow guests = no")
        if (value := g.get("usernamemapscript")).text:
            self.tell(MIDDLE, "접속할 때 서버에서 명령을 실행함", told("usernamemapscript"), "보낸 사람이 정한 이름이 이 명령에 넘어갑니다. 로그인하기 전에 실행되므로 누구나 건드릴 수 있고, 옛 Samba에서는 여기로 서버를 빼앗겼습니다(CVE-2007-2447).", "꼭 필요하지 않으면 지우고, `username map` 파일로 바꿉니다.")

    def look_share(self, share):
        def told(name):
            value = share.get(name)
            if value.whole and name in ("smbencrypt", "serversmbencrypt"):
                return f"{value.no}번째 줄  [global] {covered(value.name)}"
            return f"{value.no}번째 줄  [{clean(share.name, 60)}] {covered(value.name)}" + ("  ([global]에서 물려받음)" if value.whole else "")

        def proof(*names):
            return "\n".join(told(n) for n in names if share.get(n).no)
        if share.get("available").text.lower() in NO or share.get("printable").on:
            return
        path, all_guests = share.get("path").text, share.get("guestonly").on
        if share.guest and share.written:
            self.tell(HIGH, "비밀번호 없이 누구나 고칠 수 있음", proof("guestok", "readonly"), "같은 네트워크에 있는 누구나 파일을 바꾸고 지웁니다. 랜섬웨어는 이런 공유를 가장 먼저 찾아 잠급니다. 실행 파일이나 문서를 바꿔 놓으면 여는 사람의 컴퓨터까지 번집니다.", "쓸 사람을 그룹으로 정합니다. 받아 가기만 하는 폴더면 `read only = yes`로 둡니다.", "[photos]\npath = /srv/photos\nvalid users = @design\nread only = no")
        elif share.guest:
            writers = share.get("writelist").text
            self.tell(LOW if path and re.search(r"pub|public|share[d]?$|ftp|mirror", path, re.I) else MIDDLE, "비밀번호 없이 누구나 읽음", proof("guestok"), "같은 네트워크에 있는 누구나 모두 받아 갑니다. 손님 무선 랜이 같은 네트워크면 손님도 됩니다." + (" 고칠 수 있는 사람은 따로 정해 두었습니다." if writers else ""), "모두에게 보여도 되는 것만 둡니다. 아니면 `valid users`로 쓸 사람을 정합니다.", "valid users = @staff")
        force = share.get("forceuser").text
        if force in ("root", "0"):
            self.tell(HIGH, "쓰는 사람을 모두 root로 바꿈", proof("forceuser", "guestok"), "이 공유로 하는 일은 모두 root가 한 것이 됩니다. 파일 권한이 소용없고, 누가 바꿨는지도 남지 않습니다.", "공유 전용 계정이나 그룹을 만듭니다.", "force group = design\ncreate mask = 0660")
        if share.get("adminusers").text:
            self.tell(HIGH if share.guest else MIDDLE, "공유 안에서 root가 되는 사람을 둠", proof("adminusers"), "여기 적은 사람은 비밀번호로 로그인만 하면 이 공유의 파일을 root로 다룹니다. 보통 쓰는 계정이면, 그 사람의 컴퓨터가 감염됐을 때 피해가 커집니다.", "지우고, 고칠 권한이 필요하면 `write list`에 적습니다.", "write list = @staff")
        for name in ("createmask", "directorymask"):
            text = share.get(name).text
            if re.fullmatch(r"[0-7]{3,5}", text) and int(text, 8) & 2 and share.written:
                self.tell(LOW, "서버의 모든 계정이 고칠 수 있게 저장함", proof(name), "공유로 올린 파일을, 서버에서 도는 다른 프로그램도 고칠 수 있습니다. 처음 상태는 `0744`입니다.", "그룹까지만 엽니다.", "create mask = 0660\ndirectory mask = 0770")
        limit, whole = share.get("hostsallow"), self.whole.get("hostsallow")
        if whole.text and not limit.whole and limit.no and any(wide(h) == 2 for h in re.split(r"[ \t,]+", limit.text)):
            self.tell(MIDDLE, "공유가 전체의 주소 제한을 풀어 줌", f"{whole.no}번째 줄  [global] {covered(whole.name)}\n{proof('hostsallow')}", "공유에 적은 것이 전체에 적은 것을 덮습니다. 합쳐지지 않습니다.", "공유의 줄을 지웁니다.")
        for name in ("preexec", "rootpreexec", "postexec", "rootpostexec"):
            if (value := share.get(name)).text:
                self.tell(MIDDLE if name.startswith("root") or re.search(r"%[uUmMaIL]", value.text) else LOW, "접속할 때 서버에서 명령을 실행함", proof(name), "공유를 열 때마다 서버가 이 명령을 실행합니다. `%u`나 `%m`처럼 접속한 쪽이 정하는 값이 들어가면 명령에 섞일 수 있고, `root`가 붙은 것은 관리자로 실행됩니다. 침입한 사람이 남기는 자리이기도 합니다.", "직접 넣은 것인지 확인하고, 필요 없으면 지웁니다.")
        if (value := share.get("magicscript")).text and share.written:
            self.tell(HIGH, "올린 파일을 서버가 실행함", proof("magicscript"), "이 이름으로 파일을 올리면 닫는 순간 서버가 실행합니다. 공유에 쓸 수 있으면 서버에서 명령을 실행할 수 있습니다.", "지웁니다.")
        if share.get("widelinks").on and (self.whole.get("allowinsecurewidelinks").on or self.whole.get("unixextensions", "yes").text.lower() in NO):
            self.tell(MIDDLE, "공유 밖의 파일까지 따라감", proof("widelinks"), "공유 안의 바로 가기(심볼릭 링크)가 가리키는 곳이 공유 밖이어도 열어 줍니다. 서버에 계정이 있는 사람이 `/etc`로 가는 링크를 만들어 두면 그대로 보입니다.", "지웁니다. 다른 폴더를 보여 주려면 공유를 하나 더 만듭니다.", "wide links = no")
        if path and VITAL.fullmatch(path.strip('"')) and share.name.lower() != "homes":
            self.tell(HIGH if share.guest or share.written else MIDDLE, "서버의 중요한 폴더를 통째로 내보냄", proof("path"), "비밀번호 해시, 열쇠, 다른 프로그램의 자료가 함께 들어 있습니다.", "공유할 것만 `/srv` 아래의 폴더에 따로 둡니다.")
        if share.get("smbencrypt").text.lower() in ("off", "disabled") or share.get("serversmbencrypt").text.lower() in ("off", "disabled"):
            self.tell(LOW, "암호화를 끔", proof("smbencrypt", "serversmbencrypt"), "같은 네트워크에서 엿듣는 사람이 파일의 내용을 봅니다. 요즘 윈도우와 맥은 켜도 느려지지 않습니다.", "민감한 공유는 꼭 암호화하게 합니다.", "server smb encrypt = required")
        who = "아무나(손님만)" if share.guest and all_guests else "아무나" if share.guest else covered(share.get("validusers").text) or "계정이 있는 모두"
        can = "읽고 고침" if share.written else "읽기" + (f", {covered(share.get('writelist').text)}은(는) 고침" if share.get("writelist").text else "")
        self.rows.append((f"[{clean(share.name, 60)}] {clean(path, 200)}", covered(limit.text) or "모든 주소", who, can))

    # ---- 판단: NFS ----

    def look_mount(self, mount):
        place = f"{mount.no}번째 줄  {shown(mount)}"
        open_ = wide(mount.host)
        krb = any(o.startswith("sec=krb5") for o in mount.options) or mount.host.startswith("gss/krb5")
        root = mount.has("no_root_squash", "root_squash") and not mount.has("all_squash", "no_all_squash")
        if mount.after:
            self.tell(HIGH if mount.written else MIDDLE, "빈칸 하나 때문에 모두에게 열림", f"{mount.no}번째 줄  {clean(mount.path, 200)} {clean(mount.after, 100)} {options_of(mount)}", f"주소와 괄호 사이에 빈칸이 있으면 두 가지로 읽습니다. `{clean(mount.after, 60)}`에는 처음 상태(읽기만)로 열고, 괄호 안의 것은 세상의 모든 컴퓨터에 적용합니다.", "빈칸을 지웁니다. 고친 뒤 `sudo exportfs -v`에 `<world>`가 없는지 봅니다.", f"{clean(mount.path, 200)} {clean(mount.after, 100)}{options_of(mount)}")
        elif open_ and not krb:
            self.tell(HIGH if mount.written else MIDDLE, "아무 컴퓨터나 고칠 수 있음" if mount.written else "아무 컴퓨터나 읽을 수 있음", place, "NFS는 처음 상태에서 비밀번호를 묻지 않습니다. 주소가 맞으면 들어오고, 누구인지는 그 컴퓨터가 알려 주는 번호(UID)를 그대로 믿습니다.", "쓸 컴퓨터의 주소를 하나씩 적고, 방화벽에서도 2049번 포트를 막습니다.", GOOD_NFS.split("\n")[1])
        if root:
            self.tell(HIGH if mount.written else MIDDLE, "다른 컴퓨터의 root를 그대로 믿음", place, "그 컴퓨터의 관리자가 이 서버의 파일도 root로 다룹니다. root의 것인 실행 파일(SUID)을 만들어 두면, 이 서버나 같은 폴더를 붙인 다른 서버에서 root가 될 수 있습니다.", "`no_root_squash`를 지웁니다. 붙이는 쪽에서는 `nosuid,nodev`로 붙입니다.", "192.168.0.21:/srv/photos /mnt/photos nfs nosuid,nodev,noexec 0 0")
        if any(o == "anonuid=0" for o in mount.options):
            self.tell(HIGH, "이름 없는 사람을 root로 바꿈", place, "root를 힘없는 계정으로 바꾸는 장치인데, 바꿀 계정을 0번(root)으로 적었습니다. 막으려던 것이 거꾸로 되었습니다.", "이 폴더만 쓰는 계정의 번호를 적습니다.", "anonuid=1500,anongid=1500")
        if VITAL.fullmatch(mount.path):
            self.tell(HIGH if mount.written or root else MIDDLE, "서버의 중요한 폴더를 통째로 내보냄", place, "비밀번호 해시, 열쇠, 다른 프로그램의 자료가 함께 들어 있습니다.", "공유할 것만 `/srv` 아래의 폴더에 따로 둡니다.")
        if mount.has("insecure", "secure"):
            self.tell(LOW, "root가 아닌 프로그램의 요청도 받음", place, "처음 상태는 1024보다 낮은 포트에서 온 요청만 받습니다. 끄면 그 컴퓨터의 보통 계정도 번호(UID)를 지어내 다른 사람인 척할 수 있습니다. 맥에서 붙이려고 켜는 일이 많습니다.", "맥에서 `resvport` 옵션으로 붙이고 지웁니다.")
        if "*" in mount.host[:-1] and mount.host != "*" or mount.host.startswith("*."):
            self.tell(LOW, "이름으로 컴퓨터를 허용함", place, "주소에 이름을 붙이는 것은 그 주소의 주인이 정하는 DNS입니다. DNS를 바꿀 수 있는 사람은 이름을 맞출 수 있습니다.", "주소로 적습니다.")
        who = "계정 확인(Kerberos)" if krb else "그 컴퓨터가 말하는 번호" + (", root 포함" if root else "")
        self.rows.append((clean(mount.path, 200), "모든 주소" if open_ == 2 else clean(mount.host, 200), who, "읽고 고침" if mount.written else "읽기"))


def options_of(mount):
    return f"({clean(','.join(mount.options), 300)})" if mount.options else ""


def shown(mount):
    return f"{clean(mount.path, 200)} {clean(mount.host, 200)}{options_of(mount)}"


def look_share(text):
    look = Look()
    look.read(text[:MAX_TEXT].replace("\0", "").replace("\r", ""))
    if not (look.shares or look.whole.values or look.nfs):
        raise ValueError("공유 설정을 찾지 못했습니다. `smb.conf`나 `/etc/exports`의 내용을 그대로 넣어 주세요.")
    look.look_whole()
    for share in look.shares.values():
        look.look_share(share)
    for mount in look.mounts:
        look.look_mount(mount)
    if look.smb:
        look.notes.append("공유 설정이 허용해도 폴더의 권한이 막으면 열리지 않고, 거꾸로 설정이 막으면 권한이 열려 있어도 열리지 않습니다. `ls -ld 폴더`도 함께 보세요.")
    if any(not any(o.startswith("sec=krb5") for o in m.options) for m in look.mounts):
        look.notes.append("NFS의 처음 방식(`sec=sys`)은 사람을 확인하지 않습니다. 허용한 컴퓨터에서 관리자인 사람은 누구든 될 수 있습니다. 직원의 노트북에 열어 줄 것이면 `sec=krb5p`나 Samba를 쓰세요.")
    return Looked(look.rows[:300], sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), look.notes)


def is_share(text):
    """smb.conf나 exports인가."""
    rows = [r for _no, r in lines_of(text[:60_000]) if r and r[0] not in "#;" and not HEAD.fullmatch(r)][:300]
    exports = [r for r in rows if re.match(r"\"?/", r)]
    if exports and len(exports) == len(rows):
        inside = [o for r in exports for m in re.finditer(r"\(([^()\n]{1,300})\)", r) for o in m[1].replace(" ", "").split(",")]
        return bool(inside) and sum(o in OPTIONS or bool(OPTION.fullmatch(o)) for o in inside) * 10 >= len(inside) * 6 and any(o in OPTIONS - {"none", "mp", "tls"} for o in inside)
    if not any(re.fullmatch(r"\[[^\]]{1,100}\]", r) for r in rows):
        return False
    names = [plain(r.partition("=")[0])[0] for r in rows if "=" in r and r[0] != "["]
    sure = set(names) & {"workgroup", "guestok", "readonly", "browseable", "createmask", "directorymask", "validusers", "maptoguest", "passdbbackend", "writelist", "hostsallow", "forceuser", "serverminprotocol", "netbiosname", "guestonly", "usershareallowguests"}
    return len(sure) >= 2 and sum(n in NAMES or n in REAL for n in names) * 10 >= len(names) * 4 or bool(sure) and "path" in names and len(names) <= 6


def sample_share():
    return """\
==> /etc/samba/smb.conf <==
[global]
   workgroup = OFFICE
   server min protocol = NT1
   map to guest = Bad User
   hosts allow = 192.168.0.
   usershare allow guests = no

[photos]
   path = /srv/photos
   read only = yes
   guest ok = yes
   writable = yes

[pay]
   path = /srv/pay
   vaild users = @finance
   read only = no
   hosts allow = ALL

==> /etc/exports <==
/srv/photos 192.168.0.21(rw,sync) 192.168.0.22 (rw,sync)
/srv/backup 192.168.0.30(rw,no_root_squash)
"""


def register(app):
    @app.route("/tools/share", methods=["GET", "POST"])
    def share_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_share(sample_share() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("share_tool.html", looked=looked, error=error, command=COMMAND, good_smb=GOOD_SMB, good_nfs=GOOD_NFS)
