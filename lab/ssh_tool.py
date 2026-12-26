"""SSH 열쇠 살펴보기: 서버에 등록된 열쇠(authorized_keys), 접속 설정(~/.ssh/config), 아는 서버 목록(known_hosts)에서 위험한 것을 찾는다.

공개 열쇠의 지문은 직접 계산한다. 서버에 접속하지 않고, 붙여 넣은 것은 저장하지 않는다. 비밀 열쇠가 섞여 있으면 보여 주지 않고 바꾸라고 알린다.
"""

import base64
import binascii
import hashlib
import re
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from flask import render_template, request

from lab.command_tool import look_command
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.run_log import say
from lab.sent import sent_text

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_ROWS = 2_000_000, 20_000
COMMAND = "sudo sh -c 'tail -n +1 /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys' > keys.txt"
KIND = r"(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com|(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d{3}|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256))-cert-v01@openssh\.com)"
KEY = re.compile(rf"(?:^|(?<=\s))({KIND})[ \t]{{1,8}}([A-Za-z0-9+/]{{20,20000}}={{0,3}})(?:[ \t]{{1,40}}(\S.{{0,300}}))?\s*\Z")
HEADING = re.compile(r"==> (.{1,300}) <==")
LISTED = re.compile(r"(\d{2,5}) ((?:SHA256|MD5):[\w+/:=]{20,60})(?: (.{0,300}?))? \(([A-Z0-9-]{2,20})\)")
OPTION = re.compile(r"\s*([A-Za-z][\w-]{1,40})(?:=\"((?:[^\"\\]|\\.){0,5000})\")?\s*(?:,|\Z)")
LOGIN = re.compile(r"(\S{3} [ \d]\d [\d:]{8}|\d{4}-\d\d-\d\dT[\d:]{8})\S{0,12} \S{1,100} sshd(?:-session)?(?:\[\d{1,10}\])?: Accepted publickey for (\S{1,64}) from (\S{1,45}) port \d{1,5} ssh2: \S{1,40} (SHA256:[\w+/=]{43,44})")
SECRET = re.compile(r"-----BEGIN ([A-Z0-9 ]{0,20})PRIVATE KEY-----(.{0,20000}?)(?:-----END [A-Z0-9 ]{0,20}PRIVATE KEY-----|\Z)", re.S)
ROBOT = re.compile(r"\b(?:ci|cd|build|builder|deploy|deployer|jenkins|github|gitlab|gitea|actions|runner|backup|bot|ansible|cron|rsync|monitor|nagios|automation|robot|terraform|argocd|백업|배포)\b", re.I)
NOBODY = re.compile(r"(?:root|user|ubuntu|admin|ec2-user|debian|vagrant|pi)@(?:localhost|debian|ubuntu|ip-[\d-]{7,15}|raspberrypi|vps\w{0,20}|server|vagrant\S{0,20}|\w{12})(?:\.\S{0,60})?|(?:my|new|ssh|temp|test)?-?key\d{0,3}|test|none|no comment", re.I)
ATTACK = re.compile(r"@(?:kali|parrot|blackarch|pentoo|commando)\b", re.I)
SHELL_IN = re.compile(r"(?:^|[\s;&|])(?:/\S{0,40}/)?(?:ba|z|da|k)?sh(?:\s{1,3}-[il]{1,2})?\s{0,3}(?:[;&|]|\Z)|\bSSH_ORIGINAL_COMMAND\b")
OLD = re.compile(r"\b(?:3des-cbc|arcfour\w{0,4}|blowfish-cbc|cast128-cbc|aes\d{3}-cbc|hmac-md5\S{0,20}|diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss)\b", re.I)
WEAK_WHY = "열쇠가 짧으면 서버에 적힌 공개 열쇠만 보고 비밀 열쇠를 계산해 낼 위험이 커집니다. "


@dataclass
class Key:
    no: int
    kind: str
    bits: int
    mark: str  # SHA256:...
    name: str  # 뒤에 적은 말
    place: str = ""
    options: dict = field(default_factory=dict)
    broken: bool = False
    hosts: str = ""


@dataclass
class Finding:
    severity: str
    title: str
    proof: list
    why: str
    fix: str
    good: str = ""


@dataclass
class Looked:
    findings: list
    keys: list  # (열쇠, 쓴 횟수, 마지막, 어디서)
    hosts: list
    notes: list


def strings(blob):
    out, at = [], 0
    while at + 4 <= len(blob) and len(out) < 20:
        size, = struct.unpack(">I", blob[at:at + 4])
        if at + 4 + size > len(blob):
            raise ValueError
        out.append(blob[at + 4:at + 4 + size])
        at += 4 + size
    return out


def read_key(kind, text):
    """(길이, 지문, 온전한지). 모양은 RFC 4253 6.6과 RFC 5656을 따른다."""
    try:
        blob = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        return 0, "", False
    mark = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    try:
        parts = strings(blob) if "-cert-" not in kind else strings(blob[:4 + len(kind)])
        if parts[0].decode("ascii", "replace") != kind:
            return 0, mark, False
        if "-cert-" in kind:
            return 0, mark, True
        if kind == "ssh-rsa":
            return int.from_bytes(parts[2], "big").bit_length(), mark, True
        if kind == "ssh-dss":
            return int.from_bytes(parts[1], "big").bit_length(), mark, True
    except (ValueError, IndexError):
        return 0, mark, False
    return int(m[0]) if (m := re.search(r"256|384|521", kind)) else 256, mark, True


def options_of(text):
    """열쇠 앞에 적은 조건. 따옴표 안의 쉼표와 빈칸은 나누지 않는다."""
    found, at = {}, 0
    text = text.strip()
    while at < len(text) and len(found) < 40:
        m = OPTION.match(text, at)
        if not m or m.end() == at:
            return None
        found[m[1].lower()] = (m[2] or "").replace('\\"', '"')
        at = m.end()
    return found


def name_of(kind):
    kind = kind.removesuffix("@openssh.com")
    base = {"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "ED25519"}.get(kind.removeprefix("sk-").removesuffix("-cert-v01"), "ECDSA" if "ecdsa" in kind else kind)
    return base + ("(보안 열쇠)" if kind.startswith("sk-") else "") + (" 인증서" if "-cert-" in kind else "")


def told(k):
    return f"{k.no}번째 줄  {clean(k.place, 80) + '  ' if k.place else ''}{name_of(k.kind)}{f' {k.bits}' if k.bits else ''}  {k.mark or '지문을 계산할 수 없음'}  {clean(k.name or k.hosts, 100) or '(이름 없음)'}"


class Look:
    def __init__(self):
        self.found, self.keys, self.hosts, self.config, self.notes = {}, [], [], [], []

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.setdefault((severity, title), Finding(severity, title, [], why, fix, good))
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    def read(self, text):
        place = ""
        for no, row in enumerate(text.split("\n")[:MAX_ROWS], 1):
            row = row.rstrip("\r")[:30_000]
            if m := HEADING.fullmatch(row.strip()):
                place = m[1]
            elif not row.strip() or row.lstrip().startswith("#"):
                continue
            elif m := KEY.search(row):
                bits, mark, whole = read_key(m[1], m[2])
                key = Key(no, m[1], bits, mark, (m[3] or "").strip(), place, broken=not whole)
                before = row[:m.start()].strip()
                options = options_of(before) if before else {}
                if before and (options is None or "known_hosts" in place or not self.is_option(options)):
                    key.hosts = before
                    self.hosts.append(key)
                else:
                    key.options = options
                    self.keys.append(key)
            elif m := LISTED.fullmatch(row.strip()):
                kind = {"RSA": "ssh-rsa", "DSA": "ssh-dss", "ED25519": "ssh-ed25519"}.get(m[4], m[4].lower())
                self.keys.append(Key(no, kind, int(m[1]), m[2], "" if m[3] in (None, "no comment") else m[3], place, options=None))
            elif m := re.fullmatch(r"\s*([A-Za-z]{2,40})(?:\s{0,5}=\s{0,5}|\s{1,20})(\S.{0,3000}?)\s*", row):
                self.config.append((no, m[1], m[2], place))

    @staticmethod
    def is_option(options):
        return any(name in options for name in ("command", "from", "restrict", "environment", "permitopen", "permitlisten", "principals", "tunnel", "cert-authority", "expiry-time", "verify-required", "no-touch-required", "pty", "agent-forwarding", "port-forwarding", "user-rc", "x11-forwarding")) or any(name.startswith("no-") for name in options)

    # ---- 등록된 열쇠 ----

    def look_keys(self, today):
        homes = defaultdict(list)
        for k in self.keys + self.hosts:
            self.look_strength(k)
        for k in self.keys:
            homes[k.mark].append(k)
            if k.options is None:
                continue
            self.look_name(k)
            self.look_options(k, today)
        for mark, same in homes.items():
            if not mark or len(same) < 2:
                continue
            places = {k.place for k in same}
            for k in same:
                if len(places) > 1:
                    self.tell(MIDDLE if any(k.place.startswith("/root/") for k in same) else LOW, "한 열쇠로 여러 계정에 들어옴", told(k), "이 열쇠 하나를 잃으면 적힌 계정이 모두 열립니다. 한 곳에서만 지우면 나머지로 계속 들어옵니다.", "사람마다 계정 하나만 열고 관리자 일은 `sudo`로 합니다. 열쇠를 지울 때는 모든 계정에서 함께 지웁니다.")
                elif k.options is not None:
                    self.tell(LOW, "같은 열쇠가 한 파일에 두 번 있음", told(k), "한 줄을 지워도 다른 줄로 계속 들어옵니다. 앞에 붙인 조건도 먼저 맞는 줄의 것만 쓰입니다.", "한 줄만 남깁니다.")

    def look_strength(self, k):
        if k.broken:
            self.tell(LOW, "망가진 열쇠", told(k), "복사하면서 글자가 빠졌거나 줄이 나뉘었습니다. 이 줄로는 아무도 들어올 수 없습니다.", "주인에게 다시 받아 넣거나 줄을 지웁니다.")
        elif k.kind == "ssh-dss":
            self.tell(MIDDLE, "더는 쓰지 않는 DSA 열쇠", told(k), "DSA는 1024비트로 묶여 있어 약합니다. OpenSSH는 2015년부터 기본으로 받지 않고, 10.0판에서는 아예 없앴습니다.", "`ssh-keygen -t ed25519`로 새로 만들고 이 줄을 지웁니다.")
        elif k.kind == "ssh-rsa" and k.bits < 2048:
            self.tell(HIGH if k.bits <= 1024 else MIDDLE, "너무 짧은 RSA 열쇠", told(k), WEAK_WHY + "RSA는 적어도 2048비트, 새로 만든다면 3072비트가 넘어야 합니다.", "`ssh-keygen -t ed25519`로 새로 만들고 이 줄을 지웁니다.")

    def look_name(self, k):
        if ATTACK.search(k.name):
            self.tell(HIGH, "공격용 리눅스에서 만든 열쇠", told(k), "열쇠를 만들면 그 컴퓨터의 이름이 뒤에 붙습니다. 침투 시험에 쓰는 운영 체제의 기본 이름입니다. 보안을 공부하는 직원의 것일 수도 있습니다.", "누구의 것인지 확인합니다. 아무도 모르면 들어온 사람이 심은 것으로 보고, 그 줄이 생긴 때의 기록부터 찾습니다.")
        elif not k.name or NOBODY.fullmatch(k.name):
            self.tell(LOW, "누구 것인지 알 수 없는 열쇠", told(k), "뒤에 적는 말은 아무 뜻이 없는 메모라서 로그인에는 쓰이지 않습니다. 하지만 이것이 없으면 직원이 나갈 때 어느 줄을 지울지 모릅니다.", "지문을 직원들의 `ssh-keygen -lf ~/.ssh/id_ed25519.pub`과 맞춰 주인을 찾고, 줄 끝에 이름과 날짜를 적습니다. 끝내 모르면 지웁니다.")

    def look_options(self, k, today):
        o = k.options
        command = o.get("command", "")
        tied = "restrict" in o or command
        if command:
            looked = look_command(command)
            bad = [i for i in looked.issues if i.severity == HIGH] if looked else []
            if bad:
                self.tell(HIGH, "들어올 때마다 수상한 명령을 실행함", f"{told(k)}\n  command: {say(command, 200)}", f"{bad[0].title}. 이 열쇠로 접속할 때마다 실행됩니다. " + bad[0].why, "언제 누가 적었는지 찾습니다. 모르는 줄이면 사본을 남기고 지운 뒤, 다른 계정에도 있는지 봅니다.")
            elif SHELL_IN.search(command):
                self.tell(MIDDLE, "명령을 묶었지만 풀려날 수 있음", f"{told(k)}\n  command: {say(command, 200)}", "정해 둔 명령이 셸을 열거나, 보낸 사람이 적은 명령(`SSH_ORIGINAL_COMMAND`)을 다룹니다. 그 값을 확인하지 않고 실행하면 묶은 것이 소용없습니다.", "명령을 하나로 정해 적거나, 받은 값이 허락한 것과 똑같은지 비교하는 스크립트를 둡니다.")
            if "restrict" not in o and "no-port-forwarding" not in o:
                self.tell(LOW, "명령은 묶었지만 통로는 열려 있음", told(k), "`command=`는 실행할 명령만 정합니다. 이 열쇠로 `ssh -N -L`을 쓰면 서버를 거쳐 안쪽의 데이터베이스에 붙을 수 있습니다.", "맨 앞에 `restrict`를 붙입니다. 통로, 화면, 에이전트를 모두 끄고 필요한 것만 켭니다.", 'restrict,command="/usr/local/bin/backup" ssh-ed25519 AAAA… backup@office')
        if "environment" in o and re.match(r"LD_|PATH=|BASH_ENV|PYTHON|PERL", o["environment"], re.I):
            self.tell(HIGH, "들어올 때 끼워 넣는 환경 변수", told(k), "이 값으로 다른 프로그램을 먼저 불러오게 할 수 있습니다. `PermitUserEnvironment`를 켜 두었을 때만 듣습니다.", "지웁니다.")
        if "cert-authority" in o and "principals" not in o:
            self.tell(MIDDLE, "이 열쇠가 서명한 열쇠를 모두 받음", told(k), "사람 하나의 열쇠가 아니라 인증서를 만드는 열쇠입니다. 이것을 가진 사람은 새 열쇠를 얼마든지 만들어 들어옵니다. 회사에서 일부러 쓰는 방법이기도 합니다.", "일부러 넣은 것인지 확인하고, `principals=\"이름\"`으로 받을 사람을 정합니다.")
        if (m := re.fullmatch(r"(\d{4})(\d\d)(\d\d)(?:\d{4,6}Z?)?", o.get("expiry-time", ""))) and f"{m[1]}-{m[2]}-{m[3]}" < f"{today:%Y-%m-%d}":
            self.tell(LOW, "기한이 지난 열쇠", told(k), "이제 들어올 수 없는 줄입니다. 남겨 두면 목록을 확인할 때 헷갈립니다.", "지웁니다.")
        if ROBOT.search(k.name.replace("_", " ")) and not tied and "from" not in o:
            self.tell(MIDDLE, "자동으로 쓰는 열쇠에 아무 조건이 없음", told(k), "빌드나 백업에 쓰는 열쇠는 비밀번호 없이 파일로 놓여 있어 사람의 것보다 새어 나가기 쉽습니다. 지금은 이 열쇠로 무엇이든 할 수 있습니다.", "한 가지 일만 되게 묶고, 쓰는 컴퓨터의 주소를 정합니다.", 'restrict,from="192.0.2.10",command="/usr/local/bin/deploy" ssh-ed25519 AAAA… ci@build')
        elif k.place.startswith("/root/") and not tied and "from" not in o:
            self.tell(LOW, "root로 바로 들어오는 열쇠", told(k), "이 열쇠를 잃으면 서버 전체를 잃습니다. 여럿이 root로 들어오면 누가 무엇을 했는지도 남지 않습니다.", "사람마다 계정을 만들고 `sudo`를 씁니다. 꼭 필요하면 `from=`으로 주소를 정합니다.")

    # ---- 아는 서버 ----

    def look_hosts(self):
        kinds, plain = defaultdict(list), 0
        for k in self.hosts:
            names = k.hosts.split()[-1]
            plain += not names.startswith("|1|")
            if k.hosts.startswith("@"):
                continue
            for name in names.split(",")[:50]:
                same = kinds[name, k.kind]
                if any(one.mark == k.mark for one in same) or len(same) > 5:
                    continue
                same.append(k)
                for one in same if len(same) > 1 else []:
                    self.tell(MIDDLE, "한 서버에 같은 종류의 지문이 둘", told(one), "서버를 다시 설치했거나, 중간에서 다른 서버가 끼어들었을 때 새 지문을 더하면 이렇게 됩니다. 어느 쪽이 나와도 경고 없이 접속합니다.", "서버에서 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`으로 진짜 지문을 보고, 다른 줄은 지웁니다.")
        if plain >= 3:
            self.notes.append(f"서버의 이름이 그대로 적힌 줄이 {plain}개 있습니다. 이 컴퓨터를 빼앗은 사람에게는 다음에 갈 곳의 목록입니다. 설정에 `HashKnownHosts yes`를 적고 `ssh-keygen -H`로 가릴 수 있습니다.")

    # ---- 접속 설정 ----

    def look_config(self):
        host, used, wide_at = "*", {}, 0
        permit = any(name.lower() == "permitlocalcommand" and value.lower() == "yes" for _, name, value, _ in self.config)
        for no, name, value, _ in self.config:
            name, value = name.lower(), value.strip().strip('"')
            row = f"{no}번째 줄  Host {clean(host, 60)}  {name} {say(value, 160)}"
            if name in ("host", "match"):
                host = value
                if name == "match" and (m := re.search(r"\bexec\s{1,5}(.{1,500})", value, re.I)):
                    self.run(f"{no}번째 줄  match {say(value, 160)}", m[1])
                wide_at = no if value == "*" else 0
                continue
            wide = host == "*" or host.lower() == "all"
            if name not in ("identityfile", "sendenv", "localforward", "remoteforward", "dynamicforward", "certificatefile", "setenv", "include"):
                if name in used and wide is False and used[name][1] != value.lower():
                    self.tell(LOW, "뒤에 적은 설정은 쓰이지 않음", row, f"ssh는 같은 설정이 여러 번 맞으면 먼저 나온 것({used[name][0]}번째 줄의 `{clean(used[name][1], 40)}`)을 씁니다. 서버 설정이 아니라 접속 설정에서도 그렇습니다.", "`Host *`는 파일의 맨 뒤로 옮깁니다. 진짜 쓰이는 값은 `ssh -G 서버이름`으로 봅니다.")
                elif wide:
                    used.setdefault(name, (no, value.lower()))
            low = value.lower()
            if name == "stricthostkeychecking" and low in ("no", "off"):
                self.tell(MIDDLE if wide else LOW, "모든 서버를 확인 없이 믿음" if wide else "처음 보는 서버를 확인 없이 믿음", row, "중간에 끼어든 가짜 서버에도 그대로 접속합니다. 비밀번호로 들어가면 비밀번호까지 넘어갑니다.", "이 줄을 지웁니다. 자동으로 돌리는 곳에서는 `accept-new`를 쓰거나 지문을 미리 적어 둡니다. `accept-new`는 처음 한 번만 믿고, 바뀌면 멈춥니다.", "StrictHostKeyChecking accept-new")
            elif name == "userknownhostsfile" and re.search(r"/dev/null|\bnone\b|\bnul\b", low):
                self.tell(MIDDLE, "서버의 지문을 기억하지 않음", row, "지문이 바뀌어도 알 수 없습니다. 접속할 때마다 처음 보는 서버가 됩니다.", "이 줄을 지웁니다.")
            elif name == "forwardagent" and low not in ("no", "false"):
                self.tell(MIDDLE if wide else LOW, "내 열쇠를 접속한 서버에서도 쓰게 함", row, "접속해 있는 동안 그 서버의 관리자나 침입자가 내 열쇠로 다른 서버에 들어갈 수 있습니다. 열쇠를 복사하지 않아도 됩니다.", "끄고, 거쳐 가야 하면 `ProxyJump`를 씁니다. 가운데 서버에 열쇠를 맡기지 않습니다.", "Host inner\n    ProxyJump gate")
            elif name == "forwardx11trusted" and low == "yes" and wide:
                self.tell(LOW, "모든 서버에 내 화면을 맡김", row, "접속한 서버가 내 화면을 찍고 글쇠를 읽을 수 있습니다.", "필요한 서버에만 켭니다.")
            elif name in ("proxycommand", "knownhostscommand") or name == "localcommand" and permit:
                self.run(row, value)
            elif name in ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes") and not value.startswith("-") and OLD.search(value):
                self.tell(LOW, "오래된 암호 방식을 켬", row, "옛 장비에 접속하려고 켜는 방식입니다. `Host *`에 적으면 모든 접속이 약해질 수 있습니다.", "그 장비의 `Host` 아래에만 적습니다.")
            elif name == "identityfile" and re.match(r"(?:/tmp/|/var/tmp/|/mnt/|/media/|/srv/|[D-Z]:\\)", value):
                self.tell(LOW, "열쇠를 여럿이 쓰는 곳에 둠", row, "다른 사람도 볼 수 있는 폴더나 떼어 갈 수 있는 디스크로 보입니다.", "`~/.ssh`에 두고 본인만 읽게 합니다. 열쇠에는 암호를 겁니다.")
        self.notes += ["`Include`로 읽는 다른 파일이 있습니다. 그 파일도 따로 넣어 보세요."] if any(name.lower() == "include" for _, name, _, _ in self.config) else []

    def run(self, row, command):
        looked = look_command(command)
        bad = [i for i in looked.issues if i.severity == HIGH] if looked else []
        if bad or re.search(r"/dev/shm/|/tmp/|\bcurl\b|\bwget\b|\bbase64\b", command):
            self.tell(HIGH, "접속할 때마다 수상한 명령을 실행함", row, (f"{bad[0].title}. " if bad else "") + "이 설정에 맞는 서버에 접속할 때마다 내 컴퓨터에서 실행됩니다. 접속은 멀쩡히 되기 때문에 알아채기 어렵습니다.", "직접 적은 것이 아니면 사본을 남기고 지웁니다. 이 파일을 고칠 수 있었던 프로그램이 무엇인지 찾습니다.")


def look_secrets(look, text):
    for m in SECRET.finditer(text):
        body = re.sub(r"[^A-Za-z0-9+/=]", "", m[2])
        locked = "ENCRYPTED" in m[1] or "ENCRYPTED" in m[2][:200]
        if m[1].startswith("OPENSSH"):
            try:
                locked = not base64.b64decode(body[:80]).startswith(b"openssh-key-v1\0\0\0\0\x04none")
            except (binascii.Error, ValueError):
                locked = False
        look.tell(MIDDLE if locked else HIGH, "비밀 열쇠가 들어 있음", f"{text.count(chr(10), 0, m.start()) + 1}번째 줄부터 ****", "이 열쇠를 가진 사람은 등록된 모든 서버에 들어갑니다. " + ("암호가 걸려 있지만, 파일을 가진 사람은 마음껏 맞혀 볼 수 있습니다." if locked else "암호도 걸려 있지 않아 그대로 쓸 수 있습니다."),
                  "여기에 붙여 넣은 것까지 포함해 다른 곳에 보인 열쇠는 새것으로 바꿉니다. 서버의 `authorized_keys`에서 옛 줄을 지워야 끝납니다.")
    return SECRET.sub(lambda m: "\n" * m[0].count("\n"), text)


def look_ssh(text, log="", today=None):
    if not text.strip():
        raise ValueError("`authorized_keys`나 SSH 설정을 붙여 넣어 주세요.")
    look, today = Look(), today or datetime.now()
    text = look_secrets(look, text[:MAX_TEXT].replace("\0", ""))
    look.read(text)
    known = [c for c in look.config if c[1].lower() in DIRECTIVES]
    if not look.keys and not look.hosts and not known and not look.found:
        raise ValueError("SSH 열쇠나 설정을 찾지 못했습니다. 파일의 내용을 그대로 넣어 주세요.")
    if len(known) < len(look.config) * 0.5:
        look.config = known
    look.look_keys(today)
    look.look_hosts()
    look.look_config()
    seen, marks = defaultdict(list), {k.mark for k in look.keys}
    for m in LOGIN.finditer(log[:MAX_TEXT * 5]):
        seen[m[4].rstrip("=")].append((m[1], m[2], m[3]))
    keys = []
    for k in look.keys:
        used = seen.get(k.mark, [])
        places = list(dict.fromkeys(ip for _, _, ip in used))
        keys.append((k, name_of(k.kind), len(used), used[-1][0] if used else "", ", ".join(places[:4]) + (f" 외 {len(places) - 4}곳" if len(places) > 4 else "")))
    if look.keys:
        for mark, used in list(seen.items())[:30]:
            if mark not in marks:
                look.tell(HIGH, "목록에 없는 열쇠로 들어옴", f"{used[-1][0]}  계정 {clean(used[-1][1], 40)}  주소 {used[-1][2]}  {mark}", "로그인 기록에는 있는데 넣은 목록에는 없습니다. 들어온 뒤에 줄을 지웠거나, 다른 계정이나 다른 파일(`AuthorizedKeysFile`, `AuthorizedKeysCommand`)에 있는 열쇠입니다.", "모든 계정의 목록을 넣었는지 먼저 확인합니다. 그래도 없으면 침입으로 보고 그 시각의 기록을 찾습니다.")
        if seen and (idle := [k for k, _, n, _, _ in keys if not n]):
            look.notes.append(f"열쇠 {len(idle)}개는 넣은 기록 안에서 한 번도 쓰이지 않았습니다. 기록이 며칠 치인지 보고, 오래 쓰지 않은 것은 주인에게 물어 지우세요.")
        look.notes.append("열쇠가 맞는 사람의 것인지는 이 글만으로는 알 수 없습니다. 지문을 주인의 것과 맞춰 보세요." + ("" if seen else " 로그인 기록을 함께 넣으면 어느 열쇠를 언제 어디서 썼는지 이어 줍니다."))
    hosts = [(k, name_of(k.kind), "가려진 이름" if k.hosts.split()[-1].startswith("|1|") else clean(k.hosts, 100)) for k in look.hosts]
    return Looked(sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), keys[:300], hosts[:300], look.notes)


DIRECTIVES = set("host match hostname user port identityfile identitiesonly identityagent proxyjump proxycommand forwardagent forwardx11 forwardx11trusted stricthostkeychecking userknownhostsfile globalknownhostsfile localforward remoteforward dynamicforward serveraliveinterval serveralivecountmax controlmaster controlpath controlpersist addkeystoagent "
                 "usekeychain preferredauthentications pubkeyauthentication passwordauthentication ciphers macs kexalgorithms hostkeyalgorithms pubkeyacceptedalgorithms pubkeyacceptedkeytypes localcommand permitlocalcommand knownhostscommand sendenv setenv loglevel compression connecttimeout batchmode hashknownhosts visualhostkey requesttty remotecommand "
                 "certificatefile checkhostip canonicalizehostname addressfamily include tcpkeepalive updatehostkeys gssapiauthentication exitonforwardfailure hostkeyalias escapechar".split())


def is_ssh(text):
    rows = [r.strip() for r in text[:200_000].split("\n") if r.strip() and not r.lstrip().startswith("#") and not HEADING.fullmatch(r.strip())][:200]
    if not rows:
        return False
    if sum(bool(KEY.search(r) or LISTED.fullmatch(r)) for r in rows) * 2 > len(rows):
        return True
    words = [re.split(r"[\s=]", r, maxsplit=1)[0].lower() for r in rows]
    return any(re.match(r"Host\s{1,5}\S|Match\s(?=.{0,200}\b(?:exec|originalhost|localuser|canonical|final)\b)", r) for r in rows) and len(rows) >= 2 and sum(w in DIRECTIVES for w in words) >= len(rows) * 0.9


def made_key(seed):
    """연습용 공개 열쇠. 맞는 비밀 열쇠는 아무도 모른다."""
    def packed(b):
        return struct.pack(">I", len(b)) + b
    return "ssh-ed25519 " + base64.b64encode(packed(b"ssh-ed25519") + packed(hashlib.sha256(f"lab {seed}".encode()).digest())).decode()


def mark_of(key):
    return read_key(*key.split()[:2])[1]


def sample_keys():
    return f"""\
==> /root/.ssh/authorized_keys <==
{made_key('jiho')} jiho@laptop

==> /home/deploy/.ssh/authorized_keys <==
{made_key('ci')} ci@build
{made_key('jiho')} jiho@laptop
{made_key('kali')} root@kali

==> /home/backup/.ssh/authorized_keys <==
command="/usr/local/bin/backup" {made_key('backup')} backup@office
{made_key('nobody')}
"""


SAMPLE_CONFIG = """\
Host *
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    ForwardAgent yes

Host shop
    HostName shop.example
    User deploy
    ForwardAgent no
"""


def register(app):
    @app.route("/tools/ssh", methods=["GET", "POST"])
    def ssh_tool():
        looked = error = None
        if request.method == "POST":
            sample = request.form.get("sample")
            text, log = {"keys": sample_keys(), "config": SAMPLE_CONFIG}.get(sample) or sent_text(), request.form.get("log", "")
            if sample == "keys":
                log = "".join(f"Dec {day} {clock} web1 sshd[812]: Accepted publickey for {who} from {ip} port 50112 ssh2: ED25519 {mark_of(made_key(seed))}\n" for day, clock, who, ip, seed in (
                    (21, "09:02:11", "deploy", "192.0.2.10", "ci"), (22, "10:14:40", "deploy", "192.0.2.31", "jiho"), (24, "03:41:09", "deploy", "203.0.113.77", "kali"), (24, "03:55:20", "backup", "203.0.113.77", "gone")))
            try:
                looked = look_ssh(text, log)
            except ValueError as exc:
                error = str(exc)
        return render_template("ssh_tool.html", looked=looked, error=error, command=COMMAND)
