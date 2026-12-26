"""메일 서버 설정 살펴보기: Postfix의 main.cf와 master.cf, Dovecot의 설정에서 남의 메일을 대신 보내 주거나 비밀번호가 새는 곳을 찾는다.

바깥 사람의 요청을 어느 규칙이 막는지는, 네트워크를 끊은 곳에서 켠 Postfix 3.8에 받는 사람까지만 말해 보고 견주었다.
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
MAX_TEXT, MAX_LINES, MAX_DOORS = 400_000, 12_000, 40
COMMAND = "postconf -n; echo; postconf -M; echo; sudo doveconf -n"
HEAD = re.compile(r"(?:==> (/\S{1,300}) <==|# \d{1,2}\.[\w.]{1,20} \(\w{1,40}\): (/\S{1,300}))")
SETTING = re.compile(r"([A-Za-z][\w-]{0,80})[ \t]{0,40}=[ \t]{0,40}")
SERVICE = re.compile(r"([\w.:\[\]-]{1,80})[ \t]{1,40}(inet|unix|fifo|pass|unix-dgram)[ \t]{1,40}[yn-][ \t]{1,40}[yn-][ \t]{1,40}[yn-][ \t]{1,40}[\d?-]{1,9}[ \t]{1,40}\d{0,5}-?[ \t]{1,40}(\S{1,200})")
OVERRIDE = re.compile(r"-o[ \t]{1,40}(?:\{[ \t]{0,9}(\w{1,80})[ \t]{0,9}=([^{}]{0,2000})\}|(\w{1,80})=(\S{0,2000}))")
VARIABLE = re.compile(r"\$(?:\{(\w{1,80})\}|\((\w{1,80})\)|(\w{1,80}))")
ON = {"yes", "true", "on", "1"}
LISTS = ["smtpd_client_restrictions", "smtpd_helo_restrictions", "smtpd_sender_restrictions", "smtpd_relay_restrictions", "smtpd_recipient_restrictions"]
STOPS = {"reject", "defer", "reject_unauth_destination", "defer_unauth_destination"}
WORKING = STOPS | {"defer_if_permit"}
FORGED = {"check_sender_access": "보내는 사람의 주소", "check_helo_access": "인사할 때 말하는 이름"}
OWNER = {"reject_sender_login_mismatch", "reject_authenticated_sender_login_mismatch", "reject_known_sender_login_mismatch"}
KNOWN = {*LISTS, "mynetworks", "mynetworks_style", "relay_domains", "relayhost", "mydestination", "myhostname", "mydomain", "myorigin", "inet_interfaces", "inet_protocols", "compatibility_level", "smtpd_sasl_auth_enable", "smtpd_tls_auth_only", "smtpd_tls_security_level", "smtp_tls_security_level", "smtpd_use_tls",
         "smtp_use_tls", "smtpd_enforce_tls", "smtpd_tls_protocols", "smtpd_tls_mandatory_protocols", "smtpd_tls_mandatory_ciphers", "smtpd_sender_login_maps", "smtpd_sasl_security_options", "smtpd_sasl_type", "smtpd_sasl_path", "smtpd_authorized_xclient_hosts", "smtpd_banner", "local_recipient_maps",
         "smtp_sasl_password_maps", "smtpd_tls_wrappermode", "alias_maps", "virtual_mailbox_domains", "smtpd_tls_cert_file", "smtpd_tls_key_file"}
GUARD = {*LISTS, "mynetworks", "smtpd_tls_auth_only", "smtpd_tls_security_level", "smtpd_sender_login_maps", "smtpd_sasl_security_options", "smtpd_tls_mandatory_protocols", "smtpd_tls_protocols", "relay_domains"}
ALIKE = {"smtp_tls_protocols", "smtp_tls_mandatory_protocols", "smtpd_sasl_tls_security_options", "smtp_tls_security_level", "smtpd_data_restrictions", "smtpd_etrn_restrictions", "smtp_sasl_security_options", "smtpd_end_of_data_restrictions", "smtpd_tls_mandatory_ciphers", "lmtp_tls_security_level", "mynetworks_style", "lmtp_sasl_security_options", "lmtp_tls_mandatory_protocols", "lmtp_tls_protocols", "smtp_sasl_tls_security_options"}
DOVE = {"disable_plaintext_auth", "auth_allow_cleartext", "auth_mechanisms", "mail_location", "ssl_min_protocol", "ssl", "protocols", "auth_debug_passwords", "auth_verbose_passwords", "login_trusted_networks", "auth_master_user_separator", "ssl_cert", "ssl_key", "ssl_server_cert_file", "mail_privileged_group", "first_valid_uid", "default_pass_scheme"}
PASSWORD = re.compile(r"(\b\w{0,30}pass(?:word)?=)([^\s,;]{1,300})", re.I)
GOOD_POSTFIX = """\
# main.cf
compatibility_level = 3.6
mynetworks = 127.0.0.0/8 [::1]/128
smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination
smtpd_sasl_auth_enable = no
smtpd_tls_security_level = may
smtp_tls_security_level = may
smtpd_sender_login_maps = hash:/etc/postfix/sender_login

# master.cf : 사람은 여기로만 로그인한다
submissions inet n - y - - smtpd
  -o smtpd_tls_wrappermode=yes
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_sender_restrictions=reject_sender_login_mismatch
  -o smtpd_relay_restrictions=permit_sasl_authenticated,reject
"""
GOOD_DOVECOT = """\
ssl = required
ssl_min_protocol = TLSv1.2
disable_plaintext_auth = yes
auth_verbose_passwords = no

passdb {
  driver = passwd-file
  args = scheme=ARGON2ID username_format=%u /etc/dovecot/users
}
"""


@dataclass
class Row:
    no: int
    name: str
    value: str
    file: str = ""


@dataclass
class Door:
    """메일을 받는 문 하나(master.cf의 smtpd 한 줄)."""
    name: str
    no: int = 0
    over: dict = field(default_factory=dict)


@dataclass
class Looked:
    rows: list  # (문, 바깥으로 보낼 수 있는 사람, 로그인, 암호화)
    findings: list
    notes: list


def lines_of(text):
    """(줄, 글, 들여 썼는가). 들여 쓴 줄은 앞 줄의 이어짐이고, 그 사이의 빈 줄과 설명은 건너뛴다."""
    for no, row in enumerate(text.split("\n")[:MAX_LINES], 1):
        yield no, row[:5000].strip(), row[:1] in " \t"


INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def wide(value):
    """mynetworks에서 (모두를 믿는가, 인터넷의 넓은 대역들, 회사 안의 넓은 대역들)."""
    nets, near, denied = [], [], False
    for word in re.split(r"[\s,]+", value):
        denied = denied or word.startswith("!")
        if word == "static:all":
            return True, [], []
        try:
            net = ipaddress.ip_network(re.sub(r"[\[\]]", "", word), strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0:
            return True, [], []
        inside = net.is_loopback or any(net.version == n.version and net.subnet_of(n) for n in INSIDE)
        if not inside and net.prefixlen < (24 if net.version == 4 else 48):
            nets.append(net)
        elif inside and not net.is_loopback and net.prefixlen < (30 if net.version == 4 else 126):
            near.append(net)
    whole = sum(2 ** -n.prefixlen for n in ipaddress.collapse_addresses(n for n in nets if n.version == 4)) if nets else 0
    return whole > 0.5 and not denied, [str(n) for n in nets], [str(n) for n in near]


def words(value):
    return [w for w in re.split(r"[\s,]+", value) if w]


class Look:
    def __init__(self):
        self.main, self.doors, self.pipes, self.dove = {}, [], [], []  # 이름 → Row, 문, (줄, 이름, 인자), (줄, 자리, 이름, 값)
        self.found, self.rows, self.notes = {}, [], []
        self.seen_main = self.seen_master = False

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
        file, stack, last = "", [], None
        for no, row, inside in lines_of(text):
            if m := HEAD.fullmatch(row):
                file, stack, last = m[1] or m[2], [], None
                continue
            if not row or row[0] == "#":
                continue
            if "dovecot" in file or stack or re.fullmatch(r"[a-z][\w-]{0,40}(?:[ \t]{1,9}[^\s{}=]{1,100}|[ \t]{1,9}\"[^\"]{0,100}\"){0,2}[ \t]{0,9}\{", row):
                self.read_dove(no, row, stack)
                last = None
            elif inside and last is not None:
                if isinstance(last, Row):
                    last.value = (last.value + " " + row).strip()[:20_000]
                else:
                    last[2] = (last[2] + " " + row)[:20_000]
            elif m := SERVICE.match(row):
                self.seen_master = True
                last = [no, m, row[m.end():]]
                self.pipes.append(last)
            elif m := SETTING.match(row):
                last = Row(no, m[1], row[m.end():], file)
                if m[1] in DOVE and not m[1].startswith("smtp"):
                    self.read_dove(no, row, stack)
                    last = None
                    continue
                self.add_main(last)
            else:
                last = None
        self.typed()
        for no, m, rest in self.pipes:
            if m[2] in ("inet", "pass") and m[3].rsplit("/", 1)[-1] == "smtpd" and len(self.doors) < MAX_DOORS:
                self.doors.append(Door(m[1], no, {a or c: Row(no, a or c, (b or d or "").strip(), m[1]) for a, b, c, d in OVERRIDE.findall(rest)}))

    def add_main(self, row):
        self.seen_main = True
        self.main.setdefault(row.name, []).append(row)

    def typed(self):
        """이어 적은 것까지 모두 읽은 뒤에 본다."""
        for name, rows in list(self.main.items())[:3000]:
            row = rows[-1]
            place = told(row)
            if len(rows) > 1 and name in GUARD and rows[-2].value != row.value:
                self.tell(MIDDLE, "아래의 줄이 위의 값을 바꿈", f"{told(rows[-2])}\n{place}", "같은 이름을 두 번 적으면 마지막 것만 남습니다. 합쳐지지 않습니다. Postfix는 경고를 남기지만 멈추지 않습니다.", "하나로 합치고 `postconf -n`으로 남은 값을 확인합니다.")
            if name in KNOWN and re.search(r"\s#", row.value):
                self.tell(MIDDLE, "뒤에 붙인 설명이 값이 됨", place, "Postfix에서 `#`은 줄의 맨 앞에 있을 때만 설명입니다. 뒤에 적으면 값에 섞입니다. 켜고 끄는 값이면 읽지 못하고, 규칙 목록이면 받아야 할 메일까지 '설정 오류'로 돌려보냅니다.", "설명은 따로 한 줄에 적습니다.")
            if name not in KNOWN and name not in ALIKE and f"${name}" not in " ".join(r.value for rs in self.main.values() for r in rs[-1:] if "$" in r.value)[:50_000]:
                near = difflib.get_close_matches(name, GUARD, 1, 0.9)
                if near:
                    self.tell(MIDDLE, "이름이 틀려서 쓰이지 않는 설정", f"{place}  (맞는 이름은 {near[0]})", "Postfix는 모르는 이름을 내가 만든 변수로 여기고 지나갑니다. 메일은 잘 오가므로 막히지 않은 것을 모르고 지냅니다.", "이름을 고칩니다. `postconf -n`을 실행하면 `unused parameter`라는 경고로 알려 줍니다.")

    def read_dove(self, no, row, stack):
        row = re.sub(r"[ \t]#.*", "", row).strip()
        if row.endswith("{"):
            stack.append(row[:-1].strip()[:200])
            if len(stack) > 20:
                stack.pop()
        elif row == "}":
            if stack:
                stack.pop()
        elif m := SETTING.match(row):
            if len(self.dove) < 5000:
                self.dove.append((no, tuple(stack), m[1], row[m.end():].strip().strip('"')))

    # ---- Postfix의 값 ----

    def level(self):
        rows = self.main.get("compatibility_level")
        m = re.match(r"(\d{1,3})(?:\.(\d{1,3}))?", rows[-1].value) if rows else None
        if m:
            return int(m[1]), int(m[2] or 0)
        return (0, 0) if "smtpd_recipient_restrictions" in self.main else (3, 6)  # 조각만 붙인 글일 수 있다

    def value(self, name, door=None):
        """이 문에서 쓰이는 값. `$이름`을 풀고, 적지 않았으면 처음 값을 쓴다."""
        if door and name in door.over:
            text = door.over[name].value
        elif rows := self.main.get(name):
            text = rows[-1].value
        else:
            text = {"smtpd_relay_restrictions": "permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination" if self.level() >= (1, 0) else "", "smtpd_sasl_security_options": "noanonymous", "mynetworks": "127.0.0.0/8"}.get(name, "")
        for _ in range(4):
            if "$" not in text:
                break
            text = VARIABLE.sub(lambda m: rows[-1].value if (rows := self.main.get(m[1] or m[2] or m[3])) else "", text)[:20_000]
        return text.strip()

    def row(self, name, door=None):
        return door.over[name] if door and name in door.over else self.main[name][-1] if name in self.main else None

    def proof(self, door, *names):
        rows = [told(row, door if door and n in door.over else None) for n in names if (row := self.row(n, door))]
        return "\n".join(dict.fromkeys(rows)) or f"{door.name}  적은 것이 없어 처음 값을 씀"

    def on(self, name, door=None):
        return self.value(name, door).lower() in ON

    # ---- 바깥 사람이 바깥으로 보내 달라고 할 때 ----

    def walk(self, name, door):
        """목록을 앞에서부터 읽는다. (막는가, 무엇이 통과시켰는가)"""
        everyone = wide(self.value("mynetworks", door))[0]
        relay = self.value("relay_domains", door)
        rules = iter(words(self.value(name, door)))
        for rule in rules:
            if rule == "warn_if_reject":
                next(rules, None)
            elif rule == "permit" or rule == "permit_mynetworks" and everyone or rule in ("permit_auth_destination",) and "static:" in relay:
                return False, rule
            elif rule in ("reject", "defer", "defer_if_permit") or rule in STOPS and "static:" not in relay:
                return True, rule
            elif rule.startswith("check_") and rule.endswith("_access"):
                if next(rules, "").lower() == "static:ok":
                    return False, rule
        return False, ""

    def dead(self, door):
        """막는 규칙이 하나도 살아 있지 않으면 Postfix는 메일을 받지 않는다."""
        for name in LISTS[3:]:
            rules = words(self.value(name, door))
            for before, rule in zip(["", *rules], rules):
                if rule == "permit":
                    break
                if rule in WORKING and before != "warn_if_reject":
                    return False
        return True

    def look_door(self, door):
        login = self.on("smtpd_sasl_auth_enable", door)
        level = self.value("smtpd_tls_security_level", door).lower() or ("encrypt" if self.on("smtpd_enforce_tls", door) else "may" if self.on("smtpd_use_tls", door) else "")
        wrapped = self.on("smtpd_tls_wrappermode", door)
        port = door.name.rsplit(":", 1)[-1]
        mail25 = port in ("smtp", "25")
        dead = self.dead(door)
        walks = {name: self.walk(name, door) for name in LISTS}
        open_ = not dead and not any(stopped for stopped, _ in walks.values())
        everyone, broad, near = wide(self.value("mynetworks", door))
        lists = " ".join(self.value(n, door) for n in LISTS)
        trusts = "permit_mynetworks" in lists
        if dead:
            self.tell(MIDDLE, "메일을 하나도 받지 않게 됨", self.proof(door, *LISTS[3:]), "바깥으로 보내 달라는 요청을 막는 규칙이 없거나, `permit` 뒤에 있어서 닿지 않습니다. Postfix는 이런 설정으로는 메일을 받지 않습니다. 여기서 급하게 `mynetworks`를 넓히면 오픈 릴레이가 됩니다.", "막는 규칙을 `permit`보다 앞에 둡니다.", GOOD_POSTFIX.split("\n")[3])
        elif open_:
            why = "`mynetworks`가 세상의 모든 주소라서, 믿는 컴퓨터를 통과시키는 규칙이 모두를 통과시킵니다." if everyone and trusts else "바깥으로 보내 달라는 요청을 막는 규칙까지 가기 전에 통과됩니다."
            self.tell(HIGH, "아무나 이 서버로 메일을 보냄(오픈 릴레이)", self.proof(door, "mynetworks", "relay_domains", *[n for n in LISTS if walks[n][1]]), why + " 하루도 지나지 않아 스팸을 보내는 데 쓰이고, 서버의 주소가 차단 목록에 올라 우리 메일까지 가지 않게 됩니다.", "`mynetworks`에는 서버 자신만 두고, 사람은 로그인해서 보내게 합니다. 고친 뒤 `mailq`에 쌓인 남의 메일도 지웁니다.", "\n".join(GOOD_POSTFIX.split("\n")[2:4]))
        elif broad and trusts:
            self.tell(HIGH, "인터넷의 넓은 주소를 믿음", self.proof(door, "mynetworks") + f"\n넓은 곳: {', '.join(broad[:5])}", "이 주소에서 오면 로그인하지 않아도 어디로든 보냅니다. 같은 통신사나 클라우드를 쓰는 남의 서버까지 들어갑니다.", "우리 서버의 주소만 적습니다.", GOOD_POSTFIX.split("\n")[2])
        if near and trusts and not everyone and not dead:
            self.tell(LOW, "안쪽 네트워크는 로그인 없이 보냄", self.proof(door, "mynetworks"), "안쪽의 컴퓨터 한 대가 감염되면 우리 서버의 이름으로 스팸이 나갑니다. 앞에 프록시나 컨테이너가 있으면 바깥의 요청도 안쪽 주소로 보여서 오픈 릴레이가 되기도 합니다.", "보내야 하는 기계의 주소만 적거나, 기계에도 계정을 줍니다. 컨테이너라면 바깥에서 온 요청이 어떤 주소로 기록되는지 확인합니다.")
        for name in LISTS[3:]:
            rules = words(self.value(name, door))
            for i, rule in enumerate(rules):
                if rule in STOPS or rule == "permit":
                    break
                if rule in FORGED:
                    self.tell(MIDDLE, "지어낼 수 있는 값으로 통과시킴", self.proof(door, name), f"`{rule}`이 보는 {FORGED[rule]}은 보내는 쪽이 마음대로 적습니다. 그 표에 `OK`가 하나라도 있으면, 그 값을 적는 것만으로 어디로든 보낼 수 있습니다. 표의 내용은 이 설정만으로는 알 수 없습니다.", "`reject_unauth_destination`을 이 확인보다 앞에 둡니다.")
        # 로그인
        if login:
            plain = "noplaintext" not in self.value("smtpd_sasl_security_options", door)
            if not wrapped and level not in ("encrypt", "dane-only") and not self.on("smtpd_tls_auth_only", door) and plain:
                self.tell(HIGH if level not in ("may", "dane") else MIDDLE, "암호화하지 않고 비밀번호를 받음", self.proof(door, "smtpd_sasl_auth_enable", "smtpd_tls_auth_only", "smtpd_tls_security_level"), "암호화하기 전에도 로그인할 수 있습니다. 가운데에 끼어든 사람이 '암호화할 수 있다'는 말만 지우면 메일 앱이 비밀번호를 그대로 보냅니다.", "암호화한 뒤에만 로그인을 받습니다.", "smtpd_tls_auth_only = yes")
            if "noanonymous" not in self.value("smtpd_sasl_security_options", door):
                self.tell(HIGH, "이름 없는 로그인을 받음", self.proof(door, "smtpd_sasl_security_options"), "`noanonymous`를 빼면 누구인지 말하지 않는 로그인(ANONYMOUS)도 로그인한 것으로 칩니다. 로그인한 사람을 통과시키는 규칙이 모두를 통과시킵니다.", "다시 넣습니다.", "smtpd_sasl_security_options = noanonymous")
            if mail25:
                self.tell(LOW, "서버끼리 쓰는 문에서 로그인을 받음", self.proof(door, "smtpd_sasl_auth_enable"), "25번은 다른 메일 서버가 찾아오는 문이라 막을 수 없습니다. 여기서 로그인까지 받으면 비밀번호를 넣어 보는 공격을 하루 종일 받습니다.", "로그인은 465번(submissions)이나 587번(submission)에서만 받습니다.", "\n".join(GOOD_POSTFIX.split("\n")[9:]).strip())
            self.look_owner(door)
        if self.seen_main and mail25 and not level and not wrapped:
            self.tell(MIDDLE, "오는 메일을 암호화하지 않음", self.proof(door, "smtpd_tls_security_level"), "다른 서버가 암호화해서 보내고 싶어도 받아 주지 않습니다. 오는 메일이 인터넷을 그대로 지나갑니다.", "`may`로 둡니다. 25번에서 `encrypt`로 하면 암호화하지 못하는 서버의 메일을 잃습니다.", "smtpd_tls_security_level = may")
        if (value := self.value("smtpd_authorized_xclient_hosts", door)) and wide(value)[0]:
            self.tell(HIGH, "보낸 곳의 주소를 지어낼 수 있음", self.proof(door, "smtpd_authorized_xclient_hosts"), "`XCLIENT`는 앞의 프록시가 원래 주소를 알려 주는 명령입니다. 모두에게 허용하면 자기 주소를 127.0.0.1이라고 말하고 로그인 없이 보냅니다.", "프록시의 주소만 적습니다.")
        self.look_tls(door, login or level == "encrypt" or wrapped)
        who = "없음(메일을 받지 않음)" if dead else "아무나" if open_ else ", ".join([*(["믿는 주소"] if trusts else []), *(["로그인한 사람"] if login and "permit_sasl_authenticated" in lists else [])]) or "없음"
        self.rows.append((f"{clean(door.name, 60)}", who, "받음" if login else "안 받음", "처음부터" if wrapped else {"encrypt": "꼭 해야 함", "may": "할 수 있음", "dane": "할 수 있음"}.get(level, "안 함")))

    def look_owner(self, door):
        for name in LISTS:
            rules = words(self.value(name, door))
            at = next((i for i, r in enumerate(rules) if r in OWNER), None)
            if at is None:
                continue
            before = next((r for r in rules[:at] if r in ("permit_sasl_authenticated", "permit")), None)
            if before:
                self.tell(MIDDLE, "로그인하면 건너뛰는 확인", self.proof(door, name), f"앞의 `{before}`가 로그인한 사람을 이미 통과시켜서, 뒤의 `{rules[at]}`까지 가지 않습니다. 막으려던 바로 그 사람에게는 쓰이지 않습니다.", "보낸 사람을 확인하는 규칙을 앞으로 옮깁니다.", "smtpd_sender_restrictions = reject_sender_login_mismatch, permit_sasl_authenticated")
            elif not self.value("smtpd_sender_login_maps", door):
                break
            return
        self.tell(MIDDLE, "로그인한 사람이 남의 이름으로 보냄", self.proof(door, "smtpd_sasl_auth_enable", "smtpd_sender_restrictions"), "로그인만 하면 보낸 사람 칸에 사장님의 주소를 적어도 그대로 나갑니다. 우리 서버가 서명까지 해 주므로 받는 쪽에서는 진짜로 보입니다. 비밀번호 하나가 새면 모두의 이름을 쓸 수 있습니다.", "계정마다 쓸 수 있는 주소를 표로 정하고, 다르면 거절합니다.", "smtpd_sender_login_maps = hash:/etc/postfix/sender_login\nsmtpd_sender_restrictions = reject_sender_login_mismatch")

    def look_tls(self, door, needed):
        for name in ("smtpd_tls_mandatory_protocols", "smtpd_tls_protocols"):
            value = self.value(name, door)
            if not value or not self.row(name, door):
                continue
            allowed = protocols(value)
            if allowed & {"SSLv2", "SSLv3"} or needed and "mandatory" in name and allowed & {"TLSv1", "TLSv1.1"}:
                old = [p for p in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1") if p in allowed]
                self.tell(MIDDLE if set(old) & {"SSLv2", "SSLv3"} else LOW, "옛 암호화 방식을 받아 줌", self.proof(door, name), f"{', '.join(old)}을(를) 받아 줍니다. 사람이 로그인하는 문에서는 1.2보다 낮은 것이 필요한 메일 앱이 거의 없습니다.", "낮은 것을 끕니다. 25번은 옛 서버의 메일을 잃을 수 있으니 기록을 보고 정합니다.", "smtpd_tls_mandatory_protocols = >=TLSv1.2")

    def look_main(self):
        value = self.value("smtp_tls_security_level").lower()
        if self.seen_main and not value and not self.on("smtp_use_tls"):
            self.tell(MIDDLE, "보내는 메일을 암호화하지 않음", self.proof(Door("main.cf"), "smtp_tls_security_level"), "`smtpd_`는 받을 때, `smtp_`는 보낼 때의 설정입니다. 받는 쪽만 켜 두는 일이 많습니다. 우리가 보내는 메일은 그대로 지나갑니다.", "`may`나 `dane`으로 둡니다.", "smtp_tls_security_level = may")
        if (row := self.row("smtp_sasl_password_maps")) and re.search(r"\b(?:static|inline):", row.value):
            self.tell(HIGH, "설정에 비밀번호를 적음", f"{row.no}번째 줄  {row.name} = {'static' if 'static:' in row.value else 'inline'}:****", "`main.cf`는 서버의 모든 계정이 읽을 수 있고, `postconf -n`의 결과를 붙여 물어볼 때도 함께 나갑니다.", "비밀번호를 바꾸고, root만 읽는 파일로 옮깁니다.", "# chmod 600 /etc/postfix/sasl_passwd 뒤에 postmap\nsmtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd")
        if (row := self.row("local_recipient_maps")) and not row.value:
            self.tell(LOW, "없는 계정의 메일도 받음", told(row), "받은 뒤에야 계정이 없다는 것을 알고 '보낸 사람'에게 돌려보냅니다. 보낸 사람은 대부분 지어낸 남의 주소라서, 우리가 그 사람에게 스팸을 보내게 됩니다.", "이 줄을 지웁니다. 처음 상태는 받을 때 거절합니다.")
        for no, m, rest in self.pipes:
            if m[3].rsplit("/", 1)[-1] != "pipe":
                continue
            place = f"{no}번째 줄  {clean(m[1], 60)}  {covered(rest)}"
            if re.search(r"\buser=root\b", rest):
                self.tell(HIGH, "메일이 올 때 root로 프로그램을 실행함", place, "메일의 내용은 누구나 정합니다. 그것을 읽는 프로그램에 구멍이 하나만 있어도 서버를 빼앗깁니다.", "그 일만 하는 계정으로 바꿉니다.", "user=filter")
            if re.search(r"argv=(?:/\S{0,60}/)?(?:ba|da|z)?sh[ \t]+-\w{0,3}c\b.{0,500}\$\{(?:sender|recipient|user|extension|original_recipient)\}", rest):
                self.tell(HIGH, "메일 주소가 명령에 들어감", place, "보내는 쪽이 정한 주소를 셸의 명령에 이어 붙입니다. 주소에도 `;`나 백틱을 넣을 수 있습니다.", "셸을 거치지 않고 인자로 넘깁니다.", "argv=/usr/local/bin/save-mail ${recipient}")

    # ---- Dovecot ----

    def look_dove(self):
        top = {name: (no, value) for no, where, name, value in self.dove if not where}
        auth = [(no, where, name, value) for no, where, name, value in self.dove if where and where[0] in ("passdb", "userdb")]

        def place(name):
            return f"{top[name][0]}번째 줄  {name} = {covered(top[name][1])}" if name in top else f"{name}  적지 않음"

        def said(name, default=""):
            return top[name][1].lower() if name in top else default
        plain = said("disable_plaintext_auth", "yes") == "no" or said("auth_allow_cleartext", "no") == "yes"
        ssl = said("ssl", "yes")
        if plain and ssl != "required":
            self.tell(HIGH, "암호화하지 않고 비밀번호를 받음", place("disable_plaintext_auth" if "disable_plaintext_auth" in top else "auth_allow_cleartext") + "\n" + place("ssl"), "메일을 읽는 문(IMAP)에서 비밀번호가 그대로 지나갑니다. 카페의 무선 랜에서 메일을 한 번 확인하면 끝입니다.", "꼭 암호화하게 합니다.", "ssl = required\ndisable_plaintext_auth = yes")
        elif ssl == "no":
            self.tell(MIDDLE, "메일함을 여는 문을 암호화하지 않음", place("ssl"), "바깥에서는 로그인이 거절됩니다. 그래서 `disable_plaintext_auth = no`를 찾아 넣는 일이 많은데, 그러면 비밀번호가 그대로 지나갑니다.", "인증서를 넣고 `ssl = required`로 둡니다.", "ssl = required")
        if (low := said("ssl_min_protocol")) in ("any", "sslv3", "tlsv1", "tlsv1.1"):
            self.tell(LOW if low.startswith("tls") else MIDDLE, "옛 암호화 방식을 받아 줌", place("ssl_min_protocol"), "처음 값은 TLSv1.2인데 이 줄이 낮췄습니다.", "이 줄을 지웁니다.", "ssl_min_protocol = TLSv1.2")
        for name, bad in (("auth_debug_passwords", ON), ("auth_verbose_passwords", {"yes", "plain"})):
            if said(name) in bad:
                self.tell(HIGH, "기록에 비밀번호가 남음", place(name), "틀린 비밀번호가 기록에 그대로 적힙니다. 한 글자 틀린 진짜 비밀번호나 다른 곳의 비밀번호일 때가 많습니다. 문제를 찾느라 켜고 잊은 것입니다.", "끄고, 이미 남은 기록을 지웁니다.", f"{name} = no")
        if (value := said("login_trusted_networks")) and (wide(value)[0] or wide(value)[1] or wide(value)[2]):
            self.tell(HIGH if wide(value)[0] or wide(value)[1] else LOW, "이 주소에서는 암호화하지 않아도 된다고 믿음", place("login_trusted_networks"), "여기서 오면 암호화하지 않은 로그인을 받고, 그쪽이 말하는 원래 주소도 믿습니다. 앞에 둔 프록시를 위한 설정입니다.", "프록시의 주소만 적습니다.")
        if said("auth_master_user_separator"):
            self.tell(LOW, "모두의 메일함을 여는 계정이 있음", place("auth_master_user_separator"), "`이름*관리자`로 로그인하면 관리자의 비밀번호로 남의 메일함을 엽니다. 옮기는 작업에 쓰고 지우지 않은 것일 수 있습니다.", "쓰지 않으면 이 줄과 `master = yes`인 `passdb`를 지웁니다.")
        for no, where, name, value in auth:
            hidden = f"{no}번째 줄  {where[0]} {{ {name} = {PASSWORD.sub(lambda m: m[1] + '****', covered(value))} }}"
            if re.search(r"\bnopassword\b(?!=n)", value):
                self.tell(HIGH, "비밀번호를 확인하지 않음", hidden, "이름만 맞으면 어떤 비밀번호로도 들어옵니다. 옮기는 작업 때 쓰는 설정입니다.", "이 `passdb`를 지웁니다.")
            if re.search(r"\b(?:default_pass_scheme|scheme)=(?:PLAIN|CLEAR|CLEARTEXT)\b", value, re.I) or name == "default_pass_scheme" and value.upper() in ("PLAIN", "CLEAR", "CLEARTEXT"):
                self.tell(HIGH, "비밀번호를 그대로 저장함", hidden, "파일이나 데이터베이스가 새면 모두의 비밀번호가 그대로 나갑니다.", "`doveadm pw -s ARGON2ID`로 만든 값으로 바꿉니다. 로그인할 때 하나씩 바꿔도 됩니다.", "args = scheme=ARGON2ID username_format=%u /etc/dovecot/users")
            if re.search(r"(?:^|\s)password=[^\s%$]", value):
                self.tell(HIGH, "설정에 비밀번호를 적음", hidden, "모든 계정이 같은 비밀번호로 열리고, `doveconf -n`의 결과를 붙여 물어볼 때도 함께 나갑니다.", "계정마다 다른 비밀번호를 파일에 해시로 둡니다.")
        if self.dove and any(n in top for n in DOVE):
            self.rows.append(("Dovecot(메일함)", "보내지 않음", "암호화 전에도 받음" if plain and ssl != "required" else "암호화한 뒤에만", {"required": "꼭 해야 함", "no": "안 함"}.get(ssl, "할 수 있음")))


def protocols(value):
    """받아 주는 방식들. `>=TLSv1.2`, `!SSLv3`, `TLSv1.2 TLSv1.3`을 읽는다."""
    order = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    if m := re.search(r">=\s*(TLSv1(?:\.[1-3])?|SSLv3)", value):
        return set(order[order.index(m[1]):])
    names = re.split(r"[\s,:]+", value)
    if named := {n for n in names if n in order}:
        return named
    return set(order[1:]) - {n[1:] for n in names if n.startswith("!")}


def told(row, door=None):
    return f"{row.no}번째 줄  " + (f"{clean(door.name, 60)} -o " if door else "") + f"{row.name} = {covered(row.value) if not re.search(r'pass|secret', row.name) else '****'}"


def look_mailserver(text):
    look = Look()
    look.read(text[:MAX_TEXT].replace("\0", "").replace("\r", ""))
    if not (look.main or look.doors or look.dove):
        raise ValueError("메일 서버의 설정을 찾지 못했습니다. `postconf -n`이나 `doveconf -n`의 결과, `main.cf`의 내용을 그대로 넣어 주세요.")
    if look.seen_main or look.doors:
        for door in look.doors or [Door("smtp")]:
            look.look_door(door)
        look.look_main()
        if not look.doors:
            look.notes.append("`master.cf`가 없어서 25번 문만 보았습니다. 문마다 다르게 적은 설정(`-o`)이 있을 수 있으니 `postconf -M`의 결과도 함께 넣어 보세요.")
        if not look.seen_main:
            look.notes.append("`main.cf`가 없어서 적지 않은 값은 처음 상태로 여겼습니다.")
    look.look_dove()
    look.notes.append("설정만 읽었습니다. 메일을 보내거나 서버에 접속하지 않습니다.")
    return Looked(look.rows, sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), look.notes)


def is_mailserver(text):
    """Postfix나 Dovecot의 설정인가."""
    rows = [(r, inside) for _no, r, inside in lines_of(text[:80_000]) if r and r[0] != "#" and not HEAD.fullmatch(r)][:600]
    names = [m[1] for r, _inside in rows if (m := SETTING.match(r))]
    postfix = {n for n in names if n in KNOWN - {"myhostname", "mydomain"} or n.startswith(("smtpd_", "smtp_tls_", "smtp_sasl_", "virtual_mailbox_"))}
    dovecot = {n for n in names if n in DOVE - {"ssl", "protocols"}}
    services = sum(bool(SERVICE.match(r)) for r, _inside in rows)
    fits = sum(bool(SETTING.match(r) or SERVICE.match(r) or inside or r.endswith("{") or r == "}") for r, inside in rows)
    return fits * 10 >= len(rows) * 9 and (len(postfix) >= 2 or services >= 2 or bool(dovecot) and (len(dovecot) >= 2 or "passdb {" in text or "ssl" in names) or bool(postfix) and len(names) <= 3 and bool(postfix & set(GUARD)))


def sample_mailserver():
    return """\
==> /etc/postfix/main.cf <==
compatibility_level = 3.6
myhostname = mail.shop.example
mydestination = shop.example
mynetworks = 127.0.0.0/8
smtpd_tls_security_level = may
smtpd_recipient_restriction = reject_rbl_client zen.spamhaus.org
# 스캐너가 메일을 못 보내서 잠깐
mynetworks = 0.0.0.0/0

==> /etc/postfix/master.cf <==
smtp       inet  n  -  y  -  -  smtpd
submission inet  n  -  y  -  -  smtpd
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_sender_restrictions=permit_sasl_authenticated,reject_sender_login_mismatch
  -o smtpd_relay_restrictions=permit_sasl_authenticated,reject

==> /etc/dovecot/dovecot.conf <==
ssl = yes
disable_plaintext_auth = no
auth_verbose_passwords = plain
"""


def register(app):
    @app.route("/tools/mailserver", methods=["GET", "POST"])
    def mailserver_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_mailserver(sample_mailserver() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("mailserver_tool.html", looked=looked, error=error, command=COMMAND, good_postfix=GOOD_POSTFIX, good_dovecot=GOOD_DOVECOT)
