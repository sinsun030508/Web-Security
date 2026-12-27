"""메일 서버 기록 살펴보기: Postfix와 Dovecot의 기록에서 비밀번호 대입, 빼앗긴 계정이 보낸 메일, 아무나 거쳐 보내게 열린 서버를 찾는다.

받는 사람의 주소는 남의 개인정보라 도메인만 보여 준다. 메일의 내용과 제목은 이 기록에 없다.
"""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from flask import Response, render_template, request

from lab.fire_log import within
from lab.docker_log import unwrap
from lab.log_check import MAX_LINES, MAX_LOG, line_list, unpack
from lab.login_log import Event, Reader, find_guessing
from lab.pcap_base import Findings, clean
from lab.pcap_block import nftables

LINE = re.compile(r"(?P<at>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S{0,20})(?: \S{1,255})? (?:postfix(?:-\w{1,30})?/(?:[\w-]{1,40}/)?(?P<part>\w{1,30})\[\d{1,10}\]|(?:dovecot(?:\[\d{1,10}\])?: )?(?P<door>imap|pop3|submission|managesieve)-login): (?P<said>.*)")
CLIENT = re.compile(r"([0-9A-Za-z]{6,20}): client=\S{0,255}\[([\da-fA-F:.]{2,45})\](?::\d{1,5})?(?:, sasl_method=[\w-]{1,30})?(?:, sasl_username=(\S{1,255}))?")
SENDER = re.compile(r"([0-9A-Za-z]{6,20}): from=<([^>]{0,320})>, size=(\d{1,12}), nrcpt=(\d{1,7})")
SENT = re.compile(r"([0-9A-Za-z]{6,20}): to=<([^>]{1,320})>.{0,400}? status=(sent|bounced|deferred|expired)")
WRONG = re.compile(r"warning: \S{0,255}\[([\da-fA-F:.]{2,45})\](?::\d{1,5})?: SASL \S{1,30} authentication failed(?:.{0,200}?sasl_username=(\S{1,255}))?")
REFUSED = re.compile(r"NOQUEUE: reject: RCPT from \S{0,255}\[([\da-fA-F:.]{2,45})\](?::\d{1,5})?: \d{3} .{0,400}?(Relay access denied|User unknown|Recipient address rejected: unverified)")
USER, FROM = re.compile(r"user=<([^>]{0,255})>"), re.compile(r"\brip=([\da-fA-F:.]{2,45})")
FAILED = re.compile(r"auth failed, (\d{1,5}) attempts")
FIX = "비밀번호를 여러 번 틀리면 그 주소를 막고(fail2ban의 `postfix-sasl`, `dovecot`), 긴 비밀번호나 앱 비밀번호를 쓰게 합니다. 메일을 회사에서만 본다면 IMAP과 POP3를 VPN 안에 둡니다."
MANY_MAILS, MANY_PEOPLE, HOUR = 40, 100, 3600


@dataclass
class Mail:
    no: int
    ts: float
    at: str
    ip: str
    user: str = ""
    sender: str = ""
    people: int = 0
    abroad: list = field(default_factory=list)  # 다른 서버로 넘긴 곳의 도메인
    bounced: int = 0


@dataclass
class Looked:
    name: str
    period: str
    findings: list
    counts: list
    senders: list  # 계정마다 보낸 메일
    rules: list
    events: list = field(default_factory=list, repr=False)
    mails: dict = field(default_factory=dict, repr=False)
    dated: bool = False
    skipped: int = 0
    truncated: bool = False
    place: str = "메일"


def read_log(text):
    """-> (로그인들, 메일들, 거절들, 건너뛴 줄 수)"""
    reader, logins, mails, refused, skipped, entered = Reader(), [], {}, [], 0, set()
    for no, row in enumerate(text[:MAX_LOG].splitlines()[:MAX_LINES], 1):
        if not row.strip():
            continue
        m = LINE.match(row[:3000])
        if not m:
            skipped += not re.search(r"postfix|dovecot|(?:imap|pop3|lmtp)\b", row[:200])
            continue
        try:
            ts = reader.time(m["at"])
        except (ValueError, OverflowError):
            skipped += 1
            continue
        at, said, part = m["at"][:19].replace("T", " "), m["said"], m["part"]

        def login(ip, who, kind, count=1, at=at, ts=ts, no=no):
            if within(ip) is not None:
                logins.append(Event(no, ts, at, kind, clean(who, 100), ip, "password", count=count))
        if m["door"]:
            who, ip = USER.search(said), FROM.search(said)
            if ip and (bad := FAILED.search(said)):
                login(ip[1], who[1] if who else "", "fail", int(bad[1]))
            elif ip and who and re.match(r"(?:Info: )?Login: ", said):
                login(ip[1], who[1], "ok")
        elif part == "smtpd":
            if f := CLIENT.match(said):
                mails[f[1]] = Mail(no, ts, at, f[2], f[3] or "")
                if f[3] and (f[2], f[3]) not in entered:  # 메일마다 로그인이 적히므로 처음 것만
                    entered.add((f[2], f[3]))
                    login(f[2], f[3], "ok")
            elif f := WRONG.match(said):
                login(f[1], f[2] or "", "fail")
            elif f := REFUSED.match(said):
                refused.append((no, ts, at, f[1], f[2]))
        elif part == "qmgr" and (f := SENDER.match(said)) and f[1] in mails and not mails[f[1]].people:
            mails[f[1]].sender, mails[f[1]].people = f[2], int(f[4])
        elif (f := SENT.match(said)) and f[1] in mails:
            mails[f[1]].bounced += f[3] == "bounced"
            if part == "smtp" and f[3] == "sent":
                mails[f[1]].abroad.append(domain(f[2]))
    logins.sort(key=lambda e: (e.ts, e.no))
    return logins, mails, refused, skipped


def domain(address):
    return clean(address.rpartition("@")[2].lower(), 80)


def is_mail_log(text):
    rows = [row for row in text[:20_000].splitlines() if row.strip()][:40]
    return bool(rows) and sum(bool(LINE.match(row[:3000])) for row in rows) * 2 >= len(rows)


def look_mail(text, name="붙여 넣은 기록"):
    text = unwrap(text, is_mail_log)
    logins, mails, refused, skipped = read_log(text)
    times = sorted([(e.ts, e.at) for e in logins] + [(m.ts, m.at) for m in mails.values()] + [(r[1], r[2]) for r in refused])
    if not times:
        raise ValueError("메일 서버 기록을 찾지 못했습니다. `postfix/smtpd`나 `imap-login`이 적힌 줄을 넣어 주세요.")
    out = Findings()
    guessed = {(e.ip, e.who) for e in find_guessing(logins, out, "메일 서버", FIX)}
    find_mass(logins, mails, guessed, out)
    find_open(mails, out)
    find_disguise(mails, out)
    find_refused(refused, out)
    findings = out.sorted()[:200]
    sent = defaultdict(lambda: [0, 0, 0, set()])
    for m in mails.values():
        row = sent[account(m.user) if m.user else "(로그인하지 않음)"]
        row[0], row[1], row[2] = row[0] + 1, row[1] + m.people, row[2] + m.bounced
        row[3].add(m.ip)
    actors = [a for a in dict.fromkeys(f.actor for f in findings if f.actor and f.severity != "낮음") if not within(a)][:50]
    began = re.search(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S{0,10}(?:Z|[+-]\d\d:?\d\d) ", text[:3000])
    return Looked(name, f"{times[0][1]} ~ {times[-1][1]}", findings, [("받아들인 메일", len(mails)), ("틀린 로그인", sum(e.count for e in logins if e.kind == "fail")), ("거절", len(refused))],
                  [(who, n, people, back, len(ips)) for who, (n, people, back, ips) in sorted(sent.items(), key=lambda r: -r[1][1])[:20]],
                  [("리눅스 nftables", "\n".join(nftables(actors)))] if actors else [], logins, mails, bool(began), skipped, len(text) > MAX_LOG or text.count("\n") >= MAX_LINES)


def account(name):
    """로그인에 성공한 계정의 이름."""
    return clean(name, 60)


def busiest(rows):
    """한 시간에 가장 많이 보낸 때의 (메일들, 받는 사람 수)"""
    best, begin, people = ([], 0), 0, 0
    for end, m in enumerate(rows):
        people += m.people
        while m.ts - rows[begin].ts > HOUR:
            people -= rows[begin].people
            begin += 1
        if (people, end - begin) > (best[1], len(best[0]) - 1):
            best = rows[begin:end + 1], people
    return best


def find_mass(logins, mails, guessed, out):
    groups = defaultdict(list)
    for m in mails.values():
        if m.user:
            groups[m.user].append(m)
    for user, rows in groups.items():
        rows.sort(key=lambda m: (m.ts, m.no))
        burst, people = busiest(rows)
        if len(burst) < MANY_MAILS and people < MANY_PEOPLE:
            continue
        ips = list(dict.fromkeys(m.ip for m in burst))
        usual = {e.ip for e in logins if e.kind == "ok" and e.who == user and e.ts < burst[0].ts - HOUR}
        back = sum(m.bounced for m in burst)
        taken = any((ip, user) in guessed for ip in ips)
        strange = bool(usual) and not usual & set(ips)
        sure = taken or strange or back * 5 >= max(people, 1)
        for m in burst:
            out.add(("mass", user), m.no, None, severity="높음" if sure else "중간", title="빼앗긴 계정이 메일을 쏟아 냄" if sure else "한 계정이 메일을 한꺼번에 보냄", where=f"계정 {account(user)}", actor=ips[0] if len(ips) == 1 and not within(ips[0]) else "",
                    why=f"한 시간 안에 메일 {len(burst):,}통을 {people:,}명에게 보냈습니다. " + ("비밀번호를 맞힌 주소에서 보냈습니다. " if taken else "그 전에 쓰던 적이 없는 주소에서 보냈습니다. " if strange else "")
                    + (f"그 가운데 {back:,}명은 없는 주소라 돌아왔습니다. 사 온 주소 목록에 보낼 때 이렇게 됩니다. " if back else "") + ("" if sure else "소식지를 보내는 계정이라면 괜찮습니다. ") + "스팸을 보낸 서버는 차단 목록에 올라, 회사의 보통 메일도 들어가지 않게 됩니다.",
                    fix="계정을 잠그고 비밀번호를 바꾼 다음, 아직 나가지 않은 메일을 `postqueue -p`로 확인해 지웁니다. 한 계정이 한 시간에 보낼 수 있는 수를 정해 둡니다(postfwd, rspamd의 ratelimit).", filter="", deep="brute" if taken else "")
        out.items["mass", user].evidence += [f"{burst[0].at}부터, 보낸 주소 {', '.join(ips[:3])}" + (f" 외 {len(ips) - 3}곳" if len(ips) > 3 else "")]


def find_open(mails, out):
    for m in mails.values():
        if m.abroad and not m.user and not within(m.ip):
            out.add(("open", m.ip), m.no, f"{m.at} {domain(m.sender) or '(빈 주소)'} → {', '.join(dict.fromkeys(m.abroad))[:80]}", severity="높음", title="로그인하지 않은 사람의 메일을 다른 곳으로 보내 줌", where=m.ip, actor=m.ip,
                    why="아무나 이 서버를 거쳐 메일을 보낼 수 있는 상태(오픈 릴레이)로 보입니다. 스팸이 우리 이름으로 나갑니다. 받은 메일을 다른 주소로 넘기도록 정해 둔 것이라면 똑같이 보이니, 받는 도메인을 먼저 확인하세요.",
                    fix="`postconf mynetworks smtpd_relay_restrictions`로 설정을 봅니다. `mynetworks`에는 내 서버만 넣고, `smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination`으로 둡니다.", filter="")


def find_disguise(mails, out):
    for m in mails.values():
        if "@" in m.user and "@" in m.sender and domain(m.user) != domain(m.sender):
            out.add(("other", m.user, domain(m.sender)), m.no, f"{m.at} {domain(m.sender)}의 사람인 척 보냄", severity="중간", title="로그인한 계정과 다른 도메인의 이름으로 보냄", where=f"계정 {account(m.user)}", actor="" if within(m.ip) else m.ip,
                    why="로그인한 사람이 보낸 사람의 주소를 마음대로 적을 수 있습니다. 거래처나 은행인 척하는 메일이 우리 서버에서 나갑니다. 회사가 도메인을 여럿 쓴다면 괜찮습니다.",
                    fix="`smtpd_sender_login_maps`에 계정마다 쓸 수 있는 주소를 적고 `reject_authenticated_sender_login_mismatch`를 넣습니다.", filter="")


def find_refused(refused, out):
    groups = defaultdict(list)
    for no, _ts, at, ip, why in refused:
        groups[ip, why != "Relay access denied"].append((no, at))
    for (ip, unknown), rows in groups.items():
        if len(rows) < 10:
            continue
        for no, _at in rows:
            out.add(("refused", ip, unknown), no, None, severity="중간" if unknown else "낮음", title="있는 메일 주소를 찾아다님" if unknown else "서버를 거쳐 보내려다 막힘", where=ip, actor=ip,
                    why=f"{len(rows)}번 거절했습니다. " + ("이름을 바꿔 가며 어떤 주소가 있는지 물었습니다. 거절하지 않은 주소는 있는 주소로 알게 됩니다." if unknown else "서버가 할 일을 했습니다. 열린 서버를 찾아 날마다 오는 시도입니다."),
                    fix="틀린 주소를 많이 묻는 곳은 `smtpd_hard_error_limit`과 `anvil`의 제한으로 끊습니다. 거듭하면 막습니다." if unknown else "할 일은 없습니다. 거듭하면 막습니다.", filter="")
        out.items["refused", ip, unknown].evidence.append(f"{rows[0][1]} ~ {rows[-1][1]}")


def as_text(looked):
    lines = [f"메일 서버 기록 보고서: {looked.name}", looked.period, ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}", f"   기록의 줄: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    if not looked.findings:
        lines += ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    return "\n".join(lines).replace("`", "")


def wrong_line(at, ip, user):
    return f"{at} mail1 postfix/smtpd[812]: warning: unknown[{ip}]: SASL LOGIN authentication failed: (reason unavailable), sasl_username={user}"


def mail_lines(at, key, ip, sender, people, user="", bounced=(), relay="mx.example[198.51.100.25]:25"):
    """메일 한 통이 남기는 줄들."""
    rows = [f"{at} mail1 postfix/smtpd[812]: {key}: client=unknown[{ip}]" + (f", sasl_method=LOGIN, sasl_username={user}" if user else ""), f"{at} mail1 postfix/qmgr[640]: {key}: from=<{sender}>, size=2391, nrcpt={len(people)} (queue active)"]
    rows += [f"{at} mail1 postfix/smtp[901]: {key}: to=<{to}>, relay={relay}, delay=1.2, delays=0.1/0/0.4/0.7, dsn={'5.1.1' if n in bounced else '2.0.0'}, status={'bounced (host said: 550 5.1.1 User unknown)' if n in bounced else 'sent (250 2.0.0 OK)'}" for n, to in enumerate(people)]
    return "\n".join([*rows, f"{at} mail1 postfix/qmgr[640]: {key}: removed"])


def sample_mail_log():
    office, thief, passer = "192.0.2.33", "203.0.113.77", "198.51.100.90"
    rows = [mail_lines("Dec 28 09:12:03", "4A1B2C3D01", office, "sky@shop.example", ["han@partner.example"], "sky@shop.example"), mail_lines("Dec 28 09:40:51", "4A1B2C3D02", office, "minsu@shop.example", ["lee@partner.example"], "minsu@shop.example")]
    rows += [wrong_line(f"Dec 28 22:{n // 6:02d}:{n % 6}5", thief, ("sky@shop.example", "info@shop.example", "minsu@shop.example")[n % 3]) for n in range(36)]
    rows += [mail_lines(f"Dec 28 23:{n:02d}:20", f"5E1B2C{n:04X}", thief, "sky@shop.example" if n % 4 else "help@bank.example", [f"user{n * 12 + i}@mail.example" for i in range(12)], "sky@shop.example", {2, 5, 9}) for n in range(30)]
    rows += [mail_lines("Dec 28 23:45:10", "6F1B2C3D09", passer, "win@prize.example", ["someone@mail.example"])]
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/mail", methods=["GET", "POST"])
    def mail_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_mail(sample_mail_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_mail(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_mail(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=mail-report.txt"})
        return render_template("mail_log.html", looked=looked, error=error, line_list=line_list)
