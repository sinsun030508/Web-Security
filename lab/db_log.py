"""데이터베이스 기록 살펴보기: PostgreSQL과 MySQL(MariaDB)의 기록에서 로그인 대입, SQL 인젝션이 닿은 흔적, 통째로 읽거나 지운 표를 찾는다.

웹 접속 기록에는 공격을 시도한 것만 남지만, 여기에는 정말로 데이터베이스까지 간 문장이 남는다.
문장 속의 값에는 개인정보와 비밀번호가 섞여 있으므로, 따옴표 안은 모두 가리고 문장의 모양만 보여 준다.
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

WHEN = r"(?P<at>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:[.,]\d{1,9})?"
LEVEL = r"(?P<level>LOG|ERROR|FATAL|STATEMENT|DETAIL|HINT|WARNING|CONTEXT|QUERY|NOTICE|PANIC):  ?(?P<said>.*)"
POSTGRES = re.compile(WHEN + r" (?P<zone>[A-Z]{2,5}|[+-]\d\d(?::?\d\d)?) \[(?P<id>\d{1,10})\](?:-\d{1,9})?:? (?:\[[\d-]{1,12}\] )?(?:(?:user=)?(?P<user>[\w.\[\]-]{1,64})(?:@|,db=)(?P<db>[\w.\[\]-]{1,64})(?:,app=[^,]{0,64},client=|,client=| )?(?P<ip>[\da-fA-F:.]{2,45}|\[local\])?(?:\(\d{1,5}\))? )?" + LEVEL)
RDS = re.compile(WHEN + r" (?P<zone>UTC|[A-Z]{3,4}):(?P<ip>[\da-fA-F:.]{2,45}|\[local\])?(?:\(\d{1,5}\))?:(?P<user>[^@:]{0,64})@(?P<db>[^:]{0,64}):\[(?P<id>\d{1,10})\]:" + LEVEL)
MYSQL = re.compile(r"(?:(?P<at>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,6})?(?P<zone>Z|[+-]\d\d:\d\d)|(?P<old>\d{6} [ \d]\d:\d\d:\d\d))?\t{1,2} {0,12}(?P<id>\d{1,12}) (?P<what>Query|Connect|Execute|Prepare|Quit|Init DB|Field List|Statistics|Ping|Close stmt|Reset stmt|Change user)\t(?P<said>.*)")
DENIED = re.compile(r"Access denied for user '([^']{0,64})'@'([^']{0,255})'")
MY_ERROR = re.compile(r"(?P<at>\d{4}-\d\d-\d\d[T ][ \d]\d:\d\d:\d\d)(?:\.\d{1,6})?(?P<zone>Z)? {1,2}\d{1,12} \[(?:Warning|Note)\] (?:\[MY-\d{1,8}\] )?(?:\[Server\] )?(?P<said>Access denied for user .*)")
TEXTS = re.compile(r"'(?:''|\\.|[^'\\])*(?:'|\Z)|\$(\w{0,20})\$.*?(?:\$\1\$|\Z)|\"[^\"]{0,200}\"", re.S)
NOTES = re.compile(r"/\*(?!!)(?:(?!\*/).)*(?:\*/|\Z)|(?:--(?=\s|$)|#)[^\n]*", re.S)

INJECTED = [(name, re.compile(pattern, re.I | re.S)) for name, pattern in [
    ("다른 표를 이어 붙임(UNION SELECT)", r"(?:'…'|=\s*-?\d+)\s*\)?\s*union\s+(?:all\s+)?select\b|\bunion\s+(?:all\s+)?select\s+(?:null|\d+)\s*,\s*(?:null|\d+|'…'|@@?\w|\w+\()"),
    ("조건을 언제나 참으로 만듦", r"(?:'…'|\d)\s*\)?\s*(?:or|\|\|)\s*\(?\s*(?:(\d+)\s*=\s*\1\b|'…'\s*=\s*'…'|true\b)"),
    ("기다리는 시간으로 알아냄", r"\b(?:and|or|select|if|then|,)\b[^;]{0,200}?\b(?:pg_sleep|sleep|benchmark|dbms_pipe\.receive_message)\s*\("),
    ("오류 메시지로 값을 꺼냄", r"\b(?:extractvalue|updatexml)\s*\(|=\s*cast\s*\(\s*\(\s*select\b|\bfloor\s*\(\s*rand\s*\("),
    ("표의 목록을 읽음", r"'…'[^;]{0,300}\bfrom\s+information_schema\.(?:tables|columns)\b"),
]]
BROKEN = re.compile(r"unterminated quoted (?:string|identifier)|each UNION query must have|syntax error at or near \"(?:'|--|or|and|union|\))|invalid input syntax for type \w+: |UNION types .{1,60} cannot be matched", re.I)
PERSONAL = r"[\w.`\"]{0,80}?(?:users?|members?|customers?|accounts?|admins?|employees?|patients?|cards?|payments?|orders?|passwords?)[`\"]?"
WHOLE = re.compile(rf"\s*select\s+(?:/\*![^*]{{0,60}}\*/\s*)?(?:\*|[\w.`\",\s]{{1,300}}?)\s+from\s+({PERSONAL})\s*(?:order\s+by\s+[\w.`\",\s]{{1,100}})?;?\s*", re.I)
COPIED = re.compile(r"\s*copy\s+(?:\([^;]{1,2000}\)|[\w.\"]{1,120})(?:\s*\([^()]{0,2000}\))?\s+to\s+(stdout|program|'…')", re.I)
BY_TOOL = re.compile(r"/\*!40001 SQL_NO_CACHE \*/", re.I)
WRITES = re.compile(r"\binto\s+(?:out|dump)file\b|\bload_file\s*\(|\bcopy\b[^;]{0,300}\b(?:to|from)\s+program\b|\bpg_read_file\s*\(|\blo_export\s*\(|\bxp_cmdshell\b|\bsys_exec\s*\(|\bcreate\s+function\b[^;]{0,200}\bsoname\b", re.I)
WIPED = re.compile(r"\s*(?:drop\s+(?:table|database|schema)|truncate)\b\s*(?:table\s+)?(?:if\s+exists\s+)?([\w.`\"]{1,120})|\s*delete\s+from\s+([\w.`\"]{1,120})\s*;?\s*$", re.I)
RANSOM = re.compile(r"\b(?:bitcoin|btc|monero|xmr|your\s+data(?:base)?|recover|ransom|onionmail|pay\b)", re.I)
POWER = re.compile(r"\s*(?:create\s+(?:user|role)|alter\s+(?:user|role)|grant\s+(?:all|super|\w*\s*option)|set\s+password|drop\s+user)\b", re.I)
SAID_PASSWORD = re.compile(r"\b(?:identified\s+(?:with\s+\S{1,60}\s+)?by|password)\s+(?:'(?!\*|\$|SCRAM|md5)[^']{1,200}')", re.I)
FIX = "데이터베이스의 포트를 인터넷에서 닿지 않게 하고, 웹 서버의 주소만 허용합니다(`pg_hba.conf`, `bind-address`). 계정마다 길고 다른 비밀번호를 씁니다."
MAX_SQL = 4000


@dataclass
class Asked:
    """데이터베이스에 온 문장 하나."""
    no: int
    ts: float
    at: str
    key: str  # 연결
    sql: str
    error: str = ""


@dataclass
class Looked:
    name: str
    source: str
    period: str
    findings: list
    counts: list
    kinds: list
    events: list = field(default_factory=list, repr=False)
    asked: list = field(default_factory=list, repr=False)
    dated: bool = True
    skipped: int = 0
    truncated: bool = False
    notes: list = field(default_factory=list)
    place: str = "데이터베이스"


def shape(sql):
    """따옴표 안의 값을 가린 문장. 끝나지 않은 따옴표 뒤도 가린다."""
    return re.sub(r"\b\d{5,}\b", "…", TEXTS.sub(lambda m: "'…'" if m[0][0] != '"' or len(m[0]) > 66 else m[0], sql[:MAX_SQL]))


def shown(sql, size=200):
    return clean(" ".join(shape(sql).split()), size)


class Log:
    def __init__(self):
        self.reader, self.logins, self.asked, self.skipped, self.source, self.dated = Reader(), [], [], 0, "", True
        self.homes, self.names, self.last, self.at, self.ts = {}, {}, None, "", 0.0  # 연결 → 주소, 아이디

    def when(self, at, zone=""):
        zone = {"UTC": "Z", "GMT": "Z", "KST": "+09:00"}.get(zone, zone)
        if len(zone) == 3 and zone[0] in "+-":
            zone += ":00"
        self.dated &= bool(zone) and not zone.isalpha() or zone == "Z"
        day, clock = at[:10], at[10:].strip(" T").zfill(8)
        at = f"{day}T{clock}"
        self.ts, self.at = self.reader.time(at + (zone if zone[:1] in "Z+-" else "")), at.replace("T", " ")[:19]

    def login(self, no, ip, who, kind):
        ip = "127.0.0.1" if ip in ("localhost", "[local]") else ip
        if within(ip) is not None:
            self.logins.append(Event(no, self.ts, self.at, kind, clean(who, 64), ip, "password"))

    def ask(self, no, key, sql):
        self.last = Asked(no, self.ts, self.at, key, sql[:MAX_SQL])
        self.asked.append(self.last)

    def row(self, no, row):
        if m := POSTGRES.match(row) or RDS.match(row):
            self.source = "PostgreSQL"
            self.when(m["at"], m["zone"])
            self.postgres(no, m)
        elif m := MYSQL.match(row):
            self.source = "MySQL(MariaDB)"
            if m["at"]:
                self.when(m["at"], m["zone"])
            elif old := m["old"]:
                self.when(f"20{old[:2]}-{old[2:4]}-{old[4:6]} {old[7:]}")
            self.mysql(no, m)
        elif m := MY_ERROR.match(row):
            self.source = self.source or "MySQL(MariaDB)"
            self.when(m["at"], m["zone"] or "")
            self.last = None
            if bad := DENIED.search(m["said"]):
                self.login(no, bad[2], bad[1], "fail")
        elif self.last and row.strip() and (self.source != "PostgreSQL" or row[0] == "\t"):
            if len(self.last.sql) < MAX_SQL:
                self.last.sql += "\n" + row.strip()[:MAX_SQL]
        elif row.strip() and not re.match(r"Time\s+Id\s+Command|Tcp port:|\S*(?:mysqld|mariadbd), Version", row) and not re.match(WHEN, row):
            self.skipped += 1

    def postgres(self, no, m):
        said, key, level = m["said"], m["id"], m["level"]
        if m["ip"]:
            self.homes[key] = m["ip"]
        if level not in ("STATEMENT", "DETAIL", "HINT", "CONTEXT"):
            self.last = None
        if f := re.match(r"connection received: host=(\S{1,255})", said):
            self.homes[key] = f[1]
        elif f := re.match(r"connection authorized: user=(\S{1,64})", said):
            self.names[key] = f[1]
            self.login(no, self.homes.get(key, ""), f[1], "ok")
        elif level == "FATAL" and (f := re.match(r"password authentication failed for user \"([^\"]{0,64})\"|no pg_hba\.conf entry for host \"[^\"]{1,60}\", user \"([^\"]{0,64})\"", said)):
            self.login(no, self.homes.get(key, ""), f[1] or f[2] or "", "fail")
        elif level == "LOG" and (f := re.match(r"(?:duration: [\d.]{1,20} ms  )?(?:statement|execute [^:]{1,80}): (.*)", said)):
            self.ask(no, key, f[1])
        elif level == "ERROR":
            before = next((a for a in reversed(self.asked[-20:]) if a.key == key), None)
            self.wrong = no, said, before
        elif level == "STATEMENT" and getattr(self, "wrong", None):
            line, error, before = self.wrong
            if not before or " ".join(before.sql.split())[:60] != " ".join(said.split())[:60]:  # 문장을 따로 적지 않는 설정
                self.ask(line, key, said)
                before = self.last
            before.error, self.wrong = error, None

    def mysql(self, no, m):
        said, key, what = m["said"], m["id"], m["what"]
        self.last = None
        if what == "Connect":
            if bad := DENIED.search(said):
                self.login(no, bad[2], bad[1], "fail")
            elif f := re.match(r"(\S{0,64})@(\S{1,255}) on", said):
                self.homes[key], self.names[key] = f[2], f[1]
                self.login(no, f[2], f[1], "ok")
        elif what in ("Query", "Execute"):
            self.ask(no, key, said)


def read_log(text):
    log = Log()
    for no, row in enumerate(text[:MAX_LOG].splitlines()[:MAX_LINES], 1):
        try:
            log.row(no, row[:20_000])
        except (ValueError, OverflowError):
            log.skipped += 1
    kept = []  # MariaDB는 틀린 로그인에도 Connect를 먼저 적는다. 바로 뒤에 거절이 있으면 성공이 아니다
    for e in log.logins:
        if e.kind == "fail" and kept and kept[-1].kind == "ok" and kept[-1].who == e.who and e.no - kept[-1].no == 1 and log.source.startswith("MySQL"):
            kept.pop()
        kept.append(e)
    log.logins = sorted(kept, key=lambda e: (e.ts, e.no))
    return log


def is_db_log(text):
    rows = [row for row in text[:20_000].splitlines() if row.strip()][:60]
    hits = sum(bool(POSTGRES.match(r) or RDS.match(r) or MYSQL.match(r) or MY_ERROR.match(r)) for r in rows)
    return hits >= 1 and hits * 3 >= len(rows)


def look_db(text, name="붙여 넣은 기록"):
    text = unwrap(text, is_db_log)
    log = read_log(text)
    times = sorted([(e.ts, e.at) for e in log.logins] + [(a.ts, a.at) for a in log.asked])
    if not times:
        raise ValueError("데이터베이스 기록을 찾지 못했습니다. PostgreSQL의 기록이나 MySQL의 일반 기록(general log)을 넣어 주세요.")
    out = Findings()
    find_guessing(log.logins, out, "데이터베이스", FIX)
    find_outside(log.logins, out)
    find_sentences(log, out)
    kinds = Counter((re.match(r"\s*(?:/\*.{0,200}?\*/\s*)?([a-zA-Z]{2,12})", a.sql) or [0, "그 밖"])[1].upper() for a in log.asked)
    looked = Looked(name, log.source, f"{times[0][1]} ~ {times[-1][1]}", out.sorted()[:200], [("문장", len(log.asked)), ("오류", sum(bool(a.error) for a in log.asked)), ("틀린 로그인", sum(e.kind == "fail" for e in log.logins))],
                    kinds.most_common(12), log.logins, log.asked, log.dated, log.skipped, len(text) > MAX_LOG or text.count("\n") >= MAX_LINES)
    if not log.asked:
        looked.notes.append("문장이 적혀 있지 않습니다. PostgreSQL은 틀린 문장만 적는 것이 기본이라, 통한 공격은 이 기록만으로는 알 수 없음. 조사하는 동안에는 `log_statement`를 `mod`나 `all`로 바꿉니다. 문장에 개인정보가 함께 남으니 끝나면 되돌립니다.")
    return looked


def find_outside(logins, out):
    for e in logins:
        if e.kind == "ok" and not within(e.ip):
            out.add(("outside", e.ip, e.who), e.no, f"{e.at} {clean(e.who, 40)}", severity="높음", title="인터넷에서 데이터베이스에 로그인함", where=f"아이디 {clean(e.who, 40)}", actor=e.ip,
                    why="데이터베이스는 웹 서버만 붙으면 되는 곳입니다. 비밀번호가 새어 나가면 막을 것이 하나도 남지 않습니다.", fix=FIX, filter="", deep="")


def find_sentences(log, out):
    def tell(key, a, severity, title, why, fix, deep="", proof=""):
        home = log.homes.get(a.key, "")
        out.add((key, home), a.no, proof or f"{a.at} {shown(a.sql)}", severity=severity, title=title, where="연결 " + (f"{clean(log.names.get(a.key, ''), 40)}@{home}".strip("@") or a.key), actor=home if within(home) is False else "", why=why, fix=fix, filter="", deep=deep)
    wiped = defaultdict(list)
    for a in log.asked:
        bare = shape(a.sql)
        plain = NOTES.sub(" ", bare)
        how = next((name for name, pattern in INJECTED if pattern.search(plain)), "")
        if not how and re.search(r"'…'[^;\n]*(?:--\s|#)[^\n]*'…'", bare) and "\n" not in a.sql.strip():
            how = "뒤에 남은 문장을 주석으로 지움"
        cut = re.search(r"'…'\s*(?:--(?:\s|$)|#)", bare) and not re.search(r"\n", a.sql.strip())
        if how:
            tell("sqli" + ("-error" if a.error else ""), a, "중간" if a.error else "높음", "SQL 인젝션이 데이터베이스까지 옴", f"{how}. " + ("이 문장은 오류로 끝났지만, 값이 문장의 일부가 되었다는 증거입니다. 모양을 고쳐 가며 다시 옵니다." if a.error else "문장이 오류 없이 실행되었습니다. 값이 아니라 문장이 되었으니, 사람이 직접 친 문장이 아니라면 코드에 구멍이 있습니다."),
                 "이 문장을 만드는 코드를 찾아 값을 `?`나 `$1`로 넘기게 고칩니다. 같은 때의 웹 접속 기록에서 어느 주소가 보냈는지 찾습니다.", "sqli")
        elif a.error and BROKEN.search(a.error) and (cut or "'" in a.error or "unterminated" in a.error or "UNION" in a.error) or cut and not a.error and "where" in bare.lower():
            tell("quote", a, "중간", "따옴표로 문장이 깨지거나 잘림", "사용자가 넣은 따옴표나 주석 표시가 문장을 바꾸었습니다. 인젝션을 처음 시험할 때 이렇게 됩니다. 이름에 따옴표가 든 손님 때문일 수도 있지만, 어느 쪽이든 코드가 값을 이어 붙이고 있다는 뜻입니다.",
                 "이 문장을 만드는 코드를 찾아 값을 따로 넘기게 고칩니다. 오류 메시지를 손님에게 보여 주지 않습니다.", "sqli")
        if WRITES.search(plain) and not a.error:
            tell("write", a, "높음", "데이터베이스에서 파일이나 명령을 다룸", "서버의 파일을 읽고 쓰거나 명령을 실행하는 기능입니다. 인젝션이 서버 전체를 빼앗는 길로 커집니다. 관리자가 한 일이 아니라면 이미 서버까지 넘어간 것으로 봅니다.",
                 "웹이 쓰는 계정에서 `FILE`(MySQL)이나 슈퍼유저(PostgreSQL) 권한을 뺍니다. 만들어진 파일이 있는지 웹 폴더와 임시 폴더를 봅니다.", "cmdi")
        elif (m := COPIED.match(plain)) or (m := WHOLE.fullmatch(plain)):
            tool = COPIED.match(plain) or BY_TOOL.search(a.sql)
            if within(log.homes.get(a.key, "")) is False:
                tell("whole-outside", a, "높음", "인터넷에서 표를 통째로 내려받음", "인터넷의 주소가 데이터베이스에 바로 붙어 표를 조건 없이 모두 읽었습니다. 백업을 밖에서 받아 가는 것이 아니라면 표에 든 것이 모두 나간 것으로 봅니다.",
                     "그 연결을 끊고 포트를 닫은 뒤 계정의 비밀번호를 바꿉니다. 표에 누구의 어떤 정보가 있었는지 정리해, 알려야 하는지 판단합니다.")
            else:
                tell("whole-tool" if tool else "whole", a, "낮음" if tool else "중간", "백업 도구처럼 표를 통째로 읽음" if tool else "개인정보가 든 표를 통째로 읽음", "조건도 개수 제한도 없이 모두 읽었습니다. " + ("백업이라면 정해진 시각에 정해진 곳에서 했는지 보세요." if tool else "화면에 필요한 만큼만 읽는 보통의 코드에서는 보기 드문 모양입니다. 오래된 코드나 관리 화면일 수도 있습니다."),
                     "모르는 일이면 그 연결을 끊고 계정의 비밀번호를 바꿉니다. 웹이 쓰는 계정은 필요한 열만 읽게 합니다.")
        if (m := WIPED.match(plain)) and not a.error:
            wiped[a.key].append(a)
        if RANSOM.search(a.sql) and re.match(r"\s*(?:create|insert)\b", a.sql, re.I) and wiped[a.key]:
            tell("ransom", a, "높음", "표를 지우고 돈을 요구하는 글을 남김", "열린 데이터베이스를 찾아 지우고 협박하는 자동 공격입니다. 대부분 자료를 따로 보관하지 않으므로, 돈을 내도 돌려받지 못합니다.", "인터넷에서 닿지 않게 막은 다음, 백업에서 되돌립니다. 기록과 남긴 글은 신고할 때 쓰도록 옮겨 둡니다.", proof=f"{a.at} {shown(a.sql, 90)}")
        if POWER.match(plain) and not a.error:
            tell("power", a, "중간", "계정이나 권한을 바꿈", "공격자는 다시 들어오려고 계정을 만들거나 권한을 올립니다. 배포할 때 한 일이면 괜찮습니다.", "누가 언제 한 일인지 확인하고, 모르는 계정은 멈춥니다.")
        if m := SAID_PASSWORD.search(a.sql):
            tell("said", a, "낮음", "기록에 비밀번호가 그대로 남음", "계정을 만드는 문장이 비밀번호까지 기록에 적혔습니다(여기서는 가렸습니다). 기록을 볼 수 있는 사람은 누구나 알게 됩니다.", "그 비밀번호를 바꿉니다. PostgreSQL은 `psql`의 `\\password`로 바꾸면 해시만 남습니다.")
    for key, rows in wiped.items():
        for a in rows:
            tell("wiped", a, "중간" if len(rows) < 3 else "높음", "표를 지우거나 비움", f"한 연결에서 {len(rows)}번 지웠습니다. 배포나 시험 때 하는 일이기도 하지만, 웹이 쓰는 계정이 할 일은 아닙니다.", "한 일이 맞는지 확인하고, 아니면 바로 연결을 끊고 백업을 따로 옮겨 둡니다. 웹이 쓰는 계정에서 `DROP`과 `TRUNCATE` 권한을 뺍니다.")


def as_text(looked):
    lines = [f"데이터베이스 기록 보고서: {looked.name}", f"{looked.source}, {looked.period}", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}", f"   기록의 줄: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    if not looked.findings:
        lines += ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    return "\n".join([*lines, *looked.notes]).replace("`", "")


def pg_line(at, pid, level, said, user="shop", ip="10.0.0.20"):
    return f"{at}.120 UTC [{pid}] {user}@shop {ip} {level}:  {said}"


def sample_pg_log():
    web = [("2026-12-28 09:10:02", "select id, title from products where id = 7"), ("2026-12-28 09:12:40", "select * from products where name = 'cup'")]
    rows = [pg_line("2026-12-28 09:10:00", 400, "LOG", "connection authorized: user=shop database=shop"), *(pg_line(at, 400, "LOG", "statement: " + sql) for at, sql in web)]
    broken = "select * from products where name = 'cup'' order by id"
    rows += [pg_line("2026-12-28 09:31:07", 400, "ERROR", 'unterminated quoted string at or near "\'\' order by id" at character 41'), pg_line("2026-12-28 09:31:07", 400, "STATEMENT", broken)]
    rows += [pg_line("2026-12-28 09:33:15", 400, "ERROR", "each UNION query must have the same number of columns at character 47"), pg_line("2026-12-28 09:33:15", 400, "STATEMENT", "select * from products where name = '' union select null, version() -- ' order by id")]
    rows += [pg_line("2026-12-28 09:35:52", 400, "LOG", "statement: select * from products where name = '' union select id, name, phone, password from members -- ' order by id"), pg_line("2026-12-28 09:40:11", 400, "LOG", "statement: select * from members")]
    return "\n".join(rows) + "\n"


def sample_my_log():
    rows = ["Time\t\t    Id Command\tArgument"]
    for n in range(24):
        rows.append(f"2026-12-28T02:{n // 6:02d}:{n % 6}0.100000Z\t   {30 + n} Connect\tAccess denied for user 'root'@'203.0.113.64' (using password: YES)")
    rows += ["2026-12-28T02:05:00.100000Z\t   60 Connect\troot@203.0.113.64 on  using TCP/IP", *(f"2026-12-28T02:05:{n:02d}.200000Z\t   60 Query\t{sql}" for n, sql in enumerate((
        "show databases", "select * from shop.members", "drop table shop.members", "drop table shop.orders", "drop database shop", "create table README.warning (note text)", "insert into README.warning values ('To recover your data pay 0.01 BTC to ...')"), 3))]
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/database", methods=["GET", "POST"])
    def db_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_db(sample_my_log() if request.form["sample"] == "mysql" else sample_pg_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_db(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_db(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=database-report.txt"})
        return render_template("db_log.html", looked=looked, error=error, line_list=line_list)
