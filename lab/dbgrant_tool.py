"""데이터베이스의 계정과 권한 살펴보기: psql과 mysql이 보여 주는 목록에서 너무 넓은 권한, 아무나 닿는 표, 비밀번호 없는 계정을 찾는다.

권한을 따지는 방법은 진짜 PostgreSQL 16에 물어본 답(has_table_privilege)과 견주었고, MySQL 쪽의 모양은 MariaDB 10.11과 MySQL 8.0의 출력으로 맞추었다.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_LINES, MAX_ROWS = 400_000, 9000, 3000
POSTGRES = r"""LC_ALL=C psql -X -U postgres -d 데이터베이스이름 \
  -c '\du' -c '\drg' -c '\l' -c '\dn+' -c '\dt' -c '\dp' -c '\ddp' \
  -c "select usename, client_addr, application_name, count(*) from pg_stat_activity where backend_type = 'client backend' group by 1, 2, 3" \
  -c "select rolname, case when rolpassword is null then 'none' when rolpassword like 'md5%' then 'md5' else 'scram' end as password_kind from pg_authid where rolcanlogin" """.rstrip()
MYSQL = """Q="select user, host, plugin, case authentication_string when '' then 'empty' when 'invalid' then 'invalid' else 'set' end as password from mysql.user"
mysql -u root -p -t -e "$Q"
mysql -u root -p -t -e "select user, host, db, count(*) from information_schema.processlist group by 1, 2, 3"
mysql -u root -p -N -e "select concat('show grants for ', quote(user), '@', quote(host), ';') from mysql.user where host <> ''" > /tmp/ask.sql
mysql -u root -p -N < /tmp/ask.sql"""
GOOD = """\
-- PostgreSQL: 표의 주인과 앱의 계정을 나눈다
CREATE ROLE shop_owner NOLOGIN;                          -- 표를 만들고 바꾸는 역할
CREATE ROLE shop_app LOGIN PASSWORD '길고 무작위인 값';     -- 웹 앱이 접속하는 계정
GRANT USAGE ON SCHEMA public TO shop_app;
GRANT SELECT, INSERT, UPDATE ON orders, members TO shop_app;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE shop_owner IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;

-- MySQL: 접속하는 컴퓨터까지 적는다
CREATE USER 'shop_app'@'10.0.0.5' IDENTIFIED BY '길고 무작위인 값' REQUIRE SSL;
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop_app'@'10.0.0.5';"""
RULE = re.compile(r"-{1,400}(?:\+-{1,400}){0,40}")
BOX = re.compile(r"\+(?:-{1,2000}\+){1,40}")
ITEM = re.compile(r'("(?:[^"]|""){0,130}"|[^=\s"]{0,130})=([a-zA-Z*]{0,40})/("(?:[^"]|""){1,130}"|\S{1,130})')
QUOTED = r"[`'\"]([^`'\"\n]{0,80})[`'\"]"
GRANT = re.compile(rf"[|\s]{{0,3}}GRANT\s+([^\n]{{1,4000}}?)\s+ON\s+((?:(?:TABLE|FUNCTION|PROCEDURE)\s+)?(?:`[^`\n]{{1,80}}`|\*|{QUOTED}@?)(?:\.(?:`[^`\n]{{1,80}}`|\*)|{QUOTED})?)\s+TO\s+{QUOTED}@{QUOTED}([^\n]{{0,1000}})", re.I)
JOINED = re.compile(rf"[|\s]{{0,3}}GRANT\s+((?:{QUOTED}(?:@{QUOTED})?,?\s*){{1,20}})\s*TO\s+{QUOTED}@{QUOTED}([^\n]{{0,200}})", re.I)
# psql이 한국어로 보여 줄 때의 머리글(PostgreSQL 16의 번역 파일에서)
KOREAN = {"롤 이름": "role name", "속성": "attributes", "소속 그룹": "member of", "옵션": "options", "부여자": "grantor", "액세스 권한": "access privileges", "소유주": "owner", "이름": "name", "스키마": "schema", "형태": "type", "정책": "policies", "인코딩": "encoding",
          "테이블": "table", "시퀀스": "sequence", "뷰(view)": "view"}
ATTRIBUTES = {"superuser": "super", "create role": "createrole", "create db": "createdb", "replication": "copy", "bypass rls": "bypass", "cannot login": "nologin",
              "슈퍼유저": "super", "롤 만들기": "createrole", "db 만들기": "createdb", "복제": "copy", "rls 통과": "bypass", "로그인할 수 없음": "nologin"}
SERVER = {"pg_execute_server_program": "서버에서 명령을 실행", "pg_write_server_files": "서버의 파일을 씀", "pg_read_server_files": "서버의 파일을 읽음"}
WRITES = {"a": "넣기", "w": "고치기", "d": "지우기", "D": "비우기"}
SOCKETS = re.compile(r"\b(?:auth_socket|unix_socket|auth_pam\w*|pam|gssapi|authentication_(?:ldap|kerberos|windows|webauthn)\w*|ed25519|auth_gssapi\w*)\b", re.I)
RUN_IT = {"SUPER", "FILE", "CREATE USER", "SYSTEM_VARIABLES_ADMIN", "SET_USER_ID", "SET_ANY_DEFINER", "ROLE_ADMIN", "SHUTDOWN"}
OWN = re.compile(r"(?:mysql|mariadb)\.\w+")
TOOLS = re.compile(r"(?i)psql|pgadmin|dbeaver|datagrip|pg_dump\w*|pg_basebackup")


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list


@dataclass
class Table:
    heads: list
    line: int
    rows: list  # [(줄, {머리글: 값})]


@dataclass
class Role:
    name: str
    line: int
    marks: set = field(default_factory=set)
    until: str = ""
    shown: str = ""


def tables_of(text):
    """psql의 표, mysql의 네모 표, 탭으로 나눈 표. 여러 줄에 걸친 칸은 줄바꿈으로 잇는다."""
    lines, found, at = text.split("\n")[:MAX_LINES], [], 0
    while at < len(lines):
        line = lines[at].rstrip()
        if RULE.fullmatch(line.strip()) and at and len(line) > 2:
            heads = [h.strip().lower() for h in lines[at - 1].split("|")]
            table, more = Table([KOREAN.get(h, h) for h in heads], at, []), False
            if len(heads) != line.count("+") + 1:
                at += 1
                continue
            at += 1
            while at < len(lines) and len(table.rows) < MAX_ROWS:
                cells = [c.rstrip() for c in lines[at].split("|")]
                if len(cells) != len(heads) or len(heads) == 1 or re.match(r"\(\d+ ", lines[at]):
                    break
                goes_on = [c.endswith("+") for c in cells]
                words = [c.removesuffix("+").strip() for c in cells]
                if more and table.rows:
                    last = table.rows[-1][1]
                    for head, word in zip(table.heads, words):
                        last[head] += "\n" + word if word else ""
                else:
                    table.rows.append((at + 1, dict(zip(table.heads, words))))
                more = any(goes_on)
                at += 1
            found.append(table)
            continue
        if BOX.fullmatch(line.strip()) and at + 2 < len(lines) and BOX.fullmatch(lines[at + 2].strip()):
            heads = [h.strip().lower() for h in lines[at + 1].strip().strip("|").split("|")]
            table = Table(heads, at + 2, [])
            at += 3
            while at < len(lines) and lines[at].lstrip().startswith("|") and len(table.rows) < MAX_ROWS:
                cells = [c.strip() for c in lines[at].strip()[1:-1].split("|")]
                if len(cells) == len(heads):
                    table.rows.append((at + 1, dict(zip(heads, cells))))
                at += 1
            found.append(table)
            continue
        if "\t" in line and {"user", "host"} <= set(heads := [h.strip().lower() for h in line.split("\t")]):
            table = Table(heads, at + 1, [])
            at += 1
            while at < len(lines) and lines[at].count("\t") == len(heads) - 1 and len(table.rows) < MAX_ROWS:
                table.rows.append((at + 1, dict(zip(heads, (c.strip() for c in lines[at].split("\t"))))))
                at += 1
            found.append(table)
            continue
        at += 1
    return found


def acl(text):
    """`app=r*/postgres` → (받은 쪽, 권한, 준 쪽). 받은 쪽이 비어 있으면 모두(PUBLIC)."""
    return [(m[1].strip('"').replace('""', '"'), m[2], m[3].strip('"').replace('""', '"')) for m in ITEM.finditer(text[:20_000])]


class Look:
    def __init__(self):
        self.found, self.rows, self.notes = {}, [], []

    def tell(self, severity, title, line, shown, why, fix, good=""):
        found = self.found.get(title)
        if not found:
            found = self.found[title] = Finding(severity, title, [], why, fix, good)
        elif SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        proof = f"{line}번째 줄  {clean(covered(shown))[:240]}"
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)


class Postgres(Look):
    def __init__(self, tables):
        super().__init__()
        self.roles, self.parents, self.owners, self.lists = {}, defaultdict(set), {}, []
        self.policies, self.reach = False, {}  # reach: 이미 따라가 본 것
        by = defaultdict(list)
        for t in tables:
            heads = set(t.heads)
            kind = ("role" if {"role name", "attributes"} <= heads else "member" if {"role name", "member of"} <= heads else "default" if {"owner", "type", "access privileges"} <= heads else "relation" if {"schema", "name", "type", "access privileges"} <= heads else
                    "base" if {"name", "owner", "encoding", "access privileges"} <= heads else "schema" if {"name", "owner", "access privileges"} <= heads else "owner" if {"schema", "name", "type", "owner"} <= heads else "now" if {"usename", "client_addr"} <= heads else "pass" if {"rolname", "password_kind"} <= heads else "")
            by[kind] += t.rows
        self.by = by
        for line, row in by["role"]:
            self.add_role(line, row)
        for line, row in by["member"]:
            self.parents[row["role name"]].add((row["member of"], "ADMIN" in row.get("options", ""), line, not row.get("options") or "INHERIT" in row["options"]))
        for _line, row in by["owner"]:
            self.owners[row["schema"], row["name"]] = row["owner"]
        for line, row in by["relation"]:
            self.lists.append((line, row["schema"], row["name"], KOREAN.get(row["type"], row["type"]), acl(row["access privileges"])))
            self.policies = self.policies or bool(row.get("policies"))

    def add_role(self, line, row):
        role = self.roles[row["role name"]] = Role(row["role name"], line, shown=f"{row['role name']}: {' '.join(row['attributes'].replace('Password valid until', '기간').split())}")
        for part in re.split(r"[,\n]", row["attributes"]):
            low = part.strip().lower()
            if low in ATTRIBUTES:
                role.marks.add(ATTRIBUTES[low])
            elif m := re.match(r"(?:password valid until|비밀번호 만료기한:)\s*(\S+)", low):
                role.until = m[1]
        for name in re.findall(r'"[^"]+"|[^{},\s]+', row.get("member of", "")):  # PostgreSQL 15까지는 한 표에 나온다
            self.parents[role.name].add((name.strip('"'), False, line, True))

    def over(self, name, inherit=False):
        """이 역할이 (저절로, 또는 SET ROLE로) 될 수 있는 역할들."""
        if (name, inherit) in self.reach:
            return self.reach[name, inherit]
        seen, wait = {name}, [name]
        while wait:
            for parent, _admin, _line, flows in self.parents.get(wait.pop(), ()):
                if parent not in seen and (flows or not inherit):
                    seen.add(parent)
                    wait.append(parent)
        self.reach[name, inherit] = seen
        return seen

    def can(self, name, item, letter):
        """has_table_privilege와 같은 답. 표의 주인을 모르면 권한 목록이 빈 표는 못 닿는 것으로 본다.

        주인이 제 권한까지 모두 거둔 표도 psql 16에서는 빈칸이라, 한 번도 정하지 않은 표와 구별되지 않는다(주인은 언제든 되찾을 수 있다)."""
        role = self.roles.get(name)
        if role and "super" in role.marks:
            return True
        able = self.over(name, inherit=True)
        _line, schema, table, _type, given = item
        owner = self.owners.get((schema, table))
        if owner in able and not any(who == owner for who, _what, _by in given):
            return not given
        return ("pg_read_all_data" in able and letter == "r") or ("pg_write_all_data" in able and letter in "awd") or any((not who or who in able) and letter in what for who, what, _by in given)

    def look(self):
        logins = [r for r in self.roles.values() if "nologin" not in r.marks]
        for role in logins:
            self.look_role(role)
        self.look_apps()
        self.look_lists()
        for _line, row in self.by["pass"]:
            if row["password_kind"] == "md5":
                self.tell(LOW, "옛 방식(md5)으로 저장한 비밀번호", _line, f"{row['rolname']} md5", "저장한 값이 새어 나가면 풀어 보지 않고 그 값만으로 로그인할 수 있습니다. PostgreSQL 18부터는 쓰지 말라고 경고합니다.", "`password_encryption`을 `scram-sha-256`으로 두고 비밀번호를 다시 정합니다.")
            elif row["password_kind"] == "none" and row["rolname"] != "postgres":
                self.tell(LOW, "비밀번호를 정하지 않은 계정", _line, row["rolname"], "`pg_hba.conf`에 `trust`나 `peer`가 있어야만 들어올 수 있는 계정입니다. `trust`라면 이름만 대면 들어옵니다.", "쓰지 않으면 `NOLOGIN`으로 바꾸고, 쓰면 비밀번호를 정합니다.")
        self.look_rows(logins)

    def look_role(self, role):
        name, over = role.name, self.over(role.name)
        bosses = [r for r in over if r in self.roles and "super" in self.roles[r].marks]
        if bosses and name != "postgres":
            self.tell(MIDDLE, "관리자 계정이 더 있음", role.line, role.shown, "관리자(superuser)는 모든 표를 읽고 지울 뿐 아니라, `COPY ... PROGRAM`으로 서버에서 명령까지 실행합니다.", "하는 일에 맞는 권한만 줍니다. 백업이면 `pg_read_all_data`, 상태를 보는 일이면 `pg_monitor`가 있습니다.", f"ALTER ROLE {ident(name)} NOSUPERUSER;")
        if bosses:
            return
        for power, said in SERVER.items():
            if power in over:
                line = next((ln for r in over for p, _a, ln, _f in self.parents.get(r, ()) if p == power), role.line)
                self.tell(MIDDLE if "read" in power else HIGH, "데이터베이스에서 서버의 파일이나 명령을 다룸", line, f"{name}: {power} ({said})", "이 계정으로 SQL을 한 줄 넣을 수 있으면 데이터베이스 서버를 통째로 빼앗습니다. PostgreSQL의 문서도 관리자나 다름없다고 적고 있습니다.", "권한을 거둡니다. 파일은 앱에서 `COPY ... FROM STDIN`으로 넣습니다.", f"REVOKE {power} FROM {ident(name)};")
        if "createrole" in role.marks:
            self.tell(MIDDLE, "다른 계정을 만들고 바꿀 수 있음", role.line, role.shown, "새 계정을 만들어 숨어들 수 있습니다. PostgreSQL 15까지는 관리자가 아닌 모든 계정의 비밀번호를 바꾸고, 스스로에게 거의 모든 권한을 줄 수 있습니다.", "계정을 만드는 일은 관리자만 합니다.", f"ALTER ROLE {ident(name)} NOCREATEROLE;")
        if "bypass" in role.marks:
            self.tell(MIDDLE if self.policies else LOW, "행 보안을 지나치는 계정", role.line, role.shown, "표마다 정한 행 보안(RLS)이 이 계정에는 걸리지 않습니다. 앱이 이 계정을 쓰면 남의 행까지 보입니다.", "백업처럼 꼭 필요한 계정만 남깁니다.", f"ALTER ROLE {ident(name)} NOBYPASSRLS;")
        if "copy" in role.marks:
            self.tell(LOW, "데이터를 통째로 복제할 수 있는 계정", role.line, role.shown, "표의 권한과 관계없이 데이터 전체를 다른 서버로 받아 갈 수 있습니다.", "복제와 백업에만 쓰는 계정인지 보고, `pg_hba.conf`에서 접속할 컴퓨터를 정합니다.")
        if re.match(r"\d{4}-\d\d-\d\d", role.until) and role.until[:10] < date.today().isoformat():
            self.tell(LOW, "기간이 지난 계정이 남아 있음", role.line, role.shown, "기간은 비밀번호에만 걸립니다. `pg_hba.conf`에서 비밀번호를 묻지 않는 곳(`trust`, `peer`, 인증서)으로는 여전히 들어옵니다.", "쓰지 않으면 들어오지 못하게 하고, 가진 것을 넘긴 뒤 지웁니다.", f"ALTER ROLE {ident(name)} NOLOGIN;")
        for parent, admin, line, _flows in self.parents.get(name, ()):
            if admin:
                self.tell(LOW, "받은 권한을 남에게 넘길 수 있음", line, f"{name}: {parent} (ADMIN)", "이 계정이 뚫리면 공격자가 다른 계정에도 같은 권한을 주어 남겨 둡니다.", "넘길 일이 없으면 거둡니다.", f"REVOKE ADMIN OPTION FOR {ident(parent)} FROM {ident(name)};")

    def look_apps(self):
        for line, row in self.by["now"]:
            role = self.roles.get(row["usename"])
            if not role or TOOLS.match(row.get("application_name", "")) or not row["client_addr"] and row["usename"] == "postgres" and not row.get("application_name"):
                continue
            shown = f"{role.name}  보낸 곳 {row['client_addr'] or '같은 컴퓨터'} {row.get('application_name', '')}"
            if any("super" in self.roles[r].marks for r in self.over(role.name) if r in self.roles):
                self.tell(HIGH, "앱이 관리자 계정으로 접속해 있음", line, shown, "앱에 SQL 인젝션이 하나만 있어도 모든 데이터베이스를 잃고, 서버에서 명령까지 실행됩니다.", "앱의 계정을 따로 만들어 쓰는 표의 권한만 줍니다. 아래의 고친 예를 보세요.")
            mine = [f"{s}.{t}" for (s, t), owner in self.owners.items() if owner == role.name]
            if mine and "super" not in role.marks:
                self.tell(LOW, "앱의 계정이 표의 주인임", role.line, f"{role.name}: {', '.join(mine[:5])}", "주인은 표를 지우고 모양을 바꿀 수 있고, 행 보안도 걸리지 않습니다(`FORCE ROW LEVEL SECURITY`를 켜지 않으면).", "표를 만들고 바꾸는 역할을 따로 두고, 앱에는 읽고 쓰는 권한만 줍니다.")

    def look_lists(self):
        for line, schema, name, kind, given in self.lists:
            for who, what, _by in given:
                shown = f"{schema}.{name}  {who or 'PUBLIC'}={what}"
                if not who and kind != "sequence":
                    writes = [said for letter, said in WRITES.items() if letter in what]
                    if writes:
                        self.tell(HIGH, "모든 계정이 고칠 수 있는 표", line, f"{shown}  ({', '.join(writes)})", "이름 없이 `=`로 시작하는 줄은 PUBLIC, 곧 모든 계정입니다. 읽기만 하라고 만든 계정도, 앞으로 만들 계정도 이 표를 고칩니다.", "거두고, 쓰는 계정에만 줍니다.", f"REVOKE ALL ON {ident(schema)}.{ident(name)} FROM PUBLIC;")
                    elif "r" in what:
                        self.tell(MIDDLE, "모든 계정이 읽을 수 있는 표", line, shown, "이름 없이 `=`로 시작하는 줄은 PUBLIC, 곧 모든 계정입니다. 다른 일을 하려고 만든 계정으로도 읽힙니다.", "거두고, 쓰는 계정에만 줍니다.", f"REVOKE ALL ON {ident(schema)}.{ident(name)} FROM PUBLIC;")
                elif who and "*" in what and who != self.owners.get((schema, name), _by):
                    self.tell(LOW, "받은 권한을 남에게 넘길 수 있음", line, shown, "이 계정이 뚫리면 공격자가 다른 계정에도 같은 권한을 주어 남겨 둡니다.", "넘길 일이 없으면 거둡니다.", f"REVOKE GRANT OPTION FOR ALL ON {ident(schema)}.{ident(name)} FROM {ident(who)};")
        for line, row in self.by["schema"]:
            for who, what, _by in acl(row["access privileges"]):
                if not who and "C" in what:
                    self.tell(MIDDLE, "모든 계정이 스키마에 무엇이든 만들 수 있음", line, f"{row['name']}  PUBLIC={what}", "공격자가 같은 이름의 함수나 표를 미리 만들어 두면, 관리자가 이름만 적어 부를 때 그것이 관리자의 권한으로 실행됩니다. PostgreSQL 14까지는 `public`이 처음부터 이렇습니다.", "거둡니다. 옛 서버에서 판을 올려도 저절로 바뀌지 않습니다.", f"REVOKE CREATE ON SCHEMA {ident(row['name'])} FROM PUBLIC;")
        for line, row in self.by["default"]:
            for who, what, _by in acl(row["access privileges"]):
                if not who and KOREAN.get(row["type"], row["type"]) == "table" and re.search(r"[rawdD]", what):
                    self.tell(HIGH if re.search(r"[awdD]", what) else MIDDLE, "앞으로 만들 표까지 모두에게 엶", line, f"{row['owner']}가 {row.get('schema') or '모든 스키마'}에 만드는 표  PUBLIC={what}", "지금 표의 권한을 고쳐도, 새로 만드는 표는 만들 때마다 다시 모든 계정에 열립니다.", "처음 권한을 거두고, 이미 만든 표도 하나씩 고칩니다.", f"ALTER DEFAULT PRIVILEGES FOR ROLE {ident(row['owner'])}{' IN SCHEMA ' + ident(row['schema']) if row.get('schema') else ''} REVOKE ALL ON TABLES FROM PUBLIC;")

    def look_rows(self, logins):
        tables = [t for t in self.lists if t[3] != "sequence"]
        for role in logins[:100]:
            over = self.over(role.name)
            if any("super" in self.roles[r].marks for r in over if r in self.roles):
                said, verdict = "관리자. 모든 표와 서버의 명령", "괜찮음" if role.name == "postgres" else "살펴보기"
            else:
                reads, writes = sum(self.can(role.name, t, "r") for t in tables), sum(any(self.can(role.name, t, x) for x in WRITES) for t in tables)
                said, verdict = f"표 {len(tables)}개 가운데 {reads}개 읽기, {writes}개 쓰기" if tables else "표의 목록이 없음", "살펴보기" if SERVER.keys() & over or role.marks & {"createrole", "bypass"} else "괜찮음"
            self.rows.append((clean(role.name)[:60], said + (f" ({role.until[:10]}까지)" if role.until else ""), verdict))
        if not self.roles:
            self.notes.append("계정의 목록(`\\du`)이 없습니다. 함께 넣으면 관리자 계정과, 계정마다 몇 개의 표에 닿는지 봅니다.")
        if self.lists and not self.owners:
            self.notes.append("표의 주인을 모릅니다. 주인만 닿는 표는 권한 칸이 비어 있어서 셀 수 없으니, `\\dt`의 결과도 함께 넣으세요.")
        if not self.lists:
            self.notes.append("표의 권한(`\\dp`)이 없습니다. 함께 넣으면 계정마다 몇 개의 표에 닿는지 셉니다.")
        self.notes.append("누가 어디에서 접속할 수 있는지는 `pg_hba.conf`가 정합니다. 그 파일은 '서버 코드 검사'에 넣으면 봅니다.")


@dataclass
class Account:
    user: str
    host: str
    line: int
    empty: bool = False
    grants: list = field(default_factory=list)  # (권한, 대상, 넘길 수 있음, 줄)
    socket: bool = False
    locked: bool = False
    tls: bool = False
    seen: bool = False

    @property
    def name(self):
        return f"'{self.user}'@'{self.host}'"

    @property
    def inside(self):
        return self.host.lower() in ("localhost", "127.0.0.1", "::1")

    @property
    def anywhere(self):
        return self.host in ("%", "%.%.%.%", "0.0.0.0/0.0.0.0")

    def everywhere(self):
        """모든 데이터베이스에 걸친 권한의 이름."""
        return {p for powers, target, _give, _line in self.grants if target == "*.*" for p in powers}


class Mysql(Look):
    def __init__(self, tables, text):
        super().__init__()
        self.accounts, self.roles, self.now = {}, set(), []
        for t in tables:
            heads = set(t.heads)
            if {"user", "host", "plugin"} <= heads:
                for line, row in t.rows:
                    one = self.account(row["user"], row["host"], line)
                    secret = row.get("password", row.get("authentication_string", ""))
                    one.seen, one.empty = True, secret in ("empty", "") and ("password" in row or "authentication_string" in row)
                    one.socket, one.locked = one.socket or bool(SOCKETS.search(row["plugin"])), row.get("account_locked", "").upper() == "Y"
                    if row.get("is_role", "").upper() == "Y" or not row["host"]:
                        self.roles.add(row["user"])
            elif {"user", "host", "db"} <= heads:
                self.now += t.rows
        for no, line in enumerate(text.split("\n")[:MAX_LINES], 1):
            if "GRANT" not in line[:12].upper():
                continue
            line = line[:6000].rstrip(" |")
            if m := GRANT.match(line):
                powers = {re.sub(r"\s*\(.*", "", p).strip().upper() for p in re.split(r",(?![^()]*\))", m[1])}
                one = self.account(m[m.lastindex - 2], m[m.lastindex - 1], no)
                rest = m[m.lastindex]
                one.grants.append((powers, m[2].replace("`", ""), "GRANT OPTION" in rest.upper(), no))
                one.socket = one.socket or bool(SOCKETS.search(re.sub(r"'[^']*'", "", rest)))
                one.tls = one.tls or bool(re.search(r"REQUIRE\s+(?:SSL|X509|SUBJECT|ISSUER|CIPHER)", rest, re.I))
            elif m := JOINED.match(line):
                self.roles |= set(re.findall(r"(?:^|,\s{0,9})[`'\"]([^`'\"]{1,80})", m[1]))

    def account(self, user, host, line):
        return self.accounts.setdefault((user, host.lower()), Account(user, host, line))

    def look(self):
        used = {(row["user"], re.sub(r":\d+$", "", row["host"])) for _line, row in self.now}
        for one in list(self.accounts.values())[:500]:
            if one.user in self.roles or one.locked or OWN.fullmatch(one.user):
                continue
            self.look_account(one)
            powers = one.everywhere()
            whole = "ALL PRIVILEGES" in powers or {"SUPER", "FILE", "CREATE USER"} <= powers
            said = "모든 데이터베이스의 관리자" if whole else ", ".join(sorted({t.split(".")[0] for p, t, _g, _l in one.grants if t != "*.*" and "@" not in t and p - {"USAGE"}})[:4]) or ("모든 데이터베이스의 일부 권한" if powers - {"USAGE"} else "권한 없음" if one.grants else "권한 목록이 없음")
            self.rows.append((clean(one.name)[:80], said, "괜찮음" if whole and one.inside and one.user in ("root", "mysql") or not whole and not one.anywhere and one.user and not self.no_password(one) else "살펴보기"))
        for line, row in self.now:
            host = re.sub(r":\d+$", "", row["host"])
            if row["user"] == "root" and host.lower() not in ("localhost", "127.0.0.1", "::1", "") and used:
                self.tell(HIGH, "앱이 관리자 계정으로 접속해 있음", line, f"{row['user']}  보낸 곳 {host}", "앱에 SQL 인젝션이 하나만 있어도 모든 데이터베이스를 잃습니다. 파일을 쓰는 권한까지 있어 서버를 빼앗기기도 합니다.", "앱의 계정을 따로 만들어 쓰는 데이터베이스의 권한만 줍니다. 아래의 고친 예를 보세요.")
        if not any(a.grants for a in self.accounts.values()):
            self.notes.append("권한(`SHOW GRANTS`)이 없습니다. 함께 넣으면 계정마다 무엇을 할 수 있는지 봅니다.")
        if not any(a.seen for a in self.accounts.values()):
            self.notes.append("계정 목록(`mysql.user`)이 없습니다. 비밀번호 없는 계정이 있는지는 `SHOW GRANTS`만으로는 알 수 없습니다.")
        elif self.roles:
            self.notes.append("다른 계정에 준 역할은 빼고 보았습니다.")

    def no_password(self, one):
        return one.seen and one.empty and not one.socket

    def look_account(self, one):
        powers, root = one.everywhere(), one.inside and one.user in ("root", "mysql")
        whole = "ALL PRIVILEGES" in powers or {"SUPER", "FILE", "CREATE USER"} <= powers
        line = next((ln for _p, t, _g, ln in one.grants if t == "*.*"), one.line)
        where = "어디서나" if one.anywhere else one.host
        if self.no_password(one):
            self.tell(HIGH, "비밀번호 없는 계정", one.line, f"{one.name}  (비어 있음)", "이름만 대면 들어옵니다. " + ("인터넷에 닿는 서버라면 몇 분 안에 찾아냅니다." if one.anywhere else "같은 컴퓨터의 어떤 프로그램이든 이 계정이 됩니다."), "비밀번호를 정하거나 지웁니다. 같은 컴퓨터에서만 쓰면 운영체제의 계정으로 확인하는 방식(`auth_socket`, MariaDB는 `unix_socket`)도 있습니다.", f"ALTER USER {one.name} IDENTIFIED BY '길고 무작위인 값';")
        if not one.user:
            self.tell(MIDDLE, "이름 없는 계정", one.line, one.name, "어떤 이름을 대도 이 계정으로 들어옵니다. 같은 컴퓨터에서는 `'이름'@'%'`보다 먼저 골라져서, 맞는 비밀번호를 넣어도 로그인이 안 되는 일도 생깁니다.", "지웁니다.", f"DROP USER {one.name};")
        if whole and not root:
            self.tell(HIGH if not one.inside else MIDDLE, "모든 데이터베이스의 관리자인 계정", line, f"{one.name}  접속하는 곳: {where}", "이 계정으로 들어오면 모든 데이터베이스를 읽고 지우고, 새 관리자를 만들고, 서버의 파일까지 다룹니다.", "하는 일에 맞는 데이터베이스와 권한만 줍니다.", f"REVOKE ALL PRIVILEGES, GRANT OPTION FROM {one.name};\nGRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO {one.name};")
        elif not root:
            if "FILE" in powers:
                self.tell(HIGH, "데이터베이스에서 서버의 파일이나 명령을 다룸", line, f"{one.name}  FILE ON *.*", "`LOAD_FILE()`로 서버의 파일을 읽고 `INTO OUTFILE`로 씁니다. 웹 폴더에 쓸 수 있으면 웹셸이 됩니다. `secure_file_priv`가 폴더를 막고 있는지도 보세요.", "거둡니다.", f"REVOKE FILE ON *.* FROM {one.name};")
            if power := sorted((powers & RUN_IT) - {"FILE"}):
                self.tell(MIDDLE, "관리자나 다름없는 권한이 있음", line, f"{one.name}  {', '.join(power[:5])}", "이 권한으로 다른 계정을 만들거나 설정을 바꾸고, 남의 이름으로 프로그램을 만들어 모든 권한을 얻습니다.", "거둡니다.", f"REVOKE {', '.join(power[:5])} ON *.* FROM {one.name};")
            if "SELECT" in powers and not one.inside:
                self.tell(MIDDLE, "모든 데이터베이스를 읽는 계정", line, f"{one.name}  SELECT ON *.*", "다른 앱의 자료와, `mysql.user`에 있는 모든 계정의 비밀번호 해시까지 읽습니다.", "읽을 데이터베이스를 적습니다.", f"REVOKE SELECT ON *.* FROM {one.name};\nGRANT SELECT ON shop.* TO {one.name};")
            for got, target, _give, no in one.grants:
                base = target.split(".")[0].lower()
                if base == "mysql" and got & {"ALL PRIVILEGES", "INSERT", "UPDATE", "DELETE"}:
                    self.tell(HIGH, "권한표를 직접 고칠 수 있음", no, f"{one.name}  {', '.join(sorted(got))} ON {target}", "`mysql` 데이터베이스에는 모든 계정의 권한과 비밀번호 해시가 있습니다. 한 줄을 고치면 관리자가 됩니다.", "거둡니다.", f"REVOKE {', '.join(sorted(got))} ON {target} FROM {one.name};")
                elif base == "mysql" and "SELECT" in got:
                    self.tell(MIDDLE, "비밀번호 해시를 읽을 수 있음", no, f"{one.name}  SELECT ON {target}", "모든 계정의 비밀번호 해시를 가져가서 맞혀 볼 수 있습니다.", "거둡니다.", f"REVOKE SELECT ON {target} FROM {one.name};")
                elif got == {"ALL PRIVILEGES"} and target.endswith(".*") and target != "*.*":
                    self.tell(LOW, "표를 지우고 바꾸는 권한까지 있음", no, f"{one.name}  ALL ON {target}", "앱은 대개 읽고 쓰기만 합니다. SQL 인젝션이 되면 표를 통째로 지울 수 있습니다.", "앱에는 네 가지만 주고, 표를 바꾸는 계정은 따로 둡니다.", f"REVOKE ALL PRIVILEGES ON {target} FROM {one.name};\nGRANT SELECT, INSERT, UPDATE, DELETE ON {target} TO {one.name};")
        if one.anywhere and not whole:
            self.tell(MIDDLE, "어디서나 접속할 수 있는 계정", one.line, one.name + (" REQUIRE SSL" if one.tls else ""), "`%`는 모든 주소입니다. 비밀번호가 새어 나가면 인터넷의 누구든 쓰고, 서버가 바깥에 열려 있으면 비밀번호를 끝없이 맞혀 봅니다.", "앱이 도는 컴퓨터의 주소로 바꿉니다. 이름을 바꿔도 비밀번호와 권한은 그대로 남습니다.", f"RENAME USER {one.name} TO '{one.user}'@'10.0.0.5';")
        if not whole and not root and any(give and "@" not in target for _p, target, give, _l in one.grants):
            no, target = next((ln, t) for _p, t, give, ln in one.grants if give and "@" not in t)
            self.tell(LOW, "받은 권한을 남에게 넘길 수 있음", no, f"{one.name}  WITH GRANT OPTION ON {target}", "이 계정이 뚫리면 공격자가 다른 계정에도 같은 권한을 주어 남겨 둡니다.", "넘길 일이 없으면 거둡니다.", f"REVOKE GRANT OPTION ON {target} FROM {one.name};")


def ident(name):
    """SQL에 적을 이름. 소문자, 숫자, 밑줄이 아니면 큰따옴표로 감싼다."""
    return name if re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name) else '"' + clean(name)[:63].replace('"', '""') + '"'


def kind_of(text, tables=None):
    heads = [set(t.heads) for t in (tables if tables is not None else tables_of(text[:200_000]))]
    if any({"role name", "attributes"} <= h or {"access privileges"} <= h or {"rolname", "password_kind"} <= h for h in heads):
        return "postgres"
    if any({"user", "host", "plugin"} <= h for h in heads) or any((m := GRANT.match(row[:6000])) and not row.rstrip().endswith(";") and m[0] for row in text[:200_000].split("\n")[:4000] if "GRANT" in row[:12]):
        return "mysql"
    return ""


def is_dbgrant(text):
    """psql의 권한 목록이나 mysql의 계정 목록, SHOW GRANTS의 결과인가."""
    return bool(re.search(r"(?i)role name|access privileges|롤 이름|액세스 권한|password_kind|GRANT |\bplugin\b", text[:200_000])) and bool(kind_of(text))


def look_dbgrant(text):
    text = text[:MAX_TEXT].replace("\0", "").replace("\r", "").replace("\ufeff", "")
    tables = tables_of(text)
    kind = kind_of(text, tables)
    if not kind:
        raise ValueError("데이터베이스의 계정이나 권한 목록을 찾지 못했습니다. 아래 명령의 결과를 표의 머리글까지 그대로 넣어 주세요.")
    look = Postgres(tables) if kind == "postgres" else Mysql(tables, text)
    look.look()
    return Looked(look.rows, sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), look.notes)


def sample_dbgrant():
    """보기. 이름은 지어냈고 모양은 psql 16의 것이다."""
    return """\
                             List of roles
 Role name |                         Attributes                         
-----------+------------------------------------------------------------
 batch     | Bypass RLS
 postgres  | Superuser, Create role, Create DB, Replication, Bypass RLS
 report    | 
 shop      | Superuser

                          List of role grants
 Role name |         Member of         |   Options    | Grantor  
-----------+---------------------------+--------------+----------
 batch     | pg_execute_server_program | INHERIT, SET | postgres
(1 row)

                                      List of schemas
  Name  |       Owner       |           Access privileges            |      Description       
--------+-------------------+----------------------------------------+------------------------
 public | pg_database_owner | pg_database_owner=UC/pg_database_owner+| standard public schema
        |                   | =UC/pg_database_owner                  | 
(1 row)

          List of relations
 Schema |  Name   | Type  |  Owner   
--------+---------+-------+----------
 public | coupons | table | postgres
 public | members | table | postgres
(2 rows)

                                    Access privileges
 Schema |  Name   | Type  |     Access privileges     | Column privileges | Policies 
--------+---------+-------+---------------------------+-------------------+----------
 public | coupons | table | postgres=arwdDxt/postgres+|                   | 
        |         |       | =arwdDxt/postgres         |                   | 
 public | members | table | postgres=arwdDxt/postgres+|                   | 
        |         |       | report=r/postgres         |                   | 
(2 rows)

           Default access privileges
  Owner   | Schema | Type  | Access privileges 
----------+--------+-------+-------------------
 postgres | public | table | =arwdDxt/postgres
(1 row)

 usename | client_addr | application_name | count 
---------+-------------+------------------+-------
 shop    | 10.0.0.5    | shop-web         |     8
(1 row)
"""


def register(app):
    @app.route("/tools/dbgrant", methods=["GET", "POST"])
    def dbgrant_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_dbgrant(sample_dbgrant() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("dbgrant_tool.html", looked=looked, error=error, postgres=POSTGRES, mysql=MYSQL, good=GOOD)
