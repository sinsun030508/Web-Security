"""SQL 파일 검사: Supabase와 PostgreSQL의 행 보안(RLS), 함수 안에서 만드는 SQL, 넓은 권한, 적어 둔 비밀번호.

Supabase에서는 브라우저가 데이터베이스를 바로 부르므로 행 보안이 곧 서버의 권한 확인이다. 행 보안은 Supabase에서 쓰는 파일로 보일 때만 살핀다.
"""

import re
from bisect import bisect_right

from lab.code_base import PLACEHOLDER, Problems
from lab.code_other import blank

TOKEN = re.compile(r"--[^\n]*|/\*(?:(?!\*/).)*(?:\*/|\Z)|'(?:''|[^'])*(?:'|\Z)|\$(\w*)\$|;", re.S)
SUPABASE = re.compile(r"\bauth\.(?:uid|jwt|role|users)\b|\bto\s+(?:anon|authenticated|service_role)\b|\bstorage\.(?:objects|buckets)\b|\bsupabase\b", re.I)
NAME = r"(?:\"?(\w+)\"?\s*\.\s*)?\"?(\w+)\"?"
TABLE = re.compile(rf"\s*create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?{NAME}\s*(?:\(|as\b|partition\b|inherits\b)", re.I)
SECURE = re.compile(rf"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{NAME}\s+(?:enable|force)\s+row\s+level\s+security", re.I)
UNSECURE = re.compile(rf"\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{NAME}\s+disable\s+row\s+level\s+security", re.I)
POLICY = re.compile(rf"\s*create\s+policy\s+(?:\"[^\"]{{1,200}}\"|\w+)\s+on\s+{NAME}", re.I)
FOR = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.I)
TO = re.compile(r"\bto\s+([\w\", ]{1,200}?)\s*(?=\busing\b|\bwith\b|$)", re.I)
CONDITION = re.compile(r"\b(using|with\s+check)\s*\(", re.I)
LOGGED_IN = re.compile(r"\(*(?:select)?\(*auth\.(?:role\(\)\)?\)*='authenticated'|uid\(\)\)*isnotnull)\)*", re.I)
FUNCTION = re.compile(rf"\s*create\s+(?:or\s+replace\s+)?(?:function|procedure)\s+{NAME}\s*\(", re.I)
DEFINER = re.compile(r"\bsecurity\s+definer\b", re.I)
SEARCH_PATH = re.compile(r"\bset\s+\"?search_path\"?\s*(?:=|to\b)", re.I)
VIEW = re.compile(rf"\s*create\s+(?:or\s+replace\s+)?(?:recursive\s+)?view\s+{NAME}([^;]{{0,300}}?)\bas\b", re.I)
EXECUTE = re.compile(r"\bexecute\s+(?!function\b|procedure\b|on\b|immediate\s+stmt)(?:immediate\s+)?([^;]{1,5000}?)(?=;|\binto\b|\busing\b|\bloop\b|\bexecute\b|\Z)", re.I)
MSSQL = re.compile(r"\bexec(?:ute)?\s*\(\s*([^;]{1,3000}?)\)\s*(?:;|$)", re.I | re.M)
ASSIGN = re.compile(r"(?:\bset\s+)?(@?\w+)\s*:?=\s*([^;]{1,5000})", re.I)
SAFE_PART = re.compile(r"\b(?:quote_ident|quote_literal|quote_nullable|quotename)\s*\((?:[^()]|\([^()]{0,200}\)){0,300}\)", re.I)
CASTED = re.compile(r"\b\w+\s*::\s*(?:regclass|regtype|int\w*|bigint|uuid|numeric|date|boolean)\b", re.I)
FORMAT = re.compile(r"\bformat\s*\(\s*(?:e)?'((?:''|[^'])*)'\s*(?:,|\))", re.I)
DEFAULTS = re.compile(r"\s*alter\s+default\s+privileges\s[^;]{0,300}?\bgrant\s[^;]{1,300}?\son\s+tables\s+to\s[^;]{0,300}?\bpublic\b", re.I)
GRANT = re.compile(r"\s*grant\s+(\S.{0,500}?)\son\s+(\S.{0,300}?)\sto\s+(\S.{0,300})", re.I | re.S)
ACCOUNT = re.compile(r"\s*(?:create|alter)\s+(?:user|role|login)\b|\s*grant\b|\s*set\s+password\b", re.I)
WORD = re.compile(r"\b(?:identified\s+(?:with\s+\w+\s+)?by|(?:encrypted\s+)?password)\s*(?:=\s*)?(?:N?)'((?:''|[^'\n]){1,200})'", re.I)
SHELL = re.compile(r"\bsp_configure\s+N?'xp_cmdshell'\s*,\s*1|\bcopy\b[^;]{1,300}\b(?:from|to)\s+program\b|\bsys_exec\b|\binto\s+(?:outfile|dumpfile)\b", re.I)
WEAK_HASH = re.compile(r"\b(?:md5|sha1|sha|sha2|digest|hashbytes)\s*\([^()]{0,100}\b\w*(?:password|passwd|pwd)\b"
                       r"|\binsert\s+into\s+[\w.\"`]{1,80}\s*\([^()]{0,300}\b(?:password|passwd|pwd)\w{0,10}\b[^()]{0,300}\)\s*(?:values\s*\(|select\b)[^;]{0,300}?\b(?:md5|sha1|hashbytes)\s*\(", re.I)
PRIVATE = re.compile(r"(?i)\w*(?:users?|members?|accounts?|customers?|profiles?|orders?|payments?|invoices?|messages?|chats?|tokens?|secrets?|keys?|address(?:es)?|contacts?|inquir\w+|subscriptions?)")
TEXT_TYPE = re.compile(r"(?:text|(?:n?var)?char\w*|character varying|name|citext|json\w*)\b", re.I)
DDL = re.compile(r"[^']{0,60}'\s*(?:create|alter|drop|grant|revoke|refresh|truncate|comment|vacuum|analyze|set)\b", re.I)
GOOD = {
    "norls": "alter table public.orders enable row level security;\ncreate policy \"내 주문만\" on public.orders for select to authenticated\n  using ((select auth.uid()) = user_id);",
    "rlsopen": "create policy \"내 글만 고친다\" on public.posts for update to authenticated\n  using ((select auth.uid()) = user_id)\n  with check ((select auth.uid()) = user_id);",
    "rlsmeta": "using ((select auth.jwt()) -> 'app_metadata' ->> 'role' = 'admin')  -- app_metadata는 서버만 바꿀 수 있다",
    "definer": "create function public.close_order(id bigint) returns void\nlanguage sql security definer set search_path = ''\nas $$ update public.orders set closed = true where orders.id = close_order.id and user_id = (select auth.uid()) $$;",
    "rlsview": "create view public.order_list with (security_invoker = true) as\n  select id, title from public.orders;",
    "sqli": "execute format('select count(*) from %I where name = $1', table_name) into total using given;",
    "mssql": "EXEC sp_executesql N'SELECT * FROM users WHERE name = @name', N'@name nvarchar(50)', @name = @name;",
    "publicgrant": "REVOKE ALL ON orders FROM PUBLIC;  -- PUBLIC은 앞으로 만들 계정까지 모두다\nGRANT SELECT, INSERT, UPDATE ON orders TO shop;",
    "dbgrant": "GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'10.0.0.5';",
    "anongrant": "grant select on public.products to anon;\ngrant select, insert on public.orders to authenticated;  -- 행 보안도 켠다",
    "secret": "CREATE USER 'shop'@'10.0.0.5' IDENTIFIED BY RANDOM PASSWORD;  -- 나온 값은 비밀번호 보관함에 둔다",
    "storage": "crypt(given, gen_salt('bf', 12))  -- pgcrypto의 bcrypt. 되도록 앱에서 해시한다",
    "dbshell": "EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;",
}


def split(text):
    """(주석을 지운 글, [(문장의 시작, 끝)]). 따옴표와 `$$` 안의 세미콜론에서는 끊지 않는다."""
    out, rows, at, last, begin = [], [], 0, 0, 0
    while m := TOKEN.search(text, at):
        at = m.end()
        if m[0] == ";":
            rows.append((begin, m.start()))
            begin = at
        elif m[0][:2] in ("--", "/*"):
            out += [text[last:m.start()], blank(m[0])]
            last = at
        elif m[0][0] == "$":
            end = text.find(m[0], at)
            end = len(text) if end < 0 else end
            # 함수의 본문은 SQL이므로 그 안의 주석도 지운다.
            body = re.sub(r"--[^\n]*|/\*(?:(?!\*/).)*\*/|'(?:''|[^'\n])*'", lambda n: n[0] if n[0][0] == "'" else blank(n[0]), text[at:end], flags=re.S)
            out += [text[last:at], body]
            last = end
            at = min(len(text), end + len(m[0]))
    rows.append((begin, len(text)))
    return "".join([*out, text[last:]]), rows


def until_close(text, at):
    """여는 괄호 다음부터 짝이 맞는 닫는 괄호까지."""
    depth = 1
    for m in re.compile(r"'(?:''|[^'])*'|[()]").finditer(text, at, at + 3_000):
        depth += {"(": 1, ")": -1}.get(m[0], 0)
        if not depth:
            return text[at:m.start()]
    return text[at:at + 3_000]


class Sql:
    def __init__(self, text, out):
        self.out = out
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.whole, rows = split(text)
        self.supabase = bool(SUPABASE.search(self.whole))
        self.secured = {m[2].lower() for m in SECURE.finditer(self.whole)}
        self.looped = bool(re.search(r"\bexecute\b[^;]{0,300}\benable\s+row\s+level\s+security", self.whole, re.I))
        self.glued_names = {m[1].lower() for m in ASSIGN.finditer(self.whole) if m[1][0] == "@" and re.search(r"'\s*\+\s*@\w+", SAFE_PART.sub("0", m[2]))} if "@" in self.whole else set()
        self.granted = self.open_tables(rows)
        for begin, end in rows:
            row = self.whole[begin:end]
            lead = len(row) - len(row.lstrip())
            if row.strip():
                self.statement(row[:200_000], begin, begin + lead)

    def add(self, key, position, severity, unsure=False, good=""):
        self.out.add(key, bisect_right(self.starts, position), severity, unsure, good or GOOD[key])

    def open_tables(self, rows):
        found = set()
        for begin, end in rows:
            if (m := GRANT.match(self.whole, begin, end)) and re.search(r"\b(?:anon|authenticated|public)\b", m[3], re.I):
                found |= {n.lower() for n in re.findall(r"(\w+)\"?\s*(?=,|$)", m[2])} | ({"*"} if re.search(r"\ball\s+tables\b", m[2], re.I) else set())
        return found

    def statement(self, row, begin, at):
        if self.supabase:
            self.row_security(row, begin, at)
        if (m := FUNCTION.match(row)) or re.match(r"\s*do\b", row, re.I):
            self.function(row, begin, m)
        if (m := DEFINER.search(row)) and FUNCTION.match(row) and not SEARCH_PATH.search(row):
            self.add("definer", begin + m.start(), "중간")
        if DEFAULTS.match(row):  # 앞으로 만들 표의 처음 권한
            self.add("dbgrant", at, "중간", False, "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;")
        if (m := GRANT.match(row)):
            what, where, whom = m.groups()
            everything = re.match(r"all\b", what, re.I)
            if re.search(r"\bpublic\s*(?:$|with\b|,)", whom.rstrip(" ;\n"), re.I) and re.search(r"(?i)\b(?:all|insert|update|delete|truncate)\b", what) and not re.match(r"(?:schema|sequence|all\s+(?:sequences|functions|procedures|routines)|function|procedure|routine|database|type|domain|language|foreign|large|tablespace)\b", where, re.I):
                self.add("dbgrant", at, "중간", False, GOOD["publicgrant"])
            elif everything and re.search(r"@\s*['\"`]%['\"`]", whom) or everything and re.match(r"\*\s*\.\s*\*", where) and not re.search(r"@\s*['\"`]?localhost", whom):
                self.add("dbgrant", at, "중간")
            elif self.supabase and everything and re.search(r"\banon\b", whom, re.I) and not re.search(r"\b(?:schema|sequences?|functions?|routines)\b", re.sub(r"\bin\s+schema\b.*", "", where, flags=re.I | re.S), re.I):
                self.add("dbgrant", at, "중간", False, GOOD["anongrant"])
            elif not self.supabase and everything and re.match(r"all\s+tables\s+in\s+schema\b", where, re.I) and not re.search(r"admin|owner|migrat|postgres|service_role|root|dba", whom, re.I):
                self.add("dbgrant", at, "낮음", True, "GRANT SELECT, INSERT, UPDATE ON orders TO shop;\nGRANT SELECT ON products TO shop;")
        if ACCOUNT.match(row):
            for m in WORD.finditer(row):
                if not PLACEHOLDER.match(m[1]) and not re.fullmatch(r"(?i)\w*(?:password|passwd|changeme|change_me|secret)\w*|\*.*|:\w+|\$\{?\w+\}?|%s", m[1]):
                    self.out.secrets.add(m[1])
                    self.add("secret", begin + m.start(), "높음")
        for key, pattern, severity in (("dbshell", SHELL, "높음"), ("storage", WEAK_HASH, "중간")):
            for m in pattern.finditer(row):
                self.add(key, begin + m.start(), severity)
        if "@" in row:
            for m in MSSQL.finditer(row):
                if not DDL.match(m[1]) and (re.search(r"'\s*\+\s*@\w+|@\w+\s*\+\s*N?'", SAFE_PART.sub("0", m[1])) or m[1].strip().lower() in self.glued_names):
                    self.add("sqli", begin + m.start(), "높음", False, GOOD["mssql"])

    def row_security(self, row, begin, at):
        if (m := TABLE.match(row)) and (m[1] or "public").lower() == "public" and not self.looped:
            name = m[2].lower()
            if name not in self.secured:
                shown = name in self.granted or "*" in self.granted
                self.add("norls", at, "높음" if shown else "중간")
        if UNSECURE.match(row):
            self.add("norls", at, "높음")
        if m := POLICY.match(row):
            self.policy(row[m.end():], begin + m.end(), at, m[2])
        if (m := VIEW.match(row)) and (m[1] or "public").lower() == "public" and self.secured and not re.search(r"security_invoker\s*(?:=\s*(?:true|on|1|'on'|'true'))?\s*[,)]", m[3], re.I) \
                and not re.search(rf"\balter\s+view\s+(?:if\s+exists\s+)?(?:\w+\.)?\"?{m[2]}\"?\s+set\s*\(\s*security_invoker", self.whole, re.I):
            if self.secured & {n.lower() for n in re.findall(r"\b(?:from|join)\s+(?:\"?public\"?\.)?\"?(\w+)", row, re.I)}:
                self.add("rlsview", at, "중간")

    def policy(self, row, shift, at, table):
        kind = m[1].lower() if (m := FOR.search(row)) else "all"
        whom = m[1].lower() if (m := TO.search(re.sub(r"'[^']*'", "''", row.split("(")[0]))) else "public"
        if re.fullmatch(r"[\s\",]*(?:service_role|postgres|supabase_\w+|dashboard_user)[\s\",]*", whom) or re.search(r"\bas\s+restrictive\b", row, re.I):
            return
        for m in CONDITION.finditer(row):
            inside = until_close(row, m.end())
            place = shift + m.start()
            if re.search(r"\b(?:raw_)?user_meta(?:_)?data\b", inside, re.I):
                self.add("rlsmeta", place, "높음")
            plain = re.sub(r"\s+", "", inside)
            everyone, logged = re.fullmatch(r"\(*(?:true|1=1)\)*", plain, re.I), LOGGED_IN.fullmatch(plain)
            if not everyone and not logged:
                continue
            anyone = everyone and "authenticated" not in whom
            if kind == "select" or m[1].lower() == "using" and kind == "all" and re.search(r"\bwith\s+check\s*\(", row, re.I):
                if PRIVATE.fullmatch(table):  # 공개 프로필처럼 일부러 연 것일 수 있다
                    self.add("rlsopen", place, "낮음")
            elif kind == "insert":
                if anyone:
                    self.add("rlsopen", place, "낮음")
            elif m[1].lower() == "using" or not re.search(r"\busing\s*\(", row, re.I):
                self.add("rlsopen", place, "높음" if anyone else "중간")

    def function(self, row, begin, head):
        given, numbers = set(), set()
        if head:
            for part in re.split(r",(?![^()]*\))", until_close(row, head.end())):
                if m := re.match(r"\s*(?:in\s+|inout\s+|variadic\s+)?\"?(@?\w+)\"?\s+(?:as\s+)?([\w ]+)", part, re.I):
                    (given if TEXT_TYPE.match(m[2]) else numbers).add(m[1].lower())
        hot = set()
        body = row[head.end():] if head else row
        for m in ASSIGN.finditer(body):
            if m[1][0] != "@" and self.glued(m[2], given | hot, numbers) == 2:
                hot.add(m[1].lower())
        for m in EXECUTE.finditer(body):
            value = m[1].strip()
            level = 2 if value.lower() in hot else self.glued(value, given | hot, numbers)
            if level:
                self.add("sqli", begin + (head.end() if head else 0) + m.start(), "높음" if level == 2 else "중간", level == 1)

    @staticmethod
    def glued(value, given, numbers):
        """2: 함수가 받은 글자를 이어 붙임, 1: 모르는 값을 이어 붙임, 0: 따로 넘기거나 고정된 값."""
        if not re.search(r"\b(?:select|insert|update|delete|drop|alter|create|call|refresh|from|where)\b", value, re.I):
            return 0
        rest = CASTED.sub("0", SAFE_PART.sub("0", value))
        parts = set()
        if m := FORMAT.search(rest):
            places = re.findall(r"%(?:\d+\$)?-?\d*([sIL])", m[1])
            args = [a.strip().lower() for a in re.split(r",(?![^()]*\))", rest[m.end():].rsplit(")", 1)[0])]
            parts = {a for kind, a in zip(places, args) if kind == "s"}
        if "||" in rest or re.search(r"\bconcat\s*\(", rest, re.I):
            parts |= {w.lower() for w in re.findall(r"(?<![\w.'])[A-Za-z_]\w*(?![\w(.])", re.sub(r"'(?:''|[^'])*'", " ", rest)) if w.lower() not in ("format", "concat", "null", "e", "and", "or")}
        if parts & given:
            return 2
        if DDL.search(value):
            return 0  # 표나 역할의 이름은 대개 이 파일이 정한다
        return int(any(re.fullmatch(r"\w+", p) and not re.fullmatch(r"\d+", p) for p in parts - numbers) and not re.search(r"(?i)table|column|schema|partition|index|view|name|seq|oid|suffix|prefix", " ".join(parts)))


def looks_like_sql(text) -> bool:
    return bool(re.match(r"\s*(?:(?:--[^\n]*(?:\n|\Z)|/\*(?:(?!\*/)[\s\S])*\*/)\s*)*(?:create\s+(?:or\s+replace\s+)?(?:temp\w*\s+|unlogged\s+|unique\s+|materialized\s+)?(?:table|policy|function|procedure|view|user|role|database|schema|extension|index|type|trigger|login)|alter\s+(?:table|user|role|database|login)|grant\s+[\w ,]+\s+on|begin\s*;|insert\s+into\s+[\w.\"`]+|exec\s+sp_configure)\b", text, re.I))


def check(text) -> Problems:
    out = Problems(text, "sql")
    Sql(text, out)
    return out
