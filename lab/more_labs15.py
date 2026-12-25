"""추가 실습 15차: 계정 존재 확인, 탭내빙, 2차 SQL 인젝션, LDAP 인젝션.

메일·새 탭·디렉터리 서버는 흉내다. 2차 SQL 인젝션만 요청마다 새로 만드는 메모리 DB에서 진짜 SQL을 실행한다.
"""

import re
import sqlite3
import time

from flask import render_template, request

from lab import lessons

# ---- 계정 존재 확인 ----

MEMBERS = {"alice", "minsu", "admin"}
ME = "alice"
SAME_ANSWER = "가입된 아이디라면 재설정 메일을 보냈습니다."


def find_account_unsafe(name: str) -> str:
    """일부러 취약하게: 있는 아이디와 없는 아이디의 답이 다르다."""
    if name not in MEMBERS:
        return "가입되지 않은 아이디입니다."
    return "재설정 메일을 보냈습니다(흉내)."


def find_account_safe(name: str) -> str:
    """안전하게: 어느 쪽이든 같은 답을 한다. 메일은 있는 아이디에만 보낸다."""
    if name in MEMBERS:
        pass  # 실제로는 여기서 메일 보내기를 대기열에 넣는다(응답 시간도 같게)
    return SAME_ANSWER


# ---- 탭내빙 ----

SHOP = "https://shop.example/board"
REL_UNSAFE = "opener"
REL_SAFE = "noopener noreferrer"
OPENER_RE = re.compile(
    r"""(?:window\.)?opener\.location(?:(?:\.href)?\s*=\s*(["'])(?P<set>https?://[^"'\s]+)\1"""
    r"""|\.(?:replace|assign)\(\s*(["'])(?P<call>https?://[^"'\s]+)\3\s*\))\s*;?""")


def original_tab(rel: str, script: str) -> str:
    """새로 열린 사이트가 script를 실행한 뒤, 원래 탭에 떠 있는 주소. 스크립트는 읽기만 하고 실행하지 않는다."""
    if "opener" not in rel.split():
        return SHOP  # window.opener가 null이라 원래 탭을 건드릴 수 없다
    found = OPENER_RE.fullmatch(script.strip())
    return (found["set"] or found["call"]) if found else SHOP


# ---- 2차 SQL 인젝션 ----

NAME_TAKEN = "이미 있는 이름입니다."
SQL_FAILED = "SQL 오류가 났습니다."


def _accounts_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    if hasattr(db, "setlimit"):  # Python 3.11 이상
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 100_000)
    db.execute("CREATE TABLE accounts (name TEXT PRIMARY KEY, password TEXT)")
    db.executemany("INSERT INTO accounts VALUES (?, 'old')", [("admin",), ("minsu",)])
    deadline = time.monotonic() + 0.5
    db.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
    return db


def join_and_change(name: str, safe: bool):
    """name으로 가입한 뒤 '내 비밀번호 바꾸기'를 누른다. (실행한 SQL, 비밀번호가 바뀐 계정들, 오류)."""
    db = _accounts_db()
    try:
        try:
            # 가입은 두 버전 모두 안전하다. 이름은 글자 그대로 저장된다.
            db.execute("INSERT INTO accounts VALUES (?, 'old')", (name,))
        except sqlite3.IntegrityError:
            return None, [], NAME_TAKEN
        saved = db.execute("SELECT name FROM accounts WHERE rowid = last_insert_rowid()").fetchone()[0]
        try:
            if safe:
                sql = "UPDATE accounts SET password = 'new' WHERE name = ?"
                db.execute(sql, (saved,))
            else:
                sql = f"UPDATE accounts SET password = 'new' WHERE name = '{saved}'"
                db.execute(sql)
        except (sqlite3.Error, sqlite3.Warning):
            return sql, [], SQL_FAILED
        changed = [row[0] for row in db.execute("SELECT name FROM accounts WHERE password != 'old'")]
        return sql, changed, None
    finally:
        db.close()


# ---- LDAP 인젝션 ----

DIRECTORY = [
    {"uid": "alice", "password": "alice-pass"},
    {"uid": "admin", "password": "S3cret-admin!"},
]
LDAP_ESCAPES = {"\\": r"\5c", "*": r"\2a", "(": r"\28", ")": r"\29", "\0": r"\00"}


def ldap_escape(value: str) -> str:
    """검색식에서 뜻이 있는 글자를 역슬래시와 16진수로 바꾼다."""
    return "".join(LDAP_ESCAPES.get(ch, ch) for ch in value)


def _value_pattern(value: str):
    """`*`는 아무 글자, `\\2a` 같은 표기는 그 글자 자체로 읽는 정규식을 만든다."""
    parts = []
    for piece in re.findall(r"\\[0-9a-fA-F]{2}|.", value, re.S):
        if piece == "\\":
            raise ValueError("잘못된 역슬래시")
        if piece == "*":
            parts.append(".*")
        else:
            parts.append(re.escape(chr(int(piece[1:], 16)) if len(piece) == 3 else piece))
    # 연달아 나온 *는 하나와 같다(느린 정규식 방지).
    return re.compile(re.sub(r"(?:\.\*)+", ".*", "".join(parts)), re.S)


def _parse(text: str, pos: int):
    """LDAP 검색식 하나를 읽어 (판정 함수, 다음 위치)를 돌려준다. &, |, !, 같음만 지원한다."""
    if text[pos:pos + 1] != "(":
        raise ValueError("여는 괄호가 없음")
    pos += 1
    kind = text[pos:pos + 1]
    if kind and kind in "&|!":
        pos += 1
        children = []
        while text[pos:pos + 1] == "(":
            child, pos = _parse(text, pos)
            children.append(child)
        if text[pos:pos + 1] != ")" or (kind == "!" and len(children) != 1):
            raise ValueError("괄호가 맞지 않음")
        test = {"&": lambda e: all(c(e) for c in children),
                "|": lambda e: any(c(e) for c in children),
                "!": lambda e: not children[0](e)}[kind]
        return test, pos + 1
    end = text.find(")", pos)
    name, equals, value = text[pos:end].partition("=")
    if end < 0 or not equals or "(" in value or not re.fullmatch(r"[A-Za-z]+", name):
        raise ValueError("조건을 읽을 수 없음")
    pattern = _value_pattern(value)
    return (lambda e: name.lower() in e and bool(pattern.fullmatch(e[name.lower()]))), end + 1


def ldap_search(text: str):
    """가짜 디렉터리에서 검색식에 맞는 사람의 uid 목록. 식이 틀리면 ValueError."""
    test, end = _parse(text, 0)
    if end != len(text):
        raise ValueError("식 뒤에 글자가 남음")
    return [entry["uid"] for entry in DIRECTORY if test(entry)]


def filter_unsafe(uid: str, password: str) -> str:
    """일부러 취약하게: 입력을 검색식에 그대로 끼워 넣는다."""
    return f"(&(uid={uid})(password={password}))"


def filter_safe(uid: str, password: str) -> str:
    """안전하게: 특수 문자를 글자로 바꿔 넣는다."""
    return f"(&(uid={ldap_escape(uid)})(password={ldap_escape(password)}))"


def ldap_login(text: str):
    """(로그인된 uid 또는 None, 보여 줄 말)."""
    try:
        found = ldap_search(text)
    except ValueError:
        return None, "검색식이 올바르지 않습니다."
    if not found:
        return None, "로그인 실패"
    return found[0], f"로그인 성공: {found[0]}"


def register(app, query, missions):
    def enum(safe):
        name = request.args.get("name", "").strip().lower()[:30]
        result = (find_account_safe if safe else find_account_unsafe)(name) if name else None
        if not safe and name in MEMBERS and name != ME:
            missions.solve("enum")
        return render_template("enum.html", safe=safe, name=name, result=result, lesson=lessons.ENUM)

    def tabnab(safe):
        script = request.args.get("script", "").strip()[:200]
        rel = REL_SAFE if safe else REL_UNSAFE
        tab = original_tab(rel, script) if script else None
        if tab and tab != SHOP and not safe:
            missions.solve("tabnab")
        return render_template("tabnab.html", safe=safe, script=script, rel=rel, tab=tab, shop=SHOP,
                               lesson=lessons.TABNAB)

    def secondsql(safe):
        name = request.args.get("name", "").strip()[:40]
        sql, changed, error = join_and_change(name, safe) if name else (None, [], None)
        if not safe and "admin" in changed:
            missions.solve("secondsql")
        return render_template("secondsql.html", safe=safe, name=name, sql=sql, changed=changed,
                               error=error, lesson=lessons.SECONDSQL)

    def ldap(safe):
        uid = request.args.get("uid", "")[:60]
        password = request.args.get("password", "")[:60]
        text = user = result = None
        if uid:
            text = (filter_safe if safe else filter_unsafe)(uid, password)
            user, result = ldap_login(text)
            if not safe and user == "admin" and password != "S3cret-admin!":
                missions.solve("ldap")
        return render_template("ldap.html", safe=safe, uid=uid, password=password, text=text,
                               result=result, lesson=lessons.LDAP)

    for key, view in (("enum", enum), ("tabnab", tabnab), ("secondsql", secondsql), ("ldap", ldap)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
