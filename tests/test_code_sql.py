"""SQL 파일 검사."""

import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code

TABLE = "create table public.posts (id bigint, owner uuid references auth.users);\n"
SAFE = TABLE + "alter table public.posts enable row level security;\n"


def found(text, name="a.sql"):
    result = check_code(text, name)
    assert not result.error and result.lang == "sql"
    return [(i.key, i.severity) for i in sorted(result.issues, key=lambda i: i.line)]


def test_row_security_is_checked_only_for_supabase():
    assert found(TABLE) == [("norls", "중간")] and found(SAFE) == [] and found("create table posts (id int);") == []
    assert found(TABLE + "grant select on public.posts to anon;") == [("norls", "높음")]
    assert found(TABLE.replace("public.", "private.")) == [] and found(SAFE + "alter table posts disable row level security;") == [("norls", "높음")]
    assert found("-- " + TABLE) == []


@pytest.mark.parametrize("policy, key, severity", [
    ("for select using (true)", "", ""), ("using (true)", "rlsopen", "높음"), ("for update to authenticated using (true)", "rlsopen", "중간"), ("for insert with check (true)", "rlsopen", "낮음"),
    ("for insert to authenticated with check (true)", "", ""), ("for all to service_role using (true)", "", ""), ("for delete using ((select auth.uid()) = owner)", "", ""),
    ("for delete to authenticated using (auth.uid() is not null)", "rlsopen", "중간"), ("for delete using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')", "rlsmeta", "높음"),
    ("for delete using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')", "", ""),
])
def test_policies(policy, key, severity):
    assert found(f'{SAFE}create policy "p" on public.posts {policy};') == ([(key, severity)] if key else [])


@pytest.mark.parametrize("body, severity", [
    ("execute 'select * from a where b = ''' || word || '''';", "높음"), ("sql := 'select * from a where b = ' || word;\n execute sql;", "높음"), ("execute format('select * from a where b = %s', word);", "높음"),
    ("execute format('select * from a where b = %L', word);", ""), ("execute 'select * from a where b = ' || quote_literal(word);", ""), ("execute 'select * from a where b = $1' using word;", ""),
    ("-- execute 'select ' || word;\n null;", ""), ("execute 'select * from a where b = ' || amount;", ""),
])
def test_sql_made_in_a_function(body, severity):
    text = f"create function f(word text, amount int) returns void language plpgsql as $$\nbegin\n {body}\nend $$;"
    assert found(text) == ([("sqli", severity)] if severity else [])


@pytest.mark.parametrize("text, keys", [
    ("create function f() returns int language sql security definer as $$ select 1 $$;", ["definer"]), ("create function f() returns int language sql security definer set search_path = '' as $$ select 1 $$;", []),
    ("CREATE USER 'a'@'%' IDENTIFIED BY 'pX93kd02ks';", ["secret"]), ("CREATE USER 'a'@'%' IDENTIFIED BY '<비밀번호>';", []), ("GRANT ALL PRIVILEGES ON *.* TO 'a'@'%';", ["dbgrant"]), ("CREATE ROLE a; GRANT ALL ON ALL TABLES IN SCHEMA public TO a;", ["dbgrant"]), ("GRANT ALL ON ALL TABLES IN SCHEMA public TO app_owner;", []), ("GRANT ALL ON shop.* TO 'a'@'localhost';", []),
    ("CREATE PROCEDURE f @name nvarchar(50) AS BEGIN\nEXEC('SELECT * FROM a WHERE b = ''' + @name + '''');\nEND;", ["sqli"]), ("CREATE PROCEDURE f @t sysname AS BEGIN\nEXEC('ALTER TABLE a DROP CONSTRAINT ' + @t);\nEND;", []),
    ("CREATE PROCEDURE f @name nvarchar(50) AS BEGIN\nDECLARE @q nvarchar(max);\nSET @q = 'SELECT * FROM a WHERE b = ' + @name;\nEXEC(@q);\nEND;", ["sqli"]),
    ("CREATE TABLE a (b int);\nEXEC sp_configure 'xp_cmdshell', 1;", ["dbshell"]), ("CREATE TABLE a (b int);\nUPDATE users SET password = MD5(password);", ["storage"]),
    ("INSERT INTO a VALUES ('execute; grant all on *.* to x');", []),
    (SAFE + "create view v as select id from posts;", ["rlsview"]), (SAFE + "create view v with (security_invoker = true) as select id from posts;", []),
])
def test_statements(text, keys):
    assert [k for k, _ in found(text)] == keys


def test_sample_broken_and_large_files():
    assert tool_for_text(SAMPLES["sql"]) == "code_checker"
    issues = check_code(SAMPLES["sql"]).issues
    assert {i.key for i in issues} == {"norls", "rlsopen", "rlsmeta", "definer", "sqli", "rlsview", "dbgrant", "secret"} and all(i.good and i.why for i in issues)
    assert "3f9c1e77" not in " ".join(i.source for i in issues)
    dice, text = random.Random(8), SAMPLES["sql"] + SAFE
    for _ in range(150):
        a, b = sorted(dice.randrange(len(text)) for _ in range(2))
        check_code(text[:a] + text[b:], "a.sql")
    for piece in ("'", "$$", "(", ";", "/*", "--\n", "execute ", "execute 'select ' || a;\n", "create table a (b int);\n", "create policy a on b using (", "using (", "a := 'select ' || a;\n", "grant all on a to anon;\n", "set @a = '' + @a ", "exec(", "''", "format('%s', a) "):
        for head in (SAFE, "create function f(a text) returns void as $$ "):
            start = time.time()
            check_code(head + piece * (200_000 // len(piece)), "a.sql")
            assert time.time() - start < 6, piece
