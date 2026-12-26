"""데이터베이스의 계정과 권한 살펴보기."""

import re
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import dbgrant_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code
from lab.dbgrant_tool import Postgres, acl, is_dbgrant, look_dbgrant, sample_dbgrant, tables_of
from lab.key_tool import letters
from lab.regex_check import LOOKS, judge

APP, BOSS, SERVER, MAKER, BYPASS, COPY, PUBLIC_W, PUBLIC_R, LATER, SCHEMA, PASS_ON, MINE, GONE, NOPASS, MD5 = "앱이 관리자 계정으로 접속해 있음", "관리자 계정이 더 있음", "데이터베이스에서 서버의 파일이나 명령을 다룸", "다른 계정을 만들고 바꿀 수 있음", "행 보안을 지나치는 계정", "데이터를 통째로 복제할 수 있는 계정", "모든 계정이 고칠 수 있는 표", "모든 계정이 읽을 수 있는 표", "앞으로 만들 표까지 모두에게 엶", "모든 계정이 스키마에 무엇이든 만들 수 있음", "받은 권한을 남에게 넘길 수 있음", "앱의 계정이 표의 주인임", "기간이 지난 계정이 남아 있음", "비밀번호를 정하지 않은 계정", "옛 방식(md5)으로 저장한 비밀번호"
EMPTY, NAMELESS, WHOLE, POWER, READS, TABLE, HASHES, DROPS, ANY = "비밀번호 없는 계정", "이름 없는 계정", "모든 데이터베이스의 관리자인 계정", "관리자나 다름없는 권한이 있음", "모든 데이터베이스를 읽는 계정", "권한표를 직접 고칠 수 있음", "비밀번호 해시를 읽을 수 있음", "표를 지우고 바꾸는 권한까지 있음", "어디서나 접속할 수 있는 계정"
HASH = letters(40, 65).upper()
# 진짜 PostgreSQL 16.16이 내보낸 것
REAL = """\
                             List of roles
 Role name |                         Attributes                         
-----------+------------------------------------------------------------
 app       | 
 batch     | Create DB, Replication, Bypass RLS                        +
           | 3 connections
 nopass    | 
 old       | Password valid until 2024-01-01 00:00:00+00
 oldhash   | 
 postgres  | Superuser, Create role, Create DB, Replication, Bypass RLS
 report    | Create role
 staff     | Cannot login
 web       | Superuser

                          List of role grants
 Role name |         Member of         |       Options       | Grantor  
-----------+---------------------------+---------------------+----------
 app       | pg_read_all_data          | ADMIN, INHERIT, SET | postgres
 app       | staff                     | INHERIT, SET        | postgres
 report    | pg_execute_server_program | INHERIT, SET        | postgres
(3 rows)

                                                   List of databases
   Name    |  Owner   | Encoding | Locale Provider | Collate |  Ctype  | ICU Locale | ICU Rules |   Access privileges   
-----------+----------+----------+-----------------+---------+---------+------------+-----------+-----------------------
 postgres  | postgres | UTF8     | libc            | C.UTF-8 | C.UTF-8 |            |           | 
 shop      | postgres | UTF8     | libc            | C.UTF-8 | C.UTF-8 |            |           | =CTc/postgres        +
           |          |          |                 |         |         |            |           | postgres=CTc/postgres
 template0 | postgres | UTF8     | libc            | C.UTF-8 | C.UTF-8 |            |           | =c/postgres          +
           |          |          |                 |         |         |            |           | postgres=CTc/postgres
 template1 | postgres | UTF8     | libc            | C.UTF-8 | C.UTF-8 |            |           | =c/postgres          +
           |          |          |                 |         |         |            |           | postgres=CTc/postgres
(4 rows)

                                       List of schemas
  Name  |       Owner       |           Access privileges            |      Description       
--------+-------------------+----------------------------------------+------------------------
 public | pg_database_owner | pg_database_owner=UC/pg_database_owner+| standard public schema
        |                   | =UC/pg_database_owner                  | 
 내부   | postgres          | postgres=UC/postgres                  +| 
        |                   | =UC/postgres                           | 
(2 rows)

          List of relations
 Schema |  Name   | Type  |  Owner   
--------+---------+-------+----------
 public | coupons | table | postgres
 public | members | table | postgres
 public | orders  | table | postgres
(3 rows)

                                      Access privileges
 Schema |  Name   |   Type   |     Access privileges     |  Column privileges  |  Policies   
--------+---------+----------+---------------------------+---------------------+-------------
 public | coupons | table    |                           | id:                +| p:         +
        |         |          |                           |   report=r/postgres |   (u): true
 public | members | table    | postgres=arwdDxt/postgres+|                     | 
        |         |          | =r/postgres              +|                     | 
        |         |          | app=r*/postgres           |                     | 
 public | orders  | table    | postgres=arwdDxt/postgres+|                     | 
        |         |          | =arwdDxt/postgres        +|                     | 
        |         |          | app=arw/postgres          |                     | 
 public | s1      | sequence | postgres=rwU/postgres    +|                     | 
        |         |          | app=U/postgres            |                     | 
 public | v1      | view     |                           |                     | 
(5 rows)

           Default access privileges
  Owner   | Schema | Type  | Access privileges 
----------+--------+-------+-------------------
 postgres | public | table | =arwdDxt/postgres
(1 row)

 usename  | client_addr | application_name | count 
----------+-------------+------------------+-------
 postgres |             | psql             |     1
(1 row)

 rolname  | password_kind 
----------+---------------
 postgres | none
 web      | scram
 app      | scram
 report   | scram
 old      | scram
 nopass   | none
 batch    | scram
 oldhash  | md5
(8 rows)

"""
# 진짜 MariaDB 10.11.14가 내보낸 것. 해시 자리는 실행할 때 지어낸 값으로 채운다
MARIA = """\
+-------------+-----------+-----------------------+----------+
| User        | Host      | plugin                | password |
+-------------+-----------+-----------------------+----------+
| mariadb.sys | localhost | mysql_native_password | empty    |
| root        | localhost | mysql_native_password | invalid  |
| mysql       | localhost | mysql_native_password | invalid  |
| web         | %         | mysql_native_password | set      |
| app         | 10.0.0.5  | mysql_native_password | set      |
| report      | %         | mysql_native_password | empty    |
|             | localhost | mysql_native_password | empty    |
| app2        | 10.0.0.%  | mysql_native_password | set      |
| old         | localhost | mysql_native_password | set      |
| backup      | localhost | mysql_native_password | set      |
| staff       |           |                       | empty    |
| tls         | %         | mysql_native_password | set      |
+-------------+-----------+-----------------------+----------+
+------+-----------+------+----------+
| user | host      | db   | count(*) |
+------+-----------+------+----------+
| root | localhost | NULL |        1 |
+------+-----------+------+----------+
GRANT SELECT, FILE ON *.* TO `report`@`%`
GRANT USAGE ON *.* TO `tls`@`%` IDENTIFIED BY PASSWORD '*%s' REQUIRE SSL
GRANT ALL PRIVILEGES ON *.* TO `web`@`%` IDENTIFIED BY PASSWORD '*%s' WITH GRANT OPTION
GRANT USAGE ON *.* TO `app2`@`10.0.0.%` IDENTIFIED BY PASSWORD '*%s'
GRANT ALL PRIVILEGES ON `shop`.* TO `app2`@`10.0.0.%`
GRANT UPDATE ON `mysql`.* TO `app2`@`10.0.0.%`
GRANT `staff` TO `app`@`10.0.0.5`
GRANT USAGE ON *.* TO `app`@`10.0.0.5` IDENTIFIED BY PASSWORD '*%s'
GRANT SELECT, INSERT, UPDATE, DELETE ON `shop`.* TO `app`@`10.0.0.5`
GRANT SELECT (`id`) ON `shop`.`members` TO `app`@`10.0.0.5`
GRANT USAGE ON *.* TO ``@`localhost`
GRANT SELECT, RELOAD, PROCESS, LOCK TABLES ON *.* TO `backup`@`localhost` IDENTIFIED BY PASSWORD '*%s'
GRANT USAGE ON *.* TO `mariadb.sys`@`localhost`
GRANT SELECT, DELETE ON `mysql`.`global_priv` TO `mariadb.sys`@`localhost`
GRANT ALL PRIVILEGES ON *.* TO `mysql`@`localhost` IDENTIFIED VIA mysql_native_password USING 'invalid' OR unix_socket WITH GRANT OPTION
GRANT PROXY ON ''@'%' TO 'mysql'@'localhost' WITH GRANT OPTION
GRANT USAGE ON *.* TO `old`@`localhost` IDENTIFIED BY PASSWORD '*%s'
GRANT `staff` TO `root`@`localhost` WITH ADMIN OPTION
GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost` IDENTIFIED VIA mysql_native_password USING 'invalid' OR unix_socket WITH GRANT OPTION
GRANT PROXY ON ''@'%' TO 'root'@'localhost' WITH GRANT OPTION
""".replace("%s", HASH)


def titles(text):
    return {f.title: f.severity for f in look_dbgrant(text).findings}


def test_real_postgres():
    looked = look_dbgrant(REAL)
    assert {f.title: f.severity for f in looked.findings} == {SERVER: "높음", PUBLIC_W: "높음", LATER: "높음", BYPASS: "중간", MAKER: "중간", BOSS: "중간", PUBLIC_R: "중간", SCHEMA: "중간", PASS_ON: "낮음", COPY: "낮음", GONE: "낮음", NOPASS: "낮음", MD5: "낮음"}
    rows = {r[0]: r[1:] for r in looked.rows}
    assert rows["app"] == ("표 4개 가운데 4개 읽기, 1개 쓰기", "괜찮음") and "staff" not in rows and rows["web"][1] == "살펴보기" and rows["postgres"][1] == "괜찮음"
    assert is_dbgrant(REAL) and tool_for_text(REAL) == "dbgrant_tool"


def test_real_maria():
    looked = look_dbgrant(MARIA)
    assert {f.title: f.severity for f in looked.findings} == {WHOLE: "높음", EMPTY: "높음", SERVER: "높음", TABLE: "높음", READS: "중간", ANY: "중간", NAMELESS: "중간", DROPS: "낮음"}
    proof = {f.title: " ".join(f.proof) for f in looked.findings}
    assert "'report'@'%'" in proof[EMPTY] and "root" not in proof[EMPTY] and "staff" not in proof[EMPTY] and "'backup'" not in str(proof)
    assert ("'root'@'localhost'", "모든 데이터베이스의 관리자", "괜찮음") in looked.rows


LIST = " Schema | Name | Type  |  Access privileges  | Column privileges | Policies \n--------+------+-------+---------------------+-------------------+----------\n"
ROLES = " Role name | Attributes \n-----------+------------\n"
NOW = " usename | client_addr | application_name | count \n---------+-------------+------------------+-------\n"


@pytest.mark.parametrize("text, expected", [
    (LIST + " public | a | table | kim=arwdDxt/kim+|  | \n | | | shop=arw/kim | | \n", {}), (LIST + " public | a | table | =r/kim | | \n", {PUBLIC_R: "중간"}), (LIST + " public | a | view | =d/kim | | \n", {PUBLIC_W: "높음"}), (LIST + " public | a | sequence | =rwU/kim | | \n", {}), (LIST + " public | a | table | | | \n", {}),
    (LIST + " public | a | table | shop=r*/kim | | \n", {PASS_ON: "낮음"}), (LIST + ' public | a | table | "a b"=r/"k m" | | \n', {}),
    (ROLES + " postgres | Superuser \n shop | \n", {}), (ROLES + " shop | Superuser \n", {BOSS: "중간"}), (ROLES + " shop | Superuser, Cannot login \n", {}), (ROLES + " shop | Bypass RLS \n", {BYPASS: "낮음"}), (ROLES + " shop | Password valid until 2999-01-01 00:00:00+00 \n", {}),
    (ROLES + " shop | Superuser \n\n" + NOW + " shop | 10.0.0.5 | web | 3 \n", {BOSS: "중간", APP: "높음"}), (ROLES + " shop | Superuser \n\n" + NOW + " shop | 10.0.0.5 | psql | 3 \n", {BOSS: "중간"}), (ROLES + " postgres | Superuser \n\n" + NOW + " postgres | | | 1 \n", {}), (ROLES + " postgres | Superuser \n\n" + NOW + " postgres | 10.0.0.5 | | 1 \n", {APP: "높음"}),
    (ROLES + " shop | \n\n" + NOW + " shop | 10.0.0.5 | web | 3 \n\n Schema | Name | Type | Owner \n--------+------+------+-------\n public | a | table | shop \n", {MINE: "낮음"}),
    (" Role name | Attributes | Member of \n-----------+------------+-----------\n boss | Superuser, Cannot login | {} \n kim | | {boss} \n lee | | {pg_read_server_files} \n", {BOSS: "중간", SERVER: "중간"}),
    ("  롤 이름  | 속성 \n-----------+------------\n shop | 슈퍼유저, 롤 만들기 \n batch | RLS 통과 \n", {BOSS: "중간", BYPASS: "낮음"}),
    ("GRANT USAGE ON *.* TO `a`@`10.0.0.5`\nGRANT SELECT, INSERT ON `shop`.* TO `a`@`10.0.0.5`", {}), ("GRANT ALL PRIVILEGES ON *.* TO 'root'@'localhost' WITH GRANT OPTION", {}), ("GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION", {WHOLE: "높음"}), ("GRANT ALL PRIVILEGES ON *.* TO `ops`@`localhost`", {WHOLE: "중간"}),
    ("GRANT SELECT ON `mysql`.`user` TO `a`@`10.0.0.5`", {HASHES: "중간"}), ("GRANT CREATE USER ON *.* TO `a`@`10.0.0.5`", {POWER: "중간"}), ("| GRANT SELECT ON `shop`.* TO `a`@`%` |", {ANY: "중간"}), ("GRANT SELECT (`id`, `name`), INSERT ON `shop`.`t` TO `a`@`h` WITH GRANT OPTION", {PASS_ON: "낮음"}),
    ("User\tHost\tplugin\tpassword\na\tlocalhost\tauth_socket\tempty\nb\tlocalhost\tcaching_sha2_password\tset\n", {}), ("User\tHost\tplugin\tpassword\na\tlocalhost\tcaching_sha2_password\tempty\n", {EMPTY: "높음"}), ("user\thost\tplugin\tpassword\taccount_locked\nr\t%\tcaching_sha2_password\tempty\tY\n", {}),
    ("GRANT `staff`@`%` TO `app`@`10.0.0.5`\nGRANT SELECT ON `shop`.* TO `staff`@`%`", {}),
])
def test_findings(text, expected):
    assert titles(text) == expected


# 진짜 PostgreSQL의 has_table_privilege와 무작위 권한 6,000개를 견준 뒤 남긴 모양
def test_who_can():
    text = """\
 Role name | Attributes 
-----------+------------
 a | 
 b | 
 c | Superuser
 own | 

 Role name | Member of | Options | Grantor 
-----------+-----------+---------+---------
 a | b | INHERIT, SET | postgres
 b | own | SET | postgres
 own | pg_read_all_data | INHERIT, SET | postgres

 Schema | Name | Type | Owner 
--------+------+------+-------
 public | t | table | own
 public | u | table | b

""" + LIST + " public | t | table | | | \n public | u | table | b=arwdDxt/b+| | \n | | | own=w/b | | \n"
    one = Postgres(tables_of(text))
    t, u = one.lists
    assert [one.can("own", t, x) for x in "rw"] == [True, True] and [one.can("b", t, x) for x in "rw"] == [False, False] and one.can("c", t, "d")  # b는 own의 권한을 저절로 물려받지 않는다
    assert one.can("a", u, "d") and one.can("own", u, "r") and one.can("own", u, "w") and not one.can("own", u, "d")
    assert acl('=r/kim\n"a=b"=r*w/"k ""q"" m"') == [("", "r", "kim"), ("a=b", "r*w", 'k "q" m')]


def test_secrets_and_page(client):  # noqa: F811
    page = send(client, "/tools/dbgrant", text=MARIA).get_data(as_text=True).split("</textarea>", 1)[1]
    assert HASH not in page and WHOLE in page and HASH not in send(client, "/tools/dbgrant", text=f"GRANT SELECT ON *.* TO `a`@`%` IDENTIFIED BY '{HASH}'").get_data(as_text=True).split("</textarea>", 1)[1]
    assert APP in send(client, "/tools/dbgrant", sample="1").get_data(as_text=True) and "찾지 못했습니다" in send(client, "/tools/dbgrant", text="안녕").get_data(as_text=True)
    assert tool_for_text(sample_dbgrant()) == "dbgrant_tool" == tool_for_file("grants.txt", MARIA.encode())


@pytest.mark.parametrize("text", ["", "안녕", "GRANT ALL ON shop.* TO 'a'@'%';\n", "a | b\n--+--\n1 | 2\n", "user\thost\nkim\tpc\n", "GRANT SELECT ON orders TO shop;"])
def test_other_text(text):
    assert not is_dbgrant(text)


def test_nothing_explodes():
    for name, rule in vars(dbgrant_tool).items():
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, name
    chain = ROLES + "".join(f" r{i} | \n" for i in range(900)) + "\n Role name | Member of | Options \n-----------+-----------+---------\n" + "".join(f" r{i} | r{j} | INHERIT, SET \n" for i in range(900) for j in (i + 1, (i * 7) % 900)) + "\n" + LIST + "".join(f" public | t{i} | table | r{i}=r/x | | \n" for i in range(900))
    start = time.time()
    for text in (chain, LIST + " a | b | table | " + "=" * 90000 + " | | \n", "GRANT " + "`a`, " * 60000 + "TO `a`@`b`", "GRANT " + "SELECT, " * 40000 + "ON *.* TO `a`@`b`", "\n".join(f"GRANT SELECT ON `d`.* TO `u{i}`@`%`" for i in range(9000)), "+--" * 90000, "--+--\n" * 9000, LIST + ("x +| +| +| +| +| +\n" * 8000)):
        look_dbgrant(text) if is_dbgrant(text) else None
    assert time.time() - start < 8


# ---- 코드 검사: 값을 따로 넘길 수 없는 명령 ----

CODES = {
    "python": '@app.post("/a")\ndef a():\n    v = request.form["v"]\n    db.execute(f"{0}{{v}}")\n', "java": 'void doGet(HttpServletRequest req, HttpServletResponse resp) {{\n  String v = req.getParameter("v");\n  statement.execute("{0}" + v);\n}}\n', "js": 'app.post("/a", async (req, res) => {{\n  const v = req.body.v;\n  await db.query(`{0}${{v}}`);\n}});\n',
    "go": 'func a(w http.ResponseWriter, r *http.Request) {{\n\tv := r.FormValue("v")\n\tdb.Exec("{0}" + v)\n}}\n', "php": '<?php\n$v = $_POST["v"];\n$db->query("{0}$v");\n', "ruby": 'def a\n  v = params[:v]\n  conn.execute("{0}#{{v}}")\nend\n', "cs": 'app.MapPost("/a", (HttpRequest request) => {{\n  var v = request.Form["v"].ToString();\n  db.Execute($"{0}{{v}}");\n}});\n',
}


@pytest.mark.parametrize("lang", CODES)
@pytest.mark.parametrize("start", ["SET ROLE ", "GRANT SELECT ON orders TO ", "CREATE USER ", "ALTER TABLE x ADD COLUMN ", "TRUNCATE ", "SET app.tenant = "])
def test_commands_that_take_no_placeholders(lang, start):
    assert [i.severity for i in check_code(CODES[lang].format(start), lang=lang).issues if i.key == "sqli"] == ["높음"]


def test_quiet_in_migrations():
    assert not check_code('def up\n  names.each { |name| execute "DROP INDEX #{name}" }\nend\n', lang="ruby").issues and not check_code('async function up(db, table) {\n  await db.query("ALTER TABLE " + table + " ADD COLUMN a int");\n}\n', lang="js").issues


@pytest.mark.parametrize("row, found", [("GRANT ALL ON orders TO PUBLIC;", True), ("GRANT INSERT, UPDATE ON orders TO public;", True), ("GRANT SELECT ON orders TO PUBLIC;", False), ("GRANT ALL ON SCHEMA public TO PUBLIC;", False), ("GRANT ALL ON orders TO public_api;", False), ("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO PUBLIC;", True), ("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO shop;", False)])
def test_sql_public(row, found):
    assert ("dbgrant" in {i.key for i in check_code(row + "\n", lang="sql").issues}) == found
