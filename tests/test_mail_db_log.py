"""메일 서버 기록과 데이터베이스 기록. Postfix 3.8.6, Dovecot 2.3.21, PostgreSQL 16, MariaDB 10.11을 돌려 나온 줄로 형식을 맞췄다."""

import io

from test_code_check import client, send  # noqa: F401

from lab import db_log, mail_log
from lab.any_tool import tool_for_text
from lab.db_log import look_db, pg_line, shape
from lab.mail_log import look_mail, mail_lines, wrong_line
from lab.together import look_together

POSTFIX = """\
Dec 26 05:15:29 mail1 postfix/smtpd[30443]: connect from localhost[127.0.0.1]
Dec 26 05:15:31 mail1 postfix/smtpd[30443]: warning: localhost[127.0.0.1]: SASL LOGIN authentication failed: (reason unavailable), sasl_username=kim@shop.example
Dec 26 05:15:24 mail1 postfix/smtpd[30443]: NOQUEUE: reject: RCPT from localhost[127.0.0.1]: 454 4.7.1 <c@x.example>: Relay access denied; from=<z@bad.example> to=<c@x.example> proto=ESMTP helo=<vm>
Dec 26 05:15:35 mail1 postfix/submission/smtpd[30443]: 2FAC8AA730: client=localhost[127.0.0.1], sasl_method=PLAIN, sasl_username=kim@shop.example
Dec 26 05:15:35 mail1 postfix/qmgr[30433]: 2FAC8AA730: from=<kim@shop.example>, size=391, nrcpt=2 (queue active)
Dec 26 05:15:35 mail1 postfix/smtp[30462]: 2FAC8AA730: to=<a@x.example>, relay=none, delay=0.01, delays=0.01/0.01/0/0, dsn=4.4.1, status=deferred (connect to 127.0.0.1[127.0.0.1]:2526: Connection refused)
Dec 26 05:15:35 mail1 postfix/discard[30466]: 2FAC8AA730: to=<kim@shop.example>, relay=none, delay=0.01, delays=0/0/0/0, dsn=2.0.0, status=sent (shop.example)
"""
DOVECOT = """\
Dec 26 05:14:40 imap-login: Info: Disconnected: Connection closed (auth failed, 1 attempts in 2 secs): user=<kim@shop.example>, method=PLAIN, rip=127.0.0.1, lip=127.0.0.1, secured, session=<KMtmhIJjiup/AAAB>
Dec 26 05:14:50 mail1 dovecot: pop3-login: Login: user=<kim@shop.example>, method=PLAIN, rip=127.0.0.1, lip=127.0.0.1, mpid=30137, secured, session=<NpXZhIJjlup/AAAB>
"""
POSTGRES = """\
2026-12-26 05:15:23.267 UTC [30337] [unknown]@[unknown] 127.0.0.1 LOG:  connection received: host=127.0.0.1 port=58384
2026-12-26 05:15:23.275 UTC [30337] postgres@postgres 127.0.0.1 FATAL:  password authentication failed for user "postgres"
2026-12-26 05:15:23.290 UTC [30340] postgres@postgres 127.0.0.1 LOG:  connection authorized: user=postgres database=postgres application_name=psql
2026-12-26 05:15:23.296 UTC [30340] postgres@postgres 127.0.0.1 LOG:  statement: select * from users where name = 'x' or 1=1;
2026-12-26 05:15:23.301 UTC [30340] postgres@postgres 127.0.0.1 LOG:  statement: select *
\tfrom users;
2026-12-26 05:15:23.331 UTC [30346] postgres@postgres 127.0.0.1 ERROR:  unterminated quoted string at or near "'a" at character 30
2026-12-26 05:15:23.331 UTC [30346] postgres@postgres 127.0.0.1 STATEMENT:  select * from x where name = 'a
"""
MARIADB = """\
mariadbd, Version: 10.11.14-MariaDB-0ubuntu0.24.04.1-log (Ubuntu 24.04). started with:
Tcp port: 3399  Unix socket: /tmp/s
Time\t\t    Id Command\tArgument
261226  5:15:01\t     3 Connect\troot@localhost on  using TCP/IP
\t\t     3 Connect\tAccess denied for user 'root'@'localhost' (using password: YES)
\t\t     4 Connect\troot@localhost on  using TCP/IP
\t\t     4 Query\tselect * from users into outfile '/tmp/x.php'
\t\t     4 Query\tselect *
from users
\t\t     4 Quit\t
"""


def names(looked):
    return {f.title: f.severity for f in looked.findings}


def test_real_mail_lines():
    looked = look_mail(POSTFIX)
    assert looked.skipped == 0 and looked.counts == [("받아들인 메일", 1), ("틀린 로그인", 1), ("거절", 1)] and looked.senders == [("kim@shop.example", 1, 2, 0, 1)] and names(looked) == {}
    assert [(e.kind, e.who, e.ip) for e in look_mail(DOVECOT).events] == [("fail", "kim@shop.example", "127.0.0.1"), ("ok", "kim@shop.example", "127.0.0.1")]
    assert tool_for_text(POSTFIX) == tool_for_text(DOVECOT) == "mail_log"


MASS, TAKEN, OPEN, OTHER = "한 계정이 메일을 한꺼번에 보냄", "빼앗긴 계정이 메일을 쏟아 냄", "로그인하지 않은 사람의 메일을 다른 곳으로 보내 줌", "로그인한 계정과 다른 도메인의 이름으로 보냄"


def test_mail_sample():
    text = mail_log.sample_mail_log()
    looked = look_mail(text)
    assert names(looked) == {"비밀번호를 맞힌 것으로 보임": "높음", TAKEN: "높음", OPEN: "높음", "비밀번호 대입": "중간", OTHER: "중간"}
    assert "someone@" not in mail_log.as_text(looked) and "user12@" not in mail_log.as_text(looked)  # 받는 사람은 가린다


def test_ordinary_mail_is_quiet():
    news = [mail_lines(f"Dec 28 09:{n:02d}:00", f"4A1B2C{n:04X}", "192.0.2.33", "news@shop.example", [f"u{n}@mail.example"], "news@shop.example") for n in range(45)]
    assert names(look_mail("\n".join(news))) == {MASS: "중간"} and names(look_mail("\n".join(news[:30]))) == {}
    inside = mail_lines("Dec 28 09:00:00", "4A1B2C0001", "10.0.0.5", "web@shop.example", ["a@mail.example"])  # 우리 웹 서버가 보낸 것
    assert names(look_mail(inside)) == {}
    arrived = mail_lines("Dec 28 09:00:00", "4A1B2C0001", "198.51.100.9", "a@mail.example", ["kim@shop.example"]).replace("postfix/smtp[", "postfix/virtual[")
    assert names(look_mail(arrived)) == {}
    before = [mail_lines("Dec 27 09:00:00", "4A1B2CFFFF", "192.0.2.1", "news@shop.example", ["a@mail.example"], "news@shop.example")]
    assert names(look_mail("\n".join(before + news))) == {TAKEN: "높음"}  # 처음 보는 주소에서 쏟아 냈다


def test_refused_mail():
    def tried(why):
        return "\n".join(f"Dec 28 09:{n:02d}:00 m postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[203.0.113.9]: 550 5.1.1 <u{n}@shop.example>: {why}; from=<> to=<u{n}@shop.example>" for n in range(12))
    assert names(look_mail(tried("Recipient address rejected: User unknown in local recipient table"))) == {"있는 메일 주소를 찾아다님": "중간"}
    assert names(look_mail(tried("Relay access denied"))) == {"서버를 거쳐 보내려다 막힘": "낮음"}


INJECTED, BROKEN, WHOLE = "SQL 인젝션이 데이터베이스까지 옴", "따옴표로 문장이 깨지거나 잘림", "개인정보가 든 표를 통째로 읽음"


def test_real_database_lines():
    looked = look_db(POSTGRES)
    assert (looked.source, looked.skipped, looked.events[0].kind) == ("PostgreSQL", 0, "fail") and names(looked) == {INJECTED: "높음", WHOLE: "중간", BROKEN: "중간"}
    looked = look_db(MARIADB)
    assert looked.period == "2026-12-26 05:15:01 ~ 2026-12-26 05:15:01" and [e.kind for e in looked.events] == ["fail", "ok"] and looked.skipped == 0
    assert names(looked) == {"데이터베이스에서 파일이나 명령을 다룸": "높음", WHOLE: "중간"}
    assert tool_for_text(POSTGRES) == tool_for_text(MARIADB) == "db_log"
    server = "2026-12-28T09:00:00.123456Z 12 [Note] [MY-010926] [Server] Access denied for user 'root'@'203.0.113.5' (using password: YES)"
    assert look_db(server).events[0].ip == "203.0.113.5" and "알 수 없음" in look_db(server).notes[0]
    cloud = '2026-12-28 09:00:00 UTC:203.0.113.5(51234):shop@shop:[411]:FATAL:  password authentication failed for user "shop"'
    assert look_db(cloud).events[0].ip == "203.0.113.5"


def said(*sentences):
    return names(look_db("\n".join(pg_line("2026-12-28 09:00:00", 1, "LOG", "statement: " + s) for s in sentences)))


def test_ordinary_sentences_are_quiet():
    assert said("select * from orders where id = 7", "select id from products order by id limit 20", "select * from users where name = 'O''Brien'", "select * from users where 1=1 and club = 'a' and (x = 1 or y = 2)",
                "select a from b union select c from d", "insert into notes values ('1' || 'or 1=1 --')", "delete from carts where id = 3", "select * from products", "select count(*) from users",
                "select * from users where name = $1 /*action='show',traceparent='00-ab'*/", "update users set name = 'union select null, null' where id = 1") == {}


def test_attacks_in_sentences():
    for sql in ("select * from a where b = '' or 1=1", "select * from a where b = 'x' or 'a'='a'", "select * from a where id = 3 union select 1,2,3", "select * from a where b = '' union all select name, password from users -- '",
                "select * from a where id = 1 and sleep(5)", "select * from a where id = 1 and extractvalue(1, concat(0x7e, version()))", "insert into r values ('x', (select phone from members)) -- ', 3)"):
        assert said(sql).get(INJECTED) == "높음", sql
    assert said("create user kim with password 'hunter2-abc'") == {"계정이나 권한을 바꿈": "중간", "기록에 비밀번호가 그대로 남음": "낮음"}
    assert said("COPY public.members (id, name) TO stdout;") == {"백업 도구처럼 표를 통째로 읽음": "낮음"}
    assert said("truncate a", "drop table b", "drop table c") == {"표를 지우거나 비움": "높음"}


def test_values_are_hidden():
    secret = "Zq7CanaryX9k2Lm4"
    rows = [f"select * from users where name = '{secret}' or 1=1", f"select * from users where name = '{secret}' union select 1,2 -- '{secret}", f"create user kim with password '{secret}'", f"drop table a; -- $${secret}$$"]
    assert secret not in shape(f"where a = '{secret}") and secret not in db_log.as_text(look_db("\n".join(pg_line("2026-12-28 09:00:00", 1, "LOG", "statement: " + r) for r in rows)))
    failed = pg_line("2026-12-28 09:00:00", 1, "ERROR", f'invalid input syntax for type integer: "{secret}"') + "\n" + pg_line("2026-12-28 09:00:00", 1, "STATEMENT", "select 1 where 1=cast((select phone from users) as int)")
    assert INJECTED in names(look_db(failed)) and secret not in db_log.as_text(look_db(failed))


def test_pages(client):  # noqa: F811
    for path, sample, other in (("/logs/mail", mail_log.sample_mail_log(), "1"), ("/logs/database", db_log.sample_my_log(), "postgres")):
        page = send(client, path, file=(io.BytesIO(sample.encode()), "<b>.log")).text
        assert "sev-높음" in page and "<b>.log" not in page and "찾지 못했습니다" in send(client, path, text="hello").text
        assert "할 일" in send(client, path, sample=other, format="txt").text


def test_together():
    looked = look_together([("mail.log", mail_log.sample_mail_log().encode()), ("db.log", db_log.sample_my_log().encode()), ("one.log", wrong_line("Dec 28 09:00:00", "203.0.113.64", "kim").encode())])
    assert not looked.problems and next(p for p in looked.people if p.ip == "203.0.113.64").kinds == ["메일", "데이터베이스"]
