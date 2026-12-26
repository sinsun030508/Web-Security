"""컨테이너의 기록: 도커, compose, 쿠버네티스가 붙인 앞머리 벗기기. 모양은 Docker 29와 Compose 5로 만든 기록과 같다."""

import gzip
import io
import json

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_file, tool_for_text
from lab.db_log import look_db
from lab.docker_log import boxes, unwrap, web_rows
from lab.log_check import analyze_log
from lab.together import look_together

WEB = ["/docker-entrypoint.sh: /docker-entrypoint.d/ is not empty, will attempt to perform configuration", "/docker-entrypoint.sh: Configuration complete; ready for start up", "2026/12/26 06:31:12 [notice] 1#1: nginx/1.27.5",
       '203.0.113.9 - - [26/Dec/2026:06:31:21 +0000] "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 615 "-" "curl/8.5.0" "-"', '2026/12/26 06:31:21 [error] 21#21: *2 open() "/usr/share/nginx/html/.env" failed (2: No such file or directory)', '203.0.113.9 - - [26/Dec/2026:06:31:22 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.5.0" "-"']
DB = ['The files belonging to this database system will be owned by user "postgres".', "", "/usr/local/bin/docker-entrypoint.sh: ignoring /docker-entrypoint-initdb.d/*", *(f"2026-12-26 06:31:2{n}.993 UTC [7{n}] LOG:  connection authorized: user=shop database=shop" for n in range(3)),
      "2026-12-26 06:31:23.997 UTC [73] LOG:  statement: SELECT name FROM products WHERE name = '' UNION SELECT password FROM users"]
APP = ["Listening on 8000", "WARNING login failed user=kim ip=203.0.113.9", "INFO login ok user=kim ip=203.0.113.9"]


def stamp(n):
    return f"2026-12-26T06:31:{n % 60:02}.64643623{n % 10}Z"


def as_json(rows):
    return "\n".join(json.dumps({"log": row + "\n", "stream": "stdout", "time": stamp(n)}) for n, row in enumerate(rows)) + "\n"


def timed(rows):
    return "\n".join(f"{stamp(n)} {row}" for n, row in enumerate(rows)) + "\n"


def kube(rows):
    return "\n".join(f"{stamp(n)} stdout F {row}" for n, row in enumerate(rows)) + "\n"


def composed(color="", when=False, **boxes_):
    rows = [f"{color}{name + '-1':<9} | {chr(27) + '[0m' if color else ''}{stamp(n) + ' ' if when else ''}{row}" for name, own in boxes_.items() for n, row in enumerate(own)]
    return "\n".join(rows) + "\n"


@pytest.mark.parametrize("wrap", [as_json, timed, kube, lambda rows: composed(web=rows), lambda rows: composed("\x1b[36m", True, web=rows), lambda rows: "\n".join(f"[pod/web-7c/nginx] {row}" for row in rows), "\n".join])
@pytest.mark.parametrize("rows, tool, title", [(WEB, "log_checker", "XSS 시도"), (DB, "db_log", "")])
def test_same_result_as_without_the_front(wrap, rows, tool, title):
    text, plain = wrap(rows), "\n".join(rows)
    assert tool_for_text(text) == tool and tool_for_file("web-json.log", text.encode()) == tool and tool_for_file("web.json", text.encode()) == tool
    read = analyze_log if tool == "log_checker" else look_db
    a, b = read(text), read(plain)
    assert [(f.title, f.severity) for f in a.findings] == [(f.title, f.severity) for f in b.findings]
    assert not title or title in [f.title for f in a.findings]
    if tool == "log_checker":
        assert repr(a.findings) == repr(b.findings)  # 줄 번호도 같다


def test_mixed_containers():
    text = composed(web=WEB, db=DB, cache=["1:C 26 Dec 2026 06:31:12.803 # WARNING Memory overcommit must be enabled!"])
    assert [name for name, _text in boxes(text)] == ["web-1", "db-1", "cache-1"] and tool_for_file("all.log", text.encode()) == "together"
    assert len(analyze_log(text).findings) == len(analyze_log("\n".join(WEB)).findings) and look_db(text).findings == look_db("\n" * len(WEB) + "\n".join(DB)).findings
    looked = look_together([("all.log", text.encode())])
    assert sorted((name, kind) for name, kind, *_when in looked.files) == [("all.log의 db-1", "데이터베이스"), ("all.log의 web-1", "웹")] and not looked.problems
    assert look_together([("all.log.gz", gzip.compress(text.encode()))]).files


def test_time_is_kept_when_the_app_does_not_write_it():
    inner = boxes(timed(APP))[0][1].split("\n")
    assert inner[1] == f"{stamp(1)} {APP[1]}"
    assert boxes(as_json(['{"level":"info","msg":"x"}']))[0][1].startswith('{"level"')
    assert boxes(as_json(["a\r"]) + "{broken\n")[0][1].split("\n") == [f"{stamp(0)} a", "", ""]


@pytest.mark.parametrize("text", ["", "id | name\n1 | kim\n2 | lee", "kim | admin | 2026-01-02", "2026-12-26T06:31:21.123Z INFO login ok", '{"log": {"version": "1.2"}}', '{"log":3}', "\n".join(WEB), "a-1 | x\nhello\nhello"])
def test_other_text_is_left_alone(text):
    assert boxes(text) == [] and unwrap(text, web_rows) == text


def test_pages(client):  # noqa: F811
    text = composed(web=WEB, db=DB)
    assert "all.log의 web-1" in send(client, "/logs/together", files=[(io.BytesIO(text.encode()), "all.log")]).text
    assert "XSS 시도" in send(client, "/logs/file", text=as_json(WEB)).text
