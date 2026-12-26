"""웹 방화벽 기록과 설정. 줄의 모양은 ModSecurity 3.0.19(nginx)와 2.9.17(Apache), CRS 4.32.0이 남긴 것을 줄인 것이다."""

import io
import json

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code
from lab.docker_log import boxes
from lab.together import look_together
from lab.waf_log import SQLI, as_text, look_waf, sample_waf_log, waf_row

PW = "Hunter2x"
NGINX = ('2026/12/26 06:49:15 [error] 592#592: *8 [client 198.51.100.7] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Ge\' with parameter `5\' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE\' (Value: `8\' ) [file "/etc/x/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "222"] [id "949110"] [rev ""] '
         '[msg "Inbound Anomaly Score Exceeded (Total Score: 8)"] [data ""] [severity "0"] [ver "OWASP_CRS/4.32.0"] [tag "modsecurity"] [tag "anomaly-evaluation"] [hostname "127.0.0.1"] [uri "/login"] [unique_id "17982677556.341392"] [ref ""], client: 198.51.100.7, server: localhost, request: "POST /login HTTP/1.1", host: "127.0.0.1:8901"')
TAGS = '[severity "CRITICAL"] [ver "OWASP_CRS/4.32.0"] [tag "application-multi"] [tag "attack-sqli"] [tag "OWASP_CRS"]'
ENDS = '[hostname "127.0.0.1"] [uri "/login"] [unique_id "ay9ja-TpxY5eraDSoRKBFAAAAEA"]'
FOUND = f'''detected SQLi using libinjection with fingerprint 's&1c' [file "/etc/x/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "66"] [id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&1c found within ARGS:password: {PW}'or 1=1--"] {TAGS}'''
OVER = 'Operator GE matched 5 at TX:blocking_inbound_anomaly_score. [file "/etc/x/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "233"] [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 8)"] [ver "OWASP_CRS/4.32.0"] [tag "anomaly-evaluation"] [tag "OWASP_CRS"]'
APACHE = "\n".join(f"[Sat Dec 26 06:49:15.278037 2026] [security2:error] [pid 513:tid 140505799710400] [client 198.51.100.7:55056] ModSecurity: {said} {ENDS}" for said in ("Warning. " + FOUND, "Warning. " + OVER))
NATIVE = f"""--0496a706-A--
[26/Dec/2026:06:49:15.004313 +0000] ay9jehjoI57cgVLjTJQoxwAAAIA 198.51.100.7 44704 127.0.0.1 8905
--0496a706-B--
POST /login HTTP/1.1
Host: 127.0.0.1:8905
Cookie: session={PW}

--0496a706-C--
user=kim&password={PW}'or 1=1--
--0496a706-F--
HTTP/1.1 403 Forbidden

--0496a706-H--
Message: Warning. {FOUND}
Message: Access denied with code 403 (phase 2). {OVER}
Apache-Error: [file "apache2_util.c"] [line 306] [level 3] ModSecurity: Warning. {FOUND} {ENDS}
Action: Intercepted (phase 2)

--0496a706-Z--
"""
JSON2 = json.dumps({"transaction": {"time": "26/Dec/2026:06:49:15.280170 +0000", "transaction_id": "ay9ja-TpxY5eraDSoRKBFAAAAEA", "remote_address": "198.51.100.7", "remote_port": 55056}, "request": {"request_line": "POST /login HTTP/1.1", "headers": {"Cookie": PW}}, "response": {"protocol": "HTTP/1.1", "status": 200},
                    "audit_data": {"messages": ["Warning. " + FOUND, "Warning. " + OVER], "engine_mode": "DETECTION_ONLY"}})


def titles(looked):
    return {f.title: f.severity for f in looked.findings}


@pytest.mark.parametrize("text, title, severity, rules, dated", [
    (NGINX, "공격으로 보인 요청을 막음", "낮음", 0, False), (NATIVE, "공격으로 보인 요청을 막음", "낮음", 1, True), (APACHE, "공격으로 보인 요청을 막지 않음", "높음", 1, False), (JSON2, "공격으로 보인 요청을 막지 않음", "높음", 1, True),
    (waf_row("2026-12-26 06:49:15", "198.51.100.7", "POST", f"/login?token={PW}", 403, [(*SQLI, "ARGS:password", PW + "'or 1=1--")], 8), "공격으로 보인 요청을 막음", "낮음", 1, False),
])
def test_every_shape(text, title, severity, rules, dated):
    looked = look_waf(text)
    hit, = looked.events
    assert titles(looked) == {title: severity} and (hit.ip, hit.method or "POST", hit.path, hit.score, hit.at) == ("198.51.100.7", "POST", "/login", 8, "2026-12-26 06:49:15")
    assert len(hit.rules) == rules and looked.dated is dated and not looked.skipped
    assert PW not in repr(looked) and PW not in as_text(looked).replace("****", "")
    assert tool_for_text(text) == tool_for_file("error.log", text.encode()) == tool_for_file("a.json", text.encode()) == "waf_log"


def test_sample_and_people():
    looked = look_waf(sample_waf_log())
    assert titles(looked) == {"막힌 뒤 같은 곳에서 통과한 요청이 있음": "높음", "멀쩡한 손님을 막았을 수 있음": "중간", "여러 공격을 차례로 시도함": "중간"}
    guest = next(f for f in looked.findings if "손님" in f.title)
    assert "ctl:ruleRemoveTargetById=942100;ARGS:body" in guest.fix and "198.51.100.21" not in repr(looked.rules)
    # 손님이 둘뿐이거나, 같은 주소가 다른 곳도 두드렸으면 손님으로 보지 않는다
    rows = sample_waf_log().split("\n")
    assert "멀쩡한 손님을 막았을 수 있음" not in titles(look_waf("\n".join(rows[1:])))
    other = waf_row("2026-12-28 10:00:00", "198.51.100.21", "GET", "/admin?x=1", 403, [(*SQLI, "ARGS:x", "1 or 1=1")], 5)
    assert "멀쩡한 손님을 막았을 수 있음" not in titles(look_waf("\n".join([other, *rows])))


def test_answers_and_quiet_requests():
    leak = waf_row("2026-12-28 10:00:00", "198.51.100.21", "GET", "/cart", 200, [(951100, "SQL Information Leakage", "attack-disclosure", "RESPONSE_BODY", "syntax error")], 3)
    assert titles(look_waf(leak)) == {"응답에 서버의 속사정이 들어 있었음": "높음"}
    weak = waf_row("2026-12-28 10:00:00", "198.51.100.21", "GET", "/", 200, [(920350, "Host header is a numeric IP address", "attack-protocol", "REQUEST_HEADERS:Host", "10.0.0.1")], 3)
    assert not look_waf(weak).findings


@pytest.mark.parametrize("text", ["", "hello", '{"transaction": 3}', '{"transaction": {"client_ip": 3}}', NGINX.replace("198.51.100.7", "x"), NATIVE.split("--0496a706-F--")[0], "--a1b2c3-A--\n[26/Dec/2026:06:49:15 +0000] x"])
def test_unreadable(text):
    with pytest.raises(ValueError):
        look_waf(text)


def test_with_other_logs_and_containers(client):  # noqa: F811
    web = '198.51.100.7 - - [26/Dec/2026:06:49:10 +0000] "GET /login HTTP/1.1" 200 12 "-" "curl/8.5.0"\n'
    looked = look_together([("access.log", web.encode()), ("modsec_audit.log", JSON2.encode())])
    person, = looked.people
    assert person.kinds == ["웹", "웹 방화벽"] and [kind for _name, kind, *_when in looked.files] == ["웹", "웹 방화벽"]
    boxed = json.dumps({"log": NGINX + "\n", "stream": "stderr", "time": "2026-12-26T06:49:15.654171444Z"})
    assert boxes(boxed) and tool_for_text(boxed) == "waf_log" and look_waf(boxed).findings
    page = send(client, "/logs/waf", file=(io.BytesIO(sample_waf_log().encode()), "<b>.log")).text
    assert "자주 걸린 규칙" in page and "<b>.log" not in page and "SQL 인젝션" in send(client, "/logs/waf", sample="1", format="txt").text


@pytest.mark.parametrize("text, severity", [
    ("SecRuleEngine Off", "높음"), ("SecRuleEngine DetectionOnly", "중간"), ("SecRuleEngine On", ""), ("# SecRuleEngine Off\nSecRuleEngine On", ""), ("SecRequestBodyAccess Off", "높음"), ("SecRequestBodyLimitAction ProcessPartial", "중간"),
    ('SecRule REQUEST_URI "@contains /healthz" \\\n  "id:1,phase:1,pass,\\\n  ctl:ruleEngine=Off"', "높음"), ('SecRule REQUEST_URI "@streq /healthz" "id:1,ctl:auditEngine=Off"', ""), ('SecRule REMOTE_ADDR "@ipMatch 10.0.0.5" "id:1,ctl:ruleEngine=Off"', ""),
    ('SecRule REQUEST_LINE "@streq GET /" "id:1,pass,chain"\nSecRule REMOTE_ADDR "@ipMatch ::1" "ctl:ruleRemoveByTag=OWASP_CRS"', ""),
    ('SecRule REQUEST_HEADERS:X-App "@streq a" "id:1,ctl:ruleEngine=Off"', "높음"), ("SecRuleRemoveByTag attack-sqli", "높음"), ('SecRuleRemoveById "942000-942999"', "높음"), ("SecRuleRemoveById 942100", ""), ('SecRule REQUEST_URI "@beginsWith /api" "id:1,ctl:ruleRemoveByTag=OWASP_CRS"', "중간"),
    ('SecAction "id:1,setvar:tx.inbound_anomaly_score_threshold=1000"', "중간"), ('SecAction "id:1,setvar:tx.inbound_anomaly_score_threshold=5"', ""), ('SecRule ARGS "@rx x" "id:1,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:body"', ""),
])
def test_settings(text, severity):
    assert [i.severity for i in check_code(text, lang="conf").issues] == ([severity] if severity else [])
