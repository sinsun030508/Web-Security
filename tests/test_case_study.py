import html
import json
import re
from datetime import datetime, timedelta, timezone

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab import case_study10 as tenth
from lab import case_study11 as eleventh
from lab import case_study12 as twelfth
from lab import case_study13 as thirteenth
from lab import case_study14 as fourteenth
from lab import case_study15 as fifteenth
from lab import case_study16 as sixteenth
from lab import case_study17 as seventeenth
from lab import case_study18 as eighteenth
from lab import case_study19 as nineteenth
from lab import case_study2 as second
from lab import case_study20 as twentieth, case_study21 as twenty_first, case_study22 as twenty_second
from lab import case_study3 as third
from lab import case_study4 as fourth
from lab import case_study5 as fifth
from lab import case_study6 as sixth
from lab import case_study7 as seventh
from lab import case_study8 as eighth
from lab import case_study9 as ninth
from lab.changes_tool import look_changes
from lab.case_study import CASES, CLUES, CODE, HEADERS, MAIL, QUESTIONS
from lab.cloud_log import look_cloud
from lab.code_check import check_code
from lab.command_tool import look_command
from lab.dns_tool import look_dns
from lab.header_tool import look_headers
from lab.log_check import analyze_log
from lab.login_log import look_logins
from lab.mail_check import read_mail
from lab.page_analyze import analyze_page
from lab.pcap_auto import analyze, as_text, place
from lab.pcap_leak import site
from lab.perm_tool import look_perm
from lab.port_tool import look_ports
from lab.startup_tool import look_startup
from lab.token_tool import read_tokens
from lab.url_tool import look_address

ANSWER = [answers[0] for _q, answers, _h, _e in QUESTIONS]


def test_answers_agree_with_the_tools():
    mail = read_mail(MAIL.encode())
    assert site(re.search(r'href="https://([^/]+)', MAIL)[1]) == ANSWER[0] and mail.links[0][2] and ("DMARC", ANSWER[1]) in mail.checks
    found = {f.title: f for f in analyze_log(CLUES[1][2], "a").findings}
    shell, leak = found["올린 파일 폴더에서 스크립트가 실행됨"], found["숨겨야 할 파일이 열림"]
    assert shell.actor == leak.actor == ANSWER[2] and ANSWER[4] in shell.evidence[0] and ANSWER[5] in shell.evidence[1] and ANSWER[7] in leak.evidence[0]
    row = next(r for r in CLUES[1][2].split("\n") if ANSWER[2] in r and "POST /login" in r)
    assert ANSWER[3] in row and " 302 " in row
    assert [str(i.line) for i in check_code(CODE).issues] == [ANSWER[6]]
    issue, = look_headers(HEADERS).issues
    assert "HttpOnly" in issue.why and "httponly" not in HEADERS.lower()


def test_second_case_agrees_with_the_tools():
    who, count, line, refused, key, role, at = [answers[0] for _q, answers, _h, _e in second.QUESTIONS]
    walk, = [f for f in analyze_log(second.CLUES[0][2], "a").findings if "번호를 바꿔" in f.title]
    assert walk.actor == who and f"번호 {count}개" in walk.why
    issues = {i.key: i.line for i in reversed(check_code(second.CODE).issues)}
    assert str(issues["owner"]) == line and "weakkey" in issues and f'"{key}"' in second.CODE.split("\n")[0]
    token, = read_tokens(second.FORGED)
    assert f"`{key}`" in token.issues[0][1] and f'"role": "{role}"' in token.parts[1][1]
    asked = [r for r in second.CLUES[0][2].split("\n") if r.startswith(who) and "/api/admin/members" in r]
    assert f" {refused} " in asked[0] and at in asked[1] and " 200 " in asked[1] and len(asked) == 2


def test_third_case_agrees_with_the_tools(client):  # noqa: F811
    thief, path, words, victim, line, flag, stolen = [answers[0] for _q, answers, _h, _e in third.QUESTIONS]
    report = analyze(client.get("/tools/case/case3.pcap").data, "a.pcap")
    found = {f.title: f for f in report.findings}
    xss, theft = found["XSS 시도 의심"], found["세션 탈취 의심"]
    assert xss.actor == theft.actor == thief and xss.where.endswith(path) and words in xss.evidence[0] and "저장형" in xss.evidence[1]
    assert victim in found["로그인 쿠키가 같은 사이트의 입력값으로 올라감"].evidence[0] and "b7e2f0a94c1d" not in as_text(report)
    assert victim in theft.evidence[0] and thief in theft.evidence[1]
    assert [m.path for m in report.messages if m.client == thief][-1] == stolen
    assert [str(i.line) for i in check_code(third.CODE).issues] == [line]
    assert any(flag in i.why for i in look_headers(third.HEADERS).issues)
    page = client.get("/tools/case/3").text
    assert "case3.pcap" in page and 'name="case" value="3"' in page
    moved = send(client, "/packets/auto", case="3")
    assert moved.status_code == 302 and "세션 탈취 의심" in client.get(moved.headers["Location"]).text


def test_fourth_case_agrees_with_the_tools():
    who, leaked, missed, user, way, made, planted, folder = [answers[0] for _q, answers, _h, _e in fourth.QUESTIONS]
    opened = {f.title: f for f in analyze_log(fourth.CLUES[0][2], "a").findings}["숨겨야 할 파일이 열림"]
    assert opened.actor == who and leaked in opened.evidence[0]
    looked = look_logins(fourth.CLUES[1][2])
    found = {f.title: f for f in looked.findings}
    odd = found["평소와 다른 로그인"]
    assert odd.actor == who and user in odd.where and f"{missed}번 틀림" in odd.evidence[0] and (user, fourth.STAFF, way) in dict(looked.logins)
    assert made in found["새 계정이 생김"].where and planted in found["저절로 다시 실행되게 만드는 곳에 손댐"].evidence[0]
    assert any(f"{made} 로그인 ({who}" in what for _at, what in looked.after)
    assert "숨은 파일을 막지 않음" in [i.title for i in check_code(fourth.CONF).issues] and f"root {folder};" in fourth.CONF


def test_fifth_case_agrees_with_the_tools():
    program, drop, task, who, user, made, wiped = [answers[0] for _q, answers, _h, _e in fifth.QUESTIONS]
    trap, = [i for i in analyze_page(fifth.PAGE).issues if "클립보드" in i.title]
    assert trap.severity == "높음" and program in trap.source
    looked = look_command(fifth.COMMAND)
    assert looked.danger and looked.links[0].host == drop and f"/tn '{task}'" in looked.layers[0].text
    log = look_logins(fifth.CLUES[2][2])
    odd = {f.title: f for f in log.findings}["평소와 다른 로그인"]
    assert odd.actor == who and user in odd.where and "안쪽 네트워크에서만 3번" in odd.why
    assert [what for _at, what in log.after] == [f"새 계정을 만듦: {made}", f"{made} 계정을 Administrators 그룹에 넣음", f"{user} 계정이 보안 기록을 지움"]
    assert f'"{wiped}"' in fifth.CLUES[2][2].split("\n")[1]


def test_sixth_case_agrees_with_the_tools(client):  # noqa: F811
    changed, added, nest, service, account, setuid, port = [answers[0] for _q, answers, _h, _e in sixth.QUESTIONS]
    files = look_changes(*sixth.CLUES[0][2])
    assert [c.title for c in files.changed] == [f"./{changed}"] and [c.title for c in files.new] == [f"./{added}"]
    startup = look_startup(sixth.STARTUP)
    assert [(i.kind, i.command if i.kind == "cron" else i.name) for i in startup.odd] == [("cron", nest), ("systemd", service)]
    perm = look_perm(sixth.PERM)
    assert len(perm.issues) == 2 and any(i.source.startswith(f"{account}:x:0") for i in perm.issues) and any(setuid in i.source for i in perm.issues)
    assert any(i.source.startswith(f"{port}/tcp netd") for i in look_ports(sixth.OPEN).issues)
    before, now = re.findall(r'name="(?:before|now)" value="([^"]*)"', client.get("/tools/case/6").text)
    assert "내용이 바뀜" in send(client, "/tools/changes", before=html.unescape(before), now=html.unescape(now)).text



def test_seventh_case_agrees_with_the_tools():
    wrong, drop, key, thief, way, at, task = [answers[0] for _q, answers, _h, _e in seventh.QUESTIONS]
    issue, = check_code(seventh.LIST, lang="deps").issues
    assert issue.title.endswith(wrong) and issue.line == 4
    looked = look_command(seventh.COMMAND)
    assert looked.danger and drop in looked.layers[0].text and key in looked.layers[0].text
    logins = look_logins(seventh.LOGIN)
    odd = next(f for f in logins.findings if f.title == "평소와 다른 로그인")
    assert odd.actor == thief and way in odd.evidence[0] and at in odd.evidence[0]
    assert {f.title for f in logins.findings} == {"평소와 다른 로그인", "저절로 다시 실행되게 만드는 곳에 손댐"}
    new, = look_changes(*seventh.CLUES[3][2]).new
    assert new.title.endswith(task) and "*/30" in new.now and task in seventh.LOGIN


def test_eighth_case_agrees_with_the_tools():
    thief, taken, action, line, who, members, at = [answers[0] for _q, answers, _h, _e in eighth.QUESTIONS]
    first = {f.title: f for f in analyze_log(eighth.PHOTO_LOG, "a").findings}
    assert set(first) == {"로그인 없이 저장소의 파일 목록을 봄", "숨겨야 할 파일이 열림"}
    assert {f.actor for f in first.values()} == {thief} and taken in first["숨겨야 할 파일이 열림"].evidence[0]
    second_log = analyze_log(eighth.PRIVATE_LOG, "a")
    odd, = second_log.findings
    assert odd.title == "저장소 열쇠를 처음 보는 주소에서 씀" and odd.actor == thief and odd.where.endswith(who)
    got = next(e for e in second_log.entries if e.path.endswith(members) and e.status == 200)
    assert datetime.fromtimestamp(got.ts, timezone(timedelta(hours=9))).strftime("%H:%M") == at
    assert action in eighth.TERRAFORM and {i.title for i in check_code(eighth.TERRAFORM).issues} == {"아무 계정에나 권한을 줌", "저장소(S3)의 공개 막기를 다 켜지 않음"}
    assert {str(i.line) for i in check_code(eighth.CODE).issues} == {line}


def test_ninth_case_agrees_with_the_tools():
    missing, repo, at, region, count, error, climb = [answers[0] for _q, answers, _h, _e in ninth.QUESTIONS]
    issue, = check_code(ninth.TRUST).issues
    assert "아무 GitHub Actions" in issue.title and f":{missing}`" in issue.fix
    issue, = check_code(ninth.RIGHTS).issues
    assert climb in issue.source and issue.severity == "높음"
    looked = look_cloud(ninth.ACTIVITY)
    found = {f.title: f for f in looked.findings}
    assert set(found) == {"처음 보는 주인의 GitHub 저장소가 역할을 맡음", "비싼 서버나 많은 서버를 켬", "기록이나 감시를 끔 (막힘)"} and len({f.actor for f in looked.findings}) == 1
    visit, servers = found["처음 보는 주인의 GitHub 저장소가 역할을 맡음"], found["비싼 서버나 많은 서버를 켬"]
    assert repo in visit.where and len(visit.frames) == 5 and all(region in row for row in servers.evidence) and error in found["기록이나 감시를 끔 (막힘)"].evidence[0]
    assert sum(int(re.search(r"(\d+)대까지", row)[1]) for row in servers.evidence) == int(count)
    entered = next(e for e in looked.events if e.no == visit.frames[0])
    when = datetime.fromtimestamp(entered.ts, timezone(timedelta(hours=9)))
    assert f"{when.month}/{when.day} {when:%H:%M}" == at


def test_tenth_case_agrees_with_the_tools():
    thief, setting, line, dump, when, variable, port = [answers[0] for _q, answers, _h, _e in tenth.QUESTIONS]
    opened, = check_code(tenth.SETTINGS).issues  # 환경 변수로 받은 비밀번호는 문제가 아니다
    assert setting in opened.source and f"password=${{{variable}}}" in tenth.SETTINGS
    issue, = check_code(tenth.SECURITY).issues
    assert str(issue.line) == line and "actuator" in issue.source
    found = [f for f in analyze_log(tenth.ACCESS, "a").findings if f.actor == thief]
    assert any("숨겨야 할 파일이 열림" in f.title and any(dump in row for row in f.evidence) for f in found)
    row = next(r for r in tenth.ACCESS.split("\n") if dump in r)
    assert f":{when}:" in row and str(tenth.DUMP) in row and {r.split()[0] for r in tenth.ACCESS.split("\n") if "actuator" in r} == {thief, tenth.PROBE}
    assert [i.severity for i in look_ports(tenth.PORTS).issues if port in i.source] == ["높음"]


def test_eleventh_case_agrees_with_the_tools():
    name, target, wide, missing, collector, thief, loot = [answers[0] for _q, answers, _h, _e in eleventh.QUESTIONS]
    left, = [r for r in look_dns(eleventh.RECORDS)[0] if r.issues]
    assert left.kind == "CNAME" and left.name == name and target in left.text
    why = " ".join(i.title + i.why for i in look_headers(eleventh.HEADERS).issues)
    assert f"`{wide}`" in why and missing in why
    assert f"https://{collector}/" in eleventh.PAGE and "document.cookie" in eleventh.PAGE
    rows = [r for r in eleventh.ACCESS.split("\n") if r]
    assert thief in {r.split()[0] for r in rows if "/admin" in r} - {r.split()[0] for r in rows if "/login" in r}
    assert any(f.actor == thief and loot in f.evidence[0] for f in analyze_log(eleventh.ACCESS, "a").findings)


def test_twelfth_case_agrees_with_the_tools():
    scheme, coupon, missing, thief, count, gift, line = [answers[0] for _q, answers, _h, _e in twelfth.QUESTIONS]
    for text in (twelfth.SHOP, twelfth.OTHER):
        opened, = [i for i in check_code(text).issues if i.key == "deeplink"]
        assert scheme in opened.source
    assert f'package="{coupon}"' in twelfth.OTHER and missing not in twelfth.CODE
    logged, = check_code(twelfth.CODE).issues
    assert logged.key == "applog" and str(logged.line) == line
    rows = [r for r in twelfth.ACCESS.split("\n") if r]
    asked = {r.split()[0] for r in rows if "/oauth/authorize" in r}
    taken = [r for r in rows if "/oauth/token" in r and r.split()[0] not in asked]
    assert {r.split()[0] for r in taken} == {thief} and str(len(taken)) == count == str(sum(gift in r and r.startswith(thief) for r in rows))


@pytest.mark.parametrize("number", range(1, len(CASES) + 1))
def test_each_clue_opens_in_its_tool(client, number):  # noqa: F811
    page = client.get(f"/tools/case/{number}").text
    clues = CASES[number - 1].clues
    for _title, _about, text, tool in clues:
        if not text or not tool or not isinstance(text, str):  # 도구 없이 읽기만 하는 단서도 있다
            continue
        assert tool_for_text(text) == ("code_checker" if tool == "code_routes" else tool)
    forms = re.findall(r'<form method="post" action="([^"]+)">(?:(?!</form>).)*?name="text" value="([^"]*)"', page, re.S)
    assert len(forms) == len([c for c in clues if c[2] and c[3] and isinstance(c[2], str)])
    for path, text in forms:
        shown = send(client, path, text=html.unescape(text))
        assert shown.status_code == 200 and "sev-" in shown.text


def test_marking(client):  # noqa: F811
    page = client.get("/tools/case").text
    assert "사건의 흐름" not in page and "정답:" not in page
    page = client.get("/tools/case", query_string={f"a{i}": a for i, a in enumerate(ANSWER)}).text
    assert "9개</strong> 맞혔습니다" in page and "사건의 흐름" in page
    assert "정답: 203.0.113.77" in client.get("/tools/case?show=1").text and "아직 아닙니다" in client.get("/tools/case?a0=naver.com").text
    assert "/tools/case" in client.get("/").text and "/tools/case" in client.get("/tools").text
    page = client.get("/tools/case/2", query_string={f"a{i}": q[1][-1] for i, q in enumerate(second.QUESTIONS)}).text
    assert "7개</strong> 맞혔습니다" in page and "사건의 흐름" in page and "정답:" not in page
    assert client.get("/tools/case/122").status_code == client.get("/tools/case/0").status_code == 404


def test_example_addresses_are_not_called_internal():
    assert place("203.0.113.9") == place("2001:db8::1") == "예제용 주소" and place("10.0.0.20") == "안쪽 네트워크" and place("8.8.8.8") == "인터넷"


def test_thirteenth_case_agrees_with_the_tools():
    role, opened, uid, raised, count, lowered, line = [answers[0] for _q, answers, _h, _e in thirteenth.QUESTIONS]
    wrong, = check_code(thirteenth.RULES).issues
    assert (wrong.key, str(wrong.line)) == ("rulesrole", opened) and f".data.{role} ==" in thirteenth.RULES
    drawn, = check_code(thirteenth.SCREEN).issues
    assert (drawn.key, str(drawn.line)) == ("xss", line)
    rows = [r for r in thirteenth.ACCESS.split("\n") if r]
    assert [r.split("2027:")[1][:8] for r in rows] == sorted(r.split("2027:")[1][:8] for r in rows)
    changed = [r for r in rows if "fieldPaths=role" in r]
    assert len(changed) == 2 and raised in changed[0] and lowered in changed[1] and all(f"/users/{uid}?" in r for r in changed)
    assert len([r for r in rows if r.startswith(thirteenth.THIEF) and "/entries?" in r and '" 200 ' in r]) == int(count)
    assert "비밀 값" not in " ".join(f.title for f in analyze_log(thirteenth.ACCESS, "a").findings)


def test_fourteenth_case_agrees_with_the_tools():
    line, sink, name, wide, raised, count = [answers[0] for _q, answers, _h, _e in fourteenth.QUESTIONS]
    wrong, = check_code(fourteenth.PIPELINE).issues
    assert (wrong.key, str(wrong.line)) == ("cmdi", line) and f"{name} = credentials(" in fourteenth.PIPELINE.split("\n")[int(wide) - 1]
    assert sink in fourteenth.HIDDEN and sink not in fourteenth.TITLE and sink in str(look_command(fourteenth.TITLE))
    rows = [r for r in fourteenth.ACCESS.split("\n") if r]
    assert [r.split("2027:")[1][:8] for r in rows] == sorted(r.split("2027:")[1][:8] for r in rows)
    put, = [r for r in rows if '"PUT ' in r and not r.startswith(fourteenth.BUILDER)]
    assert raised in put and put.startswith(fourteenth.THIEF)
    assert len({r.split()[0] for r in rows if f"GET /shop-sdk/-/shop-sdk-{fourteenth.BAD}.tgz" in r and '" 200 ' in r}) == int(count)


def test_fifteenth_case_agrees_with_the_tools():
    path, line, count, _kind, entered, failed, taken = [answers[0] for _q, answers, _h, _e in fifteenth.QUESTIONS]
    wrong, = check_code(fifteenth.SPEC).issues
    assert (wrong.key, str(wrong.line)) == ("apifield", line) and f"  {path}:" in fifteenth.SPEC
    rows = [r for r in fifteenth.ACCESS.split("\n") if r]
    assert [r.split("[")[1][:20] for r in rows] == sorted(r.split("[")[1][:20] for r in rows)
    mine = [r for r in rows if r.startswith(fifteenth.THIEF)]
    assert len([r for r in mine if "/v1/profiles/" in r and '" 200 ' in r]) == int(count)
    logins = [r for r in mine if "/staff/login" in r]
    assert len(logins) == int(failed) + 1 and entered in logins[0] and any(taken in r and "/staff/members/export" in r for r in mine)


def test_sixteenth_case_agrees_with_the_tools():
    _name, limit, each, total, hit, seconds, sent = [answers[0] for _q, answers, _h, _e in sixteenth.QUESTIONS]
    assert [(i.key, i.line) for i in check_code(sixteenth.SERVER).issues] == [("gqlintro", sixteenth.OPEN_LINE), ("gqldepth", sixteenth.OPEN_LINE)]
    assert f"limit: {limit} " in sixteenth.SERVER and int(limit) * int(each) == int(total)
    rows = [r for r in sixteenth.ACCESS.split("\n") if r]
    assert [r.split("2027:")[1][:8] for r in rows] == sorted(r.split("2027:")[1][:8] for r in rows)
    mine = [(r.split("2027:")[1][:8], int(r.split('" 200 ')[1].split()[0])) for r in rows if r.startswith(sixteenth.THIEF)]
    first = next(at for at, size in mine if size == 7511)
    assert next(at for at, size in mine if size > 7511) == hit and int(hit[-2:]) - int(first[-2:]) == int(seconds)
    assert mine[mine.index((first, 7511)) - 1][0] == sent and len([1 for _at, size in mine if size == 7511]) == 12


def test_seventeenth_case_agrees_with_the_tools():
    dmarc, fake, name, line, changed, seconds, gift, failed = [answers[0] for _q, answers, _h, _e in seventeenth.QUESTIONS]
    mail = read_mail(seventeenth.MAIL.encode())
    assert ("DMARC", dmarc) in mail.checks and mail.links[0][1].replace("hxxps", "https").replace("[.]", ".").startswith(f"https://{fake}/")
    assert [(i.key, i.line) for i in check_code(seventeenth.CODE).issues] == [("hostlink", int(line))] and f"{name}: {fake}\n" in seventeenth.REQUEST
    rows = [r for r in seventeenth.ACCESS.split("\n") if r]
    at = [r.split("2027:")[1][:8] for r in rows]
    assert at == sorted(at)
    mine = {r.split('"')[1].split(" HTTP")[0]: r.split("2027:")[1][:8] for r in rows if r.startswith(seventeenth.THIEF)}
    clock = lambda t: sum(int(n) * k for n, k in zip(t.split(":"), (3600, 60, 1)))  # noqa: E731
    assert mine["POST /reset"] == changed and clock(changed) - clock(mine["POST /forgot"]) == int(seconds) and list(mine)[-1] == f"POST {gift}"
    assert next(r for r in rows if r.startswith(seventeenth.OWNER) and '" 401 ' in r).split("2027:")[1][:8] == failed
    assert len({c.title for c in CASES}) == len(CASES)


def test_eighteenth_case_agrees_with_the_tools():
    refused, when, sent, passed, money, line, slow = [answers[0] for _q, answers, _h, _e in eighteenth.QUESTIONS]
    assert [(i.key, i.line) for i in check_code(eighteenth.CODE).issues] == [("race", int(line))] and f"{slow}(" in eighteenth.CODE
    finding = next(f for f in analyze_log(eighteenth.ACCESS).findings if "같은 순간" in f.title)
    assert finding.actor == eighteenth.THIEF and f"같은 초에 {sent}번" in finding.why and f"{passed}번이 오류 없이" in finding.why
    burst = [r for r in eighteenth.ACCESS.split("\n") if f"2027:{when} " in r]
    assert len(burst) == int(sent) and sum('" 302 ' in r for r in burst) == int(passed) and int(passed) * eighteenth.WORTH == int(money)
    assert [r.split('" ')[1][:3] for r in eighteenth.ACCESS.split("\n") if r.startswith(eighteenth.SHOPPER) and "redeem" in r] == ["302", refused]
    body = eighteenth.REQUEST.split("\n\n")[1].strip()
    assert f"Content-Length: {len(body)}\n" in eighteenth.REQUEST


def test_nineteenth_case_agrees_with_the_tools():
    host, line, name, ending, stored, later, minutes = [answers[0] for _q, answers, _h, _e in nineteenth.QUESTIONS]
    mail = read_mail(nineteenth.MAIL.encode())
    assert mail.links[0][1].replace("hxxps", "https").replace("[.]", ".") == f"https://{host}{nineteenth.TRAP}" and nineteenth.TRAP.endswith(ending)
    assert [(i.title, i.line, i.severity) for i in check_code(nineteenth.CONF).issues] == [("저장하지 말라는 화면까지 저장함", int(line), "높음")]
    assert [i.title for i in look_headers(nineteenth.HEADERS).issues] == ["저장하지 말라는 응답이 저장되어 있음"] and f"{name}: HIT" in nineteenth.HEADERS
    rows = [r for r in nineteenth.ACCESS.split("\n") if nineteenth.TRAP in r]
    clock = lambda r: sum(int(n) * k for n, k in zip(r.split("2027:")[1][:8].split(":"), (3600, 60, 1)))  # noqa: E731
    owner = next(r for r in rows if r.startswith(nineteenth.OWNER))
    taken = [r for r in rows if r.startswith(nineteenth.THIEF) and '" 200 ' in r]
    assert owner.split("2027:")[1][:8] == stored and clock(taken[0]) - clock(owner) == int(later) and f"200 {minutes}m;" in nineteenth.CONF
    for r in rows:
        inside = 0 <= clock(r) - clock(owner) < int(minutes) * 60
        assert ('" 200 9417 ' in r) is inside


def test_twenty_second_case_agrees_with_the_tools():
    fake, reply, date, policy, _why, _first, _how = [answers[0] for _q, answers, _h, _e in twenty_second.QUESTIONS]
    mail = read_mail(twenty_second.MAIL.encode())
    titles = {i.title: i for i in mail.issues}
    assert {"이야기하던 상대와 비슷하지만 다른 주소", "입금할 계좌가 바뀌었다는 말", "답장이 다른 곳으로 감"} <= set(titles)
    assert mail.address.endswith("@" + fake) and reply in twenty_second.MAIL and "fail" not in dict(mail.checks).values()
    assert date in twenty_second.WHOIS_NOTE and f"p={policy}" in twenty_second.DNS
    assert [i.title for r in look_dns(twenty_second.DNS)[0] for i in r.issues if i.title == "지켜보기만 하는 정책"]


def test_twenty_first_case_agrees_with_the_tools():
    thief, first, line, leak, power, _still, _enough = [answers[0] for _q, answers, _h, _e in twenty_first.QUESTIONS]
    assert [(i.key, i.line) for i in check_code(twenty_first.CODE).issues] == [("aioutput", int(line))]
    found, = analyze_log(twenty_first.ACCESS).findings
    assert found.title == "AI의 지시를 바꾸려는 글" and found.actor == thief
    rows = [r for r in twenty_first.ACCESS.split("\n") if r]
    assert rows[found.frames[0] - 1].split("2027:")[1][:8] == first
    assert max(rows, key=lambda r: int(r.split('" ')[1].split()[1])).split("2027:")[1][:8] == leak
    grants = check_code(twenty_first.GRANTS, "grants.sql").issues
    assert [i.key for i in grants] == ["dbgrant"] and power in twenty_first.GRANTS.split("\n")[grants[0].line - 1]


def test_twentieth_case_agrees_with_the_tools():
    first, inner, _what, line, role, seconds, secret = [answers[0] for _q, answers, _h, _e in twentieth.QUESTIONS]
    assert [(i.key, i.line) for i in check_code(twentieth.CODE).issues] == [("ssrf", int(line))]
    found = {f.title: f for f in analyze_log(twentieth.ACCESS).findings}
    assert set(found) == {"서버에게 내부 주소를 열어 보게 함", "서버에게 내부 주소를 열게 하려다 막힘"} and all(f.actor == twentieth.THIEF for f in found.values())
    rows = [r for r in twentieth.ACCESS.split("\n") if r.startswith(twentieth.THIEF)]
    assert next(r for r in rows if '" 400 ' in r).split("2027:")[1][:8] == first and look_address(twentieth.ASKED).host == inner and twentieth.ASKED.endswith(f"/{role}")
    cloud = look_cloud(twentieth.CLOUD).findings
    assert [(f.title, f.actor) for f in cloud if f.severity == "높음"] == [("서버의 열쇠를 다른 곳에서 씀", twentieth.THIEF)]
    taken = [e for e in json.loads(twentieth.CLOUD)["Records"] if e["sourceIPAddress"] == twentieth.THIEF]
    clock = lambda t: sum(int(n) * k for n, k in zip(t.split(":"), (3600, 60, 1)))  # noqa: E731
    assert clock(taken[0]["eventTime"][11:19]) + 9 * 3600 - clock(rows[-1].split("2027:")[1][:8]) == int(seconds)
    assert [e["requestParameters"]["secretId"] for e in taken if e["eventName"] == "GetSecretValue"] == [secret]


def test_ransomware_case_fits_the_tools():
    from lab import case_study23 as case
    from lab.command_tool import look_command
    from lab.login_log import look_logins
    from lab.port_tool import look_ports
    answers = [q[1][0] for q in case.QUESTIONS]
    assert "3389" in str(look_ports(case.PORTS))
    said = str(look_logins(case.CLUES[1][2]).findings)
    assert answers[1] in said and answers[2] in said and answers[3] in said
    assert "되돌릴 길을 없앰" in str(look_command(case.COMMANDS))


def test_left_key_case_fits_the_tools():
    from lab import case_study24 as case
    from lab.login_log import look_logins
    answers = [q[1][0] for q in case.QUESTIONS]
    row, = [r for r in case.CLUES[0][2].splitlines() if answers[0] in r]
    assert [r.split()[2] for r in case.KEY_LIST.splitlines() if r.split()[1] in row] == [answers[1]]
    looked = look_logins(case.CLUES[0][2])
    assert looked.findings and "crontab" in str(looked.findings) and answers[4] in case.SCRIPT


def test_yes_or_no_case_fits_the_tools():
    from lab import case_study25 as case
    from lab.log_check import analyze_log
    known = ""
    for number, status in re.findall(r"employeeNumber=(\d+)\*? HTTP/1.1\" (\d+)", case.LOG):
        if status == "200":
            assert number.startswith(known)
            known = number
    assert known == case.QUESTIONS[2][1][0]
    assert "ldap" in [i.key for i in check_code(case.CODE, "app.py").issues]
    assert [f for f in analyze_log(case.LOG).findings if f.deep == "ldap" and f.actor == case.THIEF]


def test_new_owner_case_fits_the_tools():
    from lab import case_study26 as case
    from lab.extension_tool import look_text
    old, new = look_text(case.OLD), look_text(case.NEW)
    added = {p[0]: p[2] for p in new.permissions if p[0] not in {q[0] for q in old.permissions}}
    assert old.issues == [] and added == {"cookies": ""} and case.SENT_TO in new.hosts
    assert not re.search(rf"{re.escape(case.THIEF)}.*POST /admin/login", case.LOG)


def test_unpaid_case_fits_the_tools():
    from lab import case_study27 as case
    assert [i.key for i in check_code(case.CODE, "app.py").issues] == ["webhook"]
    assert len(re.findall(rf"{re.escape(case.THIEF)}.*POST /webhooks/payment HTTP/1.1\" 204", case.LOG)) == len(case.FAKE)
    assert len(re.findall(rf"{re.escape(case.COMPANY)}.*\" 204", case.LOG)) == len(case.REAL)
    assert not any(str(number) in case.SETTLED for number in case.FAKE)


def test_hidden_button_case_fits_the_tools():
    from lab import case_study28 as case
    from lab.code_routes import find_routes
    first, *rest = find_routes([("api.py", case.CODE)]).routes
    assert (first.rank, first.path) == (0, case.QUESTIONS[0][1][0]) and all(r.guard for r in rest)
    assert case.SCRIPT.count(first.path) == 1


def test_capital_letter_case_fits_the_tools():
    from lab import case_study29 as case
    from lab.code_routes import find_routes
    from lab.code_routes_use import compare
    found = find_routes([("server.js", case.CODE)])
    assert {r.path for r in found.routes if not r.guard} == {"/admin/export", "/admin/notice"}
    odd = [row for u in compare(found.routes, case.LOG).odd for row in u.odd]
    assert {(client, path) for _no, client, path, status in odd if status < 400} == {(case.THIEF, "/Admin/export"), (case.THIEF, "/Admin/notice")}


def test_open_port_case_fits_the_tools():
    from lab import case_study30 as case
    port = case.QUESTIONS[0][1][0]
    assert port not in case.FIREWALL and f"0.0.0.0:{port} " in case.PORTS
    issue, = check_code(case.COMPOSE, "docker-compose.yml").issues
    assert case.QUESTIONS[3][1][0] in case.COMPOSE.splitlines()[issue.line - 1]
    assert not re.search(rf"{re.escape(case.THIEF)}.*/login", case.LOG)


def test_card_case_fits_the_tools():
    from lab import case_study31 as case
    from lab.page_analyze import analyze_page
    issue = next(i for i in analyze_page(case.PAGE, "https://shop.example/checkout").issues if "다른 사이트의 스크립트" in i.title)
    assert issue.severity == "중간" and case.WIDGET in case.PAGE.splitlines()[issue.line - 1]
    assert case.DROP not in case.PAGE + case.HEADERS and case.NETWORK.count("POST") == 2 and f"8월 21일    91c3aa07          {case.NEW}" in case.HASHES


def test_old_domain_case_fits_the_tools():
    from lab import case_study32 as case
    old = [row.split() for row in case.ACCOUNTS.splitlines() if row.rstrip().endswith("끔")]
    assert [row[0] for row in old] == [case.QUESTIONS[0][1][0]] and case.OLD in old[0][2]
    assert case.QUESTIONS[3][1][0] in case.DNS.partition("옛 기록")[0] and case.QUESTIONS[2][1][0] in case.WHOIS
    assert case.LOG.count("POST /password/forgot") == 2


def test_picture_mail_case_fits_the_tools():
    from lab import case_study33 as case
    from lab.account_tool import look_accounts
    from lab.mail_check import read_mail
    assert ("높음", "열기만 해도 윈도우 로그인이 나가는 그림") in [(i.severity, i.title) for i in read_mail(case.MAIL.encode()).issues]
    issue, = look_accounts(case.ACCOUNTS).issues
    assert issue.title == "2단계 인증을 쓰지 않음" and [w[0] for w in issue.who] == [3]
    assert f"192.168.0.34:51040   {case.SERVER}:445" in case.FIREWALL and case.QUESTIONS[1][1] == [case.SERVER]
    assert not [row for row in case.VPN.splitlines() if "bora" in row and "실패" in row]


def test_twelve_pushes_case_fits_the_tools():
    from lab import case_study34 as case
    pushes = [row for row in case.SIGNINS.splitlines() if case.THIEF in row]
    assert len(pushes) == 12 == int(case.QUESTIONS[2][1][0]) and [("승인" in row) for row in pushes] == [False] * 11 + [True] and "00:31" in pushes[-1]
    made, = look_changes(*case.ACCOUNTS).new
    assert (made.severity, made.issues[0][1]) == ("높음", "관리자가 새로 생김")
    opened = look_changes(*case.WALLS).new
    assert ("높음", "인터넷에서 닿는 곳: 5432/tcp PostgreSQL") in [(c.severity, c.title) for c in opened]


def test_thirty_fifth_case_agrees_with_the_tools():
    from lab import case_study35 as case
    from lab.fire_log import look_fire
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = {f.title: f for f in look_fire(case.WALL).findings}
    assert looked["인터넷에서 열면 안 되는 포트에 접속함"].where.startswith(f"{answers[0]} {answers[1]}번")
    swept = looked["안쪽 컴퓨터가 여러 곳을 두드림"]
    assert f"{answers[4]}대" in swept.why and swept.evidence == [f"통과한 곳: {answers[5]}"]
    assert answers[6] in looked["일정한 간격으로 바깥에 접속함"].where and answers[6] in case.CRON


def test_thirty_sixth_case_agrees_with_the_tools():
    from lab import case_study36 as case
    from lab.dns_log import look_dns
    from lab.fire_log import look_fire
    from lab.tools import transform
    answers = [q[1][0] for q in case.QUESTIONS]
    assert answers[0] in look_fire(case.WALL).findings[0].where and not any(e.allowed for e in look_fire(case.WALL).events if e.dst == answers[0])
    carried, = look_dns(case.NAMES).findings
    assert carried.where.endswith(answers[2]) and f"이름 {answers[4]}개" in carried.why
    first = next(e.name for e in look_dns(case.NAMES).events if e.name.endswith(answers[2]))
    assert dict(transform(first.split(".")[0][2:]))["16진수(hex) 디코딩"] == answers[3]
    assert int(answers[5]) == int(answers[4]) * 16 and answers[6] in case.STARTUP


def test_thirty_seventh_case_agrees_with_the_tools():
    from lab import case_study37 as case
    from lab.db_log import look_db
    answers = [q[1][0] for q in case.QUESTIONS]
    ran, broken = look_db(case.DATABASE).findings
    assert ran.severity == "높음" and answers[0] in ran.where and broken.severity == "중간"
    issue, = check_code(case.CODE).issues
    assert (issue.key, str(issue.line)) == ("sqli", answers[3])
    assert answers[4] in case.DATABASE and f"string_agg({answers[5]}" in case.SECOND and f"GET {answers[6]}" in [r for r in case.WEBLOG.split("\n") if case.THIEF in r][-1]


def test_thirty_eighth_case_agrees_with_the_tools():
    from datetime import datetime, timedelta

    from lab import case_study38 as case
    from lab.audit_log import look_audit
    from lab.log_check import analyze_log
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_audit(case.AUDIT)
    stolen = next(f for f in looked.findings if f.title == "파드의 열쇠를 클러스터 바깥에서 씀")
    assert stolen.actor == case.THIEF and stolen.where == f"system:serviceaccount:shop:{answers[3]}"
    first = next(e for e in looked.events if e.no == stolen.frames[0])
    assert (datetime.strptime(first.at, "%Y-%m-%d %H:%M:%S") + timedelta(hours=9)).strftime("%H:%M") == answers[2]
    entered = next(f for f in looked.findings if f.title == "컨테이너 안에서 명령을 실행함")
    assert f"{answers[5]} (shop)에서 {answers[6]} 실행" in entered.evidence[0]
    assert any(f.actor == case.THIEF and "경로 조작" in f.title for f in analyze_log(case.WEBLOG, "web").findings)
    assert str(check_code(case.CODE).issues[0].line) == answers[1]
    rows = case.RIGHTS.split("\n")
    assert [answers[4] in rows[i.line - 1] for i in check_code(case.RIGHTS, lang="deploy").issues].count(True) == 1


def test_thirty_ninth_case_agrees_with_the_tools():
    from lab import case_study39 as case
    from lab.app_log import look_app
    from lab.perm_tool import look_perm
    from lab.run_log import look_run
    answers = [q[1][0] for q in case.QUESTIONS]
    tried, = look_app(case.APP).findings
    assert tried.actor == answers[0] and "명령어 주입" in tried.title
    issue, = check_code(case.CODE).issues
    assert (issue.key, str(issue.line)) == ("cmdi", answers[2])
    looked = look_run(case.RUN)
    commands = [line for _at, _who, line in looked.after]
    assert commands[commands.index("id") + 1] == answers[3]
    assert f"/usr/bin/{answers[4]}" in case.RIGHTS and look_perm(case.RIGHTS).issues[0].severity == "높음"
    root = [e for e in looked.events if e.who == "root" and e.kind == "run"]
    assert root[0].program == answers[4] and root[-1].program == answers[5]
    assert looked.events[-1].kind == "stopped" and looked.events[-1].at.endswith("13:19:55") and "22시 19분 55초" in case.QUESTIONS[-1][3]


def test_fortieth_case_agrees_with_the_tools():
    from lab import case_study40 as case
    from lab.container_tool import look_containers
    from lab.mail_log import look_mail
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_containers(case.LAYERS)
    left, = looked.issues  # 마지막에 USER가 있어 이것 하나뿐이다
    assert answers[0] in left.source and "뒤에서 지웠지만" in left.why
    issue, = check_code(case.DOCKERFILE).issues
    assert str(issue.line) == answers[1] and case.DOCKERFILE.split("\n")[issue.line].endswith("rm .env")
    flood, = look_mail(case.MAIL_LOG).findings
    assert flood.actor == answers[2] and f"Nov 21 {answers[4]}" in flood.evidence[0] and "authentication failed" not in case.MAIL_LOG
    assert f"//{answers[5]}/" in case.MAIL and case.MAIL_LOG.count("status=") == 5 + 240


def test_forty_first_case_agrees_with_the_tools():
    from lab import case_study41 as case
    from lab.app_log import look_app
    from lab.command_tool import look_command
    from lab.startup_tool import look_startup
    answers = [q[1][0] for q in case.QUESTIONS]
    found, = look_app(case.APP).findings
    assert found.actor == answers[0] and case.INSIDE.endswith(f"{answers[3]}/{answers[1]}") and case.INSIDE in found.evidence[-1]
    issue, = [i for i in check_code(case.CODE).issues if i.key != "unpackall"]
    assert (issue.key, str(issue.line)) == ("zipslip", answers[2])
    assert f"*/{answers[4]} * * * * {answers[6]} " in case.CRON and answers[5] in repr(look_command(case.LINE))
    assert "높음" in repr(look_startup(case.CRON))


def test_forty_second_case_agrees_with_the_tools():
    from lab import case_study42 as case
    from lab.db_log import look_db
    from lab.together import look_together
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_db(case.LOGS)
    entered = next(f for f in looked.findings if f.title == "인터넷에서 데이터베이스에 로그인함")
    assert entered.actor == answers[0] and "13:34" in entered.evidence[0] and answers[5] == "22:34"
    assert any(answers[6] in f.evidence[0] and f.title == "인터넷에서 표를 통째로 내려받음" and f.severity == "높음" for f in looked.findings) and f'"file://{answers[1]}"' in case.ORDER
    issue, = check_code(case.CODE).issues
    assert (issue.key, str(issue.line)) == ("xxe", answers[2])
    assert answers[4] in [str(i.line) for i in check_code(case.COMPOSE, lang="deploy").issues] and case.COMPOSE.split("\n")[int(answers[4]) - 1].strip() == '- "5432:5432"'
    both = look_together([("compose.log", case.LOGS.encode())])
    person = next(p for p in both.people if p.ip == case.THIEF)
    assert sorted(person.kinds) == ["데이터베이스", "웹"]


def test_forty_third_case_agrees_with_the_tools():
    from lab import case_study43 as case
    from lab.waf_log import look_waf
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_waf(case.WAF)
    mine = next(f for f in looked.findings if f.actor == answers[0])
    assert len(mine.frames) == 3 and looked.events[-1].at.endswith(f"{answers[1]}:30") and looked.events[-1].ip == answers[0]
    found = next(f for f in analyze_log(case.WEB, "web").findings if "SQL" in f.title)
    assert found.actor == answers[0] and case.WEB.count(f"&x={answers[2]}") == 3
    assert [str(i.line) for i in check_code(case.CONF, lang="conf").issues] == [answers[3]]
    issue, = check_code(case.CODE).issues
    assert (issue.key, str(issue.line)) == ("sqli", answers[4]) and f"FROM+{answers[5]}--" in case.WEB


def test_forty_fourth_case_agrees_with_the_tools():
    from lab import case_study44 as case
    from lab.random_tool import look_random
    answers = [q[1][0] for q in case.QUESTIONS]
    rows = [r for r in case.WEB.split("\n") if "GET /reset?" in r]
    assert len(rows) == int(answers[3]) and all(r.startswith(answers[0]) for r in rows)
    assert '" 200 ' in rows[-1] and f":{answers[4]}:" in rows[-1] and not any('" 200 ' in r for r in rows[:-1])
    assert case.MAILS.count(answers[1]) == 2 and any(f.actor == answers[0] for f in analyze_log(case.WEB, "web").findings)
    looked = look_random(case.TOKENS)
    assert looked.findings[0].title == "만든 시각으로 만든 값" and looked.bits < 21
    issue, = check_code(case.CODE, lang="php").issues
    assert str(issue.line) == answers[5]


def test_forty_fifth_case_agrees_with_the_tools():
    from lab import case_study45 as case
    from lab.db_log import look_db
    from lab.login_log import look_logins
    answers = [q[1][0] for q in case.QUESTIONS]
    assert any(f.actor == answers[0] and "맞힌" in f.title for f in look_logins(case.LOGIN).findings)
    assert f"Accepted password for {answers[1]} from {answers[0]}" in case.LOGIN
    lost, won = check_code(case.CONF, lang="conf").issues
    assert str(won.line) == answers[2] and f"{won.line}행" in lost.why and f"sshd {answers[3]}" in lost.fix
    issue, = check_code(case.HBA, lang="conf").issues
    assert str(issue.line) == answers[4] and case.HBA.split("\n")[issue.line - 1].endswith("trust")
    found, = look_db(case.SQL).findings
    assert found.frames == [3] and f"COPY {answers[5]} " in case.SQL.split("\n")[2]


def test_forty_sixth_case_agrees_with_the_tools():
    from lab import case_study46 as case
    from lab.audit_log import look_audit
    from lab.repo_tool import look_text
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_text(case.REPO)
    opened = next(f for f in looked.findings if f.path == ".vscode/tasks.json")
    assert opened.source == f"node {answers[1]}" and answers[0] in case.REPO and opened.severity == "높음"
    hidden = next(f for f in looked.findings if "밀어 숨긴" in f.title)
    assert (hidden.path, str(hidden.line)) == (answers[1], answers[2])
    assert answers[3] in case.REPO and sum(answers[3] in clue[2] for clue in case.CLUES) == 2
    found = {f.title: f for f in look_audit(case.GITHUB).findings}
    assert found["저장소를 한꺼번에 내려받음"].actor == answers[4] and case.GITHUB.count("git.clone") == int(answers[5])
    assert answers[6] in "".join([found["저장소에 새 배포 키를 넣음"].where, *found["저장소에 새 배포 키를 넣음"].evidence])


def test_forty_seventh_case_agrees_with_the_tools():
    from lab import case_study47 as case
    from lab.libs_tool import in_address, look_lock, read_npm
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_lock(case.LOCK)
    found, = looked.findings
    assert found.title == "낯선 주소에서 받는 라이브러리" and f"https://{answers[2]}/" in found.source and answers[1] in found.why
    assert [s.name for s in looked.scripts] == [answers[1]] == [r.name for r in read_npm(case.LOCK) if in_address(r.url)[0] == answers[1]]
    assert answers[0] in case.ASK and f'a1="{answers[3]}"' in case.RUNS and f'a0="cat" a1="{answers[4]}"' in case.RUNS
    assert answers[5] in case.PUBLISHED and "출처 증명" in next(r for r in case.PUBLISHED.split("\n") if r.startswith(answers[6]))


def test_forty_eighth_case_agrees_with_the_tools():
    from lab import case_study48 as case
    from lab.app_log import look_app
    from lab.sso_tool import look_sso
    answers = [q[1][0] for q in case.QUESTIONS]
    rows = [r for r in case.APP.split("\n") if f"ip={answers[0]}" in r and "'sora'" in r]
    assert "14:21:09" in rows[0] and sum("payslip-" in r for r in rows) == int(answers[6])
    assert "번호를 하나씩 올리며 남의 정보를 봄" in {f.title for f in look_app(case.APP).findings}
    assert f"14:21:08  {answers[1]}" in case.IDP and case.SAML.count("<saml:Assertion ") == int(answers[2])
    assert f'URI="#{answers[3]}"' in case.SAML and case.SAML.index(answers[4]) < case.SAML.index("director" if "director" in case.SAML else "sora@")
    found = {f.title: f.proof for f in look_sso(case.SAML).findings}
    assert answers[4] in found["서명되지 않은 로그인 증명이 섞여 있음"] and "ju***" in found["엉뚱한 자리에 든 로그인 증명"]
    line = case.CODE.split("\n")[int(answers[5].rstrip("행")) - 1]
    assert line.split()[0] == answers[5] and "Assertion" in line


def test_forty_ninth_case_agrees_with_the_tools():
    from lab import case_study49 as case
    from lab.key_tool import look_keys
    answers = [q[1][0] for q in case.QUESTIONS]
    key, = look_keys(case.POST).keys
    assert answers[1] in key.shape.name and key.severity == "높음" and case.KEY not in key.shown
    assert f'href="https://{answers[0]}/' in case.MAIL and case.ACTIVITY.count(answers[2]) == 3
    first = next(row for row in case.ACTIVITY.split("\n") if answers[2] in row)
    assert "21:14" in case.POST and first.startswith("2028-02-17 21:17") and answers[3] == "3" and answers[5] in case.KEYS


def test_fiftieth_case_agrees_with_the_tools():
    from lab import case_study50 as case
    from lab.mcp_tool import look_mcp
    answers = [q[1][0] for q in case.QUESTIONS]
    found, = look_mcp(case.CONFIG).findings
    assert found.where == f"서버 {answers[0]}" and found.severity == "중간"
    orders = [f for f in look_mcp(case.TOOLS).findings if f.severity == "높음"]
    assert {f.title for f in orders} == {"사용자에게 숨기라고 시킴", "다른 파일을 읽어 넘기게 함"} and all(f"도구 {answers[1]}의" in f.where for f in orders)
    assert answers[2] in orders[0].proof + orders[1].proof and case.CALLS.count(f"/{answers[2]}") == case.CALLS.count(f"{answers[3]}=(") == 2
    assert next(r for r in case.VERSIONS.split("\n") if "2028-03-09" in r).startswith(answers[4]) and answers[5] in case.CALLS


def test_fifty_first_case_agrees_with_the_tools():
    from lab import case_study51 as case
    from lab.header_tool import look_headers
    answers = [q[1][0] for q in case.QUESTIONS]
    issue, = check_code(case.CODE).issues
    assert (issue.key, str(issue.line)) == ("wsorigin", answers[3]) and answers[4] in case.LOGIN and "SameSite" in repr(look_headers(case.LOGIN))
    foreign = [r for r in case.SOCKETS.split("\n") if f"https://{answers[1]}" in r]
    assert len(foreign) == int(answers[5]) == case.BIDS.count(f"  {answers[0]}  ") and case.MINE in foreign[0] and answers[6] in case.SOCKETS


def test_fifty_second_case_agrees_with_the_tools():
    from lab import case_study52 as case
    from lab.backup_tool import look_backup
    answers = [q[1][0] for q in case.QUESTIONS]
    script = {f.title: f.proof for f in look_backup(case.SCRIPT).findings}
    assert script["덤프가 실패해도 성공한 것으로 남음"].startswith(f"{answers[5]}행") and "웹에서 받을 수 있는 폴더에 둠" in script
    empty = next(f for f in look_backup(case.LISTING).findings if f.title == "비어 있는 백업")
    assert "db-2028-03-15" in empty.proof and f"{answers[3]}바이트" in empty.proof and case.WORK.count(answers[4]) == 2
    taken = [r for r in case.ACCESS.split("\n") if r.startswith(answers[1]) and int(r.split()[9]) > 10_000]
    assert len(taken) == 1 and f"db-{answers[0]}.sql.gz" in taken[0] and taken[0].split()[9] in case.LISTING
    assert answers[2] in next(r for r in case.ACCESS.split("\n") if r.startswith(answers[1])) and f"{answers[6]} 03:00" in case.LISTING


def test_fifty_third_case_agrees_with_the_tools():
    from lab import case_study53 as case
    from lab.history_log import look_history
    answers = [q[1][0] for q in case.QUESTIONS]
    login = case.CLUES[0][2].split("\n")
    accepted = [r for r in login if "Accepted" in r and case.THIEF in r]
    assert f"for {answers[0]} " in accepted[0] and "for dana " in accepted[1] and not any("Failed" in r and "dana" in r for r in login)
    guest, lab, dana = (look_history(text) for text in (case.GUEST, case.LAB, case.DANA))
    assert "2028-03-28 17:14:32" in guest.period and answers[1] == "02:14" and f"cat {answers[2]}" in case.GUEST
    typed, = lab.findings
    assert typed.frames == [int(answers[3])] and case.LAB.split("\n")[int(answers[3]) - 1] == case.TYPED and case.TYPED not in repr(lab)
    assert answers[5] in case.DANA and case.DANA.rstrip().endswith(answers[6]) and any("보냄" in f.title for f in dana.findings)
    assert [r for r in case.HOMES.split("\n") if r.startswith("-rw-r--r--")][0].endswith(answers[2])


def test_fifty_fourth_case_agrees_with_the_tools():
    from lab import case_study54 as case
    from lab.webroot_tool import look_webroot
    answers = [q[1][0] for q in case.QUESTIONS]
    issues = {i.key: i.line for i in check_code(case.CODE).issues}
    assert set(issues) == {"upload", "extcheck"} and str(issues["upload"]) == answers[1] and "'.jpg'" in case.CODE.split("\n")[issues["extcheck"] - 1] and f"/uploads/2028/03/{answers[0]}" in case.ACCESS and answers[0] not in case.FILES
    found = {f.title: f.files for f in look_webroot(case.FILES).findings}
    assert set(found) == {"고친 때를 다른 파일에 맞춰 놓음", "웹 서버가 만든 코드"} and all(len(rows) == 1 and answers[2] in rows[0] and f"손댄 때 {answers[3]}" in rows[0] and f"주인 {answers[4]}" in rows[0] for rows in found.values())
    assert answers[2] not in case.REPO and [r for r in case.ACCESS.split("\n") if "04/Apr/2028:03" in r][0].startswith(answers[5])


def test_fifty_fifth_case_agrees_with_the_tools():
    from lab import case_study55 as case
    from lab.ssh_tool import look_ssh, mark_of
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_ssh(case.HOSTS)
    marks = {k.no: k.mark for k, *_ in looked.hosts}
    assert marks[int(answers[2])] == mark_of(case.FAKE) and mark_of(case.FAKE) in case.TERMINAL and mark_of(case.REAL) in case.CHECK and mark_of(case.FAKE) != mark_of(case.REAL)
    assert answers[1] in case.TERMINAL and any("지문이 둘" in f.title and len(f.proof) == 2 for f in looked.findings)
    login = case.LOGIN.split("\n")
    assert f"haru from {answers[3]}" in login[2] and login[3].endswith(answers[4]) and login[6].startswith("Apr  9 03:20") and f"for {answers[4]} " in login[6] and "publickey for miso" in login[0]


def test_fifty_sixth_case_agrees_with_the_tools():
    from lab import case_study56 as case
    from lab.proxy_log import look_proxy
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_proxy(case.PROXY)
    found = {f.title: f for f in looked.findings}
    sent, beat, program = found["많은 자료를 바깥으로 보냄"], found["한 기기만 같은 곳에 일정하게 접속함"], found["실행 파일을 HTTP로 받음"]
    assert "2028-04-12 23:12:20" in sent.evidence[1] and "2028-04-12 23:12:20" in case.NOTE and "214.6MB" in sent.evidence[0] and answers[0] == "9" and answers[1] == "04-13 08:12"
    assert answers[3] in beat.where and "약 604초" in beat.evidence[0] and answers[4] in program.evidence[0] and answers[5] in case.STARTUP
    assert f"2028-04-13 07:58  {answers[2]}" in case.DOOR and {f.actor for f in looked.findings} == {case.DESIGN}
    assert {e.who for e in looked.events if "14:00" <= looked_time(e.ts) < "15:00"} == {case.GUARD}


def looked_time(ts):
    from lab.proxy_log import stamp
    return stamp(ts)[11:16]


def test_fifty_seventh_case_agrees_with_the_tools():
    from lab import case_study57 as case
    from lab.vpn_tool import look_vpn
    answers = [q[1][0] for q in case.QUESTIONS]
    found = {f.title: f.proof for f in look_vpn(case.CONF).findings}
    assert answers[0] in found["설정 파일에 없는 사용자가 있음"][0] and answers[1] in found["설정 파일에 없는 사용자가 있음"][0] and answers[6] in found["설정 파일에 없는 사용자가 있음"][0]
    assert "이민지" in found["주소를 모두 빼앗긴 사용자"][0] and len(found) == 2 and "PrivateKey" not in repr(found)
    move = next(row for row in case.LOGIN.split("\n") if "wg set" in row)
    assert answers[3] in move and f" {answers[4]} :" in move and answers[1] in move and answers[0] in move and answers[5].replace("-", "-") in case.ASKED


def test_fifty_eighth_case_agrees_with_the_tools():
    from lab import case_study58 as case
    from lab.unit_tool import look_units, read_units
    answers = [q[1][0] for q in case.QUESTIONS]
    found = {f.title: f.proof for f in look_units(case.EAST).findings}
    assert answers[1] in found["뒤의 파일이 root로 되돌림"][0] and len(found["뒤의 파일이 보호를 끔"]) == 3 and answers[2].replace("-", "-") in case.EAST
    east, west = read_units(case.EAST)[0], read_units(case.WEST)[0]
    assert east.root and not west.root and all(west.guarded(name) and not east.guarded(name) for name in answers[3:5]) and not look_units(case.WEST).findings
    assert answers[5] in case.WEST_SAID and answers[6] in case.EAST_SAID and f"uid=0({answers[0]})" in case.EAST_SAID


def test_fifty_ninth_case_agrees_with_the_tools():
    from lab import case_study59 as case
    from lab.sudo_tool import look_sudo, read_sudo
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_sudo(case.SUDOERS)
    found = {f.title: f.proof for f in looked.findings}
    assert answers[0] in found["켠 뒤에 셸을 열 수 있는 프로그램"][0] and f"/{answers[1]} " in found["켠 뒤에 셸을 열 수 있는 프로그램"][0] and answers[3] in found["이름 때문에 읽히지 않는 파일"][0]
    assert not any(r.noexec for r in read_sudo(case.SUDOERS).rules) and [r[4] for r in looked.rows if r[0] == answers[4]] == ["이 명령만"]
    # 파일 이름의 점만 지우면 막힌다
    assert not [r for r in read_sudo(case.SUDOERS.replace("40-watch.fix", "40-watch-fix")).rules if r.who == "sol"][-1].free and "NOEXEC" in case.SUDOERS
    assert answers[2] in case.AUTH and answers[5] in case.DIFF and f"/{answers[6]} -d 2028-04-01" in case.AUDIT


def test_sixtieth_case_agrees_with_the_tools():
    from lab import case_study60 as case
    from lab.share_tool import look_share
    answers = [q[1][0] for q in case.QUESTIONS]
    looked = look_share(case.SHARES)
    assert [f.title for f in looked.findings] == ["빈칸 하나 때문에 모두에게 열림"] and "192.168.0.22 (rw" in looked.findings[0].proof[0]
    assert ("/srv/cut", "192.168.0.22", "그 컴퓨터가 말하는 번호", "읽기") in looked.rows and not look_share(case.SHARES.replace(".22 (", ".22(")).findings
    assert f"{answers[0]}   {answers[3]}   읽기       /srv/cut/trailer/final_v7.mov    됨" in case.ACCESS and f"{answers[4]}:x:{answers[3]}:" in case.OWNERS
    assert any(answers[0] in r and answers[1] in r for r in case.LEASES.split("\n"))


def test_sixty_first_case_agrees_with_the_tools():
    from lab import case_study61 as case
    from lab.mailserver_tool import look_mailserver
    answers = [q[1][0] for q in case.QUESTIONS]
    found = look_mailserver(case.MAIN).findings
    assert [f.title for f in found] == ["안쪽 네트워크는 로그인 없이 보냄"] and answers[1] in found[0].proof[0]
    assert f"4XyD2: client=unknown[{answers[0]}]" in case.LOG and f"May  8 03:12:05  {answers[2]}:" in case.PROXY and f"May  7 23:51:07  {answers[4]}:" in case.PROXY
    assert f"sasl_username={answers[5]}\n" in case.LOG and case.PROXY.count(answers[6]) == 1 and f"2028-{answers[3]} 14:50" in case.PROXY


def test_sixty_second_case_agrees_with_the_tools():
    from lab import case_study62 as case
    from lab.nameserver_tool import look_nameserver
    answers = [q[1][0] for q in case.QUESTIONS]
    found = look_nameserver(case.CONF)
    assert [f.title for f in found.findings] == ["주소만 보고 도메인을 고치게 함"] and answers[3] in found.findings[0].proof[0]
    rows = [r for r in case.LOG.splitlines() if "adding an RR at 'www." in r]
    assert [r.rsplit(" ", 1)[1] for r in rows] == [answers[0], "203.0.113.80"] and all(f" {answers[1]}#" in r for r in rows) and answers[6] == answers[1]
    assert f"7200  IN A {answers[0]}" in case.REPORT and f"{answers[1]}   52:54:00:9e:44:18   {answers[2]} " in case.LISTS and case.LISTS.count(answers[4]) == 1
    hour, minute, _sec = rows[1].split()[1].split(":")
    assert f"{int(hour) + 7200 // 3600:02}:{minute}" == answers[5]


def test_sixty_third_case_agrees_with_the_tools():
    from lab import case_study63 as case
    from lab.windows_tool import look_windows
    answers = [q[1][0] for q in case.QUESTIONS]
    found = {f.title: "\n".join(f.proof) for f in look_windows(case.SETTINGS).findings}
    assert answers[1] in found["백신이 보지 않는 넓은 곳이 있음"] and answers[2] in found["찾아낸 나쁜 프로그램을 그대로 둠"] and answers[3] in found["로그인한 비밀번호를 메모리에 그대로 둠"] and answers[6] in found["백신을 끄지 못하게 막는 기능이 꺼짐"]
    assert len(found) == 4 and answers[0] in case.EVENTS and answers[1] in case.EVENTS and answers[3] in case.EVENTS
    assert f"2028-{answers[4]}  kim   다시 켜고" in case.LOGONS and case.LOGONS.strip().endswith(f"({answers[5]})")


def test_sixty_fourth_case_agrees_with_the_tools():
    from lab import case_study64 as case
    from lab.router_tool import look_router
    answers = [q[1][0] for q in case.QUESTIONS]
    found = look_router(case.CONF).findings
    assert [f.title for f in found] == ["간편 연결(WPS)을 켜 둠"] and answers[6] + "=" in case.CONF
    rows = [r for r in case.LOG.splitlines() if "hostapd:" in r]
    joined = [i for i, r in enumerate(rows) if r.endswith(f"AP-STA-CONNECTED {answers[0]}")]
    assert len(joined) == case.LOG.count("암호를 바꿈 ----") == 3 and all(f"msg={answers[2]} config_error=0" in rows[i - 1] for i in joined) and rows[joined[-1]].startswith(f"2028-{answers[1]}")
    assert case.LOG.count("config_error=18") == int(answers[4]) and f"  {answers[2]}     공유기" in case.MEANING and f"2028-{answers[5]}  계산대" in case.POSTS


def test_sixty_fifth_case_agrees_with_the_tools():
    from lab import case_study65 as case
    from lab.dbgrant_tool import look_dbgrant
    answers = [q[1][0] for q in case.QUESTIONS]
    found = {f.title: " ".join(f.proof) for f in look_dbgrant(case.GRANTS).findings}
    assert list(found) == ["모든 계정이 고칠 수 있는 표", "앞으로 만들 표까지 모두에게 엶"] and f"public.coupons  {answers[2]}=" in found["모든 계정이 고칠 수 있는 표"] and case.GRANTS.count(" " + answers[5]) == 2
    done = next(r for r in case.LOG.splitlines() if "UPDATE coupons" in r)
    assert done.startswith(f"2028-{answers[0]}") and "dashboard@shop" in done and case.LOG.index(f"UPDATE {answers[1]} ") < case.LOG.index("UPDATE coupons")
    assert next(r for r in case.LOG.splitlines() if "DEFAULT PRIVILEGES" in r).startswith(f"2028-{answers[3]}") and f"{answers[4]} 계정으로 로그인" in case.WHY
