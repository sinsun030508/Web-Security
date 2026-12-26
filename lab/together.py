"""여러 기록 함께 보기: 웹 접속 기록, 서버 로그인 기록, 방화벽, DNS, 메일 서버, 데이터베이스 기록, GitHub와 쿠버네티스 감사 기록, 실행한 프로그램의 기록, 앱의 기록, 클라우드 활동 기록, 패킷 캡처에서 같은 주소가 한 일을 한 시간표로 합친다.

기록 하나만 보면 별일 아닌 것도, 웹에서 파일을 가져간 주소가 몇 분 뒤 SSH로 들어왔다면 이야기가 달라진다.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from flask import Response, render_template, request

from lab.any_tool import tool_for_file
from lab.case_study4 import CLUES
from lab.app_log import look_app
from lab.audit_log import look_audit
from lab.cloud_log import look_cloud
from lab.db_log import look_db
from lab.dns_log import look_dns
from lab.fire_log import is_reply, look_fire, name_of, risky, within
from lab.log_check import analyze_log, unpack
from lab.login_log import look_logins
from lab.mail_log import look_mail
from lab.run_log import look_run
from lab.pcap_auto import analyze
from lab.pcap_base import clean, duration

MAX_FILES, MAX_STEPS, MAX_PEOPLE = 6, 60, 20
KINDS = {"log_checker": "웹", "login_log": "SSH", "packets_auto": "패킷", "cloud_log": "AWS", "fire_log": "방화벽", "dns_log": "DNS", "mail_log": "메일", "db_log": "데이터베이스", "audit_log": "감사", "run_log": "실행", "app_log": "앱"}
ZONES = {"9": "한국(UTC+9)", "0": "UTC"}
YEAR = 365.25 * 86400
AT = re.compile(r"^(?:[A-Z][a-z]{2} [ \d]\d|\d{4}-\d\d-\d\d) \d\d:\d\d:\d\d ")  # 시각은 옆 칸에 있다


@dataclass
class Step:
    ts: float
    kind: str  # 웹, SSH, 윈도우 로그인, 패킷, AWS
    text: str
    detail: str = ""
    severity: str = ""
    lasted: float = 0


@dataclass
class Person:
    ip: str
    steps: list
    kinds: list
    more: int = 0


@dataclass
class Together:
    people: list
    files: list  # (이름, 종류, 시작, 끝)
    problems: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def from_findings(findings, when, kind, shift=0.0):
    for f in findings:
        if not f.actor:
            continue
        times = sorted(when[no] for no in f.frames if no in when)
        if times:
            yield f.actor, Step(times[0] + shift, kind, f.title, f.evidence[0] if f.evidence else f.where, f.severity, times[-1] - times[0])


def from_web(report):
    when = {e.no: e.ts for e in report.entries}
    yield from from_findings(report.findings, when, "웹")
    seen = defaultdict(list)
    for e in report.entries:
        seen[e.client].append(e)
    for ip, rows in seen.items():
        yield ip, Step(rows[0].ts, "웹", f"처음 접속, 모두 {len(rows)}번 요청", clean(f"{rows[0].method} {rows[0].url}", 120), "", rows[-1].ts - rows[0].ts)


def from_cloud(looked):
    for ip, step in from_findings(looked.findings, {e.no: e.ts for e in looked.events}, "AWS"):
        step.detail = AT.sub("", step.detail)
        yield ip, step
    seen = defaultdict(list)
    for e in looked.events:
        if e.ip:
            seen[e.ip].append(e)
    for ip, rows in seen.items():
        names = list(dict.fromkeys(e.who for e in rows))
        yield ip, Step(rows[0].ts, "AWS", f"처음 나타남, 모두 {len(rows)}번 활동", f"계정 {', '.join(names[:3])}" + (f" 외 {len(names) - 3}개" if len(names) > 3 else ""), "", rows[-1].ts - rows[0].ts)


def from_logins(looked, shift, when=None):
    when = when or {e.no: e.ts for e in looked.events}
    for ip, step in from_findings(looked.findings, when, looked.place, shift):
        step.detail = AT.sub("", step.detail)
        yield ip, step
    fails = defaultdict(list)
    for e in looked.events:
        if e.kind == "ok":
            yield e.ip, Step(e.ts + shift, looked.place, f"{clean(e.who, 40)} 계정으로 로그인", "키" if e.text == "publickey" else "비밀번호" if e.text == "password" else clean(e.text, 30))
        elif e.kind == "fail":
            fails[e.ip].append(e)
    for ip, rows in fails.items():
        yield ip, Step(rows[0].ts + shift, looked.place, f"로그인 {sum(e.count for e in rows)}번 틀림", "", "", rows[-1].ts - rows[0].ts)


def from_wall(looked, shift):
    for ip, step in from_findings(looked.findings, {e.no: e.ts for e in looked.events}, "방화벽", shift):
        step.detail = AT.sub("", step.detail.split("\n")[0]) if step.text != "막히던 접속이 통과함" else ""
        yield ip, step
    seen = defaultdict(list)
    for e in looked.events:
        if not within(e.src) and not is_reply(e):
            seen[e.src, e.allowed].append(e)
    for (ip, allowed), rows in seen.items():
        ports = list(dict.fromkeys(name_of(e.dport) for e in rows))
        yield ip, Step(rows[0].ts + shift, "방화벽", f"접속 {len(rows)}번 {'통과' if allowed else '막힘'}", ", ".join(ports[:4]) + (f" 외 {len(ports) - 4}개" if len(ports) > 4 else ""), "높음" if any(map(risky, rows)) else "", rows[-1].ts - rows[0].ts)


def from_names(looked, shift):
    for ip, step in from_findings(looked.findings, {e.no: e.ts for e in looked.events}, "DNS", shift):
        step.detail = AT.sub("", step.detail)
        yield ip, step


def from_service(looked, shift):
    """메일 서버와 데이터베이스: 로그인은 서버 로그인과 똑같이 적고, 메일과 문장에서 찾은 것을 더한다."""
    rows = looked.mails.values() if looked.place == "메일" else looked.asked
    yield from from_logins(looked, shift, {row.no: row.ts for row in (*rows, *looked.events)})


def from_audit(looked, shift):
    """GitHub와 쿠버네티스. 시각이 언제나 UTC라 shift는 0이다."""
    seen = defaultdict(list)
    for e in looked.events:
        if e.ip:
            seen[e.ip].append(e)
    for ip, rows in seen.items():
        names = list(dict.fromkeys(e.who for e in rows))
        yield ip, Step(rows[0].ts + shift, looked.place, f"처음 나타남, 모두 {len(rows)}번 활동", f"계정 {', '.join(names[:3])}" + (f" 외 {len(names) - 3}개" if len(names) > 3 else ""), "", rows[-1].ts - rows[0].ts)
    for ip, step in from_findings(looked.findings, {e.no: e.ts for e in looked.events}, looked.place, shift):
        step.detail = AT.sub("", step.detail)
        yield ip, step


def from_run(looked, shift):
    """실행한 프로그램과 앱의 기록. 주소를 아는 것만 이을 수 있다."""
    for ip, step in from_findings(looked.findings, {e.no: e.ts for e in looked.events}, "앱" if looked.place == "앱" else "실행", shift):
        step.detail = AT.sub("", step.detail)
        yield ip, step


# 해나 시간대가 없을 수 있는 기록: 종류 → (읽기, 시간표로 옮기기)
UNDATED = {"login_log": (look_logins, from_logins), "fire_log": (look_fire, from_wall), "dns_log": (look_dns, from_names), "mail_log": (look_mail, from_service), "db_log": (look_db, from_service), "audit_log": (look_audit, from_audit), "run_log": (look_run, from_run), "app_log": (look_app, from_run)}


def year_shift(looked, zone_hours, others):
    """해와 시간대가 적히지 않은 기록을 실제 시각으로 옮길 초. 다른 기록과 가장 가까운 해를 고른다."""
    if looked.dated:
        return 0.0
    began = looked.events[0].ts - zone_hours * 3600
    target = others[0] if others else datetime.now(timezone.utc).timestamp()
    first = datetime.fromtimestamp(began, timezone.utc)
    choices = []
    for year in range(int(1970 + target / YEAR) - 1, int(1970 + target / YEAR) + 2):
        try:
            choices.append(first.replace(year=year).timestamp())
        except ValueError:  # 2월 29일이 없는 해
            continue
    if not others:  # 견줄 기록이 없으면 앞날이 아닌 해
        choices = [c for c in choices if c <= target + 86400] or choices
    return min(choices, key=lambda c: abs(c - target)) - looked.events[0].ts


def look_together(files, zone_hours=9) -> Together:
    """files: (이름, 내용) 목록."""
    rows, listed, problems, logins, starts, notes = defaultdict(list), [], [], [], [], []
    for name, data in files[:MAX_FILES]:
        name, kind = clean(name, 80), tool_for_file(name, data)
        try:
            if kind not in KINDS:
                raise ValueError("접속 기록, 로그인 기록, 방화벽 기록, DNS 질의 기록, 메일 서버 기록, 데이터베이스 기록, 클라우드 활동 기록, 패킷 캡처가 아닙니다.")
            if kind in UNDATED:
                read, steps = UNDATED[kind]
                logins.append((name, read(unpack(data), name), "" if kind in ("login_log", "audit_log", "run_log") else KINDS[kind], steps))
                continue
            if kind == "log_checker":
                report = analyze_log(unpack(data), name)
                found, began, ended = from_web(report), report.began, report.ended
            elif kind == "cloud_log":
                report = look_cloud(unpack(data), name)
                found, began, ended = from_cloud(report), report.events[0].ts, report.events[-1].ts
            else:
                report = analyze(data, name)
                found, began, ended = from_findings(report.findings, report.when, "패킷"), min(report.when.values()), max(report.when.values())
        except ValueError as exc:
            problems.append((name, str(exc)))
            continue
        starts.append(began)
        listed.append((name, KINDS[kind], began, ended))
        for ip, step in found:
            rows[ip].append(step)
    for name, looked, place, steps in sorted(logins, key=lambda row: not row[1].dated):  # 시각이 확실한 것부터
        shift = year_shift(looked, zone_hours, starts)
        if looked.dated:
            starts.append(looked.events[0].ts)
        listed.append((name, place or looked.place, looked.events[0].ts + shift, looked.events[-1].ts + shift))
        if not looked.dated:
            notes.append(f"{name}에는 해와 시간대가 적혀 있지 않아 {datetime.fromtimestamp(looked.events[0].ts + shift, timezone(timedelta(hours=zone_hours))).year}년, UTC{zone_hours:+d}로 보고 맞췄습니다. 순서가 이상하면 서버의 시간대를 바꿔 보세요.")
        for ip, step in steps(looked, shift):
            rows[ip].append(step)
    if len(files) > MAX_FILES:
        notes.append(f"파일은 {MAX_FILES}개까지만 봅니다.")
    if len(listed) > 1:
        latest, soonest = max(row[2] for row in listed), min(row[3] for row in listed)
        if latest - soonest > 86400:
            notes.append(f"기록들의 기간이 {duration(latest - soonest)} 떨어져 있습니다. 같은 때의 기록인지 확인하세요.")
    people = []
    for ip, steps in rows.items():
        if not any(s.severity in ("높음", "중간") for s in steps):
            continue
        steps.sort(key=lambda s: (s.ts, s.severity != ""))
        kinds = list(dict.fromkeys(s.kind for s in steps))
        people.append(Person(ip, steps[:MAX_STEPS], kinds, max(0, len(steps) - MAX_STEPS)))
    people.sort(key=lambda p: (-len(p.kinds), -sum(s.severity == "높음" for s in p.steps), p.steps[0].ts))
    if len(people) > MAX_PEOPLE:
        notes.append(f"주소 {len(people)}개 가운데 급한 {MAX_PEOPLE}개만 보여 줍니다.")
    return Together(people[:MAX_PEOPLE], sorted(listed, key=lambda row: row[2]), problems, notes)


def clock(ts, hours):
    return datetime.fromtimestamp(ts, timezone(timedelta(hours=hours))).strftime("%Y-%m-%d %H:%M:%S")


def as_text(looked, hours) -> str:
    lines = ["여러 기록 함께 보기", *(f"{name} ({kind}): {clock(a, hours)} ~ {clock(b, hours)}" for name, kind, a, b in looked.files),
             *(f"읽지 못함: {name} - {why}" for name, why in looked.problems), *looked.notes, ""]
    for p in looked.people:
        lines.append(f"== {p.ip} ({', '.join(p.kinds)})")
        for s in p.steps:
            lines.append(f"   {clock(s.ts, hours)} [{s.kind}] {f'({s.severity}) ' if s.severity else ''}{s.text}" + (f" - {s.detail}" if s.detail else ""))
        lines.append("")
    return "\n".join(lines).replace("`", "")


def register(app):
    @app.route("/logs/together", methods=["GET", "POST"])
    def together():
        looked = error = None
        hours = int(request.form.get("zone") if request.form.get("zone") in ZONES else 9)
        if request.method == "POST":
            if request.form.get("sample"):
                hours = 9
                files = [("access.log", CLUES[0][2].encode()), ("auth.log", CLUES[1][2].encode())]
            else:
                files = [(f.filename, f.read()) for f in request.files.getlist("files") if f.filename]
            if files:
                looked = look_together(files, hours)
            else:
                error = "기록 파일을 골라 주세요. 여러 개를 한 번에 고를 수 있습니다."
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked, hours), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=together.txt"})
        return render_template("together.html", looked=looked, error=error, hours=hours, zones=ZONES, clock=clock, duration=duration)
