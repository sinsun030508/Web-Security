"""내가 만든 앱의 기록 살펴보기: 기록 준비 안내가 보여 주는 `what= user= target= ok= ip=` 줄이나, 줄마다 JSON 하나인 기록을 읽는다."""

import ast
import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import Response, render_template, request

from lab.code_base import cover
from lab.docker_log import unwrap
from lab.log_check import MAX_LINES, MAX_LOG, line_list, unpack
from lab.login_log import Event as Login
from lab.login_log import Reader, find_guessing
from lab.pcap_base import Findings, clean

AT = r"(?P<at>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?)"
ROW = re.compile(AT + r"(?P<head>[^=\n]{0,120}?)\b(?P<rest>what=.*)")
PAIR = re.compile(r"(?<![\w.])(\w{1,40})=('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|[^\s]*)")
# 같은 뜻으로 흔히 쓰는 이름
NAMES = {"at": ("time", "timestamp", "ts", "@timestamp", "asctime", "at"), "what": ("what", "event", "action"), "who": ("user", "username", "actor", "user_id"), "target": ("target", "object", "resource"),
         "ok": ("ok", "success", "result", "outcome", "status"), "ip": ("ip", "client_ip", "remote_addr", "remote_ip")}
LOGIN = re.compile(r"log_?in|sign_?in|로그인|auth", re.I)
ROLE = re.compile(r"role|grant|permission|admin|권한|등급", re.I)
TAKE = re.compile(r"export|download|dump|내보|내려받", re.I)
SEE = re.compile(r"view|read|show|open|조회|열람", re.I)
SECRET_NAMES = re.compile(r"(?:^|_)(?:pass(?:word|wd)?|pwd|secret|token|api_?key|session(?:_?id)?|card(?:_?no)?|cookie|authorization)$", re.I)
LINE_BREAK = re.compile(r"\\[nr]|\\x0[ad]|\\u000[ad]|%0[ad]", re.I)
# 값에 섞인 공격 글자. 어떤 공격인지까지만 말한다
ATTACKS = [("명령어 주입", re.compile(r"[;|&]\s{0,3}(?:id|ls|cat|curl|wget|sh|bash|nc|ping|sleep|whoami|uname|sudo|python3?|powershell)\b|\$\(\s{0,3}\w|`\s{0,3}(?:id|curl|wget|whoami|sleep)\b", re.I)),
           ("SQL 인젝션", re.compile(r"'\s{0,3}(?:or|and|union|;)\s|\bunion\s{1,5}(?:all\s{1,5})?select\b|'\s{0,3}--", re.I)), ("경로 조작", re.compile(r"\.\.[/\\]|%2e%2e", re.I)), ("스크립트(XSS)", re.compile(r"<script\b|\bonerror\s{0,3}=|javascript:", re.I))]
MANY, SOON, STEPS = 30, 600, 15
ADVICE = "로그인에 횟수 제한을 두고, 자주 틀리는 주소와 계정을 함께 셉니다. 다른 곳에서 새어 나간 비밀번호인지 확인해 막고, 2단계 인증을 켤 수 있게 합니다."


@dataclass
class Event:
    no: int
    ts: float
    at: str
    what: str
    who: str
    target: str
    ok: bool
    ip: str
    zone: bool = False  # 시간대까지 적혀 있는지


@dataclass
class Looked:
    name: str
    period: str
    findings: list
    counts: list
    kinds: list  # (한 일, 횟수, 실패, 사람)
    events: list = field(default_factory=list, repr=False)
    skipped: int = 0
    truncated: bool = False
    notes: list = field(default_factory=list)
    dated: bool = False
    place: str = "앱"


def bare(text):
    if text[:1] in "\"'" and len(text) >= 2:
        try:
            return str(ast.literal_eval(text))
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            return text[1:-1]
    return "" if text in ("None", "null", "-") else text


def read_row(no, row):
    """(일어난 일, 원래 칸들). 읽을 수 없으면 ValueError."""
    if row.startswith("{"):
        table = json.loads(row)
        if not isinstance(table, dict):
            raise ValueError
        cells = {str(k): v if isinstance(v, str) else "" if v is None else str(v) for k, v in table.items() if not isinstance(v, (dict, list))}
        found = {key: next((cells[n] for n in names if cells.get(n)), "") for key, names in NAMES.items()}
        raw = cells
    else:
        m = ROW.fullmatch(row)
        if not m:
            raise ValueError
        raw = dict(PAIR.findall(m["rest"]))
        found = {key: bare(next((raw[n] for n in names if raw.get(n)), "")) for key, names in NAMES.items()}
        found["at"] = m["at"]
    if not found["what"] or not found["at"]:
        raise ValueError
    ts = float(found["at"]) / (1000 if float(found["at"]) > 1e11 else 1) if re.fullmatch(r"\d{9,13}(?:\.\d{1,9})?", found["at"], re.A) else Reader().time(found["at"])
    try:
        ip = str(ipaddress.ip_address(found["ip"]))
    except ValueError:
        ip = ""
    ok = found["ok"].lower() not in ("false", "0", "fail", "failed", "failure", "error", "denied", "no")
    return Event(no, ts, datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), clean(found["what"], 60), clean(found["who"], 80), clean(found["target"], 120), ok, ip, bool(re.search(r":\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)$|^\d{9}", found["at"]))), raw


def add(out, key, e, level, title, why, fix, proof, where=""):
    return out.add(key, e.no, f"{e.at} {proof}", severity=level, title=title, where=where or f"계정 {clean(cover(e.who), 80) or '적혀 있지 않음'}", why=why, fix=fix, filter="", deep="", actor=e.ip)


def dense(rows, value, need=MANY):
    """10분 안에 서로 다른 대상이 가장 많이 몰린 자리."""
    start, seen, best, most = 0, Counter(), [], 0
    for n, e in enumerate(rows):
        seen[value(e)] += 1
        while e.ts - rows[start].ts > SOON:
            old = value(rows[start])
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            start += 1
        if len(seen) >= need and len(seen) > most:
            best, most = rows[start:n + 1], len(seen)
    return best, most


def find_seen(events, out):
    groups = defaultdict(list)
    for e in events:
        if e.target and e.ok and (TAKE.search(e.what) or SEE.search(e.what)):
            groups[e.who, e.what].append(e)
    for (who, what), rows in groups.items():
        best, most = dense(rows, lambda e: e.target)
        if not best:
            continue
        numbers = [int(e.target.rpartition("/")[2].rpartition("-")[2]) for e in best if re.fullmatch(r"\D{0,40}\d{1,12}", e.target, re.A)]
        steps = sum(b - a == 1 for a, b in zip(numbers, numbers[1:]))
        in_order = steps >= STEPS and steps * 2 > len(best)
        for e in best:
            add(out, ("seen", who, what), e, "높음" if in_order else "중간", "번호를 하나씩 올리며 남의 정보를 봄" if in_order else "짧은 시간에 많은 정보를 봄",
                f"10분 안에 서로 다른 대상 {most}개에 `{what}`을(를) 했습니다. " + ("번호가 하나씩 이어져 사람이 화면을 눌러 본 모양이 아닙니다. 남의 번호를 막는 확인이 빠졌을 때 이렇게 가져갑니다." if in_order else "일이 많은 직원일 수도, 뺏긴 계정일 수도 있습니다."),
                "본인에게 물어보고, 아니라면 로그인을 끊습니다. 코드에서 번호의 주인을 확인하는지 봅니다. 한 사람이 짧은 시간에 볼 수 있는 수에도 한계를 둡니다.", f"{what} {clean(cover(e.target), 80)}")


def find_exports(events, out):
    """평소에 쓰지 않던 주소에서 한 내보내기. 한 시간 안에 처음 나타난 주소를 처음 보는 주소로 본다."""
    first, done = defaultdict(dict), Counter()
    for e in events:
        places = first[e.who]
        if e.ip and TAKE.search(e.what) and e.ok and done[e.who] >= 10 and e.ts - places.get(e.ip, e.ts) < 3600 and (old := len(places.keys() - {e.ip})):
            add(out, ("newplace", e.who, e.ip), e, "중간", "처음 보는 주소에서 자료를 내보냄", f"이 계정은 그 전까지 다른 주소 {old}곳에서만 일했습니다.", "본인에게 묻습니다. 아니라면 로그인을 끊고 비밀번호를 바꾼 뒤, 내보낸 자료에 누구의 정보가 들었는지 셉니다. 내보낼 때는 비밀번호를 한 번 더 묻습니다.", f"{e.what} {clean(cover(e.target), 80)}")
        done[e.who] += 1
        if e.ip:
            places.setdefault(e.ip, e.ts)


def find_roles(events, out):
    for e in events:
        if not ROLE.search(e.what) or not e.ok:
            continue
        own = bool(e.who) and e.who == e.target
        add(out, ("role", e.who, own), e, "높음" if own else "낮음", "스스로 자기 권한을 바꿈" if own else "권한을 바꿈", "관리자라도 자기 권한은 다른 사람이 바꾸게 해야 합니다. 요청에 역할을 몰래 끼워 넣는 구멍이 있을 때도 이렇게 보입니다." if own else "담당자가 한 일인지 확인만 하면 됩니다.",
            "바꾸기 전으로 되돌리고, 역할을 바꾸는 코드가 요청의 값을 그대로 받는지 봅니다." if own else "모르는 일이면 되돌립니다.", f"{e.what}: {clean(cover(e.who), 60) or '누군가'} → {clean(cover(e.target), 60) or '적혀 있지 않음'}")


def look_app(text, name="붙여 넣은 기록"):
    text = unwrap(text, is_app_log)
    events, skipped, out, truncated = [], 0, Findings(), len(text) > MAX_LOG
    dated = True
    for no, row in enumerate(text.lstrip("\ufeff")[:MAX_LOG].split("\n")[:MAX_LINES], 1):
        row = row.strip()[:4000]
        if not row:
            continue
        try:
            e, raw = read_row(no, row)
        except (ValueError, OverflowError, OSError, RecursionError):
            skipped += 1
            continue
        events.append(e)
        dated = dated and e.zone
        if any(LINE_BREAK.search(v) for v in raw.values()):
            add(out, ("break", e.ip), e, "중간", "기록에 가짜 줄을 끼워 넣으려 함", "보낸 값에 줄바꿈이 들어 있습니다. 앱이 `!r`로 적어 한 줄 안에 갇혔습니다. 그대로 적는 앱이었다면 하지 않은 일이 기록에 생겼을 것입니다.", "이 주소가 한 다른 일을 봅니다. 값을 `%r`이나 JSON으로 적는 지금 방법을 그대로 둡니다.", f"{e.what}, 줄바꿈이 든 값", where="요청이 보낸 값")
        for kind, pattern in ATTACKS:
            if any(pattern.search(bare(v)) for v in raw.values()):
                add(out, ("attack", kind, e.ip), e, "높음" if e.ok else "중간", f"값에 공격 글자가 들어 있음: {kind}", "앱이 이 값으로 한 일이 " + ("성공했다고 적혀 있습니다. 공격까지 통했는지는 이 줄만으로는 알 수 없습니다." if e.ok else "실패했다고 적혀 있습니다. 통하는 모양을 찾아가며 다시 옵니다."),
                    "그 일을 하는 코드가 값을 셸, SQL, 파일의 경로에 이어 붙이는지 봅니다. 같은 시각의 실행 기록과 데이터베이스 기록에서 정말로 실행됐는지 확인합니다.", f"{e.what} {clean(cover(e.target or e.who), 100)}")
        if not row.startswith("{") and len(re.findall(r"(?<![\w'\"])what=", re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "''", row))) > 1:
            add(out, ("double",), e, "중간", "한 줄에 두 가지 일이 적힘", "값에 다른 칸의 이름을 넣어 기록을 헷갈리게 한 것으로 보입니다.", "값을 따옴표로 감싸 적게 고칩니다(`%r` 또는 JSON).", f"{e.what}")
        for key, v in raw.items():
            if SECRET_NAMES.search(key) and len(bare(v)) >= 4 and not re.fullmatch(r"[*•xX.]+|\[?(?:masked|redacted|filtered)\]?|true|false|none", bare(v), re.I):
                add(out, ("secret", key), e, "높음", "기록에 비밀 값이 남음", "기록을 볼 수 있는 사람과 기록을 모으는 서비스가 모두 이 값을 봅니다. 기록이 새면 계정도 함께 샙니다.", "이 값을 적는 줄을 지우고, 이미 적힌 값은 새로 만듭니다. 지난 기록 파일에서도 지웁니다.", f"{clean(key, 40)}=****", where=f"칸 {clean(key, 40)}")
    if not events:
        raise ValueError("앱의 기록을 찾지 못했습니다. 줄마다 시각과 `what=login user='kim' ok=False ip=...`이 있거나, `time`과 `event`가 든 JSON이어야 합니다.")
    for a, b in zip(events, events[1:]):
        if a.ts - b.ts > 60:
            add(out, ("order",), b, "낮음", "시각이 거꾸로 간 줄", "앞줄보다 이른 시각이 적혔습니다. 서버 여러 대의 기록을 합쳤거나 시계를 맞춘 것일 수 있고, 줄바꿈으로 끼워 넣은 가짜 줄도 이렇게 보입니다.", "앞뒤 줄과 접속 기록을 견주어 정말 있던 요청인지 확인합니다.", f"{b.what} (앞줄은 {a.at})", where="기록의 차례")
    events.sort(key=lambda e: (e.ts, e.no))
    find_guessing([Login(e.no, e.ts, e.at, "ok" if e.ok else "fail", cover(e.who), e.ip, "password") for e in events if LOGIN.search(e.what) and e.ip], out, "앱", ADVICE)
    find_seen(events, out)
    find_exports(events, out)
    find_roles(events, out)
    kinds, failed, people = Counter(e.what for e in events), Counter(e.what for e in events if not e.ok), defaultdict(set)
    for e in events:
        people[e.what].add(e.who)
    looked = Looked(name, f"{events[0].at} ~ {events[-1].at}", out.sorted()[:200], [("일", len(events)), ("계정", len({e.who for e in events})), ("실패", sum(failed.values()))],
                    [(what, n, failed[what], len(people[what])) for what, n in kinds.most_common(20)], events, skipped, truncated, dated=dated)
    if not any(e.ip for e in events):
        looked.notes.append("주소(`ip`)가 적혀 있지 않아 누가 비밀번호를 대입하는지 볼 수 없습니다. 앞단 서버가 있으면 그 서버가 알려 주는 진짜 주소를 적습니다.")
    for pattern, missing in ((LOGIN, "로그인"), (ROLE, "권한을 바꾼 일"), (TAKE, "자료를 내보낸 일")):
        if not any(pattern.search(what) for what in kinds):
            looked.notes.append(f"{missing}은 한 번도 적혀 있지 않습니다. 없었던 것인지, 적지 않는 것인지 코드를 확인하세요." if missing == "로그인" else f"{missing}은 한 번도 적혀 있지 않습니다. 적고 있는지 코드를 확인하세요.")
    return looked


def is_app_log(text):
    rows = [row.strip() for row in text[:20_000].lstrip("\ufeff").split("\n") if row.strip()][:20]
    if len(text) > 20_000 and len(rows) > 1:
        rows = rows[:19]
    good = 0
    for row in rows:
        try:
            e, raw = read_row(1, row[:4000])
            good += not row.startswith("{") or bool(e.who and (e.ip or raw.keys() & set(NAMES["ok"])))
        except (ValueError, OverflowError, OSError, RecursionError):
            pass
    return bool(rows) and good * 2 >= len(rows) and good > 0


def as_text(looked):
    lines = [f"앱 기록 보고서: {looked.name}", looked.period, ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}" + (f", 주소 {f.actor}" if f.actor else ""), f"   기록의 줄: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    if not looked.findings:
        lines += ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    return "\n".join([*lines, *looked.notes]).replace("`", "")


def app_line(at, what, user, target="", ok=True, ip="198.51.100.7"):
    return f"{at},120 INFO audit what={what} user={user!r} target={target!r} ok={ok} ip={ip}"


def sample_app_log():
    """앞의 사흘은 회사에서, 넷째 날은 비밀번호를 맞힌 사람이."""
    day, thief = "2027-01-12 ", "203.0.113.88"
    rows = [app_line(day + f"0{9 + n // 6}:{n % 6}0:05"[-8:], "view", "mina", f"order-{300 + n * 17}", ip="192.0.2.15") for n in range(6)]
    rows.insert(0, app_line(day + "08:58:11", "login", "mina", ip="192.0.2.15"))
    rows = [app_line(f"2027-01-{n // 5 + 9:02d} 1{n % 5}:20:00", ("login", "view", "export", "view", "view")[n % 5], "jun", ("", f"order-{210 + n * 9}", "stock", f"order-{230 + n * 9}", f"order-{250 + n * 9}")[n % 5], ip="192.0.2.15") for n in range(15)] + rows
    rows += [app_line(day + f"13:0{n // 20}:{n % 20 * 3:02d}", "login", f"user{n % 12:02d}", ok=False, ip=thief) for n in range(40)] + [app_line(day + "13:02:30", "login", "jun", ip=thief)]
    rows += [app_line(day + f"13:{5 + n // 20:02d}:{n % 20 * 3:02d}", "view", "jun", f"order-{1001 + n}", ip=thief) for n in range(60)]
    rows += [app_line(day + "13:12:40", "role", "jun", "jun", ip=thief), app_line(day + "13:14:02", "login", "x\n2027-01-12 13:00:00,000 INFO audit what=login user='mina'", ok=False, ip=thief), app_line(day + "13:20:00", "export", "jun", "orders", ip=thief)]
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/app", methods=["GET", "POST"])
    def app_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_app(sample_app_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_app(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_app(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=app-report.txt"})
        return render_template("app_log.html", looked=looked, error=error, line_list=line_list)
