"""웹 방화벽 기록 살펴보기: ModSecurity(OWASP CRS)의 오류 기록과 감사 기록(JSON, 글)에서 막지 않고 적기만 한 공격, 막힌 뒤 통과한 요청, 멀쩡한 손님을 막은 규칙을 찾는다.

규칙에 걸린 것은 공격이라는 증거가 아니다. 어떤 요청이 왜 걸렸는지와, 결국 막았는지를 나누어 말한다.
"""

import ipaddress
import json
import re
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import Response, render_template, request

from lab.deep import TOPICS
from lab.docker_log import unwrap
from lab.fire_log import within
from lab.log_check import MAX_LINES, MAX_LOG, line_list, unpack
from lab.login_log import Reader
from lab.pcap_base import PASSWORD_FIELD, TOKEN_FIELD, Findings, clean
from lab.pcap_block import nftables

MARK = re.compile(r'\bModSecurity: (?:Warning|Access denied|Access allowed|Rule \d|Audit)[^\n]*\[id "\d')
OPEN = re.compile(r'\{"transaction":\s?\{"(?:client_ip|time_stamp|time|transaction_id|remote_address)"')
SECTION = re.compile(r"-{2,3}([\w.-]{4,40}?)-{1,3}([A-Z])--")
TAGGED = re.compile(r'\[(id|msg|data|tag|uri|unique_id|severity|hostname) "((?:[^"\\]|\\.)*)"\]')
CLIENT = re.compile(r"\[client ([0-9A-Fa-f.:]+?)(?::\d{1,5})?\]")
APACHE_TIME = re.compile(r"\[?[A-Z][a-z]{2} ([A-Z][a-z]{2} [ \d]\d) (\d\d:\d\d:\d\d)(?:\.\d+)? (\d{4})\]?")
NGINX_TIME = re.compile(r"(\d{4})/(\d\d)/(\d\d) (\d\d:\d\d:\d\d) \[")
ZONED = re.compile(r"\[?(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d:\d\d:\d\d)(?:\.\d+)? ([+-]\d{4})\]?")
AUDIT = re.compile(r"^" + SECTION.pattern.replace("[A-Z]", "A") + r"\r?\n" + ZONED.pattern, re.M)
FIRST = re.compile(r"([A-Z]{3,20}) (\S{1,4000})")
STATUS = re.compile(r"HTTP/[\d.]{1,3} (\d{3})\b")
WITHIN = re.compile(r"(?:Matched Data: (?P<found>.{0,300}?) found within |found within |against variable `|\bat )(?P<var>[A-Z][A-Z_]{2,40}(?::[^\s'`]{1,120}?)?)(?=: |'|\. |\.?$)", re.S)
SCORE = re.compile(r"Total Score: (\d{1,6})|Score \(Total: (\d{1,6})")
SECRET = re.compile(r"((?:pass|pwd|secret|token|session|auth|key|card)\w{0,20}[\"']?\s{0,3}[=:]\s{0,3}[\"']?)[^&\s\"',;]{1,300}", re.I)
VALUES = ("ARGS", "REQUEST_BODY", "XML", "REQUEST_COOKIES", "FILES")  # 손님이 적은 글이 든 곳
TYPES = {"attack-sqli": ("SQL 인젝션", "sqli"), "attack-xss": ("XSS", "xss"), "attack-lfi": ("서버의 파일 읽기", "traversal"), "attack-rfi": ("바깥의 파일 읽히기", "ssrf"), "attack-ssrf": ("SSRF", "ssrf"), "attack-rce": ("명령어 주입", "cmdi"),
         "attack-injection-php": ("PHP 코드 넣기", ""), "attack-injection-java": ("자바 코드 넣기(Log4Shell 등)", ""), "attack-injection-generic": ("코드 넣기", ""), "attack-ssti": ("템플릿 인젝션", "ssti"), "attack-ldap": ("LDAP 인젝션", "ldap"), "attack-fixation": ("세션 고정", "fixation"),
         "attack-reputation-scanner": ("점검 도구의 요청", ""), "attack-reputation-crawler": ("점검 도구의 요청", ""), "attack-disclosure": ("응답으로 정보가 나감", "errors")}
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
GUESTS = 3


@dataclass
class Rule:
    id: str
    msg: str
    types: list
    var: str
    found: str


@dataclass
class Hit:
    """요청 하나"""
    no: int
    ts: float = 0.0
    at: str = ""
    ip: str = ""
    method: str = ""
    uri: str = ""
    status: int = 0
    blocked: bool = False
    over: bool = False  # 점수가 넘어 막아야 했던 것
    score: int = 0
    rules: list = field(default_factory=list)
    kind: str = "waf"

    @property
    def path(self):
        return self.uri.partition("?")[0]

    @property
    def types(self):
        return list(dict.fromkeys(t for r in self.rules for t in r.types))

    @property
    def bad(self):
        return bool(self.over or self.blocked)


@dataclass
class Looked:
    name: str
    period: str
    findings: list
    counts: list
    table: list
    rules: list
    events: list = field(default_factory=list, repr=False)
    dated: bool = False
    skipped: int = 0
    truncated: bool = False
    notes: list = field(default_factory=list)
    place: str = "웹 방화벽"


def hide(text, size=120):
    return clean(SECRET.sub(r"\1****", text[:2000]), size)


def address(uri):
    """주소에서 비밀 값이 든 자리만 가린다."""
    path, mark, query = uri[:2000].partition("?")
    parts = []
    for pair in query.split("&"):
        name, same, value = pair.partition("=")
        parts.append(name + same + ("****" if value and secret_name(name) else urllib.parse.unquote_plus(value)))
    return clean(path + mark + "&".join(parts), 160)


def secret_name(name):
    return bool(PASSWORD_FIELD.search(name) or TOKEN_FIELD.search(name) or re.search(r"cookie|authorization|session", name, re.I))


class Log:
    def __init__(self):
        self.hits, self.skipped, self.zoned, self.watching = {}, 0, 0, False
        self.clock = Reader()

    def hit(self, key, no):
        return self.hits.setdefault(key or f"line{no}", Hit(no))

    def when(self, hit, text):
        if hit.ts:
            return
        if m := ZONED.search(text[:200]):
            hit.at = f"{m[3]}-{MONTHS.get(m[2], 1):02}-{m[1]} {m[4]}"
            hit.ts = self.clock.time(f"{hit.at}{m[5]}")
            self.zoned += 1
            return
        if m := NGINX_TIME.search(text[:60]):
            hit.at = f"{m[1]}-{m[2]}-{m[3]} {m[4]}"
        elif m := APACHE_TIME.search(text[:60]):
            month, _space, day = m[1].partition(" ")
            hit.at = f"{m[3]}-{MONTHS.get(month, 1):02}-{int(day):02} {m[2]}"
        else:
            return
        hit.ts = datetime.fromisoformat(hit.at).replace(tzinfo=timezone.utc).timestamp()

    def rule(self, hit, number, msg, tags, said, data):
        """규칙 하나가 걸렸다. 같은 요청에서 같은 규칙은 한 번만 센다."""
        if "Access denied" in said[:60]:
            hit.blocked = True
        if m := SCORE.search(msg):
            hit.score = max(hit.score, int(m[1] or m[2]))
        if number[:3] in ("949", "959"):
            hit.over = True
            return
        if number[:3] == "980" or not number:
            return
        spot = WITHIN.search(data[:3000]) or WITHIN.search(said[:6000])
        var = spot["var"] if spot else ""
        if any(r.id == number and r.var == var for r in hit.rules) or len(hit.rules) >= 60:
            return
        found = (spot["found"] if spot and spot["found"] else data)[:300]
        types = [TYPES[t][0] for t in tags if t in TYPES]
        hit.rules.append(Rule(number, clean(msg, 160), types, var, "****" if secret_name(var) else hide(found, 80)))

    def words(self, hit, text):
        """[id "…"] [msg "…"]처럼 이어진 글. 접속을 적은 오류 기록과 감사 기록의 H 부분이 같다."""
        got, tags = {}, []
        for m in TAGGED.finditer(text[:12_000]):
            value = re.sub(r"\\x([0-9a-f]{2})", lambda h: chr(int(h[1], 16)), m[2]).replace('\\"', '"')
            if m[1] == "tag":
                tags.append(value)
            else:
                got.setdefault(m[1], value)
        self.rule(hit, got.get("id", ""), got.get("msg", ""), tags, text.partition("ModSecurity: ")[2] or text, got.get("data", ""))
        return got

    def error_row(self, no, row):
        key = re.search(r'\[unique_id "([^"]{1,80})"\]', row)
        hit = self.hit(key and key[1], no)
        self.when(hit, row)
        got = self.words(hit, row)
        if m := CLIENT.search(row):
            hit.ip = hit.ip or m[1]
        hit.uri = hit.uri or got.get("uri", "")
        if m := re.search(r'request: "([A-Z]{3,20}) (\S{1,4000})', row):
            hit.method, hit.uri = m[1], m[2]
        if m := re.search(r"with code (\d{3})", row):
            hit.status = int(m[1])

    def json_row(self, no, row):
        box = json.loads(row)
        head = box["transaction"]
        hit = self.hit(str(head.get("unique_id") or head.get("transaction_id") or ""), no)
        self.when(hit, str(head.get("time_stamp") or head.get("time") or ""))
        hit.ip = str(head.get("client_ip") or head.get("remote_address") or hit.ip)
        asked, answer = box.get("request") or head.get("request") or {}, box.get("response") or head.get("response") or {}
        first = FIRST.match(str(asked.get("request_line") or f"{asked.get('method', '')} {asked.get('uri', '')}"))
        if first:
            hit.method, hit.uri = first[1], first[2]
        code = answer.get("http_code") or answer.get("status")
        hit.status = code if isinstance(code, int) else hit.status
        hit.blocked |= head.get("is_interrupted") is True or (box.get("audit_data") or {}).get("action", {}).get("intercepted") is True
        mode = (head.get("producer") or {}).get("secrules_engine") or (box.get("audit_data") or {}).get("engine_mode")
        self.watching |= re.sub(r"[_ ]", "", str(mode)).lower() == "detectiononly"
        for m in (head.get("messages") or [])[:200]:
            more = m.get("details") or {}
            tags = more.get("tags")
            self.rule(hit, str(more.get("ruleId", "")), str(m.get("message", "")), [str(t) for t in tags] if isinstance(tags, list) else [], str(more.get("match", "")), str(more.get("data", "")))
        for text in ((box.get("audit_data") or {}).get("messages") or [])[:200]:
            self.words(hit, str(text))


def read_log(text):
    log, key, part, hit, waiting = Log(), "", "", None, {}
    for no, raw in enumerate(text.lstrip("\ufeff")[:MAX_LOG].splitlines()[:MAX_LINES], 1):
        row = raw.strip()
        try:
            if OPEN.match(row):
                log.json_row(no, row)
            elif m := SECTION.fullmatch(row):
                if m[2] == "A" or m[1] != key:
                    hit = None
                key, part = m[1], m[2]
                if hit is None and m[2] != "A":
                    hit = waiting.get(key)
            elif part and not raw[:1].isspace() and row and not MARK.search(row[:20_000]) and part in "ABFH" and not row.startswith("Message: "):
                if part == "A" and ZONED.match(row):
                    words = row.partition("] ")[2].split(" ")
                    if len(words) < 2:
                        raise ValueError
                    hit = waiting[key] = log.hit(words[0], no)
                    log.when(hit, row)
                    hit.ip = words[1]
                elif part == "B" and hit and not hit.method and (m := FIRST.match(row)):
                    hit.method, hit.uri = m[1], m[2]
                elif part == "F" and hit and (m := STATUS.match(row)):
                    hit.status = int(m[1])
                elif part == "H" and hit and row.startswith("Action: Intercepted"):
                    hit.blocked = True
                elif part == "H" and "DETECTION_ONLY" in row:
                    log.watching = True
            elif part == "H" and hit and (row.startswith(("Message: ", "ModSecurity: "))):
                log.words(hit, row)
            elif MARK.search(row[:20_000]) and not row.startswith("Apache-Error:"):
                log.error_row(no, row)
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            log.skipped += 1
    good = []
    for hit in log.hits.values():
        try:
            ipaddress.ip_address(hit.ip)
        except ValueError:
            log.skipped += 1
            continue
        if hit.ts and (hit.rules or hit.bad):
            good.append(hit)
    return log, sorted(good, key=lambda h: (h.ts, h.no))


def is_waf_log(text):
    head = text[:300_000]
    return bool(MARK.search(head) or re.search("^" + OPEN.pattern, head, re.M) or AUDIT.search(head))


def look_waf(text, name="붙여 넣은 기록"):
    text = unwrap(text, is_waf_log)
    log, hits = read_log(text)
    if not hits:
        raise ValueError("웹 방화벽 기록을 찾지 못했습니다. `ModSecurity:`가 적힌 오류 기록이나 감사 기록(`modsec_audit.log`)을 넣어 주세요.")
    out = Findings()
    guests = find_guests(hits, out)
    find_attacks([h for h in hits if id(h) not in guests], out)
    find_leaks(hits, out)
    find_slipped([h for h in hits if id(h) not in guests], out)
    findings = out.sorted()[:200]
    seen = defaultdict(list)
    for h in hits:
        for r in h.rules:
            seen[r.id, r.msg].append((h, r))
    table = [(number, msg, len(rows), sum(h.blocked for h, _r in rows), ", ".join(list(dict.fromkeys(clean(h.path, 40) for h, _r in rows))[:3])) for (number, msg), rows in sorted(seen.items(), key=lambda s: -len(s[1]))[:15]]
    actors = [a for a in dict.fromkeys(f.actor for f in findings if f.actor and f.severity != "낮음") if not within(a)][:50]
    looked = Looked(name, f"{hits[0].at} ~ {hits[-1].at}", findings, [("규칙에 걸린 요청", len(hits)), ("막음", sum(h.blocked for h in hits)), ("점수가 넘었지만 통과", sum(h.over and not h.blocked for h in hits))], table,
                    [("리눅스 nftables", "\n".join(nftables(actors)))] if actors else [], hits, log.zoned == len(log.hits), log.skipped, len(text) > MAX_LOG or text.count("\n") >= MAX_LINES)
    if log.watching or any(h.over and not h.blocked for h in hits) and not any(h.blocked for h in hits):
        looked.notes.append("웹 방화벽이 보기만 하는 상태(`DetectionOnly`)입니다. 처음 켰을 때 멀쩡한 요청이 걸리는지 보려고 이렇게 두지만, 이 동안에는 아무것도 막지 않습니다.")
    if any(h.blocked and not h.rules for h in hits):
        looked.notes.append("점수가 넘었다는 것만 적힌 요청이 있습니다. nginx의 오류 기록에는 어떤 규칙에 걸렸는지 남지 않으니, 감사 기록(`SecAuditLog`에 적은 파일)을 넣어야 알 수 있습니다.")
    if len({h.ip for h in hits}) == 1 and within(hits[0].ip) and len(hits) > 5:
        looked.notes.append("모든 요청이 안쪽 주소 하나에서 왔습니다. 앞단 서버의 주소가 적힌 것으로 보입니다. nginx라면 `set_real_ip_from`, Apache라면 `mod_remoteip`를 켜야 손님의 주소가 남습니다.")
    looked.notes.append("규칙에 하나도 걸리지 않은 요청은 이 기록에 없습니다. 통한 공격이 있는지는 접속 기록과 함께 보아야 합니다.")
    return looked


def told(h):
    what = ", ".join(h.types) or ", ".join(dict.fromkeys(r.msg for r in h.rules[:2])) or "규칙은 적혀 있지 않음"
    return f"{h.at} {h.method} {address(h.uri)}" + (f" → {h.status}" if h.status else "") + f" ({what}" + (f", 점수 {h.score}" if h.score else "") + ")"


def find_guests(hits, out):
    """여러 손님이 같은 칸에서 같은 규칙에 걸린 것. 그 요청들의 번호를 돌려준다."""
    spots, doing = defaultdict(list), defaultdict(set)
    for h in hits:
        for r in h.rules if h.bad else ():
            if r.types and r.var.startswith(VALUES):
                spots[h.path, r.var].append((h, r))
        if h.bad:
            doing[h.ip].add(h.path)
    kept = set()
    for (path, var), rows in spots.items():
        guests = {h.ip for h, _r in rows if doing[h.ip] == {path} and len(h.types) == 1}
        if len(guests) < GUESTS:
            continue
        ours = [(h, r) for h, r in rows if h.ip in guests]
        numbers = list(dict.fromkeys(r.id for _h, r in ours))[:8]
        kept |= {id(h) for h, _r in ours}
        for h, r in ours:
            out.add(("guest", path, var), h.no, f"{h.at} {r.found}", severity="중간", title="멀쩡한 손님을 막았을 수 있음" if any(h.blocked for h, _r in ours) else "멀쩡한 손님을 막을 규칙이 있음", where=f"{h.method} {clean(path, 80)}의 {clean(var, 60)}",
                    why=f"서로 다른 {len(guests)}곳에서 이 칸에 적은 글이 같은 규칙({', '.join(numbers)})에 걸렸고, 그 주소들은 다른 수상한 일을 하지 않았습니다. 글을 읽어 보고 판단하세요. 여러 주소를 쓰는 공격자도 이렇게 보일 수 있습니다.",
                    fix="코드가 이 값을 `?`로 넘기고 화면에 옮길 때 바꾸는지 먼저 확인합니다. 안전하다면 규칙을 통째로 끄지 말고, 이 칸에서만 뺍니다." + exclusion(path, var, numbers), filter="")
    return kept


def exclusion(path, var, numbers):
    if not re.fullmatch(r"/[\w./-]{0,100}", path) or not re.fullmatch(r"[A-Z_]{3,40}(?::[\w.-]{1,60})?", var) or not all(n.isdigit() for n in numbers):
        return ""
    return " " + f'`SecRule REQUEST_URI "@beginsWith {path}" "id:10001,phase:1,pass,nolog,{",".join(f"ctl:ruleRemoveTargetById={n};{var}" for n in numbers)}"`'


def find_attacks(hits, out):
    people = defaultdict(list)
    for h in hits:
        if h.bad:
            people[h.ip].append(h)
    for ip, rows in people.items():
        passed = [h for h in rows if not h.blocked]
        types = list(dict.fromkeys(t for h in rows for t in h.types))
        deep = next((d for t in types for name, d in TYPES.values() if name == t and d), "")
        if passed:
            reached = [h for h in passed if h.status < 400]
            for h in reached or passed:
                out.add(("watched", ip), h.no, told(h), severity="높음" if reached else "중간", title="공격으로 보인 요청을 막지 않음", where=ip, actor=ip, deep=deep, filter="",
                        why=f"점수가 기준을 넘은 요청 {len(passed)}개가 적히기만 하고 서버까지 갔습니다. " + ("200번대 답이 있다고 공격이 통했다는 뜻은 아니지만, 웹 방화벽은 도와주지 않았습니다." if any(200 <= h.status < 300 for h in reached) else "공격이 통했는지는 이 기록만으로는 알 수 없음."),
                        fix="그 주소의 코드가 값을 안전하게 다루는지 확인합니다. 멀쩡한 요청이 걸리지 않는 것을 확인한 뒤 `SecRuleEngine On`으로 바꿉니다.")
        stopped = [h for h in rows if h.blocked]
        if stopped:
            many = len(types) >= 3 or len(stopped) >= 10
            for h in stopped:
                out.add(("stopped", ip), h.no, told(h), severity="중간" if many else "낮음", title="여러 공격을 차례로 시도함" if many else "공격으로 보인 요청을 막음", where=ip, actor=ip, deep=deep, filter="",
                        why=f"요청 {len(stopped)}개를 막았습니다" + (f"({', '.join(types[:6])})" if types else "") + ". 막혔다고 끝은 아닙니다. 모양을 바꾸어 다시 오거나, 웹 방화벽이 모르는 약점을 찾을 수 있습니다.",
                        fix="접속 기록에서 이 주소가 보낸 다른 요청을 봅니다. 노린 주소의 코드를 고치면 웹 방화벽이 놓쳐도 안전합니다.")


def find_slipped(hits, out):
    """막힌 뒤에 같은 곳에서 통과한 요청."""
    refused = {}
    for h in hits:
        spot = h.ip, h.path
        if h.blocked:
            refused.setdefault(spot, h)
        elif spot in refused and not h.over and h.status < 400 and ("?" in h.uri or h.method not in ("GET", "HEAD")):
            first = refused[spot]
            sharp = bool(h.types)
            out.add(("slipped", *spot), first.no, f"{told(first)} 막음", severity="높음" if sharp else "중간", title="막힌 뒤 같은 곳에서 통과한 요청이 있음", where=f"{h.ip} → {clean(h.path, 80)}", actor=h.ip, filter="", deep="",
                           why="처음 것은 막혔는데 나중 것은 기준에 못 미쳐 지나갔습니다. " + ("통과한 것도 공격 규칙에 걸렸으니, 규칙을 피하는 모양을 찾아낸 것으로 보입니다." if sharp else "공격을 그만둔 것일 수도, 규칙이 모르는 모양을 찾은 것일 수도 있습니다."),
                           fix="통과한 요청이 무엇을 보냈는지 앱의 기록과 접속 기록에서 확인하고, 그 주소의 코드를 봅니다.")
            out.add(("slipped", *spot), h.no, f"{told(h)} 통과")


def find_leaks(hits, out):
    for h in hits:
        for r in h.rules:
            if "응답으로 정보가 나감" in r.types:
                out.add(("leak", h.path, r.id), h.no, told(h), severity="중간" if h.blocked else "높음", title="응답에 서버의 속사정이 들어 있었음", where=clean(h.path, 80), filter="", deep="errors",
                        why=f"{r.msg}. 오류 메시지나 코드가 응답에 섞였습니다. " + ("웹 방화벽이 응답을 막았지만, 앱에서는 이미 일어난 일입니다." if h.blocked else "막지 않았으니 보낸 사람이 읽었습니다."), fix="이 주소에서 난 오류를 고치고, 자세한 오류는 화면이 아니라 서버의 기록에만 남깁니다.")


def as_text(looked):
    lines = [f"웹 방화벽 기록 보고서: {looked.name}", f"{looked.period}, " + ", ".join(f"{what} {n:,}개" for what, n in looked.counts), ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}", f"   기록의 줄: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join([*lines, *(looked.findings and [] or ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]), *looked.notes]).replace("`", "")


def waf_row(at, ip, method, uri, status, rules=(), score=0, stop=None):
    """ModSecurity 3의 JSON 감사 기록 한 줄. rules: (번호, 말, 꼬리표, 칸, 걸린 글)"""
    stop = score >= 5 if stop is None else stop
    messages = [{"message": msg, "details": {"match": "", "ruleId": str(number), "data": f"Matched Data: {found} found within {var}: {found}", "severity": "2", "ver": "OWASP_CRS/4.32.0", "tags": ["OWASP_CRS", tag]}} for number, msg, tag, var, found in rules]
    if score >= 5:
        messages.append({"message": f"Inbound Anomaly Score Exceeded (Total Score: {score})", "details": {"match": "", "ruleId": "949110", "data": "", "severity": "0", "ver": "OWASP_CRS/4.32.0", "tags": ["anomaly-evaluation", "OWASP_CRS"]}})
    return json.dumps({"transaction": {"client_ip": ip, "time_stamp": datetime.fromisoformat(at).strftime("%a %b %d %H:%M:%S %Y"), "unique_id": f"{at[-8:].replace(':', '')}{sum(map(ord, ip + uri)):06}.{score:03}", "is_interrupted": stop, "request": {"method": method, "http_version": "1.1", "uri": uri},
                                       "response": {"http_code": status}, "producer": {"modsecurity": "ModSecurity v3.0.19 (Linux)", "secrules_engine": "Enabled"}, "messages": messages}}, ensure_ascii=False)


SQLI = (942100, "SQL Injection Attack Detected via libinjection", "attack-sqli")


def sample_waf_log():
    thief, xss = "203.0.113.66", (941100, "XSS Attack Detected via libinjection", "attack-xss")
    rows = [waf_row("2026-12-28 10:0" + at, ip, "POST", "/reviews", 403, [(*SQLI, "ARGS:body", said)], 5) for at, ip, said in (("2:10", "198.51.100.21", "1+1 행사' or '덤'이라고"), ("4:41", "198.51.100.34", "'select' 버튼이 안 눌려요"), ("9:05", "198.51.100.58", "크기는 10' x 8' 이에요 --"))]
    rows += [waf_row("2026-12-28 11:20:03", thief, "GET", "/products?sort=price%27+or+1%3D1--", 403, [(*SQLI, "ARGS:sort", "price' or 1=1--")], 10), waf_row("2026-12-28 11:20:30", thief, "GET", "/search?q=%3Cscript%3E", 403, [(*xss, "ARGS:q", "<script>")], 15),
             waf_row("2026-12-28 11:21:12", thief, "GET", "/view?file=../../etc/passwd", 403, [(930120, "OS File Access Attempt", "attack-lfi", "ARGS:file", "etc/passwd")], 10),
             waf_row("2026-12-28 11:31:48", thief, "GET", "/products?sort=(case+when+1%3D1+then+price+end)", 200, [(942230, "Detects conditional SQL injection attempts", "attack-sqli", "ARGS:sort", "(case when 1=1 then")], 3)]
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/waf", methods=["GET", "POST"])
    def waf_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_waf(sample_waf_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_waf(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_waf(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=waf-report.txt"})
        return render_template("waf_log.html", looked=looked, error=error, line_list=line_list, topics=TOPICS)
