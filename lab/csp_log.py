"""CSP 위반 신고 살펴보기: 브라우저가 서버에 보내 준 신고를 묶어, 잡음과 고칠 정책과 끼어든 스크립트를 나눈다.

모양은 진짜 크로미엄이 보낸 신고(report-uri)와 ReportingObserver가 준 값(report-to의 본문)으로 확인했다.
신고는 누구나 지어내 보낼 수 있으므로, 확실하지 않으면 확실하지 않다고 적는다.
"""

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from urllib.parse import unquote_plus, urlsplit

from flask import Response, render_template, request

from lab.dns_log import owner_of
from lab.log_check import MAX_LOG, line_list, unpack
from lab.page_headers import csp_problems
from lab.pcap_base import Findings, clean
from lab.process_tool import LIKELY, hidden
from lab.unit_tool import covered
from lab.waf_log import address

MAX_REPORTS = 50_000
EXTENSION = re.compile(r"(?:chrome|moz|safari|safari-web|ms-browser|edge)-extension\b", re.I)
SENSITIVE = re.compile(r"log-?in|sign-?in|pay|checkout|card|order|account|password|member|join|결제|로그인", re.I)
ATTACK = re.compile(r"document\.cookie|localStorage|\b(?:alert|prompt|confirm)\s*\(|\batob\s*\(|fromCharCode|\bfetch\s*\(\s*[\"'`](?:https?:)?//|new\s+Image\b|\.src\s*=\s*[\"'`](?:https?:)?//|\beval\s*\(", re.I)
IN_URL = re.compile(r"<\s*(?:script|img|svg|iframe|body|base)\b|\bon(?:error|load|click|focus|mouseover)\s*=|javascript:", re.I)
COMMON = re.compile(r"(?:^|\.)(?:googletagmanager\.com|google-analytics\.com|googleapis\.com|gstatic\.com|google\.com|doubleclick\.net|facebook\.(?:net|com)|youtube(?:-nocookie)?\.com|jsdelivr\.net|cdnjs\.cloudflare\.com|cloudflareinsights\.com|naver\.(?:com|net)|pstatic\.net|kakao\.com|kakaocdn\.net|daumcdn\.net|tosspayments\.com|inicis\.com|kcp\.co\.kr|nicepay\.co\.kr|portone\.io|iamport\.(?:kr|co)|stripe\.com|paypal\.com|hcaptcha\.com)$", re.I)
WORDS = {"inline": "페이지 안에 적은 코드", "eval": "글을 코드로 바꿔 실행(eval)", "wasm-eval": "웹어셈블리", "data": "data: 주소", "blob": "blob: 주소", "about": "about: 주소", "trusted-types-sink": "검사하지 않은 글을 HTML로 넣음", "trusted-types-policy": "허락하지 않은 Trusted Types 정책"}
KINDS = {"script-src": "스크립트", "style-src": "꾸밈새", "img-src": "그림", "connect-src": "요청을 보냄", "font-src": "글꼴", "frame-src": "안에 끼운 페이지", "form-action": "폼을 보냄", "base-uri": "주소의 기준", "object-src": "플러그인",
         "media-src": "소리와 영상", "worker-src": "작업자", "frame-ancestors": "우리 페이지를 끼운 곳", "manifest-src": "앱 정보", "require-trusted-types-for": "HTML로 넣는 글"}
HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
SETUP = """\
# 1. 처음에는 막지 않고 신고만 받는다 (nginx)
add_header Reporting-Endpoints 'csp="https://shop.example/csp"' always;
add_header Content-Security-Policy-Report-Only "default-src 'self'; script-src 'self' 'report-sample'; report-to csp; report-uri /csp" always;

# 2. 신고를 한 줄에 하나씩 적는 주소 (Flask)
@app.post("/csp")
def csp():
    if request.content_length is None or request.content_length > 20_000:
        return "", 413
    logger.info(json.dumps({"time": now(), "ip": request.remote_addr, "report": request.get_json(force=True)}))
    return "", 204"""


@dataclass
class Report:
    no: int
    page: str  # 신고한 페이지의 주소
    host: str
    path: str
    kind: str  # 지시어. -elem과 -attr은 뗀다
    where: str  # 막힌 곳: 도메인이나 inline 같은 말
    full: str
    source: str
    sample: str
    policy: str
    only: bool  # 막지 않고 알리기만 했는지
    who: str
    attr: bool


@dataclass
class Looked:
    name: str
    findings: list
    counts: list
    groups: list  # (지시어, 막힌 곳, 몇 번, 몇 페이지, 판단)
    add: list  # (지시어, 더할 값)
    never: list
    notes: list


def text_of(value):
    return value[:4000] if isinstance(value, str) else ""


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def read_one(no, node, who):
    old = "csp-report" in node
    data = node["csp-report"] if old else node["body"]

    def get(*names):
        return next((data[n] for n in names if data.get(n) not in (None, "")), "")
    page = text_of(get("document-uri", "documentURL", "documentURI")) or text_of(node.get("url"))
    named = text_of(get("effective-directive", "effectiveDirective", "violated-directive", "violatedDirective")).split()
    blocked = text_of(get("blocked-uri", "blockedURL", "blockedURI")).strip()
    kind = named[0].lower() if named else ""
    where = host_of(blocked) or (blocked.lower().partition(":")[0] if blocked else "inline")
    if blocked.startswith(("wss://", "ws://")):
        where = host_of(blocked)
    try:
        path = urlsplit(page).path or "/"
    except ValueError:
        path = "/"
    return Report(no, page, host_of(page), path, re.sub(r"-(?:elem|attr)$", "", kind), where, blocked, text_of(get("source-file", "sourceFile")), text_of(get("script-sample", "sample")),
                  text_of(get("original-policy", "originalPolicy")), get("disposition") == "report", who, kind.endswith("-attr"))


def find_reports(node, who="", deep=0):
    if isinstance(node, dict):
        if isinstance(node.get("csp-report"), dict) or node.get("type") == "csp-violation" and isinstance(node.get("body"), dict):
            yield node, who
            return
        who = next((node[k][:80] for k in ("ip", "remote_addr", "client", "remote") if isinstance(node.get(k), str)), who)
    if deep < 8 and isinstance(node, (dict, list)):
        for inner in node.values() if isinstance(node, dict) else node:
            yield from find_reports(inner, who, deep + 1)


def read_log(text):
    """[Report], 건너뛴 줄. 앞에 시각이나 주소가 붙은 줄도 첫 중괄호부터 읽는다."""
    decoder, text, out, skipped = json.JSONDecoder(), text[:MAX_LOG], [], 0
    start = text.lstrip()[:1]
    if start == "[" or start == "{" and "\n" in text.strip() and text.strip().split("\n", 1)[0].strip() in ("{", "["):
        at, tries = 0, 0
        while (m := re.compile(r"[{\[]").search(text, at)) and tries < 200 and len(out) < MAX_REPORTS:
            tries += 1
            try:
                node, end = decoder.raw_decode(text, m.start())
            except (ValueError, RecursionError):
                at, skipped = m.start() + 1, skipped + 1
                continue
            no = text.count("\n", 0, m.start()) + 1
            out += [read_one(no, found, who) for found, who in find_reports(node)]
            at = end
        return out[:MAX_REPORTS], skipped
    for no, row in enumerate(text.split("\n"), 1):
        begin = row.find("{")
        if not row.strip():
            continue
        if len(out) >= MAX_REPORTS:
            break
        try:
            node, _end = decoder.raw_decode(row, begin if "[" not in row[:max(begin, 0)] or not row[:begin].rstrip().endswith("[") else row.rfind("[", 0, begin))
            found = [read_one(no, one, who) for one, who in find_reports(node)] if begin >= 0 else []
        except (ValueError, RecursionError, IndexError):
            found = []
        out += found
        skipped += not found
    return out, skipped


def is_csp_log(text):
    head = text[:200_000]
    return ('"csp-report"' in head or '"csp-violation"' in head) and bool(read_log(head)[0])


def safe(text, size=160):
    return clean(covered(LIKELY.sub("****", hidden(text[:2000]))), size)


def alike(name, mine):
    """우리 도메인과 거의 같은데 다른 이름."""
    a, b = owner_of(name).partition(".")[0], owner_of(mine).partition(".")[0]
    return owner_of(name) != owner_of(mine) and len(b) >= 4 and (b in a or SequenceMatcher(None, a, b).ratio() >= 0.8)


def judge(group, home):
    """(분류, 심각도, 제목, 까닭, 할 일)"""
    r = group[0]
    host = r.where if "." in r.where else ""
    ours = host and home and owner_of(host) == owner_of(home)
    serious = any(SENSITIVE.search(g.path) for g in group)
    ran = any(g.only for g in group)
    after = " 알리기만 하는 정책이라 막지 않았습니다. 실제로 실행되거나 보내졌습니다." if ran else " 막는 정책이라 이 브라우저에서는 멈췄습니다."
    if any(EXTENSION.match(v) for v in (r.full, r.source, r.where)):
        return "잡음", LOW, "확장 프로그램이 만든 신고", "보는 사람의 브라우저에 깐 확장 프로그램이 우리 페이지를 건드린 것입니다. 우리 사이트의 문제가 아닙니다.", "세지 않고 버립니다. 정책에 더하지 않습니다."
    if r.kind == "frame-ancestors":
        return "바깥", LOW, "다른 사이트가 우리 페이지를 끼워 넣으려 함", "남의 페이지 안에 우리 화면을 띄우려다 막혔습니다. 클릭재킹을 시험한 것일 수도, 제휴한 곳일 수도 있습니다.", "제휴한 곳이면 `frame-ancestors`에 그 주소만 더합니다."
    if r.kind == "base-uri":
        return "끼어듦", HIGH if not ours else MIDDLE, "페이지의 기준 주소를 바꾸려 함", "`<base>` 하나로 페이지의 모든 스크립트를 남의 서버에서 받게 할 수 있습니다. HTML을 끼워 넣을 수 있는 곳이 있다는 뜻입니다." + after, "그 페이지에서 받은 값을 그대로 내보내는 곳을 찾습니다."
    if r.kind == "script-src" and r.where == "inline":
        if any(IN_URL.search(unquote_plus(g.page)) for g in group):
            return "끼어듦", HIGH, "주소에 넣은 스크립트가 페이지에 나옴", "신고한 페이지의 주소에 태그가 들어 있고, 그 페이지에서 스크립트가 걸렸습니다. 주소의 값을 그대로 내보내는 XSS로 보입니다." + after, "그 값을 이스케이프합니다. 정책이 막았더라도 코드의 구멍은 그대로입니다."
        if any(ATTACK.search(g.sample) for g in group):
            return "끼어듦", HIGH if serious or ran else MIDDLE, "끼어든 스크립트로 보임", "걸린 코드가 쿠키를 읽거나 바깥으로 요청을 보내는 모양입니다. 우리 코드에 이런 줄이 없다면 누군가 넣은 것입니다." + after, "우리 저장소에서 이 글자를 찾아봅니다. 없으면 저장된 글이나 이름 칸에서 찾습니다."
        return "모름", LOW, "페이지 안에 적은 코드가 걸림", "우리가 적은 코드인지, 끼어든 것인지, 확장 프로그램이 넣은 것인지 이 신고만으로는 알 수 없습니다.", "우리 코드면 별도 파일로 옮기거나 `nonce`를 붙입니다. `'unsafe-inline'`을 더하면 끼어든 스크립트도 함께 풀립니다. `script-src`에 `'report-sample'`을 넣으면 코드의 앞부분이 함께 옵니다."
    if r.where in ("eval", "wasm-eval", "trusted-types-sink", "trusted-types-policy"):
        return "우리 것", LOW, "글을 코드나 HTML로 바꾸는 줄", "스크립트가 글을 코드로 바꾸거나 HTML로 넣었습니다. 대개 쓰고 있는 라이브러리입니다.", "신고의 `source-file`에서 어느 파일인지 보고, 그런 방식을 쓰지 않는 판으로 올립니다. `'unsafe-eval'`은 더하지 않습니다."
    if r.where == "inline":
        return "우리 것", LOW, "페이지 안에 적은 꾸밈새가 걸림", "`style=` 속성이나 `<style>`이 막혔습니다. 화면이 조금 깨질 수 있습니다.", "클래스로 바꾸고 별도 파일에 적습니다."
    if not host:
        inside = r.kind == "script-src"
        return "모름", MIDDLE if inside else LOW, f"{r.where}: 주소가 걸림", "스크립트를 `data:`나 `blob:`에서 불러오려 했습니다. 끼어든 코드가 즐겨 쓰는 방법이지만 라이브러리도 씁니다." if inside else "작은 그림이나 글꼴을 페이지에 바로 넣을 때 쓰는 주소입니다.", "`script-src`에는 `data:`를 더하지 않습니다." if inside else "우리 화면에서 쓰는 것이면 그 지시어에만 `data:`를 더합니다."
    if ours or host == home:
        return "우리 것", LOW, "정책이 우리 주소를 빠뜨림", "우리 도메인의 다른 이름입니다. 정책을 만들 때 빠뜨린 것으로 보입니다.", "그 이름이 아직 우리 것인지 확인하고, 그 지시어에만 더합니다."
    sends = r.kind in ("connect-src", "form-action", "img-src")
    if alike(host, home):
        return "끼어듦", HIGH if serious or r.kind == "script-src" else MIDDLE, "우리 이름과 비슷한 다른 도메인", "사람이 훑어볼 때 지나치게 하려고 비슷한 이름을 사는 일이 많습니다. 회사가 따로 산 이름일 수도 있으니 먼저 확인합니다." + after, "우리가 산 이름이 아니면 정책에 더하지 않습니다. 이 주소가 우리 페이지의 어디에서 나왔는지 바로 찾습니다."
    if COMMON.search(host):
        return "우리 것", LOW, "널리 쓰는 바깥 서비스", "많은 사이트가 쓰는 곳입니다. 우리가 붙인 것이면 정책이 빠뜨렸습니다. 확장 프로그램이 부른 것일 수도 있습니다.", "우리가 붙였는지 확인한 뒤에 필요한 주소만 더합니다. 로그인과 결제 화면에는 없어도 되는지 봅니다."
    if r.kind == "script-src" or sends:
        what = "모르는 곳의 스크립트" if r.kind == "script-src" else "모르는 곳으로 보내려 함"
        why = ("스크립트는 페이지에 적는 글자를 모두 읽을 수 있습니다." if r.kind == "script-src" else "그림이나 요청의 주소에 값을 실어 바깥으로 보낼 수 있습니다.") + (" 로그인이나 결제 화면에서 나왔습니다." if serious else "")
        return "끼어듦" if serious else "모름", HIGH if serious else MIDDLE, what + (" (중요한 화면)" if serious else ""), why + " 우리가 붙인 서비스인지는 이 신고만으로는 알 수 없습니다." + after, "누가 언제 붙였는지 저장소와 태그 관리 도구에서 찾습니다. 아무도 모르면 정책에 더하지 말고 침입으로 보고 조사합니다."
    return "모름", LOW, "모르는 바깥 주소", "우리가 붙인 것인지 이 신고만으로는 알 수 없습니다.", "우리가 쓰는 곳이면 그 지시어에만 더합니다."


def look_csp(text, name="붙여 넣은 신고"):
    reports, skipped = read_log(text)
    if not reports:
        raise ValueError("CSP 위반 신고를 찾지 못했습니다. `csp-report`나 `csp-violation`이 든 JSON을 한 줄에 하나씩 넣어 주세요.")
    homes = Counter(r.host for r in reports if r.host)
    home = homes.most_common(1)[0][0] if homes else ""
    known = any(r.who for r in reports)
    groups = {}
    for r in reports:
        extension = any(EXTENSION.match(v) for v in (r.full, r.source, r.where))
        attack = r.where == "inline" and r.kind == "script-src" and (bool(IN_URL.search(unquote_plus(r.page))), bool(ATTACK.search(r.sample)))
        foreign = bool(r.host and owner_of(r.host) != owner_of(home))
        groups.setdefault((r.kind, "extension" if extension else r.where, attack, foreign), []).append(r)
    out, rows, add, never, sorts = Findings(), [], [], [], Counter()
    for key, group in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        r = group[0]
        if key[3]:
            sort, severity, title, why, fix = "바깥", LOW, "우리 페이지가 아닌 곳의 신고", "신고한 페이지가 다른 사이트입니다. 우리 정책을 베껴 간 사이트이거나, 지어낸 신고입니다. 신고를 받는 주소는 누구나 부를 수 있습니다.", "신고를 받을 때 페이지의 주소가 우리 것인지 보고 버립니다. 우리 화면을 통째로 베낀 가짜 사이트인지도 열어 보지 말고 이름부터 확인합니다."
        else:
            sort, severity, title, why, fix = judge(group, home)
        sorts[sort] += len(group)
        pages, people = {g.host + g.path for g in group}, {g.who for g in group if g.who}
        where = "확장 프로그램" if key[1] == "extension" else WORDS.get(r.where, r.where)
        proof = [f"{len(group):,}번, 페이지 {len(pages):,}곳" + (f", 주소 {len(people):,}곳" if known else ""), *dict.fromkeys(safe(address(g.page)) + (f"  ← {safe(address(g.full))}" if "://" in g.full else "") for g in group[:300])][:5]
        proof += [f"코드의 앞부분: {safe(s, 120)}" for s in dict.fromkeys(g.sample for g in group[:300] if g.sample)][:3]
        for g in group[:2000]:
            out.add(key, g.no, None, severity=severity, title=title, where=clean(f"{KINDS.get(r.kind, r.kind)}({r.kind}) · {where}", 160), why=why + (" 한 사람에게서만 왔으니 그 사람의 컴퓨터나 회선에서 생긴 일일 수도 있습니다." if known and len(people) == 1 and len(group) >= 3 and sort in ("끼어듦", "모름") else ""), fix=fix, filter="")
        out.items[key].evidence += proof
        rows.append((r.kind, clean(where, 100), len(group), len(pages), sort))
        if sort == "우리 것" and "." in r.where:
            add.append((r.kind, f"https://{clean(r.where, 100)}"))
        elif sort in ("끼어듦", "모름") and "." in r.where:
            never.append(clean(r.where, 100))
    looked = Looked(name, out.sorted()[:200], [("신고", len(reports)), *sorts.most_common()], rows[:200], add[:40], list(dict.fromkeys(never))[:40], [])
    policy = Counter(r.policy for r in reports if r.policy and owner_of(r.host) == owner_of(home)).most_common(1)
    if policy:
        looked.notes += [f"지금 정책에서 고칠 것: {title}. {fix}" for _s, title, _why, fix in csp_problems(policy[0][0])[:4]]
    if all(r.only for r in reports):
        looked.notes.append("모두 막지 않고 알리기만 하는 정책(`Report-Only`)의 신고입니다. 잡음을 뺀 신고가 며칠 동안 없으면 막는 정책으로 바꿉니다.")
    if skipped:
        looked.notes.append(f"읽지 못한 줄 {skipped:,}개는 건너뛰었습니다.")
    looked.notes.append("신고가 없다고 안전한 것은 아닙니다. 신고를 보내지 않는 브라우저도 있고, 정책이 허락한 곳에서 온 나쁜 스크립트는 신고되지 않습니다.")
    return looked


def as_text(looked):
    lines = [f"CSP 위반 신고 보고서: {looked.name}", ", ".join(f"{n} {c:,}" for n, c in looked.counts), ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   막힌 것: {f.where}", f"   줄: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join([*lines, *looked.notes]).replace("`", "")


def row(page, kind, blocked, ip="203.0.113.10", at="2028-08-14T01:00:00Z", sample="", source="", only=False, policy="default-src 'self'; script-src 'self' 'report-sample'; report-uri /csp"):
    """연습용 한 줄."""
    report = {"document-uri": page, "referrer": "", "violated-directive": kind, "effective-directive": kind, "original-policy": policy, "disposition": "report" if only else "enforce", "blocked-uri": blocked,
              **({"source-file": source} if source else {}), "status-code": 200, "script-sample": sample}
    return json.dumps({"time": at, "ip": ip, "report": {"csp-report": report}}, ensure_ascii=False)


def sample_csp_log():
    site = "https://shop.example"
    rows = [row(f"{site}/items/{n}", "img-src", f"https://img.shop.example/{n}.jpg", f"203.0.113.{n}") for n in range(10, 24)]
    rows += [row(f"{site}/", "script-src-elem", "inline", f"203.0.113.{n}", source="chrome-extension", sample="(function(){window.__helper") for n in (12, 15, 18)]
    rows += [row(f"{site}/items/3", "style-src-attr", "inline", f"203.0.113.{n}") for n in range(30, 36)]
    rows.append(row(f"{site}/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "script-src-elem", "inline", "198.51.100.7", sample="alert(1)"))
    rows += [row(f"{site}/checkout", "script-src-elem", "https://shop-example-cdn.test/pay.js", f"203.0.113.{n}") for n in (41, 42, 47)]
    rows += [row(f"{site}/checkout", "connect-src", "https://collect.stat-box.test/i", f"203.0.113.{n}", source=f"{site}/js/vendor.js") for n in (41, 47)]
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/csp", methods=["GET", "POST"])
    def csp_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_csp(sample_csp_log(), "연습용 신고")
                elif upload and upload.filename:
                    looked = look_csp(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_csp(request.form["text"])
                else:
                    error = "신고 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=csp-report.txt"})
        return render_template("csp_log.html", looked=looked, error=error, line_list=line_list, setup=SETUP)
