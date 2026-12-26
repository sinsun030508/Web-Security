"""CORS 살펴보기: 다른 사이트의 스크립트가 보낸 요청이 서버에 닿는지, 그 답을 읽는지를 한 단계씩 보여 준다.

사이트에 접속하지 않는다. 붙여 넣은 요청과 응답만 보고, 값은 저장하지 않는다.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from ipaddress import ip_address
from urllib.parse import urlsplit

from flask import render_template, request

from lab.cookie_rules import is_ip, local, site_of
from lab.cors_rules import Answer, Ask, asking, granted, origin_of, readable, words
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_TALKS = 300_000, 20
START = re.compile(r"([A-Za-z]{3,16})[ \t]+(https?://[^\s]{1,3000}|/[^\s]{0,3000})(?:[ \t]+HTTP/[\d.]{1,3})?[ \t]*")
STATUS = re.compile(r"HTTP/[\d.]{1,3}[ \t]+(\d{3})\b.*")
HEADER = re.compile(r"([A-Za-z0-9-]{1,100}):[ \t]*(.{0,9000})")
STRANGER = "https://attacker.example"


@dataclass
class Talk:
    ask: Ask
    answer: Answer | None = None
    before: "Talk | None" = None  # 미리 물은 것
    probe: bool = False  # 미리 묻는 요청 자신

    def head(self, name):
        return next((v for n, v in self.ask.headers if n.lower() == name), "")


@dataclass
class Step:
    fine: str  # 예, 아니오, 모름
    title: str
    why: list


@dataclass
class Row:
    origin: str
    what: str
    steps: list
    verdict: str


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list = field(default_factory=list)


def read_talks(text, origin="", cookies=False):
    """요청과 응답이 차례로 적힌 글을 읽는다. `curl -v`의 `>`와 `<`도 읽는다. 응답만 있으면 요청은 GET으로 여긴다."""
    talks, now = [], None
    for row in text.splitlines():
        row = re.sub(r"\A[<>] ?", "", row.strip()[:9200])
        if m := STATUS.fullmatch(row):
            if now is None or now.answer is not None:
                now = Talk(Ask("", ""))
                talks.append(now)
            now.answer = Answer(int(m[1]), [])
        elif (m := START.fullmatch(row)) and m[1].isupper():
            now = Talk(Ask("", m[2], m[1]))
            talks.append(now)
        elif m := HEADER.fullmatch(row):
            if now is None:
                now = Talk(Ask("", ""), Answer(200, []))
                talks.append(now)
            (now.answer.headers if now.answer else now.ask.headers).append((m[1], m[2].strip()))
        if len(talks) > MAX_TALKS:
            break
    out, asked = [], {}
    for t in [t for t in talks[:MAX_TALKS] if t.answer or t.ask.url]:
        if not t.ask.url.startswith("http"):
            host = t.head("host") or "api.shop.example"
            t.ask.url = f"{'http' if inside(host.partition(':')[0]) else 'https'}://{host}{t.ask.url or '/'}"
        t.ask.origin = t.head("origin") or origin or STRANGER
        t.ask.cookies = cookies or bool(t.head("cookie"))
        if any(n.lower().startswith("sec-fetch-") for n, _v in t.ask.headers):  # 개발자 도구를 열어 두면 브라우저가 붙이는 것
            t.ask.headers = [(n, v) for n, v in t.ask.headers if (n.lower(), v) not in (("cache-control", "no-cache"), ("pragma", "no-cache"))]
        mark = t.ask.url, t.ask.origin
        if t.ask.method == "OPTIONS" and (wanted := t.head("access-control-request-method")):
            t.probe = True
            t.ask = Ask(t.ask.origin, t.ask.url, wanted, [(n, "?") for n in words(t.head("access-control-request-headers"))], cookies)
            asked[mark] = t
            out.append(t)
            continue
        if mark in asked:
            t.before = asked.pop(mark)
            t.before.ask.cookies = t.ask.cookies
            out = [x for x in out if x is not t.before]
        out.append(t)
    return out


def is_cors(text):
    """CORS를 보려고 넣은 글인지: 출처를 밝힌 요청과 그 답이 함께 있다."""
    head = text[:50_000]
    return bool(re.search(r"^[ \t]*(?:> )?[A-Z]{3,10}[ \t]+(?:https?://|/)\S*", head, re.M) and re.search(r"^[ \t]*(?:> )?origin:", head, re.I | re.M)
                and re.search(r"^[ \t]*(?:< )?HTTP/[\d.]{1,3}[ \t]+\d{3}", head, re.M) and re.search(r"^[ \t]*(?:< )?access-control-allow-", head, re.I | re.M))


def inside(host):
    """인터넷에서는 닿지 않는, 회사나 집 안의 주소인지."""
    try:
        return ip_address(host.strip("[]")).is_private
    except ValueError:
        return "." not in host or host.endswith((".internal", ".local", ".lan", ".corp", ".intra", ".home.arpa"))


def host_of(origin):
    try:
        return (urlsplit(origin).hostname or "").lower()
    except ValueError:
        return ""


class Look:
    def __init__(self, talks):
        self.talks, self.found, self.let = talks, {}, defaultdict(set)

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.setdefault(title, Finding(severity, title, [], why, fix, good))
        if SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        if len(found.proof) < 12 and (proof := clean(proof, 260)) not in found.proof:
            found.proof.append(proof)

    def look(self):
        rows = [self.follow(t) for t in self.talks]
        self.anyone()
        return Looked(rows, sorted(self.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)))

    def follow(self, t):
        ask, steps = t.ask, []
        what = clean(f"{ask.method} {ask.url.partition('?')[0]}", 160)
        if origin_of(ask.url) == ask.origin:
            return Row(clean(ask.origin, 120), what, [Step("예", "같은 출처에 보내는 요청", ["프로토콜, 이름, 포트가 모두 같아 CORS를 따지지 않습니다."])], "답을 읽습니다")
        why, _method, _names = asking(ask)
        steps.append(Step("예" if why else "아니오", "브라우저가 미리 묻나", why or ["폼으로도 보낼 수 있는 모양이라 묻지 않고 바로 보냅니다."]))
        before, sent = t if t.probe else t.before, True
        if why and before and before.answer:
            sent, reason = granted(ask, before.answer)
            steps.append(Step("예" if sent else "아니오", "미리 물은 것이 통과하나", [reason]))
        elif why:
            sent = None
            steps.append(Step("모름", "미리 물은 것이 통과하나", ["OPTIONS 요청과 그 답이 없어 알 수 없습니다."]))
        steps.append(Step("예" if sent else "모름" if sent is None else "아니오", "진짜 요청이 서버에 닿나", ["막는 것은 답을 읽는 일입니다. 요청은 이미 서버가 받았습니다."] if sent and not why else []))
        fine = None
        if sent is not False and t.answer and not t.probe:
            fine, reason = readable(ask, t.answer)
            steps.append(Step("예" if fine else "아니오", "스크립트가 답을 읽나", [reason]))
        self.judge(t, before, sent, fine, what)
        verdict = "보내지 못합니다" if sent is False else "답을 읽습니다" if fine and sent else "답을 읽을 수 있습니다(미리 물은 것이 통과한다면)" if fine else "보내지지만 답은 못 읽습니다" if fine is False and sent else "여기까지만 알 수 있습니다"
        return Row(clean(ask.origin, 120), what + (" (쿠키와 함께)" if ask.cookies else ""), steps, verdict)

    def judge(self, t, before, sent, fine, what):
        ask, target, caller = t.ask, host_of(t.ask.url), host_of(t.ask.origin)
        alien = ask.origin == "null" or site_of(caller) != site_of(target)
        for one in [x for x in (before, t) if x and x.answer]:
            allowed, creds = one.answer.get("access-control-allow-origin"), one.answer.get("access-control-allow-credentials") == "true"
            if allowed is None:
                continue
            line = f"Origin: {ask.origin}  →  Access-Control-Allow-Origin: {allowed}" + (", Allow-Credentials: true" if creds else "")
            if not one.probe and inside(target) and alien and not inside(caller) and (allowed == "*" or allowed == ask.origin) and not (ask.cookies and allowed == "*"):
                self.tell(HIGH, "안쪽 주소의 답을 바깥 사이트가 읽음", f"{what}  {line}", "바깥에서는 이 주소에 닿지 못하지만, 안에 있는 사람의 브라우저는 닿습니다. 그 사람이 바깥 사이트를 열면 그 스크립트가 대신 요청하고 답을 읽어 갑니다. 로그인 없이 쓰는 안쪽 서버라면 쿠키도 필요 없습니다. 크롬은 142부터 로컬 네트워크에 접근해도 되는지 사용자에게 묻지만, 허용을 누르면 그대로 됩니다.", "안쪽 서버에도 로그인을 두고, 허락할 출처를 안쪽 화면의 주소로 좁힙니다. 다른 화면에서 부를 일이 없으면 CORS 헤더를 모두 뺍니다.")
            if allowed == "*" and creds:
                self.tell(LOW, "함께 쓸 수 없는 설정", line, "쿠키를 함께 보낸 요청에 `*`는 통하지 않습니다. 고치려고 Origin을 그대로 되돌려 주게 바꾸면 아무 사이트나 로그인한 답을 읽게 됩니다.", "쿠키가 필요하면 믿는 출처를 하나씩 정확히 적고, 필요 없으면 `Allow-Credentials`를 뺍니다.")
            elif allowed == "null":
                self.tell(HIGH if creds else MIDDLE, "`null`을 허락함", line, "`null`은 어느 한 곳이 아닙니다. 아무 사이트나 `sandbox`를 붙인 창 안에서 요청하면 출처가 `null`이 됩니다.", "`null`을 목록에서 뺍니다. 내 컴퓨터의 파일로 시험하려고 넣었다면 `localhost`에서 엽니다.", 'if origin in {"https://www.shop.example"}:')
            elif "," in allowed or allowed != "*" and origin_of(allowed) != allowed:
                self.tell(LOW, "모양이 틀린 허용 출처", line, "출처는 하나만, 끝에 `/`나 경로 없이 적어야 합니다. 브라우저는 글자까지 같은지 보므로 아무도 읽지 못합니다. 프록시와 앱이 저마다 헤더를 붙이면 값이 둘이 되기도 합니다.", "요청의 `Origin`이 목록에 있으면 그것 하나만 적습니다.")
            elif allowed == ask.origin and allowed != origin_of(ask.url):
                self.let[target].add((ask.origin, creds))
                root = site_of(target)
                if not is_ip(target) and not local(target) and alien and (caller.endswith(root) or caller.startswith((root + ".", target + "."))):
                    self.tell(HIGH, "허술하게 견준 출처", line, f"`{clean(caller, 80)}`은 `{clean(root, 80)}`의 하위 도메인이 아니라 남이 살 수 있는 다른 이름입니다. 끝이나 앞이 같은지만 보면 통과합니다.", "출처 전체를 정해 둔 목록과 견줍니다. 하위 도메인을 모두 받으려면 앞의 점까지 봅니다.", 'ALLOWED = {"https://www.shop.example", "https://admin.shop.example"}\nif origin in ALLOWED:')
                if creds and ask.origin.startswith("http://") and ask.url.startswith("https://") and not local(caller):
                    self.tell(MIDDLE, "암호화하지 않은 출처를 허락함", line, "같은 와이파이에 있는 사람은 `http` 페이지에 스크립트를 끼워 넣을 수 있습니다. 그 스크립트가 HTTPS로 지킨 답을 읽습니다.", "`https` 출처만 허락합니다.")
                if not one.probe and "origin" not in {w.lower() for w in words(one.answer.get("vary"))} | ({"origin"} if "*" in words(one.answer.get("vary")) else set()):
                    shared = re.search(r"\bpublic\b|s-maxage=[1-9]", one.answer.get("cache-control") or "", re.I)
                    self.tell(MIDDLE if shared else LOW, "`Vary: Origin`이 없음", line, "출처마다 답의 헤더가 달라지는데 캐시는 그것을 모릅니다. 한 사이트에 준 답이 저장되었다가 다른 사이트에 나가면, 되어야 할 곳이 막히거나 엉뚱한 곳에 허락이 나갑니다.", "`Access-Control-Allow-Origin`을 요청에 따라 바꾸면 언제나 함께 붙입니다.", "Vary: Origin")
        if before and before.answer and asking(ask)[0] and not granted(ask, before.answer)[0] and before.answer.status in (401, 403, 404, 405):
            self.tell(LOW, "미리 묻는 요청을 서버가 거절함", f"OPTIONS {what.partition(' ')[2]}  {before.answer.status}", "브라우저는 OPTIONS에 쿠키도 `Authorization`도 붙이지 않습니다. 로그인 확인이 먼저 돌면 언제나 막힙니다. 이것을 풀려고 모든 출처를 허락하는 일이 흔합니다.", "로그인 확인보다 CORS 처리를 앞에 둡니다. 다른 사이트에서 쓸 API가 아니라면 이대로가 맞습니다.")
        if sent and not asking(ask)[0] and ask.method == "POST" and ask.cookies and alien and t.answer and 200 <= t.answer.status < 300:
            self.tell(MIDDLE, "못 읽어도 처리된 요청" if not fine else "남의 사이트가 보낸 POST를 처리함", f"Origin: {ask.origin}  {what}  {t.answer.status}", "브라우저는 묻지 않고 보냈고 서버는 정상으로 답했습니다. CORS는 답을 읽는 것만 막으므로, 글쓰기나 송금 같은 일은 이미 끝났을 수 있습니다(CSRF). 정말 처리했는지는 응답만으로는 알 수 없습니다.", "CORS와 따로 CSRF 토큰을 확인하거나, `Origin`이 우리 것이 아니면 거절합니다. 로그인 쿠키에는 `SameSite=Lax`를 붙입니다.")

    def anyone(self):
        """여러 출처를 넣어 본 결과를 모아 본다."""
        for target, pairs in self.let.items():
            alien = sorted({o for o, creds in pairs if creds and o != "null" and site_of(host_of(o)) != site_of(target)})
            if len({site_of(host_of(o)) for o in alien}) > 1:
                self.tell(HIGH, "아무 출처나 허락하는 것으로 보임", f"{target}  허락한 남의 출처: {', '.join(alien[:5])}", "서로 다른 사이트를 모두 허락했습니다. 요청의 `Origin`을 그대로 되돌려 주는 코드로 보입니다. 로그인한 사람이 아무 사이트나 열면, 그 사이트의 스크립트가 이 답을 읽어 갑니다. 쿠키가 `SameSite=None`이거나 공격 페이지가 하위 도메인에 있을 때 그렇습니다.",
                          "허락할 출처를 목록으로 정하고, 글자까지 같을 때만 되돌려 줍니다.", 'ALLOWED = {"https://www.shop.example"}\norigin = request.headers.get("Origin")\nif origin in ALLOWED:\n    response.headers["Access-Control-Allow-Origin"] = origin\n    response.headers["Vary"] = "Origin"')
            elif alien:
                self.tell(MIDDLE, "다른 사이트에 로그인한 답을 읽게 함", f"{target}  허락한 출처: {alien[0]}", "함께 일하는 곳이라면 맞는 설정입니다. 모르는 곳이거나 지어낸 이름이라면, 요청의 `Origin`을 그대로 되돌려 주는 것입니다.", "내 서버에 `Origin: https://아무이름.example`을 넣어 한 번 더 요청해 보고, 그것도 허락하면 목록으로 바꿉니다.")


def look_cors(text, origin="", cookies=False):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 요청과 응답의 헤더만 넣어 주세요.")
    origin = (origin or "").strip()[:300]
    if origin and origin != "null":
        origin = origin_of(origin if "://" in origin else "https://" + origin)
        if not origin:
            raise ValueError("부르는 쪽의 출처를 `https://blog.example`처럼 적어 주세요.")
    talks = read_talks(text, origin, cookies)
    if not any(t.answer for t in talks):
        raise ValueError("응답 헤더를 찾지 못했습니다. `HTTP/1.1 200 OK`로 시작하는 응답을, 있으면 요청과 함께 넣어 주세요.")
    looked = Look(talks).look()
    if len(text) and len(talks) >= MAX_TALKS:
        looked.notes.append(f"앞의 {MAX_TALKS}개만 보았습니다.")
    if any(not t.head("origin") and not t.probe for t in talks):
        looked.notes.append(f"출처가 적히지 않은 요청은 `{origin or STRANGER}`에서 보낸 것으로 보았습니다.")
    return looked


SAMPLE = """\
OPTIONS /api/me HTTP/1.1
Host: api.shop.example
Origin: https://www.shop.example
Access-Control-Request-Method: PUT
Access-Control-Request-Headers: content-type

HTTP/1.1 204 No Content
Access-Control-Allow-Origin: https://www.shop.example
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: GET, PUT
Access-Control-Allow-Headers: content-type
Vary: Origin

PUT /api/me HTTP/1.1
Host: api.shop.example
Origin: https://www.shop.example
Content-Type: application/json
Cookie: sid=8f14e45f

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://www.shop.example
Access-Control-Allow-Credentials: true
Vary: Origin

GET /api/me HTTP/1.1
Host: api.shop.example
Origin: https://evilshop.example
Cookie: sid=8f14e45f

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://evilshop.example
Access-Control-Allow-Credentials: true

POST /api/coupons/use HTTP/1.1
Host: api.shop.example
Origin: https://event.example
Content-Type: text/plain
Cookie: sid=8f14e45f

HTTP/1.1 200 OK
Content-Type: application/json
"""


def register(app):
    @app.route("/tools/cors", methods=["GET", "POST"])
    def cors_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_cors(text or sent_text(), "" if text else request.form.get("origin", ""), "cookies" in request.form)
            except ValueError as exc:
                error = str(exc)
        return render_template("cors_tool.html", looked=looked, error=error, text=text)
