"""HTTPS로 넘어가는 길: `http` 주소를 연 브라우저가 https에 닿을 때까지 어느 구간이 평문인지, 다음에는 건너뛰는지 보여 준다.

사이트에 접속하지 않는다. 붙여 넣은 응답 헤더만 보고, 저장하지 않는다.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urljoin, urlsplit

from flask import render_template, request

from lab.cookie_rules import YES, Scene, carried, is_ip, keep, local, receive, site_of
from lab.hsts_rules import YEAR, Memory, read
from lab.pcap_base import SESSION_COOKIE, SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_HOPS = 300_000, 40
START = re.compile(r"([A-Z]{3,16})[ \t]+(https?://[^\s]{1,3000}|/[^\s]{0,3000})(?:[ \t]+HTTP/([\d.]{1,3}))?[ \t]*")
STATUS = re.compile(r"HTTP/[\d.]{1,3}[ \t]+(\d{3})\b(.*)")
HEADER = re.compile(r"([A-Za-z0-9-]{1,100}):[ \t]*(.{0,9000})")
TYPED = re.compile(r"[$#>]?[ \t]*curl\b[^\n]{0,300}?[ \t][\"']?(?:(https?)://)?([\w.-]{1,250}\.[\w-]{1,60}|localhost)(:\d{1,5})?(/[^\s\"']{0,1000})?[\"']?(?:[ \t][^\n]{0,300})?")
PORT = re.compile(r"\*[ \t].{0,300}?\bport (\d{1,5})\b.{0,80}")
SECRET_NAME = re.compile(r"(?:token|code|session|sid|password|passwd|pw|key|secret|ticket|auth)", re.I)
PRIVATE = re.compile(r"(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)[\d.]+|[^.:\[\]]+|.+\.(?:local|internal|lan|home\.arpa)")


@dataclass
class Hop:
    url: str
    method: str = "GET"
    status: int = 0
    sent: list = field(default_factory=list)
    headers: list = field(default_factory=list)
    guessed: bool = False

    def all(self, name):
        return [v for n, v in self.headers if n.lower() == name]

    def one(self, name):
        return next(iter(self.all(name)), "")

    @property
    def scheme(self):
        return urlsplit(self.url).scheme

    @property
    def host(self):
        return urlsplit(self.url).hostname or ""

    @property
    def goes(self):
        """이동할 주소. 이동하지 않으면 빈 글."""
        place = self.one("location") if self.status in (301, 302, 303, 307, 308) else ""
        try:
            there = urljoin(self.url, place) if place else ""
            return there if urlsplit(there).hostname and urlsplit(there).scheme in ("http", "https") else ""
        except ValueError:
            return ""

    @property
    def supposed(self):
        """처음 주소를 모를 때: 이동할 곳의 이름을 평문으로 열었다고 본다."""
        place = self.one("location")
        return f"http://{urlsplit(place).netloc.rpartition('@')[2]}/" if place.startswith(("http://", "https://")) and fine(place) else ""

    @property
    def plain(self):
        return self.scheme == "http" and not local(self.host)


@dataclass
class Row:
    no: int
    what: str
    plain: bool
    status: int
    heard: str
    later: str


@dataclass
class Looked:
    rows: list
    names: list  # (이름, 다음부터, 까닭)
    findings: list
    notes: list
    plain: int = 0


def shown(url):
    """물음표 뒤와 사용자 이름은 가린다."""
    found = urlsplit(url)
    return clean(f"{found.scheme}://{found.netloc.rpartition('@')[2]}{found.path or '/'}" + ("?…" if found.query else ""), 160)


def tidy(value):
    """HSTS에 섞여 든 비밀 값처럼 생긴 낱말은 가린다."""
    return re.sub(r"(?=[A-Za-z_-]{0,200}[0-9])(?=[0-9_-]{0,200}[A-Za-z])[\w-]{8,}", "…", value)


def fine(url):
    try:
        return bool(urlsplit(url).hostname) and (urlsplit(url).port or 1) > 0
    except ValueError:
        return False


def read_hops(text, start=""):
    """`curl -sIL`이나 `curl -vL`이 보여 준 것을 차례로 읽는다."""
    hops, now, port, typed, skip = [], None, "", start, False
    for raw in text.splitlines():
        row = raw.strip()[:9200]
        if not typed and (m := TYPED.fullmatch(row)):
            typed = f"{m[1] or 'http'}://{m[2]}{m[3] or ''}{m[4] or '/'}"
            continue
        if row.startswith("* "):
            port = m[1] if (m := PORT.fullmatch(row)) else port
            continue
        row = re.sub(r"\A[<>] ?", "", row)
        if m := STATUS.fullmatch(row):
            skip = m[1][0] == "1" or "connection established" in m[2].lower()  # 프록시의 답과 100번대는 사이트의 답이 아니다
            if skip:
                continue
            if now is None or now.status:
                now = Hop("")
                hops.append(now)
            now.status = int(m[1])
        elif m := START.fullmatch(row):
            skip, now = False, Hop(m[2], m[1])
            hops.append(now)
            now.guessed = m[3] == "2" or m[3] == "3" or port == "443"
        elif not skip and now and (m := HEADER.fullmatch(row)):
            (now.headers if now.status else now.sent).append((m[1], m[2].strip()))
        if len(hops) > MAX_HOPS:
            break
    out, before = [], None
    for hop in (h for h in hops[:MAX_HOPS] if h.status):
        there = before.goes if before else typed
        host = next((v for n, v in hop.sent if n.lower() in ("host", ":authority")), "")
        secure, hop.guessed = hop.guessed, False
        if not hop.url.startswith("http"):
            if hop.url and host:
                same = there and urlsplit(there).netloc.lower() == host.lower()
                scheme = "https" if secure else urlsplit(there).scheme if same else "http"
                hop.url = f"{scheme}://{host}{hop.url}"
            elif there:
                hop.url = there
            elif hop.supposed:
                hop.url, hop.guessed = hop.supposed, True
            else:
                hop.url, hop.guessed = "https://www.shop.example/", True
        if not fine(hop.url):
            continue
        out.append(hop)
        before = hop
    return out


def is_https(text):
    """이동을 따라간 응답 헤더들인지: 이동하는 답이 있고, 그다음 답이 또 있다."""
    head = text[:60_000]
    codes = re.findall(r"^[ \t]*(?:< )?HTTP/[\d.]{1,3}[ \t]+(\d{3})\b(?![^\n]{0,40}[Cc]onnection [Ee]stablished)", head, re.M)
    return len(codes) > 1 and codes[0] in ("301", "302", "303", "307", "308") and bool(re.search(r"^[ \t]*(?:< )?location:[ \t]*(?:https?:)?//", head, re.I | re.M))


class Look:
    def __init__(self, hops):
        self.hops, self.found = hops, {}

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.setdefault(title, Finding(severity, title, [], why, fix, good))
        if len(found.proof) < 10 and (proof := clean(proof, 260)) not in found.proof:
            found.proof.append(proof)

    def look(self):
        memory, cookies, rows = Memory(), [], []
        for no, hop in enumerate(self.hops, 1):
            lines, inside = hop.all("strict-transport-security"), local(hop.host) or PRIVATE.fullmatch(hop.host)
            ready = memory.covers(hop.host) if hop.scheme == "http" else ""
            learned, why = memory.hear(hop.scheme, hop.host, lines)
            order = read(lines[0]) if lines else None
            heard = f"{self.long(order.seconds)} 동안 https로만" + (" (하위 이름까지)" if order.deep else "") if learned else tidy(why)
            later = f"앞의 답을 외운 브라우저는 여기부터 https로 엽니다(`{ready}`)." if ready else ""
            rows.append(Row(no, f"{hop.method} {shown(hop.url)}", hop.plain, hop.status, heard, later))
            self.header(hop, lines, order)
            if not inside:
                self.road(hop, no, cookies)
            cookies += [receive(v, hop.url, len(cookies)) for v in hop.all("set-cookie")]
        self.whole(memory, keep(cookies))
        names = self.names(memory)
        return Looked(rows, names, sorted(self.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), [], sum(h.plain for h in self.hops))

    @staticmethod
    def long(seconds):
        return f"{seconds // 86400:,}일" if seconds >= 86400 else f"{seconds:,}초"

    def header(self, hop, lines, order):
        if not lines:
            return
        line = f"{shown(hop.url)}  Strict-Transport-Security: {tidy(lines[0])}"
        if hop.scheme == "https" and not order.fine:
            self.tell(MIDDLE, "브라우저가 버리는 HSTS", line, f"{tidy(order.why)} 한 군데만 틀려도 브라우저는 줄을 통째로 버리고 아무 말도 하지 않습니다.", "지시를 `;`로 나누고 `max-age`는 숫자로 한 번만 적습니다.", "Strict-Transport-Security: max-age=31536000; includeSubDomains")
        if hop.scheme == "https" and len(set(lines)) > 1:
            self.tell(LOW, "HSTS가 두 줄", "  /  ".join(map(tidy, lines)), "브라우저는 첫 줄만 씁니다. 앱과 앞의 서버가 저마다 넣었을 때 생기고, 고친 줄이 둘째라면 듣지 않습니다.", "한 곳에서만 넣습니다.")
        if order.fine and order.preload and hop.scheme == "https" and not (order.deep and order.seconds >= YEAR):
            self.tell(LOW, "`preload`의 조건이 모자람", line, "`preload`라고 적기만 해서는 아무 일도 일어나지 않습니다. 브라우저에 미리 넣는 목록에 신청해야 하고, 그 목록은 1년이 넘는 `max-age`와 `includeSubDomains`를 바랍니다.", "하위 이름이 모두 https로 열리는지 확인한 뒤 조건을 채우고 신청합니다. 한번 들어가면 빼는 데 몇 달이 걸리므로 서두를 일은 아닙니다. 신청할 생각이 없으면 `preload`를 뺍니다.")

    def road(self, hop, no, cookies):
        there = hop.goes
        if hop.plain:
            names = [n for n, v in parse_qsl(urlsplit(hop.url).query) if SECRET_NAME.fullmatch(n) and v]
            if names:
                self.tell(MIDDLE, "주소에 든 비밀 값이 평문으로 나감", f"{no}번째  {shown(hop.url)}  ({', '.join(names[:5])})", "`http`로 여는 순간 주소가 통째로 그대로 보입니다. 뒤이어 https로 보내도 이미 나간 뒤입니다.", "메일과 문자에 넣는 링크를 `https://`로 적습니다. 그런 값은 한 번만 쓰이게 합니다.")
            if hop.method in ("POST", "PUT", "PATCH"):
                self.tell(HIGH, "폼을 평문으로 보냄", f"{no}번째  {hop.method} {shown(hop.url)}", "보낸 내용이 암호화되지 않고 나갔습니다. 서버가 https로 이동시켜도 비밀번호는 이미 지나갔습니다.", "폼의 `action`을 `https://` 주소로 적고, 서버는 평문으로 온 POST를 이동시키지 말고 거절합니다.")
            sent = {p.partition("=")[0].strip() for n, v in hop.sent if n.lower() == "cookie" for p in v.split(";") if "=" in p}
            sent |= {c.name for c in keep(cookies) if carried(c, Scene("", "", hop.url, "direct"))[0] == YES}
            self.cookie(sorted(sent), f"{no}번째  {shown(hop.url)}")
            fresh = [c for c in (receive(v, hop.url) for v in hop.all("set-cookie")) if not c.dropped and SESSION_COOKIE.search(c.name)]
            if fresh:
                self.tell(MIDDLE, "로그인 쿠키를 평문으로 줌", f"{no}번째  {shown(hop.url)}  Set-Cookie: {', '.join(c.name for c in fresh)}", "이동시키는 답에도 쿠키가 실립니다. 같은 와이파이에 있는 사람이 이 값을 읽거나, 자기 값으로 바꿔 넣을 수 있습니다.", "평문으로 온 요청은 앱까지 보내지 말고 앞의 서버가 바로 이동시킵니다. 쿠키는 https에서만, `Secure`를 붙여 줍니다.", "return 301 https://$host$request_uri;")
        if hop.scheme == "https" and there.startswith("http://") and not local(urlsplit(there).hostname):
            self.tell(MIDDLE, "https에서 평문으로 되돌림", f"{no}번째  {shown(hop.url)} → {shown(there)}", "이미 안전하게 들어온 사람을 다시 평문으로 내보냅니다. 앞의 프록시가 https를 풀어 주면 앱은 자기가 `http`인 줄 알고 이런 주소를 만들곤 합니다.", "앱이 프록시의 `X-Forwarded-Proto`를 믿게 정하거나, 이동 주소를 `/login`처럼 경로로만 적습니다.")

    def cookie(self, names, where):
        login = [n for n in names if SESSION_COOKIE.search(n) and not re.search(r"csrf|xsrf", n, re.I)]
        if login:
            self.tell(HIGH, "로그인 쿠키가 평문으로 나감", f"{where}  Cookie: {', '.join(login)}", "`Secure`가 없는 쿠키는 `http` 주소에도 실립니다. 길목에 있는 사람이 그 값으로 로그인한 사람이 됩니다. 공격자는 아무 페이지에나 `http` 그림 하나를 넣어 이 요청을 일으킬 수 있습니다.", "쿠키에 `Secure`를 붙이고, 이미 나간 세션은 끊습니다.", "Set-Cookie: sid=...; Path=/; Secure; HttpOnly; SameSite=Lax")

    def whole(self, memory, cookies):
        first, last = self.hops[0], self.hops[-1]
        chained = all(a.goes and a.goes.partition("#")[0] == b.url.partition("#")[0] for a, b in zip(self.hops, self.hops[1:], strict=False))
        public = [h for h in self.hops if not local(h.host) and not PRIVATE.fullmatch(h.host) and not is_ip(h.host)]
        if not public:
            return
        plain = [h for h in public if h.plain]
        if last in plain and not last.goes and last.status < 400:
            self.tell(MIDDLE, "끝까지 평문", f"{shown(last.url)}  {last.status}", "https로 넘어가지 않고 평문으로 화면을 보여 줍니다. 길목에 있는 사람이 읽을 수 있을 뿐 아니라 스크립트를 끼워 넣을 수도 있습니다. 로그인이 없는 화면도 마찬가지입니다.", "80번 포트에서는 화면을 주지 말고 같은 이름의 https로 이동만 시킵니다.", "server {\n    listen 80;\n    server_name www.shop.example;\n    return 301 https://$host$request_uri;\n}")
        lead = [h for h in plain if h.goes.startswith("http://") and urlsplit(h.goes).hostname != h.host]
        for h in lead:
            self.tell(LOW, "평문인 채로 다른 이름에 보냄", f"{shown(h.url)} → {shown(h.goes)}", "평문 구간이 한 번 더 늘어납니다. 처음 이름은 https로 열리는 일이 없으니 HSTS도 배울 수 없습니다.", "먼저 같은 이름의 https로 보내고, 그다음에 원하는 이름으로 보냅니다.")
        if chained and last.goes in {h.url for h in self.hops}:
            self.tell(MIDDLE, "같은 곳을 맴돎", " → ".join(shown(h.url) for h in self.hops[:4]), "이동이 처음으로 돌아와 화면이 열리지 않습니다. CDN이 서버에 평문으로 물으면, 서버는 다시 https로 가라고 답하기를 되풀이합니다.", "CDN이 서버에도 https로 묻게 합니다. 이동 규칙을 지우는 것으로 고치면 평문 화면이 열립니다.")
        names = list(dict.fromkeys(h.host for h in plain))
        open_ones = [n for n in names if not memory.covers(n)]
        secure = [h for h in public if h.scheme == "https"]
        if secure and open_ones and any(h.all("strict-transport-security") and memory.covers(h.host) for h in secure):
            known = next(h.host for h in secure if memory.covers(h.host))
            self.tell(MIDDLE, "처음 이름은 HSTS를 배우지 못함", f"외운 이름: {known}   못 외운 이름: {', '.join(open_ones[:5])}", "HSTS는 그 헤더를 준 이름과, `includeSubDomains`가 있을 때 그 아래에만 듣습니다. 위나 옆의 이름에는 듣지 않습니다. 사람들이 주소창에 치는 이름이 빠지면 올 때마다 평문으로 시작하고, 길목에 있는 사람이 매번 가로챌 수 있습니다.",
                      "처음 이름의 https도 열어 거기서 HSTS를 준 다음 이동시킵니다. 가장 위의 이름에서 `includeSubDomains`로 주면 한꺼번에 덮입니다.", "server {\n    listen 443 ssl;\n    server_name shop.example;\n    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n    return 301 https://www.shop.example$request_uri;\n}")
        elif secure and not any(h.all("strict-transport-security") for h in secure):
            self.tell(LOW, "https로 고정하지 않음", ", ".join(dict.fromkeys(h.host for h in secure)), "이동만 시키면 올 때마다 첫 요청은 평문입니다. 길목에 있는 사람이 그 답을 가로채 https로 넘어가지 못하게 붙잡을 수 있습니다.", "https로 준 답에 HSTS를 붙입니다. 처음에는 기간을 짧게 두고 늘립니다.", "Strict-Transport-Security: max-age=31536000")
        for host in dict.fromkeys(h.host for h in public):
            url = f"http://{host}/"
            if not memory.covers(host):
                self.cookie(sorted({c.name for c in cookies if carried(c, Scene("", "", url, "direct"))[0] == YES}), f"다음에 {url} 을 열 때")
        if site_of(first.host) != site_of(last.host) and chained:
            self.away = f"`{first.host}`에서 시작해 다른 사이트인 `{last.host}`에서 끝났습니다. 뜻한 곳인지 확인하세요."

    away = ""

    def names(self, memory):
        out = []
        hosts = list(dict.fromkeys(h.host for h in self.hops if not is_ip(h.host) and not local(h.host)))[:8]
        asked = [*hosts, *(f"아무이름.{h}" for h in hosts if site_of(h) == h), *(site_of(h) for h in hosts)]
        for name in dict.fromkeys(asked):
            by = memory.covers(name)
            out.append((clean(name, 120), bool(by), "" if not by else "직접 받았습니다." if by == name else f"`{by}`의 `includeSubDomains`가 덮습니다."))
        return out


def look_https(text, start=""):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 응답 헤더만 넣어 주세요.")
    start = start.strip()[:1000]
    if start and "://" not in start:
        start = "http://" + start
    if start and not (start.startswith(("http://", "https://")) and fine(start)):
        raise ValueError("시작한 주소는 `http://`나 `https://`로 적어 주세요.")
    hops = read_hops(text, start)
    if not hops:
        raise ValueError("응답 헤더를 찾지 못했습니다. `curl -sIL http://주소`가 보여 준 것을 넣어 주세요.")
    look = Look(hops)
    looked = look.look()
    if hops[0].guessed:
        looked.notes.append(f"시작한 주소가 글에 없어 `{shown(hops[0].url)}`에서 시작한 것으로 보았습니다. 다르면 위에 적어 주세요.")
    if look.away:
        looked.notes.append(look.away)
    return looked


SAMPLE = """\
$ curl -sIL http://shop.example
HTTP/1.1 301 Moved Permanently
Server: nginx
Location: http://www.shop.example/

HTTP/1.1 301 Moved Permanently
Server: nginx
Set-Cookie: sid=5f1c9e; Path=/; HttpOnly
Location: https://www.shop.example/

HTTP/2 200
content-type: text/html; charset=utf-8
strict-transport-security: max-age=31536000; includeSubDomains
"""


def register(app):
    @app.route("/tools/https", methods=["GET", "POST"])
    def https_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_https(text or sent_text(), "" if text else request.form.get("start", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("https_tool.html", looked=looked, error=error, text=text)
