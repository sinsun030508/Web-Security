"""주소가 어디로 새는지: 이 페이지에서 나가는 요청마다 Referer에 무엇이 실리는지, 주소에 든 비밀 값이 남에게 가는지 보여 준다.

사이트에 접속하지 않는다. 붙여 넣은 주소와 응답만 보고, 저장하지 않는다.
"""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from flask import render_template, request

from lab.cookie_rules import site_of
from lab.mime_tool import split
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.referrer_rules import DEFAULT, FULL, OLD, POLICIES, carried, named, origin, policy_of, tagged
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_OUT = 1_000_000, 150
START = re.compile(r"(?:> )?(?:GET|POST)[ \t]+(\S{1,8000})(?:[ \t]+HTTP/[\d.]{1,3})?[ \t]*")
HOST = re.compile(r"(?:> )?host:[ \t]*([\w.:\[\]-]{1,260})[ \t]*", re.I)
SECRET = re.compile(r"(?:[\w-]{0,30}[_-])?(?:token|code|session|sessionid|sid|password|passwd|pw|pwd|api_?key|key|secret|ticket|auth|otp|signature|sig|jwt)", re.I)
PERSON = re.compile(r"(?:e?mail|phone|tel|mobile|name|username|user_name|birth|birthday|address|addr|ssn|topic|symptom|diagnosis|reason)", re.I)
RANDOM = re.compile(r"(?=[^/]{0,200}\d)(?=[^/]{0,200}[A-Za-z])[\w.~-]{20,200}")
HIDE = re.compile(r"(?=[^/]{0,2000}\d)(?=[^/]{0,2000}[A-Za-z])[^/]{10,}|[^/]{40,}")  # 확실하지 않아도 가리는 조각
SHAPE = re.compile(r"[\w.+-]{1,64}@[\w-]{1,60}\.[\w.-]{1,60}|01\d-?\d{3,4}-?\d{4}")
TAGS = {"a": ("href", "링크를 누름"), "area": ("href", "그림의 링크를 누름"), "img": ("src", "그림"), "script": ("src", "스크립트"), "iframe": ("src", "안에 품은 창"), "link": ("href", "스타일과 아이콘"), "form": ("action", "폼을 보냄"), "video": ("src", "영상"), "audio": ("src", "소리"),
        "embed": ("src", "끼워 넣은 것"), "object": ("data", "끼워 넣은 것")}
HAS_POLICY = {"a", "area", "img", "script", "iframe", "link"}
LOADS = {"stylesheet", "icon", "preload", "modulepreload", "manifest", "apple-touch-icon", "prefetch"}
BLOCKED = {"script", "iframe", "link", "embed", "object"}
OPENNESS = ["no-referrer", "same-origin", "strict-origin", "origin", DEFAULT, "origin-when-cross-origin", "no-referrer-when-downgrade", "unsafe-url"]


@dataclass
class Out:
    tag: str
    what: str
    target: str
    line: int
    attr: str | None = None
    rel: str = ""


@dataclass
class Row:
    what: str
    line: int
    target: str
    far: str  # 우리, 같은 사이트, 남
    policy: str
    much: str
    sent: str
    why: str
    times: int = 1


@dataclass
class Looked:
    page: str
    secrets: list
    steps: list
    rows: list
    findings: list
    notes: list = field(default_factory=list)


class Reader(HTMLParser):
    def __init__(self, page):
        super().__init__(convert_charrefs=True)
        self.base, self.out, self.metas = page, [], []

    def handle_starttag(self, tag, attrs):
        given = {n: v or "" for n, v in reversed(attrs)}
        if tag == "meta" and given.get("name", "").strip().lower() == "referrer":
            self.metas.append(given.get("content", ""))
        elif tag == "base" and given.get("href"):
            self.base = self.join(given["href"]) or self.base
        elif tag in TAGS and given.get(TAGS[tag][0]) and len(self.out) < MAX_OUT * 4:
            rel = given.get("rel", "").lower()
            if tag == "link" and not LOADS & set(rel.split()):
                return
            if target := self.join(given[TAGS[tag][0]]):
                self.out.append(Out(tag, TAGS[tag][1], target, self.getpos()[0], given.get("referrerpolicy"), rel))

    def join(self, there):
        try:
            target = urljoin(self.base, there.strip())
        except ValueError:
            return ""
        return target if origin(target) else ""


def secrets_in(url):
    """주소에서 남이 보면 안 될 것처럼 생긴 것들. 이름과 종류만 돌려준다."""
    found, parts = [], urlsplit(url)
    for name, value in parse_qsl(parts.query)[:100]:
        if not value:
            continue
        label = clean(name, 40)
        if SECRET.fullmatch(name):
            found.append((label, "비밀 값"))
        elif PERSON.fullmatch(name) or SHAPE.search(value):
            found.append((label, "개인정보"))
    for piece in parts.path.split("/")[:40]:
        piece = unquote(piece)
        if RANDOM.fullmatch(piece) or SHAPE.search(piece):
            found.append(("경로의 한 조각", "개인정보" if SHAPE.search(piece) else "비밀 값"))
    return list(dict.fromkeys(found))


def hidden(url):
    """값을 가린 주소. 이름은 남긴다."""
    if not url:
        return ""
    parts = urlsplit(url)
    path = "/".join("…" if HIDE.fullmatch(unquote(p)) or SHAPE.search(unquote(p)) else p for p in parts.path.split("/"))
    query = "&".join(clean(p.partition("=")[0], 40) + "=…" for p in parts.query.split("&")[:20]) if parts.query else ""
    return clean(named(url).rstrip("/") + path + (f"?{query}" if query else ""), 260)


def is_referrer(text):
    """값이 든 주소로 받은 화면과 그 화면의 정책: 요청 줄, Referrer-Policy, 바깥을 부르는 태그가 모두 있다."""
    head = text[:60_000]
    first = START.fullmatch(head.strip().split("\n", 1)[0].strip())
    return bool(first and "?" in first[1] and re.search(r"^[ \t]*(?:< )?referrer-policy:", head, re.I | re.M) and re.search(r"<(?:script|img|a|iframe|link|form)\b[^>]{0,500}\b(?:src|href|action)\s{0,3}=\s{0,3}[\"']?(?:https?:)?//", head, re.I))


def address(text, typed):
    """보고 있는 페이지의 주소와 나머지 글"""
    rows, asked, host = text.split("\n", 60)[:60], "", ""
    for row in rows:
        row = row.strip()
        if not asked and (m := START.fullmatch(row)):
            asked = m[1]
        elif asked and not host and (m := HOST.fullmatch(row)):
            host = m[1]
        elif re.match(r"(?:< )?HTTP/", row):
            break
    page = typed or (asked if asked.startswith("http") else f"https://{host}{asked}" if asked.startswith("/") and host else "")
    if page and "://" not in page:
        page = "https://" + page
    if not page:
        raise ValueError("보고 있는 페이지의 주소를 적어 주세요. 주소에 든 것이 어디로 가는지 보는 도구입니다.")
    try:
        fine = origin(page)
    except ValueError:
        fine = None
    if not fine:
        raise ValueError("페이지의 주소는 `https://`로 시작하는 웹 주소여야 합니다.")
    return page[:20_000]


def look_referrer(text, typed=""):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 화면의 HTML만 넣어 주세요.")
    page = address(text, typed.strip())
    _path, headers, body = split(text)
    given = [v for n, v in headers if n == "referrer-policy"]
    reader = Reader(page)
    try:
        reader.feed(body)
    except (AssertionError, ValueError):  # 깨진 HTML은 읽은 데까지만 본다
        pass
    from_header = policy_of(", ".join(given))
    from_meta = next((p for p in (tagged(m) for m in reversed(reader.metas)) if p), "")
    whole = from_meta or from_header or DEFAULT
    steps = [f"헤더 `Referrer-Policy: {clean(', '.join(given), 120)}`에서 " + (f"고른 것은 `{from_header}`입니다." if from_header else "아는 정책을 찾지 못해 없는 것으로 봅니다.") if given else "`Referrer-Policy` 헤더가 없습니다."]
    for m in reader.metas[:3]:
        steps.append(f"`<meta name=\"referrer\">`의 `{clean(m, 60)}`" + ("에 적힌 것이 헤더를 대신합니다." if tagged(m) else "에 적힌 것은 브라우저가 모르는 값이라 듣지 않습니다. 여기에는 정책을 하나만 적습니다."))
    if not from_header and not from_meta:
        steps.append("정한 것이 없어 브라우저의 기본값을 씁니다.")
    steps.append(f"따로 적지 않은 요청에 듣는 정책은 `{whole}`입니다.")
    secrets, rows, found = secrets_in(page), {}, []
    here = origin(page)

    def tell(severity, title, proof, why, fix, good=""):
        one = next((f for f in found if f.title == title), None)
        if not one:
            found.append(one := Finding(severity, title, [], why, fix, good))
        if len(one.proof) < 10 and (proof := clean(proof, 300)) not in one.proof:
            one.proof.append(proof)

    names = ", ".join(dict.fromkeys(n for n, _k in secrets))
    outside = []
    for o in reader.out[:MAX_OUT]:
        there = origin(o.target)
        far = "우리" if there == here else "같은 사이트" if site_of(there[1]) == site_of(here[1]) else "남"
        own = tagged(o.attr, o.tag not in ("script", "link")) if o.attr is not None and o.tag in HAS_POLICY else ""
        policy = "no-referrer" if o.tag in ("a", "area") and "noreferrer" in o.rel.split() else own or whole
        target = o.target
        if here[0] == "https" and there[0] == "http" and o.tag not in ("a", "area", "form"):
            if o.tag in BLOCKED:
                much, sent, why = "안 보냄", "", "https 페이지가 평문으로 부르는 것이라 브라우저가 막습니다."
            else:
                target = "https" + o.target[4:]
                much, sent, why = carried(page, target, policy)
                why = "평문 주소를 https로 바꿔 부릅니다. " + why
        else:
            much, sent, why = carried(page, target, policy)
        mark = o.what, named(o.target), policy, much
        if mark in rows:
            rows[mark].times += 1
        else:
            rows[mark] = Row(o.what, o.line, hidden(o.target), far, policy, much, hidden(sent), why)
        line = f"{o.line}번째 줄  {o.what}  → {hidden(o.target)}"
        heavy = f"{line}   Referer: {hidden(sent)}"
        if far == "남":
            if much == FULL and (secrets or urlsplit(page).query):
                if secrets:
                    tell(HIGH if any(k == "비밀 값" for _n, k in secrets) else MIDDLE, "주소에 든 값이 남의 사이트로 감", heavy, f"이 요청의 `Referer`에 {names}까지 든 주소가 통째로 실립니다. 받는 쪽의 접속 기록에 그대로 남습니다.", "그런 값은 주소에 두지 않습니다. 받자마자 서버의 세션에 옮기고 값이 없는 주소로 이동시킵니다. 정책도 `no-referrer`나 기본값으로 되돌립니다.", "Referrer-Policy: no-referrer")
                else:
                    tell(LOW, "주소 전체가 남의 사이트로 감", heavy, "무엇을 찾고 무엇을 보았는지가 받는 쪽의 기록에 남습니다. 지금은 비밀 값이 없어도, 나중에 주소에 무엇이 붙을지 모릅니다.", "사이트 이름까지만 보냅니다. 요즘 브라우저의 기본값입니다.", f"Referrer-Policy: {DEFAULT}")
            if o.tag == "script":
                outside.append(line)
            if o.tag == "form" and "noreferrer" in o.rel.split() and much != "안 보냄":
                tell(LOW, "폼에 적은 `noreferrer`는 듣지 않음", line, "크롬은 링크의 `rel=\"noreferrer\"`만 따르고 폼에 적은 것은 따르지 않습니다.", "페이지의 정책으로 정합니다.", "Referrer-Policy: no-referrer")
        if own and OPENNESS.index(own) > max(OPENNESS.index(whole), OPENNESS.index(DEFAULT)):
            tell(LOW, "태그 하나가 정책을 풀어 놓음", f"{line}  referrerpolicy=\"{own}\"", "태그에 적은 것이 헤더보다 먼저입니다. 헤더를 아무리 좁혀도 이 요청에는 듣지 않습니다. 광고나 통계의 붙여 넣기 코드에 흔히 들어 있습니다.", "`referrerpolicy`를 지웁니다. 받는 쪽이 꼭 필요로 하면 왜인지 확인합니다.")
        if o.attr and o.tag in HAS_POLICY and not own:
            tell(LOW, "듣지 않는 `referrerpolicy`", f"{line}  referrerpolicy=\"{clean(o.attr, 60)}\"", "태그에는 정책을 하나만 정확히 적어야 합니다. 쉼표로 여럿을 적거나 빈칸이 끼면 없는 것과 같습니다.", "아는 이름 하나만 적습니다.")
    for line in outside[:6] if secrets else []:
        tell(MIDDLE, "남의 스크립트가 이 주소를 읽을 수 있음", line, f"페이지에 넣은 스크립트는 `location.href`로 {names}까지 든 주소를 그대로 읽습니다. 통계와 광고 스크립트는 대개 보고 있는 주소를 자기 서버로 보냅니다. `Referrer-Policy`는 이것을 막지 못합니다. 정말 보내는지는 개발자 도구의 네트워크 탭에서 확인해야 합니다.",
             "값이 든 주소에서는 남의 스크립트를 부르지 않습니다. 먼저 값을 세션으로 옮기고 깨끗한 주소로 이동시킨 뒤에 화면을 보여 줍니다.", "session[\"reset_token\"] = request.args[\"token\"]\nreturn redirect(\"/reset\")")
    if given and not from_header:
        old = any(w.strip().lower() in OLD for v in given for w in v.split(","))
        tell(LOW, "브라우저가 모르는 정책", f"Referrer-Policy: {', '.join(given)}", "헤더에서는 옛 이름(`never`, `always`)도 듣지 않습니다. 없는 것과 같아 기본값이 듣습니다." if old else "없는 것과 같아 기본값이 듣습니다.", f"다음 가운데 하나를 적습니다: {', '.join(sorted(POLICIES))}", "Referrer-Policy: strict-origin-when-cross-origin")
    notes = []
    if not reader.out:
        notes.append("다른 곳을 부르는 태그를 찾지 못했습니다. 스크립트가 나중에 만드는 요청은 보이지 않습니다.")
    if len(reader.out) > MAX_OUT:
        notes.append(f"나가는 곳이 많아 앞의 {MAX_OUT}가지만 보았습니다.")
    order = {"남": 0, "같은 사이트": 1, "우리": 2}
    return Looked(hidden(page), secrets, steps, sorted(rows.values(), key=lambda r: (order[r.far], r.line)), sorted(found, key=lambda f: SEVERITY_ORDER.index(f.severity)), notes)


SAMPLE = """\
GET /reset?token=8f14e45fceea167a&email=minji@shop.example HTTP/1.1
Host: www.shop.example

HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Referrer-Policy: strict-origin-when-cross-origin

<html><head>
<script src="https://stats.example/s.js"></script>
</head><body>
<img src="https://ads.example/pixel.gif" referrerpolicy="unsafe-url">
<a href="https://help.partner.example/">도움말</a>
<a href="/login">로그인</a>
</body></html>
"""


def register(app):
    @app.route("/tools/referrer", methods=["GET", "POST"])
    def referrer_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_referrer(text or sent_text(), "" if text else request.form.get("page", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("referrer_tool.html", looked=looked, error=error, text=text)
