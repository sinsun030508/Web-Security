"""안에 품은 창의 권한: 페이지에 넣은 `iframe`이 뜨는지, 어느 출처로 도는지, 무엇을 할 수 있는지 보여 준다.

사이트에 접속하지 않는다. 붙여 넣은 응답만 보고, 저장하지 않는다.
"""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from flask import render_template, request

from lab.frame_rules import FEATURES, SANDBOX, allow_list, csp_list, feature, flags, framed, loads, moves_alone, moves_clicked, permissions, same_site, target_of
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.referrer_rules import origin
from lab.referrer_tool import hidden
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_FRAMES, MAX_PAGES = 1_000_000, 20, 20
ASKED = re.compile(r"(?:> )?(?:GET|POST)[ \t]+(\S{1,4000})[ \t]+HTTP/[\d.]{1,3}[ \t]*")
STATUS = re.compile(r"(?:< )?HTTP/[\d.]{1,3}[ \t]+\d{3}\b.{0,200}")
HEADER = re.compile(r"(?:[<>] )?([A-Za-z0-9-]{1,100}):[ \t]*(.{0,9000})")
TAG = re.compile(r"<iframe\b", re.I)
BEARS = re.compile(r"^[ \t]*(?:< )?(?:permissions-policy|x-frame-options|content-security-policy:[^\n]{0,2000}frame-(?:src|ancestors)):?", re.I | re.M)
SHARP = ("camera", "microphone", "geolocation", "display-capture", "clipboard-read", "payment", "publickey-credentials-get", "usb")
GUESS = "https://this-page.example/"


@dataclass
class Page:
    url: str = ""
    headers: list = field(default_factory=list)
    body: str = ""

    def all(self, name):
        return [v for n, v in self.headers if n == name]


@dataclass
class Tag:
    line: int
    src: str | None
    inner: bool  # srcdoc이 있음
    sandbox: str | None
    allow: str | None
    full: bool


@dataclass
class Frame:
    line: int
    shown: str
    runs: bool
    steps: list
    who: str = ""
    can: list = field(default_factory=list)  # (무엇, 되는지, 까닭)
    given: list = field(default_factory=list)


@dataclass
class Looked:
    page: str
    guessed: bool
    frames: list
    findings: list
    notes: list


class Reader(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.base = [], ""

    def handle_starttag(self, tag, attrs):
        given = {n: v or "" for n, v in reversed(attrs)}
        if tag == "base" and not self.base:
            self.base = given.get("href", "")
        elif tag == "iframe":
            self.tags.append(Tag(self.getpos()[0], given.get("src"), "srcdoc" in given, given.get("sandbox"), given.get("allow"), "allowfullscreen" in given))


def pages(text):
    """글에 든 요청과 응답을 차례로 나눈다. 첫 번째가 품는 페이지다."""
    found, now, state, host, path = [], Page(), "body", "", ""
    body, started = [], False

    def close():
        now.body = "\n".join(body).strip("\n")
        if now.headers or now.body.strip():
            found.append(now)

    for row in text.replace("\r\n", "\n").split("\n"):
        short = row[:12_000].strip()
        if m := ASKED.fullmatch(short):
            close()
            now, body, state, host, path, started = Page(), [], "ask", "", m[1], True
        elif STATUS.fullmatch(short):
            if state != "ask" and (now.headers or "".join(body).strip()):
                close()
                now, body, path, host = Page(), [], "", ""
            now.url = path if path.startswith("http") else f"https://{host}{path}" if host and path.startswith("/") else ""
            state, started = "head", True
        elif state == "ask":
            if (m := HEADER.fullmatch(short)) and m[1].lower() == "host":
                host = m[2].strip()[:260]
        elif state == "head" or not started and not body and short:
            if m := HEADER.fullmatch(short):
                now.headers.append((m[1].lower(), m[2].strip()))
                state, started = "head", True
            else:
                state = "body"
                body.append(row if short not in ("", "<") else "")
        else:
            body.append(row)
        if len(found) > MAX_PAGES:
            break
    close()
    return found


def is_frame(text):
    """창을 품은 화면과, 창의 권한을 정하는 헤더나 속성이 함께 있는 글"""
    head = text[:60_000]
    first = head.strip().split("\n", 1)[0].strip()
    return bool((STATUS.fullmatch(first) or ASKED.fullmatch(first)) and TAG.search(head) and (BEARS.search(head) or re.search(r"<iframe\b[^>]{0,1500}\s(?:sandbox|allow)\b", head, re.I)))


def look_frame(text, typed=""):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 품는 화면과 품어지는 화면의 응답만 넣어 주세요.")
    found = pages(text)
    if not found or not TAG.search(found[0].body):
        raise ValueError("첫 번째 화면에서 `<iframe>`을 찾지 못했습니다. 창을 품은 페이지의 응답을 먼저 넣어 주세요.")
    top, rest = found[0], found[1:]
    typed = typed.strip()
    url = (typed if "://" in typed or not typed else "https://" + typed) or top.url or GUESS
    if not origin(url):
        raise ValueError("페이지의 주소는 `https://`로 시작하는 웹 주소여야 합니다.")
    reader = Reader()
    try:
        reader.feed(top.body)
    except (AssertionError, ValueError):  # 깨진 HTML은 읽은 데까지만 본다
        pass
    look = Look(url, top, rest, reader)
    for tag in reader.tags[:MAX_FRAMES]:
        look.frame(tag)
    notes = [f"창이 많아 앞의 {MAX_FRAMES}개만 보았습니다."] if len(reader.tags) > MAX_FRAMES else []
    if not reader.tags:
        notes.append("주석이나 스크립트 안에 적힌 `iframe`만 있어 뜨는 창이 없습니다.")
    if look.unseen:
        notes.append("품어지는 페이지의 응답이 없는 창은 그쪽이 품기는 것을 막지 않는다고 보고 적었습니다. 그 응답도 아래에 이어 넣으면 함께 봅니다.")
    return Looked(hidden(url), url == GUESS, look.frames, sorted(look.findings, key=lambda f: SEVERITY_ORDER.index(f.severity)), notes)


class Look:
    def __init__(self, url, top, rest, reader):
        self.url, self.rest, self.reader, self.own = url, rest, reader, origin(url)
        self.base = target_of(url, reader.base) if reader.base else url
        self.csp = csp_list(top.all("content-security-policy"))
        given = top.all("permissions-policy")
        self.policy = permissions(given)
        self.frames, self.findings, self.unseen = [], [], False
        if self.policy is None:
            self.broken("Permissions-Policy: " + ", ".join(given))
            self.policy = {}

    def tell(self, severity, title, proof, why, fix, good=""):
        one = next((f for f in self.findings if f.title == title), None)
        if not one:
            self.findings.append(one := Finding(severity, title, [], why, fix, good))
        if len(one.proof) < 10 and (proof := clean(proof, 300)) not in one.proof:
            one.proof.append(proof)

    def broken(self, line):
        self.tell(LOW, "헤더 전체를 버린 `Permissions-Policy`", line, "한 곳이라도 틀리면 브라우저는 이 헤더를 통째로 버립니다. 막아 둔 줄 알았던 기능이 모두 풀려 있습니다. `'self'`처럼 작은따옴표를 쓰거나 끝에 쉼표가 남은 것이 흔한 까닭입니다.",
                  "`self`는 따옴표 없이, 주소는 큰따옴표로 적고 여럿이면 괄호로 묶습니다.", 'Permissions-Policy: camera=(), microphone=(), geolocation=(self "https://map.example")')

    def answer(self, target):
        """이 창이 받은 응답. 주소가 같은 것을 찾고, 주소를 모르는 것이 하나뿐이면 그것으로 본다."""
        bare = target.partition("#")[0]
        for page in self.rest:
            if page.url and page.url == bare or page.url and origin(page.url) == origin(bare) and page.url.partition("?")[0] == bare.partition("?")[0]:
                return page
        nameless = [p for p in self.rest if not p.url]
        return nameless[0] if len(nameless) == 1 and len(self.reader.tags) == 1 else None

    def frame(self, tag):
        steps, target, child = [], "", None
        if tag.inner:
            kind, src, shown = "srcdoc", self.own, "srcdoc (태그에 적은 HTML)"
        else:
            target = target_of(self.base, tag.src or "")
            scheme = target.partition(":")[0].lower() if tag.src else "about"
            if scheme in ("about", "javascript"):
                kind, src, shown = "빈 창", self.own, "빈 창"
            elif scheme in ("data", "blob"):
                kind, src, shown = scheme, None if scheme == "data" else self.own, f"{scheme}: 주소"
            elif origin(target):
                kind, src, shown = "주소", origin(target), hidden(target)
            else:
                self.frames.append(Frame(tag.line, "웹 주소가 아닌 곳", False, ["브라우저가 창에 띄우는 주소가 아닙니다."]))
                return
        at = f"{tag.line}번째 줄  {shown}"
        ok = True
        if kind in ("주소", "data", "blob"):
            ok, stopped = loads(self.csp, target, self.own)
            steps.append("이 페이지의 CSP가 품게 둡니다." if ok else f"이 페이지의 CSP `{clean(stopped, 160)}`에 없어 품지 못합니다.")
            if ok and self.own[0] == "https" and src and src[0] == "http":
                ok = False
                steps.append("https 페이지가 평문 주소를 품는 것이라 브라우저가 막습니다.")
        policies, inside = [], {}
        if kind == "주소" and ok:
            child = self.answer(target)
            if child:
                policies = csp_list(child.all("content-security-policy"))
                ok, why = framed(child.all("x-frame-options"), policies, self.url, target)
                steps.append(f"품어지는 페이지의 답: {why}" if ok else f"품어지는 페이지가 막습니다: {why.rstrip('.')} 뜨지 않습니다.")
                inside = permissions(child.all("permissions-policy"))
                if inside is None:
                    self.broken("품어지는 페이지의 Permissions-Policy: " + ", ".join(child.all("permissions-policy")))
                    inside = {}
                self.gates(child, policies, at)
            else:
                self.unseen = True
        if not ok:
            self.frames.append(Frame(tag.line, shown, False, steps))
            self.tell(LOW, "뜨지 않는 창", at, "규칙이 창을 막아 빈 네모나 오류 화면이 보입니다. " + steps[-1], "품어야 하는 창이면 막은 쪽의 규칙에 상대를 더합니다. 아니면 태그를 지웁니다.")
            return
        left = flags(tag.sandbox, policies)
        steps.append("`sandbox`가 없어 창에 따로 두는 제한이 없습니다." if left is None else "`sandbox`가 허락한 것: " + (", ".join(SANDBOX[w] for w in SANDBOX if w in left) or "없음"))
        there = src if left is None or "allow-same-origin" in left else None
        same = there == self.own
        steps.append("이 페이지와 같은 출처로 돕니다." if same else "이름 없는 출처로 돕니다. 어느 사이트의 쿠키와 저장소에도 닿지 못합니다." if there is None else f"`{there[0]}://{there[1]}`의 출처로 돕니다.")
        runs = left is None or "allow-scripts" in left
        yes = lambda word: left is None or word in left
        alone, clicked = runs and moves_alone(tag.sandbox, left, there, self.own), moves_clicked(left)
        can = [("스크립트 돌리기", runs, "" if runs else "`allow-scripts`가 없습니다."), ("바깥 화면을 읽고 고치기", runs and same, "같은 출처입니다." if same and runs else "스크립트가 돌지 않습니다." if not runs else "출처가 다릅니다."),
               ("제 사이트의 쿠키와 저장소", there is not None and runs, "" if there and runs else "스크립트가 돌지 않습니다." if there else "이름 없는 출처입니다."), ("폼 보내기", yes("allow-forms"), ""), ("새 창 열기", yes("allow-popups"), ""),
               ("누르지 않아도 바깥 페이지를 다른 곳으로 보내기", alone, "" if not alone else "같은 출처입니다." if same else "`allow-top-navigation`을 적어 주었습니다."),
               ("누르면 바깥 페이지를 다른 곳으로 보내기", clicked, ""), ("내려받기 시작하기", yes("allow-downloads"), "")]
        boxed = kind == "data" or tag.sandbox is not None and "allow-same-origin" not in tag.sandbox.lower().split()
        given = [FEATURES[n] for n in FEATURES if feature(n, self.own, there, src, self.policy, tag.allow, tag.full, inside, boxed)[0]] if runs else []
        self.frames.append(Frame(tag.line, shown, True, steps, "같은 출처" if same else "이름 없는 출처" if there is None else "다른 출처", can, given))
        self.judge(tag, at, kind, src, left, runs, same, alone)

    def gates(self, child, policies, at):
        options = {w.strip().lower() for v in child.all("x-frame-options") for w in v.split(",")}
        for rules in policies:
            if options & {"deny", "sameorigin"} and "*" in rules.get("frame-ancestors", []):
                self.tell(MIDDLE, "`X-Frame-Options`를 덮어 버린 `frame-ancestors *`", at, "둘이 함께 있으면 브라우저는 `frame-ancestors`만 봅니다. `DENY`를 적어 두었어도 누구나 이 페이지를 품을 수 있어 클릭재킹에 쓰입니다.", "`frame-ancestors`에 품어도 되는 곳만 적습니다.", "Content-Security-Policy: frame-ancestors 'self'")

    def judge(self, tag, at, kind, src, left, runs, same, alone):
        words = (tag.sandbox or "").split()
        inner = kind in ("srcdoc", "blob") or kind == "주소" and src == self.own
        shown = f'{at}  sandbox="{clean(tag.sandbox or "", 160)}"'
        if left is not None and runs and same and inner and tag.sandbox is not None:
            self.tell(HIGH if kind != "주소" else MIDDLE, "스스로 풀 수 있는 `sandbox`", shown, "`allow-scripts`와 `allow-same-origin`을 함께 준 창이 이 페이지와 같은 출처입니다. 안의 스크립트가 바깥 화면에 손을 뻗어 자기 태그의 `sandbox`를 지우고 다시 열 수 있습니다. 없는 것과 같습니다.",
                      "`allow-same-origin`을 뺍니다. 꼭 필요하면 다른 사이트의 주소에서 띄웁니다.", '<iframe sandbox="allow-scripts" ...></iframe>')
        elif kind in ("srcdoc", "blob") and left is None:
            self.tell(MIDDLE, "이 사이트의 힘으로 도는 HTML", at, "`srcdoc`과 `blob:`의 창은 이 페이지의 출처를 물려받습니다. 안의 글에 남이 쓴 것이 섞이면 XSS와 같습니다. 고정된 글만 넣는다면 문제가 아닙니다.", "남이 쓴 HTML이면 `sandbox`를 빈 채로 붙입니다.", '<iframe sandbox="" srcdoc="..."></iframe>')
        if alone and not same:
            self.tell(MIDDLE, "창이 바깥 페이지를 마음대로 옮길 수 있음", shown, "`sandbox`를 아예 붙이지 않은 다른 출처의 창은, 사람이 창 안을 누르기 전에는 바깥 페이지를 옮기지 못합니다. `allow-top-navigation`을 적으면 그 보호까지 풀립니다. 품은 쪽이 해킹되거나 도메인이 넘어가면 보던 사람이 가짜 로그인 화면으로 옮겨집니다.",
                      "`allow-top-navigation`을 뺍니다. 창 안의 링크가 바깥을 옮겨야 하면 눌렀을 때만 되게 합니다.", '<iframe sandbox="allow-scripts allow-top-navigation-by-user-activation" ...></iframe>')
        if kind == "주소" and tag.sandbox is None and not same_site(src, self.own):
            self.tell(LOW, "남의 사이트 창에 제한이 없음", at, "창 안을 누르면 바깥 페이지를 다른 곳으로 보낼 수 있고, 새 창과 내려받기도 됩니다.", "`sandbox`를 붙이고 필요한 것만 허락합니다.", '<iframe sandbox="allow-scripts allow-same-origin" src="https://..."></iframe>')
        strange = [w for w in dict.fromkeys(words) if w.lower() not in SANDBOX]
        if strange:
            self.tell(LOW, "모르는 `sandbox` 값", f"{shown}  모르는 값: {', '.join(clean(w, 60) for w in strange[:6])}", "빈칸으로 나누어 정확한 이름을 적어야 합니다. 쉼표로 이으면 한 낱말로 읽혀 아무것도 허락하지 않습니다.", "이름을 고칩니다. 창이 잘 안 뜬다고 `sandbox`를 통째로 지우지는 않습니다.")
        given = allow_list(tag.allow)
        wide = [n for n in SHARP if "*" in given.get(n, []) and "*" in self.policy.get(n, ["*"])]
        if wide and not (kind == "주소" and src == self.own):
            self.tell(MIDDLE if set(wide) & {"camera", "microphone", "display-capture", "geolocation", "clipboard-read"} else LOW, "어디로 옮겨 가도 따라가는 권한", f"{at}  allow=\"{clean(tag.allow, 160)}\"", f"`*`는 창이 다른 사이트로 옮겨 간 뒤에도 {', '.join(FEATURES[n] for n in wide)} 권한을 줍니다. 쓰게 할지 묻는 창에는 바깥 사이트의 이름이 나오므로 사람은 우리에게 허락하는 줄 압니다.",
                      "`*`를 빼면 처음 적은 주소의 출처에만 줍니다.", f'<iframe allow="{wide[0]}" src="..."></iframe>')
        bare = [n for n, items in given.items() if any(i.lower() in ("self", "src", "none") for i in items)]
        if bare:
            self.tell(LOW, "따옴표가 빠진 `allow`", f"{at}  allow=\"{clean(tag.allow, 160)}\"", "`allow` 속성에서는 `'self'`, `'src'`, `'none'`에 작은따옴표가 있어야 합니다. 없으면 모르는 주소로 읽어 버립니다. 헤더에서는 거꾸로 따옴표 없이 적습니다.", "작은따옴표를 붙입니다.", f"allow=\"{clean(bare[0], 40)} 'self'\"")


SAMPLE = """\
GET /events HTTP/1.1
Host: www.library.example

HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Security-Policy: frame-src 'self' https://weather.example https://call.example
Permissions-Policy: geolocation=(), usb=()

<h1>이번 달 행사</h1>
<iframe src="https://weather.example/w?city=seoul" sandbox="allow-scripts allow-top-navigation"></iframe>
<iframe src="https://call.example/room/3" allow="camera *; microphone *"></iframe>
<iframe src="/preview/12" sandbox="allow-scripts allow-same-origin"></iframe>
<iframe src="https://map.example/here"></iframe>

GET /room/3 HTTP/1.1
Host: call.example

HTTP/1.1 200 OK
Content-Type: text/html
Content-Security-Policy: frame-ancestors https://www.library.example
"""


def register(app):
    @app.route("/tools/frame", methods=["GET", "POST"])
    def frame_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_frame(text or sent_text(), "" if text else request.form.get("page", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("frame_tool.html", looked=looked, error=error, text=text)
