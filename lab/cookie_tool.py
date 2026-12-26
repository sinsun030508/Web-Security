"""쿠키 살펴보기: 받은 쿠키를 브라우저가 어디에 보내는지 표로 보여 주고, 버려지는 쿠키와 믿으면 안 되는 값을 짚는다.

넣은 값은 저장하지 않고, 사이트에 접속하지도 않는다. 값은 모두 가려서 보여 준다.
"""

import base64
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from urllib.parse import unquote

from flask import render_template, request

from lab.cookie_rules import MAYBE, NO, YES, carried, in_order, is_ip, keep, local, receive, scenes_for, site_of, split_url
from lab.header_tool import check_cookie
from lab.pcap_base import SESSION_COOKIE, SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_COOKIES = 200_000, 40
HOME = "https://www.shop.example/"
PLACE = re.compile(r"[ \t]*(https?://[^\s/@]{1,253}(?:/\S{0,1000})?)[ \t]*")
LINE = re.compile(r"^[ \t]*(?:<[ \t]*)?set-cookie:[ \t]*([^\r\n]{0,9000})", re.I | re.M)
ATTRIBUTE = re.compile(r";[ \t]*(?:path=|domain=|secure\b|httponly\b|samesite=|max-age=|expires=)", re.I)
POWER = re.compile(r"(?:is[_-]?)?(?:admin|staff|root|superuser|vip|premium)|role|roles|level|grade|perm(?:ission)?s?|group|권한|등급", re.I)
WHO = re.compile(r"(?:user|member|account|customer|login)[_-]?(?:id|no|name|idx)?|uid|mb_?id|email", re.I)
PERSON = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,60}|\b01[016-9]-?\d{3,4}-?\d{4}\b|\b\d{6}-[1-8]\d{6}\b")
ABOUT = {"strict": "Strict", "lax": "Lax", "none": "None", "": "적지 않음"}


@dataclass
class Row:
    name: str
    size: int
    where: str
    path: str
    lasts: str
    marks: str
    same: str
    label: str


@dataclass
class Looked:
    url: str
    scenes: list  # (장면, 실리는 것, 브라우저마다 다른 것, 안 실리는 것)
    rows: list
    dropped: list  # (이름, 까닭)
    findings: list
    notes: list
    order: list
    good: str


def name_of(cookie):
    return clean(cookie.name, 60) or "(이름 없음)"


def read_lines(text):
    """[(받은 주소, 쿠키)]. 주소만 적힌 줄이 있으면 그 아래의 쿠키는 거기서 받은 것이다.

    `Set-Cookie:`가 붙은 줄이 있으면 그 줄만, 없으면 속성이 붙은 줄을 쿠키로 본다.
    """
    named, bare, place = [], [], ""
    for row in text.splitlines():
        if m := PLACE.fullmatch(row[:1300]):
            place = m[1]
        elif m := LINE.match(row):
            named.append((place, m[1]))
        elif ATTRIBUTE.search(row[:9000]) and re.match(r"[^\s:;,=]{1,200}=", row.strip()):
            bare.append((place, row.strip()))
    return named or bare


def is_cookies(text):
    """쿠키만 적힌 글인지. 다른 헤더가 함께 있으면 응답 헤더 도구가, 한 이름의 값만 여러 번 받았으면 무작위 값 도구가 본다."""
    rows = [row for row in text[:20_000].splitlines() if row.strip()]
    names = [m[1].partition("=")[0].strip() for row in rows if (m := LINE.match(row))]
    return bool(names) and not (len(names) == len(rows) > 2 and len(set(names)) == 1) and all(LINE.match(row) or PLACE.fullmatch(row[:1300]) for row in rows)


def opened(value):
    """서명 없이 누구나 읽고 고칠 수 있는 값이면 푼 것을. JWT나 서명이 붙은 모양이면 None"""
    text = unquote(value[:4000]).strip('"')
    if text.startswith(("s:", "eyJ")) and re.search(r"[^.]\.[\w/+=-]{20,}\Z", text) or re.search(r"(?:--|\.)[0-9a-zA-Z_/+=-]{27,}\Z", text):
        return None
    tries = [text.removeprefix("j:")]
    if re.fullmatch(r"[\w+/=-]{8,}", text):
        try:
            tries.append(base64.b64decode(text.replace("-", "+").replace("_", "/").rstrip("=") + "=" * (-len(text.rstrip("=")) % 4)).decode())
        except ValueError:
            pass
    for each in tries:
        if each[:1] in "{[":
            try:
                return json.loads(each)
            except (ValueError, RecursionError):
                continue
        if each is not text and re.fullmatch(r"[\w-]{1,40}[=:][\w@.,=:&; -]{1,300}", each):
            return dict(p.partition("=" if "=" in p else ":")[::2] for p in re.split(r"[;&,]", each))
    return None


def names_in(value, depth=0):
    if isinstance(value, dict) and depth < 5:
        for key, inside in list(value.items())[:60]:
            yield str(key)[:60]
            yield from names_in(inside, depth + 1)
    elif isinstance(value, list) and depth < 5:
        for inside in value[:60]:
            yield from names_in(inside, depth + 1)


def grouped(cells, state):
    """까닭이 같은 쿠키를 묶는다: [(이름들, 까닭)]"""
    out = {}
    for name, now, why in cells:
        if now == state:
            out.setdefault(why, []).append(name)
    return [(names, why) for why, names in out.items()]


class Look:
    def __init__(self, lines, url):
        self.found, self.url, self.notes = {}, url, []
        self.scheme, self.host, self.path = split_url(url)
        if not lines:
            raise ValueError("쿠키를 찾지 못했습니다. 응답 헤더의 `Set-Cookie:` 줄을 넣어 주세요. 브라우저 개발자 도구의 네트워크 탭에서 볼 수 있습니다.")
        if len(lines) > MAX_COOKIES:
            self.notes.append(f"쿠키가 {len(lines):,}줄이라 앞의 {MAX_COOKIES}개만 보았습니다.")
        self.lines = [line for _place, line in lines[:MAX_COOKIES]]
        self.all = [receive(line, place or url, n) for n, (place, line) in enumerate(lines[:MAX_COOKIES])]
        self.held = keep(self.all)

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.setdefault(title, Finding(severity, title, [], why, fix, good))
        if SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    def shown(self, line):
        """값을 가린 원래 줄."""
        first, *rest = line.split(";")
        return clean((first.partition("=")[0].strip() + "=" if "=" in first else "") + "(가림)" + "".join(f"; {p.strip()}" for p in rest), 220)

    def look(self):
        for c in self.all:
            if c.dropped:
                self.tell(MIDDLE, "브라우저가 버리는 쿠키", f"{name_of(c)}  {clean(c.dropped.replace('`', ''), 160)}", "서버는 쿠키를 주었다고 여기지만 브라우저는 저장하지 않습니다. 로그인이 풀리거나, 막아 준다고 믿은 것이 없는 채로 돕니다.", "버리는 까닭에 맞게 속성을 고칩니다.")
        for c in self.held:
            line = next(self.lines[n] for n in range(len(self.lines) - 1, -1, -1) if self.all[n] is c)
            check_cookie(line, lambda severity, title, _s, why, fix, good="", deep="", line=line: self.tell(severity, title, self.shown(line), why, fix, good))
            self.value(c, line)
            self.place(c, line)
        self.twins()
        findings = sorted(self.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity))
        scenes = scenes_for(self.url)
        rows = []
        for c in self.held:
            marks = [label for on, label in ((c.secure, "Secure"), (c.httponly, "HttpOnly"), (c.partitioned, "Partitioned")) if on]
            rows.append(Row(name_of(c), len(c.value), clean(c.host if c.host_only else f"{c.host}와 그 아래", 80), clean(c.path, 60), self.lasts(c), ", ".join(marks) or "없음", ABOUT[c.same], self.label(c)))
        table = []
        for s in scenes:
            cells = [(self.label(c), *carried(c, s)) for c in in_order(self.held)]
            table.append((s, *[grouped(cells, state) for state in (YES, MAYBE, NO)]))
        dropped = [(name_of(c), c.dropped) for c in self.all if c.dropped]
        gone = [c for c in self.all if not c.dropped and c.days == 0]
        if gone:
            self.notes.append(f"지우라는 쿠키 {len(gone)}개: {', '.join(sorted({name_of(c) for c in gone})[:8])}. 지울 때는 만들 때와 `Domain`, `Path`가 같아야 지워집니다.")
        again = [n for names, _why in table[0][1] for n in names]
        return Looked(clean(self.url, 200), table, rows, dropped, findings, self.notes, again, self.good())

    def label(self, c):
        """이름이 같은 쿠키가 여럿이면 어디 것인지까지."""
        twins = [x for x in self.held if x.name == c.name]
        return name_of(c) if len(twins) == 1 else f"{name_of(c)}({clean(c.host, 60)}{clean(c.path, 40)})"

    def lasts(self, c):
        if c.days is None:
            return "창을 닫을 때까지"
        return f"{c.days:,.0f}일" if c.days >= 2 else f"{c.days * 24:,.0f}시간" if c.days * 24 >= 2 else f"{c.days * 1440:,.0f}분"

    def good(self):
        login = next((c for c in self.held if SESSION_COOKIE.search(c.name)), None)
        if not login or self.scheme != "https":
            return ""
        name = re.sub(r"\A(?:__Host-|__Secure-)", "", name_of(login), flags=re.I)
        return f"Set-Cookie: __Host-{name}=...; Path=/; Secure; HttpOnly; SameSite=Lax"

    def value(self, c, line):
        data = opened(c.value)
        proof = self.shown(line)
        inside = list(names_in(data)) if data is not None else []
        power = next((k for k in inside if POWER.fullmatch(k)), "")
        who = next((k for k in inside if WHO.fullmatch(k)), "")
        plain = data is None and len(c.value) <= 40 and re.fullmatch(r"[\w%@.+-]+", c.value or " ")
        why = "쿠키는 브라우저에 있는 글이라 누구나 고쳐 보낼 수 있습니다. 서버가 이 값을 그대로 믿는지는 응답만으로는 알 수 없지만, 믿는다면 값만 바꿔 다른 사람이나 관리자가 됩니다."
        fix = "쿠키에는 뜻이 없는 무작위 값만 두고, 누구인지와 권한은 서버에 저장한 것을 봅니다. 꼭 담아야 하면 서명하고 받을 때마다 서명을 확인합니다."
        if power or plain and POWER.fullmatch(c.name):
            self.tell(HIGH, "고칠 수 있는 값에 권한이 적힘", proof + (f"  풀면 나오는 칸: {clean(power, 40)}" if power else ""), why, fix)
        elif who or plain and WHO.fullmatch(c.name) and not SESSION_COOKIE.search(c.name):
            self.tell(MIDDLE, "고칠 수 있는 값에 누구인지 적힘", proof + (f"  풀면 나오는 칸: {clean(who, 40)}" if who else ""), why, fix)
        text = unquote(c.value[:4000]) + (" " + json.dumps(data, ensure_ascii=False)[:4000] if data is not None else "")
        if PERSON.search(text):
            self.tell(MIDDLE, "값에 개인정보가 든 쿠키", proof, "이메일이나 전화번호로 보이는 글이 들어 있습니다. 쿠키는 요청마다 실려 가고, 서버와 중간 장비의 기록에도 남습니다.", "서버에 두고 쿠키에는 무작위 값만 담습니다.")
        if SESSION_COOKIE.search(c.name) and re.fullmatch(r"\d{1,10}|[0-9a-zA-Z]{1,7}", c.value) and not re.search(r"csrf|xsrf", c.name, re.I):
            self.tell(HIGH, "짐작할 수 있는 로그인 값", f"{proof}  값의 길이 {len(c.value)}글자", "숫자뿐이거나 너무 짧아서, 차례로 넣어 보면 다른 사람의 로그인에 닿을 수 있습니다.", "프레임워크의 세션을 쓰거나, 안전한 난수 128비트 이상으로 만듭니다.", "secrets.token_urlsafe(32)")

    def place(self, c, line):
        if not SESSION_COOKIE.search(c.name) or local(self.host) or is_ip(self.host) or re.search(r"csrf|xsrf", c.name, re.I):
            return
        if not c.name.lower().startswith("__host-") and self.scheme == "https":
            self.tell(LOW, "하위 도메인이 덮어쓸 수 있는 로그인 쿠키", self.shown(line), f"`{site_of(self.host)}`의 다른 하위 도메인이 같은 이름의 쿠키를 `Domain`을 붙여 만들면, 서버에는 둘이 함께 옵니다. 하위 도메인 하나를 빼앗은 사람이 자기 로그인을 남에게 씌울 수 있습니다.", "이름을 `__Host-`로 시작하게 바꿉니다. 브라우저가 `Domain`이 붙은 것을 받지 않아 덮어쓸 수 없습니다.")
        if c.path != "/":
            self.tell(LOW, "경로로 나눈 로그인 쿠키", f"{self.shown(line)}  보내는 곳: {clean(c.path, 80)}", "`Path`는 보내는 곳을 줄일 뿐, 막아 주는 벽이 아닙니다. 같은 주소의 다른 경로에 있는 스크립트는 그 경로의 화면을 불러 쓸 수 있습니다." + ("" if re.search(r";\s*path=/", line, re.I) else " `Path`를 적지 않으면 쿠키를 준 화면의 폴더로 정해집니다."), "서로 믿지 못하는 앱은 경로가 아니라 다른 도메인으로 나눕니다.")

    def twins(self):
        same = defaultdict(list)
        for c in self.held:
            same[c.name].append(c)
        for name, many in same.items():
            if name and len(many) > 1:
                self.tell(MIDDLE, "이름이 같은 쿠키가 여러 개", f"{clean(name, 60)}  " + ", ".join(clean(f"{c.host}{'' if c.host_only else '와 그 아래'} {c.path}", 100) for c in in_order(many)[:6]), "`Domain`이나 `Path`가 다르면 서로 바꾸지 않고 따로 남습니다. 두 개가 함께 실려 오는데, 요청에는 이름과 값만 적혀 서버는 어느 것이 자기가 준 것인지 모릅니다.", "하나로 줄이고, 옛것은 만들 때와 같은 `Domain`, `Path`로 지웁니다.")


def look_cookies(text, url=""):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 쿠키 줄만 넣어 주세요.")
    lines = read_lines(text)
    url = (url or "").strip()[:2000] or next((place for place, _line in lines if place), HOME)
    if "://" not in url:
        url = "https://" + url
    scheme, host, _path = split_url(url)
    if scheme not in ("http", "https") or not host or not re.fullmatch(r"[^\s/@]{1,253}", host):
        raise ValueError("사이트 주소를 `https://www.shop.example/login`처럼 적어 주세요.")
    return Look(lines, re.sub(r"[?#].*", "", re.sub(r"://[^/@]*@", "://", url), flags=re.S)).look()


SAMPLE_URL = "https://www.shop.example/member/login"
SAMPLE = """\
Set-Cookie: sessionid=7f3kQ0mZr1xv8LtN2bWc5yHd; Domain=shop.example; Path=/; HttpOnly
Set-Cookie: sessionid=1Vn6RkTq9sJfE4uGa0MzXw3P; Path=/member; Secure; HttpOnly; SameSite=Lax
Set-Cookie: profile=eyJuYW1lIjoibWluYSIsInJvbGUiOiJtZW1iZXIifQ==; Path=/
Set-Cookie: __Host-csrf=Jt5wQ8nB2kLx7dRf; Domain=shop.example; Path=/; Secure
Set-Cookie: widget=on; Path=/; Secure; SameSite=None
Set-Cookie: theme=dark; Max-Age=31536000; Path=/; SameSite=Strict
"""


def register(app):
    @app.route("/tools/cookie", methods=["GET", "POST"])
    def cookie_tool():
        looked = error = None
        sample = "sample" in request.form
        text, url = (SAMPLE, SAMPLE_URL) if sample else ("", request.form.get("url", "")[:2000])
        if request.method == "POST":
            try:
                looked = look_cookies(text or sent_text(), url)
            except ValueError as exc:
                error = str(exc)
        return render_template("cookie_tool.html", looked=looked, error=error, text=text, url=url if sample else "")
