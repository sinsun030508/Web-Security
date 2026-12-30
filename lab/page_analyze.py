"""페이지 분석: HTML을 읽어 무엇으로 이루어졌고 어디를 조심해야 하는지 정리한다.

취약점 점검(/scan)은 공격 문자열을 보내 반응을 보지만, 여기서는 받은 HTML을 읽기만 한다.
주소로 가져오는 것은 내 컴퓨터의 실습 사이트뿐이고, 다른 페이지는 소스를 붙여 넣어 분석한다.
"""

import base64
import hashlib
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser

from flask import Response, render_template, request

from lab.deep import TOPICS
from lab.missions import SCANNER_USER_AGENT
from lab.page_headers import header_problems, parse_headers
from lab.pcap_auto import hide
from lab.pcap_base import PASSWORD_FIELD, SEVERITY_ORDER, clean
from lab.scan_page import TIMEOUT, _opener, check_allowed

MAX_HTML = 500_000  # 주소로 가져올 때 읽는 바이트
TOKEN_NAME = re.compile(r"csrf|xsrf|token|nonce|authenticity", re.I)

# (심화 편, 이름에 이런 말이 있으면, 까닭, 막는 법)
GUESSES = [
    ("redirect", r"^(next|return|redirect|goto|continue|dest)|redirect|return_?(url|to)",
     "이동할 주소를 정하는 값으로 보입니다.", "사이트 안의 경로만 허용합니다."),
    ("ssrf", r"url|uri|link|webhook|feed|callback",
     "서버가 이 주소로 대신 접속할 수 있습니다.", "허용한 주소만 접속하고 내부 주소는 막습니다."),
    ("cmdi", r"^(host|ip|domain|ping|cmd|command)$",
     "서버 명령에 들어갈 수 있는 값입니다.", "셸을 거치지 않고 형식을 먼저 확인합니다."),
    ("traversal", r"file|path|dir|folder|^doc|^page$|download",
     "파일 이름을 고르는 값으로 보입니다.", "정해진 폴더 밖으로 나가는 경로를 거부합니다."),
    ("price", r"price|amount|total|cost|discount|quantity|qty",
     "금액이나 수량을 브라우저가 보냅니다.", "가격은 서버가 가진 값으로 다시 계산합니다."),
    ("mass", r"role|admin|level|grade|permission|is_",
     "권한을 정하는 값으로 보입니다.", "바꿔도 되는 항목만 골라 저장합니다."),
    ("token", r"session|token|^sid$",
     "세션이나 토큰 값으로 보입니다.", "추측할 수 없는 긴 난수를 쓰고 서버에서 확인합니다."),
    ("ssti", r"template|greeting|message_format",
     "서버 템플릿에 섞일 수 있는 값입니다.", "입력값은 템플릿 문장이 아니라 변수로 넘깁니다."),
    ("xxe", r"xml", "XML을 받는 칸으로 보입니다.", "XML 외부 개체를 끕니다."),
    ("access", r"(^|_)(id|no|num|number|idx|seq|uid)$|order|user_?id|account",
     "번호로 자료를 고르는 값으로 보입니다.", "그 자료가 요청한 사람의 것인지 서버에서 확인합니다."),
    ("sqli", r"(^|_)(id|no|num|idx)$|user|login|email|^q$|query|search|keyword|name|category|sort|order",
     "DB에서 찾을 때 쓰는 값으로 보입니다.", "SQL에 이어 붙이지 않고 ? 자리로 전달합니다."),
    ("xss", r"^q$|query|search|keyword|name|text|title|body|comment|content|message|memo|bio",
     "화면에 다시 나올 수 있는 글자입니다.", "출력할 때 HTML 이스케이프를 합니다."),
]
GUESSES = [(topic, re.compile(pattern, re.I), why, fix) for topic, pattern, why, fix in GUESSES]

SECRET_IN_CODE = [
    ("AWS 키", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("비밀 키 파일", re.compile(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY")),
    ("JWT 토큰", re.compile(r"\beyJ[\w-]{10,2000}\.eyJ[\w-]{10,2000}\.")),
    ("비밀번호나 키", re.compile(
        r"""\b(?:password|passwd|secret|api[_-]?key|access_?token)\w{0,20}["']?\s{0,5}[:=]\s{0,5}["'][^"'\s]{6,200}["']""", re.I)),
]
COMMENT_HINT = re.compile(r"password|passwd|비밀번호|todo|fixme|admin|관리자|debug|테스트 계정|api.?key|secret|내부", re.I)
# 주소에서 읽은 값(출발점)이 HTML이나 코드로 바뀌는 곳(도착점)에 닿으면 DOM XSS가 된다.
DOM_SOURCE = re.compile(r"location\.(hash|search|href)|document\.(URL|referrer)|URLSearchParams")
DOM_SINK = re.compile(r"\.(innerHTML|outerHTML)\s*\+?=|document\.write|insertAdjacentHTML|\beval\s*\(|\.html\s*\(")

# 이 버전보다 낮으면 알려진 약점이 있다: (이름, 파일 이름, 고쳐진 버전, 약점)
OLD_LIBRARIES = [
    ("jQuery", r"jquery", (3, 5, 0), "HTML을 넣는 함수에서 XSS가 생기는 CVE-2020-11022"),
    ("Lodash", r"lodash(?:\.js)?", (4, 17, 21), "`_.template`의 명령어 주입 CVE-2021-23337"),
    ("Bootstrap", r"bootstrap(?:\.bundle)?", (3, 4, 1), "툴팁의 XSS CVE-2019-8331"),
    ("AngularJS", r"angular(?:js)?", (2, 0, 0), "2022년 1월부터 보안 수정이 나오지 않음"),
]
OLD_LIBRARIES = [(name, re.compile(rf"(?:^|/){pattern}(?:[-@/.]|/v?)(\d+)\.(\d+)(?:\.(\d+))?(?![\w])", re.I), fixed, why)
                 for name, pattern, fixed, why in OLD_LIBRARIES]
LISTENER = re.compile(r"""addEventListener\s*\(\s*["']message["']|\bonmessage\s*=""")
STORED_TOKEN = re.compile(
    r"""(?:local|session)Storage\.(?:setItem\s*\(\s*["'][^"']{0,40}|["']?\w{0,20})(?:token|jwt|session|password)""", re.I)

# "로봇이 아닌지 확인"하는 척하며 방문자의 클립보드에 명령을 넣는 페이지
COPY = re.compile(r"""clipboard\s{0,3}\.\s{0,3}write(?:Text)?\s{0,3}\(|execCommand\s{0,3}\(\s{0,3}["']copy|clipboardData\s{0,3}\.\s{0,3}setData""")
PASTED = re.compile(r"""\b(?:powershell|pwsh|mshta|certutil|regsvr32|rundll32|cmd(?:\.exe)?\s{1,3}/c)\b|\b(?:curl|wget)\b[^"'`\n]{1,300}\|\s{0,3}(?:sudo\s)?(?:ba|z)?sh\b""", re.I)
PRESS = re.compile(r"(?:\bwin(?:dows)?|윈도우)\s{0,3}(?:키|key|로고 키)?\s{0,3}\+\s{0,3}[rx](?![A-Za-z0-9])|⊞\s{0,3}\+?\s{0,3}R(?![A-Za-z0-9])", re.I)

# (심각도, 제목, 모양, 까닭, 막는 법, 고친 코드, 심화 편)
CODE_CHECKS = [
    ("높음", "쿠키를 다른 곳으로 보냄", re.compile(r"""["'`](?:https?:)?//[\w.:-]{3,100}[^;\n]{0,200}\bdocument\.cookie\b"""),
     "이 페이지를 열면 스크립트가 읽을 수 있는 쿠키가 적힌 주소로 갑니다. 로그인 쿠키가 들어 있으면 그 사람으로 로그인할 수 있습니다. 직접 넣은 코드가 아니라면 XSS나 페이지가 바뀐 흔적입니다.",
     "모르는 코드면 지우고 어떻게 들어왔는지 찾은 뒤, 로그인을 모두 끊으세요. 로그인 쿠키에는 `HttpOnly`를 붙입니다.", "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax", "xss"),
    ("중간", "글자를 코드로 실행함", re.compile(r"""\beval\s*\(\s*(?!["'][^"']*["']\s*\))[^)\s]|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`]"""),
     "글자에 사용자가 넣은 값이 섞이면 공격자의 코드가 그대로 실행됩니다.",
     "JSON은 `JSON.parse`로 읽고, 함수는 이름을 정해 직접 부르세요.", "const data = JSON.parse(text);", "xss"),
    ("중간", "추측할 수 있는 난수로 비밀 값을 만듦", re.compile(
        r"(?:token|secret|session|password|otp|nonce)\w{0,20}\s*[:=][^;\n]{0,80}Math\.random\s*\(", re.I),
     "`Math.random`은 다음 값을 계산해 낼 수 있어 비밀 값에 쓰면 안 됩니다.",
     "서버가 만들게 하거나 `crypto.getRandomValues`를 쓰세요.", "const token = crypto.randomUUID();", "token"),
    ("낮음", "아무 사이트에나 메시지를 보냄", re.compile(r"""\.postMessage\s*\([^;\n]{1,200},\s*["']\*["']"""),
     "받는 창이 다른 사이트로 바뀌어 있어도 내용이 전달됩니다.",
     "두 번째 값에 받을 사이트 주소를 적으세요.", "frame.contentWindow.postMessage(data, 'https://my.site');", ""),
    ("중간", "암호화되지 않은 주소로 요청", re.compile(
        r"""(?:fetch|open|axios(?:\.\w+)?|\$\.\w+)\s*\([^;\n]{0,60}["'`]http://(?!localhost|127\.0\.0\.1)""", re.I),
     "요청과 응답을 중간에서 읽거나 바꿀 수 있습니다.", "`https://` 주소로 바꾸세요.", "", ""),
    ("낮음", "스크립트가 로그인 쿠키를 만듦", re.compile(
        r"document\.cookie\s*=[^;\n]{0,40}(?:sess|token|auth|jwt)", re.I),
     "스크립트로 만든 쿠키에는 HttpOnly를 붙일 수 없어 XSS로 훔칠 수 있습니다.",
     "로그인 쿠키는 서버가 응답 헤더로 주세요.", "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax", "xss"),
]
ENDPOINT = re.compile(r"""["'`]((?:https?://[\w.:-]{1,100})?/(?:[\w.-]{1,60}/){0,8}[\w.-]{1,60}(?:\?[\w=&%.-]{0,100})?)["'`]""")
LONG_VALUE = re.compile(r"""(value\s*=\s*["']?)[\w+/=.-]{16,}""", re.I)
MAX_SOURCE_LINES = 200

HEADERS = [
    ("Content-Security-Policy", "허용한 스크립트만 실행"),
    ("X-Frame-Options", "다른 사이트의 창 안에 넣지 못하게 함"),
    ("X-Content-Type-Options", "파일 종류를 멋대로 해석하지 않게 함"),
    ("Referrer-Policy", "이동할 때 현재 주소가 새는 양을 줄임"),
    ("Strict-Transport-Security", "HTTPS로만 접속하게 함(HTTPS 사이트에서만 의미 있음)"),
]


@dataclass
class Input:
    name: str
    kind: str
    line: int
    value: str = ""
    guesses: list[tuple[str, str, str]] = field(default_factory=list)  # (심화 편, 까닭, 막는 법)


@dataclass
class Form:
    method: str
    action: str
    line: int
    inputs: list[Input] = field(default_factory=list)


@dataclass
class Issue:
    severity: str
    title: str
    line: int
    source: str
    why: str
    fix: str
    good: str = ""
    deep: str = ""


@dataclass
class Page:
    url: str
    title: str = ""
    forms: list[Form] = field(default_factory=list)
    loose: list[Input] = field(default_factory=list)  # 폼 밖의 입력칸
    params: list[Input] = field(default_factory=list)  # 이 페이지와 링크의 주소 값
    inside: list[str] = field(default_factory=list)
    outside: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    inline_scripts: int = 0
    frames: list[str] = field(default_factory=list)
    comments: int = 0
    generator: str = ""
    parts: dict[str, dict] = field(default_factory=dict)  # CSP 지시어 → 쓰는 곳들
    needs_inline: list[str] = field(default_factory=list)  # CSP에서 막히는 HTML 속 코드
    endpoints: list[str] = field(default_factory=list)  # 스크립트에 적힌 주소
    issues: list[Issue] = field(default_factory=list)
    source: list[tuple[int, str, list[Issue]]] = field(default_factory=list)  # 문제 줄과 둘레의 소스
    headers: list[tuple[str, str, str]] | None = None  # 붙여 넣은 소스에는 헤더가 없다

    @property
    def surface(self):
        return [("주소", i) for i in self.params] + [("폼 밖", i) for i in self.loose] + [
            (f"{f.line}행 폼", i) for f in self.forms for i in f.inputs]


def hide_keys(text):
    text = re.sub(r"<input[^>]{0,1000}>", lambda tag: re.sub(
        r"""(\svalue\s*=\s*)("[^"]*"|'[^']*'|[^\s>]+)""", r'\1"…"', tag.group())
        if re.search(r"password", tag.group(), re.I) else tag.group(), text, flags=re.I)
    for name, pattern in SECRET_IN_CODE:
        text = pattern.sub(f"({name}: 값은 가림)", text)
    return text


def code_hash(code):
    """CSP가 HTML 속 스크립트 하나만 허락할 때 쓰는 지문."""
    return "'sha256-" + base64.b64encode(hashlib.sha256(code.encode()).digest()).decode() + "'"


def suggest_csp(page) -> tuple[str, list[str]]:
    """이 페이지가 쓰는 것만 허락하는 CSP와, 적용하기 전에 고칠 것."""
    order = ("script-src", "style-src", "img-src", "font-src", "connect-src", "media-src", "frame-src", "object-src")
    rules = ["default-src 'none'"]
    rules += [f"{name} {' '.join(sorted(page.parts[name]))}" for name in order if name in page.parts]
    forms = page.parts.get("form-action", ["'none'"])
    rules += [f"form-action {' '.join(sorted(forms))}", "base-uri 'none'", "frame-ancestors 'none'"]
    notes = [f"{name}이 있으면 이 CSP에서 막힙니다. 별도 파일로 옮기세요." for name in dict.fromkeys(page.needs_inline)]
    if any("sha256" in place for place in page.parts.get("script-src", {})):
        notes.append("HTML 속 스크립트는 내용의 지문(sha256)으로 허락했습니다. 한 글자라도 바뀌면 지문을 다시 만들어야 합니다.")
    if page.scripts:
        notes.append("불러온 스크립트가 실행 중에 접속하는 곳은 HTML만 보고 알 수 없습니다. 필요하면 connect-src에 더하세요.")
    return "; ".join(rules), notes


OUTSIDE_SCRIPT = "다른 사이트의 스크립트를 확인 없이 실행"
CARD = re.compile(r"card.?(?:no|num)|^card$|cc.?num|\b(?:cvc|cvv)\b|카드", re.I)


class Reader(HTMLParser):
    def __init__(self, page, secrets):
        super().__init__(convert_charrefs=True)
        self.page, self.secrets = page, secrets
        self.form = None
        self.script = None  # (시작 줄, 모은 글자)
        self.style = None
        self.in_title = False
        self.anchors = []
        self.handlers = []

    def issue(self, severity, title, why, fix, source=None, line=None, **more):
        source = self.get_starttag_text() if source is None else source
        self.page.issues.append(Issue(
            severity, title, line or self.getpos()[0],
            clean(hide(hide_keys(" ".join((source or "").split())[:1000]), self.secrets), 300), why, fix, **more))

    def resolve(self, target):
        try:
            return urllib.parse.urlsplit(urllib.parse.urljoin(self.page.url, (target or "").strip()))
        except ValueError:  # 깨진 주소
            return urllib.parse.urlsplit("")

    def foreign(self, target):
        """다른 사이트 주소인지. 이 페이지의 주소를 모르면 주소 전체가 적힌 것만 다른 사이트로 본다."""
        parts = self.resolve(target)
        return parts.scheme in ("http", "https", "") and bool(parts.netloc) and (
            parts.netloc != urllib.parse.urlsplit(self.page.url).netloc)

    def insecure(self, target):
        return self.page.url.startswith("https:") and self.resolve(target).scheme == "http"

    def handle_starttag(self, tag, attrs):
        attrs = {name: value or "" for name, value in reversed(attrs)}
        page = self.page
        self.note_parts(tag, attrs)
        self.check_moves(tag, attrs)
        for name in attrs:
            if re.fullmatch(r"on[a-z]+", name):
                self.handlers.append(self.getpos()[0])
        if tag == "title":
            self.in_title = not page.title
        elif tag == "form":
            self.close_form()
            method = attrs.get("method", "get").strip().lower()
            self.form = Form("POST" if method == "post" else "GET", attrs.get("action", ""), self.getpos()[0])
            self.form_tag = self.get_starttag_text()
            page.forms.append(self.form)
        elif tag in ("input", "textarea", "select"):
            kind = attrs.get("type", "text").lower() if tag == "input" else tag
            if kind not in ("submit", "button", "image", "reset") and (attrs.get("name") or kind == "file"):
                found = Input(clean(attrs.get("name", ""), 60), kind, self.getpos()[0], attrs.get("value", ""))
                (self.form.inputs if self.form else page.loose).append(found)
                self.check_input(found)
        elif tag == "a" and attrs.get("href"):
            self.anchors.append((attrs["href"], self.getpos()[0]))
        elif tag == "script":
            src = attrs.get("src")
            if src:
                page.scripts.append(clean(src, 200))
                self.check_version(src)
                if self.foreign(src) and not attrs.get("integrity"):
                    self.issue("낮음", OUTSIDE_SCRIPT,
                               "그 사이트가 해킹되면 바뀐 스크립트가 이 페이지에서 그대로 실행됩니다.",
                               "파일 내용의 지문을 `integrity`에 적거나(스크립트 지문 만들기 도구), 파일을 내 서버에 두세요.",
                               good=f'<script src="{clean(src, 100)}"\n  integrity="sha384-..." crossorigin="anonymous"></script>')
            else:
                page.inline_scripts += 1
            self.script = self.getpos()[0], []
        elif tag == "iframe":
            page.frames.append(clean(attrs.get("src", "(주소 없음)"), 200))
            if self.foreign(attrs.get("src")) and "sandbox" not in attrs:
                self.issue("낮음", "다른 사이트 창에 제한이 없음",
                           "안에 넣은 페이지가 바깥 페이지를 다른 주소로 보낼 수 있습니다.",
                           "`sandbox`를 붙이고 필요한 권한만 허용하세요.",
                           good='<iframe sandbox="allow-scripts" src="...">')
        elif tag == "meta" and attrs.get("name", "").lower() == "generator":
            page.generator = clean(attrs.get("content", ""), 100)
            if re.search(r"\d", page.generator):
                self.issue("낮음", "만든 프로그램의 버전이 보임",
                           "공격자가 이 버전에 알려진 약점을 바로 찾아볼 수 있습니다.",
                           "버전 표시를 없애고, 프로그램을 최신으로 유지하세요.", deep="errors")
        target = attrs.get("src") if tag in ("script", "iframe", "img") else attrs.get("href") if tag == "link" else None
        if target and self.insecure(target):
            self.issue("중간", "HTTPS 페이지에서 HTTP 파일을 불러옴",
                       "암호화되지 않은 파일은 중간에서 바뀔 수 있습니다.", "`https://` 주소로 바꾸세요.")

    def note_parts(self, tag, attrs):
        """페이지가 무엇을 어디서 불러오는지 CSP의 이름으로 적어 둔다."""
        kind = {"script": "script-src", "img": "img-src", "iframe": "frame-src", "audio": "media-src",
                "video": "media-src", "source": "media-src", "object": "object-src", "embed": "object-src"}.get(tag)
        target = attrs.get("data" if tag == "object" else "src")
        if tag == "link" and "stylesheet" in attrs.get("rel", "").lower().split():
            kind, target = "style-src", attrs.get("href")
        elif tag == "link" and "icon" in attrs.get("rel", "").lower().split():
            kind, target = "img-src", attrs.get("href")
        elif tag == "form":
            kind, target = "form-action", attrs.get("action") or "."
        if kind and target:
            self.add_part(kind, target)
        if tag == "style":
            self.style = []
        if "style" in attrs:
            self.page.needs_inline.append("style 속성")
        if any(re.fullmatch(r"on[a-z]+", name) for name in attrs):
            self.page.needs_inline.append("onclick 같은 속성")

    def add_part(self, kind, target):
        parts = self.resolve(target)
        if self.foreign(target):
            place = f"{parts.scheme or 'https'}://{parts.netloc}"
        else:
            place = "data:" if parts.scheme == "data" else "'self'"
        if re.fullmatch(r"[\w:/.'\[\]-]{1,200}", place):
            self.page.parts.setdefault(kind, {})[place] = True

    def check_version(self, src):
        for name, pattern, fixed, why in OLD_LIBRARIES:
            hit = pattern.search(src[:500])
            if not hit:
                continue
            version = tuple(int(x or 0) for x in hit.groups())
            if name == "Bootstrap" and version[0] == 4:
                fixed = (4, 3, 1)
            if version < fixed:
                self.issue("중간", f"알려진 약점이 있는 {name} 버전",
                           f"{'.'.join(map(str, version))} 버전에는 {why} 문제가 있습니다. "
                           "이 페이지가 그 기능을 쓰는지에 따라 위험이 달라집니다.",
                           "보안 수정이 나오는 다른 도구로 옮기세요." if name == "AngularJS" else
                           f"{'.'.join(map(str, fixed))} 이상, 되도록 최신 버전으로 올리세요.")

    def check_moves(self, tag, attrs):
        """페이지를 다른 사이트로 넘기거나 상대 주소의 기준을 바꾸는 태그."""
        if tag == "base" and self.foreign(attrs.get("href")):
            self.issue("중간", "상대 주소의 기준이 다른 사이트임(base)",
                       "이 뒤의 스크립트와 폼이 모두 그 사이트로 향합니다. 공격자가 끼워 넣는 태그이기도 합니다.",
                       "의도한 것이 아니면 지우고, CSP에 `base-uri 'none'`을 더하세요.", deep="xss")
        elif tag == "meta" and attrs.get("http-equiv", "").lower() == "refresh":
            target = re.search(r"url\s*=\s*['\"]?([^'\"]+)", attrs.get("content", ""), re.I)
            if target and self.foreign(target.group(1)):
                self.issue("중간", "열면 다른 사이트로 자동 이동함", "모르는 새 피싱 사이트로 넘어갈 수 있습니다.",
                           "의도한 이동인지 확인하고, 아니라면 태그가 어디서 들어왔는지 찾으세요.", deep="redirect")

    def check_input(self, found):
        if found.kind == "password" and found.value:
            self.issue("높음", "비밀번호가 HTML에 들어 있음",
                       "화면에는 점으로 보여도 페이지 소스에는 비밀번호가 그대로 있습니다.",
                       "비밀번호 칸은 비워서 보내고, 바꿀 때만 새 값을 받으세요.",
                       source=f'<input type="password" name="{found.name}" value="(가림, {len(found.value)}글자)">',
                       good=f'<input type="password" name="{found.name}" autocomplete="current-password">', deep="storage")
        elif found.kind == "text" and re.search(r"passw|pwd|비밀번호", found.name, re.I):
            self.issue("낮음", "비밀번호가 화면에 그대로 보이는 칸", "옆에서 보거나 화면을 공유할 때 비밀번호가 드러납니다.",
                       '`type="password"`로 바꾸세요.', good=f'<input type="password" name="{found.name}">')
        if found.kind == "hidden" and re.search(
                r"price|amount|total|discount|role|admin|permission", found.name, re.I):
            self.issue("중간", "중요한 값이 숨은 칸에 들어 있음",
                       "숨은 칸도 개발자 도구로 바꿔 보낼 수 있습니다.",
                       "가격이나 권한은 브라우저가 보낸 값을 믿지 말고 서버가 정하세요.",
                       good="price = PRODUCTS[item_id].price  # 서버가 가진 값",
                       deep="mass" if re.search("role|admin|permission", found.name, re.I) else "price")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if self.in_title:
            self.page.title = clean(hide((self.page.title + data).strip()[:300], self.secrets), 150)
        if self.script:
            self.script[1].append(data)
        elif self.style is not None:
            self.style.append(data)

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "form":
            self.close_form()
        elif tag == "script":
            self.close_script()
        elif tag == "style" and self.style is not None:
            self.page.parts.setdefault("style-src", {})[code_hash("".join(self.style))] = True
            self.style = None

    def handle_comment(self, data):
        self.page.comments += 1
        if COMMENT_HINT.search(data[:5000]):
            self.issue("낮음", "주석에 내부 정보로 보이는 글이 있음",
                       "주석은 화면에 안 보여도 '페이지 소스 보기'로 누구나 읽습니다.",
                       "배포하기 전에 주석을 지우거나 서버 쪽 주석(`{# #}`)을 쓰세요.",
                       source=f"<!--{data}-->", good="{# 이 주석은 브라우저로 가지 않습니다 #}", deep="errors")

    def close_script(self):
        if not self.script:
            return
        start, code = self.script[0], "".join(self.script[1])
        self.script = None
        if code.strip():
            page_parts = self.page.parts.setdefault("script-src", {})
            page_parts[code_hash(code)] = True
        for hit in re.finditer(r"""(?:fetch|EventSource|WebSocket|sendBeacon|axios(?:\.\w+)?|\.open)\s*\(\s*(?:["'][A-Z]{3,7}["']\s*,\s*)?["']([^"'\s]{1,300})["']""", code):
            self.add_part("connect-src", hit.group(1))
        for name, pattern in SECRET_IN_CODE:
            hit = pattern.search(code)
            if hit:
                self.issue("높음", f"스크립트에 {name}로 보이는 값이 있음",
                           "페이지에 넣은 값은 모두에게 공개됩니다.",
                           "비밀 값은 서버에만 두고, 이미 공개된 값은 새로 발급하세요.",
                           source=f"{name}: 값은 가림 ({len(hit.group())}글자)",
                           line=start + code[:hit.start()].count("\n"))
        rows = code.split("\n")
        listener = LISTENER.search(code)
        if listener and "origin" not in code:
            row = code[:listener.start()].count("\n")
            self.issue("중간", "다른 창이 보낸 메시지를 확인 없이 받음",
                       "어느 사이트든 이 페이지를 열어 메시지를 보낼 수 있는데, 보낸 곳(`origin`)을 확인하는 코드가 안 보입니다.",
                       "메시지를 쓰기 전에 보낸 곳이 허락한 사이트인지 확인하세요.",
                       source=rows[row], line=start + row, deep="xss",
                       good="addEventListener('message', (e) => {\n  if (e.origin !== 'https://my.site') return;\n  ...\n});")
        stored = STORED_TOKEN.search(code)
        if stored:
            row = code[:stored.start()].count("\n")
            self.issue("낮음", "로그인 토큰을 브라우저 저장소에 보관",
                       "`localStorage`의 값은 페이지의 모든 스크립트가 읽을 수 있어, XSS가 하나만 있어도 토큰이 새어 나갑니다.",
                       "서버가 `HttpOnly` 쿠키로 주면 스크립트가 읽을 수 없습니다.",
                       source=rows[row], line=start + row, deep="xss",
                       good="Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax")
        copy, command = COPY.search(code), PASTED.search(code)
        if copy and (command or self.press):
            row = code[:(command or copy).start()].count("\n")
            self.issue("높음" if self.press else "중간", "방문자의 클립보드에 명령을 넣음",
                       "단추를 누르면 명령이 복사됩니다. " + ("실행 창을 열어 붙여 넣으라는 안내도 함께 있어, 가짜 '로봇이 아닙니다' 화면(ClickFix)과 같습니다." if self.press else
                                                 "설치 안내의 복사 단추일 수도 있으니, 화면에 보이는 명령과 같은지 확인하세요."),
                       "명령을 실행하지 말고 '수상한 명령 살펴보기'에 붙여 넣어 무엇을 하는지 보세요. 진짜 확인 화면은 명령을 붙여 넣으라고 하지 않습니다.",
                       source=rows[row], line=start + row)
        for severity, title, pattern, why, fix, good, deep in CODE_CHECKS:
            for hit in list(pattern.finditer(code))[:5]:
                row = code[:hit.start()].count("\n")
                self.issue(severity, title, why, fix, source=rows[row], line=start + row, good=good, deep=deep)
        self.page.endpoints += [clean(hide(x, self.secrets), 200) for x in ENDPOINT.findall(code)]
        source, sink = DOM_SOURCE.search(code), DOM_SINK.search(code)
        if source and sink:
            row = code[:sink.start()].count("\n")
            self.issue("중간", "주소의 값이 HTML로 들어갈 수 있음(DOM XSS)",
                       f"같은 스크립트가 `{source.group()}`를 읽고 `{sink.group().strip()}`로 HTML을 만듭니다. "
                       "둘이 이어지는지는 코드를 따라가 확인해야 합니다.",
                       "글자를 넣을 때는 `innerHTML` 대신 `textContent`를 쓰세요.",
                       source=rows[row], line=start + row,
                       good="box.textContent = value;", deep="xss")

    def close_form(self):
        form, self.form = self.form, None
        if not form:
            return
        where = {"source": self.form_tag, "line": form.line}
        secret = any(i.kind == "password" for i in form.inputs)
        target = self.resolve(form.action)
        if secret and form.method == "GET":
            self.issue("높음", "비밀번호를 주소에 담아 보내는 폼",
                       "GET 폼의 값은 주소에 붙어 방문 기록과 서버 로그에 남습니다.",
                       "`method=\"post\"`로 바꾸세요.", good=clean(as_post(self.form_tag), 300), **where)
        if secret and target.scheme == "http":
            self.issue("높음", "비밀번호가 암호화 없이 전송되는 폼",
                       "HTTP로 보내면 중간에서 패킷을 보는 사람이 비밀번호를 읽을 수 있습니다.",
                       "사이트 전체를 HTTPS로 바꾸세요.", **where)
        if form.method == "POST" and not any(
                i.kind == "hidden" and TOKEN_NAME.search(i.name) for i in form.inputs):
            self.issue("중간", "CSRF 토큰이 없는 폼",
                       "다른 사이트가 로그인한 사용자 몰래 이 폼을 대신 보낼 수 있습니다. "
                       "헤더로 토큰을 보내거나 SameSite 쿠키로 막고 있다면 괜찮습니다.",
                       "추측할 수 없는 토큰을 숨은 칸에 넣고 서버에서 확인하세요.",
                       good=clean(" ".join(self.form_tag.split()), 300)
                       + '\n  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">', deep="csrf", **where)
        if self.foreign(form.action):
            self.issue("중간", "입력값이 다른 사이트로 전송됨",
                       f"이 폼은 {clean(target.netloc, 80)}(으)로 값을 보냅니다. 결제처럼 의도한 것인지 확인하세요.",
                       "의도하지 않았다면 내 사이트 주소로 바꾸고, CSP의 `form-action`으로 보낼 곳을 제한하세요.", **where)


def as_post(tag):
    """GET 폼의 여는 태그를 POST로 고친다."""
    tag = re.sub(r"""\smethod\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)""", "", " ".join(tag.split()), flags=re.I)
    return re.sub(r"^<form", '<form method="post"', tag, flags=re.I)


def guess(found: Input, with_password=False) -> list[tuple[str, str, str]]:
    """이름과 종류로 어떤 공격을 조심해야 하는지 짐작한다. 많아도 세 가지만 고른다."""
    if found.kind == "file":
        return [("upload", "파일을 받는 칸입니다.", "확장자와 내용을 함께 확인하고, 웹 폴더 밖에 저장합니다.")]
    if found.kind == "password" or PASSWORD_FIELD.search(found.name):
        return [("brute", "비밀번호를 받는 칸입니다.", "실패 횟수를 제한하고 2단계 인증을 붙입니다.")]
    if found.kind == "hidden" and TOKEN_NAME.search(found.name):
        return []  # CSRF 토큰은 막는 장치다
    if found.kind in ("checkbox", "radio", "select") and not any(
            topic in ("mass", "price") and pattern.search(found.name) for topic, pattern, _w, _f in GUESSES):
        return []
    hits = [(topic, why, fix) for topic, pattern, why, fix in GUESSES if pattern.search(found.name)]
    if with_password and found.kind in ("text", "email") and not any(h[0] == "sqli" for h in hits):
        hits.insert(0, ("sqli", "로그인할 때 DB에서 찾는 값입니다.", "SQL에 이어 붙이지 않고 ? 자리로 전달합니다."))
    if not hits and found.kind in ("text", "search", "textarea", "url", "query"):
        hits = [("xss", "글자를 자유롭게 넣을 수 있는 칸입니다.", "출력할 때 HTML 이스케이프를 합니다.")]
    return hits[:3]


def analyze_page(html: str, url: str = "", headers=None, secrets=()) -> Page:
    page = Page(url)
    reader = Reader(page, secrets)
    reader.press = bool(PRESS.search(html[:MAX_HTML]))
    reader.feed(html[:MAX_HTML])
    reader.close()
    reader.close_script()
    reader.close_form()

    seen = {}
    for name, _value in _query(url):
        seen.setdefault(name, Input(clean(name, 60), "query", 0))
    for href, line in reader.anchors:
        parts = reader.resolve(href)
        if parts.scheme not in ("http", "https", ""):
            if parts.scheme == "javascript" and len(href) > 20:
                reader.handlers.append(line)
            continue
        if reader.foreign(href):
            page.outside.append(clean(f"{parts.scheme or 'https'}://{parts.netloc}", 200))
        elif parts.path:
            page.inside.append(clean(parts.path, 200))
            for name, _value in _query(href):
                seen.setdefault(name, Input(clean(name, 60), "query", line))
    page.params = list(seen.values())[:50]
    page.inside, page.outside = (list(dict.fromkeys(x)) for x in (page.inside, page.outside))
    for form in page.forms:
        secret = any(i.kind == "password" for i in form.inputs)
        for found in form.inputs:
            found.guesses = guess(found, secret)
    for found in page.params + page.loose:
        found.guesses = guess(found)

    if any(i.kind == "password" or CARD.search(i.name) for form in page.forms for i in form.inputs):
        for issue in page.issues:
            if issue.title == OUTSIDE_SCRIPT:
                issue.severity, issue.why = "중간", issue.why + " 이 페이지에는 비밀번호나 카드 번호를 넣는 칸이 있어, 바뀐 스크립트가 그 값을 그대로 가져갈 수 있습니다."
    if reader.handlers:
        rows = ", ".join(map(str, sorted(set(reader.handlers))[:10]))
        page.issues.append(Issue(
            "낮음", "HTML 안에 스크립트가 섞여 있음", reader.handlers[0], f"{rows}행의 onclick 같은 속성",
            "이런 코드를 쓰면 CSP에서 `'unsafe-inline'`을 허용해야 해서, XSS를 막는 힘이 약해집니다.",
            "스크립트를 별도 파일로 옮기고 `addEventListener`로 연결하세요.",
            good="button.addEventListener('click', save);", deep="xss"))
    if headers is not None:
        given = {name.lower(): value for name, value in headers}
        page.headers = [(name, clean(given.get(name.lower(), ""), 200), why) for name, why in HEADERS]
        page.issues += [Issue(severity, title, 0, source, why, fix, deep=deep)
                        for severity, title, source, why, fix, deep in header_problems(headers)]
    page.issues.sort(key=lambda i: (SEVERITY_ORDER.index(i.severity), i.line))
    page.issues = page.issues[:100]
    page.endpoints = list(dict.fromkeys(page.endpoints))[:50]
    page.source = marked_source(html, page.issues, secrets)
    return page


def marked_source(html, issues, secrets, around=2, cover=None):
    """문제가 있는 줄과 앞뒤 두 줄. 비밀 값은 가린다(cover로 가리는 법을 바꾼다). 줄 사이를 건너뛰면 번호 0인 줄을 넣는다."""
    rows = html[:MAX_HTML].split("\n")
    marks = {}
    for issue in issues:
        if 0 < issue.line <= len(rows):
            marks.setdefault(issue.line, []).append(issue)
    wanted = sorted({n for line in marks for n in range(line - around, line + around + 1) if 0 < n <= len(rows)})
    shown, last = [], 0
    for n in wanted[:MAX_SOURCE_LINES]:
        if n != last + 1:
            shown.append((0, "", []))
        text = rows[n - 1][:2000].expandtabs(2).rstrip()
        text = cover(text) if cover else LONG_VALUE.sub(r"\1…", hide(hide_keys(text), secrets))
        shown.append((n, clean(text, 200), marks.get(n, [])))
        last = n
    return shown


def as_text(page) -> str:
    lines = [f"페이지 분석: {page.title or '제목 없는 페이지'}", page.url, ""]
    for number, i in enumerate(page.issues, 1):
        lines += [f"{number}. [{i.severity}] {i.title}", f"   위치: {f'{i.line}행' if i.line else '응답 헤더'}",
                  f"   코드: {i.source}", f"   이유: {i.why}", f"   고치는 법: {i.fix}"]
        lines += ["   고친 코드: " + i.good.replace("\n", "\n              ")] if i.good else []
        lines.append("")
    if not page.issues:
        lines += ["HTML에서는 조심할 곳을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    if page.surface:
        lines.append("입력값과 조심할 공격")
        for where, i in page.surface:
            names = ", ".join(TOPICS[topic][0].replace(" 심화", "") for topic, _w, _f in i.guesses)
            lines.append(f"   {where} {i.name or '(이름 없음)'}: {names or '따로 짚을 것 없음'}")
        lines.append("")
    if page.endpoints:
        lines += ["스크립트에 적힌 주소", *(f"   {x}" for x in page.endpoints)]
    return "\n".join(lines) + "\n"


def _query(url):
    try:
        return urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True, max_num_fields=200)
    except ValueError:
        return []


def fetch_page(url):
    """실습 사이트의 페이지를 가져온다. 리다이렉트는 따라가지 않는다."""
    req = urllib.request.Request(url, headers={"User-Agent": SCANNER_USER_AGENT})
    try:
        resp = _opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:  # 3xx·4xx·5xx도 페이지로 다룬다
        resp = exc
    with resp:
        return resp.status, resp.headers.items(), resp.read(MAX_HTML).decode("utf-8", "replace")


def register(app):
    @app.route("/page", methods=["GET", "POST"])
    def page_analyzer():
        url, page, error, note = request.args.get("url", "").strip(), None, None, ""
        if request.method == "POST":
            url = ""
            source = request.form.get("html") or request.form.get("text", "")
            if re.search(r"<[a-zA-Z!]", source):
                page = analyze_page(source, headers=parse_headers(request.form.get("headers", "")) or None)
            elif re.search(r"[;{}()=]", source):
                page = analyze_page(f"<script>{source}</script>")
                note = "HTML 태그가 없어 자바스크립트 코드로 보고 분석했습니다."
            else:
                error = "HTML 소스나 자바스크립트 코드를 붙여 넣어 주세요. 브라우저에서 Ctrl+U를 누르면 볼 수 있습니다."
        elif url:
            error = check_allowed(url)
            if error:
                error = ("주소로는 내 컴퓨터(127.0.0.1)의 실습 사이트만 가져옵니다. "
                         "다른 페이지는 브라우저에서 소스를 복사해 아래에 붙여 넣어 주세요.")
            else:
                try:
                    status, headers, source = fetch_page(url)
                    page = analyze_page(source, url, headers)
                    location = dict(headers).get("Location")
                    if location:
                        note = f"이 주소는 {clean(location, 200)}(으)로 이동시킵니다. 이동하기 전의 응답을 분석했습니다."
                    elif status >= 400:
                        note = f"서버가 {status} 오류로 답했습니다. 그 오류 화면을 분석했습니다."
                except (urllib.error.URLError, ValueError, OSError) as exc:
                    error = f"그 주소에 접속할 수 없습니다: {exc}"
        if page and request.values.get("format") == "txt":
            return Response(as_text(page), content_type="text/plain; charset=utf-8", headers={
                "Content-Disposition": "attachment; filename=page-report.txt"})
        if page and request.values.get("format") == "html":
            items = [{"severity": i.severity, "title": i.title, "why": i.why, "fix": i.fix, "good": i.good,
                      "place": f"{i.line}행" if i.line else "응답 헤더", "source": i.source} for i in page.issues]
            return Response(render_template(
                "report_print.html", heading="페이지 분석 보고서", items=items, notes=[],
                about=" ".join(filter(None, (page.title or "제목 없는 페이지", page.url)))),
                headers={"Content-Disposition": "attachment; filename=page-report.html"})
        csp, csp_notes = suggest_csp(page) if page else ("", [])
        return render_template("page_analyze.html", csp=csp, csp_notes=csp_notes, url=url, page=page, error=error, note=note,
                               topics=TOPICS, scannable=bool(page and page.url))
