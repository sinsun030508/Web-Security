"""받은 파일을 여는 방법: 올린 파일 같은 응답을 브라우저가 무엇으로 여는지, 스크립트가 도는지 보여 준다.

사이트에 접속하지 않는다. 붙여 넣은 응답과 올린 파일의 앞부분만 메모리에서 보고, 저장하지 않는다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.mime_rules import HTML, SCRIPT_IN, XML, called, fixed, guess, halted, kind_of, magic, opened, pictured, saved
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT = 1_000_000
STATUS = re.compile(r"(?:< )?HTTP/[\d.]{1,3}[ \t]+(\d{3})\b.*")
START = re.compile(r"(?:> )?(?:GET|POST|HEAD)[ \t]+(?:https?://[^/\s]{1,250})?(/[^\s?]{0,1000})\S{0,3000}(?:[ \t]+HTTP/[\d.]{1,3})?[ \t]*")
HEADER = re.compile(r"(?:< )?([A-Za-z0-9-]{1,100}):[ \t]*(.{0,9000})")
UPLOADED = re.compile(r"/(?:uploads?|files?|attachments?|media|avatars?|images?|photos?|user-?content|storage|download|documents?)(?:/|\Z)", re.I)
CODE = re.compile(rb"\b(?:function\b|=>|window\.|document\.|alert\(|fetch\(|eval\(|(?:var|let|const)\s{1,5}\w)")


@dataclass
class Way:
    name: str
    state: str
    danger: bool
    why: str


@dataclass
class Looked:
    path: str
    ways: list
    steps: list
    findings: list
    notes: list = field(default_factory=list)


def is_mime(text):
    """올린 파일을 준 응답인지: 올린 것을 두는 주소로 물은 요청과, 내용까지 든 응답 하나."""
    rows = text[:20_000].split("\n")
    asked = next((m[1] for row in rows[:3] if (m := START.fullmatch(row.strip()))), "")
    if not UPLOADED.search(asked) or sum(bool(STATUS.fullmatch(r.strip())) for r in rows) != 1:
        return False
    _path, headers, body = split(text[:20_000])
    return bool(body.strip()) and any(n in ("content-type", "x-content-type-options", "content-disposition") for n, _v in headers)


def split(text):
    """(물은 주소, 응답 헤더들, 내용). 요청은 있어도 되고 없어도 된다."""
    text = text.replace("\r\n", "\n").lstrip("\n")
    path, headers, at, begun = "", [], 0, False
    while at < len(text):
        end = text.find("\n", at)
        end = len(text) if end < 0 else end
        row, at = text[at:min(end, at + 12_000)].strip(), end + 1
        if not begun and (m := START.fullmatch(row)):
            path = m[1]
            while at < len(text):  # 요청의 헤더는 건너뛴다
                end = text.find("\n", at)
                end = len(text) if end < 0 else end
                row = text[at:min(end, at + 12_000)].strip()
                if STATUS.fullmatch(row):
                    break
                at = end + 1
            continue
        if STATUS.fullmatch(row):
            begun = True
        elif m := HEADER.fullmatch(row):
            begun = True
            headers.append((m[1].lower(), m[2].strip()))
        elif row in ("", "<"):
            if begun:
                break
        else:
            at = at - len(text[max(0, at - 1 - 12_000):at - 1].rpartition("\n")[2]) - 1  # 헤더가 아니면 여기부터 내용
            break
    return path, headers, text[max(at, 0):]


def look_mime(text, data=None):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 헤더와 내용의 앞부분만 넣어 주세요.")
    path, headers, body = split(text)
    if not headers and data is None and not re.search(r"^HTTP/", text.lstrip()[:20]):
        raise ValueError("응답 헤더를 찾지 못했습니다. `Content-Type: image/png`처럼 헤더를 적고, 빈 줄 다음에 내용의 앞부분을 넣어 주세요.")
    body = data if data is not None else body.encode("utf-8", "replace")
    one = {n: v for n, v in reversed(headers)}
    given = ", ".join(v for n, v in headers if n == "content-type") if "content-type" in one else None
    sniff, place, policies = one.get("x-content-type-options"), one.get("content-disposition"), [v for n, v in headers if n == "content-security-policy"]
    page, stop = opened(given, sniff, place, body), halted(policies)
    inside = bool(SCRIPT_IN.search(body[:300_000]))
    script, why = called(given, sniff)
    module, module_why = called(given, sniff, True)
    drawn, drawn_why = pictured(given, body)
    code = bool(CODE.search(body[:300_000])) and guess(body) not in ("text/html", "text/xml")
    if page.how == XML and not re.search(rb"w3\.org/(?:1999/xhtml|2000/svg)", body[:300_000]):  # 이름공간이 없으면 그냥 태그다
        inside = False
    runs = page.active and inside and not stop
    ways = [
        Way("주소를 바로 열거나 창으로 품음", page.how, runs, stop if page.active and stop else "내용에 스크립트가 있어 이 사이트의 권한으로 돕니다." if runs else "스크립트가 돌 수 있는 문서지만, 넣은 앞부분에는 스크립트가 없습니다." if page.active else "스크립트가 돌지 않습니다."),
        Way("`<script src>`로 부름", "돌려 봄" if script else "막음", script and code, why),
        Way("`<script type=\"module\">`로 부름", "돌려 봄" if module else "막음", module and code, module_why),
        Way("`<img>`로 부름", "그림" if drawn else "깨진 그림", False, drawn_why),
    ]
    found = findings(page, runs, inside, code, script, given, sniff, place, body, path, stop)
    looked = Looked(clean(path, 160), ways, page.steps, sorted(found, key=lambda f: SEVERITY_ORDER.index(f.severity)))
    if not body.strip():
        looked.notes.append("내용이 없어 종류만으로 보았습니다. 내용의 앞부분까지 넣으면 짐작하는 것까지 보여 줍니다.")
    return looked


def findings(page, runs, inside, code, script, given, sniff, place, body, path, stop):
    out, kind = [], kind_of(given)
    line = f"Content-Type: {clean(given, 100) if given else '없음'}   X-Content-Type-Options: {clean(sniff, 60) if sniff else '없음'}"
    good = "Content-Type: application/octet-stream\nX-Content-Type-Options: nosniff\nContent-Disposition: attachment\nContent-Security-Policy: sandbox"

    def tell(severity, title, why, fix, better="", proof=line):
        out.append(Finding(severity, title, [proof], why, fix, better))

    uploaded = bool(UPLOADED.search(path))
    if runs and page.guessed:
        tell(HIGH, "종류를 적지 않은 파일이 문서로 열려 스크립트가 돎", f"서버가 무엇인지 말하지 않아 브라우저가 내용을 보고 `{page.kind}`로 열었습니다. 확장자나 이름은 보지 않습니다. 올린 사람의 스크립트가 이 사이트의 이름으로 돌아, 보는 사람의 로그인으로 무엇이든 할 수 있습니다.", "종류를 꼭 적고 `nosniff`를 붙입니다. 모르는 파일은 내려받게 합니다.", good)
    elif runs and page.how == HTML and uploaded:
        tell(HIGH, "올린 파일을 HTML로 줌", "올린 것을 두는 주소에서 HTML이 그대로 열립니다. 올린 사람의 스크립트가 이 사이트의 이름으로 돕니다.", "올린 파일은 받을 수 있는 종류만 정해 두고 나머지는 내려받게 합니다. 로그인하는 곳과 다른 도메인에서 주면 스크립트가 돌아도 닿을 것이 없습니다.", good)
    elif runs and page.how != HTML:
        tell(MIDDLE, "SVG나 XML 안의 스크립트가 돎", f"`{page.kind}`는 그림이나 자료처럼 보이지만 주소로 바로 열면 문서입니다. `<img>`로 부를 때는 돌지 않으므로 화면만 보아서는 모릅니다.", "올린 SVG는 PNG로 바꾸거나 내려받게 합니다. 화면에 열어야 하면 `sandbox` CSP를 붙입니다.", "Content-Type: image/svg+xml\nX-Content-Type-Options: nosniff\nContent-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'")
    if script and code and "javascript" not in kind and "ecmascript" not in kind:
        tell(MIDDLE, "글이나 자료를 스크립트로 불러 쓸 수 있음", f"내용이 코드처럼 생겼고, `{kind or '종류 없음'}`이어도 `<script src>`로 부르면 돕니다. 사이트의 CSP가 `script-src 'self'`여도 같은 사이트에 올린 파일이라 통과합니다.", "`nosniff`를 붙이면 자바스크립트라고 적힌 것만 돕니다.", "X-Content-Type-Options: nosniff")
    if sniff is not None and not fixed(sniff):
        tell(LOW, "듣지 않는 `nosniff`", "브라우저는 쉼표로 나눈 첫 값이 정확히 `nosniff`일 때만 따릅니다. 따옴표나 `;`이 붙어도 없는 것과 같습니다.", "값을 `nosniff`로만 적습니다.", "X-Content-Type-Options: nosniff")
    if place is not None and not saved(place) and re.search(r"attachment|\A\s*filename", place, re.I):
        tell(MIDDLE if page.active else LOW, "내려받게 하지 못하는 `Content-Disposition`", "첫 낱말이 `attachment`여야 내려받습니다. `filename=`만 적거나 따옴표로 두르거나 `inline` 뒤에 적으면 화면에 엽니다.", "`attachment`를 맨 앞에 적습니다.", 'Content-Disposition: attachment; filename="file.bin"', f"Content-Disposition: {clean(place, 160)}")
    real = guess(body) if body.strip() else ""
    if kind.startswith("image/") and kind != "image/svg+xml" and real in ("text/html", "text/xml"):
        tell(LOW, "그림이라고 적었지만 내용은 문서", "지금은 깨진 그림으로만 보입니다. 파일을 옮기거나 CDN을 붙여 `Content-Type`이 빠지는 날에는 문서로 열립니다. 올릴 때 이름만 보고 내용은 보지 않았다는 뜻이기도 합니다.", "올릴 때 그림을 실제로 읽어 다시 저장합니다. 섞인 글이 함께 사라집니다.")
    if magic(body).startswith("image/") and inside:
        tell(LOW, "그림의 표시로 시작하는데 스크립트가 섞임", "그림이면서 HTML이나 스크립트로도 읽히게 만든 파일일 수 있습니다. 사진 정보에 우연히 같은 글자가 든 것일 수도 있어 응답만으로는 알 수 없습니다.", "그림을 읽어 다시 저장하면 섞인 글이 사라집니다.")
    if given is None or not kind:
        tell(LOW, "종류를 알 수 없는 응답", "브라우저마다, 내용마다 다르게 열립니다.", "`Content-Type`을 `종류/세부` 모양으로 적습니다. 모르면 `application/octet-stream`입니다.", "Content-Type: application/octet-stream")
    return out


SAMPLE = """\
GET /uploads/8841 HTTP/1.1
Host: www.shop.example

HTTP/1.1 200 OK
X-Content-Type-Options: "nosniff"
Content-Disposition: filename="review.png"

<!-- 리뷰 사진 -->
<script>fetch('/api/me')</script>
"""


def register(app):
    @app.route("/tools/mime", methods=["GET", "POST"])
    def mime_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            sent = request.files.get("file")
            data = sent.read(MAX_TEXT) if sent and sent.filename and not text else None
            typed = text or request.form.get("text", "")
            if data is not None and not typed.strip() and re.match(rb"(?:HTTP/|GET |HEAD )", data):  # 응답을 통째로 저장한 파일
                typed, data = data.decode("utf-8", "replace"), None
            try:
                looked = look_mime(typed, data)
            except ValueError as exc:
                error = str(exc)
        return render_template("mime_tool.html", looked=looked, error=error, text=text)
