"""같은 쿠키를 다르게 읽는 서버들: Cookie 머리글 한 줄을 넣으면 일곱 프로그램이 이름과 값을 무엇으로 읽는지 견준다.

요청을 보내지 않고, 넣은 것은 저장하지 않는다. 로그인 쿠키와 긴 값은 가리고, 같은 값인지만 알 수 있게 가나다로 표시한다.
"""

import json
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.cookieread_rules import PROGRAMS, pick, read
from lab.framing_tool import to_bytes
from lab.param_tool import secret
from lab.pcap_auto import hide
from lab.pcap_base import SESSION_COOKIE, SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_LENGTH, MAX_NAMES = 20_000, 60
LINE = re.compile(r"^[ \t]{0,20}cookie:[ \t]{0,20}([^\r\n]{1,20000})", re.I | re.M)
CURL = re.compile(r"""\s(?:-H\s{0,3}(?:'cookie:([^'\r\n]{1,20000})'|"cookie:([^"\r\n]{1,20000})")|(?:-b|--cookie)\s{0,3}(?:'([^'\r\n]{1,20000})'|"([^"\r\n]{1,20000})"))""", re.I)
MARKS = ("__Host-", "__Secure-")
LETTERS = "가나다라마바사아자차카타파하"


@dataclass
class Row:
    name: str
    version: str
    how: str
    first: str
    cookies: list  # [(이름, 보여 줄 값, 고른 값인지)]


@dataclass
class Looked:
    rows: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    size: int = 0


class Cover:
    """가릴 값마다 글자 하나를 붙여, 가린 뒤에도 같은 값인지 알 수 있게 한다."""

    def __init__(self):
        self.seen = {}

    def value(self, name, value):
        if not isinstance(value, str):
            kept = json.dumps(value, ensure_ascii=False)
            hidden = secret(name) or SESSION_COOKIE.search(name) or hide(kept) != kept or re.search(r"[\w+/=-]{16}", kept)
            return ("배열" if isinstance(value, list) else "객체" if isinstance(value, dict) else "글자가 아닌 값") + ("" if hidden else f" {clean(kept, 120)}")
        if not value:
            return "(빈 값)"
        if secret(name) or SESSION_COOKIE.search(name) or hide(value) != value or hide(f"{name}={value}") != f"{name}={value}" or re.search(r"[\w+/=-]{16}", value):
            no = self.seen.setdefault(value, len(self.seen))
            return f"****{LETTERS[no % len(LETTERS)]}"
        return clean(value, 120)

    def name(self, name):
        safe = clean(name, 60)
        return "****" if hide(safe) != safe else safe or "(이름 없음)"


def header_of(text):
    """요청 전체나 curl 명령이면 Cookie 줄만. 여러 줄이면 이어 붙인다."""
    text = text.strip("\ufeff\r\n \t")
    rows = ["".join(m) for m in CURL.findall(text)] if re.match(r"curl(?:\.exe)?\s", text) else LINE.findall(text)
    if rows:
        return "; ".join(row.strip() for row in rows)
    if "\n" in text or "=" not in text:
        raise ValueError("`Cookie:` 줄이나 `이름=값; 이름=값` 한 줄을 넣어 주세요.")
    return text


def look_cookieread(text):
    if not text.strip():
        raise ValueError("Cookie 머리글을 넣어 주세요.")
    if len(text) > MAX_LENGTH:
        raise ValueError("머리글은 20,000자까지 살펴봅니다.")
    raw = to_bytes(header_of(text)).replace(b"\r", b" ").replace(b"\n", b" ").replace(b"\0", b" ")
    looked, cover, reads = Looked(size=len(raw)), Cover(), {}
    for key, (name, version, _read, first, how) in PROGRAMS.items():
        rows = read(key, raw)
        reads[key] = rows, pick(key, rows)
        seen, shown = set(), []
        for one, value in reversed(rows) if first == "뒤" else rows:
            shown.append((cover.name(one), cover.value(one, value), one not in seen))
            seen.add(one)
        looked.rows.append(Row(name, version, how, first, (shown[::-1] if first == "뒤" else shown)[:MAX_NAMES]))
    find(looked, raw, reads, cover)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def groups(values):
    """{보여 줄 값: [프로그램]} → 줄"""
    out = {}
    for key, value in values:
        out.setdefault(value, []).append(PROGRAMS[key][0])
    return "   ".join(f"{', '.join(names)} → {value}" for value, names in out.items())


def find(looked, raw, reads, cover):
    text = raw.decode("utf-8", "replace")
    written = [part.partition("=")[0].strip(" \t") for part in text.split(";")]
    names = list(dict.fromkeys(name for rows, _picked in reads.values() for name, _v in rows if name))[:MAX_NAMES]
    chosen, fake, merged, quoted, dropped, decoded, shaped = [], [], [], [], [], [], []
    for name in names:
        values = [(key, picked[name]) for key, (_rows, picked) in reads.items() if name in picked]
        plain = [(key, v) for key, v in values if isinstance(v, str)]
        blind = [PROGRAMS[key][0] for key, (_rows, picked) in reads.items() if name not in picked]
        label = cover.name(name)
        if name.startswith(MARKS) and name not in written:
            fake.append(f"{label}   {', '.join(PROGRAMS[k][0] for k, _v in values)}")
            continue
        made = [(key, v) for key, v in values if not isinstance(v, str)]
        if made:
            shaped.append(f"{label}   {groups([(k, cover.value(name, v)) for k, v in made])}")
        if name not in written:
            if any(name == part or part.startswith(name + "[") for part in written):
                pass
            elif any(name == re.sub(r"[ .\[]", "_", part) for part in written):
                merged.append(f"{label}   PHP가 바꾼 이름")
            continue
        times = written.count(name)
        if times > 1 and len({v for _k, v in plain}) > 1 and len({v.strip('"') for _k, v in plain}) > 1:
            chosen.append(f"{label}   {groups([(k, cover.value(name, v)) for k, v in plain])}")
        elif len({v for _k, v in plain}) > 1:
            decoded.append(f"{label}   {groups([(k, cover.value(name, v)) for k, v in plain])}")
        if blind:
            inside = "Flask" in blind and any('"' in v and ";" in m for v, m in [(text, one) for one in re.findall(r'"[^"]{0,2000}"', text)] if re.search(rf";[ \t]*{re.escape(name)}[ \t]*=", m))
            (quoted if inside else dropped).append(f"{label}   못 봄: {', '.join(blind)}")
    if chosen:
        looked.findings.append(Finding(HIGH, "같은 이름이 둘일 때 다른 값을 고름", chosen[:8],
            "같은 이름의 쿠키가 다른 값으로 두 번 왔습니다. Django는 뒤의 것을, 나머지는 앞의 것을 고릅니다. 앞의 서버가 확인한 사람과 뒤의 서버가 일을 해 주는 사람이 달라질 수 있습니다. 브라우저도 이런 줄을 보냅니다. 하위 도메인이나 다른 경로에서 심은 쿠키는 원래 쿠키 옆에 함께 실립니다.",
            "로그인 쿠키의 이름을 `__Host-`로 시작하게 해서 다른 곳에서 심지 못하게 합니다. 같은 이름이 둘이면 요청을 거절합니다. 앞에서 확인한 사람은 쿠키가 아니라 서명한 값으로 뒤에 넘깁니다.",
            'names = [p.split("=")[0].strip() for p in request.headers.get("Cookie", "").split(";")]\nif names.count("__Host-session") > 1:\n    abort(400)'))
    if fake:
        looked.findings.append(Finding(HIGH, "다른 이름이 `__Host-` 쿠키로 읽힘", fake[:8],
            "적힌 이름은 `__Host-`로 시작하지 않아 브라우저가 아무 곳에서나 심게 해 줍니다. 그런데 이 프로그램은 이름 앞의 유니코드 빈칸을 떼어, 보호받는 쿠키와 같은 이름으로 읽습니다.",
            "앞에 놓인 서버에서 쿠키 이름에 ASCII가 아닌 글자가 든 요청을 거절합니다. 같은 이름이 둘이면 물리칩니다.", ""))
    if quoted:
        looked.findings.append(Finding(MIDDLE, "따옴표 안의 글이 어떤 서버에서는 새 쿠키가 됨", quoted[:8],
            "Flask는 따옴표 안의 `;`를 값의 일부로 보지만, 나머지는 `;`마다 자릅니다. Flask가 앞에서 쿠키를 확인하고 받은 줄을 그대로 넘기면, 앞에서 못 본 쿠키가 뒤에서 생깁니다.",
            "받은 `Cookie` 줄을 그대로 넘기지 않습니다. 읽어 낸 이름과 값에서 필요한 것만 골라 새로 적습니다.", ""))
    if shaped:
        looked.findings.append(Finding(MIDDLE, "글자를 기다리는 자리에 배열이나 객체가 들어옴", shaped[:8],
            "PHP는 이름의 `[ ]`로 배열을 만들고, Express의 cookie-parser는 `j:`로 시작하는 값을 JSON으로 풉니다. 글자라고 여기고 쓰는 비교와 찾기가 다르게 움직입니다.",
            "쓰기 전에 글자인지 확인합니다.", "if (typeof req.cookies.theme !== 'string') return res.sendStatus(400);"))
    if merged:
        looked.findings.append(Finding(LOW, "PHP에서는 이름이 바뀜", merged[:8], "PHP는 이름의 점, 빈칸, 닫지 않은 `[`를 `_`로 바꿉니다. 앞의 방화벽이 원래 이름만 막고 있으면 지나갑니다. `__Host-`가 되는 이름은 PHP 8.1.11부터 버립니다.",
            "앞에서 막을 때는 바뀐 뒤의 이름도 봅니다.", ""))
    if dropped:
        looked.findings.append(Finding(LOW, "어떤 프로그램은 버리는 쿠키", dropped[:8], "`=`가 없거나, 이름과 값에 허용하지 않는 글자가 있으면 그 쿠키만 말없이 버리는 프로그램이 있습니다. 버린 것은 오류로 남지 않습니다.",
            "쿠키 값에는 영문, 숫자와 `-_.` 정도만 씁니다. 다른 글자는 적을 때 바꾸고 읽을 때 풉니다.", ""))
    if decoded:
        looked.findings.append(Finding(LOW, "값을 다르게 풀어 읽음", decoded[:8], "Express, PHP, Rack은 `%`를 풀고, Rack은 `+`도 빈칸으로 바꿉니다. Flask와 Django는 따옴표 안의 `\\073` 같은 적기를 풉니다. Go는 따옴표만 떼고, Tomcat은 따옴표까지 값으로 둡니다. 두 프로그램이 쿠키를 나눠 쓰면 서명이 맞지 않거나, 앞에서 막은 글자가 뒤에서 되살아납니다.",
            "함께 쓰는 쿠키는 base64url처럼 어느 쪽도 바꾸지 않는 글자로만 적습니다.", ""))


def is_cookieread(text):
    """쿠키 줄 하나이고, 서버마다 크게 갈리는 것만."""
    if len(text) > MAX_LENGTH or "\n" in text.strip() or not re.match(r"\s{0,20}cookie:", text, re.I):
        return False
    return any(f.severity != LOW for f in look_cookieread(text).findings)


SAMPLE = r'Cookie: cart=12; cart=77; \xe2\x80\x80__Host-id=guest; nick="spring; role=staff; a="; theme=j:{"dark":true}; list[]=3; city=%EC%84%9C%EC%9A%B8'


def register(app):
    @app.route("/tools/cookieread", methods=["GET", "POST"])
    def cookieread_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_cookieread(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("cookieread_tool.html", looked=looked, error=error, text=text)
