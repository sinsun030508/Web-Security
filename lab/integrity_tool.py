"""스크립트 지문 만들기: 파일의 integrity 값을 만들고, 적어 둔 값이 맞는지 브라우저와 같은 방법으로 확인한다.

파일은 저장하지 않고, 주소에 접속해 받아 오지도 않는다. 규칙은 W3C의 Subresource Integrity를 따른다.
"""

import base64
import hashlib
import html
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.pcap_base import clean

MAX_FILE = 5_000_000
WAYS = ("sha256", "sha384", "sha512")  # 약한 것부터. 브라우저는 여럿이 적혀 있으면 가장 센 것만 본다
TAG = re.compile(r"<(script|link)\b([^<>]{0,3000})>", re.I)
PART = re.compile(r"([\w-]{1,40})\s{0,5}=\s{0,5}(?:\"([^\"]{0,2000})\"|'([^']{0,2000})'|([^\s\"'>]{1,2000}))")
VALUE = re.compile(r"(sha256|sha384|sha512)-([A-Za-z0-9+/_-]{10,100}={0,2})(?:\?\S{0,100})?")
MOVING = re.compile(r"@(?:latest|next|\d+(?:\.\d+)?)(?=/|$)|/latest/|/(?:widget|sdk|tag|loader|gtag|analytics)[\w.-]{0,40}\.js(?:$|\?)", re.I)
SAMPLE = ('document.querySelector("#year").textContent = new Date().getFullYear();\n',
          '<script src="https://cdn.example/year@1.4.2/year.js"\n  integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"></script>')


@dataclass
class Sealed:
    size: int
    prints: list  # [(방법, 지문)]
    tag: str
    verdict: str = ""  # 적어 둔 지문과 견준 결과
    good: bool = False
    notes: list = field(default_factory=list)


def fingerprint(data, way="sha384"):
    return f"{way}-" + base64.b64encode(hashlib.new(way, data).digest()).decode()


def check(data, written):
    """-> (브라우저가 하는 일, 실행하는지, 정말 확인했는지)"""
    values = VALUE.findall(written)
    if not values:
        return "알아볼 수 있는 지문이 없어, 브라우저는 확인하지 않고 그대로 실행합니다.", True, False
    best = max(values, key=lambda v: WAYS.index(v[0]))[0]
    right = fingerprint(data, best).partition("-")[2].rstrip("=")
    if any(v[0] == best and v[1].replace("-", "+").replace("_", "/").rstrip("=") == right for v in values):
        return f"{best} 지문이 맞습니다. 브라우저가 실행합니다.", True, True
    return f"{best} 지문이 다릅니다. 브라우저가 실행하지 않습니다. 파일이 바뀌었거나 다른 판의 지문을 적은 것입니다.", False, True


def seal(data: bytes, given: str = "") -> Sealed:
    prints = [(way, fingerprint(data, way)) for way in WAYS]
    given = given.strip()[:5000]
    tag = TAG.search(given)
    kind = tag[1].lower() if tag else "link" if re.search(r"\.css(?:\?|$)", given) else "script"
    parts = {m[1].lower(): html.unescape(next((v for v in m.groups()[1:] if v is not None), "")) for m in PART.finditer(tag[2])} if tag else {}
    where = parts.get("src" if kind == "script" else "href", "") if tag else given if re.fullmatch(r"(?:https?:)?//\S{3,2000}|/\S{1,2000}", given) else ""
    where = clean(where, 500)
    foreign = bool(re.match(r"(?:https?:)?//", where)) or not where
    shown = html.escape(where or "https://cdn.example/파일.js", quote=True)
    extra = "".join(f" {name}" for name in ("async", "defer") if tag and re.search(rf"\s{name}\b", tag[2], re.I)) + (f' type="{html.escape(clean(parts["type"], 60))}"' if parts.get("type") else "")
    seal_ = f'integrity="{prints[1][1]}"' + (' crossorigin="anonymous"' if foreign else "")
    out = Sealed(len(data), prints, f'<script src="{shown}"{extra}\n  {seal_}></script>' if kind == "script" else f'<link rel="stylesheet" href="{shown}"\n  {seal_}>')
    if tag and "integrity" in parts:
        out.verdict, runs, sure = check(data, parts["integrity"])
        out.good = runs and sure
    elif VALUE.search(given) and not tag:
        out.verdict, runs, sure = check(data, given)
        out.good = runs and sure
    elif tag:
        out.verdict = "이 태그에는 `integrity`가 없어, 파일이 바뀌어도 브라우저가 그대로 실행합니다."
    if tag and foreign and "integrity" in parts and "crossorigin" not in parts:
        out.notes.append("다른 사이트의 파일에 `crossorigin`이 없으면 브라우저가 내용을 확인할 수 없어, 지문이 맞아도 실행하지 않습니다.")
    if where and MOVING.search(where):
        out.notes.append("주소에 판 번호가 끝까지 적혀 있지 않은 것으로 보입니다. 만든 곳에서 파일을 고치면 지문이 달라져 멈춥니다. `1.4.2`처럼 바뀌지 않는 주소를 쓰거나, 파일을 내 서버에 두세요.")
    if where.startswith("http://"):
        out.notes.append("`http://`로 받으면 중간에서 파일을 바꿀 수 있고, HTTPS 페이지에서는 아예 막힙니다. `https://`로 적으세요.")
    return out


def register(app):
    @app.route("/tools/integrity", methods=["GET", "POST"])
    def integrity_tool():
        made = error = None
        text, given = request.form.get("text", ""), request.form.get("tag", "")
        pasted = False
        if request.method == "POST":
            sent = request.files.get("file")
            if request.form.get("sample"):
                text, given = SAMPLE
                data = text.encode()
            elif sent and sent.filename:
                data, text = sent.read(MAX_FILE + 1), ""
            else:
                data, pasted = text.replace("\r\n", "\n").encode(), True
            if not data:
                error = "파일을 고르거나 내용을 붙여 넣어 주세요."
            elif len(data) > MAX_FILE:
                error = f"파일이 너무 큽니다({MAX_FILE // 1_000_000}MB까지)."
            else:
                made = seal(data, given)
        return render_template("integrity_tool.html", made=made, error=error, text=text if request.form.get("sample") else "", given=given if request.form.get("sample") else "", pasted=pasted)
