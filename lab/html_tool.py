"""같은 HTML을 다르게 읽는 거르개와 브라우저: 조각 하나를 태그 지우기 일곱 가지에 넣고, 남은 글을 브라우저가 무엇으로 읽는지 보여 준다.

글자로만 보여 주고 실행하지 않는다. 넣은 것은 저장하지 않는다.
"""

import re
import sys
from dataclasses import dataclass, field

from flask import render_template, request

from lab.html_rules import WAYS, browse
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_LENGTH = 20_000
ADDRESS = {"href", "xlink:href", "src", "action", "formaction", "data", "to", "values", "from"}
AFTER = "</div>"  # 남은 글 뒤에는 늘 페이지가 이어진다. 닫지 않은 태그가 여기서 닫힌다
PIECE = re.compile(r"\s{0,20}<[A-Za-z/!]")
WHOLE = re.compile(r"<(?:!doctype|html|head|body|form|meta|link)\b", re.I)


@dataclass
class Row:
    name: str
    how: str
    left: str  # 남은 글
    tags: str  # 브라우저가 보는 태그
    runs: list  # 실행되는 것


@dataclass
class Looked:
    rows: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    python: str = ""


def show(text, size=300):
    safe = clean(text, size)
    return "****" if hide(safe) != safe else safe


def runs(page):
    """브라우저가 실행할 수 있는 곳. ["<img onerror>", …]"""
    out = []
    for tag in page.tags:
        name = clean(tag.name, 40)
        if tag.name == "script":
            out.append("<script>")
        out += [f"<{name} {clean(key, 40)}>" for key, value in tag.attrs.items() if re.fullmatch(r"on[a-z]{2,40}", key) and value.strip()]
        for key, value in tag.attrs.items():
            if key in ADDRESS and re.match(r"(?i)javascript:", re.sub(r"[\t\n\r]", "", value).lstrip("".join(map(chr, range(33))))):
                out.append(f"<{name} {key}=javascript:>")
        if tag.name == "iframe" and tag.attrs.get("srcdoc"):
            out += [f"<iframe srcdoc> 속의 {one}" for one in runs(browse(tag.attrs["srcdoc"][:MAX_LENGTH])) if "srcdoc" not in one]
    return list(dict.fromkeys(out))


def look_html(text):
    if not text.strip():
        raise ValueError("HTML 조각을 넣어 주세요.")
    if len(text) > MAX_LENGTH:
        raise ValueError("HTML 조각은 20,000자까지 살펴봅니다.")
    looked = Looked(python=".".join(map(str, sys.version_info[:3])))
    for name, how, way in [("지우지 않음", "", lambda t: t), *WAYS]:
        left = way(text)
        page = browse(left + AFTER)
        names = list(dict.fromkeys(f"<{clean(tag.name, 40)}>" for tag in page.tags))
        looked.rows.append(Row(name, how, left, " ".join(names[:20]) + (" …" if len(names) > 20 else ""), runs(page)[:10]))
    find(looked, text)
    for row in looked.rows:
        row.left = show(row.left)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def find(looked, text):
    first, *rows = looked.rows
    left = [row for row in rows if row.runs]
    if first.runs and left:
        looked.findings.append(Finding(HIGH, "지운 뒤에도 브라우저가 실행하는 것이 남음", [f"{row.name}\n   {', '.join(row.runs)}" for row in left],
            "지우는 쪽은 자기 규칙으로 태그를 찾고, 브라우저는 표준에 적힌 순서로 읽습니다. 두 쪽이 태그의 시작과 끝을 다르게 보면 지운 글에 태그가 남습니다. 앞뒤 조각이 붙어 새 태그가 생기기도 합니다.",
            "태그가 필요 없는 값은 지우지 말고 이스케이프해서 그대로 보여 줍니다. 태그를 허용해야 하면 브라우저처럼 읽어 허용 목록으로 새로 적는 라이브러리(DOMPurify, nh3, jsoup의 Cleaner, HTML Purifier)를 씁니다.", ""))
    if not first.runs and left:
        looked.findings.append(Finding(HIGH, "글자로 적은 태그가 되살아남", [f"{row.name}\n   {', '.join(row.runs)}" for row in left],
            "처음 글은 브라우저에 그대로 보여 주어도 실행되는 것이 없습니다. 거르는 쪽이 `&lt;`를 `<`로 풀거나 사이의 글을 지워 앞뒤를 붙이면서 태그가 생겼습니다.",
            "글자만 꺼낸 값은 다시 글자로만 넣습니다(`textContent`, 템플릿의 자동 이스케이프). HTML로 다시 넣어야 하면 풀기를 모두 끝낸 다음 마지막에 이스케이프합니다.", ""))
    inside = [(row, found) for row in rows if not row.runs and (found := runs(browse(f'<input value="{row.left}">')))]
    if inside:
        looked.findings.append(Finding(MIDDLE, "속성 값 안에 넣으면 빠져나옴", [f"{row.name}\n   {', '.join(found)}" for row, found in inside],
            "태그를 지워도 따옴표는 남습니다. 남은 글을 `value=\"…\"`나 `title=\"…\"` 안에 넣으면 따옴표에서 값이 끝나고, 뒤의 글이 새 속성이 됩니다.",
            "속성 안에 넣을 때는 따옴표까지 이스케이프합니다. PHP는 `htmlspecialchars($글)`, 파이썬은 `html.escape(글)`이 따옴표도 바꿉니다.", ""))
    if not first.tags and (plain := browse(text).text.strip()):
        eaten = [row for row in rows if len(row.left.strip()) < len(plain) and not row.left.count("&")]
        if eaten:
            looked.findings.append(Finding(LOW, "태그가 아닌 글까지 지움", [f"{row.name}\n   {show(row.left, 80) or '남은 글 없음'}" for row in eaten],
                "브라우저는 이 글에서 태그를 하나도 보지 않는데, 지우는 쪽은 `<` 다음을 모두 태그로 보고 지웠습니다. 부등호나 화살표를 쓴 글이 말없이 잘립니다.", "저장할 때는 받은 그대로 두고, 보여 줄 때 이스케이프합니다.", ""))


def is_piece(text):
    """페이지 전체가 아니라, 실행되는 것이 든 짧은 조각."""
    return len(text) <= 1500 and text.count("\n") < 8 and bool(PIECE.match(text)) and not WHOLE.search(text) and bool(runs(page := browse(text + AFTER)) or runs(browse(page.text)))


SAMPLE = """<p title="a>b">좋은 글이네요</p><img src=x onerror="alert(1)" <scr<script></script>ipt>alert(2)</script>&lt;svg onload=alert(3)&gt;"""


def register(app):
    @app.route("/tools/html", methods=["GET", "POST"])
    def html_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_html(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("html_tool.html", looked=looked, error=error, text=text)
