"""PDF 살펴보기: 저절로 하는 일, 링크의 진짜 주소, 붙인 파일, 가렸지만 남은 글, 지웠지만 남은 글을 보여 준다.

PDF를 그리거나 스크립트를 실행하거나 적힌 주소에 접속하지 않는다. 암호를 맞혀 보지 않는다. 넣은 파일은 저장하지 않는다.
"""

import base64
import binascii
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import unquote

from flask import render_template, request

from lab.host_name import inner_address, read_host
from lab.lnk_tool import KINDS, REMOTE, is_inside
from lab.macro_tool import cover
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.pdf_page import MAX_STEPS, Page, Patch, lines_of, text_in
from lab.pdf_read import Pdf, Ref, Stream, words
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_FILE, MAX_PAGES, MAX_VISITS, ALL_GLYPHS = 60_000_000, 200, 400_000, 100_000
RUNS = re.compile(r"(?i)\.(?:exe|scr|com|cpl|dll|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|url|jar|iso|img|vhdx?|settingcontent-ms|library-ms|reg)$")
MACRO = re.compile(r"(?i)\.(?:docm|dotm|xlsm|xltm|xlam|pptm|ppam|doc|xls|ppt|rtf|one)$")
HOST_IN = re.compile(r"(?i)(?<![\w@.-])(?:https?://)?(?:www\.)?((?:[a-z0-9-]{1,63}\.){1,6}(?:com|net|org|kr|io|gov|edu|co|me|info|biz|app|dev|shop|jp|cn|uk|de|fr))(?![\w.-]*@)(?![a-z0-9-])")
SCRIPT_SIGNS = (
    (HIGH, "파일을 꺼내어 실행하려 함", re.compile(r"(?i)exportDataObject[^;]{0,200}nLaunch\s{0,5}:\s{0,5}[12]"), "붙인 파일을 저장하고 바로 열라는 명령입니다. PDF 안에 프로그램을 숨겨 보내는 방법입니다."),
    (HIGH, "약점을 노린 옛 기능을 부름", re.compile(r"(?i)\b(?:Collab\s{0,3}\.\s{0,3}(?:collectEmailInfo|getIcon)|util\s{0,3}\.\s{0,3}printf\s{0,3}\(\s{0,3}[\"']%\d{4,}|media\s{0,3}\.\s{0,3}newPlayer\s{0,3}\(\s{0,3}null|spell\s{0,3}\.\s{0,3}customDictionaryOpen)"), "아크로뱃의 옛 약점을 건드릴 때 쓰던 이름입니다. 정상 문서에서는 거의 볼 수 없습니다."),
    (HIGH, "숨긴 코드를 풀어 실행함", re.compile(r"(?i)\beval\s{0,3}\([^;]{0,300}(?:unescape|fromCharCode|\.replace|atob|\.info\b|getAnnots)|unescape\s{0,3}\(\s{0,3}[\"'](?:%u[0-9a-f]{4}){8}"), "글자를 바꿔 적었다가 실행할 때 되돌립니다. 무엇을 하는지 감추려는 모양입니다."),
    (MIDDLE, "웹 주소를 엶", re.compile(r"(?i)\b(?:app\s{0,3}\.\s{0,3}launchURL|getURL)\s{0,3}\("), "스크립트가 브라우저를 켭니다. 어느 주소인지 아래의 글에서 확인하세요."),
    (MIDDLE, "입력을 바깥으로 보냄", re.compile(r"(?i)\b(?:submitForm|mailDoc|mailForm|Net\s{0,3}\.\s{0,3}HTTP|SOAP\s{0,3}\.\s{0,3}(?:connect|request))\b"), "입력 칸에 적은 것이나 문서를 다른 서버로 보냅니다."),
)
WHEN = {"WC": "문서를 닫을 때", "WS": "저장하기 전에", "DS": "저장한 뒤에", "WP": "인쇄하기 전에", "DP": "인쇄한 뒤에", "O": "쪽이 보이는 순간", "C": "쪽을 떠날 때", "E": "마우스가 들어올 때", "X": "마우스가 나갈 때", "D": "누르는 순간", "U": "눌렀다 뗄 때", "Fo": "칸을 고를 때", "Bl": "칸을 떠날 때",
        "PO": "쪽이 열리는 순간", "PC": "쪽이 닫힐 때", "PV": "쪽이 보이는 순간", "PI": "쪽이 안 보일 때", "K": "칸에 적을 때", "F": "칸의 값을 다듬을 때", "V": "칸의 값이 바뀔 때"}
OPENING = {"문서를 여는 순간", "쪽이 보이는 순간", "쪽이 열리는 순간"}
FIX_OPEN = "모르는 사람이 보낸 것이면 열지 않습니다. 꼭 봐야 하면 브라우저의 PDF 보기로 엽니다. 아크로뱃은 '편집 → 기본 설정 → JavaScript'에서 스크립트를 끌 수 있습니다."
FIX_COVER = "네모를 덮어 그리지 말고, 아크로뱃의 '교정(Redact)'처럼 글자를 정말로 지우는 기능을 쓴 뒤 새 파일로 저장합니다. 보내기 전에 전체를 복사해 메모장에 붙여 보면 남았는지 바로 압니다. 이미 보냈다면 새어 나간 것으로 봅니다."
REDACT_CODE = '''import pymupdf  # PyMuPDF

doc = pymupdf.open("원본.pdf")
for page in doc:
    for box in page.search_for("900101-1234567"):
        page.add_redact_annot(box, fill=(0, 0, 0))
    page.apply_redactions()  # 표시만 하지 않고 글자를 지운다
doc.set_metadata({})
doc.save("보낼 것.pdf", garbage=4, deflate=True)  # 옛 판을 남기지 않고 새로 적는다'''


@dataclass
class Looked:
    parts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    actions: list = field(default_factory=list)  # (언제, 무엇, 내용)
    scripts: list = field(default_factory=list)  # (언제, 글)
    links: list = field(default_factory=list)  # (쪽, 보이는 글, 주소)
    files: list = field(default_factory=list)  # (이름, 크기, 종류)
    notes: list = field(default_factory=list)

    def add(self, severity, title, proof, why, fix, good=""):
        self.findings.append(Finding(severity, title, proof, why, fix, good))


def safe(text, limit=300):
    """비밀 값을 가린 한 줄."""
    return clean(cover(re.sub(r"\s+", " ", text)), limit)


def veil(text, limit=60):
    """남은 글은 낱말의 첫 글자만 보여 준다."""
    out = re.sub(r"\w+", lambda m: m[0][0] + "●" * (min(len(m[0]), 12) - 1), re.sub(r"[ \t\r\n]+", " ", text))
    return clean(out, limit)


def host_of(word):
    try:
        return read_host(word)
    except ValueError:
        return ""


def file_name(pdf, spec):
    """파일을 가리키는 값에서 이름이나 주소."""
    spec = pdf.get(spec)
    if isinstance(spec, dict):
        for key in ("UF", "F", "Unix", "DOS", "Mac"):
            if isinstance(value := pdf.get(spec.get(key)), (bytes, dict)):
                return file_name(pdf, value)
        return ""
    return words(spec)


def script_text(pdf, value):
    value = pdf.get(value)
    return words(pdf.decode(value)) if isinstance(value, Stream) else words(value)


class Walk:
    """개체를 따라가며 동작을 모은다. 저절로 시작되는 길부터 간다."""

    def __init__(self, pdf, looked):
        self.pdf, self.looked, self.seen, self.left = pdf, looked, set(), MAX_VISITS
        self.done = set()  # 번호 없이 바로 적힌 동작
        root = pdf.get(pdf.trailer.get("Root"))
        root = root if isinstance(root, dict) else {}
        names = pdf.get(root.get("Names"))
        self.go(root.get("OpenAction"), "문서를 여는 순간")
        if isinstance(names, dict):
            self.go(names.get("JavaScript"), "문서를 여는 순간")
        self.extra(root.get("AA"))
        for page in pdf.pages(MAX_PAGES * 10):
            self.extra(page.get("AA"))
        self.go(pdf.trailer.get("Root"), "누르면")
        for number in list(pdf.spots):  # 어디서도 부르지 않는 것
            if self.left <= 0:
                break
            if number not in self.seen:
                self.go(Ref((number, 0)), "부르는 곳을 찾지 못함")

    def extra(self, value):
        value = self.pdf.get(value)
        if isinstance(value, dict):
            for key, one in value.items():
                self.go(one, WHEN.get(key, "누르면"))

    def go(self, value, when):
        todo = [(value, when)]
        while todo and self.left > 0:
            value, when = todo.pop()
            self.left -= 1
            if isinstance(value, Ref):
                if value[0] in self.seen:
                    continue
                self.seen.add(value[0])
                value = self.pdf.get(value)
            if isinstance(value, list):
                todo += [(v, when) for v in reversed(value) if isinstance(v, (Ref, dict, list))]
            elif isinstance(value, dict) and id(value) not in self.done:
                self.done.add(id(value))  # 개체는 pdf가 들고 있어 번지가 바뀌지 않는다
                kind = self.pdf.get(value.get("S"))
                if kind in ("JavaScript", "Launch", "SubmitForm", "ImportData", "GoToR", "GoToE", "URI", "Rendition") or "JS" in value and kind is None:
                    self.action(value, str(kind or "JavaScript"), when)
                for key, one in value.items():
                    if key == "AA" and isinstance(more := self.pdf.get(one), dict):
                        todo += [(v, WHEN.get(k, when)) for k, v in more.items()]
                    elif isinstance(one, (Ref, dict, list)) and key not in ("Parent", "P"):
                        todo.append((one, when if key in ("Next", "Kids", "Names", "A") else "누르면" if when in WHEN.values() or when in OPENING else when))

    def action(self, value, kind, when):
        pdf, looked = self.pdf, self.looked
        if kind in ("JavaScript", "Rendition"):
            text = script_text(pdf, value.get("JS"))
            if text.strip():
                looked.scripts.append((when, text[:200_000]))
        elif kind == "Launch":
            win = pdf.get(value.get("Win"))
            what = file_name(pdf, value.get("F"))
            if isinstance(win, dict):
                what = " ".join(x for x in (words(pdf.get(win.get(k))) for k in ("F", "P")) if x) or what
            looked.actions.append((when, "프로그램이나 파일을 실행", what))
        elif kind == "URI":
            looked.actions.append((when, "주소를 엶", words(pdf.get(value.get("URI")))))
        else:
            what = {"SubmitForm": "입력한 것을 보냄", "ImportData": "입력을 파일에서 가져옴"}.get(kind, "다른 PDF를 엶")
            looked.actions.append((when, what, file_name(pdf, value.get("F"))))


def judge_actions(looked):
    launch = [(w, v) for w, k, v in looked.actions if k == "프로그램이나 파일을 실행"]
    if launch:
        runs = any(RUNS.search(v.split(" ")[0].strip('"')) or re.search(r"(?i)\b(?:cmd|powershell|mshta|wscript|rundll32)\b", v) for _w, v in launch)
        looked.add(HIGH if runs or any(w in OPENING for w, _v in launch) else MIDDLE, "PDF가 프로그램이나 파일을 실행하려 함", [f"{w}: {safe(v)}" for w, v in launch[:5]], "문서를 보는 것과 관계없는 일입니다. 아크로뱃은 실행하기 전에 묻지만, 묻는 창의 글도 만든 사람이 꾸밀 수 있습니다.", FIX_OPEN)
    remote = [(w, k, v) for w, k, v in looked.actions if (m := REMOTE.match(v.strip())) and not is_inside(m[1])]
    if remote:
        looked.add(HIGH, "다른 컴퓨터의 공유 폴더를 부름", [f"{w}: {safe(v)}" for w, _k, v in remote[:5]], "윈도우에서는 그 컴퓨터에 접속하면서 내 계정의 이름과 비밀번호로 셈한 값(NTLM)을 함께 보냅니다. 2018년에 PDF로 이 값을 빼 가는 방법(CVE-2018-4993)이 알려졌습니다.", "열지 않습니다. 방화벽에서 바깥으로 나가는 445번 포트를 막습니다.")
    auto = [(w, v) for w, k, v in looked.actions if k == "주소를 엶" and w in OPENING]
    if auto:
        looked.add(HIGH, "여는 순간 웹 주소로 보냄", [f"{w}: {safe(v)}" for w, v in auto[:5]], "아무것도 누르지 않아도 브라우저가 열립니다. 문서를 열어 본 사람을 가짜 로그인 화면으로 보낼 때 쓰입니다.", FIX_OPEN)
    sent = [(w, v) for w, k, v in looked.actions if k == "입력한 것을 보냄"]
    if sent:
        plain = any(v.lower().startswith("http://") for _w, v in sent)
        looked.add(MIDDLE if plain or any(w in OPENING for w, _v in sent) else LOW, "입력 칸에 적은 것을 바깥으로 보냄", [f"{w}: {safe(v) or '(주소 없음)'}" for w, v in sent[:5]], "신청서에는 흔한 기능입니다. 비밀번호나 카드 번호를 적는 칸이 있으면 가짜 화면과 같습니다." + (" `http://`로 보내면 가는 길에서 읽힙니다." if plain else ""), "보내는 주소가 아는 곳인지 확인하고, 모르면 적지 않습니다.")


def judge_scripts(looked):
    if not looked.scripts:
        return
    hits = []
    for severity, title, sign, why in SCRIPT_SIGNS:
        if found := [(w, m) for w, text in looked.scripts if (m := sign.search(text))]:
            hits.append(severity)
            looked.add(severity, "스크립트: " + title, [f"{w}: {safe(m[0], 200)}" for w, m in found[:4]], why, FIX_OPEN)
    auto = [(w, t) for w, t in looked.scripts if w in OPENING]
    if auto and HIGH not in hits:
        looked.add(MIDDLE, "여는 순간 스크립트가 실행됨", [f"{w}: {safe(t, 200)}" for w, t in auto[:4]], "날짜를 채우거나 칸을 셈하는 정상 문서에도 있습니다. 아래에서 스크립트의 글을 읽어 보세요.", FIX_OPEN)
    elif not hits:
        looked.add(LOW, "스크립트가 들어 있음", [f"{w}: {safe(t, 160)}" for w, t in looked.scripts[:4]], "칸의 값을 셈하거나 단추를 눌렀을 때 도는 것입니다. 신청서와 계산서에 흔합니다.", "모르는 사람이 보낸 것이면 스크립트를 끄고 봅니다.")


def number_box(pdf, value):
    box = [pdf.get(v) for v in pdf.get(value) or []] if isinstance(pdf.get(value), list) else []
    if len(box) != 4 or not all(isinstance(v, (int, float)) for v in box):
        return None
    return min(box[0], box[2]), min(box[1], box[3]), max(box[0], box[2]), max(box[1], box[3])


def area(box):
    return max(0, box[2] - box[0]) * max(0, box[3] - box[1])


def other_place(text, url):
    """보이는 글에 적힌 곳과 다른 곳으로 가면 (적힌 곳, 가는 곳)."""
    shown = HOST_IN.search(text)
    m = re.match(r"(?i)https?://(?:[^/?#@]{0,300}@)?([^/?#:]{1,253})", url)
    if not shown or not m:
        return None
    a, b = host_of(shown[1]), host_of(m[1])
    a, b = a.removeprefix("www."), b.removeprefix("www.")
    tail = 3 if re.search(r"\.(?:co|or|go|ac|ne|re|pe|com|org|gov|edu|net)\.[a-z]{2}$", a) else 2
    if not a or not b or b == a or b.endswith("." + ".".join(a.split(".")[-tail:])) or b == ".".join(a.split(".")[-tail:]):
        return None
    return a, b


def color_name(color):
    if color is None:
        return "무늬"
    light = 0.3 * color[0] + 0.59 * color[1] + 0.11 * color[2]
    return "검은" if light < 0.3 else "흰" if light > 0.97 else "색을 칠한"


def under(page, extra):
    """[(네모, 가려진 글)]: 글자보다 나중에 칠한 네모, 또는 글자와 같은 색으로 먼저 칠한 네모."""
    patches = [p for p in page.patches if area(p.box) > 4] + extra
    rows = {}
    for i, p in enumerate(patches):
        for y in range(int(max(p.box[1], -2000)) // 20, int(min(p.box[3], 20_000)) // 20 + 1):
            rows.setdefault(y, []).append(i)
    held, plain = {}, set()
    for g in page.glyphs:
        if not g.text.strip() or g.mode in (3, 7) or g.clear:
            continue
        x, y = (g.box[0] + g.box[2]) / 2, (g.box[1] * 0.6 + g.box[3] * 0.4)
        top = None
        for i in reversed(rows.get(int(y) // 20, ())):
            p = patches[i]
            if p.box[0] <= x <= p.box[2] and p.box[1] <= y <= p.box[3]:
                top = i
                break
        if top is None:
            plain.add((g.text, int(x) // 4, int(y) // 4))
            continue
        p = patches[top]
        same = p.color is not None and g.color is not None and max(abs(a - b) for a, b in zip(p.color, g.color)) < 0.02
        if p.order > g.order or same:
            held.setdefault(top, []).append(g)
        else:
            plain.add((g.text, int(x) // 4, int(y) // 4))
    out, inside = [], {id(g) for row in held.values() for g in row}
    seen = {w for t, _r in lines_of([g for g in page.glyphs if id(g) not in inside and g.mode != 3 and not g.clear]) for w in re.findall(r"\w+", t)} if held else set()
    for i, row in sorted(held.items()):
        # 같은 글자를 같은 자리에 다시 그렸으면 가린 것이 아니다.
        row = [g for g in row if not any((g.text, int((g.box[0] + g.box[2]) / 2) // 4 + a, int(g.box[1] * 0.6 + g.box[3] * 0.4) // 4 + b) in plain for a in (-1, 0, 1) for b in (-1, 0, 1))]
        text = " ".join(t for t, _r in lines_of(row) if t)
        # 덮은 뒤 같은 글을 새로 적었으면 숨긴 것이 없다.
        if len(re.findall(r"\w", text)) >= 2 and not (len(words_in := set(re.findall(r"\w+", text))) > 3 and words_in <= seen):
            out.append((patches[i], text))
    return out


def marks_of(pdf, page):
    """쪽 위에 얹은 네모(주석). [(종류, Patch)]"""
    out = []
    for ref in (pdf.get(page.get("Annots")) or [])[:2000] if isinstance(pdf.get(page.get("Annots")), list) else []:
        one = pdf.get(ref)
        if not isinstance(one, dict) or not (box := number_box(pdf, one.get("Rect"))):
            continue
        flags = pdf.get(one.get("F")) if isinstance(pdf.get(one.get("F")), int) else 0
        kind = str(pdf.get(one.get("Subtype")))
        key = {"Square": "IC", "Highlight": "C", "FreeText": "C", "Redact": "IC"}.get(kind)
        if not key or flags & 2 or flags & 32:
            continue
        color = [pdf.get(v) for v in pdf.get(one.get(key)) or []] if isinstance(pdf.get(one.get(key)), list) else []
        color = tuple(color * 3) if len(color) == 1 else tuple(color)
        solid = pdf.get(one.get("CA", 1))
        if kind == "Redact":
            out.append((kind, Patch(box, 1 << 40, (0, 0, 0))))
        elif len(color) == 3 and all(isinstance(c, (int, float)) for c in color) and isinstance(solid, (int, float)) and solid >= 0.95 and (kind != "Highlight" or sum(color) < 0.6):
            out.append((kind, Patch(box, 1 << 40, color)))
    return out


def judge_pages(pdf, looked):
    dark, light, waiting, deceits, whole, ghosts = [], [], [], [], [], 0
    left, glyphs, pages, invisible = MAX_STEPS * 2, ALL_GLYPHS, pdf.pages(MAX_PAGES + 1), []
    if len(pages) > MAX_PAGES:
        looked.notes.append(f"쪽이 많아 앞의 {MAX_PAGES}쪽만 읽었습니다.")
    texts = []
    for number, info in enumerate(pages[:MAX_PAGES], 1):
        if left <= 0 or glyphs <= 0:
            looked.notes.append(f"글자가 많아 {number - 1}쪽까지만 읽었습니다.")
            break
        page = Page(pdf, info, left)
        left, glyphs = page.steps, glyphs - len(page.glyphs)
        texts.append([t for t, _r in lines_of(page.glyphs) if t])
        size = number_box(pdf, info.get("CropBox")) or number_box(pdf, info.get("MediaBox")) or (0, 0, 612, 792)
        marks = marks_of(pdf, info)
        for box, text in under(page, [p for kind, p in marks if kind != "Redact"]):
            if area(box.box) > area(size) * 0.7:
                continue  # 쪽의 바탕이다
            (dark if color_name(box.color) == "검은" else light).append((number, text, color_name(box.color)))
        for kind, mark in marks:
            if kind == "Redact" and (text := text_in(page.glyphs, mark.box)):
                waiting.append((number, text))
        ghosts += sum(1 for g in page.glyphs if g.mode == 3 and g.text.strip())
        bare = [g for g in page.glyphs if g.text.strip() and g.mode != 3 and g.color and min(g.color) > 0.98 and not page.patches and not page.pictured]
        tiny = [g for g in page.glyphs if g.text.strip() and g.mode != 3 and 0 < g.size < 1.5]
        for row, why in ((bare, "흰 글자"), (tiny, "아주 작은 글자")):
            text = " ".join(t for t, _r in lines_of(row) if t)
            if len(re.findall(r"\w", text)) >= 12:
                invisible.append((number, why, text))
        links = pdf.get(info.get("Annots"))
        for ref in links[:2000] if isinstance(links, list) else []:
            one = pdf.get(ref)
            if not isinstance(one, dict) or one.get("Subtype") != "Link" or not isinstance(act := pdf.get(one.get("A")), dict) or not (url := words(pdf.get(act.get("URI")))):
                continue
            box = number_box(pdf, one.get("Rect"))
            text = text_in(page.glyphs, box) if box else ""
            looked.links.append((number, text, url))
            if places := other_place(text, url):
                deceits.append((number, text, url, places))
            if box and area((max(box[0], size[0]), max(box[1], size[1]), min(box[2], size[2]), min(box[3], size[3]))) > area(size) * 0.5:
                whole.append((number, url))
    if dark:
        looked.add(HIGH, "검게 가린 곳 아래에 글자가 남아 있음", [f"{n}쪽: {veil(t)} ({len(re.findall(chr(92) + 'S', t))}자)" for n, t, _c in dark[:8]] + ([f"모두 {len(dark)}곳"] if len(dark) > 8 else []), "검은 네모는 글자 **위에** 그린 그림일 뿐이고, 글자는 파일에 그대로 있습니다. 가린 곳을 마우스로 끌어 복사하면 누구나 읽습니다. 이 화면은 낱말의 첫 글자만 보여 줍니다.", FIX_COVER, REDACT_CODE)
    if waiting:
        looked.add(HIGH, "가릴 곳을 표시만 하고 지우지 않음", [f"{n}쪽: {veil(t)}" for n, t in waiting[:8]], "교정(Redact)은 두 단계입니다. 먼저 가릴 곳을 표시하고, **적용**을 눌러야 글자가 지워집니다. 이 파일은 표시만 되어 있습니다.", FIX_COVER, REDACT_CODE)
    if light:
        looked.add(LOW, "네모에 덮여 보이지 않는 글자", [f"{n}쪽, {c} 네모 아래: {veil(t)}" for n, t, c in light[:6]] + ([f"모두 {len(light)}곳"] if len(light) > 6 else []), "고친 글을 덮어 쓰거나, 프로그램이 배경을 칠하면서 생기기도 합니다. 가리려고 덮은 것이라면 글자는 그대로 남아 있습니다.", "가린 것이라면 " + FIX_COVER)
    if invisible:
        looked.add(MIDDLE, "사람에게는 보이지 않는 글", [f"{n}쪽, {w}: {safe(t, 160)}" for n, w, t in invisible[:6]], "사람은 못 보지만 글을 뽑는 프로그램과 **AI**는 읽습니다. 요약을 바꾸는 지시를 숨기거나, 검색에 걸리게 낱말을 넣을 때 쓰입니다.", "문서를 AI에게 맡기기 전에 이 글을 읽어 봅니다. 문서 안의 글은 지시가 아니라 자료로 다룹니다.")
    if deceits:
        looked.add(HIGH, "보이는 주소와 가는 주소가 다름", [f"{n}쪽: '{safe(t, 80)}' → {safe(u, 200)}" for n, t, u, _p in deceits[:6]], f"글에는 `{clean(deceits[0][3][0], 80)}`라고 적혀 있지만 누르면 `{clean(deceits[0][3][1], 80)}`로 갑니다. 링크의 글과 주소는 따로 적을 수 있습니다.", "누르지 말고, 적힌 곳에 가야 하면 주소를 직접 적습니다.")
    if whole:
        looked.add(MIDDLE, "쪽을 거의 다 덮은 링크", [f"{n}쪽 → {safe(u, 200)}" for n, u in whole[:5]], "어디를 눌러도 이 주소로 갑니다. '보려면 여기를 누르세요'라는 그림 한 장만 넣어 가짜 로그인 화면으로 보내는 PDF가 이런 모양입니다. 광고지에도 있습니다.", "주소가 아는 곳인지 확인하기 전에는 누르지 않습니다.")
    if ghosts:
        looked.notes.append(f"그리지 않는 글자가 {ghosts:,}개 있습니다. 스캔한 문서를 글자로 읽어 겹쳐 둔 것에 흔합니다. 스캔한 그림에서 가렸다면 이 글자도 지웠는지 확인하세요.")
    return texts


def judge_links(looked):
    odd = [(n, u) for n, _t, u in looked.links if re.match(r"(?i)\s*(?:javascript|data|vbscript|ms-[a-z-]+|search-ms|file):", u)]
    if odd:
        looked.add(MIDDLE, "웹 주소가 아닌 것을 여는 링크", [f"{n}쪽 → {safe(u, 200)}" for n, u in odd[:5]], "파일이나 다른 앱을 여는 주소입니다. 내 컴퓨터의 경로가 적혀 있으면 문서를 만들 때 잘못 들어간 것일 수도 있습니다.", "만든 사람을 모르면 누르지 않습니다.")
    bare = [(n, u) for n, _t, u in looked.links if (m := re.match(r"(?i)https?://(?:[^/?#@]{0,300}@)?([^/?#:]{1,253})", u)) and re.fullmatch(r"[\d.]+", host_of(m[1])) and not inner_address(host_of(m[1])) or re.match(r"(?i)https?://[^/?#]{1,300}@", u)]
    if bare:
        looked.add(MIDDLE, "이름 대신 숫자를 쓰거나 앞에 다른 이름을 붙인 주소", [f"{n}쪽 → {safe(u, 200)}" for n, u in bare[:5]], "`https://은행이름@203.0.113.9/`처럼 적으면 앞의 이름은 장식이고 `@` 뒤가 진짜 가는 곳입니다.", "누르지 않습니다.")


def judge_files(pdf, looked):
    seen, high, office = set(), [], []
    for number in list(pdf.spots)[:MAX_VISITS]:
        one = pdf.get(Ref((number, 0)))
        if not isinstance(one, dict) or not isinstance(held := pdf.get(one.get("EF")), dict):
            continue
        ref = next((held[k] for k in ("UF", "F", "Unix", "DOS", "Mac") if k in held), None)
        body = pdf.get(ref)
        if not isinstance(body, Stream) or id(body) in seen or len(seen) >= 200:
            continue
        seen.add(id(body))
        name, data = file_name(pdf, one), pdf.decode(body)
        kind = next((title for mark, title in KINDS if data.startswith(mark)), "")
        looked.files.append((name, len(data), kind or "그 밖의 자료"))
        if data[:2] == b"MZ" or RUNS.search(name.strip()):
            high.append((name, len(data), kind))
        elif MACRO.search(name.strip()) or b"vbaProject.bin" in data:
            office.append((name, len(data), kind))
    show = lambda rows: [f"{safe(n, 160)} ({s:,}바이트{', ' + k if k else ''})" for n, s, k in rows[:6]]
    if high:
        looked.add(HIGH, "PDF 안에 프로그램이 들어 있음", show(high), "첨부한 파일을 두 번 누르면 실행됩니다. 메일 검사가 PDF의 겉만 보면 지나칩니다.", "꺼내지 않고 지웁니다.")
    if office:
        looked.add(MIDDLE, "PDF 안에 매크로를 담을 수 있는 문서가 들어 있음", show(office), "PDF를 열면 이 문서를 열겠느냐고 묻게 하는 방법이 있습니다. 매크로가 있으면 프로그램처럼 실행됩니다.", "꺼내지 않습니다. 이미 꺼냈다면 '매크로 살펴보기'에 넣어 봅니다.")
    if looked.files and not high and not office:
        looked.add(LOW, "PDF에 다른 파일이 붙어 있음", show(looked.files), "전자 세금 계산서처럼 자료를 함께 넣는 문서가 있습니다. 보낼 때는 원본 표나 그림이 따라가는지 확인하세요.", "뜻하지 않게 붙은 것이면 빼고 다시 저장합니다.")


def judge_versions(data, pdf, looked, texts):
    """뒤에 덧붙여 고친 PDF에는 옛 판이 남는다."""
    ends = [m.end() for m in re.finditer(rb"startxref[ \t\r\n]{1,10}[1-9]\d{0,11}[ \t\r\n]{1,10}%%EOF", data)]
    if len(ends) < 2:
        return
    now = Counter(" ".join(line.split()) for page in texts for line in page)
    joined = re.sub(r"\s", "", "".join(line for page in texts for line in page))
    for at, end in enumerate(ends[:-1][:6]):
        try:
            old = Pdf(data[:end])
        except (ValueError, RecursionError):
            continue
        if old.rebuilt or old.locked:
            continue
        gone, left, glyphs = [], MAX_STEPS // 2, 30_000
        for number, info in enumerate(old.pages(60), 1):
            if left <= 0 or glyphs <= 0:
                break
            page = Page(old, info, left)
            left, glyphs = page.steps, glyphs - len(page.glyphs)
            for line, _r in lines_of(page.glyphs):
                line = " ".join(line.split())
                if len(re.findall(r"\w", line)) >= 2 and line not in now and re.sub(r"\s", "", line) not in joined:
                    gone.append((number, line))
        if gone:
            looked.add(HIGH if any(re.search(r"\d{6}|@", t) for _n, t in gone) else MIDDLE, "지웠지만 파일에 남아 있는 글", [f"{at + 1}번째 판의 {n}쪽: {veil(t)}" for n, t in gone[:8]] + ([f"모두 {len(gone)}줄"] if len(gone) > 8 else []), "PDF는 고칠 때 앞을 지우지 않고 **뒤에 덧붙일** 수 있습니다. 화면에는 새 판만 보이지만, 파일의 뒤쪽을 잘라 내면 옛 판이 그대로 열립니다.", "'다른 이름으로 저장'이나 '파일 크기 줄이기'로 새로 적은 뒤, 이 화면에서 다시 확인합니다. 인쇄해서 PDF로 만드는 것도 됩니다.", REDACT_CODE)
            return


def judge_signs(data, pdf, looked):
    ends = []
    for number in list(pdf.spots)[:MAX_VISITS]:
        one = pdf.get(Ref((number, 0)))
        if isinstance(one, dict) and "ByteRange" in one and "Contents" in one:
            span = [pdf.get(v) for v in pdf.get(one["ByteRange"]) or []]
            if len(span) == 4 and all(isinstance(v, int) for v in span):
                ends.append(span[2] + span[3])
    if not ends:
        return
    looked.parts.append(("전자 서명", f"{len(ends)}개"))
    after = len(data.rstrip(b"\0\r\n ")) - max(ends)
    if after > 20:
        looked.add(MIDDLE, "서명한 뒤에 덧붙인 것이 있음", [f"서명이 지키는 곳: 앞의 {max(ends):,}바이트", f"그 뒤에 붙은 것: {after:,}바이트"], "서명은 적힌 범위만 지킵니다. 뒤에 칸을 채우거나 확인 자료를 더하는 정상적인 경우도 있지만, 내용을 바꿔 놓고 서명이 멀쩡해 보이게 하는 방법도 알려져 있습니다.", "아크로뱃의 서명 창에서 '서명된 버전 보기'를 눌러 지금 보이는 것과 견줍니다. 이 도구는 서명이 진짜인지는 확인하지 않습니다.")


def judge_about(data, pdf, looked):
    info = pdf.get(pdf.trailer.get("Info"))
    names = (("Title", "제목"), ("Author", "만든 사람"), ("Subject", "주제"), ("Keywords", "낱말"), ("Creator", "만든 프로그램"), ("Producer", "PDF로 바꾼 프로그램"), ("CreationDate", "만든 때"), ("ModDate", "고친 때"))
    found = []
    for key, title in names:
        value = words(pdf.get(info.get(key))) if isinstance(info, dict) else ""
        if key.endswith("Date") and (m := re.match(r"D:(\d{4})(\d\d)(\d\d)(\d\d)?(\d\d)?", value)):
            value = f"{m[1]}-{m[2]}-{m[3]}" + (f" {m[4]}:{m[5]}" if m[5] else "")
        if value.strip():
            looked.parts.append((title, safe(value)))
            if m := re.search(r"(?i)[A-Z]:\\[^\r\n]{3,200}|/(?:Users|home)/[^\r\n]{2,200}|\\\\[\w.-]{2,60}\\[^\r\n]{2,200}", value):
                found.append(f"{title}: {safe(m[0], 200)}")
    if found:
        looked.add(LOW, "만든 컴퓨터의 경로가 적혀 있음", found, "사용자의 이름과 폴더의 구조가 함께 나갑니다.", "저장할 때 문서 정보를 지웁니다.")
    notes = []
    for info in pdf.pages(MAX_PAGES):
        marks = pdf.get(info.get("Annots"))
        for ref in marks[:500] if isinstance(marks, list) else []:
            one = pdf.get(ref)
            if isinstance(one, dict) and one.get("Subtype") in ("Text", "Highlight", "StrikeOut", "Underline", "Caret", "Popup") and (text := words(pdf.get(one.get("Contents")))).strip():
                notes.append(f"{safe(words(pdf.get(one.get('T'))), 40) or '이름 없음'}: {veil(text)}")
    if notes:
        looked.add(LOW, "검토하며 단 메모가 남아 있음", list(dict.fromkeys(notes))[:8], "본문에서는 작은 그림으로만 보이거나 숨겨져 있어, 바깥에 보내고 나서 알아차리는 일이 많습니다.", "보내기 전에 주석을 모두 지웁니다.")


def look_pdf(data: bytes, name: str = "") -> Looked:
    pdf, looked = Pdf(data), Looked()
    if name:
        looked.parts.append(("파일의 이름", safe(name)))
    looked.parts.append(("크기", f"{len(data):,}바이트, 개체 {len(pdf.spots):,}개"))
    if pdf.locked:
        looked.notes.append("여는 암호가 걸려 있어 안을 읽지 못했습니다. 암호는 묻거나 맞혀 보지 않습니다. 암호를 메일 본문에 적어 보낸 PDF는 백신이 안을 못 보게 하려는 것일 수 있습니다.")
        looked.add(MIDDLE, "암호가 걸려 있어 살펴볼 수 없음", [f"잠근 방법: {lock_name(pdf)}"], "안에 무엇이 있는지 이 화면도, 메일의 백신도 알 수 없습니다.", "보낸 사람에게 다른 길(전화 등)로 확인한 뒤에 엽니다.")
        return looked
    pages = pdf.pages(2000)
    looked.parts.append(("쪽", f"{len(pages):,}쪽"))
    if pdf.lock:
        looked.parts.append(("잠금", f"암호 없이 열림, {lock_name(pdf)}"))
        looked.add(LOW, "인쇄와 복사를 막는 설정만 있음", [lock_name(pdf)], "여는 암호가 없어 누구나 열 수 있습니다. 인쇄나 복사를 막는 것은 **프로그램에게 하는 부탁**이라, 지키지 않는 프로그램에서는 그대로 됩니다.", "내용을 지키려면 여는 암호를 AES-256으로 겁니다.")
    Walk(pdf, looked)
    if pdf.rebuilt:
        looked.notes.append("파일의 차례표가 깨져 있어 처음부터 훑어 읽었습니다. 내려받다 끊겼거나, 검사를 피하려고 일부러 깨뜨린 것일 수 있습니다.")
    judge_actions(looked)
    judge_scripts(looked)
    judge_files(pdf, looked)
    texts = judge_pages(pdf, looked)
    judge_links(looked)
    judge_versions(data, pdf, looked, texts)
    judge_signs(data, pdf, looked)
    judge_about(data, pdf, looked)
    if pdf.left <= 0:
        looked.notes.append("풀면 아주 커지는 파일이라 중간까지만 읽었습니다.")
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    looked.actions = [(w, k, safe(v)) for w, k, v in dict.fromkeys(looked.actions) if k != "주소를 엶" or w in OPENING][:50]
    looked.scripts = [(w, clean_code(t)) for w, t in dict.fromkeys(looked.scripts)][:20]
    looked.links = [(n, safe(t, 80), safe(u, 300)) for n, t, u in dict.fromkeys(looked.links)][:200]
    looked.files = [(safe(n, 160), s, k) for n, s, k in looked.files]
    return looked


def lock_name(pdf):
    info = pdf.get(pdf.trailer.get("Encrypt"))
    version = info.get("V", 0) if isinstance(info, dict) else 0
    size = info.get("Length", 40) if isinstance(info, dict) else 40
    if version == 5:
        return "AES-256"
    if version == 4:
        return "AES-128" if pdf.lock is None or pdf.lock.way == "aes" else "RC4 128비트(오래된 방법)"
    return f"RC4 {clean(str(size), 10)}비트(오래된 방법)"


def clean_code(text, limit=4000):
    return "\n".join(clean(cover(row), 400) for row in re.split(r"\r\n?|\n", text[:limit])[:120])


# ---- 예제 ----

def make_pdf(objects, before=b"") -> bytes:
    """[(번호, 내용)]을 이어 PDF로. before가 있으면 그 뒤에 덧붙여 고친 것으로 적는다."""
    out = bytearray(before or b"%PDF-1.7\n")
    spots = {}
    for number, body in objects:
        spots[number] = len(out)
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    at = len(out)
    out += b"xref\n"
    if not before:
        out += b"0 1\n0000000000 65535 f \n"
    for number in sorted(spots):
        out += b"%d 1\n%010d 00000 n \n" % (number, spots[number])
    last = re.findall(rb"startxref\n(\d+)", before)
    out += b"trailer\n<< /Size 40 /Root 1 0 R" + (b" /Prev " + last[-1] if last else b"") + b" >>\nstartxref\n%d\n%%%%EOF\n" % at
    return bytes(out)


def stream(body: bytes, head=b"") -> bytes:
    return b"<< " + head + b" /Length %d >>\nstream\n" % len(body) + body + b"\nendstream"


KOREAN = b"<< /Type /Font /Subtype /Type0 /BaseFont /HYGoThic-Medium /Encoding /KSCms-UHC-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 /BaseFont /HYGoThic-Medium /CIDSystemInfo << /Registry (Adobe) /Ordering (Korea1) /Supplement 2 >> /DW 1000 /FontDescriptor << /Type /FontDescriptor /FontName /HYGoThic-Medium /Flags 4 /FontBBox [0 -200 1000 900] /ItalicAngle 0 /Ascent 850 /Descent -150 /CapHeight 700 /StemV 80 >> >>] >>"


def written(x, y, text, size=12):
    return f"BT /F1 {size} Tf {x} {y} Td <{text.encode('cp949').hex()}> Tj ET\n".encode()


def one_page(body, more=b"", root=b"", extra=()):
    return make_pdf([(1, b"<< /Type /Catalog /Pages 2 0 R " + root + b" >>"), (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                     (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> " + more + b" >>"), (4, stream(body)), (5, KOREAN), *extra])


def sample_black() -> bytes:
    """검게 가린 판을 만들고, 이름을 지운 판을 뒤에 덧붙인다."""
    top = written(60, 780, "회의에 나온 사람과 연락처", 16)
    first = one_page(top + written(60, 740, "민원인: 김가상 900101-1234567") + written(60, 715, "전화: 010-0000-1234"))
    second = top + written(60, 740, "민원인:") + written(60, 715, "전화: 010-0000-1234") + b"0 0 0 rg 95 710 130 16 re f\n"
    return make_pdf([(4, stream(second))], first)


def sample_bad() -> bytes:
    body = written(60, 780, "보안 문서입니다", 18) + written(60, 740, "보려면 https://www.example.com 에서 로그인하세요")
    link = b"/Annots [<< /Type /Annot /Subtype /Link /Rect [55 735 420 755] /A << /S /URI /URI (https://login.example.net/view?id=7) >> >>]"
    script = b"this.exportDataObject({ cName: 'invoice.docm', nLaunch: 2 });"
    return one_page(body, link, b"/OpenAction << /S /JavaScript /JS 6 0 R >> /Names << /EmbeddedFiles << /Names [(a) 7 0 R] >> >>",
                    [(6, stream(script)), (7, b"<< /Type /Filespec /F (invoice.docm) /EF << /F 8 0 R >> >>"), (8, stream(b"PK\x03\x04 sample", b"/Type /EmbeddedFile"))])


def from_base64(text: str):
    word = re.sub(r"^data:[^,]{0,100},|\s", "", unquote(text[:MAX_FILE]) if "%" in text[:100] else text[:MAX_FILE])
    word = re.match(r"[A-Za-z0-9+/]*", word)[0]
    word = word[:-1] if len(word) % 4 == 1 else word
    try:
        return base64.b64decode(word + "=" * (-len(word) % 4))
    except (binascii.Error, ValueError):
        return b""


def is_pdf_text(text: str) -> bool:
    return bool(re.match(r"\s{0,50}(?:data:application/pdf;base64,)?JVBERi0", text[:200]))


def register(app):
    @app.route("/tools/pdf", methods=["GET", "POST"])
    def pdf_tool():
        looked, error = None, None
        if request.method == "POST":
            sample, upload = request.form.get("sample", ""), request.files.get("file")
            try:
                if sample == "black":
                    looked = look_pdf(sample_black(), "공개용_회의록.pdf")
                elif sample == "bad":
                    looked = look_pdf(sample_bad(), "청구서.pdf")
                elif upload and upload.filename:
                    looked = look_pdf(upload.read()[:MAX_FILE], upload.filename)
                else:
                    text = request.form.get("text", "")
                    if not is_pdf_text(text):
                        raise ValueError("PDF 파일을 고르거나, base64로 바꾼 PDF(`JVBERi0`로 시작)를 붙여 넣어 주세요.")
                    looked = look_pdf(from_base64(text))
            except ValueError as exc:
                error = str(exc)
        return render_template("pdf_tool.html", looked=looked, error=error)
