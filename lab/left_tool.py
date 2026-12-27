"""보낼 문서에 남은 것 살펴보기: 워드, 엑셀, 파워포인트에서 화면에는 안 보이지만 받은 사람이 볼 수 있는 것을 찾는다.

바깥 연결을 따라가지 않고, 매크로는 보지 않는다('매크로 살펴보기'의 일이다). 넣은 파일은 저장하지 않는다.
"""

import base64
import io
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field

from flask import render_template, request

from lab.lnk_tool import REMOTE
from lab.office_read import Book, Package, attr, child, kids, off, tag, text_of
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.pdf_tool import safe, veil
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_FILE, DEEP = 60_000_000, 2
PATH = re.compile(r"(?i)(?:file:/{2,5})?(?:[A-Z]:[\\/][^\r\n\"<>|]{3,300}|\\\\[\w.$-]{2,60}\\[^\r\n\"<>|]{2,300}|/(?:Users|home)/[^\r\n\"<>|]{2,300})")
LOGIN = re.compile(r"(?i)\b(?:password|pwd)[ \t]{0,5}=[ \t]{0,5}([^;\"']{1,200})")
CHECK = "오피스의 **파일 → 정보 → 문제 확인 → 문서 검사**에서 찾아 지울 수 있습니다. 원본은 남겨 두고 복사본에서 합니다."
REMAKE = '''from openpyxl import Workbook, load_workbook

old = load_workbook("원본.xlsx", data_only=True)  # 수식 대신 값만
new = Workbook()
new.remove(new.active)
for sheet in old.worksheets:
    if sheet.sheet_state != "visible":
        continue
    page = new.create_sheet(sheet.title)
    shut = {i for i, d in sheet.row_dimensions.items() if d.hidden}
    for i, row in enumerate(sheet.iter_rows(max_col=6, values_only=True), 1):  # 보낼 열까지만
        if i not in shut:
            page.append(row)
new.save("보낼 것.xlsx")  # 숨긴 시트와 줄, 메모, 연결, 피벗의 원본이 따라가지 않는다'''


@dataclass
class Looked:
    kind: str = ""
    parts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    sheets: list = field(default_factory=list)  # (이름, 상태, 값의 수, 앞부분)
    notes: list = field(default_factory=list)

    def add(self, severity, title, proof, why, fix, good=""):
        self.findings.append(Finding(severity, title, proof, why, fix, good))


def some(rows, limit=6):
    return rows[:limit] + ([f"모두 {len(rows):,}곳"] if len(rows) > limit else [])


def number(text, other=0):
    try:
        return int(text)
    except ValueError:
        return other


# ---- 워드 ----

def look_word(p, looked):
    gone, moved, added, hidden, who = [], [], 0, [], Counter()
    for path in p.of("document.main+xml", "document.macroEnabled.main+xml", "template.main+xml", "macroEnabledTemplate.main+xml", ".header+xml", ".footer+xml", "footnotes+xml", "endnotes+xml", "document.glossary+xml"):
        root = p.tree(path)
        if root is None:
            continue
        for one in root.iter():
            name = tag(one)
            if name in ("del", "moveFrom"):
                if text := text_of(one, ("delText", "t")):
                    (gone if name == "del" else moved).append((attr(one, "author"), attr(one, "date")[:10], text))
                    who[attr(one, "author")] += 1
            elif name == "ins":
                if text_of(one):
                    added += 1
                    who[attr(one, "author")] += 1
            elif name == "r" and (look := child(one, "rPr")) is not None and (veiled := child(look, "vanish")) is not None and not off(attr(veiled, "val", "1")):
                if re.search(r"\w", text := text_of(one)):
                    hidden.append(text)
    if gone:
        looked.add(HIGH, "지운 글이 변경 내용으로 남아 있음", some([f"{safe(a, 40) or '이름 없음'}, {clean(d, 12)}: {veil(t, 80)}" for a, d, t in gone]), "'변경 내용 추적'을 켜 둔 채 지우면 글자는 사라지지 않고 '지웠다'는 표시만 붙습니다. 보기를 '메모 및 변경 내용 없음'으로 바꾸면 내 화면에서만 안 보일 뿐, 받은 사람은 한 번의 클릭으로 다시 봅니다. **누가 언제 지웠는지**도 함께 갑니다.", "'검토 → 적용 → 모든 변경 내용 적용 및 추적 중지'를 누릅니다. " + CHECK)
    if added or moved:
        looked.add(MIDDLE, "받아들이지 않은 고침이 남아 있음", [f"넣은 글 {added:,}곳, 옮긴 글 {len(moved):,}곳", "고친 사람: " + ", ".join(f"{safe(n, 40) or '이름 없음'} {c:,}곳" for n, c in who.most_common(6))], "어느 문장을 나중에 넣었는지, 누가 고쳤는지 보입니다. 협상하는 문서라면 양보할 곳을 알려 주는 셈입니다.", "모든 변경 내용을 적용하거나 취소한 뒤 보냅니다. " + CHECK)
    if hidden:
        looked.add(MIDDLE, "숨긴 글자가 있음", some([veil(t, 80) for t in hidden]), "글꼴의 '숨김'을 준 글은 화면과 인쇄에 나오지 않지만, `¶` 단추를 누르면 보입니다. 요약하는 AI도 읽습니다. 목차에 쓰는 표시처럼 프로그램이 숨긴 것일 수도 있습니다.", "남길 까닭이 없으면 지웁니다. " + CHECK)
    for path in p.of("wordprocessingml.settings+xml"):
        root = p.tree(path)
        lock = child(root, "documentProtection")
        if lock is not None and not off(attr(lock, "enforcement", "0")):
            looked.add(LOW, "편집을 막은 것은 자물쇠가 아님", [f"막은 방법: {clean(attr(lock, 'edit'), 30)}"], "'편집 제한'은 워드에게 하는 부탁입니다. 다른 프로그램으로 열거나 파일의 설정 한 줄을 지우면 풀립니다. 내용은 암호로 잠겨 있지 않습니다.", "못 보게 하려면 '파일 → 정보 → 문서 보호 → 암호 설정'으로 여는 암호를 겁니다.")


def comments(p, looked):
    names, rows = {}, []
    for path in p.of("comments+xml", "threadedcomments+xml", "comment+xml", "commentAuthors+xml", "ms-powerpoint.authors+xml", "ms-excel.person+xml"):
        root = p.tree(path)
        if root is None:
            continue
        listed = child(root, "authors")
        if listed is not None:
            here = [a.text or "" for a in listed]
            names.update({(path, str(i)): n for i, n in enumerate(here)})
        for one in root.iter():
            if tag(one) in ("cmAuthor", "person", "author") and (attr(one, "name") or attr(one, "displayName")):
                names[attr(one, "id")] = attr(one, "name") or attr(one, "displayName")
        for one in root.iter():
            if tag(one) in ("comment", "threadedComment", "cm") and (text := text_of(one, ("t", "text"))):
                who = attr(one, "author") or names.get((path, attr(one, "authorId"))) or attr(one, "personId") or attr(one, "authorId")
                rows.append((who, attr(one, "ref"), text))
    if rows:
        rows = list(dict.fromkeys((names.get(w, w), r, t) for w, r, t in rows if not t.startswith("[Threaded comment]")))
    if rows:
        looked.add(MIDDLE, "메모가 남아 있음", some([f"{safe(w, 40) or '이름 없음'}{' (' + clean(r, 12) + ')' if r else ''}: {veil(t, 80)}" for w, r, t in rows]), "함께 검토하며 나눈 말입니다. '값을 더 깎아 보자'처럼 받는 사람이 보면 안 되는 글이 가장 많이 새는 곳입니다. '해결됨'으로 접어 둔 메모도 그대로 있습니다.", "'검토 → 삭제 → 모든 메모 삭제'를 누릅니다. " + CHECK)


# ---- 엑셀 ----

def look_excel(p, looked):
    book = Book(p)
    states = {"visible": "보임", "hidden": "숨김", "veryHidden": "아주 숨김"}
    looked.sheets = [(safe(s.name, 80), states.get(s.state, "숨김"), s.count, veil(" / ".join(s.sample), 80)) for s in book.sheets[:200]]
    shut = [s for s in book.sheets if s.state != "visible"]
    if full := [s for s in shut if s.count]:
        deep = any(s.state == "veryHidden" for s in full)
        looked.add(HIGH, "숨긴 시트에 자료가 있음", some([f"'{safe(s.name, 60)}' ({states.get(s.state, '숨김')}): 값 {s.count:,}개, {veil(' / '.join(s.sample), 60)}" for s in full]), "시트 이름을 오른쪽 단추로 눌러 '숨기기 취소'를 고르면 누구나 봅니다." + (" '아주 숨김'은 그 목록에도 나오지 않아 **보내는 사람도 모르고 지나치기 쉽지만**, 매크로 창이나 다른 프로그램에서는 보입니다." if deep else "") + " 2023년 8월 북아일랜드 경찰은 정보 공개 답변으로 낸 표에 숨긴 시트가 남아 직원 9천여 명의 정보가 새었습니다.", "보낼 시트만 새 파일로 옮깁니다. 값만 붙여 넣어야 원본과의 연결이 남지 않습니다. " + CHECK, REMAKE)
    if hid := [s for s in book.sheets if s.state == "visible" and (s.rows or s.cols)]:
        looked.add(MIDDLE, "숨긴 줄이나 열에 값이 있음", some([f"'{safe(s.name, 60)}': 줄 {s.rows:,}개, 열 {s.cols:,}개, {veil(' / '.join(s.hidden[:6]), 60)}" for s in hid]), "줄 번호나 열 글자가 건너뛰므로 받은 사람이 알아차리기 쉽고, 전체를 선택해 '숨기기 취소'를 누르면 나옵니다. 거르기(필터)로 안 보이는 줄도 여기에 듭니다.", "거르기로 고른 것만 보내려면 보이는 칸만 골라 복사해 새 파일에 값으로 붙입니다.", REMAKE)
    if blank := [(s, w, v) for s in book.sheets for w, v in s.blank]:
        looked.add(MIDDLE, "보이지 않게 꾸민 칸이 있음", some([f"'{safe(s.name, 60)}' {clean(w, 12)}: {veil(v, 60)}" for s, w, v in blank]), "표시 형식을 `;;;`로 정하면 칸이 비어 보이지만, 칸을 누르면 위쪽 줄에 값이 나옵니다.", "값을 지웁니다. " + CHECK)
    records = 0
    for path in p.of("pivotCacheRecords+xml"):
        root = p.tree(path)
        records += len(root) if root is not None else 0
    if records:
        looked.add(MIDDLE, "피벗 표의 원본 자료가 함께 들어 있음", [f"원본 {records:,}줄"], "합계만 보이는 피벗 표도 **원본을 통째로 복사해** 담고 있습니다. 숫자를 두 번 누르면 그 줄들이 새 시트로 펼쳐집니다. 원본 시트를 지워도 남습니다.", "피벗 표를 복사해 새 파일에 '값'으로 붙입니다. 표를 남겨야 하면 '피벗 테이블 옵션 → 데이터 → 파일에 원본 데이터 저장'을 끕니다.", REMAKE)
    outside, kept = [], 0
    for path in p.of("externalLink+xml"):
        root = p.tree(path)
        kept += sum(1 for one in root.iter() if tag(one) in ("cell", "v")) // 2 if root is not None else 0
        outside += [t for kind, t, far in p.links(path).values() if far]
    if outside:
        looked.add(MIDDLE if kept else LOW, "다른 파일에서 가져온 값과 그 경로가 남아 있음", some([safe(t, 200) for t in outside]) + ([f"함께 저장된 값 {kept:,}개"] if kept else []), "다른 파일을 가리키는 수식을 쓰면 그 파일의 경로와 가져온 값이 함께 저장됩니다. 받은 사람은 폴더와 사용자의 이름을 보고, 열 때마다 '연결을 업데이트하시겠습니까'라는 창을 만납니다.", "'데이터 → 연결 편집 → 연결 끊기'를 누르면 값만 남습니다.")
    for path in p.of("connections+xml"):
        root = p.tree(path)
        lines = [attr(one, "connection") or attr(one, "url") for one in root.iter() if tag(one) in ("dbPr", "webPr", "olapPr")] if root is not None else []
        lines = [t for t in lines if t.strip() and not re.match(r"(?i)[^;]{0,60};?Data Source=\$(?:Workbook|EmbeddedMashup)", t)]
        if lines:
            leaked = any(m and not re.fullmatch(r"\*+|\s*", m[1]) for m in map(LOGIN.search, lines))
            looked.add(HIGH if leaked else LOW, "데이터베이스에 붙는 비밀번호가 적혀 있음" if leaked else "바깥 자료에 붙는 방법이 적혀 있음", some([safe(LOGIN.sub(lambda m: m[0][:m.start(1) - m.start()] + "****", t), 300) for t in lines]), "엑셀이 자료를 새로 고칠 때 쓰는 연결 글입니다. 서버의 이름과 계정" + ("과 **비밀번호가 그대로**" if leaked else "이") + " 들어 있습니다.", ("비밀번호를 바꿉니다. 파일을 이미 보냈다면 지운다고 돌아오지 않습니다. " if leaked else "") + "'데이터 → 쿼리 및 연결'에서 연결을 지우고 값만 남깁니다.")
    if history := [x for x in p.of("revisionLog+xml", "userNames+xml") if "Log" in p.types[x]]:
        looked.add(MIDDLE, "함께 고친 기록이 남아 있음", [f"기록 {len(history):,}개"], "옛 방식의 '통합 문서 공유'는 칸마다 누가 무엇을 어떻게 고쳤는지 적어 둡니다. 고치기 전의 값도 들어 있습니다.", "공유를 끄고 새 파일로 저장합니다.")
    if locked := [s.name for s in book.sheets if s.locked]:
        looked.add(LOW, "시트 보호는 자물쇠가 아님", some([f"'{safe(n, 60)}'" for n in locked]), "시트 보호는 실수로 고치는 것을 막는 기능입니다. 암호를 몰라도 다른 프로그램으로 값을 모두 읽을 수 있습니다.", "못 보게 하려면 '파일 → 정보 → 통합 문서 보호 → 암호 설정'으로 여는 암호를 겁니다.")


# ---- 파워포인트 ----

def look_slides(p, looked):
    root = p.tree(p.main)
    links = p.links(p.main)
    size = child(root, "sldSz")
    wide, tall = (number(attr(size, "cx")), number(attr(size, "cy"))) if size is not None else (0, 0)
    closed, said, outside, order = [], [], [], 0
    for one in kids(root, "sldIdLst"):
        order += 1
        path = links.get(next((v for k, v in one.attrib.items() if k.endswith("}id")), ""), ("", "", False))[1]
        slide = p.tree(path)
        if slide is None:
            continue
        if off(attr(slide, "show", "1")):
            closed.append((order, text_of(slide)))
        for kind, target, far in p.links(path).values():
            if kind == "notesSlide" and not far and (note := p.tree(target)) is not None:
                text = " ".join(text_of(s) for s in note.iter() if tag(s) == "sp" and not any(tag(x) == "ph" and attr(x, "type") in ("sldNum", "sldImg", "dt", "ftr", "hdr") for x in s.iter()))
                if len(re.findall(r"\w", text)) > 1:
                    said.append((order, text))
        for shape in slide.iter():
            if tag(shape) not in ("sp", "pic", "graphicFrame"):
                continue
            place = next((x for x in shape.iter() if tag(x) == "xfrm"), None)
            spot, box = child(place, "off"), child(place, "ext")
            if spot is None or box is None or not wide:
                continue
            x, y, w, h = number(attr(spot, "x")), number(attr(spot, "y")), number(attr(box, "cx")), number(attr(box, "cy"))
            if (x >= wide or y >= tall or x + w <= 0 or y + h <= 0) and (tag(shape) == "pic" or text_of(shape)):
                outside.append((order, text_of(shape) or "그림"))
    looked.parts.append(("슬라이드", f"{order:,}장"))
    if closed:
        looked.add(MIDDLE, "숨긴 슬라이드가 있음", some([f"{n}번째: {veil(t, 80)}" for n, t in closed]), "발표할 때만 건너뜁니다. 파일을 받은 사람에게는 번호에 줄이 그어진 채 그대로 보입니다.", "보낼 파일에서는 지웁니다.")
    if said:
        looked.add(MIDDLE, "발표자 노트가 남아 있음", some([f"{n}번째: {veil(t, 80)}" for n, t in said]), "슬라이드 아래에 적어 둔 할 말입니다. 발표용이라 거리낌 없이 적은 것이 많습니다. PDF로 바꿀 때도 '슬라이드 노트'를 고르면 함께 나갑니다.", CHECK + " '발표자 노트'를 골라 지웁니다.")
    if outside:
        looked.add(LOW, "슬라이드 바깥에 둔 것이 있음", some([f"{n}번째: {veil(t, 60)}" for n, t in outside]), "화면 밖으로 밀어 둔 글과 그림은 발표할 때 안 보이지만 편집 화면에서는 보입니다.", "쓰지 않으면 지웁니다. " + CHECK)


# ---- 함께 보는 것 ----

def look_pictures(p, looked):
    cut, traces, used = [], [], set()
    for path in [x for x in p.parts if x.lower().endswith(".xml") and re.search(r"(?i)/(?:word|xl/drawings|ppt/slides)/[^/]*$", x)]:
        if re.search(r"(?i)(?:settings|styles|fonttable|numbering)\.xml$", path):
            continue
        root = p.tree(path)
        if root is None:
            continue
        links = p.links(path)
        for one in root.iter():
            name = tag(one)
            if name == "blipFill":
                edge, blip = child(one, "srcRect"), child(one, "blip")
                sides = [number(attr(edge, k, "0")) for k in "ltrb"] if edge is not None else [0]
                if max(sides) >= 3000 and blip is not None:
                    where = links.get(attr(blip, "embed"), ("", "", False))[1]
                    lost = 100 - max(0, 100_000 - sides[0] - sides[2]) * max(0, 100_000 - sides[1] - sides[3]) // 100_000_000
                    if where:
                        cut.append((where, lost))
            elif name in ("docPr", "cNvPr") and (m := PATH.search(attr(one, "descr") + "\n" + attr(one, "title"))):
                traces.append(m[0])
    cut = sorted(dict(cut).items())
    if cut:
        looked.add(MIDDLE, "잘라 낸 그림의 나머지가 남아 있음", some([f"{clean(w.rsplit('/', 1)[-1], 60)}: {lost}%를 가림" for w, lost in cut]), "'자르기'는 보이는 범위만 정합니다. 받은 사람이 자르기를 다시 누르면 **원래 그림 전체**가 나옵니다. 화면을 찍어 필요한 곳만 남겼다면 나머지 화면도 함께 갑니다.", "그림을 고르고 '그림 서식 → 그림 압축'에서 '잘려진 그림 영역 삭제'를 켭니다. 확실하게 하려면 그림 프로그램에서 잘라 새로 넣습니다.")
    for path in p.parts:
        for _kind, target, _far in p.links(path).values() if not path.endswith(".rels") else ():
            used.add(target.lower())
    return traces, [x for x in p.parts if re.search(r"(?i)/media/[^/]+$", x) and x.lower() not in used]


def look_inside(p, looked, deep):
    rows, heavy = [], False
    for path in [x for x in p.parts if re.search(r"(?i)/embeddings/[^/]+$", x)][:50]:
        name, size = path.rsplit("/", 1)[-1], p.parts[path].file_size
        what = ""
        if deep < DEEP and re.search(r"(?i)\.xls[xm]$", name):
            try:
                book = Book(Package(p.read(path)))
                what = f", 시트 {len(book.sheets)}개, 값 {sum(s.count for s in book.sheets):,}개"
                heavy = heavy or len([s for s in book.sheets if s.count]) > 1
            except ValueError:
                pass
        rows.append(f"{clean(name, 80)} ({size:,}바이트{what})")
    if rows:
        looked.add(MIDDLE if heavy else LOW, "표나 차트 뒤에 원본 파일이 들어 있음", some(rows), "엑셀에서 표나 차트를 복사해 붙이면, 보이는 부분만이 아니라 **통합 문서 전체**가 따라올 수 있습니다. 두 번 누르면 다른 시트까지 열립니다.", "차트는 '그림으로 붙여넣기'를 고르고, 이미 붙인 것은 잘라 내어 그림으로 다시 붙입니다.")


def look_about(p, looked, traces, unused):
    names = {"creator": "만든 사람", "lastModifiedBy": "마지막에 고친 사람", "Company": "회사", "Manager": "관리자", "title": "제목", "subject": "주제", "keywords": "낱말", "description": "설명", "created": "만든 때", "modified": "고친 때", "lastPrinted": "인쇄한 때", "Template": "서식", "TotalTime": "편집한 시간", "Application": "프로그램"}
    who = []
    for path in p.of("core-properties+xml", "extended-properties+xml"):
        root = p.tree(path)
        for one in root if root is not None else ():
            if (title := names.get(tag(one))) and (one.text or "").strip():
                value = safe(one.text, 200) + ("분" if title == "편집한 시간" else "")
                looked.parts.append((title, value))
                if title in ("만든 사람", "마지막에 고친 사람", "회사", "관리자"):
                    who.append(f"{title}: {value}")
    for path in p.of("custom-properties+xml"):
        root = p.tree(path)
        for one in list(root)[:30] if root is not None else ():
            if text := " ".join(x.text or "" for x in one).strip():
                looked.parts.append((safe(attr(one, "name"), 60), safe(text, 200)))
    for path in p.of("wordprocessingml.settings+xml"):
        traces += [t for kind, t, far in p.links(path).values() if far and kind == "attachedTemplate" and (PATH.match(t) or REMOTE.match(t))]
    for path in p.parts:
        if not path.endswith(".rels"):
            traces += [t for kind, t, far in p.links(path).values() if far and kind in ("hyperlink", "image", "oleObject") and (PATH.match(t) or REMOTE.match(t))]
    for path in p.of("printerSettings"):
        printer = p.read(path)[:64].decode("utf-16-le", "replace").split("\0")[0]
        if printer.startswith("\\\\"):
            traces.append("프린터 " + printer)
    if traces := list(dict.fromkeys(safe(t, 200) for t in traces)):
        looked.add(LOW, "내 컴퓨터나 사내망의 경로가 남아 있음", some(traces), "사용자의 이름, 폴더의 구조, 서버와 프린터의 이름이 드러납니다. 그림을 끌어다 놓기만 해도 원래 자리가 '대체 텍스트'에 적히는 일이 있습니다.", "링크를 끊고 대체 텍스트를 고칩니다. " + CHECK)
    if who:
        looked.add(LOW, "만든 사람이 적혀 있음", who, "이름을 밝히지 않고 내는 제보나 심사용 원고라면 이것만으로 누구인지 드러납니다.", CHECK)
    if unused:
        looked.add(LOW, "쓰지 않는 그림이 파일에 남아 있음", some([f"{clean(x, 100)} ({p.parts[x].file_size:,}바이트)" for x in unused]), "문서의 어디에서도 부르지 않지만 압축을 풀면 나옵니다. 문서를 만든 프로그램이 지운 그림을 치우지 않은 것입니다.", "새 문서로 내용을 옮겨 저장합니다.")
    if cover := [t for kind, t, far in p.links("/").values() if kind == "thumbnail" and not far and t in p.parts]:
        looked.notes.append(f"첫 화면을 작게 찍은 그림({clean(cover[0], 60)})이 들어 있습니다. 고친 뒤에도 옛 모습일 수 있습니다.")


def look_document(data: bytes, name: str = "", deep: int = 0) -> Looked:
    if data[:4] == b"\xd0\xcf\x11\xe0":
        raise ValueError("여는 암호가 걸렸거나 옛 형식(.doc, .xls, .ppt)입니다. 새 형식으로, 암호 없이 저장한 뒤에 넣어 주세요.")
    p = Package(data)
    looked = Looked(p.kind)
    if name:
        looked.parts.append(("파일의 이름", safe(name)))
    looked.parts.append(("종류", f"{p.kind}, {len(data):,}바이트, 안쪽 파일 {len(p.parts):,}개"))
    {"워드 문서": look_word, "엑셀 문서": look_excel, "파워포인트 문서": look_slides}[p.kind](p, looked)
    comments(p, looked)
    traces, unused = look_pictures(p, looked)
    look_inside(p, looked, deep)
    look_about(p, looked, traces, unused)
    if p.of("vbaProject"):
        looked.notes.append("매크로가 들어 있습니다. 무엇을 하는지는 '문서 속 매크로 살펴보기'에서 봅니다.")
    if p.skipped or p.left <= 0:
        looked.notes.append(f"깨졌거나 너무 커서 읽지 못한 부분이 {len(set(p.skipped)):,}개 있습니다. 거기에 남은 것은 알 수 없습니다.")
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


# ---- 예제 ----

HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
OPEN = "application/vnd.openxmlformats-officedocument."
CORE = '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>{}</dc:creator><cp:lastModifiedBy>{}</cp:lastModifiedBy></cp:coreProperties>'


def pack(main, parts, links=(), who=("", "")) -> bytes:
    """연습용 문서. parts는 {경로: (종류, 글)}, links는 [(어느 부분의, 번호, 종류, 대상)]."""
    parts = dict(parts)
    links = [("", "rId1", "officeDocument", main), *links]
    if any(who):
        parts["docProps/core.xml"] = ("application/vnd.openxmlformats-package.core-properties+xml", CORE.format(*who))
    types = "".join(f'<Override PartName="/{p}" ContentType="{kind}"/>' for p, (kind, _t) in parts.items() if kind)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as box:
        def put(path, body):
            box.writestr(zipfile.ZipInfo(path, (2029, 1, 1, 0, 0, 0)), body if isinstance(body, bytes) else HEAD + body)
        put("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/>' + types + "</Types>")
        for owner in dict.fromkeys(o for o, *_rest in links):
            folder, _s, leaf = owner.rpartition("/")
            rows = "".join(f'<Relationship Id="{i}" Type="{REL}/{kind}" Target="{to}"' + (' TargetMode="External"' if "://" in to else "") + "/>" for o, i, kind, to in links if o == owner)
            put((folder + "/" if folder else "") + f"_rels/{leaf}.rels", f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rows}</Relationships>')
        for path, (_kind, body) in parts.items():
            put(path, body)
    return out.getvalue()


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
S = f'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="{REL}"'


def make_word(body, notes="", who=("", "")) -> bytes:
    parts = {"word/document.xml": (OPEN + "wordprocessingml.document.main+xml", f"<w:document {W}><w:body>{body}</w:body></w:document>")}
    links = []
    if notes:
        parts["word/comments.xml"] = (OPEN + "wordprocessingml.comments+xml", f"<w:comments {W}>{notes}</w:comments>")
        links.append(("word/document.xml", "rId9", "comments", "comments.xml"))
    return pack("word/document.xml", parts, links, who)


def make_excel(sheets, who=("", ""), extra=None, links=()) -> bytes:
    """sheets는 [(이름, 상태, [[값, …], …], 숨긴 줄 번호들)]"""
    parts, more, listed = {}, [], ""
    for i, (name, state, rows, shut) in enumerate(sheets, 1):
        body = ""
        for r, row in enumerate(rows, 1):
            cells = "".join(f'<c r="{chr(65 + c)}{r}" t="inlineStr"><is><t>{v}</t></is></c>' if isinstance(v, str) else f'<c r="{chr(65 + c)}{r}"><v>{v}</v></c>' for c, v in enumerate(row))
            body += f'<row r="{r}"' + (' hidden="1"' if r in shut else "") + f">{cells}</row>"
        parts[f"xl/worksheets/sheet{i}.xml"] = (OPEN + "spreadsheetml.worksheet+xml", f"<worksheet {S}><sheetData>{body}</sheetData></worksheet>")
        more.append(("xl/workbook.xml", f"rId{i}", "worksheet", f"worksheets/sheet{i}.xml"))
        listed += f'<sheet name="{name}" sheetId="{i}"' + (f' state="{state}"' if state != "visible" else "") + f' r:id="rId{i}"/>'
    parts["xl/workbook.xml"] = (OPEN + "spreadsheetml.sheet.main+xml", f"<workbook {S}><sheets>{listed}</sheets></workbook>")
    return pack("xl/workbook.xml", {**parts, **(extra or {})}, [*more, *links], who)


def sample_word() -> bytes:
    def run(text, kind="t"):
        return f"<w:r><w:{kind}>{text}</w:{kind}></w:r>"
    return make_word(f"""<w:p>{run("견적서: 창고 선반 설치")}</w:p><w:p>{run("금액은 ")}<w:del w:id="1" w:author="다온" w:date="2029-04-10T09:12:00Z">{run("최소 380만 원까지 가능", "delText")}</w:del><w:ins w:id="2" w:author="다온" w:date="2029-04-10T09:12:40Z">{run("520만 원")}</w:ins>{run("입니다.")}</w:p>""",
                     f'<w:comment w:id="3" w:author="마루" w:date="2029-04-10T10:01:00Z"><w:p>{run("깎아 달라고 하면 450까지는 바로 받으세요")}</w:p></w:comment>', ("다온", "마루"))


def sample_excel() -> bytes:
    staff = [["이름", "생년월일", "전화"], ["가람", "1990-01-02", "010-0000-1101"], ["누리", "1987-07-15", "010-0000-1102"], ["보라", "1995-11-30", "010-0000-1103"]]
    return make_excel([("부서별 인원", "visible", [["부서", "인원"], ["총무", 1], ["시설", 2]], ()), ("원본", "hidden", staff, ()), ("작업용", "veryHidden", [["급여 합계", 98_400_000]], ())], ("누리", "누리"))


def from_base64(text):
    word = re.match(r"[A-Za-z0-9+/]*", re.sub(r"^data:[^,]{0,150},|\s", "", text[:MAX_FILE]))[0]
    word = word[:-1] if len(word) % 4 == 1 else word
    return base64.b64decode(word + "=" * (-len(word) % 4))


def is_office(data: bytes) -> bool:
    """압축을 풀지 않고 이름만 본다."""
    return data[:4] == b"PK\x03\x04" and (b"[Content_Types].xml" in data[:4000] or b"[Content_Types].xml" in data[-60_000:]) and any(w in data for w in (b"word/", b"xl/", b"ppt/"))


def is_office_text(text: str) -> bool:
    if not re.match(r"\s{0,50}(?:data:application/vnd\.[\w.;=-]{1,100},)?UEsDB", text[:300]):
        return False
    return is_office(from_base64(text))


def register(app):
    @app.route("/tools/leftover", methods=["GET", "POST"])
    def left_tool():
        looked, error = None, None
        if request.method == "POST":
            sample, upload = request.form.get("sample", ""), request.files.get("file")
            try:
                if sample == "word":
                    looked = look_document(sample_word(), "견적서_최종.docx")
                elif sample == "excel":
                    looked = look_document(sample_excel(), "부서별_인원_공개용.xlsx")
                elif upload and upload.filename:
                    looked = look_document(upload.read()[:MAX_FILE], upload.filename)
                else:
                    text = request.form.get("text", "")
                    if not is_office_text(text):
                        raise ValueError("문서 파일(.docx, .xlsx, .pptx)을 고르거나, base64로 바꾼 문서(`UEsDB`로 시작)를 붙여 넣어 주세요.")
                    looked = look_document(from_base64(text))
            except ValueError as exc:
                error = str(exc)
        return render_template("left_tool.html", looked=looked, error=error)
