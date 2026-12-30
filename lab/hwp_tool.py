"""한글 문서(.hwpx, .hwp) 살펴보기: 받은 문서가 위험한지와, 보낼 문서에 무엇이 남아 있는지 본다.

파일은 저장하지 않고 스크립트도 실행하지 않는다. 남은 글은 낱말의 첫 글자만 보여 준다.
"""

import base64
import io
import re
import struct
import zipfile
from dataclasses import dataclass, field

from flask import render_template, request

from lab.hwp_read import is_hwp, is_hwpx, read_paper
from lab.left_tool import PATH, from_base64
from lab.mail_check import MACRO, RUNS, SHARE, Mail, check_link, safe_link
from lab.ole_read import MAGIC, Ole
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.pdf_tool import safe, veil
from lab.ssh_tool import Finding

MAX_FILE = 60_000_000
SCRIPT_NOTE = re.compile(r"/\*[^*]{0,20000}\*/|//[^\n]{0,20000}")
EMPTY = re.compile(r"function\s{1,20}(On\w{1,80})\s{0,20}\([^()\n]{0,200}\)\s{0,50}\{\s{0,200}\}")
SETUP = re.compile(r"var\s{1,20}\w{1,80}\s{0,5}=\s{0,5}(?:XHwpDocuments|Documents\.Active_XHwpDocument|Document\.XHwpForm\w{1,40}\.ItemFromName\(\"[^\"\n]{0,100}\"\))\s{0,5};?")
ITSELF = re.compile(r"function\s{1,20}(OnDocument_(?:Open|New)|OnDocument\w{0,40})\s{0,20}\(")
DANGER = re.compile(r"(?i)ActiveXObject|WScript|Shell\.Application|ADODB|XMLHTTP|powershell|cmd(?:\.exe)?\b|\.Exec\(|CreateObject|\beval\(|unescape\(|fromCharCode|FileSystemObject|URLDownload|ExecuteGlobal")
CHECK = "한글의 **보안 → 개인 정보 찾아서 보호**와 **문서 정보**에서 살펴보고, 원본은 남겨 둔 채 복사본에서 지웁니다."
REMAKE = '''import re, zipfile

with zipfile.ZipFile("원본.hwpx") as old, zipfile.ZipFile("보낼것.hwpx", "w", zipfile.ZIP_DEFLATED) as new:
    for part in old.infolist():
        data = old.read(part)
        if part.filename == "Preview/PrvText.txt":
            data = b""  # 옛 글이 남은 미리 보기를 비운다. 그림(PrvImage.png)도 따로 봐야 한다
        new.writestr(part, data, compress_type=part.compress_type)'''


@dataclass
class Looked:
    parts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    links: list = field(default_factory=list)
    script: str = ""
    notes: list = field(default_factory=list)


def squeeze(text):
    return re.sub(r"[\W_]+", "", text)


def old_preview(preview, text):
    """미리 보기에는 있는데 본문에는 없는 글 조각들."""
    body, out = squeeze(text), []
    for piece in re.split(r"[\r\n<>]+", preview[:20_000]):
        word = squeeze(piece)
        if len(word) < 6 or word in body or len(re.findall(r"[가-힣A-Za-z0-9]", word)) < len(word) * 0.6:  # 짧거나, 같거나, 글자가 깨진 것
            continue
        # 쪽 번호나 각주가 끼어 조금 다른 것은 같은 글로 본다
        bits = {word[i:i + 4] for i in range(len(word) - 3)}
        if sum(b in body for b in bits) < len(bits) * 0.4:
            out.append(piece.strip())
    return out


def native_name(data):
    """OLE 꾸러미(Ole10Native)에 든 파일의 이름과 앞부분."""
    if len(data) < 8 or data[4:6] != b"\x02\0":  # 꾸러미가 아니라 그림이나 표의 자료
        return "", b""
    bits = data[6:3000].split(b"\0")
    name = (bits[0] if bits else b"").decode("cp949", "replace")
    at = data.find(b"MZ", 6, 5000)
    return name, data[at:at + 2] if at > 0 else b""


class Look:
    def __init__(self, data, name=""):
        self.paper, self.out = read_paper(data), Looked()
        p, out = self.paper, self.out
        out.parts = [("파일의 이름", clean(name, 200) or "(붙여 넣음)"), ("종류", f"{p.kind}, {len(data):,}바이트")]
        out.parts += [(label, safe(value, 200)) for label, value in p.info[:12]]
        self.look_received()
        self.look_left()
        if p.locked:
            out.notes.append(f"{', '.join(p.locked)}이(가) 걸려 있어 본문은 읽지 못했습니다. 아래의 결과는 잠기지 않은 부분만 본 것입니다.")
        if p.skipped and not p.locked:
            out.notes.append("읽지 못한 부분: " + ", ".join(clean(s, 60) for s in p.skipped[:5]))
        out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))

    def add(self, severity, title, proof, why, fix, good=""):
        self.out.findings.append(Finding(severity, title, proof, why, fix, good))

    # ---- 받은 문서가 위험한지 ----

    def look_received(self):
        p = self.paper
        code = SCRIPT_NOTE.sub("", p.script[:300_000])
        rest = SETUP.sub("", EMPTY.sub("", code)).strip()
        if rest:
            self.out.script = safe_lines(rest)
            bad, itself = DANGER.search(rest), ITSELF.search(rest)
            if bad:
                self.add("높음", "컴퓨터의 다른 것을 다루는 스크립트가 있음", [f"{bad[0]}" + (f", {itself[1]}에서 저절로 실행" if itself else "")], "한글 문서에도 자바스크립트로 쓴 매크로가 들어갑니다. 문서를 꾸미는 데에는 이런 기능이 필요하지 않습니다.", "열지 않습니다. 이미 열었다면 '실행 안 함'을 골랐는지 확인하고, 골랐던 것이 기억나지 않으면 백신으로 검사합니다. 한글의 **도구 → 스크립트 매크로 → 보안 설정**을 '높음'으로 둡니다.")
            else:
                self.add("중간" if itself else "낮음", "스크립트가 있음", [f"{itself[1]}에서 저절로 실행" if itself else "단추를 누를 때 실행"], "입력 칸을 다루는 서식에도 쓰지만, 문서를 열 때 사람이 모르는 일을 하게 만들 수도 있습니다. 아래에 내용을 적어 두었습니다.", "보낸 사람이 만든 서식인지 확인합니다. 읽기만 할 문서라면 스크립트를 실행하지 않습니다.")
        for name, data in p.objects[:200]:
            self.look_object(name, data)
        mail = Mail()
        for shown, target in list(dict.fromkeys(p.links))[:300]:
            if target.startswith("?") or not target:  # 문서 안의 자리
                continue
            target = re.sub(r"[)\]”’」가-힣]{1,20}\Z", "", target)
            path = target.partition("|")[0]
            if re.fullmatch(r"(?i)(?:file:/{2,3}|https?://)?javascript:(?:;|void\(0\);?)?", path):  # 웹에서 옮겨 온 빈 링크
                continue
            if SHARE.match(path):
                self.add("높음", "누르면 윈도우 로그인이 나가는 링크", [safe_link(path)], "웹이 아니라 남의 파일 서버를 가리킵니다. 윈도우는 그 서버에 접속하면서 지금 로그인한 사람의 정보를 저절로 보냅니다.", "누르지 않습니다. 방화벽에서 인터넷으로 나가는 445번을 막습니다.")
            elif RUNS.search(path) and not re.match(r"(?i)https?://[^/]+/?\Z", path):
                self.add("높음", "누르면 프로그램이나 명령이 실행되는 링크", [safe(path, 200)], "글자나 그림을 누르면 이 파일이 실행됩니다. 문서와 함께 받은 파일이나, 문서를 열 때 임시 폴더에 풀린 파일을 실행하게 할 때 이렇게 합니다.", "누르지 않습니다. 글이 온통 '여기를 눌러 보라'는 내용이면 지웁니다.")
            elif not re.match(r"[A-Za-z]:[\\/]", path):
                check_link(shown, target if re.match(r"(?i)[a-z][a-z0-9+.-]*:", target) else "http://" + target, mail, lambda severity, title, line, why, fix: self.add(severity, title, [safe(line)], why, fix))
        self.out.links = [(safe(shown, 100), safe(url, 200), differs) for shown, url, differs in mail.links[:60]]
        far = [x for x in p.outside if re.match(r"(?i)(?:https?|ftp|file):|\\\\", x)]
        if far:
            self.add("중간", "열면 바깥에서 가져오는 그림이 있음", [safe_link(x) for x in far[:5]], "문서를 열 때 그 서버에 접속하므로, 언제 어디서 열었는지 알려집니다.", "모르는 사람이 보낸 것이면 인터넷을 끊고 열거나 열지 않습니다.")

    def look_object(self, name, data):
        if data[:4] == b"%!PS" or data[:4] == b"\xc5\xd0\xd3\xc6" or re.search(r"(?i)\.e?ps\Z", name):
            self.add("높음", "EPS 그림이 있음", [clean(name, 80)], "EPS는 그림이 아니라 실행되는 코드(포스트스크립트)입니다. 옛 한글이 이것을 그리는 프로그램의 구멍(CVE-2017-8291)을 노린 공격 메일이 많았습니다.", "열지 않습니다. 한글을 최신으로 올립니다. 새 판은 EPS를 그리지 않습니다.")
            return
        box = data[4:] if data[4:12] == MAGIC else data
        if not box.startswith(MAGIC):
            return
        try:
            ole = Ole(box)
        except (ValueError, struct.error, IndexError):
            return
        for path in ole.entries:
            if path[-1] == "\x01Ole10Native":
                inner, start = native_name(ole.read(path)[:20_000])
                if not inner and not start:
                    continue
                runs = bool(RUNS.search(inner)) or start == b"MZ"
                self.add("높음" if runs or MACRO.search(inner) else "중간", "문서 안에 실행되는 파일이 들어 있음" if runs else "문서 안에 다른 파일이 들어 있음", [f"{clean(name, 60)}: {clean(inner, 120) or '이름 없음'}"], "그 자리를 두 번 누르면 파일이 열립니다. 문서를 여는 것만으로 임시 폴더에 풀리기도 해서, 링크가 그 자리를 가리키게 만드는 공격이 있었습니다.", "누르지 않습니다. 필요한 파일이면 따로 보내 달라고 합니다.")

    # ---- 보낼 문서에 남은 것 ----

    def look_left(self):
        p = self.paper
        if p.deleted:
            who = ", ".join(dict.fromkeys(safe(w, 40) for w, _t, _x in p.deleted if w))
            self.add("높음", "지운 글이 변경 내용으로 남아 있음", [f"{(safe(w, 40) + ' ') if w else ''}{t}: {veil(x)}".strip(": ") for w, t, x in p.deleted[:8]], f"변경 내용 추적을 켜고 지운 글은 화면에서만 사라집니다{'. 지운 사람과 때도 함께 갑니다' if who else ''}. '최종본만 보기'는 보는 방법을 바꿀 뿐입니다.", "**검토 → 변경 내용 적용**을 모두 마친 뒤 추적을 끄고 저장합니다.")
        elif p.inserted:
            self.add("낮음", "받아들이지 않은 고침이 남아 있음", [f"더한 곳 {p.inserted}곳"], "누가 언제 어디를 고쳤는지가 함께 갑니다.", "**검토 → 변경 내용 적용**을 모두 마친 뒤 저장합니다.")
        if p.memos:
            self.add("중간", "메모가 남아 있음", [f"{(safe(w, 40) + ' ') if w else ''}{t}: {veil(x)}".strip(": ") for w, t, x in p.memos[:8]], "메모를 숨기고 저장해도 파일에는 그대로 있습니다. 받은 사람의 화면에서는 처음부터 보일 수도 있습니다.", "**입력 → 메모 → 모두 지우기**를 한 뒤 저장합니다.")
        if said := [x for x in p.comments if x]:
            self.add("중간", "숨은 설명이 남아 있음", [veil(x) for x in said[:8]], "숨은 설명은 화면에도 종이에도 나오지 않습니다. '보기 → 조판 부호'를 켜야 자리가 보여서 잊고 보내기 쉽습니다.", "**편집 → 찾기 → 조판 부호 찾기**에서 '숨은 설명'을 찾아 지웁니다.")
        if p.history:
            self.add("높음", "옛 판이 파일 안에 남아 있음", [f"문서 이력 {p.history}개"], "문서 이력 관리로 저장한 옛 판을 받은 사람이 골라 열 수 있습니다. 지운 내용이 그대로 있습니다.", "**파일 → 문서 이력 관리**에서 이력을 지우거나, 새 문서에 붙여 넣어 저장합니다.")
        if not p.locked and p.text.strip() and (old := old_preview(p.preview, p.text + "".join(x for _w, _t, x in p.deleted + p.memos) + "".join(p.comments))):
            self.add("중간", "미리 보기에 본문과 다른 글이 있음", [veil(x) for x in old[:6]], "한글 문서에는 탐색기에서 보여 줄 첫 쪽의 글과 그림이 따로 들어 있습니다. 한글에서 저장하면 새로 만들지만, **프로그램으로 본문만 바꾼 문서**에는 서식의 본보기나 앞사람의 글이 남습니다.", "한글에서 한 번 열어 다시 저장합니다. 프로그램으로 만든다면 `Preview` 폴더의 글과 그림도 함께 바꾸거나 비웁니다.", REMAKE)
        if p.crops:
            self.add("중간", "잘라 낸 그림의 나머지가 남아 있음", [f"{clean(n, 60) or '그림'}: {share}%만 보임" for n, share in p.crops[:8]], "그림을 자르면 화면에서만 안 보입니다. 받은 사람이 '그림 자르기'를 되돌리면 전체가 나옵니다.", "**그림 → 줄이기 → 잘린 영역 지우기**를 한 뒤 저장합니다.")
        spots = [x for x in p.outside if PATH.search(x)] + [t for _s, t in p.links if re.match(r"[A-Za-z]:[\\/]", t)]
        if m := re.search(r"(?i)\\Users\\([^\\]{1,60})\\", p.folder):
            spots.append("C" + p.folder if p.folder.startswith(":") else p.folder)
        elif PATH.search(p.folder):
            spots.append(p.folder)
        if spots:
            self.add("낮음", "저장한 컴퓨터의 폴더 이름이 남아 있음", [safe(re.sub(r"(?i)(\\Users\\[^\\])[^\\]*", r"\1●●●", x), 200) for x in dict.fromkeys(spots)][:5], "윈도우의 사용자 이름이나 회사의 폴더 구조가 드러납니다. 이름을 밝히지 않은 글이라면 누가 썼는지 짐작하게 합니다.", "이름을 밝히지 않을 글이면 새 문서에 글만 붙여 넣어 다른 계정에서 저장하거나, PDF로 만든 뒤 문서 정보를 지웁니다.")
        who = {label: value for label, value in p.info if label in ("만든 사람", "마지막에 고친 사람")}
        if who:
            self.add("낮음", "만든 사람이 적혀 있음", [f"{k}: {safe(v, 80)}" for k, v in who.items()], "이름을 밝히지 않고 내는 제보나 심사용 원고라면 이것만으로 누구인지 드러납니다.", CHECK)


def safe_lines(code):
    return "\n".join(safe(row, 200) for row in code.split("\n") if row.strip())[:6000]


def look_paper(data, name=""):
    look = Look(data[:MAX_FILE], name)
    joined = {}
    for f in look.out.findings:  # 같은 문제는 하나로 묶는다
        if f.title in joined:
            joined[f.title].proof += [x for x in f.proof if x not in joined[f.title].proof][:max(0, 8 - len(joined[f.title].proof))]
        else:
            joined[f.title] = f
    look.out.findings = list(joined.values())
    return look.out


def is_paper(data: bytes) -> bool:
    return isinstance(data, bytes) and (is_hwpx(data) or is_hwp(data))


def is_paper_text(text: str) -> bool:
    return bool(re.match(r"\s{0,50}(?:data:application/[\w.+;=-]{1,100},)?(?:UEsDB|0M8R4KGx)", text[:300])) and is_paper(from_base64(text))


# ---- 연습용 문서 ----

SPACE = " ".join(f'xmlns:{k}="http://www.hancom.co.kr/hwpml/2011/{v}"' for k, v in (("hp", "paragraph"), ("hs", "section"), ("hh", "head"), ("hc", "core")))


def make_paper(body, head="", preview="", who="", extra=None) -> bytes:
    """body는 문단들의 XML. 연습에 필요한 칸만 담은 .hwpx."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as box:
        box.writestr("mimetype", "application/hwp+zip", zipfile.ZIP_STORED)
        box.writestr("version.xml", '<hv:HCFVersion xmlns:hv="http://www.hancom.co.kr/hwpml/2011/version" application="연습용" appVersion="1"/>')
        box.writestr("Contents/content.hpf", f'<opf:package xmlns:opf="http://www.idpf.org/2007/opf/"><opf:metadata><opf:title>{""}</opf:title><opf:meta name="creator" content="text">{who}</opf:meta></opf:metadata></opf:package>')
        box.writestr("Contents/header.xml", f"<hh:head {SPACE}>{head}</hh:head>")
        box.writestr("Contents/section0.xml", f"<hs:sec {SPACE}>{body}</hs:sec>")
        box.writestr("Preview/PrvText.txt", preview)
        for name, data in (extra or {}).items():
            box.writestr(name, data)
    return out.getvalue()


def line(inner):
    return f'<hp:p><hp:run charPrIDRef="0">{inner}</hp:run></hp:p>'


def memo(who, when, text):
    return f'<hp:ctrl><hp:fieldBegin id="9" type="MEMO"><hp:parameters><hp:stringParam name="Author">{who}</hp:stringParam><hp:stringParam name="CreateDateTime">{when}</hp:stringParam></hp:parameters><hp:subList>{line(f"<hp:t>{text}</hp:t>")}</hp:subList></hp:fieldBegin></hp:ctrl><hp:ctrl><hp:fieldEnd beginIDRef="9"/></hp:ctrl>'


def link(target, shown):
    return f'<hp:ctrl><hp:fieldBegin id="7" type="HYPERLINK"><hp:parameters><hp:stringParam name="Path">{target}</hp:stringParam></hp:parameters></hp:fieldBegin></hp:ctrl><hp:t>{shown}</hp:t><hp:ctrl><hp:fieldEnd beginIDRef="7"/></hp:ctrl>'


CHANGES = '<hh:trackChanges><hh:trackChange type="Delete" date="{when}" authorID="1" id="1"/></hh:trackChanges><hh:trackChangeAuthors><hh:trackChangeAuthor name="{who}" id="0"/></hh:trackChangeAuthors>'


def sample_send() -> bytes:
    body = line("<hp:t>알림: 마을 도서관 자리 배정 결과</hp:t>") + line('<hp:t>배정된 사람: 보라<hp:deleteBegin Id="1" TcId="1"/> (기다리던 가람은 소득이 넘어 뺌)<hp:deleteEnd Id="1" TcId="1"/></hp:t>' + memo("다온", "2029-04-16T09:20:00Z", "가람 님에게는 전화로만 알리세요"))
    return make_paper(body, CHANGES.format(when="2029-04-16T09:12:00Z", who="다온"), "알림: 마을 도서관 자리 배정 결과\r\n배정된 사람: 나래, 전화 010-0000-2231\r\n", "다온")


def sample_get() -> bytes:
    script = 'var Documents = XHwpDocuments;\nfunction OnDocument_Open()\n{\n\tvar shell = new ActiveXObject("WScript.Shell");\n\t// 연습용이라 실행할 것은 적지 않았다\n}\n'
    body = line("<hp:t>[보안 문서] 내용을 보려면 아래를 누르세요.</hp:t>") + line(link("..\\..\\AppData\\Local\\Temp\\view.vbs", "문서 보기")) + line(link("https://hometax.go.kr.paper-view.example/login", "https://www.hometax.go.kr"))
    return make_paper(body, preview="[보안 문서] 내용을 보려면 아래를 누르세요.", who="user", extra={"Scripts/sourceScripts.js": script.encode("utf-16-le")})


def register(app):
    @app.route("/tools/hangul", methods=["GET", "POST"])
    def hwp_tool():
        looked, error = None, None
        if request.method == "POST":
            sample, upload = request.form.get("sample", ""), request.files.get("file")
            try:
                if sample == "send":
                    looked = look_paper(sample_send(), "자리배정_공고.hwpx")
                elif sample == "get":
                    looked = look_paper(sample_get(), "소명자료_요청.hwpx")
                elif upload and upload.filename:
                    looked = look_paper(upload.read()[:MAX_FILE], upload.filename)
                else:
                    text = request.form.get("text", "")
                    if not is_paper_text(text):
                        raise ValueError("한글 문서(.hwpx, .hwp)를 고르거나, base64로 바꾼 문서를 붙여 넣어 주세요.")
                    looked = look_paper(from_base64(text))
            except ValueError as exc:
                error = str(exc)
        return render_template("hwp_tool.html", looked=looked, error=error)
