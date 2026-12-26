"""파일 이름 살펴보기: 올린 파일의 이름을 웹 서버, 윈도우, 브라우저가 저마다 어떻게 읽는지 한 줄씩 보여 준다.

이름만 본다. 파일을 만들거나 저장하지 않는다.
"""

import re
import unicodedata
from dataclasses import dataclass, field

from flask import render_template, request
from werkzeug.utils import secure_filename

from lab.file_tool import RUNS
from lab.name_rules import HIDDEN, TURN, apache_runs_any, apache_runs_last, apache_type, download_name, endings, nginx_runs, nginx_type, seen, windows_name
from lab.pcap_base import SEVERITY_ORDER
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_NAMES, MAX_LONG = 200_000, 40, 400
PICTURES = ("jpg", "jpeg", "png", "gif", "webp")
SETTINGS = {".htaccess": "Apache", ".user.ini": "PHP", "web.config": "IIS", ".htpasswd": "Apache"}
RUN_ENDS = {"php", "phtml", "phar", "php3", "php4", "php5", "php7", "phps", "jsp", "jspx", "asp", "aspx", "ashx", "cgi", "pl", "cfm"}
GIVEN = re.compile(r"\bfilename=(?:\"((?:[^\"\\\n]|\\.){1,2000})\"|([^\s;\"]{1,2000}))")
LISTED = re.compile(r"[^/\\=:{}<>|\t\n]{1,200}\.(?:jpe?g|png|gif|webp|pdf|docx?|xlsx?|pptx?|hwpx?|zip|txt|csv|html?|svg|php\d?|phtml|phar|jspx?|aspx?|exe|scr|bat|cmd|lnk|js|vbs)[. ]{0,3}", re.I)


@dataclass
class Name:
    shown: str
    ways: list  # (누가, 무엇으로 읽나, 위험한지, 까닭)
    checks: list  # (확인하는 방법, 통과하는지, 본 조각)
    looks: str = ""


@dataclass
class Looked:
    names: list
    findings: list
    notes: list = field(default_factory=list)


def marked(text):
    """보이지 않거나 방향을 바꾸는 문자를 이름표로 바꾼 글"""
    out = "".join(f"‹U+{ord(c):04X}›" if TURN.match(c) or HIDDEN.match(c) or unicodedata.category(c) in ("Cc", "Cf", "Cs") else c for c in text)
    return out if len(out) <= MAX_LONG else out[:MAX_LONG] + "…"


def is_names(text):
    """파일 이름만 두 줄 넘게 적은 글"""
    rows = [r.strip("\r") for r in text[:20_000].split("\n") if r.strip()]
    if not 2 <= len(rows) <= 200 or any(len(r) > 250 or re.search(r"[/=:{}<>|\t]", r) for r in rows):
        return False
    return sum(bool(LISTED.fullmatch(r)) for r in rows) >= len(rows) * 0.7


def names_in(text):
    given = [a.replace('\\"', '"') if a else b for a, b in GIVEN.findall(text)]
    return given if given else [r.rstrip("\r") for r in text.split("\n") if r.strip()]


def first_piece(name):
    pieces = name.split(".")
    return pieces[1].lower() if len(pieces) > 1 else ""


def checks_of(name):
    last = name.rpartition(".")[2].lower() if "." in name else ""
    first, low = first_piece(name), name.lower()
    held = next((f".{p}" for p in PICTURES if f".{p}" in low), "")
    return [("마지막 점 뒤를 허용 목록과 견줌", last in PICTURES, last), ("첫 점 뒤를 견줌", first in PICTURES, first), ("이름 어딘가에 `.jpg` 같은 글이 있는지", bool(held), held), ("`php`로 끝나지 않는지", last != "php", last)]


def look_names(text):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 파일 이름만 한 줄에 하나씩 넣어 주세요.")
    names = names_in(text)
    if not names:
        raise ValueError("파일 이름을 한 줄에 하나씩 넣어 주세요.")
    look = Look()
    for name in names[:MAX_NAMES]:
        look.name(name[:2000])
    notes = [f"이름이 많아 앞의 {MAX_NAMES}개만 보았습니다."] if len(names) > MAX_NAMES else []
    return Looked(look.names, sorted(look.findings, key=lambda f: SEVERITY_ORDER.index(f.severity)), notes)


class Look:
    def __init__(self):
        self.names, self.findings = [], []

    def tell(self, severity, title, proof, why, fix, good=""):
        one = next((f for f in self.findings if f.title == title), None)
        if not one:
            self.findings.append(one := Finding(severity, title, [], why, fix, good))
        if len(one.proof) < 10 and proof not in one.proof:
            one.proof.append(proof)

    def name(self, name):
        shown = marked(name)
        any_, last_, ngx = apache_runs_any(name), apache_runs_last(name), nginx_runs(name)
        a_type, n_type = apache_type(name), nginx_type(name)
        windows, notes = windows_name(name)
        saved = download_name(name)
        ways = [("Apache가 보내는 종류", a_type or "모름", a_type in ("text/html", "image/svg+xml", "application/xhtml+xml"), "아는 확장자 가운데 가장 뒤의 것을 봅니다. 모르는 확장자는 건너뜁니다."),
                ("Apache, `AddHandler ... .php`", "PHP로 실행" if any_ else "실행 안 함", any_, "가운데에 있어도 `.php`가 하나라도 있으면 실행합니다. 옛 안내 글에 흔한 설정입니다."),
                ("Apache, `FilesMatch \"\\.php$\"`", "PHP로 실행" if last_ else "실행 안 함", last_, "데비안과 우분투의 꾸러미가 쓰는 설정입니다. 마지막 확장자가 소문자 `php`, `phtml`, `phar`일 때만입니다."),
                ("nginx가 보내는 종류", n_type or "모름", n_type in ("text/html", "image/svg+xml", "application/xhtml+xml"), "마지막 점 뒤만 봅니다."), ("nginx, `location ~ \\.php$`", "PHP로 실행" if ngx else "실행 안 함", ngx, "소문자 `.php`로 끝날 때만입니다."),
                ("윈도우에 저장하면", marked(windows) if windows is not None else "만들 수 없음", windows is not None and windows != name, " ".join(notes) or "그대로 저장합니다."),
                ("크롬으로 내려받으면", marked(saved), False, "쓸 수 없는 문자와 보이지 않는 문자를 `_`로 바꾸고, 앞뒤의 점을 뗍니다." if saved != name else "그대로 저장합니다."),
                ("`secure_filename`을 거치면", secure_filename(name)[:MAX_LONG] or "(빈 이름)", False, "플라스크에서 흔히 쓰는 함수입니다. 폴더와 한글을 없앨 뿐, 확장자는 확인하지 않습니다.")]
        looks = seen(name) if "\u202e" in name else ""
        self.names.append(Name(shown, ways, checks_of(name), marked(looks)))
        self.judge(name, shown, any_, last_ or ngx, windows, looks, a_type, n_type)

    def judge(self, name, shown, any_, last_, windows, looks, a_type, n_type):
        ends = endings(name)
        end = ends[-1] if ends else ""
        if "\u202e" in name:
            self.tell(HIGH, "보이는 이름과 진짜 이름이 다름", f"{shown}   눈에는: {marked(looks)}", "`U+202E`는 뒤의 글자를 오른쪽에서 왼쪽으로 뒤집어 보여 줍니다. 아랍어 같은 글을 위한 문자이지만 확장자를 속이는 데 쓰입니다. 컴퓨터는 뒤집기 전의 이름으로 엽니다.",
                      "방향을 바꾸는 문자가 든 이름은 받지 않습니다. 받은 사람은 이름이 아니라 파일의 종류를 보고 엽니다.", "if any(unicodedata.category(c) in (\"Cc\", \"Cf\") for c in name):\n    abort(400)")
        elif HIDDEN.search(name) or TURN.search(name):
            self.tell(MIDDLE, "보이지 않는 문자가 든 이름", shown, "눈에는 같아 보이는 두 이름이 서로 다른 파일이 됩니다. 이름으로 거르는 규칙도 비켜 갑니다.", "보이지 않는 문자를 지우거나 그런 이름을 받지 않습니다.")
        if ".." in re.split(r"[/\\]", name):
            self.tell(HIGH, "폴더 밖으로 나가는 이름", shown, "이름을 폴더 뒤에 이어 붙이면 정해진 곳 밖에 파일이 생깁니다. 윈도우 서버에서는 `\\`도 폴더의 구분입니다.", "받은 이름은 화면에 보여 줄 때만 쓰고, 저장할 이름은 새로 짓습니다.")
        if re.split(r"[/\\]", name)[-1].lower() in SETTINGS or windows and windows.lower() in SETTINGS:
            self.tell(HIGH, "서버의 설정이 되는 이름", shown, "올린 폴더에 이 이름으로 저장되면 웹 서버가 그 폴더의 설정으로 읽습니다. 그림을 PHP로 실행하게 바꿀 수도 있습니다.", "점으로 시작하는 이름과 `web.config`를 받지 않습니다. Apache는 올린 폴더에 `AllowOverride None`을 둡니다.")
        if last_ or end in RUN_ENDS:
            self.tell(HIGH, "서버가 실행할 수 있는 확장자", shown, "이 이름 그대로 웹에서 열리는 폴더에 저장하면 서버가 내용을 코드로 실행할 수 있습니다." + (" 대문자가 섞이면 Apache의 `AddHandler`와 윈도우 서버에서만 실행됩니다." if end == "php" and not last_ else ""),
                      "허용한 확장자만 받고, 서버가 지은 이름으로 웹 폴더 밖에 저장합니다.", 'ext = Path(name).suffix.lower()\nif ext not in {".jpg", ".png", ".pdf"}:\n    abort(400)\nsaved = f"{uuid.uuid4().hex}{ext}"')
        elif any_:
            self.tell(MIDDLE, "가운데에 숨은 실행 확장자", shown, "마지막 확장자만 보는 확인은 통과하지만, `AddHandler`나 `AddType`으로 `.php`를 정한 Apache는 가운데의 것도 보고 실행합니다.", "저장할 때 이름을 새로 짓습니다. Apache의 설정은 `FilesMatch`로 바꿉니다.", '<FilesMatch "\\.php$">\n    SetHandler application/x-httpd-php\n</FilesMatch>')
        flat = (windows or "").rpartition(".")[2].lower()
        if windows and windows != name and flat != name.rpartition(".")[2].lower() and (flat in RUN_ENDS or RUNS.search(windows)):
            self.tell(HIGH, "윈도우에 저장하면 달라지는 확장자", f"{shown}   저장된 이름: {marked(windows)}", "확인할 때는 다른 확장자였는데, 윈도우가 끝의 점과 빈칸이나 `:` 뒤를 떼어 내면서 실행되는 파일이 됩니다.", "이름을 고친 뒤에 확장자를 확인합니다. 새로 지은 이름을 쓰면 걱정이 없습니다.")
        elif windows is None:
            self.tell(LOW, "윈도우에서 만들 수 없는 이름", shown, "윈도우 서버에서는 저장이 실패하거나 멈추고, 압축으로 내려받은 사람은 풀지 못합니다.", "저장할 이름은 새로 짓고, 보여 줄 이름에서도 이런 문자를 바꿉니다.")
        if RUNS.search(name) and not last_ and end not in RUN_ENDS:
            more = len(ends) > 1 and ends[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "hwp", "hwpx", "jpg", "jpeg", "png", "txt", "zip")
            self.tell(HIGH if more else MIDDLE, "문서인 척하는 실행 파일" if more else "누르면 실행되는 파일", shown, f"윈도우 탐색기는 처음에 아는 확장자를 숨기므로 `.{end}`가 보이지 않습니다. 앞의 확장자만 보고 문서로 압니다." if more else "내려받은 사람이 누르면 프로그램이나 스크립트가 돕니다.", "실행되는 확장자를 받지 않습니다. 탐색기에서 파일 확장명 보기를 켭니다.")
        page = {"text/html", "image/svg+xml", "application/xhtml+xml"}
        if not any_ and not last_ and (a_type in page or n_type in page):
            self.tell(MIDDLE, "브라우저가 페이지로 여는 이름", f"{shown}   Apache: {a_type or '모름'}, nginx: {n_type or '모름'}", "안에 든 스크립트가 이 사이트의 힘으로 돕니다. Apache는 모르는 확장자를 건너뛰므로 `a.html.abc`도 페이지로 보냅니다.", "내려받게만 하거나 다른 도메인에서 줍니다. 받은 파일을 여는 방법 도구에서 응답을 확인할 수 있습니다.", "Content-Disposition: attachment\nX-Content-Type-Options: nosniff")


SAMPLE = """\
가족사진.jpg
photo.php.jpg
photo.jpg.php
avatar.PHP
note.html.abc
지원서_\u202efdp.scr
invoice.pdf.exe
shell.php.
..\\..\\web.config
.htaccess
"""


def register(app):
    @app.route("/tools/filename", methods=["GET", "POST"])
    def filename_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_names(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("filename_tool.html", looked=looked, error=error, text=text)
