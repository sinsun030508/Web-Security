"""같은 CSV를 다르게 읽는 프로그램들: CSV를 넣으면 여섯 라이브러리가 줄과 칸을 어떻게 나누는지 보여 준다.

칸이 달라지는 줄과 그 까닭을 짚는다. 넣은 것은 저장하지 않고, 비밀 값은 가린다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.csv_rules import PROGRAMS, Refused, papa_delimiter, papa_ending, read
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_LINES, MAX_SHOWN = 20_000, 500, 30
SECRET = re.compile(r"(?i:pass(?:word|wd)?|secret|token|api_?key|비밀번호|암호|주민)")
FORMULA = re.compile(r"[=+@\t\r]|-(?!\d[\d,.]*$)")
NAMES = {",": "쉼표", "\t": "탭", "|": "`|`", ";": "`;`", "\x1e": "0x1E", "\x1f": "0x1F"}


@dataclass
class Told:
    who: str
    lib: str
    ok: bool
    what: str


@dataclass
class Looked:
    told: list = field(default_factory=list)
    rows: list = field(default_factory=list)  # (몇 번째 줄, [(프로그램 이름, [칸])])
    findings: list = field(default_factory=list)
    same: int = 0


def tidy(rows):
    """빈 줄과 빈 값의 표시만 다른 것은 같게 본다."""
    out = [["" if cell is None else cell for cell in row] for row in rows]
    return [row for row in out if row not in ([], [""])]


def look_csv(text):
    if len(text) > MAX_TEXT or len(re.findall(r"\r\n|\r|\n", text)) > MAX_LINES:
        raise ValueError(f"{MAX_TEXT:,}글자, {MAX_LINES}줄까지 볼 수 있습니다.")
    if not re.search(r"[,;\t|]", text):
        raise ValueError("쉼표로 나눈 줄이 없습니다. 예) `이름,등급`")
    looked, got, stops = Looked(), {}, {}
    for name, (who, lib) in PROGRAMS.items():
        try:
            got[name] = tidy(read(name, text))
            looked.told.append(Told(who, lib, True, f"{len(got[name])}줄"))
        except Refused as exc:
            stops[name] = f"{exc.line}행 {exc}"
            looked.told.append(Told(who, lib, False, stops[name]))
    secret = bool(SECRET.search(text))
    longest = max((len(rows) for rows in got.values()), default=0)
    for i in range(longest):
        told = {}
        for name, rows in got.items():
            told.setdefault(tuple(rows[i]) if i < len(rows) else None, []).append(name)
        if len(told) == 1:
            looked.same += 1
        elif len(looked.rows) < MAX_SHOWN:
            looked.rows.append((i + 1, [(names(who), ["없음"] if cells is None else [show(c, covered(secret, n, c)) for n, c in enumerate(cells[:20])]) for cells, who in told.items()]))
    find(looked, text, got, stops, secret)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def names(keys):
    return ", ".join(PROGRAMS[k][1] for k in keys)


def covered(secret, place, cell):
    """비밀번호가 든 파일은 칸이 밀릴 수 있으므로, 첫 칸과 머리글만 보여 준다."""
    return secret and not SECRET.fullmatch(cell) and (place > 0 or bool(SECRET.search(cell)))


def show(cell, secret=False):
    text = clean(cell.replace("\r", "↵").replace("\n", "↵").replace("\ufeff", "[BOM]"), 60)
    return "****" if secret and cell or hide(text) != text else text


def find(looked, text, got, stops, secret):
    def add(severity, title, proof, why, fix):
        if proof:
            looked.findings.append(Finding(severity, title, proof[:12], why, fix, ""))

    lines = re.split(r"\r\n|\r|\n", text)

    def rows_with(pattern):
        return [f"{no}행" if secret else f"{no}행 {show(line)}" for no, line in enumerate(lines, 1) if re.search(pattern, line)]

    shapes = {name: [len(row) for row in rows] for name, rows in got.items()}
    split = any(cells for _no, cells in looked.rows)
    slashed = rows_with(r'\\"')
    if slashed and "php" in got and got["php"] != next((got[n] for n in ("py", "pp", "go", "rb", "cc") if n in got), got["php"]):
        add(HIGH, "`\\\"`에서 칸이 갈림", slashed, "PHP는 따옴표 안의 `\\\"`에서 칸을 닫지 않고, 다른 프로그램은 닫습니다. 사람이 브라우저나 엑셀에서 확인한 칸과 서버가 쓰는 칸이 달라져서, 금액이나 등급을 다른 값으로 바꿔 넣을 수 있습니다.", "PHP의 `fgetcsv`에 `escape: ''`를 적습니다. 확인한 화면이 읽은 값을 그대로 서버에 넘기거나, 서버가 읽은 값을 보여 주고 확인받습니다.")
        slashed = True
    else:
        slashed = False
    newline = papa_ending(text.removeprefix("\ufeff"))
    delim = papa_delimiter(text.removeprefix("\ufeff"), newline)
    if delim != ",":
        add(HIGH if "," in text else MIDDLE, "나누는 기호를 다르게 고름", [f"Papa Parse 5: {NAMES[delim].strip('`')}", f"나머지: {NAMES[',']}"], "Papa Parse는 앞의 열 줄을 보고 칸 수가 가장 고른 기호를 스스로 고릅니다. 다른 라이브러리는 기본으로 쉼표만 봅니다. 엑셀은 컴퓨터의 지역 설정을 따릅니다. 값에 `;`나 `|`를 넣은 사람이 고르는 기호를 바꿀 수도 있습니다.", "읽는 쪽마다 나누는 기호를 정해 적습니다. Papa Parse는 `delimiter: \",\"`입니다.")
    alone = re.search(r"\r(?!\n)", text)
    if alone and split:
        add(MIDDLE, "`\\r`에서 줄이 갈림", [f"{text.count(chr(10), 0, alone.start()) + 1}행   `\\n` 없이 `\\r`만 있음".replace("`", "")], "파이썬과 Commons CSV는 `\\r` 하나도 줄바꿈으로 보고, Go와 PHP는 칸의 글자로 봅니다. 한 줄로 확인한 것이 두 줄이 될 수 있습니다.", "받을 때 `\\r`이 따로 있으면 거절하거나, 먼저 모두 `\\n`으로 바꿉니다.")
    if text.startswith("\ufeff"):
        add(MIDDLE, "첫 칸의 이름에 BOM이 붙음", ["첫 글자가 U+FEFF"], "엑셀이 저장한 UTF-8 CSV의 앞에는 보이지 않는 글자가 있습니다. Papa Parse만 떼고, 나머지는 첫 칸 이름의 일부로 봅니다. `row[\"id\"]`가 없다고 나와서 확인을 건너뛰는 일이 생깁니다. 첫 칸이 따옴표로 시작하면 거절하는 곳도 있습니다.", "읽기 전에 뗍니다. 파이썬은 `encoding=\"utf-8-sig\"`, 루비는 `BOM|utf-8`로 엽니다.")
    wide = {name: s for name, s in shapes.items() if len(set(s)) > 1}
    if wide:
        name = next(iter(wide))
        odd = [f"{i}번째 줄 {n}칸 (첫 줄 {wide[name][0]}칸)   {PROGRAMS[name][1]}" for i, n in enumerate(wide[name], 1) if n != wide[name][0]]
        add(MIDDLE, "칸 수가 다른 줄이 있음", odd, "Go만 거절하고 나머지는 그대로 돌려줍니다. 머리글과 짝을 지으면 모자란 칸은 빈 값이 되고, 남는 칸은 버리거나 앞 칸이 밀립니다.", "칸 수가 머리글과 다르면 그 파일을 통째로 거절합니다.")
    if stops and got:
        why = {}
        for name, reason in stops.items():
            why.setdefault(f"거절   {reason}", []).append(name)
        add(MIDDLE, "받는 곳과 거절하는 곳이 갈림", [f"받음   {names(got)}"] + [f"{k}   {names(v)}" for k, v in why.items()], "어긋난 따옴표를 만났을 때 파이썬, PHP, Papa Parse는 짐작해서 이어 읽고, 나머지는 멈춥니다. 짐작한 결과도 서로 다릅니다. Papa Parse는 `errors`에 적어 두기만 합니다.", "읽지 못하면 거절합니다. 파이썬은 `strict=True`를 적고, Papa Parse는 `errors`가 비었는지 봅니다.")
    if split and not slashed and not alone and delim == "," and len(got) > 1:
        add(MIDDLE, "같은 줄을 다른 칸으로 읽음", [f"{no}번째 줄   {len(told)}가지" for no, told in looked.rows], "따옴표가 칸의 맨 앞이 아니거나, 닫는 따옴표 뒤에 글자나 빈칸이 있으면 프로그램마다 다르게 읽습니다.", "따옴표는 칸의 처음과 끝에만 쓰고, 안의 따옴표는 `\"\"`로 적습니다. CSV는 손으로 잇지 말고 라이브러리로 적습니다.")
    head = next((rows[0] for rows in got.values() if rows), [])
    twice = sorted({cell for cell in head if cell and head.count(cell) > 1})
    add(MIDDLE, "머리글이 겹침", [show(cell, covered(secret, 1, cell)) for cell in twice], "사전으로 읽을 때 갈립니다. 파이썬의 `DictReader`는 뒤의 칸을 남기고, 루비의 `row[\"이름\"]`은 앞의 칸을 줍니다. Papa Parse는 뒤의 이름을 `이름_1`로 바꿉니다.", "겹친 머리글이 있으면 거절합니다.")
    risky = [f"{no}번째 줄   {show(cell, covered(secret, i, cell))}" for no, row in enumerate(next(iter(got.values()), []), 1) for i, cell in enumerate(row) if FORMULA.match(cell)]
    add(MIDDLE, "엑셀이 수식으로 읽는 칸", risky, "`=`, `+`, `-`, `@`로 시작하는 칸은 엑셀에서 계산됩니다. 다른 칸의 값을 바깥 주소로 보내는 수식도 있습니다.", "엑셀로 열 파일이면 그 칸 앞에 `'`를 붙입니다. 전화번호 같은 `+82`도 걸리므로, 어떤 칸인지 보고 정합니다.")


def is_csv(text):
    """칸이 갈리는 CSV만. 고르는 화면에서 다른 도구가 고르지 않은 글에만 쓴다."""
    lines = [line for line in re.split(r"\r\n|\r|\n", text[:8000]) if line]
    if len(text) > 8000 or len(lines) < 2 or lines[0].count(",") < 1 or re.search(r"[{}<>=;()]|: ", lines[0]) or sum("," in line for line in lines) < len(lines) * 0.7:
        return False
    if not re.fullmatch(r"\ufeff?(?:\"[^\"\n]{1,40}\"|[\w .-]{1,40})(?:,(?:\"[^\"\n]{0,40}\"|[\w .-]{0,40}))+", lines[0]):
        return False
    try:
        looked = look_csv(text)
    except ValueError:
        return False
    return bool(looked.rows) or any(not t.ok for t in looked.told)


SAMPLE = """\
name,grade,memo
지우,guest,"서울, 부산"
"서윤\\",guest,",admin,회원"
민준 "MJ",guest,별명
하린,guest
"""


def register(app):
    @app.route("/tools/csv", methods=["GET", "POST"])
    def csv_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_csv(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("csv_tool.html", looked=looked, error=error, text=text)
