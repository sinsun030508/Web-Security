"""같은 메일 주소를 다르게 읽는 프로그램들: 주소를 넣으면 다섯 프로그램이 누구에게 보낼 주소로 읽는지 보여 준다.

`도메인: haneul.example` 줄이 있으면, 회사 메일인지 보는 흔한 확인을 지나가는지도 함께 본다. 메일은 보내지 않고, 넣은 것은 저장하지 않는다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.address_rules import CHECKS, PROGRAMS, read
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_LENGTH, MAX_LINES = 500, 30
HOME = re.compile(r"[ \t]{0,9}(?:회사 ?)?(?:도메인|domain)[ \t]{0,3}[:=][ \t]{0,9}@?([\w.-]{1,120})[ \t]{0,9}", re.I)


@dataclass
class Seen:
    text: str
    read: list  # (언어, 이름, [주소])
    checks: list  # (확인, 지나갔는지)


@dataclass
class Looked:
    home: str = ""
    seen: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    left: int = 0


def host(address):
    """메일이 가는 도메인. 마지막 `@` 뒤다."""
    return address.rpartition("@")[2].rstrip(".").lower()


def plain(address):
    """따옴표를 벗긴 주소. 뜻이 같은 두 글자를 같게 보려고 쓴다."""
    local, _at, domain = address.rpartition("@")
    if len(local) > 1 and local[0] == local[-1] == '"':
        local = re.sub(r"\\([\s\S])", r"\1", local[1:-1])
    return f"{local}@{domain.rstrip('.').lower()}"


def show(text):
    safe = clean(text, 120)
    return "****" if hide(safe) != safe else safe


def look_addresses(text):
    looked, rows = Looked(), []
    for row in re.split(r"\r\n|\r|\n", text):
        if m := HOME.fullmatch(row):
            looked.home = m[1].strip(".").lower()
        elif "@" in row:
            rows.append(row)
        elif row.strip():
            looked.left += 1
    if not rows:
        raise ValueError("메일 주소가 없습니다. 한 줄에 하나씩 적으세요. 예) `a@haneul.example`")
    if len(rows) > MAX_LINES or max(map(len, rows)) > MAX_LENGTH:
        raise ValueError(f"한 줄에 {MAX_LENGTH}글자, {MAX_LINES}줄까지 볼 수 있습니다.")
    for row in rows:
        got = {name: read(name, row) for name in PROGRAMS}
        passed = [label for label, check in CHECKS.values() if looked.home and check(row, looked.home)]
        looked.seen.append(Seen(show(row), [(*PROGRAMS[name], [show(a) for a in found]) for name, found in got.items()], [(label, label in passed) for label, _check in CHECKS.values()] if looked.home else []))
        find(looked, row, got, passed)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def who(got, wanted):
    """`Nodemailer, net/mail → a@b` 줄들."""
    told = {}
    for name, found in got.items():
        if wanted(found):
            told.setdefault(" + ".join(show(a) for a in found) or "거절", []).append(PROGRAMS[name][1])
    return [f"{', '.join(names)} → {result}" for result, names in told.items()]


def find(looked, row, got, passed):
    before = len(looked.findings)

    def add(severity, title, proof, why, fix):
        looked.findings.append(Finding(severity, title, [show(row), *proof], why, fix, ""))

    away = [name for name, found in got.items() if any(host(a) != looked.home for a in found)] if looked.home else []
    wrong = passed and away
    if wrong:
        add(HIGH, "회사 메일로 확인됐는데 다른 곳으로 감", [f"지나감   {label.replace('회사', looked.home)}" for label in passed] + who({name: got[name] for name in away}, bool),
            f"글자로는 `{looked.home}`이 보여서 확인을 지나가지만, 메일을 보내는 프로그램은 다른 도메인을 읽습니다. 확인 메일의 링크가 바깥 사람에게 가면, 그 사람이 회사 직원으로 가입합니다.",
            "먼저 주소 하나를 프로그램으로 읽고, 읽어 낸 주소의 마지막 `@` 뒤를 회사 도메인과 똑같은지 견줍니다. 메일도 넣은 글이 아니라 읽어 낸 그 주소로 보냅니다. 가입 칸에서는 따옴표, 괄호, `<>`, 빈칸이 든 주소를 받지 않습니다.")
    if any(len(found) > 1 for found in got.values()):
        add(MIDDLE, "한 칸에 넣은 글이 여러 사람에게 감", who(got, lambda found: len(found) > 1), "쉼표나 `;`로 이은 글을 받는 사람 칸에 그대로 넣으면 모두에게 갑니다. 비밀번호 재설정 메일이라면 링크가 다른 사람에게도 갑니다.", "주소가 정확히 하나일 때만 받습니다. Nodemailer에는 글 대신 `{ name, address }`를 넘깁니다.")
    singles = {name: found for name, found in got.items() if len(found) == 1}
    if not wrong and len({plain(found[0]) for found in singles.values()}) > 1:
        far = len({host(found[0]) for found in singles.values()}) > 1
        add(HIGH if far else MIDDLE, "프로그램마다 다른 도메인으로 읽음" if far else "프로그램마다 다른 주소로 읽음", who(singles, bool), "주소를 확인한 프로그램과 메일을 보내는 프로그램이 다르면, 확인한 사람과 받는 사람이 달라집니다.", "읽는 프로그램을 하나로 정하고, 읽어 낸 주소를 저장해 그것만 씁니다.")
    bared = [name for name, found in singles.items() if '"' in row and found[0].count("@") > 1 and not found[0].startswith('"')]
    if bared:
        add(MIDDLE, "따옴표가 벗겨져 `@`가 둘이 됨", who({name: got[name] for name in bared}, bool), "`@` 앞을 따옴표로 감싸면 그 안에 `@`를 쓸 수 있습니다. 따옴표를 벗긴 글을 다시 다른 프로그램에 넘기면 어느 `@`에서 자를지 갈립니다.", "Go에서는 `addr.Address` 대신 `addr.String()`이 따옴표를 다시 붙여 줍니다. 가입 칸이면 따옴표가 든 주소를 받지 않는 편이 쉽습니다.")
    no = [name for name, found in got.items() if not found]
    if no and len(no) < len(got) and len(looked.findings) == before:
        add(LOW, "받는 곳과 거절하는 곳이 갈림", who(got, lambda found: True), "화면의 `type=\"email\"`이나 정규식은 거절하는데 서버는 받거나, 그 반대입니다. 가입은 되는데 메일이 가지 않는 일도 생깁니다.", "서버에서 쓰는 확인 하나를 기준으로 삼습니다.")


def is_addresses(text):
    """주소만 있는 글인지. 주소가 하나면 갈리는 것일 때만 고른다."""
    rows = [row for row in re.split(r"\r\n|\r|\n", text[:8000]) if row.strip()]
    if len(text) > 8000 or not 0 < len(rows) <= MAX_LINES + 1 or max(map(len, rows)) > 200:
        return False
    named = [row for row in rows if HOME.fullmatch(row)]
    others = [row for row in rows if not HOME.fullmatch(row)]
    if len(named) > 1 or not others or not all(re.search(r"[\w\"')>]\s?@\s?[\w\[]", row) and not re.search(r"[{}=/$]|: |^\s*[#@]", row) for row in others):
        return False
    return bool(look_addresses(text).findings)


SAMPLE = """\
도메인: haneul.example
minji@haneul.example
"visitor@outside.example x"@haneul.example
"a@haneul.example@b"@outside.example
visitor@haneul.example.outside.example
visitor@nothaneul.example
"minji@haneul.example" <visitor@outside.example>
minji@haneul.example, visitor@outside.example
"""


def register(app):
    @app.route("/tools/address", methods=["GET", "POST"])
    def address_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_addresses(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("address_tool.html", looked=looked, error=error, text=text)
