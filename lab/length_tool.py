"""같은 글의 길이를 다르게 세는 언어들: 한 줄에 하나씩 넣으면 바이트, UTF-16, 코드 포인트, 보이는 글자로 세고 자른 결과를 보여 준다.

`칸: 20` 줄은 저장하는 칸의 길이이고, `비밀번호:`나 `bcrypt:`로 시작하는 줄은 값을 가리고 숫자만 보여 준다. 넣은 것은 저장하지 않는다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.length_rules import BCRYPT, COUNTS, CUTS, HASHERS, UNITS, count, cut
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_LENGTH, MAX_LINES = 2000, 30
LIMIT = re.compile(r"[ \t]{0,9}(?:칸|limit)[ \t]{0,3}[:=][ \t]{0,9}(\d{1,4})[ \t]{0,9}", re.I)
SECRET = re.compile(r"[ \t]{0,9}(비밀번호|암호|password|bcrypt|토큰|token)[ \t]{0,3}[:=][ \t]?(.*)", re.I | re.S)
WORDS = {"비밀번호", "암호", "password", "bcrypt"}


@dataclass
class Seen:
    name: str  # 화면에 보여 줄 글. 비밀 값이면 몇째 줄인지만 남긴다
    counts: dict
    cuts: list = field(default_factory=list)  # (어디서, 자른 글)
    fits: dict = field(default_factory=dict)
    secret: str = field(default="", repr=False)
    value: str = field(default="", repr=False)


@dataclass
class Looked:
    limit: int = 0
    seen: list = field(default_factory=list)
    findings: list = field(default_factory=list)


def show(text):
    safe = clean(text, 120)
    return "****" if hide(safe) != safe else safe


def lines(text):
    return [row for row in re.split(r"\r\n|\r|\n", text) if row.strip()]


def look_lengths(text):
    looked, rows = Looked(), []
    for row in lines(text):
        if m := LIMIT.fullmatch(row):
            looked.limit = int(m[1])
        else:
            rows.append(row)
    if not rows:
        raise ValueError("길이를 셀 글이 없습니다. 한 줄에 하나씩 적으세요.")
    if len(rows) > MAX_LINES or max(map(len, rows)) > MAX_LENGTH:
        raise ValueError(f"한 줄에 {MAX_LENGTH}글자, {MAX_LINES}줄까지 볼 수 있습니다.")
    for no, row in enumerate(rows, 1):
        m = SECRET.fullmatch(row)
        value = m[2] if m else row
        try:
            seen = Seen(f"{no}번째 값 ({m[1]}: ****)" if m else show(row), count(value), secret=m[1].lower() if m else "", value=value)
        except UnicodeEncodeError:
            raise ValueError("짝이 없는 반쪽 글자가 들어 있어 셀 수 없습니다.") from None
        if looked.limit and not m:
            seen.fits = {unit: n <= looked.limit for unit, n in seen.counts.items()}
            seen.cuts = [(name, cut(way, value, looked.limit)) for way, (name, _unit) in CUTS.items()]
        looked.seen.append(seen)
    find_bcrypt(looked)
    find_cuts(looked)
    for seen in looked.seen:
        seen.cuts = [(name, None if got is None else show(got)) for name, got in seen.cuts]
        seen.value = ""
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def find_bcrypt(looked):
    words = [seen for seen in looked.seen if seen.secret in WORDS]
    groups = {}
    for seen in words:
        groups.setdefault(seen.value.encode()[:BCRYPT], []).append(seen)
    for same in groups.values():
        if len({seen.value for seen in same}) > 1:
            looked.findings.append(Finding(HIGH, "서로 다른 값인데 bcrypt에게는 같음", [f"{seen.name}   {seen.counts['byte']}바이트" for seen in same],
                f"앞의 {BCRYPT}바이트가 같습니다. bcrypt는 그 뒤를 읽지 않아서, 한 값으로 만든 해시에 다른 값을 넣어도 맞다고 답합니다. 비밀번호 앞에 번호나 메일 주소를 붙였다면, 앞이 긴 사람은 아무 비밀번호로나 들어갑니다.",
                "bcrypt에는 비밀번호만 넣습니다. 다른 값과 묶어야 하면 SHA-256으로 먼저 줄여 Base64로 바꾼 뒤 넣거나, 길이 제한이 없는 Argon2id를 씁니다.", ""))
    long = [seen for seen in words if seen.counts["byte"] > BCRYPT]
    if long:
        looked.findings.append(Finding(MIDDLE, f"bcrypt가 읽는 {BCRYPT}바이트보다 김", [f"{seen.name}   {seen.counts['code']}글자, {seen.counts['byte']}바이트 → 뒤의 {seen.counts['byte'] - BCRYPT}바이트" for seen in long],
            "뒤쪽을 조용히 버리는 라이브러리도 있고, 오류를 내는 라이브러리도 있습니다. 한글은 한 글자가 3바이트라 24글자면 가득 찹니다. 라이브러리를 새 판으로 올린 뒤 긴 비밀번호를 쓰던 사람만 로그인하지 못하는 일도 생깁니다.",
            f"비밀번호를 정할 때 바이트로 {BCRYPT}를 넘는지 보고 알려 줍니다. 글자 수로 보면 한글 비밀번호가 빠져나갑니다.", ""))


def find_cuts(looked):
    n = looked.limit
    rows = [seen for seen in looked.seen if not seen.secret]
    if n:
        for seen in rows:
            same = {}
            for name, got in seen.cuts:
                for other in rows:
                    if got is not None and got != seen.value and other.value != seen.value and got.rstrip(" ") == other.value.rstrip(" "):
                        same.setdefault(other.name, []).append(name)
            for other, names in same.items():
                looked.findings.append(Finding(HIGH, "자르면 다른 줄과 같아짐", [f"{seen.name}\n→ {other}", *names],
                    "겹치는지 확인할 때는 다른 글이지만, 저장하면서 자르면 이미 있는 값과 같아집니다. 이름이나 메일 주소라면 남의 계정과 겹칩니다. 끝의 빈칸은 MySQL의 `utf8mb4_general_ci`처럼 무시하고 견주는 곳이 많아 같은 글로 보았습니다.",
                    "저장하기 전에 길이를 보고 거절합니다. MySQL은 `sql_mode`에 `STRICT_TRANS_TABLES`를 켜 두고, 겹치면 안 되는 칸에는 `UNIQUE`를 겁니다.", ""))
        split = [seen for seen in rows if len(set(seen.fits.values())) > 1]
        if split:
            looked.findings.append(Finding(MIDDLE, "세는 단위에 따라 맞기도 하고 넘치기도 함", [f"{seen.name}\n   맞음 {', '.join(UNITS[u] for u, ok in seen.fits.items() if ok)} / 넘침 {', '.join(UNITS[u] for u, ok in seen.fits.items() if not ok)}" for seen in split],
                f"확인하는 코드와 저장하는 칸이 다른 단위로 세면, `{n}`까지라는 확인을 지나간 글이 저장할 때 잘리거나 오류가 납니다.",
                "저장하는 칸과 같은 단위로 확인합니다. `VARCHAR(n)`은 코드 포인트로 세므로 자바스크립트라면 `[...s].length`가 맞습니다.", ""))
        broken = [(seen, [name for name, got in seen.cuts if got and "�" in got and "�" not in seen.value]) for seen in rows]
        if any(names for _seen, names in broken):
            looked.findings.append(Finding(LOW, "자르면 글자가 반으로 갈라짐", [f"{seen.name}\n   {', '.join(names)}" for seen, names in broken if names],
                "반쪽 글자는 �로 보이거나, 데이터베이스와 JSON이 거절해 오류가 납니다. 자른 뒤에 이스케이프를 하면 다음 글자까지 삼키는 일도 있습니다.", "바이트가 아니라 글자로 자릅니다. PHP는 `mb_substr`, Go는 `[]rune(s)`를 씁니다.", ""))
    heavy = [seen for seen in rows if seen.counts["code"] > 20 and seen.counts["code"] >= seen.counts["seen"] * 8]
    if heavy:
        looked.findings.append(Finding(MIDDLE, "몇 글자로 보이지만 속은 훨씬 김", [f"{seen.name}\n   보이는 글자 {seen.counts['seen']}, 코드 포인트 {seen.counts['code']}, {seen.counts['byte']}바이트" for seen in heavy],
            "한 글자에 덧붙이는 기호를 몇 개든 쌓을 수 있습니다. 보이는 글자로만 길이를 제한하면 아주 큰 글이 들어오고, 화면에서는 위아래 줄을 덮기도 합니다.", "보이는 글자와 바이트를 둘 다 제한합니다.", ""))


def is_lengths(text):
    """`칸: 20` 줄이 있거나, 비밀번호 줄만 있는데 bcrypt에 넘치는 글인지."""
    rows = lines(text[:8000])
    if len(text) > 8000 or not 0 < len(rows) <= MAX_LINES + 1:
        return False
    if any(LIMIT.fullmatch(row) for row in rows[:1]) and len(rows) > 1:
        return True
    return any((m := SECRET.fullmatch(row)) and m[1].lower() == "bcrypt" for row in rows)


FAMILY = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
SAMPLE = f"""\
칸: 12
haneul-admin
haneul-admin     x
우리 가족 {FAMILY}{FAMILY}
하늘도서관 소식지
좋아요\U0001f44d\U0001f44d\U0001f44d\U0001f44d\U0001f44d
각각 \u1100\u1161\u11a8\u1100\u1161\u11a8
비밀번호: 우리집 강아지 이름은 초코이고 나이는 일곱 살입니다 하나
비밀번호: 우리집 강아지 이름은 초코이고 나이는 일곱 살입니다 둘
"""


def register(app):
    @app.route("/tools/length", methods=["GET", "POST"])
    def length_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_lengths(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("length_tool.html", looked=looked, error=error, text=text, units=UNITS, table=COUNTS, hashers=HASHERS)
