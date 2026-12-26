"""날짜와 시각을 다르게 읽는 언어들: 만료 시각 같은 값을 넣으면 언어마다 어느 순간으로 읽는지 보여 준다.

넣은 것은 저장하지 않는다. 읽을 줄 모르는 모양은 모른다고 말한다.
"""

import re
from dataclasses import dataclass
from datetime import timedelta

from flask import render_template, request

from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.when_rules import FIRST, LANGS, LAST, SHAPE, START, Text, Unknown, is_real, read

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_ROWS = 8
SEOUL = 9 * 60
COUNT = re.compile(r"[1-9]\d{8,12}", re.A)
# 숫자로 적은 시각을 그 언어가 어느 단위로 받는지
SECONDS = "PHP `time()`, Python `time.time()`, Go `time.Unix(n, 0)`, Ruby `Time.at(n)`, 토큰의 `exp`"
MILLIS = "JavaScript `Date.now()`와 `new Date(n)`, Java `System.currentTimeMillis()`"


@dataclass
class Row:
    value: str
    cells: list  # (언어, 부르는 방법, UTC 서버에서, 서울 서버에서)


@dataclass
class Looked:
    rows: list
    counts: list  # (값, 초로 보면, 밀리초로 보면)
    unknown: list  # (값, 까닭)
    findings: list


def shown(at):
    if at is None:
        return ""
    when = START + timedelta(milliseconds=at)
    return f"{when:%Y-%m-%d %H:%M:%S}" + (f".{at % 1000:03d}" if at % 1000 else "")


def count_shown(number, unit):
    """숫자를 초(1000)나 밀리초(1)로 본 날짜. 달력을 넘으면 해만 어림한다."""
    at = number * unit
    if at < 250_000_000_000_000:
        return shown(at)
    return f"약 {1970 + at // 31_556_952_000:,}년"


def values_of(text):
    rows = [r.strip().rstrip(",").strip().strip("\"'") for r in text.replace("\r\n", "\n").split("\n")]
    return [r for r in rows if r]


def look_when(text):
    values = list(dict.fromkeys(values_of(text)))
    if not values:
        raise ValueError("한 줄에 하나씩 날짜나 시각을 적어 주세요. 예) `2028-11-20`")
    if len(values) > MAX_ROWS:
        raise ValueError(f"한 번에 {MAX_ROWS}줄까지 볼 수 있습니다.")
    looked, dates, numbers = Looked([], [], [], []), [], []
    for value in values:
        if COUNT.fullmatch(value):
            number = int(value)
            numbers.append((value, number))
            looked.counts.append((value, count_shown(number, 1000), count_shown(number, 1)))
            continue
        try:
            utc, seoul = read(value), read(value, SEOUL)
        except Unknown as exc:
            looked.unknown.append((clean(hide(value), 80), str(exc)))
            continue
        dates.append((value, Text(value), utc, seoul))
        looked.rows.append(Row(value, [(*LANGS[lang], shown(utc[lang]), shown(seoul[lang])) for lang in LANGS]))
    find(looked, dates, numbers)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def names(langs):
    return ", ".join(LANGS[lang][0] for lang in langs)


def groups(value, moments):
    """같은 순간으로 읽은 언어끼리 묶은 줄들"""
    same = {}
    for lang, at in moments.items():
        if at is not None:
            same.setdefault(at // 1000, []).append(lang)
    return [f"{value}   {shown(at * 1000)} UTC: {names(langs)}" for at, langs in same.items()]


def find(looked, dates, numbers):
    def add(severity, title, proof, why, fix):
        if proof:
            looked.findings.append(Finding(severity, title, proof, why, fix, ""))

    swapped, overflow, unread, zoneless, only_js, midnight, late = [], [], [], [], [], [], []
    for value, t, utc, seoul in dates:
        read_by = [lang for lang, at in utc.items() if at is not None]
        lost = [lang for lang in LANGS if lang not in read_by]
        if len({(START + timedelta(milliseconds=at)).month for lang, at in utc.items() if at is not None and lang in ("js", "php", "ruby")}) > 1 and not t.iso:
            swapped += groups(value, utc)
        over = [lang for lang in read_by if not is_real(t)] if t.iso else []
        if over:
            overflow += groups(value, utc)
        elif t.hour == 24 or t.second == 60:
            late += groups(value, utc)
        if lost:
            unread.append(f"{value}   읽지 못함: {names(lost)}")
        if t.offset is None:
            moved = [lang for lang in read_by if utc[lang] != seoul[lang]]
            if moved:
                zoneless.append(f"{value}   UTC 서버 {shown(utc[moved[0]])}, 서울 서버 {shown(seoul[moved[0]])}: {names(moved)}")
            if "js" in read_by and moved and "js" not in moved:
                only_js.append(f"{value}   서울 서버의 JavaScript {shown(seoul['js'])}, {names(moved)} {shown(seoul[moved[0]])}")
        if not t.gap and is_real(t) and t.iso:
            midnight.append(value)
    add(HIGH, "달과 날을 바꿔 읽음", swapped, "`11/12/2028`을 자바스크립트와 PHP는 11월 12일로, 루비는 12월 11일로 읽습니다. PHP는 `/`가 아니라 `-`나 `.`이면 거꾸로 날을 먼저 읽습니다. 한쪽이 확인하고 다른 쪽이 쓰면 끝난 것이 몇 달 더 살아 있습니다.", "해를 먼저 적는 `2028-11-12T00:00:00Z` 모양만 받습니다.")
    add(HIGH, "초와 밀리초를 섞으면 확인이 뜻을 잃음", [f"{v}   초로 보면 {count_shown(n, 1000)}, 밀리초로 보면 {count_shown(n, 1)}" for v, n in numbers],
        "토큰의 `exp`와 PHP, 파이썬, Go, 루비는 초를 쓰고, 자바스크립트와 자바는 밀리초를 씁니다. 밀리초로 적은 만료 시각을 초로 읽으면 수만 년 뒤가 되어 끝나지 않습니다. 거꾸로면 1970년이라 언제나 끝난 것이 됩니다.", "이름에 단위를 적고(`expires_at_ms`), 비교하기 전에 한쪽으로 맞춥니다. 너무 먼 만료 시각은 거절합니다.")
    js_lost = [line for line in unread if "JavaScript" in line.split("읽지 못함:")[1]]
    add(HIGH if js_lost else MIDDLE, "읽지 못했을 때를 따로 다루어야 함", unread, "자바스크립트의 `new Date`는 읽지 못해도 오류를 내지 않고 `NaN`이 됩니다. `if (만료 < 지금) 거절`은 `NaN`이면 언제나 거짓이라 그대로 통과합니다. PHP의 `strtotime`은 `false`를 돌려주고, 시각과 비교하면 지난 시각처럼 쓰입니다. 나머지 언어는 오류를 냅니다.", "읽은 값이 날짜인지 먼저 확인하고, 아니면 거절합니다. 확인은 `지금 < 만료`일 때만 통과하는 쪽으로 적습니다.")
    add(MIDDLE, "없는 날짜를 다음 달로 넘김", overflow, "2월 30일 같은 날짜를 오류로 보지 않고 3월로 넘겨 읽습니다. 화면에 적힌 날과 확인하는 날이 달라집니다.", "읽은 뒤에 다시 글로 적어 처음 글과 같은지 봅니다. 파이썬, Go, 자바는 여기서 오류를 냅니다.")
    add(MIDDLE, "시간대가 없어 서버마다 다른 순간", zoneless, "시간대를 적지 않으면 그 서버의 시간대로 읽습니다. 같은 값이 UTC 서버와 서울 서버에서 9시간 다릅니다. 만료 확인도 9시간 늦거나 빨라집니다.", "저장하고 주고받을 때 끝에 `Z`나 `+09:00`을 붙입니다.")
    add(MIDDLE, "날짜만 적으면 자바스크립트만 UTC로 읽음", only_js, "자바스크립트는 `2028-11-20`을 UTC의 0시로, `2028-11-20T00:00`을 그 컴퓨터의 0시로 읽습니다. 다른 언어는 둘 다 그 서버의 0시로 읽습니다.", "시각과 시간대까지 적습니다.")
    add(LOW, "24시나 60초를 다음 날로 넘김", late, "받는 언어와 받지 않는 언어가 갈립니다. 한쪽에서만 오류가 나면 확인이 빠질 수 있습니다.", "`00:00:00`부터 `23:59:59`까지만 받습니다.")
    add(LOW, "날짜만 있으면 그날이 시작할 때 끝남", midnight, "만료를 날짜로 적으면 사람은 그날까지 쓸 수 있다고 보지만, 프로그램은 0시로 읽습니다.", "그날까지 쓰게 하려면 다음 날 0시를 만료로 적고 `지금 < 만료`로 확인합니다.")


def is_when(text):
    """줄마다 날짜나 시각 하나만 있는 짧은 글"""
    if len(text) > 600:
        return False
    rows = values_of(text)
    return 1 <= len(rows) <= MAX_ROWS and all(SHAPE.fullmatch(r) or COUNT.fullmatch(r) for r in rows) and any(SHAPE.fullmatch(r) for r in rows)


STRICT = [
    ("Python", "datetime.strptime(v, '%Y-%m-%dT%H:%M:%S%z')"),
    ("JavaScript", "/^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$/.test(v) && !isNaN(new Date(v)) && new Date(v).toISOString() === v.replace('Z', '.000Z')"),
    ("PHP", "$d = DateTimeImmutable::createFromFormat('Y-m-d\\TH:i:sp', $v); $d && $d->format('Y-m-d\\TH:i:sp') === $v"),
    ("Go", "t, err := time.Parse(time.RFC3339, v)"),
    ("Ruby", "Time.strptime(v, '%Y-%m-%dT%H:%M:%S%z').strftime('%Y-%m-%dT%H:%M:%SZ') == v"),
    ("Java", "Instant.parse(v)"),
]
SAMPLE = "11/12/2028\n2028-11-20\n2028-02-30T00:00\n1859155200000\n"


def register(app):
    @app.route("/tools/when", methods=["GET", "POST"])
    def when_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_when(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("when_tool.html", looked=looked, error=error, text=text, strict=STRICT, seconds=SECONDS, millis=MILLIS, first=FIRST, last=LAST)
