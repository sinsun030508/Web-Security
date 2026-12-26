"""같은 글자를 언어마다 다른 수로 읽는 것: 값을 넣으면 파이썬, 자바스크립트, PHP, Go, SQLite가 읽은 수와 한도 확인의 결과를 나란히 보여 준다.

넣은 값은 저장하지 않는다.
"""

import math
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.number_rules import BAD, go_atoi, go_float, js_number, js_parse_float, js_parse_int, php_int, php_is_numeric, php_more, python_float, python_int, sqlite
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_VALUE, MAX_VALUES = 20_000, 500, 12
LIMIT = 5000
ODD = re.compile(r"[ \t]*[+-]?(?:[0-9]{1,6}(?:\.[0-9]{0,6})?[eE][+-]?[0-9]{1,4}|0[xX][0-9a-fA-F]{1,16}|[0-9]{1,6}_[0-9]{1,6}|NaN|nan|Infinity|inf|[\uff10-\uff19]{1,20})[ \t]*")
NUMBER = re.compile(r"[ \t]*[+-]?[0-9][0-9.,]{0,30}[^\s0-9.,]{0,3}[ \t]*")


@dataclass
class Read:
    who: str
    code: str
    value: object
    stops: str  # `한도를 넘거나 0 이하이면 거절`한 결과


@dataclass
class Value:
    text: str
    reads: list
    notes: list


@dataclass
class Looked:
    limit: int
    values: list
    findings: list
    notes: list = field(default_factory=list)


def shown(value):
    if value == BAD:
        return BAD
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "-Infinity" if value < 0 else "Infinity"
        text = str(int(value)) if value == int(value) and abs(value) < 1e21 else repr(value)
        return "-0" if text == "0" and math.copysign(1, value) < 0 else text
    return clean(str(value), 60) if abs(value) < 10 ** 4000 else "(아주 긴 수)"


def is_nan(value):
    return isinstance(value, float) and math.isnan(value)


def judge(value, limit):
    """if (n > 한도 || n <= 0) 거절"""
    if value == BAD:
        return "읽지 못함"
    return "거절" if value > limit or value <= 0 else "통과"


def read_all(text, limit):
    whole, real = sqlite(text)
    rows = [("Python", "int(v)", python_int(text)), ("Python", "float(v)", python_float(text)), ("JavaScript", "Number(v)", js_number(text)), ("JavaScript", "parseInt(v)", js_parse_int(text)), ("JavaScript", "parseFloat(v)", js_parse_float(text)),
            ("PHP", "(int) $v", php_int(text)), ("Go", "strconv.Atoi(v)", go_atoi(text)), ("Go", "strconv.ParseFloat(v, 64)", go_float(text)), ("SQLite", "CAST(v AS INTEGER)", whole), ("SQLite", "CAST(v AS REAL)", real)]
    return [Read(who, code, value, judge(value, limit)) for who, code, value in rows]


def look_number(text, limit=LIMIT):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 한 줄에 값 하나씩, 열두 줄까지 넣어 주세요.")
    lines = [line for line in text.replace("\r\n", "\n").split("\n") if line]
    if not lines:
        raise ValueError("값을 한 줄에 하나씩 넣어 주세요. 예) `1e9`")
    if any(len(line) > MAX_VALUE for line in lines):
        raise ValueError(f"값 하나는 {MAX_VALUE}글자까지 볼 수 있습니다.")
    looked = Looked(limit, [], [])
    if len(lines) > MAX_VALUES:
        looked.notes.append(f"값이 많아 앞의 {MAX_VALUES}개만 보았습니다.")
    for line in lines[:MAX_VALUES]:
        name = clean(hide(line), 80)
        value = Value(name, read_all(line, limit), [])
        numeric, over, under = php_is_numeric(line), php_more(line, ">", limit), php_more(line, "<=", 0)
        value.notes = [("Python", "v.isdigit()", "True" if line.isdigit() else "False"), ("PHP", "is_numeric($v)", "true" if numeric else "false"), ("PHP", f"$v > {limit} || $v <= 0", "거절" if over or under else "통과")]
        looked.values.append(value)
        find(line, name, value, looked)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def add(looked, severity, title, proof, why, fix, good=""):
    old = next((f for f in looked.findings if f.title == title), None)
    if old:
        old.proof.append(proof)
    else:
        looked.findings.append(Finding(severity, title, [proof], why, fix, good))


def find(line, name, value, looked):
    limit, reads = looked.limit, value.reads
    known = [r for r in reads if r.value != BAD]
    real = [r for r in known if not is_nan(r.value)]
    inside, over = [r for r in real if 0 < r.value <= limit], [r for r in real if r.value > limit]

    def say(rows):
        return f"{name}   " + "   ".join(f"{r.code} → {shown(r.value)}" for r in rows)

    lost = [r for r in known if is_nan(r.value)]
    if lost:
        add(looked, HIGH, "거절하는 조건을 모두 지나가는 `NaN`", say(lost), "`NaN`은 무엇과 견주어도 거짓입니다. `n > 한도`도 `n <= 0`도 거짓이라 거절되지 않습니다. 잔액에서 빼면 잔액도 `NaN`이 되어, 그 뒤로는 모자란지 보는 조건까지 언제나 지나갑니다.",
            "거절할 것을 고르지 말고 받을 것을 고릅니다. 정수인지 먼저 보고, 범위 안에 들 때만 받습니다.", "const n = Number(req.body.amount);\nif (!Number.isSafeInteger(n) || n < 1 || n > LIMIT) return res.sendStatus(400);")
    if inside and over:
        add(looked, HIGH, "한도 안으로 읽는 곳과 넘는 것으로 읽는 곳이 갈림", say([inside[0], over[0]]), "확인하는 곳이 앞의 것으로 읽고, 쓰는 곳이 원래 글자를 받아 뒤의 것으로 읽으면 한도가 소용없습니다. `parseInt`와 옛 데이터베이스의 변환은 앞부분만 읽고 멈춥니다.",
            "한 번 읽은 수를 끝까지 씁니다. 원래 글자는 다시 쓰지 않습니다.", "const n = Number(req.body.amount);\nif (!Number.isSafeInteger(n) || n < 1 || n > LIMIT) return res.sendStatus(400);\nawait pay(to, n);  // req.body.amount가 아니라 n")
    if minus := [r for r in real if r.value < 0]:
        add(looked, MIDDLE, "0보다 작은 수로 읽힘", say(minus[:3]), "한도를 넘는지만 보는 코드는 음수를 받아들입니다. 빼는 자리에 들어가면 잔액이 늘어납니다.", "아래쪽 끝도 함께 확인합니다.", "if (n < 1 || n > LIMIT) return res.sendStatus(400);")
    if line.isdigit() and python_int(line) == BAD:
        add(looked, MIDDLE, "`isdigit()`은 참인데 `int()`는 오류", f"{name}   isdigit() → True   int() → 오류", "`²` 같은 글자도 `isdigit()`은 숫자로 봅니다. 확인을 지난 뒤에 오류가 나서 500이 됩니다.", "`isdecimal()`과 `isascii()`를 함께 쓰거나, `int()`의 오류를 잡습니다.", "if not (v.isascii() and v.isdecimal()):\n    abort(400)")
    elif not line.isascii() and python_int(line) != BAD:
        add(looked, LOW, "파이썬만 읽는 다른 나라의 숫자", say([reads[0], reads[2]]), "파이썬의 `int()`는 전각 숫자와 아랍 숫자도 읽습니다. 글자로 견주는 중복 확인이나 금지 목록은 같은 수를 다른 값으로 봅니다.", "읽은 뒤의 수로 견주고, 저장할 때도 그 수를 적습니다.")
    whole = python_int(line)
    if whole != BAD and abs(whole) > 2 ** 53 and int_of(js_number(line)) != whole:
        add(looked, MIDDLE, "자바스크립트에서 다른 수가 됨", say([reads[0], reads[2]]), "9,007,199,254,740,992보다 큰 정수는 가까운 다른 수로 바뀝니다. 주문 번호라면 남의 것을 가리킬 수 있습니다.", "긴 번호는 글자로 두거나 `BigInt`로 읽습니다.")
    front = [r for r in inside if r.code in ("parseInt(v)", "parseFloat(v)", "(int) $v", "CAST(v AS INTEGER)")]
    if front and python_float(line) == BAD and is_nan(js_number(line)):
        add(looked, LOW, "앞부분만 읽고 나머지를 버림", say(front), "수 뒤에 다른 글자가 있어도 오류 없이 읽습니다. 확인을 마친 줄 알고 원래 글자를 이어 쓰면 뒤의 글자까지 함께 나갑니다.", "글자 전체가 수인지 확인합니다.", "if (!/^\\d{1,7}$/.test(v)) return res.sendStatus(400);")


def int_of(value):
    return int(value) if isinstance(value, float) and math.isfinite(value) else value


def is_number(text):
    """이상한 모양의 수가 적어도 하나 든, 수만 적힌 짧은 글"""
    rows = [r for r in text[:2000].split("\n") if r.strip()]
    if not rows or len(text) > 1000 or len(rows) > MAX_VALUES or not all(ODD.fullmatch(r) or NUMBER.fullmatch(r) for r in rows):
        return False
    odd = [r for r in rows if ODD.fullmatch(r)]
    return bool(odd) and (len(rows) > 1 or not odd[0].strip().lower().startswith("0x"))


SAMPLE = "3000\n1e9\n0x1388\n5,000\n-1\n５０００\n9007199254740993\n"


def register(app):
    @app.route("/tools/number", methods=["GET", "POST"])
    def number_tool():
        looked = error = None
        text, limit = SAMPLE if "sample" in request.form else "", LIMIT
        if request.method == "POST":
            try:
                given = request.form.get("limit", "").strip()
                if given and not (given.isascii() and given.isdecimal() and 0 < len(given) < 13 and int(given)):
                    raise ValueError("한도는 1부터 999999999999까지의 정수로 적어 주세요.")
                limit = int(given or LIMIT)
                looked = look_number(text or sent_text(), limit)
            except ValueError as exc:
                error = str(exc)
        return render_template("number_tool.html", looked=looked, error=error, text=text, limit=limit, shown=shown)
