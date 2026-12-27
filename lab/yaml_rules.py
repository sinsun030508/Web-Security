"""따옴표 없는 YAML 값 하나를 프로그램마다 어떤 종류의 값으로 읽는지. 라이브러리를 부르지 않고 규칙만 옮겼다.

돌려주는 것은 (종류, 값)이다. 종류: null, bool, int, float, date, sym, str, error. 시각까지 적은 날짜는 값을 비워 둔다.
"""

import math
import re
from datetime import date, timedelta

PROGRAMS = {
    "py": ("Python", "PyYAML 6"), "rb": ("Ruby", "Psych 5"), "go2": ("Go", "yaml.v2"), "go3": ("Go", "yaml.v3"), "jsy": ("JavaScript", "js-yaml 4"), "yjs": ("JavaScript", "yaml 2"), "php": ("PHP", "symfony/yaml 7"),
}
FIRST = {  # 같은 열쇠가 두 번 나올 때
    "py": "뒤의 것", "rb": "뒤의 것", "go2": "뒤의 것", "go3": "오류", "jsy": "오류", "yjs": "오류", "php": "오류",
}
TRUE_FALSE = {"true": True, "True": True, "TRUE": True, "false": False, "False": False, "FALSE": False}
NULLS = ("", "~", "null", "Null", "NULL")
NOTHING = ("null", "")


def yes_no(*words):
    return {form: value for word, value in words for form in (word, word.capitalize(), word.upper())}


OLD = {**TRUE_FALSE, **yes_no(("yes", True), ("no", False), ("on", True), ("off", False))}
OLD_GO = {**OLD, "y": True, "Y": True, "n": False, "N": False}
TIME = r"(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](?:\.[0-9]*)?"


def of(value):
    if isinstance(value, bool):
        return "bool", "true" if value else "false"
    if isinstance(value, int):
        return "int", str(value)
    if math.isnan(value) or math.isinf(value):
        return "float", "NaN" if math.isnan(value) else "무한" if value > 0 else "-무한"
    return "float", repr(value)


def double(value):
    """자바스크립트의 수. 소수점 아래가 없으면 정수로 보인다."""
    try:
        value = float(value)
    except OverflowError:
        return of(math.inf if value > 0 else -math.inf)
    return of(int(value)) if value.is_integer() and abs(value) < 1e21 else of(value)


def day(text, over=False):
    """날짜. over: 없는 날을 다음 달로 넘긴다."""
    y, m, d = map(int, text.split("-"))
    try:
        if over and y and m <= 12 and d <= 31:
            first = date(y, m, 1) if m else date(y - 1, 12, 1)
            return first + timedelta(days=d - 1)
        return date(y, m, d)
    except (ValueError, OverflowError):
        return None


def sixty(text):
    """`1:30`을 60진법으로 읽는다."""
    sign, text = (-1 if text[0] == "-" else 1), text.lstrip("+-")
    total = 0
    for part in text.split(":"):
        total = total * 60 + (float(part) if "." in part else int(part))
    return sign * total


def based(text):
    """앞에 0b, 0x, 0이 붙은 수까지. 못 읽으면 None"""
    sign, body = (-1 if text[0] == "-" else 1), text.lstrip("+-")
    base, digits = (2, body[2:]) if body[:2] in ("0b", "0B") else (16, body[2:]) if body[:2] in ("0x", "0X") else (8, body[2:]) if body[:2] in ("0o", "0O") else (8, body[1:]) if len(body) > 1 and body[0] == "0" else (10, body)
    try:
        return sign * int(digits, base)
    except ValueError:
        return None


PY_FLOAT = re.compile(r"[-+]?[0-9][0-9_]*\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?", re.A)
PY_SIXTY_FLOAT = re.compile(r"[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*", re.A)
PY_INT = re.compile(r"[-+]?(?:0b[01_]+|0[0-7_]+|0|[1-9][0-9_]*|0x[0-9a-fA-F_]+)", re.A)


def py(v):
    if v in NULLS:
        return NOTHING
    if v in OLD:
        return of(OLD[v])
    if v in ("=", "<<"):
        return "error", ""
    if re.fullmatch(r"[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)", v):
        return of(math.nan if "n" == v[-1].lower() else -math.inf if v[0] == "-" else math.inf)
    bare = v.replace("_", "")
    if PY_FLOAT.fullmatch(v):
        return of(float(bare))
    if PY_SIXTY_FLOAT.fullmatch(v) or re.fullmatch(r"[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+", v, re.A):
        return of(sixty(bare) if ":" in v else 0)
    if PY_INT.fullmatch(v):
        number = based(bare)
        return ("error", "") if number is None else of(number)
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", v, re.A):
        return ("date", got.isoformat()) if (got := day(v)) else ("error", "")
    if re.fullmatch(rf"[0-9]{{4}}-[0-9][0-9]?-[0-9][0-9]?{TIME}(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?", v, re.A):
        return "date", ""
    return "str", v


def rb(v):
    if v == "":
        return NOTHING
    if re.match(r"[^0-9.:\-]?[^\W\d]", v) or re.match(r"[^0-9.:\-]?[_\s!@#$%^&*(){}<>|/\\~;=]", v):
        low = v.lower()
        return NOTHING if v == "~" or low == "null" else of(low in ("yes", "true", "on")) if low in ("yes", "true", "on", "no", "false", "off") else ("str", v)
    if re.fullmatch(r"-?[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|\s+)[0-9]{1,2}:[0-9][0-9]:[0-9][0-9](?:\.[0-9]*)?(?:\s*(?:Z|[-+][0-9]{1,2}:?(?:[0-9][0-9])?))?", v, re.A):
        return "date", ""
    if re.fullmatch(r"[0-9]{4}-(?:1[012]|0[0-9]|[0-9])-(?:[12][0-9]|3[01]|0[0-9]|[0-9])", v, re.A):
        return ("date", got.isoformat()) if (got := day(v)) else ("str", v)
    if re.fullmatch(r"[+-]?\.inf|\.nan", v, re.I):
        return of(math.nan if v[-1].lower() == "n" else -math.inf if v[0] == "-" else math.inf)
    if re.match(r":.", v):
        return "sym", v[1:]
    if re.fullmatch(r"[-+]?[0-9][0-9_]*(?::[0-5]?[0-9]){1,2}(?:\.[0-9_]*)?", v, re.A):
        # `1:30`을 분:초가 아니라 시:분으로 읽는다. 부호는 맨 앞 칸에만 붙는다
        parts = [re.split(r"__|_?\._", p)[0].replace("_", "") for p in v.split(":")]
        read = float if "." in v else int
        return of(sum(read(p) * 60 ** abs(i - 2) for i, p in enumerate(parts)))
    if re.fullmatch(r"[-+]?(?:[0-9][0-9_,]*)?\.[0-9]*(?:[eE][-+][0-9]+)?", v, re.A):
        bare = re.sub(r"[,_]", "", v)
        if not re.search(r"[0-9]", bare.split("e")[0].split("E")[0]):
            return ("str", v) if re.fullmatch(r"[-+]?\.", v) else ("error", "")
        return of(float(bare))
    if re.fullmatch(r"[-+]?(?:0b[01_,]+|0[0-7_,]+|0|[1-9](?:[0-9]|,[0-9]|_[0-9])*|0x[0-9a-fA-F_,]+)", v, re.A):
        number = based(re.sub(r"[,_]", "", v))
        return ("error", "") if number is None else of(number)
    return "str", v


GO_FLOAT = re.compile(r"[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?", re.A)


def go(v, third=True):
    if v in NULLS:
        return NOTHING
    words = TRUE_FALSE if third else OLD_GO
    if v in words:
        return of(words[v])
    if re.fullmatch(r"[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)", v):
        return of(math.nan if v[-1].lower() == "n" else -math.inf if v[0] == "-" else math.inf)
    if v[0] == ".":
        bare = re.sub(r"(?<=[0-9])_(?=[0-9])", "", v)
        return of(float(bare)) if GO_FLOAT.fullmatch(bare) and not math.isinf(float(bare)) else ("str", v)
    if not re.match(r"[0-9+-]", v):
        return "str", v
    if third and re.match(r"[0-9]{4}-", v, re.A):
        if re.fullmatch(r"[0-9]{4}-(?:0?[1-9]|1[0-2])-(?:0?[1-9]|[12][0-9]|3[01])", v, re.A) and (got := day(v)):
            return "date", got.isoformat()
        m = re.fullmatch(r"([0-9]{4}-[0-9]{1,2}-[0-9]{1,2})(?:[Tt]([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:\.[0-9]+)?(?:Z|[-+][0-9]{2}:[0-9]{2})|[ ]([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:\.[0-9]+)?)", v, re.A)
        if m and day(m[1]) and all(int(x) < limit for x, limit in zip([g for g in m.groups()[1:] if g], (24, 60, 60))):
            return "date", ""
    bare = v.replace("_", "")
    number = based(bare) if re.fullmatch(r"[-+]?(?:0[bB][01]+|0[xX][0-9a-fA-F]+|0[oO]?[0-7]+|0|[1-9][0-9]*)", bare, re.A) else None
    if number is not None and -2 ** 63 <= number < 2 ** 63 or number is not None and bare[0] not in "+-" and number < 2 ** 64:
        return of(number)
    if GO_FLOAT.fullmatch(bare) and not math.isinf(float(bare)):
        return of(float(bare))
    return "str", v


def go2(v):
    return go(v, third=False)


def jsy(v):
    if v in NULLS:
        return NOTHING
    if v in TRUE_FALSE:
        return of(TRUE_FALSE[v])
    if m := re.fullmatch(r"([-+]?)(?:0b([01]+)|0x([0-9a-fA-F]+)|0o([0-7]+)|([0-9]+))", v, re.A):
        number = int(m[2], 2) if m[2] else int(m[3], 16) if m[3] else int(m[4], 8) if m[4] else int(m[5])
        return double(-number if m[1] == "-" else number)
    if re.fullmatch(r"[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)", v):
        return of(math.nan if v[-1].lower() == "n" else -math.inf if v[0] == "-" else math.inf)
    if re.fullmatch(r"[-+]?[0-9]+(?:\.[0-9]*)?(?:[eE][-+]?[0-9]+)?|\.[0-9]+(?:[eE][-+]?[0-9]+)?", v, re.A) and not math.isinf(float(v)):
        return double(float(v))
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", v, re.A):
        got = day(v, over=True)
        return "date", got.isoformat() if got else ""
    if re.fullmatch(rf"[0-9]{{4}}-[0-9][0-9]?-[0-9][0-9]?{TIME}(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?", v, re.A):
        return "date", ""
    return "str", v


def yjs(v):
    if v in NULLS:
        return NOTHING
    if v in TRUE_FALSE:
        return of(TRUE_FALSE[v])
    if m := re.fullmatch(r"0o([0-7]+)|0x([0-9a-fA-F]+)|([-+]?[0-9]+)", v, re.A):
        return double(int(m[1], 8) if m[1] else int(m[2], 16) if m[2] else int(m[3]))
    if re.fullmatch(r"[-+]?\.(?:inf|Inf|INF)|\.nan|\.NaN|\.NAN", v):
        return of(math.nan if v[-1].lower() == "n" else -math.inf if v[0] == "-" else math.inf)
    if re.fullmatch(r"[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)[eE][-+]?[0-9]+|[-+]?(?:\.[0-9]+|[0-9]+\.[0-9]*)", v, re.A):
        return double(float(v))
    return "str", v


def php(v):
    low = v.lower()
    if low in ("null", "", "~"):
        return NOTHING
    if low in ("true", "false"):
        return of(low == "true")
    if m := re.fullmatch(r"[-+]?0o([0-7_]+)", v, re.A):
        digits = m[1].replace("_", "")
        number = int(digits, 8) if digits else 0
        number = number if number < 2 ** 63 else float(number)
        return of(-number if v[0] == "-" else number)
    if not re.match(r"[-+.0-9]", v):
        return "str", v
    if re.fullmatch(r"[-+]?[0-9][0-9_]*", v, re.A):
        v = v.replace("_", "")
    if re.fullmatch(r"-?[0-9]+", v, re.A):
        return of(int(v)) if str(int(v)) == v and -2 ** 63 <= int(v) < 2 ** 63 else ("str", v)
    if re.fullmatch(r"[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?", v, re.A):
        return of(float(v))
    if re.fullmatch(r"0x[0-9a-f_]+", v, re.A | re.I):
        digits = v[2:].replace("_", "")
        number = int(digits, 16) if digits else 0
        return of(number if number < 2 ** 63 else float(number)) if v[1] == "x" else of(0.0)
    if low in (".inf", ".nan", "-.inf"):
        return of(-math.inf if low[0] == "-" else math.inf)  # .nan도 무한이 된다
    if re.fullmatch(r"[-+]?[0-9][0-9_]*(?:\.[0-9_]+)?", v, re.A):
        return of(float(v.replace("_", "").rstrip(".") or 0))
    if re.fullmatch(r"[0-9]{4}-[0-9][0-9]?-[0-9][0-9]?", v, re.A):
        got = day(v, over=True)
        return of((got - date(1970, 1, 1)).days * 86400) if got else ("error", "")
    if re.fullmatch(rf"[0-9]{{4}}-[0-9][0-9]?-[0-9][0-9]?{TIME}(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?", v, re.A):
        return "date", ""  # 진짜로는 1970년부터 센 초가 된다
    return "str", v


READ = {"py": py, "rb": rb, "go2": go2, "go3": go, "jsy": jsy, "yjs": yjs, "php": php}


def read(value):
    return {key: rule(value) for key, rule in READ.items()}
