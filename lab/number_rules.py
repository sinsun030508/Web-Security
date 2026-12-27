"""같은 글자를 언어마다 저마다 어떤 수로 읽는지.

파이썬과 SQLite는 진짜로 읽히고, 자바스크립트와 PHP, Go는 흉내 낸다. 흉내의 기대값은 모두 진짜 프로그램에서 본 것이다.
"""

import math
import re
import sqlite3

BAD = "오류"  # 읽지 않고 오류를 낸다
JS_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
PLAIN = r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
PHP_NUMBER = re.compile(rf"[ \t\n\r\v\f]*([+-]?{PLAIN})")
INT64 = 2 ** 63


def python_int(text):
    try:
        return int(text)
    except ValueError:
        return BAD


def python_float(text):
    try:
        return float(text)
    except ValueError:
        return BAD


def js_number(text):
    text = text.strip(JS_SPACE)
    if not text:
        return 0.0
    if m := re.fullmatch(r"0(?:[xX]([0-9a-fA-F]+)|[oO]([0-7]+)|[bB]([01]+))", text):
        return big_float(int(m[1] or m[2] or m[3], 16 if m[1] else 8 if m[2] else 2))
    if re.fullmatch(rf"[+-]?{PLAIN}", text, re.A):
        return float(text)
    if m := re.fullmatch(r"([+-]?)Infinity", text):
        return -math.inf if m[1] == "-" else math.inf
    return math.nan


def big_float(number):
    try:
        return float(number)
    except OverflowError:
        return math.inf if number > 0 else -math.inf


def js_parse_int(text):
    m = re.match(r"([+-]?)(?:0[xX]([0-9a-fA-F]+)|([0-9]+))", text.lstrip(JS_SPACE))
    if not m or re.match(r"[+-]?0[xX](?![0-9a-fA-F])", text.lstrip(JS_SPACE)):
        return math.nan
    value = big_float(int(m[2], 16)) if m[2] else float(m[3])
    return -value if m[1] == "-" else value


def js_parse_float(text):
    text = text.lstrip(JS_SPACE)
    if m := re.match(r"([+-]?)Infinity", text):
        return -math.inf if m[1] == "-" else math.inf
    m = re.match(rf"[+-]?{PLAIN}", text)
    return float(m[0]) if m else math.nan


def php_is_numeric(text):
    m = PHP_NUMBER.match(text)
    return bool(m and not text[m.end():].strip(" \t\n\r\v\f"))


def php_number(text):
    """산수에 쓸 때의 수. 글자의 앞부분만 읽고, 수가 없으면 0이다."""
    m = PHP_NUMBER.match(text)
    if not m:
        return 0
    if re.fullmatch(r"[+-]?[0-9]+", m[1]) and -INT64 <= int(m[1]) < INT64:
        return int(m[1])
    return float(m[1])


def php_int(text):
    value = php_number(text)
    if isinstance(value, int):
        return value
    if math.isinf(value):  # 1e400
        return 0
    # 담을 수 없이 크면 가장 큰 수에서 멈춘다
    return INT64 - 1 if value >= INT64 else -INT64 if value < -INT64 else int(value)


def php_more(text, sign, number):
    """`$text > 5000`처럼 글자와 정수를 견준 결과. 수로 볼 수 없는 글자면 정수를 글자로 바꾸어 견준다."""
    if php_is_numeric(text):
        a, b = php_number(text), number
        a, b = (float(a), float(b)) if isinstance(a, float) else (a, b)
    else:
        a, b = text.encode(), str(number).encode()
    return {">": a > b, "<": a < b, "<=": a <= b, ">=": a >= b, "==": a == b}[sign]


def go_atoi(text):
    if not re.fullmatch(r"[+-]?[0-9]+", text) or not -INT64 <= int(text) < INT64:
        return BAD
    return int(text)


def go_float(text):
    if re.fullmatch(r"[+-]?(?:inf|infinity)", text, re.I | re.A):
        return -math.inf if text[0] == "-" else math.inf
    if text.lower() == "nan":
        return math.nan
    if "_" in text:  # 숫자와 숫자 사이의 밑줄은 받는다
        digit = "0-9a-fA-F" if re.match(r"[+-]?0[xX]", text) else "0-9"
        if re.search(rf"(?<![{digit}xX])_|_(?![{digit}])", text):
            return BAD
        text = text.replace("_", "")
    if not re.fullmatch(rf"[+-]?{PLAIN}", text):
        m = re.fullmatch(r"([+-]?)0[xX](?=[0-9a-fA-F.])([0-9a-fA-F]*)(?:\.([0-9a-fA-F]*))?[pP]([+-]?[0-9]+)", text)
        if not m or not (m[2] or m[3]):
            return BAD
        try:
            return float.fromhex(text)
        except OverflowError:
            return BAD
    value = float(text)
    return BAD if math.isinf(value) else value


def sqlite(text):
    """(CAST AS INTEGER, CAST AS REAL)"""
    db = sqlite3.connect(":memory:")
    try:
        return db.execute("SELECT CAST(? AS INTEGER), CAST(? AS REAL)", (text, text)).fetchone()
    finally:
        db.close()
