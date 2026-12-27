"""두 글을 언어와 DB마다 같다고 보는지 셈한다. SQLite는 진짜로 묻고, 나머지는 부르지 않고 뜻만 옮겼다.

DB의 비교 규칙은 글자마다 정해져 있어 다 옮기지 않았다. 옮기지 않은 글자가 있으면 None(알 수 없음)이다.
"""

import re
import sqlite3
import unicodedata

from lab.number_rules import js_number, php_is_numeric, php_number

SPACE = " \t\n\r\v\f"
COMBINING = "\u0300-\u0304\u0306-\u030c"  # 흔한 악센트. 그 밖의 겹치는 글자는 옮기지 않았다
# DB의 규칙을 옮긴 글자: 영문과 숫자, 라틴 글자 두 묶음, 전각 글자, 한글
KNOWN = re.compile(rf"[ -~\u00a0-\u0148\u014a-\u017f{COMBINING}\uff01-\uff5e\uac00-\ud7a3]*")
SPECIAL_0900 = str.maketrans({"Đ": "D", "đ": "D", "Ð": "D", "ð": "D", "Ħ": "H", "ħ": "H", "Ł": "L", "ł": "L", "Ø": "O", "ø": "O", "ß": "SS", "Æ": "AE", "æ": "AE", "Œ": "OE", "œ": "OE"})


def exact(a, b):
    return a == b


def php(a, b, trailing=True):
    """PHP의 `==`. 둘 다 수로 볼 수 있으면 수로 견준다. trailing: 뒤의 빈칸을 봐주는지(PHP 8)"""
    if a == b:
        return True
    if not all(php_is_numeric(v) and (trailing or v == v.rstrip(SPACE)) for v in (a, b)):
        return False
    x, y = php_number(a), php_number(b)
    big = [bool(re.fullmatch(r"[+-]?[0-9]+", v.strip(SPACE))) and isinstance(n, float) for v, n in ((a, x), (b, y))]
    if isinstance(x, float) and isinstance(y, float):
        if all(big) and x == y and (x > 0) == (y > 0) or x == y and abs(x) == float("inf"):
            return False  # 너무 커서 뭉개진 수끼리는 글자로 견준다
        return x == y
    if isinstance(x, float) != isinstance(y, float) and any(big):
        return False
    return float(x) == float(y) if isinstance(x, float) or isinstance(y, float) else x == y


def php7(a, b):
    return php(a, b, trailing=False)


def php_lower(a, b):
    """PHP 8.2부터의 `strtolower`는 영문만 바꾼다."""
    low = str.maketrans({c: c + 32 for c in range(65, 91)})
    return a.translate(low) == b.translate(low)


def lower(a, b):
    return a.lower() == b.lower()


def folded(a, b):
    return a.casefold() == b.casefold()


def one(changed, before):
    return changed if len(changed) == 1 else before


def go_fold(a, b):
    """글자 하나를 글자 하나로만 접는다."""
    def key(text):
        return [one(c.casefold(), one(c.lower(), c)) for c in text]
    return key(a) == key(b)


def java_fold(a, b):
    """하나씩 대문자로 바꾼 뒤 다시 소문자로 바꾼다. 터키어의 `İ`와 `ı`도 `i`가 된다."""
    def key(text):
        return ["i" if c in "İı" else one(one(c.upper(), c).lower(), one(c.upper(), c)) for c in text]
    return key(a) == key(b)


def nfc(a, b):
    return unicodedata.normalize("NFC", a) == unicodedata.normalize("NFC", b)


def nfkc_fold(a, b):
    a, b = (unicodedata.normalize("NFKC", v).casefold() for v in (a, b))
    return a == b


def ask_sqlite(a, b, how=""):
    if "\0" in a + b:
        return None
    db = sqlite3.connect(":memory:")
    try:
        return bool(db.execute(f"SELECT ? = ? {how}", (a, b)).fetchone()[0])
    finally:
        db.close()


def sqlite(a, b):
    return ask_sqlite(a, b)


def sqlite_nocase(a, b):
    return ask_sqlite(a, b, "COLLATE NOCASE")


def bare(char):
    """악센트를 떼고 대문자로"""
    first = unicodedata.normalize("NFD", char)[0]
    return first if "\uac00" <= char <= "\ud7a3" else one(first.upper(), first)


def mysql(a, b):
    """MySQL 8의 기본 규칙 utf8mb4_0900_ai_ci. 끝의 빈칸은 센다."""
    if a == b:
        return True
    if not all(KNOWN.fullmatch(v) for v in (a, b)):
        return None

    def key(text):
        out = []
        for c in text:
            if c in "ıŀĿ":
                out += ["ı"] if c == "ı" else ["L"]
            elif re.match(f"[{COMBINING}\u00ad]", c):
                continue
            elif "\uac00" <= c <= "\ud7a3" or c in "¨¯´¸":
                out.append(c)
            else:
                plain = unicodedata.normalize("NFKD", c.translate(SPECIAL_0900))
                out += [bare(x) for x in plain if not unicodedata.combining(x)]
        return out
    return key(a) == key(b)


def mariadb(a, b):
    """MariaDB 10과 옛 MySQL의 utf8mb4_general_ci. 글자 하나씩 보고, 끝의 빈칸은 세지 않는다."""
    if a == b:
        return True
    if not all(KNOWN.fullmatch(v) for v in (a, b)):
        return None

    def key(text):
        return ["S" if c in "ßſ" else "I" if c == "ı" else bare(c) for c in text.rstrip(" ")]
    return key(a) == key(b)


# (모둠, 부르는 방법, 셈)
ROWS = [
    ("그대로 견줌", "Python `==`, JavaScript `===`, PHP `===`, Go `==`, Java `equals`, Ruby `==`", exact, "exact"),
    ("PHP", "PHP 8 `==`, `in_array($a, [$b])`, `switch`", php, "php"),
    ("PHP", "PHP 7 `==`", php7, "php7"),
    ("대소문자를 접음", "PHP `strtolower($a) === strtolower($b)`", php_lower, "php_lower"),
    ("대소문자를 접음", "Python `a.lower() == b.lower()`, JavaScript `toLowerCase()`", lower, "lower"),
    ("대소문자를 접음", "Python `a.casefold() == b.casefold()`, Ruby `a.casecmp?(b)`", folded, "folded"),
    ("대소문자를 접음", "Go `strings.EqualFold(a, b)`", go_fold, "go"),
    ("대소문자를 접음", "Java `a.equalsIgnoreCase(b)`", java_fold, "java"),
    ("유니코드를 고름", "NFC로 바꾼 뒤 그대로", nfc, "nfc"),
    ("유니코드를 고름", "NFKC로 바꾸고 소문자로", nfkc_fold, "nfkc"),
    ("DB", "PostgreSQL `=`, SQLite `=`", sqlite, "sqlite"),
    ("DB", "SQLite `COLLATE NOCASE`", sqlite_nocase, "nocase"),
    ("DB", "MySQL 8 `utf8mb4_0900_ai_ci`", mysql, "mysql"),
    ("DB", "MariaDB `utf8mb4_general_ci`", mariadb, "mariadb"),
]


def compare(a, b):
    return [(group, call, rule(a, b), key) for group, call, rule, key in ROWS]


def from_json(literal, text):
    """JSON으로 온 수나 참, 거짓, null을 글과 견준 결과: (PHP 8 ==, PHP 7 ==, JavaScript ==)"""
    if literal == "null":
        return text == "", text == "", False
    if literal in ("true", "false"):
        php_true = text not in ("", "0")
        return php_true == (literal == "true"), php_true == (literal == "true"), js_number(text) == (literal == "true")
    number = int(literal)
    if not abs(number) < 2 ** 53:
        raise ValueError("이 수는 너무 큽니다.")
    eight = float(php_number(text)) == number if php_is_numeric(text) else str(number) == text
    return eight, float(php_number(text)) == number, js_number(text) == number


