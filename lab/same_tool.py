"""같은지 비교하는 법이 다른 언어들: 두 글을 넣으면 언어와 DB마다 같다고 보는지 보여 준다.

넣은 것은 저장하지 않는다. DB의 규칙을 옮기지 않은 글자는 알 수 없다고 말한다.
"""

import re
import unicodedata
from dataclasses import dataclass, field

from flask import render_template, request

from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.same_rules import ROWS, compare, from_json
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_VALUE = 200
ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
LITERAL = re.compile(r"true|false|null|-?(?:0|[1-9][0-9]{0,14})", re.A)
ZERO = re.compile(r"0+[eE][0-9]+", re.A)
DB = ("mysql", "mariadb")
FOLDS = ("lower", "folded", "go", "java")


@dataclass
class Looked:
    first: str
    second: str
    rows: list  # (모둠, 부르는 방법, 같은지)
    chars: list  # (몇 번째, 첫 글의 글자, 둘째 글의 글자)
    json: list = field(default_factory=list)  # (부르는 방법, 같은지)
    findings: list = field(default_factory=list)
    unknown: bool = False


def read_input(text):
    rows = text.replace("\r\n", "\n").split("\n")
    while rows and not rows[-1]:
        rows.pop()
    if len(rows) != 2:
        raise ValueError("견줄 두 글을 한 줄에 하나씩, 두 줄로 적어 주세요.")
    pair = [ESCAPE.sub(lambda m: m[0] if 0xD800 <= int(m[1], 16) < 0xE000 else chr(int(m[1], 16)), row) for row in rows]
    pair = [v.encode("utf-8", "replace").decode() for v in pair]  # 짝을 잃은 글자는 DB에 묻지 못한다
    if any(len(v) > MAX_VALUE for v in pair):
        raise ValueError(f"한 줄은 {MAX_VALUE}글자까지 볼 수 있습니다.")
    return pair


def shown(value):
    return clean(hide(value), MAX_VALUE)


def named(char):
    if not char:
        return "없음"
    seen = char if char.isprintable() and not unicodedata.combining(char) and char != " " else ""
    return f"{seen} U+{ord(char):04X} {unicodedata.name(char, '이름 없음')}".strip()


def differing(a, b):
    out = []
    for i in range(max(len(a), len(b))):
        x, y = a[i:i + 1], b[i:i + 1]
        if x != y:
            out.append((i + 1, named(x), named(y)))
    return out[:12]


def look_same(text):
    a, b = read_input(text)
    results = compare(a, b)
    masked = hide(a) != a or hide(b) != b
    looked = Looked(shown(a), shown(b), [(group, call, same) for group, call, same, _key in results], [] if masked else differing(a, b))
    looked.unknown = any(same is None for *_x, same, _key in results)
    if LITERAL.fullmatch(a):
        eight, seven, js = from_json(a, b)
        looked.json = [("PHP 8 `==`", eight), ("PHP 7 `==`", seven), ("JavaScript `==`", js)]
    find(looked, a, b, {key: same for *_x, same, key in results})
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def find(looked, a, b, same):
    calls = {key: call for _group, call, _rule, key in ROWS}
    pair = f"{looked.first}\n{looked.second}"

    def add(severity, title, keys, why, fix):
        looked.findings.append(Finding(severity, title, [pair, *(f"같다고 봄: {k.replace('`', '')}" for k in keys)], why, fix, ""))

    loose = [call for call, hit in looked.json if hit]
    if loose and a in ("true", "false", "null"):
        add(HIGH, "JSON으로 온 참, 거짓이 글과 같아짐", loose, "PHP의 `==`는 한쪽이 참이나 거짓이면 다른 쪽도 참, 거짓으로 바꿔 견줍니다. 비어 있지 않은 글은 거의 모두 참이라, 비밀 값 자리에 `true`를 보내면 무엇과도 같아집니다.", "`===`나 `hash_equals`를 씁니다. JSON에서 꺼낸 값은 글인지(`is_string`) 먼저 봅니다.")
    elif loose and a != b:
        add(MIDDLE, "JSON으로 온 수가 다른 글과 같아짐", loose, "한쪽이 수면 다른 쪽 글을 수로 바꿔 견줍니다. PHP 7은 앞부분의 숫자만 읽고, 숫자가 없으면 0으로 봅니다. 그래서 PHP 7에서는 `0`이 `admin`과도 같았습니다.", "두 값의 종류를 먼저 맞추고 `===`로 견줍니다.")
    if a == b:
        return
    if same["php"] or same["php7"]:
        zero = ZERO.fullmatch(a.strip()) and ZERO.fullmatch(b.strip())
        why = "PHP의 `==`는 두 글이 모두 수로 읽히면 수로 견줍니다."
        if zero:
            why += " `0e`로 시작하고 뒤가 모두 숫자면 0의 거듭제곱이라 언제나 0입니다. 비밀번호의 MD5나 SHA-1이 우연히 이런 모양이면, 같은 모양이 되는 다른 비밀번호로도 로그인됩니다."
        add(HIGH, "PHP의 `==`가 다른 글을 같은 수로 봄", [calls[k] for k in ("php", "php7") if same[k]], why, "`===`를 쓰고 `in_array`에는 셋째 값으로 `true`를 줍니다. 비밀번호는 `password_verify`, 토큰은 `hash_equals`로 견줍니다.")
    if hits := [k for k in DB if same[k]]:
        only_case = same["lower"] and a.isascii() and b.isascii()
        space = a.rstrip(" ") == b.rstrip(" ")
        add(MIDDLE if only_case or space else HIGH, "DB는 같은 사람으로 봄", [calls[k] for k in hits],
            ("MariaDB와 옛 MySQL은 끝의 빈칸을 세지 않습니다. " if space else "이 규칙은 대소문자와 악센트를 모두 떼고 견줍니다. " if not only_case else "이 규칙은 대소문자를 가리지 않습니다. ")
            + "앱은 다른 글로 보는데 DB는 같은 줄을 찾아 줍니다. 막아 둔 이름인지 앱에서 확인해도 지나가고, 적어 낸 메일 주소로 다른 사람의 비밀번호 재설정 링크를 보내게 됩니다.",
            "찾은 뒤에는 적어 낸 값이 아니라 DB에서 꺼낸 값을 씁니다. 메일은 `user.email`로 보냅니다. 글자까지 같아야 하는 열은 `utf8mb4_bin`이나 `utf8mb4_0900_bin`으로 만듭니다.")
    folds = {k: same[k] for k in FOLDS}
    if len(set(folds.values())) > 1:
        add(MIDDLE, "대소문자를 접는 방법이 언어마다 다름", [calls[k] for k in FOLDS if folds[k]], "켈빈 기호 `\u212a`와 긴 에스 `ſ`, 독일어 `ß`, 터키어 `İ`와 `ı`는 언어와 함수마다 다르게 접힙니다. 확인하는 곳과 저장하는 곳이 다른 함수를 쓰면 한쪽에서는 다른 이름, 한쪽에서는 같은 이름이 됩니다.", "한 곳에서 한 번만 바꿔 저장하고, 그 값으로만 확인하고 찾습니다. 받을 글자를 `[a-z0-9._-]`처럼 정해 두면 이런 일이 없습니다.")
    if same["nfc"]:
        add(MIDDLE, "눈으로는 똑같은 글인데 다른 값", [calls["nfc"]], "한 글자로 적은 것과 여러 글자를 겹쳐 적은 것입니다. 화면에는 똑같이 보입니다. 맥에서 만든 한글 파일 이름도 자음과 모음으로 나뉘어 올 수 있습니다. 바꾸지 않고 저장하면 같은 이름이 둘 생깁니다.", "받자마자 NFC로 바꾸고, 바꾼 값을 확인하고 저장합니다.")
    elif same["nfkc"] and not same["lower"]:
        add(MIDDLE, "모양을 고르면 같은 글이 됨", [calls["nfkc"]], "전각 글자나 `①`, `ﬁ`처럼 모양만 다른 글자는 NFKC로 바꾸면 보통 글자가 됩니다. 확인한 뒤에 바꾸면 막아 둔 이름이 만들어집니다.", "먼저 바꾸고 나서 확인합니다.")
    if same["php_lower"] is False and same["lower"] and not looked.findings:
        add(LOW, "PHP의 `strtolower`는 영문만 바꿈", [calls["lower"]], "PHP 8.2부터 `strtolower`는 영문 말고는 바꾸지 않습니다. 다른 언어로 만든 쪽과 결과가 갈립니다.", "`mb_strtolower`를 씁니다.")
    if not looked.findings and any(hit for _g, _c, hit in looked.rows):
        add(LOW, "대소문자를 가리는 곳과 가리지 않는 곳이 있음", [c for _g, c, hit in looked.rows if hit], "한쪽은 같다고 보고 한쪽은 다르다고 봅니다.", "저장하기 전에 한 모양으로 바꿉니다.")


def is_same(text):
    """두 줄이 모두 짧은 한 낱말이고, 다른데 같다고 보는 곳이 있는 글"""
    if len(text) > 420:
        return False
    try:
        a, b = read_input(text)
    except ValueError:
        return False
    if a == b or not a or not b or re.search(r"\S[ \t]+\S", a + "\n" + b):
        return False
    return any(hit for *_x, hit, _key in compare(a, b))


SAMPLE = "minseo@caf\u00e9.example\nMinseo@cafe.example\n"


def register(app):
    @app.route("/tools/same", methods=["GET", "POST"])
    def same_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_same(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("same_tool.html", looked=looked, error=error, text=text)
