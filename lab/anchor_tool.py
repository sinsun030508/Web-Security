"""정규식 확인의 틈: 확인에 쓰는 정규식과 통과해야 할 값을 넣으면, 값을 조금씩 바꿔 언어마다 통과하는지 보여 준다.

넣은 것은 저장하지 않는다. 느려질 수 있는 정규식은 맞춰 보지 않는다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.anchor_rules import LANGS, MAX_PATTERN, MAX_VALUE, NotHere, Unknown, matcher, split
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.regex_check import judge as judge_speed
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
WRITTEN = re.compile(r"/(.+)/([a-zA-Z]{0,8})", re.S)
ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([nrt\\]))")
LINE, AFTER, BEFORE, END, DIGIT, LETTER, GIVEN = "line", "after", "before", "end", "digit", "letter", "given"


@dataclass
class Row:
    value: str
    how: str
    kind: str
    cells: list  # (언어, [(부르는 방법, 맞는지)], 값이 통째로 들어맞는지)


@dataclass
class Looked:
    pattern: str
    flags: str
    rows: list
    findings: list
    heads: list  # (언어, 부르는 방법)
    absent: list  # (언어, 까닭)
    fixed: list  # (언어, 고친 모양)
    notes: list = field(default_factory=list)


def read_input(text):
    first, _, rest = text.replace("\r\n", "\n").lstrip("\n").partition("\n")
    first = first.strip()
    m = WRITTEN.fullmatch(first)
    pattern, flags = (m[1].replace("\\/", "/"), m[2]) if m else (first, "")
    if not pattern:
        raise ValueError("첫 줄에 정규식을, 둘째 줄부터 통과해야 할 값을 적어 주세요.")
    if len(pattern) > MAX_PATTERN:
        raise ValueError(f"정규식은 {MAX_PATTERN}글자까지 볼 수 있습니다.")
    if odd := set(flags) - set("imsDgu"):
        raise ValueError(f"표시 `{clean(''.join(sorted(odd)))}`는 모릅니다. `i`, `m`, `s`, `D`를 볼 수 있습니다.")
    values = [line for line in rest.split("\n") if line][:6]
    if not values:
        raise ValueError("둘째 줄에 통과해야 할 값을 적어 주세요. 예) `shop.example`")
    if any(len(v) > MAX_VALUE for v in values):
        raise ValueError(f"값은 {MAX_VALUE}글자까지 볼 수 있습니다.")
    return pattern, "".join(f for f in dict.fromkeys(flags) if f in "imsD"), [ESCAPE.sub(lambda e: chr(int(e[1] or e[2], 16)) if e[1] or e[2] else {"n": "\n", "r": "\r", "t": "\t", "\\": "\\"}[e[3]], v) for v in values]


def is_slow(pieces):
    """느려질 수 있거나 알 수 없으면 참. 파이썬에 없는 모양은 뜻이 같은 것으로 바꿔서 본다."""
    text = "".join("\\Z" if t == "\\z" else "(?:" if k == "open" and re.match(r"\(\?P?<\w", t) else t for k, t in pieces)
    try:
        return judge_speed(text, 0).level not in ("안전", "낮음")
    except re.error:
        raise ValueError("정규식으로 읽지 못했습니다.") from None


def ways(value):
    """통과해야 할 값 하나를 통과하면 안 될 값으로 바꾼 것들"""
    yield value + "\n", "맨 끝에 줄바꿈", END
    yield value + "\n<script>", "다음 줄에 다른 글", LINE
    yield "<script>\n" + value, "앞줄에 다른 글", LINE
    yield value + "<script>", "뒤에 다른 글", AFTER
    yield "<script>" + value, "앞에 다른 글", BEFORE
    if re.search(r"[0-9]", value):
        yield re.sub(r"[0-9]", lambda m: chr(0x0660 + int(m[0])), value), "숫자를 아랍 숫자로", DIGIT
    if re.search(r"[sSkK]", value):
        yield re.sub(r"[sSkK]", lambda m: "\u017f" if m[0] in "sS" else "\u212a", value), "`s`를 `ſ`로, `k`를 켈빈 기호로", LETTER


def visible(value):
    return clean(hide(value.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t").replace("\u017f", "ſ").replace("\u212a", "\\u212a")), 120)


def look_anchor(text):
    pattern, flags, values = read_input(text)
    pieces = split(pattern)
    if is_slow(pieces):
        raise ValueError("짧은 글로도 아주 느려질 수 있는 정규식이라 맞춰 보지 않았습니다. 먼저 정규식 살펴보기(`/tools/regex`)에서 고쳐 주세요.")
    looks, absent = {}, []
    for lang in LANGS:
        try:
            looks[lang] = matcher(pattern, flags, lang)
        except NotHere as exc:
            absent.append((LANGS[lang], str(exc)))
    if not looks:
        raise ValueError("이 정규식을 읽는 언어가 없습니다.")
    looked = Looked(clean(hide(pattern), MAX_PATTERN), flags, [], [], [], absent, fix(pieces, flags) if hide(pattern) == pattern else [])
    tries = [(values[0], "넣은 값", GIVEN), *((v, "넣은 값", GIVEN) for v in values[1:]), *ways(values[0])]
    for value, how, kind in dict((t[0], t) for t in reversed(tries)).values():
        if len(value) > MAX_VALUE + 20:
            continue
        cells = []
        for lang, look in looks.items():
            calls, whole = look(value)
            cells.append((lang, list(calls.items()), whole))
        looked.rows.append(Row(visible(value), how, kind, cells))
    order = {t[0]: i for i, t in enumerate(tries)}
    looked.rows.sort(key=lambda r: next(i for v, i in order.items() if visible(v) == r.value))
    looked.heads = [(LANGS[lang], call) for lang, calls, _w in looked.rows[0].cells for call, _hit in calls]
    find(looked, pieces)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def fix(pieces, flags):
    """앞뒤를 묶는 표시를 떼고 언어마다 글 전체를 확인하는 모양으로 다시 적는다."""
    depth, body, bar = 0, [], False
    for kind, text in pieces:
        depth += (kind == "open") - (kind == "close")
        if depth == 0 and (kind in ("head", "tail") or text in ("\\A", "\\z", "\\Z")):
            continue
        bar = bar or depth == 0 and kind == "bar"
        body.append(text)
    body = "".join(body)
    body = f"(?:{body})" if bar else body
    if re.search(r"\\[AZz]", re.sub(r"\\\\", "", body)):
        return []
    mark = "i" if "i" in flags else ""
    return [("Python", f're.fullmatch(r"{body}", v{", re.I" if mark else ""})'), ("JavaScript", f"/^{body.replace('/', chr(92) + '/')}$/{mark}.test(v)"), ("PHP", f"preg_match('~\\A{body.replace('~', chr(92) + '~')}\\z~{mark}', $v)"),
            ("Java", f'Pattern.compile("{body.replace(chr(92), chr(92) * 2)}"{", Pattern.CASE_INSENSITIVE" if mark else ""}).matcher(v).matches()'), ("Go", f"regexp.MustCompile(`{'(?i)' if mark else ''}\\A{body}\\z`).MatchString(v)"), ("Ruby", f"v.match?(/\\A{body.replace('/', chr(92) + '/')}\\z/{mark})")]


def find(looked, pieces):
    base = {(lang, call): hit for lang, calls, _w in looked.rows[0].cells for call, hit in calls}

    def passed(kind, whole=False):
        """이 모양으로 통과한 (값, [언어]). 정규식이 그 글자까지 받기로 한 것이면 뺀다."""
        out = []
        for row in looked.rows:
            if row.kind == kind:
                who = [f"{LANGS[lang]} {call}" for lang, calls, full in row.cells for call, hit in calls if hit and base[lang, call] and (whole or not full)]
                if who:
                    out.append(f"{row.value}   통과: {', '.join(who)}")
        return out

    def add(severity, title, proof, why, fix, good=""):
        if proof:
            looked.findings.append(Finding(severity, title, proof, why, fix, good))

    fixes = "\n".join(f"{code}  # {who}" for who, code in looked.fixed)
    bars = split_bars(pieces)
    if len(bars) > 1 and len({(starts(b), ends(b)) for b in bars}) > 1 and any(starts(b) or ends(b) for b in bars):
        add(HIGH, "`|` 때문에 `^`와 `$`가 갈라짐", ["   |   ".join(clean("".join(t for _k, t in b), 100) for b in bars)], "`|`는 가장 나중에 묶입니다. `^가|나$`는 `가`로 시작하거나 `나`로 끝나는 것을 모두 받습니다. `^`와 `$`가 양쪽에 함께 걸리지 않습니다.", "고르는 부분을 괄호로 묶고 그 바깥에 앞과 끝을 적습니다.", fixes)
    add(HIGH, "뒤에 무엇이 붙어도 통과", passed(AFTER), "끝을 묶지 않아 앞부분만 맞으면 됩니다. 파이썬의 `re.match`는 처음만 묶어 주고 끝은 보지 않습니다.", "글 전체를 확인합니다.", fixes)
    add(HIGH, "앞에 무엇이 붙어도 통과", passed(BEFORE), "처음을 묶지 않아 글의 어딘가에 맞는 곳이 있으면 됩니다.", "글 전체를 확인합니다.", fixes)
    if not any(f.title.startswith(("뒤에", "앞에")) and "Ruby" in f.proof[0] for f in looked.findings):
        add(HIGH, "줄 하나만 맞아도 통과", passed(LINE), "`^`와 `$`가 글 전체가 아니라 한 줄의 처음과 끝을 뜻하는 곳입니다. 루비는 언제나 그렇고, 다른 언어는 `m` 표시가 있을 때 그렇습니다. 줄바꿈 뒤에 무엇을 적어도 통과합니다.", "글 전체의 처음과 끝인 `\\A`와 `\\z`를 쓰고 `m`을 뗍니다. 자바스크립트에서는 `m`만 떼면 됩니다.", fixes)
    if not any(f.title.startswith("뒤에") for f in looked.findings):
        add(MIDDLE, "맨 끝의 줄바꿈을 놓침", passed(END), "파이썬과 PHP, 자바의 `$`는 맨 끝의 줄바꿈 바로 앞에서도 맞습니다. 통과한 값을 파일 이름이나 헤더, 명령에 쓰면 줄바꿈이 함께 들어갑니다.", "파이썬은 `re.fullmatch`, PHP는 `\\z`나 `D` 표시, 자바는 `matches()`를 씁니다.", fixes)
    add(MIDDLE, "생김새가 다른 글자가 통과", passed(LETTER, whole=True), "`i` 표시나 유니코드의 `\\w`는 `ſ`와 켈빈 기호도 받습니다. 나중에 대문자나 소문자로 바꾸면 `s`와 `k`가 되어, 이미 있는 이름과 같아질 수 있습니다.", "먼저 소문자로 바꾼 뒤에 `[a-z0-9]`처럼 받을 글자를 적어 확인합니다. 저장할 때도 바꾼 값을 씁니다.")
    add(LOW, "다른 나라의 숫자도 통과", passed(DIGIT, whole=True), "파이썬의 `\\d`와 `\\w`, PHP의 `u` 표시가 있는 `\\d`는 아랍 숫자와 전각 숫자도 받습니다. 뒤의 프로그램이 읽지 못하거나 다른 값으로 볼 수 있습니다.", "숫자만 받으려면 `[0-9]`로 적습니다.")
    lost = [f"{LANGS[lang]} {call}" for (lang, call), hit in base.items() if not hit]
    if lost and len(lost) < len(base):
        js = any("JavaScript" in x for x in lost) and any(t in ("\\A", "\\z", "\\Z") for _k, t in pieces)
        add(LOW, "언어를 옮기면 뜻이 달라짐", [f"{looked.rows[0].value}   통과하지 못함: {', '.join(lost)}"], "통과해야 할 값이 이 언어에서는 막힙니다." + (" 자바스크립트에는 `\\A`와 `\\z`가 없어서 `A`와 `z`라는 글자로 읽습니다." if js else ""), "언어를 옮길 때는 통과할 값과 막힐 값을 함께 시험합니다.")
    elif len(lost) == len(base):
        looked.notes.append("넣은 첫 값이 어느 언어에서도 통과하지 않습니다. 둘째 줄에 통과해야 할 값을 적었는지 확인해 주세요.")


def split_bars(pieces):
    out, depth = [[]], 0
    for kind, text in pieces:
        depth += (kind == "open") - (kind == "close")
        if kind == "bar" and depth == 0:
            out.append([])
        else:
            out[-1].append((kind, text))
    return out


def starts(pieces):
    return bool(pieces) and (pieces[0][0] == "head" or pieces[0][1] == "\\A")


def ends(pieces):
    return bool(pieces) and (pieces[-1][0] == "tail" or pieces[-1][1] in ("\\z", "\\Z"))


def is_anchor(text):
    """첫 줄이 앞이나 끝을 묶은 정규식이고, 다음 줄이 그것을 통과하는 짧은 값인 글"""
    rows = [r for r in text[:1500].replace("\r\n", "\n").strip("\n").split("\n")]
    if not 2 <= len(rows) <= 7 or len(text) > 1500 or not re.match(r"/?(?:\^|\\A)|/.{1,300}(?:\$|\\z)/[a-zA-Z]{0,8}\s*\Z", rows[0]) or not rows[1].strip():
        return False
    try:
        pattern, flags, values = read_input("\n".join(rows))
        if len(split(pattern)) < 2 or is_slow(split(pattern)):
            return False
        return matcher(pattern, flags, "php")(values[0])[0]["preg_match"]
    except ValueError:
        return False


SAMPLE = "/^[a-z0-9_]+$/i\nkim_soo7\n"


def register(app):
    @app.route("/tools/anchor", methods=["GET", "POST"])
    def anchor_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_anchor(text or sent_text())
            except (Unknown, ValueError) as exc:
                error = str(exc)
        return render_template("anchor_tool.html", looked=looked, error=error, text=text, langs=LANGS)
