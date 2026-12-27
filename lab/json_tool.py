"""같은 JSON을 다르게 읽는 프로그램들: JSON을 넣으면 일곱 라이브러리가 받는지, 어떤 값으로 읽는지 보여 준다.

같은 열쇠가 두 번 있는 곳, 큰 수, 주석처럼 갈리는 곳을 짚는다. 넣은 것은 저장하지 않고, 비밀 값은 가린다.
"""

import json
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.json_rules import DEEPEST, PROGRAMS, Gson, Refused, read
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_SHOWN = 20_000, 40
SECRET = re.compile(r"(?i:pass(?:word|wd|phrase)?|secret|token|api_?key|private_?key|credential|authorization|cookie)")
MISSING = object()


@dataclass
class Told:
    who: str
    lib: str
    ok: bool
    what: str


@dataclass
class Looked:
    told: list = field(default_factory=list)
    rows: list = field(default_factory=list)  # (자리, [보여 줄 값])
    findings: list = field(default_factory=list)
    same: int = 0


class Tracker(Gson):
    """가장 너그러운 규칙으로 읽으면서 두 번 나온 열쇠를 적어 둔다."""

    def __init__(self, text):
        super().__init__("gs", text)
        self.twice, self.folded = [], []

    def put(self, out, key, value):
        if key in out:
            self.twice.append((key, out[key], value, self.line()))
        else:
            for other in out:
                if fold(other) == fold(key):
                    self.folded.append((other, key, self.line()))
        out[key] = value

    def line(self):
        return self.text.count("\n", 0, self.at) + 1


def fold(key):
    """Go의 encoding/json이 구조체의 칸을 찾을 때처럼 대소문자를 없앤다. ſ는 s, K(켈빈)는 k가 된다."""
    return key.replace("\u017f", "s").replace("\u212a", "k").lower()


def flat(value, at="$", out=None):
    """값마다 자리 이름을 붙여 편다."""
    out = {} if out is None else out
    if isinstance(value, dict) and value:
        for k, v in value.items():
            flat(v, f"{at}.{k}" if re.fullmatch(r"\w{1,60}", k) else f"{at}[{json.dumps(k[:60], ensure_ascii=False)}]", out)
    elif isinstance(value, list) and value:
        for i, v in enumerate(value):
            flat(v, f"{at}[{i}]", out)
    else:
        out[at] = value
    return out


def shown(value):
    if value is MISSING:
        return "없음"
    if value is None or isinstance(value, bool):
        return {None: "null", True: "true", False: "false"}[value]
    if isinstance(value, float):
        if value != value:
            return "NaN"
        if value in (float("inf"), float("-inf")):
            return "무한" if value > 0 else "-무한"
        return str(int(value)) if value.is_integer() and abs(value) < 1e21 else repr(value)
    if isinstance(value, int):
        return clean(str(value) if abs(value) < 10 ** 4000 else "아주 긴 수", 60)
    if isinstance(value, str):
        return clean(json.dumps(value, ensure_ascii=False).encode("utf-8", "backslashreplace").decode(), 60)
    return "[ ]" if isinstance(value, list) else "{ }"


def masked(at, text):
    return "****" if SECRET.search(at) or hide(text) != text else text


def look_json(text):
    if len(text) > MAX_TEXT:
        raise ValueError(f"{MAX_TEXT:,}글자까지 볼 수 있습니다.")
    if not re.search(r"[\[{]", text):
        raise ValueError("`{ }`나 `[ ]`로 된 JSON을 넣으세요. 예) `{\"role\": \"guest\", \"role\": \"admin\"}`")
    looked, got, stops = Looked(), {}, {}
    for name, (who, lib) in PROGRAMS.items():
        try:
            got[name] = read(name, text)
            looked.told.append(Told(who, lib, True, "읽음"))
        except Refused as exc:
            stops[name] = (str(exc), text.count("\n", 0, exc.at) + 1)
            looked.told.append(Told(who, lib, False, f"{stops[name][1]}행: {exc}"))
    flats = {name: flat(value) for name, value in got.items()}
    spots = list(dict.fromkeys(at for f in flats.values() for at in f))
    for at in spots:
        values = [flats[n].get(at, MISSING) if n in flats else None for n in PROGRAMS]
        cells = ["읽지 않음" if n not in flats else masked(at, shown(v)) for n, v in zip(PROGRAMS, values)]
        real = [shown(v) for n, v in zip(PROGRAMS, values) if n in flats]
        if len(set(real)) == 1:
            looked.same += 1
        else:
            looked.rows.append((clean(at, 80), cells))
    looked.rows = looked.rows[:MAX_SHOWN]
    find(looked, text, got, stops, flats, spots)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def names(keys):
    return ", ".join(PROGRAMS[k][1] for k in keys)


def find(looked, text, got, stops, flats, spots):
    def add(severity, title, proof, why, fix):
        if proof:
            looked.findings.append(Finding(severity, title, proof[:12], why, fix, ""))

    tracker = Tracker(text)
    try:
        tracker.whole()
    except Refused:
        pass
    twice = [f"{line}행 {clean(key, 40)}   앞 {masked(key, shown(a))} / 뒤 {masked(key, shown(b))}" for key, a, b, line in tracker.twice]
    add(HIGH, "같은 열쇠가 두 번 있음", twice, "여기 있는 일곱 라이브러리는 모두 오류 없이 **뒤의 것**을 씁니다. 하지만 `buger/jsonparser`와 `gjson`(Go)은 **앞의 것**을 돌려주고, Go의 `encoding/json/v2`는 오류를 냅니다. 확인하는 서버와 쓰는 서버가 다르면 확인은 앞의 값으로 하고 일은 뒤의 값으로 합니다.", "두 번 있으면 거절합니다. 파이썬은 `object_pairs_hook`, Jackson은 `STRICT_DUPLICATE_DETECTION`을 켭니다. 확인한 다음에는 받은 글이 아니라 확인한 값을 다시 JSON으로 바꿔 넘깁니다.")
    folded = [f"{line}행 {clean(a, 40)} / {clean(b, 40)}" for a, b, line in tracker.folded]
    add(HIGH, "대소문자만 다른 열쇠", folded, "사전으로 읽으면 다른 열쇠지만, Go의 `encoding/json`은 구조체에 담을 때 대소문자를 가리지 않아 같은 칸에 넣고 뒤의 것을 남깁니다. `ſ`와 켈빈 기호 `K`도 `s`, `k`와 같게 봅니다.", "모르는 열쇠가 있으면 거절합니다. Go는 `DisallowUnknownFields`만으로는 막히지 않으므로, `encoding/json/v2`를 쓰거나 열쇠를 따로 확인합니다.")
    split = [n for n in PROGRAMS if n in got]
    if stops and split:
        why = {}
        for n, (reason, line) in stops.items():
            why.setdefault(f"거절   {line}행 {reason}", []).append(n)
        add(MIDDLE, "받는 곳과 거절하는 곳이 갈림", [f"받음   {names(split)}"] + [f"{k}   {names(v)}" for k, v in why.items()], "앞의 서버가 읽지 못한 것을 오류로 막지 않고 그냥 넘기면, 뒤의 서버는 읽고 일을 합니다. 웹 방화벽을 이렇게 비켜 가기도 합니다. Gson은 주석, 작은따옴표, `;`까지 받고, 루비는 주석을, Jackson은 끝난 뒤의 글을 봐줍니다.", "읽지 못하면 그 자리에서 거절합니다. Gson은 `Strictness.STRICT`, Jackson은 `FAIL_ON_TRAILING_TOKENS`를 켭니다.")
    big, inf, broken = [], [], []
    for at in spots:
        values = {n: f[at] for n, f in flats.items() if at in f}
        numbers = {n: v for n, v in values.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
        whole = next((v for v in numbers.values() if isinstance(v, int)), None)
        if whole is not None and any(isinstance(v, float) and v != whole for v in numbers.values()):
            told = {}
            for n, v in numbers.items():
                told.setdefault(masked(at, shown(v)), []).append(n)
            big.append(f"{clean(at, 60)}   " + " / ".join(f"{k}({names(v)})" for k, v in told.items()))
        if any(isinstance(v, float) and v in (float("inf"), float("-inf")) for v in numbers.values()):
            inf.append(f"{clean(at, 60)}   무한({names(n for n, v in numbers.items() if v in (float('inf'), float('-inf')))})")
        if any(isinstance(v, str) and re.search("[\ud800-\udfff]", v) for v in values.values()):
            broken.append(clean(at, 60))
    add(MIDDLE, "큰 수가 다른 수가 됨", big, "자바스크립트와 Go(`any`로 받을 때), Gson은 수를 모두 소수로 읽습니다. 9,007,199,254,740,992(2의 53제곱)보다 크면 옆의 수로 바뀝니다. 번호가 하나 다르면 남의 글이나 남의 주문이 됩니다.", "번호는 글(`\"9007199254740993\"`)로 주고받습니다. Go는 `UseNumber`를 쓰거나 칸을 `int64`로 정합니다.")
    add(MIDDLE, "수가 무한이 됨", inf, "소수가 담을 수 있는 수보다 크면 오류 없이 무한이 됩니다. `잔액 < 값` 같은 확인이 언제나 같은 답을 냅니다. Go만 거절합니다.", "읽은 다음 유한한 수인지, 정해 둔 범위 안인지 확인합니다.")
    add(MIDDLE, "짝이 없는 서로게이트", broken, "`\\ud800`처럼 반쪽만 있는 글자입니다. 그대로 두는 곳, `\ufffd`로 바꾸는 곳(Go), 거절하는 곳(PHP)이 있습니다. 앞에서 다르다고 본 두 이름이 뒤에서 같아지거나, 저장할 때 오류가 납니다.", "읽은 글이 올바른 유니코드인지 확인하고 아니면 거절합니다.")
    proto = [clean(at, 60) for at in spots if re.search(r"\.__proto__\b", at)]
    add(MIDDLE, "`__proto__` 열쇠", proto, "읽을 때는 보통 열쇠지만, 자바스크립트에서 이 값을 다른 객체에 합치면 모든 객체의 바탕이 바뀔 수 있습니다.", "합치기 전에 받을 열쇠만 골라냅니다.")


def is_json(text):
    """갈리는 곳이 있는 JSON만. 고르는 화면에서 다른 도구가 고르지 않은 글에만 쓴다."""
    if len(text) > 8000 or not re.match(r"\s*[\[{]\s*(?:[\"\[{\]}]|-?\d)", text) or not re.search(r"\"\s*:", text):
        return False
    try:
        looked = look_json(text)
    except ValueError:
        return False
    return any(t.ok for t in looked.told) and any(f.title != "`__proto__` 열쇠" for f in looked.findings)


SAMPLE = """\
{
  "order": 9007199254740993,
  "role": "guest",
  "name": "지우",
  "role": "admin",
  "Name": "서윤",
  "price": 1e999
}
"""


def register(app):
    @app.route("/tools/json", methods=["GET", "POST"])
    def json_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_json(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("json_tool.html", looked=looked, error=error, text=text, programs=PROGRAMS, deepest=DEEPEST)
