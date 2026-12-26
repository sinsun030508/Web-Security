"""같은 YAML을 다르게 읽는 프로그램들: 설정을 넣으면 따옴표 없는 값을 일곱 라이브러리가 어떤 값으로 읽는지 보여 준다.

`열쇠: 값` 줄과 목록만 본다. 넣은 것은 저장하지 않고, 비밀 값은 가린다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.yaml_rules import FIRST, PROGRAMS, read

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_ROWS, MAX_SHOWN = 50_000, 1000, 60
ROW = re.compile(r"(?P<gap> *)(?P<dash>(?:- +)*)(?P<rest>.*)")
PAIR = re.compile(r"(?P<q>[\"']?)(?P<key>[^\s:#\"'\[\]{},&*!|>%@`?-][^:#\"'\[\]{}]{0,100}|<<)(?P=q)[ \t]*:(?:[ \t]+(?P<value>.*))?")
KINDS = {"null": "빈 값", "bool": "참거짓", "int": "수", "float": "소수", "date": "날짜", "sym": "심볼", "str": "글", "error": "오류"}
MODE = re.compile(r"(?i:mode|perm|umask|chmod)")
SECRET = re.compile(r"(?i:pass(?:word|wd|phrase)?|secret|token|api_?key|private_?key|credential)")
ON_OFF = {"yes", "no", "on", "off", "y", "n"}


@dataclass
class Line:
    no: int
    key: str
    value: str
    cells: list  # (종류, 보여 줄 값)
    differs: bool


@dataclass
class Looked:
    rows: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    same: int = 0
    quoted: int = 0
    skipped: list = field(default_factory=list)  # 보지 않은 줄 번호


def uncomment(text):
    """따옴표 밖의 ` #` 뒤를 뗀다."""
    quote = ""
    for i, c in enumerate(text):
        if quote:
            quote = "" if c == quote else quote
        elif c in "\"'" and (i == 0 or text[i - 1] in " \t[{,:"):
            quote = c
        elif c == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
    return text.rstrip()


def parse(text):
    """(줄 번호, 열쇠 이름, 값, 겹친 열쇠의 앞 줄 번호). 값이 None이면 보지 않은 줄"""
    out, skipped, stack, block = [], [], [], None
    for no, raw in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        body = uncomment(raw.replace("\t", "    ") if not raw.strip() else raw)
        if not body.strip():
            continue
        depth = len(body) - len(body.lstrip(" "))
        if block is not None:
            if depth > block:
                continue
            block = None
        if body.strip() in ("---", "..."):
            stack = []
            continue
        m = ROW.fullmatch(body)
        rest, at = m["rest"], depth + len(m["dash"])
        if m["dash"]:
            stack = [s for s in stack if s[0] <= depth]
            stack = [s for s in stack if s[0] < at]
        else:
            stack = [s for s in stack if s[0] <= at]
        pair = PAIR.fullmatch(rest)
        if not pair:
            if m["dash"] and rest and not rest.startswith(("\"", "'", "[", "{", "&", "*", "!", "|", ">", "?", "%", "@", "`")) and ": " not in rest:
                out.append((no, "- ", rest, None))
            elif m["dash"] and re.fullmatch(r"\"[^\"\\]*\"|'[^']*'", rest):
                out.append((no, "- ", "'", None))
            else:
                skipped.append(no)
            continue
        key, value = pair["key"].strip(), (pair["value"] or "").strip()
        if not stack or stack[-1][0] != at:
            stack.append((at, {}))
        seen = stack[-1][1]
        before = seen.get(key) if key != "<<" else None
        seen[key] = no
        if re.match(r"[|>][-+0-9]{0,2}$", value):
            block = depth
            skipped.append(no)
        elif re.fullmatch(r"\"[^\"\\]*\"|'[^']*'", value):
            out.append((no, key, "'", before))
        elif value and value[0] in "\"'[{&*!|>?%@`" or ": " in value or value.startswith("- "):
            skipped.append(no)
            if before:
                out.append((no, key, None, before))
        else:
            out.append((no, key, value or None, before))
    return out, skipped


def shown(kind, value):
    if kind == "date" and not value:
        return "시각까지"
    return clean(value, 60)


def look_yaml(text):
    if len(text) > MAX_TEXT or text.count("\n") > MAX_ROWS:
        raise ValueError(f"{MAX_TEXT:,}글자, {MAX_ROWS:,}줄까지 볼 수 있습니다.")
    parsed, skipped = parse(text)
    if not parsed:
        raise ValueError("`열쇠: 값` 모양의 줄이 없습니다. 예) `debug: no`")
    looked, problems, doubles = Looked(skipped=skipped[:50]), {}, []
    for no, key, value, before in parsed:
        if before:
            doubles.append(f"{no}행 {clean(key, 60)}   앞서 {before}행에도 있음")
        if value is None:
            continue
        if value == "'":
            looked.quoted += 1
            continue
        got = read(value)
        if len({pair for pair in got.values()}) == 1 and next(iter(got.values()))[1] == value:
            looked.same += 1
            continue
        masked = SECRET.search(key) or hide(f"{key}: {value}") != f"{key}: {value}"
        same = len(set(got.values())) == 1
        name = clean(key, 60)
        line = Line(no, name, "****" if masked else clean(value, 80), [(KINDS[k], "****" if masked and k != "null" else shown(k, v)) for k, v in got.values()], not same)
        judge(problems, line, key, value, got, masked)
        if not same or len(got) and any(k not in ("bool", "null") for k, _v in got.values()):
            looked.rows.append(line)
    looked.rows = looked.rows[:MAX_SHOWN]
    find(looked, problems, doubles)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def judge(problems, line, key, value, got, masked):
    """이 줄이 어떤 틈인지 하나만 고른다."""
    kinds = {k for k, _v in got.values()}
    if value.lower() in ON_OFF and "bool" in kinds and "str" in kinds:
        kind = "flip"
    elif re.fullmatch(r"[-+]?[0-9]+(?::[0-9]+)+(?:\.[0-9]*)?", value, re.A) and kinds & {"int", "float"}:
        kind = "sixty"
    elif re.fullmatch(r"[-+]?0[0-9_]+|0[oO][0-7_]+", value, re.A) and len(set(got.values())) > 1:
        kind = "mode" if MODE.search(key) else "octal"
    elif re.fullmatch(r"[0-9]+\.[0-9]*0", value, re.A) and re.search(r"(?i:version|ver\b|python|node|ruby|php|go\b|release|tag)", key):
        kind = "version"
    elif "date" in kinds:
        kind = "date"
    elif "str" in kinds and kinds & {"int", "float", "bool", "null"}:
        kind = "maybe"
    elif "error" in kinds:
        kind = "error"
    else:
        return
    told = {}
    for name, (k, v) in got.items():
        told.setdefault(f"{KINDS[k]} {'****' if masked else shown(k, v)}".strip(), []).append(PROGRAMS[name][1])
    problems.setdefault(kind, []).append(f"{line.no}행 {line.key}: {line.value}   " + " / ".join(f"{what}({', '.join(who)})" for what, who in told.items()))


def find(looked, problems, doubles):
    def add(severity, title, proof, why, fix):
        if proof:
            looked.findings.append(Finding(severity, title, proof[:12], why, fix, ""))

    add(HIGH, "끈 설정이 켜진 것으로 보일 수 있음", problems.get("flip"), "옛 규칙(YAML 1.1)은 `yes`, `no`, `on`, `off`를 참과 거짓으로 읽고, 새 규칙(1.2)은 글로 읽습니다. 글 `no`는 비어 있지 않으므로 `if (설정)`에서 참이 됩니다. 프로그램이나 라이브러리를 바꾸는 날 꺼 둔 설정이 켜집니다. 나라 이름 `NO`(노르웨이)가 거짓이 되는 반대의 일도 있습니다.", "참과 거짓은 `true`와 `false`로만 적고, 글이면 따옴표로 감쌉니다. 읽는 쪽은 값이 정말 참거짓인지 확인하고, 아니면 멈춥니다.")
    add(HIGH, "같은 열쇠가 두 번 있음", doubles, "뒤의 것을 쓰는 프로그램과 오류를 내는 프로그램이 있습니다. 사람은 앞의 것만 보고 지나치기 쉽습니다. 뒤의 것을 쓰는 곳: " + ", ".join(PROGRAMS[k][1] for k, how in FIRST.items() if how == "뒤의 것") + ".", "하나만 남깁니다. 저장할 때 `yamllint`로 겹친 열쇠를 찾습니다.")
    add(HIGH, "파일 권한이 다르게 읽힘", problems.get("mode"), "`0644`를 8진수로 읽는 프로그램은 420(`rw-r--r--`)으로, 10진수로 읽는 프로그램은 644로 봅니다. 10진수 644를 권한으로 쓰면 8진수 1204라서 전혀 다른 권한이 됩니다.", "따옴표로 감싸 `\"0644\"`로 적고, 읽는 쪽에서 8진수로 바꿉니다.")
    add(MIDDLE, "0으로 시작하는 값이 다른 수가 됨", problems.get("octal"), "`010`을 8로 읽는 곳, 10으로 읽는 곳, 글로 두는 곳이 있습니다. 우편번호나 사번처럼 수가 아닌 번호는 앞의 0도 사라집니다.", "번호는 따옴표로 감쌉니다.")
    add(MIDDLE, "`:`가 든 값이 60진법의 수가 됨", problems.get("sixty"), "옛 규칙은 `22:22`를 60진법으로 읽습니다. PyYAML은 분과 초로 보아 1342가 되고, Ruby의 Psych는 시와 분으로 보아 80520이 됩니다. 포트 연결이나 시각이 엉뚱한 수가 됩니다.", "따옴표로 감쌉니다.")
    add(MIDDLE, "버전의 끝 0이 사라짐", problems.get("version"), "`3.10`은 모든 프로그램이 소수로 읽어 `3.1`이 됩니다. 고쳐진 버전 대신 오래된 버전을 쓰게 될 수 있습니다.", "버전은 따옴표로 감쌉니다.")
    add(MIDDLE, "수나 빈 값으로 읽는 곳과 글로 읽는 곳이 갈림", problems.get("maybe"), "`12e3`이나 `1_000`처럼 수로도 글로도 보이는 값입니다. 번호나 커밋 이름, 비밀번호가 우연히 이런 모양이면 다른 값이 됩니다.", "글이면 따옴표로 감쌉니다.")
    add(LOW, "날짜의 종류가 다름", problems.get("date"), "날짜로 바꾸는 곳, 글로 두는 곳, 1970년부터의 초로 바꾸는 곳(symfony/yaml)이 있습니다. 만료일을 견줄 때 종류가 다르면 오류가 나거나 확인이 빠집니다.", "따옴표로 감싸 글로 받고, 읽는 쪽에서 정해 둔 모양으로 바꿉니다.")
    add(LOW, "읽지 못하는 곳이 있음", problems.get("error"), "어떤 프로그램은 이 값에서 오류를 냅니다. 설정 전체를 읽지 못하고 기본값으로 켜질 수 있습니다.", "따옴표로 감쌉니다.")


KNOWN_FILES = re.compile(r"^(?:apiVersion|kind|services|jobs|on|stages|openapi|swagger|detection|Resources|AWSTemplateFormatVersion|- hosts|- name|language|version):", re.M)


def is_yaml(text):
    """줄마다 `열쇠: 값`이고 다르게 읽히는 값이 있는 설정. 전용 화면이 있는 파일은 뺀다."""
    if not 2 <= text.count("\n") + 1 <= 200 or len(text) > 8000 or KNOWN_FILES.search(text) or re.search(r"[;{}<>()=]|\\", text):
        return False
    rows = [r for r in text.replace("\r\n", "\n").split("\n") if r.strip() and not r.lstrip().startswith("#")]
    if len(rows) < 2 or not all(re.match(r" *(?:- +)*(?:[A-Za-z_][\w.-]{0,60}:(?:\s|$)|\S+\s*$)", r) for r in rows) or sum(bool(re.match(r" *(?:- +)*[a-z_][\w.-]{0,60}:(?:\s|$)", r)) for r in rows) < len(rows) * 0.7:
        return False
    try:
        looked = look_yaml(text)
    except ValueError:
        return False
    return any(f.severity != LOW for f in looked.findings)


SAMPLE = """\
site:
  debug: off
  guest_upload: no
  upload_mode: 0644
  python_version: 3.10
ssh:
  ports: 22:22
  allow_root: false
  allow_root: true
members:
  first: 0012
  country: NO
"""


def register(app):
    @app.route("/tools/yaml", methods=["GET", "POST"])
    def yaml_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_yaml(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("yaml_tool.html", looked=looked, error=error, text=text, programs=PROGRAMS, first=FIRST)
