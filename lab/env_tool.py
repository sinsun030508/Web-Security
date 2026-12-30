"""`.env` 한 장을 다섯 프로그램이 어떻게 읽는지 견주어, 비밀번호가 잘리거나 비는 줄을 찾는다.

값은 저장하지 않고 화면에도 길이만 보여 준다. bash로 실행하지 않는다. 읽는 법은 `lab/env_rules.py`에 있다.
"""

import re
from dataclasses import dataclass

from flask import render_template, request

from lab.env_rules import MAX_TEXT, NAMES, read_all
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

TITLES = {"docker": "docker run --env-file", "compose": "docker compose", "node": "Node dotenv", "python": "python-dotenv", "bash": "bash의 . ./.env"}
PAIR = re.compile(r"^[ \t]{0,20}(?:export[ \t]{1,5})?([A-Z][A-Z0-9_]{1,60})[ \t]?=", re.M)
KNOWN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,60}")
SECRET = re.compile(r"PASS|PWD|SECRET|TOKEN|(?:^|_)(?:KEY|PW|SALT|DSN|AUTH)$|(?:API|PRIVATE|SIGNING|ENCRYPT\w*|JWT|ACCESS)_?KEY|CREDENTIAL|DATABASE_URL|(?:DB|REDIS|MONGO\w*|AMQP)_UR[IL]", re.I)
WEAK = re.compile(r"(?:change[-_ ]?me|password|passwd|secret|admin|root|test|default|example|qwerty|letmein|your[-_].{0,30}|1234\d{0,6}|postgres|mysql)[!1]{0,3}", re.I)
SHOWN = 200

GOOD = """# 특수 글자가 든 값은 작은따옴표로 감쌉니다.
# docker run --env-file만 따옴표를 값으로 읽으므로, 그때는 docker compose를 씁니다.
DB_PASSWORD='...'

# 새 비밀번호는 어디서나 같게 읽히는 글자로 만듭니다.
openssl rand -hex 32"""
GOOD_BASH = """# .env를 bash로 실행하지 않습니다. 읽어 줄 프로그램에 맡깁니다.
docker compose --env-file .env up -d
node --env-file=.env app.js"""
GOOD_CHECK = """// 켜질 때 길이를 확인하면, 잘리거나 빈 값으로 돌아가는 일이 없습니다.
if ((process.env.JWT_SECRET ?? "").length < 32) {
  throw new Error("JWT_SECRET이 너무 짧습니다");
}"""


@dataclass
class Looked:
    findings: list
    notes: list
    table: list  # (줄, 이름, 비밀인지, [프로그램마다의 말], 모두 같은지)
    names: list


def is_env(text):
    rows = [r for r in text[:100_000].split("\n") if r.strip() and not r.lstrip().startswith("#")]
    pairs = sum(1 for r in rows if PAIR.match(r))
    return pairs >= 2 and pairs * 10 >= len(rows) * 7 and not re.search(r"^\s*(?:if|for|function|then|fi|done|echo|\[)\b", text[:100_000], re.M)


def size(value):
    return "없음" if value is None else "빈 값" if value == "" else f"{len(value):,}글자"


def told(values):
    """프로그램마다 읽은 길이. 같은 것끼리 묶는다."""
    groups = {}
    for name, value in values.items():
        groups.setdefault(size(value), []).append(TITLES[name])
    return [f"{', '.join(names)}: {length}" for length, names in groups.items()]


def look_env(text):
    if not PAIR.search(text) and not re.search(r"^[ \t]{0,20}[A-Za-z_][\w.-]{0,60}=", text, re.M):
        raise ValueError("`이름=값`처럼 적은 줄이 없습니다. `.env` 파일을 그대로 넣으세요. 값은 저장하지 않습니다.")
    cut = len(text) > MAX_TEXT
    read = read_all(text)
    rows = text.split("\n")
    kinds, findings, table = {}, [], []
    keys = {}
    for name in NAMES:
        for key, no in read[name].lines.items():
            keys.setdefault(key, no)
    shown = lambda key: key if KNOWN.fullmatch(key) else "(이름 모양이 아님)"  # noqa: E731
    stopped = {name for name in NAMES if read[name].error}

    for key, no in sorted(keys.items(), key=lambda pair: pair[1])[:2000]:
        if not KNOWN.fullmatch(key):
            continue
        values = {name: read[name].values.get(key) for name in NAMES if name not in stopped and not (name == "bash" and no in read["bash"].runs)}
        secret = bool(SECRET.search(key))
        same = len(set(values.values())) <= 1
        table.append((no, shown(key), secret, [("멈춤" if name in stopped else "명령으로 실행" if name not in values else size(values[name])) for name in NAMES], same))
        have = [v for v in values.values() if v]
        raw = rows[no - 1].partition("=")[2].strip() if 0 < no <= len(rows) else ""
        if same or not have:
            if secret and have and (WEAK.fullmatch(have[0]) or len(have[0]) < 8) and not raw.startswith("$"):
                kinds.setdefault("weak", []).append((no, key, True, [f"모두 {size(have[0])}"]))
            continue
        longest = max(have, key=len)
        plain = raw.strip("'\"`")
        if any(v == "" or v is None for v in values.values()):
            kind = "empty"
        elif any(v != longest and len(v) < len(longest) and longest.lstrip("'\"").startswith(v) and len(longest) - len(v) > 2 for v in have) and "#" in raw:
            kind = "hash"
        elif "$" in raw and not raw.startswith("'"):
            kind = "dollar"
        elif raw[:1] in ("'", '"', "`") and {v.strip().strip("'\"`") for v in have} == {plain}:
            kind = "quote"
        elif len({v.rstrip() for v in have}) == 1:
            kind = "space"
        elif "\\" in raw:
            kind = "slash"
        else:
            kind = "other"
        kinds.setdefault(kind, []).append((no, key, secret, told(values)))

    for kind, (title, why, fix, good) in {
        "empty": ("어떤 프로그램에는 빈 값으로 들어가는 줄", "값의 맨 앞에 `#`이나 `$`가 있으면 그 뒤를 설명이나 변수로 읽습니다. 빈 비밀번호를 받아 주는 앱이라면 누구나 들어옵니다.", "값을 작은따옴표로 감싸고, 켜질 때 값의 길이를 확인합니다.", GOOD_CHECK),
        "hash": ("`#`에서 잘리는 줄", "`#`부터 끝까지를 설명으로 읽는 프로그램이 있습니다. 긴 비밀번호를 적었는데 앞의 몇 글자만 쓰이면, 맞혀 보기로 뚫립니다. Node의 dotenv는 띄어쓰기가 없어도 자릅니다.", "값을 작은따옴표로 감쌉니다.", GOOD),
        "dollar": ("`$` 뒤를 변수로 바꾸는 줄", "`docker compose`와 bash는 `$이름`을 다른 변수의 값으로 바꿉니다. 그런 변수가 없으면 그 부분이 사라져 비밀번호가 짧아집니다. 오류는 나지 않습니다.", "작은따옴표로 감쌉니다. 작은따옴표 안의 `$`는 python-dotenv만 `${이름}` 꼴을 바꿉니다.", GOOD),
        "quote": ("따옴표까지 값으로 읽는 줄", "`docker run --env-file`은 `=` 뒤를 있는 그대로 씁니다. 서버와 내 컴퓨터의 비밀번호가 따옴표만큼 달라집니다. 급히 맞추려고 비밀번호를 쉬운 것으로 바꾸는 일이 생깁니다.", "`docker run`으로만 켠다면 따옴표를 빼고, 아니면 `docker compose`를 씁니다.", GOOD),
        "space": ("줄 끝의 보이지 않는 글자까지 값이 되는 줄", "줄 끝의 빈칸이나 윈도우의 줄바꿈(`\\r`)을 값으로 읽는 프로그램이 있습니다. 눈으로는 같아 보이는데 비밀번호가 맞지 않습니다.", "줄 끝의 빈칸을 지우고, 파일을 LF 줄바꿈으로 저장합니다.", "sed -i 's/[ \\t\\r]*$//' .env"),
        "slash": ("`\\`를 다르게 읽는 줄", "큰따옴표 안의 `\\n`이나 `\\\\`를 줄바꿈이나 글자 하나로 바꾸는 프로그램이 있고, 그대로 두는 프로그램이 있습니다.", "`\\`가 없는 값으로 바꾸거나 작은따옴표로 감쌉니다.", GOOD),
        "other": ("프로그램마다 다르게 읽는 줄", "같은 줄에서 서로 다른 값을 읽습니다.", "값을 작은따옴표로 감쌉니다.", GOOD),
        "weak": ("짧거나 처음 값 그대로인 비밀 값", "여덟 글자가 안 되거나 설명서의 예에 나오는 값입니다. 토큰의 서명 열쇠라면 토큰 하나로 맞혀 볼 수 있습니다.", "길고 무작위인 값으로 바꿉니다.", "openssl rand -hex 32"),
    }.items():
        found = kinds.get(kind)
        if not found:
            continue
        found.sort(key=lambda one: not one[2])
        secret = found[0][2]
        proof = []
        for no, key, _, lines in found[:5]:
            proof += [f"{no}행  {key}", *(f"    {line}" for line in lines)]
        if len(found) > 5:
            proof.append(f"그 밖에 {len(found) - 5}줄")
        level = "낮음" if not secret else "높음" if kind == "empty" else "중간"
        findings.append(Finding(level, title.replace("`", ""), proof, why, fix, good))

    runs = [no for no in read["bash"].runs if 0 < no <= len(rows)]
    if runs:
        calls = [no for no in runs if re.search(r"\$\(|`", rows[no - 1])]
        findings.append(Finding("중간" if calls else "낮음", "bash로 읽으면 명령으로 실행되는 줄", [f"{no}행" for no in runs[:8]] + ([f"그 밖에 {len(runs) - 8}줄"] if len(runs) > 8 else []),
                                "`. ./.env`나 `source .env`는 파일을 명령으로 실행합니다. 띄어쓰기 뒤의 글자, 거꾸로 된 따옴표와 `$( )` 안의 글자가 명령이 됩니다. 남이 고칠 수 있는 `.env`라면 서버의 명령을 내준 것과 같습니다.", "bash로 읽지 말고, 읽어 줄 프로그램에 맡깁니다.", GOOD_BASH))
    halted = [(name, read[name].error) for name in NAMES if read[name].error]
    if halted:
        findings.append(Finding("중간", "파일 전체를 읽지 못하고 멈추는 줄", [f"{TITLES[name]}: {no}행" for name, no in halted], "이 줄에서 오류를 내고 멈춥니다. 오류를 못 본 채 앱이 기본값으로 켜지면 비밀 값이 빈 채로 돌아갑니다.", "이름에는 영문자, 숫자, `_`만 쓰고, 따옴표의 짝을 맞춥니다.", GOOD))
    skipped = [no for no in read["python"].runs if 0 < no <= len(rows)]
    if skipped:
        findings.append(Finding("낮음", "python-dotenv가 건너뛰는 줄", [f"{no}행" for no in skipped[:8]], "읽지 못한 줄은 경고만 남기고 지나갑니다. 그 값은 앱에 없습니다.", "따옴표의 짝을 맞추고, 따옴표 뒤에는 설명 말고 다른 글자를 적지 않습니다.", GOOD))
    names = {}
    for m in PAIR.finditer(text):
        names.setdefault(m[1], []).append(text.count("\n", 0, m.start(1)) + 1)
    twice = [(key, nos) for key, nos in names.items() if len(nos) > 1]
    if twice:
        findings.append(Finding("낮음", "같은 이름을 두 번 적음", [f"{clean(key, 60)}: {', '.join(map(str, nos[:6]))}행" for key, nos in twice[:6]], "다섯 프로그램 모두 마지막 줄을 씁니다. 위의 줄만 고치면 바뀌지 않습니다.", "한 줄만 남깁니다.", ""))

    notes = ["값은 길이만 보여 줍니다. 저장하지 않고, 다른 곳에 보내지도 않습니다.", "바깥에 이미 정해진 환경 변수는 하나도 없다고 보고 셈했습니다. 이미 있는 변수는 보통 `.env`보다 먼저입니다."]
    if cut:
        notes.append(f"처음 {MAX_TEXT:,}글자만 보았습니다.")
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return Looked(findings, notes, table, [TITLES[name] for name in NAMES])


def as_text(looked):
    lines = [".env 살펴보기 보고서", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", *(f"   {p}" for p in f.proof), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join(lines + looked.notes).replace("`", "") + "\n"


SAMPLE_CUT = """\
# 꽃집 주문 앱
APP_PORT=3000
DB_HOST=db
DB_USER=shop
DB_PASSWORD=lily#7f3kQ!9mZx-2wTb
SESSION_SECRET="Zp4$Rk9vLm2sQx7"
MAIL_FROM="꽃집 <hello@flower.example>"
"""
SAMPLE_QUOTE = """\
# 도서 대여 서버
DB_PASSWORD="T9x-harbor-41-meadow"
ADMIN_TOKEN=#a81f0c2277be  # 1월에 바꿈
API_KEY='k3-moss-9921-river' 
LOG_LEVEL=info
"""
SAMPLE_BASH = """\
export DB_PASSWORD=autumn rain 1998
BACKUP_NAME=$(hostname)
JWT_SECRET=changeme
JWT_SECRET=secret
"""


def register(app):
    @app.route("/tools/env", methods=["GET", "POST"])
    def env_tool():
        looked = error = None
        if request.method == "POST":
            text = {"cut": SAMPLE_CUT, "quote": SAMPLE_QUOTE, "bash": SAMPLE_BASH}.get(request.form.get("sample")) or sent_text()
            try:
                looked = look_env(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("env_tool.html", looked=looked, error=error, shown=SHOWN)
