"""새어 나간 열쇠 알아보기: 붙여 넣은 글에서 열쇠를 찾아 어느 서비스의 것인지, 무엇을 할 수 있는지, 어떻게 끊는지 알려 준다.

값은 앞머리만 남기고 가린다. 저장하지 않고, 살아 있는지 보려고 접속하지도 않는다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.code_base import PLACEHOLDER, is_secret
from lab.code_other import SECRET_LINE
from lab.key_shapes import SHAPES, SURE, aws_account, github_real, tail
from lab.pcap_base import SEVERITY_ORDER, clean

MAX_TEXT, MAX_LINE = 1_000_000, 20_000
RULES = [(s, re.compile(s.pattern)) for s in SHAPES]
# 설명서의 예제나 자리만 채운 값
MADE_UP = re.compile(r"EXAMPLE|(?i:x{8,}|0{10,}|1234567890|abcdefghij|your[-_]?|placeholder|redacted|<[a-z -]+>)|\*{4,}|\.{3}")
ENV = re.compile(r"^\s*(?:export\s+|set\s+)?([A-Za-z_][\w.-]{1,60})\s*[=:]\s*[\"']?([^\s\"'#]{6,300})[\"']?\s*;?\s*$")


@dataclass
class Key:
    shape: object
    shown: str
    lines: list
    severity: str
    notes: list = field(default_factory=list)


@dataclass
class Looked:
    keys: list
    named: list  # (이름, 줄): 어느 서비스의 것인지 알 수 없는 비밀 값
    rows: int
    urgent: int = 0


def hidden(shape, value):
    """앞머리만 남긴 값. 주소에 적힌 비밀번호는 모두 가린다."""
    if shape.key == "private":
        return clean(value, 60)
    if shape.key == "google-json":
        return '"type": "service_account"'
    if shape.key in ("database", "aws-secret", "azure-storage", "jwt", "azure-client", "telegram", "terraform"):
        return f"****({len(value)}글자)"
    if m := re.match(r"https://[^/]+/(?:api/webhooks|services|workflows|triggers)/", value):
        return m[0] + "****"
    head = re.match(r"(?:github_pat_|sk-(?:ant-\w{3,5}\d\d-|proj-|svcacct-|admin-)?|[a-z]{2,8}_(?:[a-z0-9]{2,11}_)?|[A-Za-z]{2,8}[-.]|A[KS]IA|AIza|SK|dapi)", value)
    return f"{head[0] if head else value[:3]}****({len(value)}글자)"


def look_keys(text):
    text = text[:MAX_TEXT].replace("\r\n", "\n")
    if not text.strip():
        raise ValueError("열쇠가 적힌 글을 붙여 넣어 주세요. 앞뒤 줄을 함께 넣어도 됩니다.")
    found, named, taken = {}, [], set()
    rows = text.split("\n")
    for no, row in enumerate(rows, 1):
        row, spans = row[:MAX_LINE], []
        for shape, rule in RULES:
            for m in rule.finditer(row):
                if any(a < m.end() and m.start() < b for a, b in spans):
                    continue
                value = m["value"] if "value" in rule.groupindex else m[0]
                spans.append(m.span())
                if shape.key == "database" and (PLACEHOLDER.match(value) or value.lower() in ("password", "pass", "pwd", "secret", "changeme")):
                    continue
                key = found.get((shape.key, value))
                if key:
                    key.lines.append(no)
                    continue
                key = found[shape.key, value] = Key(shape, hidden(shape, value), [no], shape.level)
                judge(key, value, m, row[m.end():] + "\n".join(rows[no:no + 4])[:2000])
        taken.update([no] if spans else [])
        if no not in taken and len(named) < 50:
            pairs = [(m.group(1) or m.group(3), m.group(2) or m.group(4)) for m in SECRET_LINE.finditer(row[:2000])]
            pairs += [m.groups() for m in [ENV.match(row[:2000])] if m]
            for name in dict.fromkeys(name for name, value in pairs if is_secret(name, value) and not MADE_UP.search(value)):
                named.append((clean(name, 60), no))
    keys = list(found.values())
    kinds = {k.shape.key for k in keys}
    if "google-json" in kinds:  # 서비스 계정 파일: 안에 든 비밀 열쇠를 따로 세지 않고, 비밀 열쇠가 없으면 뺀다
        whole = '"private_key"' in text
        keys = [k for k in keys if k.shape.key != ("private" if whole else "google-json")]
    for key in keys:
        if key.shape.key == "aws" and "aws-secret" not in kinds and key.severity == "높음":
            key.severity = "중간"
            key.notes.append("이 글에는 짝이 되는 비밀 키가 보이지 않습니다. 다른 줄이나 파일에 있는지 찾으세요.")
    keys.sort(key=lambda k: (SEVERITY_ORDER.index(k.severity) if k.severity else 9, k.lines[0]))
    return Looked(keys, named, len(rows), sum(k.severity == "높음" for k in keys))


def judge(key, value, m, after):
    """값의 모양만으로 더 알 수 있는 것."""
    kind = key.shape.key
    real = github_real(value)
    if MADE_UP.search(value) and kind not in ("private", "google-json", "database"):
        key.severity, key.notes = "", ["설명서에 나오는 예제이거나 자리만 채운 값으로 보입니다."]
    elif real is False:
        key.severity = "낮음"
        key.notes.append("GitHub 토큰은 마지막 여섯 글자로 앞부분을 검산할 수 있는데 맞지 않습니다. 지어냈거나 글자가 빠진 값입니다.")
    elif real:
        key.notes.append("마지막 여섯 글자의 검산이 맞습니다. GitHub가 정말 만든 모양이니 살아 있다고 보고 움직이세요.")
    if kind in ("aws", "aws-temp") and key.severity and (account := aws_account(value)):
        key.notes.append(f"번호에 AWS 계정이 들어 있습니다: `{account}`. 회사의 어느 계정인지 찾을 때 씁니다. 2019년 앞에 만든 키라면 맞지 않습니다.")
    if kind == "private" and not re.search(r"[A-Za-z0-9+/=]{40}", after[:2000]):
        key.severity, key.notes = "", ["머리글만 있고 열쇠의 내용이 없습니다. 자리만 표시한 것으로 보입니다."]
    if kind == "database":
        host = re.sub(r":\d+\Z", "", m["host"])
        if re.fullmatch(r"localhost|127\.\d+\.\d+\.\d+|\[::1\]", host):
            key.severity = "낮음"
            key.notes.append("내 컴퓨터의 데이터베이스입니다. 다른 곳에도 같은 비밀번호를 쓰는지 보세요.")
        elif "." not in host or re.match(r"10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.", host):
            key.notes.append("안쪽 네트워크의 주소라 바깥에서 바로 닿지는 않습니다. 안으로 들어온 사람에게는 그대로 쓰입니다.")


ORDER = [
    ("누가 보았는지부터 봅니다", "공개 저장소, 공개된 페이지, 모르는 사람이 있는 대화방에 올라갔다면 이미 가져갔다고 봅니다. 공개 저장소를 훑는 프로그램은 몇 분이면 찾아냅니다."),
    ("공개되었다면 먼저 끊습니다", "프로그램이 잠깐 멈추더라도 끊는 것이 먼저입니다. 동료만 본 곳이라면 새것을 만들어 바꾼 뒤에 끊어도 됩니다."),
    ("같은 열쇠를 쓰는 곳을 모두 찾습니다", "서버, 자동 빌드, 동료의 컴퓨터에 복사해 둔 것까지 바꿔야 옛것을 끌 수 있습니다."),
    ("쓰인 기록을 봅니다", "샌 때부터 끊은 때까지 모르는 주소와 시각을 찾습니다. 새 계정이나 새 열쇠를 만들어 두었다면 그것도 끕니다."),
    ("글에서 지우는 것은 마지막입니다", "저장소에서 지워도 옛 커밋과 남의 복사본에 남습니다. 끊지 않고 지우기만 한 열쇠는 그대로 살아 있습니다."),
]


def letters(count, seed, among="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"):
    """연습용으로 지어낸 글자. 아무 서비스에서도 쓰이지 않는다."""
    out = []
    for n in range(count):
        seed = (seed * 1103515245 + 12345 + n) % 2147483648
        out.append(among[(seed >> 12) % len(among)])
    return "".join(out)


def made_github(seed):
    body = letters(30, seed)
    return "ghp" + "_" + body + tail(body)


def sample():
    """값을 코드에 그대로 적으면 저장소의 비밀 값 검사에 걸리므로, 실행할 때 지어낸다."""
    capital = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    return "\n".join([
        "# 배포에 쓰는 설정 (동료에게 메신저로 보냄)", "AWS_ACCESS_KEY_ID=" + "AKIA" + letters(16, 11, capital), "AWS_SECRET_ACCESS_KEY=" + letters(40, 23), "GITHUB_TOKEN=" + made_github(37),
        "STRIPE_PUBLISHABLE=" + "pk_" + "live_" + letters(24, 41), "STRIPE_SECRET=" + "sk_" + "live_" + letters(24, 43), "DATABASE_URL=postgresql://shop:" + letters(14, 53) + "@db.shop.example:5432/shop",
        "SLACK_WEBHOOK=https://hooks." + "slack.com/services/" + "T" + letters(10, 59, capital) + "/B" + letters(10, 61, capital) + "/" + letters(24, 67), "ADMIN_PASSWORD=" + letters(12, 71), ""])


def register(app):
    @app.route("/tools/keys", methods=["GET", "POST"])
    def key_tool():
        looked = error = None
        if request.method == "POST":
            sent = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_keys(sample())
                else:
                    looked = look_keys(sent.read(MAX_TEXT).decode("utf-8", "replace") if sent and sent.filename else request.form.get("text", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("key_tool.html", looked=looked, error=error, order=ORDER, shapes=SHAPES)


def is_key(text):
    """글 전체가 열쇠 하나인가. JWT는 토큰 도구가, 비밀 열쇠 파일은 인증서 도구가 본다."""
    text = text.strip()
    return len(text) < 3000 and "\n" not in text and any(s.key not in ("jwt", "private", "google-json", "database", "aws-secret") and rule.fullmatch(text) for s, rule in RULES)


def has_keys(text):
    """글 어딘가에 어느 서비스의 것인지 분명한 열쇠가 있는가."""
    return bool(SURE.search(text[:200_000]))
