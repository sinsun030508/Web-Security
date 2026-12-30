"""계정 목록 살펴보기: 관리자 화면이나 클라우드에서 받은 계정 목록에서, 남에게 넘어가기 쉬운 계정을 찾는다.

어디에도 접속하지 않고 붙여 넣은 글만 읽는다. 이름과 메일은 가리고, 목록에 섞인 비밀번호는 보여 주지 않는다.
"""

import csv
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean

MAX_TEXT, MAX_ROWS, SHOWN = 1_000_000, 5000, 50
IDLE_ADMIN, IDLE, FRESH, OLD_KEY = 90, 180, 30, 90
# (칸, 보여 줄 이름, 첫 줄의 모양). 위에서부터 먼저 맞는 것을 쓴다
COLUMNS = [
    ("mfa", "2단계 인증", r"2sv enrolled.*|(?:is ?)?(?:mfa|2fa|otp|totp)(?: ?(?:active|enabled|status|registered))?|two[ -]?(?:factor|step).*|2 ?(?:단계|차) ?인증.*|(?:mfa|otp) ?(?:사용|여부|상태|등록)?"),
    ("last", "마지막 로그인", r"last ?(?:sign|log)[ -]?(?:in|on)(?: ?(?:at|date|time|activity).*)?|last ?(?:seen|active|activity|access)(?: ?(?:at|date))?|password last used|(?:마지막|최근|최종) ?(?:로그인|접속|활동).*"),
    ("made", "만든 날", r"(?:user ?)?(?:creat(?:ed|ion)|joined|registered)(?: ?(?:at|on|date|time|date ?time))?|가입 ?일.*|(?:생성|등록|만든) ?(?:일|날|날짜|일시|일자|시각)"),
    ("state", "상태", r"(?:account ?)?(?:status|state)|(?:is ?)?(?:active|enabled)|account ?enabled|상태|계정 ?상태|사용 ?여부"),
    ("role", "권한", r"(?:is ?)?(?:super ?)?(?:admin|administrator|staff|superuser)|(?:user ?)?(?:role|roles|type|level|permission|permissions|group|groups)|권한|역할|등급|직책|그룹"),
    ("mail", "메일", r"(?:user ?|primary ?|login ?|work ?)?e-?mail(?: ?address)?|user ?principal ?name|(?:로그인 ?|회사 ?)?(?:이?메일|전자우편)(?: ?주소)?"),
    ("secret", "비밀번호", r"(?:user ?|temp(?:orary)? ?|initial ?)?(?:password|passwd|pw|pwd)|(?:임시 ?|초기 ?)?(?:비밀번호|비번|암호)"),
    ("id", "아이디", r"(?:user ?|login ?|account ?)?(?:id|user ?name|account|login|user)|아이디|계정|계정 ?명|사번|번호"),
    ("name", "이름", r"(?:full ?|display ?|first ?)?name|이름|성명|사용자"),
]
COLUMNS = [(key, label, re.compile(shape)) for key, label, shape in COLUMNS]
AWS = "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active"
MAIL = re.compile(r"[^\s@,;<>]{1,100}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,6})", re.ASCII)
DAY = re.compile(r"(?<!\d)((?:19|20)\d\d)[-./년][ ]?(\d{1,2})[-./월][ ]?(\d{1,2})(?!\d)")
US_DAY = re.compile(r"(?<!\d)(\d{1,2})/(\d{1,2})/((?:19|20)\d\d)(?!\d)")
NEVER = re.compile(r"never.*|no[_ ]information|없음|안 ?함|한 ?번도.*|로그인 ?(?:안 ?함|한 ?적 ?없음|기록 ?없음)|(?:기록|접속) ?없음", re.I)
YES = re.compile(r"(?:true|yes|y|1|on|enabled?|enrolled|active|registered|켬|켜짐|사용(?: ?중)?|사용함|등록(?:됨|함)?|예|네|o|✓|✔|✅|설정(?:됨|함)?|완료)", re.I)
NO = re.compile(r"(?:false|no|n|0|off|disabled?|not ?enrolled|inactive|none|끔|꺼짐|미사용|사용 ?안 ?함|미등록|미설정|아니요|아니오|없음|안 ?함|x|✗|✘|❌)", re.I)
CLOSED = re.compile(r"(?:suspended|disabled?|inactive|deactivated|deprovisioned|deleted|locked|archived|blocked|false|no|n|0|정지|중지|잠김|잠금|비활성(?:화)?|퇴사|탈퇴|삭제(?:됨)?|차단|미사용|사용 ?안 ?함|휴면)", re.I)
ADMIN = re.compile(r"(?<![a-z])(?:super|admin\w{0,12}|owner|root|superuser|staff)(?![a-z])|관리자|최고|운영자|소유자|마스터", re.I)
SHARED = re.compile(r"(?:admin|administrator|root|test\d{0,4}|tester|guest|demo|temp|user\d{0,4}|info|office|shop|sales|support|master|manager|operator|dev|관리자|테스트|공용|공통|임시)", re.I)
HASHED = re.compile(r"\$[\w-]{1,20}\$.{10,}|\{[\w-]{3,12}\}.{10,}|[0-9a-f]{32,128}|(?:pbkdf2|scrypt|argon2)\S{0,20}[:$].{10,}|[*•●x]{1,40}|-|n/?a|(?:true|false|yes|no|set|있음|없음|설정됨|변경됨)", re.I)

SAMPLES = {
    "team": ("관리자 화면의 목록", """\
아이디   이름     로그인 메일                  마지막 로그인   권한     2단계 인증   상태
101      민수     minsu@shop.example           2026-12-24      관리자   켬           사용 중
102      보라     bora@shop.example            2026-12-23      관리자   끔           사용 중
007      지훈     jihun@old-shop.example       2024-06-14      관리자   끔           사용 중
115      하늘     sky@shop.example             2026-12-20      상담     켬           사용 중
116      공용     shop@shop.example            2026-12-24      상담     끔           사용 중
117      나래     narae@shop.example           없음            상담     끔           사용 중
118      도윤     doyun@shop.example           2025-02-03      상담     끔           퇴사
"""),
    "aws": ("AWS 자격 증명 보고서", AWS + """,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service
<root_account>,arn:aws:iam::111122223333:root,2022-03-02T01:10:00+00:00,not_supported,2026-12-01T02:00:00+00:00,not_supported,not_supported,false,true,2022-03-02T01:12:00+00:00,2026-12-20T00:00:00+00:00,us-east-1,s3
minsu,arn:aws:iam::111122223333:user/minsu,2025-01-07T00:00:00+00:00,true,2026-12-24T00:30:00+00:00,2026-11-01T00:00:00+00:00,N/A,true,false,N/A,N/A,N/A,N/A
deploy,arn:aws:iam::111122223333:user/deploy,2023-05-10T00:00:00+00:00,false,N/A,N/A,N/A,false,true,2023-05-10T00:00:00+00:00,2024-02-11T00:00:00+00:00,ap-northeast-2,s3
bora,arn:aws:iam::111122223333:user/bora,2025-03-02T00:00:00+00:00,true,2026-12-23T04:00:00+00:00,2025-03-02T00:00:00+00:00,N/A,false,false,N/A,N/A,N/A,N/A
"""),
}


@dataclass
class Account:
    line: int
    cells: dict  # 칸 -> 값
    who: str = ""  # 가린 이름
    domain: str = ""
    admin: bool = False
    closed: bool = False
    last: date | None = None
    never: bool = False
    made: date | None = None
    mfa: bool | None = None


@dataclass
class Issue:
    severity: str
    title: str
    why: str
    good: str
    who: list = field(default_factory=list)


@dataclass
class Looked:
    accounts: list
    columns: list  # 알아본 칸의 이름
    missing: list
    today: date
    domain: str
    issues: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def cells_of(row, comma):
    if comma:
        return [c.strip() for c in next(csv.reader([row], delimiter=comma), [])]
    if row.lstrip().startswith("|"):
        return [c.strip() for c in row.strip().strip("|").split("|")]
    return [c.strip() for c in re.split(r"[ \t]{2,}|\t", row.strip())]


def head_of(cells):
    """첫 줄의 이름을 보고 어느 칸이 무엇인지. {칸: 자리}"""
    found = {}
    for at, cell in enumerate(cells[:60]):
        name = re.sub(r"[\s_]+", " ", re.sub(r"\[[^\]]{0,40}\]|\([^)]{0,40}\)", "", cell[:80].strip("\ufeff\"' ").lower())).strip()
        if key := next((key for key, _label, shape in COLUMNS if shape.fullmatch(name)), ""):
            found.setdefault(key, at)
        elif name in ("access key 1 active", "access key 2 active", "access key 1 last rotated", "access key 2 last rotated", "access key 1 last used date", "access key 2 last used date", "password enabled"):
            found[name] = at
    return found


def is_head(cells):
    found = head_of(cells)
    return len(cells) >= 3 and bool({"mail", "id", "name"} & found.keys()) and len({"mfa", "last", "role", "state", "secret"} & found.keys()) >= (1 if "mail" in found else 2)


def rows_of(text):
    """-> (첫 줄에서 알아본 칸, [(줄 번호, 칸들)]). 계정 목록이 아니면 None."""
    lines = text[:MAX_TEXT].replace("\0", "").splitlines()
    for at, line in enumerate(lines[:30]):
        for comma in (",", "\t", ";", ""):
            if comma and comma not in line or not line.strip() or len(line) > 5000:
                continue
            try:
                head = cells_of(line, comma)
                if not is_head(head):
                    continue
                rows = [(no, cells_of(row, comma)) for no, row in enumerate(lines[at + 1:at + 1 + MAX_ROWS], at + 2) if row.strip() and len(row) <= 5000 and not re.fullmatch(r"[\s|:+=-]+", row)]
            except csv.Error:
                continue
            return head_of(head), [(no, cells) for no, cells in rows if len(cells) >= min(3, len(head))]
    return None


def is_account_list(text):
    found = rows_of(text[:20_000])
    return bool(found and found[1])


def day_of(text):
    if m := DAY.search(text):
        parts = int(m[1]), int(m[2]), int(m[3])
    elif m := US_DAY.search(text):
        parts = int(m[3]), int(m[1]), int(m[2])
        if parts[1] > 12:
            parts = parts[0], parts[2], parts[1]
    else:
        return None
    try:
        return date(*parts)
    except ValueError:
        return None


def hide_name(cells):
    if m := MAIL.search(cells.get("mail", "") or cells.get("id", "")):
        return f"{clean(m[0][0], 1)}***@{clean(m[1], 100)}"
    name = cells.get("id") or cells.get("name") or ""
    if name == "<root_account>":
        return "root(AWS의 주인 계정)"
    return name if re.fullmatch(r"[0-9]{1,8}", name) else f"{clean(name[0], 1)}***" if name else "이름 없음"


def read_account(line, cells, spots):
    a = Account(line, {key: cells[at] if at < len(cells) else "" for key, at in spots.items()})
    get = a.cells.get
    a.who, a.domain = hide_name(a.cells), (m[1].lower() if (m := MAIL.search(get("mail", "") or get("id", ""))) else "")
    role = get("role", "")
    a.admin = bool(ADMIN.search(role)) and not re.match(r"(?:not|non|no)\b|일반", role, re.I) or bool(YES.fullmatch(role)) or get("id") == "<root_account>"
    a.closed = bool(CLOSED.fullmatch(get("state", "").strip()))
    a.last, a.made = day_of(get("last", "")), day_of(get("made", ""))
    a.never = not a.last and bool(NEVER.fullmatch(get("last", "").strip()))
    mfa = get("mfa", "").strip()
    a.mfa = True if YES.fullmatch(mfa) else False if NO.fullmatch(mfa) else None
    return a


def look_accounts(text, today=None, domain=""):
    found = rows_of(text)
    if not found or not found[1]:
        return None
    spots, rows = found
    accounts = [read_account(line, cells, spots) for line, cells in rows]
    newest = max((d for a in accounts for d in (a.last, a.made) if d), default=None)
    now = today or date.today()
    if newest and newest > now:
        now = newest
    aws = "password enabled" in spots
    domains = Counter(a.domain for a in accounts if a.domain)
    given = re.sub(r"^.*@", "", domain.strip().lower())[:253]
    if not given and domains:
        name, count = domains.most_common(1)[0]
        given = name if count >= 2 and count * 2 > sum(domains.values()) else ""
    labels = {key: label for key, label, _shape in COLUMNS}
    wanted = [key for key in ("mail", "role", "last", "mfa", "state") if not (aws and key in ("mail", "role", "state"))]
    out = Looked(accounts, [labels[k] for k in labels if k in spots], [labels[k] for k in wanted if k not in spots], now, clean(given, 100))
    judge(out, given, spots, aws)
    out.issues.sort(key=lambda i: SEVERITY_ORDER.index(i.severity))
    if closed := sum(a.closed for a in accounts):
        out.notes.append(f"멈춘 계정 {closed}개는 비밀번호가 적혀 있는지만 보았습니다.")
    return out


def judge(out, domain, spots, aws):
    live = [a for a in out.accounts if not a.closed]

    def add(severity, title, who, why, good):
        if who:
            out.issues.append(Issue(severity, title, why, good, [(a.line, a.who, note) for a, note in who]))

    def idle(a):
        return (out.today - a.last).days if a.last else 0

    plain = [(a, "") for a in out.accounts if (value := a.cells.get("secret", "")) and not HASHED.fullmatch(value)]
    add("높음", "목록에 비밀번호가 그대로 있음", plain, "이 파일을 받은 사람은 모두 로그인할 수 있습니다. 서버가 원래 비밀번호를 알고 있다는 뜻이기도 합니다.",
        "서버에는 되돌릴 수 없는 해시로만 남기고, 목록을 만들 때 이 칸을 빼세요. 여기 적힌 비밀번호는 모두 바꾸게 하고, 이 파일을 보낸 곳에서 지웁니다.")
    foreign = [(a, a.domain) for a in live if domain and a.domain and a.domain != domain and not a.domain.endswith("." + domain)]
    why = "비밀번호 재설정 메일은 적혀 있는 주소로 갑니다. 옛 회사 도메인이면 남이 그 도메인을 사서 메일을 받을 수 있고, 개인 메일이면 퇴사한 뒤에도 그 사람이 받습니다."
    good = "지금 쓰는 회사 메일로 바꾸거나, 쓰지 않는 계정이면 지웁니다. 회사 밖의 사람이라면 필요한 만큼의 권한과 끝나는 날을 정합니다."
    add("높음", "관리자의 메일이 회사 도메인이 아님", [w for w in foreign if w[0].admin], why, good)
    add("중간" if "role" not in spots else "낮음", "메일이 회사 도메인이 아님", [w for w in foreign if not w[0].admin], why, good)
    mfa_good = "인증 앱이나 패스키를 등록하게 하고, 등록하지 않으면 로그인할 수 없게 합니다. 관리자부터 시작하세요."
    off = [a for a in live if a.mfa is False]
    if aws:
        off = [a for a in off if a.admin or a.cells.get("password enabled", "").lower() == "true"]  # 화면으로 로그인하지 못하는 계정은 뺀다
    add("높음", "관리자가 2단계 인증을 쓰지 않음", [(a, "") for a in off if a.admin], "비밀번호 하나만 새면 모든 것을 바꿀 수 있는 계정이 넘어갑니다. 다른 사이트에서 샌 비밀번호를 넣어 보는 공격이 가장 흔합니다.", mfa_good)
    add("중간", "2단계 인증을 쓰지 않음", [(a, "") for a in off if not a.admin], "비밀번호가 새면 그대로 넘어갑니다. 공격자는 보통 계정으로 들어와 더 높은 권한을 찾습니다.", mfa_good)
    old = [(a, f"{a.last}, {idle(a):,}일 전") for a in live if idle(a) >= (IDLE_ADMIN if a.admin else IDLE)]
    why = "주인이 보고 있지 않아, 남이 들어와도 알아차리지 못합니다. 퇴사했거나 다른 일을 맡은 사람의 계정일 때가 많습니다."
    good = "주인에게 아직 필요한지 묻고, 답이 없으면 먼저 멈춥니다. 한 달 동안 문제가 없으면 지웁니다. 앞으로는 오래 쓰지 않으면 저절로 멈추게 합니다."
    add("높음", f"관리자가 {IDLE_ADMIN}일 넘게 로그인하지 않음", [w for w in old if w[0].admin], why, good)
    add("중간", f"{IDLE}일 넘게 로그인하지 않음", [w for w in old if not w[0].admin], why, good)
    never = [(a, f"{a.made}에 만듦" if a.made else "") for a in live if a.never and not (a.made and (out.today - a.made).days < FRESH) and not (aws and a.cells.get("password enabled", "").lower() != "true")]
    add("중간", "만들고 한 번도 로그인하지 않음", never, "처음에 나눠 준 임시 비밀번호가 그대로일 수 있습니다. `이름+1234`처럼 모두에게 같은 규칙으로 정했다면 남이 먼저 들어올 수 있습니다.",
        "필요 없으면 지웁니다. 임시 비밀번호는 사람마다 다르게 만들고, 하루가 지나면 쓸 수 없게 합니다.")
    shared = [(a, "") for a in live if a.cells.get("id") != "<root_account>" and any(SHARED.fullmatch(part.partition("@")[0].strip()) for part in (a.cells.get("mail", ""), a.cells.get("id", ""), a.cells.get("name", "")) if part)]
    add("중간" if any(a.admin for a, _ in shared) else "낮음", "여럿이 함께 쓰는 것으로 보이는 계정", shared, "이름만 보고 판단한 것입니다. 정말 함께 쓴다면 누가 한 일인지 알 수 없고, 한 사람이 그만둬도 비밀번호를 바꾸지 않는 일이 많습니다.",
        "사람마다 계정을 만들고, 함께 받아야 하는 메일은 로그인할 수 없는 그룹 주소로 바꿉니다. 시험용 계정은 실제 서버에서 지웁니다.")
    admins = [a for a in live if a.admin]
    if len(admins) >= 4 and len(admins) * 3 > len(live):
        add("낮음", "관리자가 너무 많음", [(a, "") for a in admins], f"쓰는 계정 {len(live)}개 가운데 {len(admins)}개가 관리자입니다. 하나만 넘어가도 모두 넘어갑니다.", "날마다 하는 일은 좁은 권한의 계정으로 하고, 관리자는 두세 사람만 둡니다.")
    if aws:
        judge_keys(out, add)


def judge_keys(out, add):
    root, stale, unused = [], [], []
    for a in out.accounts:
        for n in "12":
            if a.cells.get(f"access key {n} active", "").lower() != "true":
                continue
            turned, used = day_of(a.cells.get(f"access key {n} last rotated", "")), day_of(a.cells.get(f"access key {n} last used date", ""))
            if a.admin:
                root.append((a, f"{n}번 키"))
            if turned and (out.today - turned).days >= OLD_KEY:
                stale.append((a, f"{n}번 키, {turned}에 만듦"))
            if turned and (out.today - (used or turned)).days >= OLD_KEY:
                unused.append((a, f"{n}번 키, " + (f"{used}에 마지막으로 씀" if used else "쓴 적 없음")))
    add("높음", "주인 계정(root)의 접근 키가 켜져 있음", root, "이 키는 권한을 좁힐 수 없습니다. 새면 계정 전체가 넘어갑니다.", "이 키를 쓰는 곳을 역할(role)로 바꾼 다음 키를 지웁니다. 주인 계정은 청구처럼 꼭 필요한 일에만 씁니다.")
    add("중간", f"{OLD_KEY}일 넘게 쓰지 않은 접근 키", unused, "쓰는 곳이 없는데도 켜져 있어, 옛 노트북이나 저장소에서 찾은 사람이 그대로 쓸 수 있습니다.", "먼저 `Inactive`로 바꾸고, 며칠 동안 문제가 없으면 지웁니다.")
    add("낮음", f"{OLD_KEY}일 넘게 바꾸지 않은 접근 키", stale, "오래된 키일수록 어디에 복사되어 있는지 알기 어렵습니다.", "사람은 IAM Identity Center로, 서버와 CI는 역할(role)로 바꾸면 오래 남는 키가 필요 없습니다. 당장 어려우면 새 키로 바꿉니다.")


def register(app):
    @app.route("/tools/accounts", methods=["GET", "POST"])
    def account_tool():
        looked = error = None
        sample = SAMPLES.get(request.form.get("sample", ""))
        text = sample[1] if sample else request.form.get("text", "")
        if request.method == "POST":
            sent = request.files.get("file")
            if sent and sent.filename and not sample:
                data = sent.read(MAX_TEXT * 4 + 1)
                try:
                    text = data.decode("utf-8-sig")
                except UnicodeDecodeError:
                    text = data.decode("cp949", "replace")  # 한국어 엑셀이 저장한 CSV
            wanted = request.form.get("day", "")
            looked = look_accounts(text, date(2026, 12, 26) if sample else day_of(wanted), request.form.get("domain", "") if not sample else "")
            if len(text) > MAX_TEXT:
                looked, error = None, "글이 너무 깁니다. 계정 5,000개까지 나눠 넣어 주세요."
            elif not looked:
                error = "계정 목록으로 읽지 못했습니다. 첫 줄에 `메일`, `권한`, `마지막 로그인`처럼 칸의 이름이 있어야 합니다."
        return render_template("account_tool.html", looked=looked, error=error, samples=SAMPLES, given=text if sample else "", shown=SHOWN)
