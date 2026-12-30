"""API 응답 살펴보기: 내 앱의 API가 돌려준 JSON에서 화면에 필요 없는 비밀 칸과 오류의 속사정을 찾고, 두 사람이 받은 응답을 견준다.

요청은 보내지 않고 붙여 넣은 글만 읽는다. 값은 화면에 보여 주지 않고 칸의 이름만 적는다. 오탐은 GitHub와 Stripe가 공개한 예제 응답 733개로 줄였다.
"""

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field

from flask import render_template, request

from lab.key_tool import look_keys
from lab.pcap_auto import is_card
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.run_log import say
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_CELLS, SHOWN = 4_000_000, 120_000, 60
HEAD = re.compile(r"HTTP/[\d.]{1,3} (\d{3})[^\n]{0,100}\n(?:[^\n]{1,8000}\n){0,100}?\r?\n")

SECRET = re.compile(r"(?:^|_)(?:pass(?:word|wd|phrase)?|pwd|passwd)(?:_?(?:hash|digest|enc|encrypted|salt))?$|(?:^|_)(?:encrypted_password|password_(?:hash|digest|salt)|hashed_password|salt|private_key|secret_key|client_secret|api_secret|otp_secret|totp_secret|mfa_secret|two_factor_secret|two_factor_recovery_codes|recovery_codes|backup_codes|reset_(?:password_)?token|password_reset_token|confirmation_token|remember_token|verification_token|webhook_secret|encryption_key|signing_key|security_answer)$")
TOKEN = re.compile(r"(?:^|_)(?:access_token|refresh_token|id_token|session_id|session_token|auth_token|api_key|api_token|bearer|otp|otp_code|verification_code|auth_code)$")
INNER = re.compile(r"(?:^|_)(?:internal|admin|staff|moderator)_(?:note|notes|memo|comment|comments|remark|score)$|(?:^|_)(?:cost_price|purchase_price|wholesale_price|margin|profit|supplier_price|fraud_score|risk_score|credit_score|is_test_account|shadow_?banned|blacklisted|debug|debug_info)$|원가|마진|내부.?메모|관리자.?메모")
PERSON = {"메일 주소": re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}"), "전화번호": re.compile(r"(?:\+82[ -]?|0)1[016789][ -]?\d{3,4}[ -]?\d{4}"), "주민등록번호": re.compile(r"\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-?[1-8]\d{6}")}
PLACE = re.compile(r"(?:^|_)(?:address|address_?(?:line)?_?[12]|street|street_address|home_address|birth(?:day|date|_date)?|date_of_birth|dob|ssn|resident_number|passport(?:_number)?|bank_account|account_number)$|주소|생년월일|생일|계좌")
HASHED = re.compile(r"\$(?:2[abxy]|argon2(?:id|i|d)|scrypt|pbkdf2[\w-]{0,12}|5|6|7|y|P|H)\$[^\s\"]{10,300}|(?:pbkdf2_sha\d{3}|bcrypt_sha256|scrypt:\d+:\d+:\d+|argon2)\$[^\s\"]{10,300}|\{(?:SSHA|bcrypt|SHA)\d{0,3}\}[^\s\"]{10,200}")
CHAIN = {
    "프로그램이 멈춘 자리(스택)": re.compile(r"Traceback \(most recent call last\)|\n?\s{1,8}at [\w$.<>\[\] ]{1,120} ?\([^()\n]{1,300}:\d{1,6}(?::\d{1,6})?\)|File \"[^\"\n]{1,300}\", line \d{1,6}|\bgoroutine \d{1,6} \[running\]|#\d{1,3} [^\n]{1,200}\.php\(\d{1,6}\)|in [^\n]{1,200}\.(?:php|rb|py) on line \d{1,6}|\.rb:\d{1,6}:in [`']"),
    "데이터베이스의 오류": re.compile(r"SQLSTATE\[|\bORA-\d{5}\b|syntax error at or near|You have an error in your SQL syntax|(?:duplicate key value|violates) (?:violates )?(?:unique|foreign key|not-null) constraint|no such (?:column|table): |Unknown column '|Unclosed quotation mark|\bE11000 duplicate key|relation \"[^\"\n]{1,80}\" does not exist", re.I),
    "SQL 문장": re.compile(r"\b(?:SELECT\s[^\n]{1,600}\sFROM\s{1,3}[\w`\"\[.]|INSERT INTO\s{1,3}[\w`\"\[.]{1,80}\s{0,3}\([^\n]{1,600}VALUES|UPDATE\s{1,3}[\w`\"\[.]{1,80}\s{1,3}SET\s{1,3}[\w`\"\[.]{1,80}\s{0,3}=)"),
    "서버 안의 경로": re.compile(r"(?<![\w.:/])/(?:home|var/www|usr/src|srv|opt|app)/[\w./-]{4,200}\.(?:py|js|ts|php|rb|java|go|cs|jar|env|conf|ya?ml|json)\b|\b[A-Z]:\\\\?(?:Users|inetpub|Projects?|src|www)\\[^\n\"]{3,200}"),
}
STACKED = re.compile(r"(?:^|_)(?:stack|stack_?trace|trace|traceback|exception_?class|backtrace)$")
INSIDE = re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b|https?://[\w-]{1,60}(?:\.[\w-]{1,60}){0,4}\.(?:internal|local|corp|lan|svc|cluster\.local)\b|https?://(?:localhost|127\.0\.0\.1)\b")
MINE = re.compile(r"(?:^|_)(?:email|phone|mobile|address|user_id|member_id|customer_id|owner_id|account|birth\w{0,8}|balance|order_id|recipient)$|주소|전화|계좌")

COLUMNS = """\
// 취약: 표에서 읽은 줄을 통째로 돌려준다
app.get("/api/me", async (req, res) => {
  const user = await db.one("SELECT * FROM users WHERE id = $1", [req.user.id]);
  res.json(user);
});

// 고친 코드: 화면에 쓸 칸만 이름을 적어 고른다
app.get("/api/me", async (req, res) => {
  const user = await db.one("SELECT id, name, email FROM users WHERE id = $1", [req.user.id]);
  res.json({ id: user.id, name: user.name, email: user.email });
});"""
OWNER = """\
// 취약: 번호만 맞으면 누구의 주문이든 준다
const order = await db.oneOrNone("SELECT id, total, address FROM orders WHERE id = $1", [req.params.id]);

// 고친 코드: 부른 사람의 것인지 함께 찾는다. 남의 것이면 없는 것과 똑같이 404
const order = await db.oneOrNone("SELECT id, total, address FROM orders WHERE id = $1 AND user_id = $2", [req.params.id, req.user.id]);
if (!order) return res.sendStatus(404);"""
QUIET = """\
app.use((error, req, res, next) => {
  const no = crypto.randomUUID();
  log.error({ no, error });                                        // 자세한 것은 서버의 기록에만
  res.status(500).json({ message: "잠시 뒤에 다시 해 주세요.", no });   // 사용자에게는 번호만
});"""


@dataclass
class Cell:
    path: str
    key: str  # 소문자와 밑줄로 맞춘 이름
    value: object
    row: str = ""  # 목록이면 몇 번째 줄인지까지의 자리


@dataclass
class Reply:
    data: object
    status: int = 0
    cells: list = field(default_factory=list)
    cut: bool = False


@dataclass
class Looked:
    findings: list
    notes: list
    table: list
    counts: list


def flat_key(key):
    key = re.sub(r"(?<=[a-z\d])(?=[A-Z])", "_", str(key))
    return re.sub(r"[^\w가-힣]+", "_", key).lower().strip("_")


def read_reply(text, which=""):
    if len(text) > MAX_TEXT:
        raise ValueError(f"{say(MAX_TEXT)}글자까지만 살펴봅니다.")
    text = text.lstrip("\ufeff \t\r\n").replace("\r\n", "\n")
    status = 0
    while m := HEAD.match(text):  # curl -i의 결과
        status, text = int(m[1]), text[m.end():].lstrip()
    text = re.sub(r"^\)\]\}',?\n", "", text)
    if not text and status:
        return Reply(None, status)
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise ValueError(f"{which}JSON으로 읽지 못했습니다. 응답의 본문을 처음부터 끝까지 넣으세요. curl -i의 결과도 됩니다.") from None
    reply = Reply(data, status)
    left = [("", "", data, "")]
    while left:
        path, key, value, row = left.pop()
        if isinstance(value, dict):
            left += [(f"{path}.{clean(str(k), 60)}" if path else clean(str(k), 60), flat_key(k), v, row) for k, v in reversed(value.items())]
        elif isinstance(value, list):
            left += [(path + "[]", key, v, f"{row}{path}[{i}]") for i, v in reversed(list(enumerate(value)))]
        else:
            reply.cells.append(Cell(path or "(값 하나)", key, value, row))
        if len(reply.cells) >= MAX_CELLS or len(left) > MAX_CELLS * 4:
            reply.cut = True
            break
    return reply


def filled(value):
    """진짜 값이 들어 있는지. 비었거나 가린 값, 참과 거짓은 아니다."""
    return isinstance(value, str) and len(value) >= 4 and not re.fullmatch(r"[*•xX.\s-]{3,}|\[?(?:redacted|hidden|filtered|masked)\]?", value, re.I) or isinstance(value, int) and not isinstance(value, bool) and value > 999


def public(value):
    """그림의 주소이거나, Stripe가 브라우저에 주라고 만든 `…_secret_…` 값."""
    return isinstance(value, str) and ("://" in value or "_secret_" in value)


def paths(cells):
    """같은 자리는 한 번만, 몇 번 나왔는지와 함께."""
    count = defaultdict(int)
    for c in cells:
        count[c.path] += 1
    rows = [f"{path}{f'  ({n:,}번)' if n > 1 else ''}" for path, n in count.items()]
    return rows[:12] + ([f"외 {len(rows) - 12:,}곳"] if len(rows) > 12 else [])


def personal(cells):
    """(종류, 칸)."""
    out = []
    for c in cells:
        if isinstance(c.value, str) and 6 <= len(c.value) <= 200:
            kind = next((k for k, p in PERSON.items() if p.fullmatch(c.value.strip())), "")
            if not kind and re.fullmatch(r"[\d -]{13,23}", c.value) and re.search(r"card|pan|카드", c.key) and is_card(re.sub(r"\D", "", c.value)):
                kind = "카드 번호"
            if not kind and PLACE.search(c.key) and filled(c.value) and "://" not in c.value and not PERSON["메일 주소"].search(c.value):
                kind = "주소나 생일"
            if kind:
                out.append((kind, c))
    return out


def grant(cells, cell):
    """로그인의 답처럼 토큰을 주는 것이 할 일인 응답인지."""
    here = cell.path.rpartition(".")[0]
    near = {c.key for c in cells[:400] if c.path.rpartition(".")[0] == here}
    return bool(near & {"token_type", "expires_in", "expires_at", "refresh_token", "expires"}) and len(near) < 15


def look_one(reply, tell):
    cells = reply.cells
    texts = [c for c in cells if isinstance(c.value, str)]
    hashed = [c for c in texts if HASHED.fullmatch(c.value.strip())]
    secret = [c for c in cells if c not in hashed and SECRET.search(c.key) and filled(c.value) and not public(c.value)] if len(hashed) < 2000 else []
    if hashed:
        tell(HIGH, "비밀번호의 해시를 내보냄", paths(hashed), "화면에 보이지 않아도 응답에는 들어 있어, 개발자 도구를 연 사람은 누구나 봅니다. 해시를 가져가면 서버의 시도 횟수 제한 없이 자기 컴퓨터에서 비밀번호를 맞혀 봅니다.", "돌려줄 칸을 이름으로 적어 고릅니다. 빼는 목록은 칸이 늘 때마다 새어 나옵니다.", COLUMNS)
    if secret:
        tell(HIGH, "비밀 값을 내보냄", paths(secret), "이름으로 보아 서버만 알아야 할 값입니다. 재설정 토큰이면 그 계정의 비밀번호를 바꿀 수 있고, 2단계 인증의 열쇠면 코드를 똑같이 만들어 냅니다.", "돌려줄 칸을 이름으로 적어 고릅니다. 이미 나간 값은 새로 만들어 바꿉니다.", COLUMNS)
    tokens = [c for c in texts if TOKEN.search(c.key) and filled(c.value) and len(c.value) >= 6]
    loose = [c for c in tokens if not grant(cells, c)]
    if loose:
        many = len({c.row for c in loose}) > 1
        tell(HIGH if many else MIDDLE, "여러 사람의 토큰이나 코드를 내보냄" if many else "토큰이나 코드를 내보냄", paths(loose), "이 값을 가진 사람은 그 계정이나 서비스를 그대로 씁니다. 로그인할 때 한 번 주는 응답이라면 괜찮습니다." + (" 목록에 여럿이 들어 있으니 그런 응답은 아닌 것으로 보입니다." if many else ""), "만들 때 한 번만 보여 주고, 그 뒤로는 끝의 네 글자만 돌려줍니다.")
    try:
        known = look_keys("\n".join(c.value for c in texts if 16 <= len(c.value) <= 4000)[:300_000])
    except ValueError:
        known = None
    if rows := [k for k in known.keys if k.severity == HIGH] if known else []:
        tell(HIGH, "알려진 모양의 열쇠가 들어 있음", [f"{clean(k.shape.name, 60)}  {k.shown}" for k in rows[:6]], "클라우드나 결제 회사가 만든 열쇠의 모양입니다. 응답을 본 사람은 그 서비스를 내 이름으로 씁니다. 브라우저에 주라고 만든 공개용 열쇠라면 괜찮습니다.", "열쇠를 그 회사의 화면에서 끊고 새로 만듭니다. 자세한 것은 새어 나간 열쇠 알아보기에 넣어 봅니다.")
    chain = [(kind, [c for c in texts if pattern.search(c.value[:20_000])]) for kind, pattern in CHAIN.items()]
    stacked = [c for c in cells if STACKED.search(c.key) and isinstance(c.value, str) and len(c.value) > 20]
    chain = [(k, rows) for k, rows in chain if rows]
    if chain or stacked:
        strong = any(k != "서버 안의 경로" for k, _ in chain) and (reply.status >= 400 or any(re.search(r"error|exception|message|detail|trace|stack|오류", c.path, re.I) for _, rows in chain for c in rows)) or bool(stacked and chain)
        tell(MIDDLE if strong else LOW, "오류에 서버의 속사정이 실림", [f"{kind}: {', '.join(paths(rows)[:3])}" for kind, rows in chain] or paths(stacked), "어떤 프로그램의 어느 판을 쓰는지, 표와 칸의 이름, 폴더의 자리가 보입니다. 공격자는 이것을 보고 다음에 넣을 값을 다듬습니다.", "사용자에게는 짧은 안내와 오류 번호만 주고, 자세한 것은 서버의 기록에만 남깁니다.", QUIET)
    inner = [c for c in cells if INNER.search(c.key) and c.value not in (None, "", False, 0)]
    if inner:
        tell(MIDDLE, "우리만 볼 칸을 내보냄", paths(inner), "이름으로 보아 직원이 보는 메모나 원가입니다. 화면에서 숨겨도 응답을 열면 그대로 읽힙니다. 직원 화면의 응답이라면 괜찮습니다.", "직원용과 손님용의 응답을 따로 만듭니다.", COLUMNS)
    inside = [c for c in texts if INSIDE.search(c.value[:2000])]
    if inside:
        tell(LOW, "안쪽 서버의 주소가 보임", paths(inside), "밖에서 바로 닿지는 못해도, 서버가 대신 접속하게 만드는 공격(SSRF)에서 두드릴 곳을 알려 줍니다.", "바깥에서 쓰는 주소로 바꾸거나 뺍니다.")
    people = personal(cells)
    crowd = defaultdict(set)
    for kind, c in people:
        crowd[kind].add(c.value.strip().lower())
    heavy = [(k, c) for k, c in people if k in ("주민등록번호", "카드 번호")]
    if heavy:
        tell(HIGH, "주민등록번호나 카드 번호를 통째로 내보냄", paths([c for _, c in heavy]), "모양과 검사 숫자로 짐작한 것입니다. 화면에 별표로 가려도 응답에 통째로 있으면 가린 것이 아닙니다.", "서버에서 가린 뒤에 보냅니다. 카드 번호는 끝의 네 자리만 남깁니다.")
    lots = {k: v for k, v in crowd.items() if len(v) >= 3 and k not in ("주민등록번호", "카드 번호")}
    if lots:
        rows = [c for k, c in people if k in lots and c.row]
        if rows:
            tell(MIDDLE, "여러 사람의 연락처가 한 응답에 있음", [f"{k}: 서로 다른 {len(v):,}개" for k, v in lots.items()] + paths(rows)[:6], "화면에 이름만 보여도 연락처는 응답에 함께 나갑니다. 후기나 댓글의 목록에서 자주 이렇게 샙니다. 직원이나 주인이 보는 화면이라면 괜찮습니다.", "목록에는 이름처럼 보여 줄 칸만 담습니다.", COLUMNS)
    return people


def numbered(reply):
    """목록의 번호가 하나씩 느는지."""
    groups = defaultdict(list)
    for c in reply.cells:
        if re.search(r"(?:^|_)(?:id|no|number)$|번호", c.key) and isinstance(c.value, int) and not isinstance(c.value, bool):
            groups[c.path].append(c.value)
    for path, ids in groups.items():
        got = sorted(set(ids))
        if len(got) >= 4 and got[-1] - got[0] <= len(got) * 2:
            return path
    return ""


def look_reply(text, other="", kind="other"):
    if not text.strip():
        raise ValueError("API가 돌려준 JSON을 붙여 넣으세요.")
    first = read_reply(text)
    second = read_reply(other, "둘째 응답을 ") if other.strip() else None
    out, notes = [], []

    def tell(severity, title, proof, why, fix, good=""):
        out.append(Finding(severity, title, proof, why, fix, good))

    people = look_one(first, tell)
    if second is not None:
        compare(first, second, kind, tell, notes)
    else:
        notes.append("한 사람의 응답만으로는 남의 자료가 나오는지 알 수 없습니다. 내 다른 계정으로 같은 주소를 불러 둘째 칸에 넣어 보세요.")
    if path := numbered(first):
        notes.append(f"`{path}`의 번호가 차례로 늘어납니다. 그 자체는 문제가 아니지만, 번호를 바꿔 부른 요청마다 주인을 확인해야 합니다.")
    if first.cut:
        notes.append(f"처음 {MAX_CELLS:,}칸만 보았습니다.")
    out.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    count, sort = defaultdict(int), {}
    marks = {id(c): k for k, c in people}
    for c in first.cells:
        count[c.path] += 1
        mark = "비밀" if (SECRET.search(c.key) or TOKEN.search(c.key)) and filled(c.value) and not public(c.value) or isinstance(c.value, str) and HASHED.fullmatch(c.value.strip()) else marks.get(id(c)) or ("우리만 볼 것" if INNER.search(c.key) else "")
        sort[c.path] = sort.get(c.path) or mark
    table = sorted(((p, n, sort[p]) for p, n in count.items()), key=lambda r: not r[2])
    return Looked(out, notes, table, [len(first.cells), len(count)])


def compare(a, b, kind, tell, notes):
    who = "로그인하지 않은 사람" if kind == "none" else "다른 사람"
    mine = [c for c in a.cells if MINE.search(c.key) and filled(c.value)]
    owned = personal(a.cells)
    if b.status in (401, 403, 404):
        notes.append(f"{who}에게는 {b.status}로 답했습니다. 막힌 것으로 보입니다.")
        return
    if a.data == b.data and a.cells:
        if mine or owned:
            tell(HIGH, f"{who}에게도 똑같은 자료를 줌", paths([c for _, c in owned] or mine), "두 응답이 글자 하나까지 같고, 그 안에 주인이 있는 자료로 보이는 칸이 있습니다. 서버가 누가 불렀는지 보지 않고 번호만으로 찾아 준 것입니다. 누구에게나 보여 주려고 만든 자료라면 괜찮습니다.", "자료를 찾을 때 부른 사람의 번호를 조건에 함께 넣습니다.", OWNER)
        else:
            notes.append("두 응답이 똑같습니다. 주인이 있는 자료로 보이는 칸은 없으니, 모두에게 보이는 자료라면 괜찮습니다.")
        return
    have = {str(c.value).strip().lower() for c in b.cells if isinstance(c.value, str)}
    leaked = [c for _, c in owned if c.value.strip().lower() in have]
    if leaked:
        tell(HIGH, f"내 자료가 {who}의 응답에도 있음", paths(leaked), "두 응답은 다르지만, 내 연락처나 주소가 상대의 응답에도 그대로 들어 있습니다. 둘이 함께 쓰는 자료(가족, 같은 방)라면 괜찮습니다.", "목록을 찾을 때 부른 사람의 것만 고르고, 남에게 보일 칸은 줄입니다.", OWNER)
    more = sorted({c.path for c in b.cells} - {c.path for c in a.cells})
    if kind == "none" and any(c.value not in (None, "") for c in b.cells) and not leaked:
        notes.append("로그인하지 않아도 응답이 옵니다. 오류 안내인지, 모두에게 보여 줄 자료인지 확인하세요.")
    if more:
        notes.append(f"둘째 응답에만 있는 칸: {', '.join(f'`{p}`' for p in more[:8])}{' 외' if len(more) > 8 else ''}")
    if not leaked:
        notes.append("두 응답이 다르고, 내 연락처나 주소는 둘째 응답에 없습니다. 다른 번호와 바꾸는 요청(저장, 지우기)도 따로 확인하세요.")


def is_reply(text):
    """붙여 넣은 JSON이 비밀 칸이나 오류가 실린 응답인지. 다른 도구가 고르지 않은 글에만 쓴다."""
    if not re.match(r"\s*(?:HTTP/[\d.]{1,3} \d{3}|[\[{])", text) or len(text) > 400_000:
        return False
    try:
        return any(f.severity != LOW for f in look_reply(text).findings)
    except ValueError:
        return False


def as_text(looked):
    lines = ["API 응답 살펴보기 보고서", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", *(f"   {p}" for p in f.proof), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join(lines + looked.notes).replace("`", "") + "\n"


def sample_reviews():
    """후기 목록에 회원의 줄이 통째로 실린 응답. 모두 지어낸 값이다."""
    rows = []
    for n, (name, text) in enumerate([("가온", "따뜻해요"), ("나래", "색이 예뻐요"), ("다솜", "조금 작아요"), ("라온", "선물했어요")]):
        rows.append({"id": 811 + n, "stars": 5 - n % 3, "text": text, "writer": {"id": 40 + n * 7, "name": name, "email": f"user{n}@mail.example", "phone": f"010-0000-10{n}0", "passwordHash": "$2b$12$" + "abcdefghijklmnopqrstuv" + "0123456789ABCDEFGHIJabcdefghijk", "adminMemo": "환불을 두 번 함" if n == 2 else ""}})
    return json.dumps({"product": {"id": 77, "name": "손뜨개 담요", "price": 48000, "costPrice": 21000}, "reviews": rows}, ensure_ascii=False, indent=2)


SAMPLE_ORDER = json.dumps({"id": 5120, "status": "배송 중", "total": 48000, "recipient": "하루", "phone": "010-0000-2222", "address": "바닷가길 12, 3층"}, ensure_ascii=False, indent=2)
SAMPLE_ERROR = 'HTTP/1.1 500 Internal Server Error\nContent-Type: application/json\n\n' + json.dumps({"error": "SQLSTATE[42S22]: Column not found: 1054 Unknown column 'nmae' in 'where clause'", "trace": "#0 /var/www/shop/app/Orders.php(88): PDOStatement->execute()\n#1 /var/www/shop/public/index.php(31): Orders->find()"}, ensure_ascii=False, indent=2)


def register(app):
    @app.route("/tools/reply", methods=["GET", "POST"])
    def reply_tool():
        looked = error = None
        if request.method == "POST":
            kind = "none" if request.form.get("kind") == "none" else "other"
            text, other = {"reviews": (sample_reviews(), ""), "order": (SAMPLE_ORDER, SAMPLE_ORDER), "error": (SAMPLE_ERROR, "")}.get(request.form.get("sample")) or (sent_text(), request.form.get("other", ""))
            try:
                looked = look_reply(text, other, kind)
            except ValueError as exc:
                error = str(exc)
        return render_template("reply_tool.html", looked=looked, error=error, shown=SHOWN)
