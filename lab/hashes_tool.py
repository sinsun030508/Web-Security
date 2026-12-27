"""저장된 비밀번호 한꺼번에 보기: 회원 표나 계정 파일을 통째로 읽어, 비밀번호를 어떤 방식과 세기로 저장했는지 센다.

해시 하나의 종류를 알아보는 것은 password_tool이 맡고, 여기서는 여러 줄을 견주어야 보이는 것(같은 값, 같은 소금, 섞인 방식)을 본다.
원래 비밀번호를 맞혀 보지 않고, 넣은 값과 이름을 화면에 되돌려 보여 주지 않으며, 저장하지 않는다.
"""

import csv
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER
from lab.password_tool import check_hash
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_ROWS = 2_000_000, 20_000
NAME = re.compile(r"(?:\w{1,20}[_. ])?(?:encrypted_?|hashed_?)?(?:pass(?:word|wd)?|pwd|pw)(?:_?(?:hash|digest|enc|encrypted))?|hash(?:ed_?password)?|비밀번호|암호", re.I)
END = r"[^\s\"'|;,<>()]"
TOKEN = re.compile(r"(?<![\w$./+*{-])(?:"
                   r"\{[\w-]{3,12}\}" + END + r"{6,300}|\$(?:argon2(?:id|i|d)|bcrypt-sha256|scrypt)\$[^\s\"'|;<>()]{10,300}|\$[\w-]{1,15}\$" + END + r"{10,300}"
                   r"|(?:pbkdf2|scrypt|bcrypt(?:_sha256)?|sha1|sha256|md5)(?:_sha\d{1,3})?[:$]" + END + r"{10,300}|argon2\$[^\s\"'|;<>()]{10,300}"
                   r"|SCRAM-SHA-256\$" + END + r"{40,300}|md5[0-9a-f]{32}|\*[0-9A-F]{40}|[0-9a-fA-F]{32,128}|A[A-Q][A-Za-z0-9+/]{62,90}={0,2})(?![\w/+=-])")
HEX = re.compile(r"[0-9a-fA-F]{32,128}")
LOCKED = re.compile(r"[!*]{1,2}|!.*|x|-|null|none|\\N|", re.I)
SAMPLE_HEAD = "id,email,password,created_at"
WRAP = {
    "Python": """\
import hashlib

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

hasher = PasswordHasher()

# 1. 오늘 밤 한 번: 옛 해시를 새 해시로 감싼다. 원래 비밀번호는 필요 없다
for user in users.with_method("md5"):
    user.password = "wrapped$" + hasher.hash(user.password)  # md5의 글자를 넣는다

# 2. 로그인할 때: 맞으면 비밀번호로 새로 계산해 감싼 것을 벗긴다
def login(user, password):
    wrapped = user.password.startswith("wrapped$")
    given = hashlib.md5(password.encode()).hexdigest() if wrapped else password
    try:
        hasher.verify(user.password.removeprefix("wrapped$"), given)
    except VerificationError:
        return False
    if wrapped or hasher.check_needs_rehash(user.password):
        user.password = hasher.hash(password)
    return True""",
    "PHP": """\
$wrapped = str_starts_with($user->password, 'wrapped$');
$given = $wrapped ? md5($password) : $password;
$stored = $wrapped ? substr($user->password, 8) : $user->password;

if (!password_verify($given, $stored)) {
    return false;
}
if ($wrapped || password_needs_rehash($stored, PASSWORD_ARGON2ID)) {
    $user->password = password_hash($password, PASSWORD_ARGON2ID);
}
return true;""",
}


@dataclass
class Kind:
    name: str
    setting: str
    severity: str
    why: str
    count: int = 0


@dataclass
class Looked:
    kinds: list
    total: int
    findings: list
    notes: list = field(default_factory=list)


def salt_of(text):
    """소금이 적힌 자리. 없거나 모르면 빈 글자."""
    for shape in (r"\$2[abxy]?\$\d\d\$(.{22})", r"\$argon2\w{1,2}\$(?:v=\d+\$)?[^$]+\$([^$]+)\$", r"(?:pbkdf2[_:]\w+|scrypt:\d+:\d+)[$:]\d+\$([^$]+)\$", r"\$(?:1|5|6|apr1)\$(?:rounds=\d+\$)?([^$]+)\$", r"\$y\$[^$]+\$([^$]+)\$", r"SCRAM-SHA-256\$\d+:([^$]+)\$", r"(?:sha1|md5|sha256)\$([^$]+)\$"):
        if m := re.match(shape, text):
            return m[1]
    return ""


def read_token(text):
    """(해시로 읽은 것, 쓴 글자). 뒤에 다른 칸이 붙어 있으면 떼어 본다."""
    text = text.strip()
    for part in (text, text.rstrip(",.:"), text.split(":")[0], text.split(",")[0]):
        part = re.sub(r"^\{bcrypt\}|^bcrypt_sha256\$|^bcrypt\$(?=\$2)|^argon2(?=\$argon2)", "", part)
        if len(part) >= 8 and (found := check_hash(part)):
            return found, part
    return None, ""


def tuples(text, start):
    """INSERT의 VALUES 뒤에 오는 묶음마다 칸의 목록과 읽은 자리. 작은따옴표 안의 쉼표와 괄호는 글자로 본다."""
    row, cell, quoted, opened, at = [], [], False, False, start
    limit = min(len(text), start + MAX_TEXT)
    while at < limit:
        c = text[at]
        if quoted:
            if c == "\\" and at + 1 < limit:
                at += 1
                cell.append(text[at])
            elif c == "'" and text[at + 1:at + 2] == "'":
                at += 1
                cell.append(c)
            elif c == "'":
                quoted = False
            else:
                cell.append(c)
        elif c == "'":
            quoted = True
        elif c == "(" and not opened:
            opened, row, cell = True, [], []
        elif c in ",)" and opened:
            row.append("".join(cell).strip())
            cell = []
            if c == ")":
                yield row, at
                opened = False
        elif opened:
            cell.append(c)
        elif not (c == "," or c.isspace()):  # 묶음이 끝난 뒤의 다른 글
            return
        at += 1


INSERT = re.compile(r"\binsert\s{1,5}into\s{1,5}[\w.`\"\[\]]{1,120}\s{0,5}\(([^()]{1,2000})\)\s{0,20}values\b", re.I)


def cells_of(text):
    """비밀번호 칸을 찾았으면 그 칸의 값들, 찾지 못했으면 None."""
    found, seen, reached = [], False, 0
    for m in INSERT.finditer(text):
        if m.start() < reached:  # 앞의 INSERT가 넣는 글 안에 있는 것
            continue
        names = [n.strip(" `\"[]\n\t\r") for n in m[1].split(",")]
        place = next((i for i, n in enumerate(names) if NAME.fullmatch(n)), None)
        if place is not None:
            seen = True
            for row, reached in tuples(text, m.end()):
                if len(row) == len(names):
                    found.append(row[place])
        if len(found) >= MAX_ROWS:
            break
    if seen:
        return found[:MAX_ROWS]
    rows = [r for r in text.split("\n") if r.strip() and not re.fullmatch(r"[\s|+-]+", r)]
    shadow = [m[1] for r in rows if (m := re.fullmatch(r"[\w.@+-]{1,64}:([^:\s]{0,300})(?::[^\s]{0,200})?", r.strip()))]
    if rows and len(shadow) * 10 >= len(rows) * 9 and any(read_token(v)[0] for v in shadow[:200]):  # /etc/shadow, htpasswd
        return shadow[:MAX_ROWS]
    if len(rows) > 1:
        mark = max(",\t|;", key=rows[0].count)
        heads = [h.strip(" \"'`\r") for h in rows[0].split(mark)]
        place = next((i for i, h in enumerate(heads) if NAME.fullmatch(h)), None)
        if place is not None and rows[0].count(mark):
            try:
                table = list(csv.reader(rows[1:MAX_ROWS + 1], delimiter=mark, skipinitialspace=True))
            except csv.Error:
                return None
            return [r[place].strip() for r in table if len(r) > place]
    return None


def look_hashes(text):
    text = text[:MAX_TEXT].replace("\0", "")
    cells, found, plain, odd, locked, values = cells_of(text), {}, 0, 0, 0, Counter()
    exact = cells is not None
    if not exact:
        cells = []
        for m in TOKEN.finditer(text):
            cells.append(m.group())
            if len(cells) >= MAX_ROWS:
                break
    salts = defaultdict(set)
    for cell in cells:
        if LOCKED.fullmatch(cell):
            locked += 1
            continue
        item, used = read_token(cell)
        if not item:
            if exact:
                odd, plain = (odd + 1, plain) if re.fullmatch(r"[A-Za-z0-9+/_=-]{24,}|\S{40,}", cell) else (odd, plain + 1)
            continue
        setting = ", ".join(f"{a} {b}" for a, b in item.details)
        kind = found.setdefault((item.name, setting), Kind(item.name, setting, item.severity, item.why))
        kind.count += 1
        values[used] += 1
        if salt := salt_of(used):
            salts[salt].add(used)
    total = sum(k.count for k in found.values()) + plain + odd
    if not total:
        raise ValueError("저장된 비밀번호의 모양을 찾지 못했습니다. 회원 표를 내보낸 CSV나 INSERT 문, `/etc/shadow`, `.htpasswd`를 첫 줄까지 그대로 넣어 주세요.")
    out = []

    def tell(severity, title, proof, why, fix, good=""):
        out.append(Finding(severity, title, [proof], why, fix, good))

    if plain:
        tell(HIGH, "비밀번호를 그대로 저장함", f"해시로 보이지 않는 짧은 값 {plain:,}개", "표가 새면 아무것도 풀지 않아도 모두의 비밀번호가 됩니다. 관리자도 볼 수 있고, 백업과 기록에도 그대로 남습니다.", "오늘 모두 새 해시로 바꾸고, 옛 값이 남은 백업과 기록을 지웁니다. 이미 새었을 수 있으므로 다시 정하게 합니다.")
    if odd:
        tell(MIDDLE, "아는 해시 모양이 아님", f"길이가 긴 값 {odd:,}개", "직접 만든 방식이거나, 되돌릴 수 있는 암호화일 수 있습니다. 암호화라면 열쇠를 가진 사람은 모두의 비밀번호를 읽습니다. 모양만으로는 알 수 없습니다.", "만드는 코드를 찾아 비밀번호 전용 해시인지 봅니다.")
    for kind in sorted(found.values(), key=lambda k: -k.count):
        if kind.severity != "안전":
            tell(kind.severity, f"{kind.name}로 저장함" if kind.severity == HIGH else f"{kind.name}의 세기", f"{kind.count:,}개{'  ' + kind.setting if kind.setting else ''}", kind.why, "아래의 옮기는 방법으로 바꿉니다. 로그인하지 않는 사람의 것도 감싸서 함께 바꿀 수 있습니다." if kind.severity == HIGH else "사용자가 로그인할 때 새 설정으로 다시 계산해 저장합니다.")
    same = [(value, n) for value, n in values.items() if n > 1]
    bare, salted = [n for v, n in same if not salt_of(v)], [n for v, n in same if salt_of(v)]
    if bare:
        tell(HIGH, "같은 비밀번호를 쓰는 사람이 드러남", f"같은 해시가 되풀이되는 묶음 {len(bare):,}개, 모두 {sum(bare):,}명", "소금이 없으면 비밀번호가 같을 때 해시도 같습니다. 한 사람 것을 알아내면 나머지도 함께 풀리고, 가장 많이 나온 값부터 흔한 비밀번호와 맞춰 볼 수 있습니다.", "사용자마다 다른 소금을 섞는 비밀번호 전용 해시로 바꿉니다. 소금은 그 함수가 알아서 만듭니다.")
    if salted:
        tell(MIDDLE, "소금까지 똑같은 해시가 되풀이됨", f"묶음 {len(salted):,}개, 모두 {sum(salted):,}줄", "소금은 만들 때마다 달라야 하므로 우연히 같을 수 없습니다. 계정을 복사해 만들었거나, 처음 비밀번호를 한 번만 계산해 모두에게 넣은 것입니다. 한 사람의 비밀번호로 나머지 계정에도 들어갑니다.", "그 계정들의 비밀번호를 다시 정하게 하고, 만들 때마다 무작위로 정합니다.")
    shared = [s for s, used in salts.items() if len(used) > 1]
    if shared:
        tell(HIGH, "여러 사람이 같은 소금을 씀", f"소금 {len(shared):,}개를 {sum(len(salts[s]) for s in shared):,}개의 해시가 나눠 씀", "소금을 코드에 적어 두었거나 함수에 직접 넘긴 모습입니다. 한 번 계산한 것을 모두와 맞춰 볼 수 있어, 소금이 없는 것과 비슷해집니다.", "소금을 넘기지 말고, 함수가 만들게 둡니다.")
    notes = []
    if len({k.name for k in found.values()}) > 1:
        notes.append(f"저장 방식이 {len({k.name for k in found.values()})}가지 섞여 있습니다. 옮기는 중이면 자연스럽지만, 표가 새면 가장 약한 것부터 풀립니다.")
    if locked:
        notes.append(f"비어 있거나 잠긴 칸 {locked:,}개는 세지 않았습니다.")
    if not exact:
        notes.append("비밀번호 칸을 찾지 못해, 글 전체에서 해시 모양을 골랐습니다. 파일의 지문이나 세션 값이 섞였을 수 있습니다.")
    if len(cells) >= MAX_ROWS:
        notes.append(f"앞의 {MAX_ROWS:,}개만 보았습니다.")
    return Looked(sorted(found.values(), key=lambda k: -k.count), total, sorted(out, key=lambda f: SEVERITY_ORDER.index(f.severity)), notes)


def is_hashes(text):
    """회원 표나 계정 파일: 비밀번호 칸에 해시가 있거나, 비밀번호 해시가 두 줄 넘게 있는가."""
    text = text[:200_000]
    if re.search(r"\bcreate\s{1,5}table\b", text, re.I):  # 표를 만드는 SQL은 코드 검사가 본다
        return False
    cells = cells_of(text)
    if cells is not None:
        return sum(read_token(c)[0] is not None for c in cells[:60]) >= 2
    rows = [r for r in text.split("\n") if r.strip()]
    hits = [m.group() for r in rows[:60] for m in [TOKEN.search(r[:2000])] if m and not HEX.fullmatch(m.group())]
    return len(hits) >= 2 and len(hits) * 2 >= len(rows[:60]) and all(read_token(h)[0] for h in hits)


def sample_hashes():
    """쓸 때마다 지어내는 회원 표. 진짜 비밀번호로 만든 값이 아니다."""
    import hashlib

    from lab.key_tool import letters
    rows = [SAMPLE_HEAD]
    for n in range(1, 13):
        old = hashlib.md5(b"practice only %d" % (n % 4 if n < 7 else n)).hexdigest()
        value = old if n < 9 else f"$2y$08${letters(53, n)}" if n < 11 else f"$2y$12${letters(53, n)}"
        rows.append(f"{n},user{n}@shop.example,{value},202{4 + n // 7}-0{1 + n % 9}-11")
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/tools/hashes", methods=["GET", "POST"])
    def hashes_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_hashes(sample_hashes() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("hashes_tool.html", looked=looked, error=error, wrap=WRAP)
