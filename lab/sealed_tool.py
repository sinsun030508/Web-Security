"""암호문 살펴보기: 내 앱이 저장한 암호문을 나란히 놓고, 열쇠 없이도 보이는 무늬를 찾는다.

같은 조각의 되풀이(ECB), 다시 쓴 논스와 시작값, 암호화하지 않은 값을 찾고 알려진 모양(Fernet, JWE, 라라벨, 레일스, OpenSSL)을 나눠 읽는다.
열쇠를 맞히거나 내용을 푸는 일은 하지 않는다. 모양은 진짜 라이브러리(cryptography, OpenSSL, 라라벨, 레일스)가 만든 값으로 확인했다.
"""

import base64
import binascii
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.run_log import say
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_ROWS, SHOWN = 2_000_000, 5000, 24
HEX = re.compile(r"(?:[0-9a-f]{2}){8,}|(?:[0-9A-F]{2}){8,}")
B64 = re.compile(r"[A-Za-z0-9+/_-]{2,}={0,2}")
TOKEN = re.compile(r"[A-Za-z0-9+/_=.:$-]{16,}")
RAILS = re.compile(r"([A-Za-z0-9+/]{4,}={0,2})--([A-Za-z0-9+/]{16}|[A-Za-z0-9+/]{22}==)--([A-Za-z0-9+/]{22}==)")
VAULT = re.compile(r"vault:v(\d{1,4}):([A-Za-z0-9+/]{20,}={0,2})")
KINDS = {"fernet": "Fernet(파이썬 cryptography)", "jwe": "JWE", "laravel": "라라벨 Crypt", "rails": "레일스의 암호화한 쿠키나 칸", "salted": "OpenSSL enc 또는 CryptoJS", "vault": "Vault의 transit", "parts": "나눠 적은 값", "raw": "알 수 없는 값"}

NONCE = "저장할 때마다 `os.urandom(12)`처럼 안전한 난수로 새 논스를 만듭니다. 이미 저장한 값은 풀어서 새 논스로 다시 잠급니다."
GOOD = 'nonce = os.urandom(12)                         # 저장할 때마다 새로\nsaved = nonce + AESGCM(key).encrypt(nonce, text, None)'


@dataclass
class Row:
    no: int
    name: str
    kind: str
    body: bytes  # 암호문(raw는 전체)
    nonce: bytes = b""  # 따로 적힌 시작값
    salt: bytes = b""
    made: str = ""
    start: str = ""  # 화면에 보일 앞부분
    more: str = ""

    @property
    def said(self):
        return f"{self.no}번째{' ' + self.name if self.name else ''}  {self.start}…  {len(self.body):,}바이트"


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list
    picture: list
    kinds: list = field(default_factory=list)


def unhex(text):
    return bytes.fromhex(text) if HEX.fullmatch(text) else b""


def unbase(text):
    if not B64.fullmatch(text) or len(text.rstrip("=")) % 4 == 1:
        return b""
    try:
        return base64.urlsafe_b64decode(text.rstrip("=").replace("+", "-").replace("/", "_") + "=" * (-len(text.rstrip("=")) % 4))
    except (ValueError, binascii.Error):
        return b""


def opened(text):
    return unhex(text) or unbase(text)


def read_value(text):
    """값 하나를 모양에 따라 나눈다. (종류, 암호문, 시작값, 소금, 만든 때, 덧붙일 말)."""
    if m := VAULT.fullmatch(text):
        data = unbase(m[2])
        return "vault", data[12:], data[:12], b"", "", f"열쇠의 {m[1]}번째 판"
    if m := RAILS.fullmatch(text):
        return "rails", unbase(m[1]), unbase(m[2]), b"", "", ""
    bits = text.split(".")
    if len(bits) == 5 and text.startswith("eyJ"):
        try:
            head = json.loads(unbase(bits[0]) or b"0")
        except (ValueError, RecursionError):
            head = None
        if isinstance(head, dict) and "enc" in head:
            return "jwe", unbase(bits[3]), unbase(bits[2]), b"", "", clean(f"{head.get('alg')} / {head.get('enc')}", 60)
    data = opened(text)
    if data[:1] == b"\x80" and len(data) >= 73 and len(data) % 16 == 9 and data[1:5] == b"\0\0\0\0":
        return "fernet", data[25:-32], data[9:25], b"", datetime.fromtimestamp(int.from_bytes(data[1:9], "big"), timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), ""
    if data[:8] == b"Salted__" and len(data) >= 24:
        return "salted", data[16:], b"", data[8:16], "", ""
    if data[:2] == b'{"' and b'"iv"' in data[:200]:
        try:
            inner = json.loads(data)
        except (ValueError, RecursionError):
            inner = None
        if isinstance(inner, dict) and isinstance(inner.get("iv"), str) and isinstance(inner.get("value"), str):
            return "laravel", unbase(inner["value"]), unbase(inner["iv"]), b"", "", "" if inner.get("mac") or inner.get("tag") else "고쳤는지 확인하는 값이 없음"
    if data:
        return "raw", data, b"", b"", "", ""
    for mark in ":$.":  # `시작값:암호문`이나 `시작값:확인값:암호문`
        bits = [opened(b) for b in text.strip(mark).split(mark)]
        if 2 <= len(bits) <= 4 and sum(map(bool, bits)) >= 2 and (nonce := next((b for b in bits if len(b) in (12, 16, 24)), b"")):
            rest = [b for b in bits if b and b is not nonce]
            return "parts", max(rest, key=len), nonce, b"", "", ""
    return None


def read_rows(text):
    rows, no = [], 0
    for line in text.split("\n"):
        line = line.strip()
        if not line or len(line) > 200_000:
            continue
        at = no + 1
        for m in TOKEN.finditer(line):
            word = m[0]
            skip = 0
            while word and (got := read_value(word)) is None:  # `이름:값`, `이름=값`, `id.값`
                cut = re.search(r"[:=.$]", word[:-2])
                if not cut or skip > 3:
                    got = None
                    break
                skip += 1
                word = word[cut.end():]
            if not got or len(got[1]) < (8 if got[0] in ("raw", "parts") else 1) or re.fullmatch(r"[a-z]+|[A-Z][a-z]+|\d+|[a-z_-]+", word) or got[0] == "raw" and re.fullmatch(r"\d[\d:. T-]+Z?|[0-9a-f]{8}-[0-9a-f-]{27}", word):
                continue
            no = at
            name = clean(re.sub(r"[\s,:;|\t\"'{}\[\]=]+$", "", line[:m.start()]).strip("\"'{}[](),;| \t"), 30)
            rows.append(Row(no, name, got[0], *got[1:5], word[:10], got[5]))
            break
        if len(rows) >= MAX_ROWS:
            break
    return rows


def readable(data):
    """암호화하지 않은 글인지."""
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return False
    return len(text) >= 6 and all(c.isprintable() or c in "\n\t\r" for c in text)


PACKED = {b"\x1f\x8b\x08": "gzip", b"PK\x03\x04": "zip", b"\x78\x9c": "zlib", b"\x28\xb5\x2f\xfd": "zstd", b"%PDF": "PDF", b"\x89PNG": "PNG", b"\xff\xd8\xff": "JPEG"}


def blocks(data, size=16):
    return [data[i:i + size] for i in range(0, len(data) - size + 1, size)]


def repeats(rows, size):
    """앞이 다른데도 같은 조각. (다른 자리에 나온 것, 같은 자리에 나온 것). 앞에서부터 줄곧 같은 조각은 시작값이 같아도 생기므로 뺀다."""
    first, moved, level = {}, defaultdict(set), defaultdict(set)
    for r in rows[:2000]:
        past = b""
        for i, b in enumerate(blocks(r.body, size)[:4000]):
            past = b if i == 0 else before_hash(past, b)
            if len(set(b)) <= size // 4:  # 0으로 채운 자리처럼 암호문이 아닌 것
                continue
            if b in first:
                other, at, chain = first[b]
                if other is r or at != i:
                    moved[b] |= {other.no, r.no}
                elif chain != past:
                    level[b] |= {other.no, r.no}
            else:
                first[b] = (r, i, past)
    return moved, level


def before_hash(past, block):
    return hash((past, block))


def shared_start(rows, size):
    groups = defaultdict(list)
    for r in rows:
        if len(r.body) > size:
            groups[r.body[:size]].append(r)
    return [g for g in groups.values() if len(g) > 1 and len({x.body for x in g}) > 1]


def same_stream(rows):
    """논스가 같은 GCM과 CTR은 자리마다 같은 값을 겹친다. 글의 바이트는 자리마다 맨 위 비트가 대개 같아서, 암호문에도 그 비트가 같게 남는다."""
    data = [r.body for r in rows if len(r.body) >= 10][:200]
    if len(data) < 4:
        return False
    short = sorted(len(d) for d in data)[len(data) // 4]
    data = [d for d in data if len(d) >= short]
    run = best = loose = 0
    for i in range(min(short, 200)):
        column = {d[i] for d in data}
        if len({c >> 7 for c in column}) == 1:
            run += 1
            loose += len(column) > 1
        else:
            run = loose = 0
        if loose >= 5:
            best = max(best, run)
    return len(data) >= 4 and best * (len(data) - 1) >= 40


def said(rows, tail=""):
    return [r.said + tail for r in rows[:6]] + ([f"외 {len(rows) - 6:,}개"] if len(rows) > 6 else [])


def draw(rows, size=16):
    """조각마다 글자 하나. 되풀이되는 조각만 가나다로 적는다."""
    names, count = {}, Counter(b for r in rows[:SHOWN] for b in blocks(r.body, size)[:40])
    out = []
    for r in rows[:SHOWN]:
        line = ""
        for b in blocks(r.body, size)[:40]:
            if count[b] > 1:
                line += names.setdefault(b, "가나다라마바사아자차카타파하거너더러머버서어저처커터퍼허"[len(names) % 28])
            else:
                line += "·"
        out.append((r.no, r.name, line + ("+" if len(r.body) % size else "") + ("…" if len(r.body) > size * 40 else "")))
    return out if names else []


def look_sealed(text):
    if len(text) > MAX_TEXT:
        raise ValueError(f"{say(MAX_TEXT)}글자까지만 살펴봅니다.")
    rows = read_rows(text.lstrip("\ufeff"))
    if not rows:
        raise ValueError("암호문을 찾지 못했습니다. 한 줄에 하나씩, Base64나 16진수로 적은 값을 넣으세요. 앞에 이름을 붙여도 됩니다.")
    out, notes = [], []

    def tell(severity, title, proof, why, fix, good=""):
        out.append(Finding(severity, title, proof, why, fix, good))

    plain = [r for r in rows if r.kind == "raw" and readable(r.body)]
    packed = [(r, next(k for h, k in PACKED.items() if r.body.startswith(h))) for r in rows if r.kind == "raw" and r not in plain and any(r.body.startswith(h) for h in PACKED) and (r.body[:2] != b"\x78\x9c" or sum(x.body[:2] == b"\x78\x9c" for x in rows) == len(rows))]
    if plain:
        tell(HIGH, "암호화하지 않은 값", said(plain, ", 풀면 그대로 글"), "Base64나 16진수는 적는 방법일 뿐 잠그는 것이 아닙니다. 열쇠 없이 누구나 되돌립니다. 여기서는 푼 내용을 보여 주지 않습니다.", "비밀이라면 열쇠로 암호화합니다. 비밀번호라면 암호화하지 말고 되돌릴 수 없는 해시로 저장합니다.", GOOD)
    if packed:
        tell(MIDDLE, "암호화하지 않고 압축만 한 값", [f"{r.said}, {k}" for r, k in packed[:6]], "압축이나 파일의 시작 표시가 그대로 보입니다. 암호문이라면 이런 표시가 보이지 않습니다.", "압축한 다음에 암호화합니다.")
    skip = {r.no for r in plain} | {r.no for r, _ in packed}
    left = [r for r in rows if r.no not in skip]

    twins = [g for g in groups_of(left, lambda r: (r.nonce, r.salt, r.body)) if len(g) > 1]
    differ = [g[0] for g in groups_of(left, lambda r: (r.nonce, r.salt, r.body))]
    moved, level = repeats(differ, 16)
    whole = bool(left) and all(len(r.body) % 16 == 0 for r in left)
    patterned = {**level, **moved} if moved or whole else {}  # 길이가 16의 배수가 아니면, 같은 자리에만 나온 조각은 논스를 다시 쓴 것이다
    small = {}
    if not patterned and left and all(len(r.body) % 8 == 0 for r in left):
        small = repeats(differ, 8)[0]
    known = [r for r in differ if r.nonce]
    again = [g for g in groups_of(known, lambda r: r.nonce) if len(g) > 1]
    salts = [g for g in groups_of([r for r in differ if r.salt], lambda r: r.salt) if len(g) > 1]
    if patterned or small:
        hit = sorted(set().union(*(patterned or small).values()))
        lines = [r for r in differ if r.no in hit]
        tell(HIGH, "같은 조각이 되풀이됨(ECB)", said(lines), f"{16 if patterned else 8}바이트씩 자르면 똑같은 조각이 서로 다른 자리에 나옵니다. 조각마다 따로 암호화하는 ECB의 무늬입니다. 원래의 글에서 어디가 같은지, 누구의 값이 서로 같은지가 열쇠 없이 보이고, 조각을 옮겨 붙인 값도 그대로 풀립니다."
             + (" 조각이 8바이트이니 DES나 Blowfish 같은 옛 암호입니다." if small else ""), "AES-GCM으로 바꿉니다. " + NONCE, GOOD)
    if again:
        lines = [r for g in again for r in g[:4]]
        tell(HIGH, "논스(시작값)를 다시 씀", said(lines), f"같은 논스로 잠근 값이 {sum(map(len, again)):,}개 있습니다. GCM과 CTR이라면 두 암호문을 겹치기만 해도 열쇠가 지워지고 원래의 두 글이 섞인 값만 남아, 한쪽을 알면 다른 쪽을 읽습니다. GCM은 가짜 암호문까지 만들 수 있게 됩니다. CBC라면 앞부분이 같은 글이 드러납니다.", NONCE, GOOD)
    if salts:
        tell(MIDDLE, "소금을 다시 씀", said([r for g in salts for r in g[:4]]), "OpenSSL은 비밀번호와 소금으로 열쇠와 시작값을 함께 만듭니다. 소금이 같으면 둘 다 같아져, 앞부분이 같은 글이 드러납니다.", "`-S`로 소금을 정하지 않고 저장할 때마다 새로 만들게 둡니다.")
    raws = [r for r in differ if r.kind == "raw"]
    if not patterned and not small:
        if level or any(same_stream(group) for group in (raws, [cut(r, 12) for r in raws], [cut(r, 16) for r in raws])):
            tell(HIGH, "여러 값을 같은 열쇠와 논스로 잠근 것으로 보임", said(raws), "값들의 같은 자리에 같은 무늬가 있습니다. 제대로 잠근 값끼리는 닮은 데가 없습니다. 논스를 늘 같은 것으로 쓰거나, 열쇠를 글에 겹치기만(XOR) 할 때 나오는 모습입니다. 한 사람의 원래 값을 알면 나머지도 읽힙니다.", NONCE, GOOD)
        else:
            for size, title in ((16, "앞의 16바이트가 같은 값이 있음"), (12, "앞의 12바이트가 같은 값이 있음")):
                if starts := shared_start(raws, size):
                    lines = [r for g in starts for r in g[:4]]
                    why = "앞에 붙여 둔 논스를 다시 썼거나, 논스를 늘 같게 두어 앞부분이 같은 글이 드러난 것입니다. 어느 쪽이든 새 논스를 만들지 않은 것입니다. 난수라면 이렇게 겹칠 일이 없습니다. 앱이 값의 앞에 정해진 표시(판 번호, 열쇠의 이름)를 붙인다면 그것을 떼고 다시 보세요."
                    tell(HIGH if size == 16 or len(raws) == len(lines) else MIDDLE, title, said(lines), why, NONCE, GOOD)
                    break
    if twins:
        count = sum(map(len, twins))
        tell(MIDDLE if any(r.kind == "raw" for g in twins for r in g) else LOW, "똑같은 암호문이 있음", said([r for g in twins for r in g[:3]]), f"{count:,}개가 다른 값과 글자 하나까지 같습니다. 시작값을 새로 만들었다면 같은 글을 잠가도 다르게 나옵니다. 누가 누구와 같은 값인지 열쇠 없이 보입니다. 줄을 통째로 베낀 것이라면 괜찮습니다.",
             "찾기 위해 일부러 같게 만든 칸이라면, 값의 종류가 적은 것(성별, 혈액형, 예와 아니요)에는 쓰지 않습니다. 아니라면 " + NONCE)
    wide = Counter(len(r.body) for r in left)
    if len(left) >= 8 and 2 <= len(wide) <= 4 and not out:
        tell(LOW, "길이만으로 몇 무리로 나뉨", [f"{size:,}바이트: {n:,}개" for size, n in sorted(wide.items())], "암호화해도 길이는 거의 그대로 남습니다. 값의 종류가 적으면(예와 아니요, 혈액형) 길이만 보고 맞힙니다.", "종류가 적은 값은 같은 길이로 채운 뒤에 암호화합니다.")
    if loose := [r for r in left if r.kind == "salted"]:
        tell(LOW, "고친 흔적을 알 수 없는 모양", said(loose), "`openssl enc`와 CryptoJS의 기본 모양에는 내용이 바뀌었는지 확인하는 값이 없습니다. 또 `-pbkdf2`를 적지 않으면 비밀번호를 한 번만 갈아 열쇠로 써서, 짧은 비밀번호는 빨리 맞힙니다. 적었는지는 이 값만으로 알 수 없습니다.", "파일은 `age`나 `gpg`로, 앱 안에서는 AES-GCM으로 잠급니다.")
    if bare := [r for r in left if r.kind == "laravel" and r.more]:
        tell(HIGH, "라라벨의 값에 확인값이 없음", said(bare), "라라벨은 `mac`이나 `tag`가 없는 값을 풀지 않습니다. 직접 만든 코드가 비슷한 모양으로 저장했을 수 있습니다. 고친 값을 가려내지 못합니다.", "`Crypt::encryptString`을 그대로 씁니다.")
    if weak := [r for r in left if r.kind == "jwe" and r.more.startswith("RSA1_5")]:
        tell(MIDDLE, "JWE의 열쇠를 옛 방식(RSA1_5)으로 감쌈", said(weak), "풀 때의 오류가 조금이라도 다르게 보이면, 그 차이로 내용을 알아내는 공격이 알려져 있습니다.", "`RSA-OAEP-256`이나 `ECDH-ES`를 씁니다.")
    out.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    if any(r.made for r in rows):
        notes.append("Fernet에는 만든 시각이 암호화하지 않은 채로 들어 있습니다. 아래 표의 시각은 값에서 읽은 것이고 UTC입니다.")
    if len(rows) < 4:
        notes.append("값이 적으면 무늬가 잘 드러나지 않습니다. 같은 칸의 값을 열 개쯤 넣으면 더 잘 보입니다.")
    if len(rows) >= MAX_ROWS:
        notes.append(f"처음 {MAX_ROWS:,}개만 보았습니다.")
    kinds = [(KINDS[k], n) for k, n in Counter(r.kind for r in rows).most_common()]
    return Looked(rows, out, notes, draw(left, 8 if small else 16), kinds)


def cut(row, size):
    return Row(row.no, row.name, row.kind, row.body[size:])


def groups_of(rows, key):
    groups = defaultdict(list)
    for r in rows:
        groups[key(r)].append(r)
    return list(groups.values())


def is_sealed(text):
    """붙여 넣은 글이 암호문의 목록인지. 확실한 모양이 여럿이거나 조각의 무늬가 있을 때만 그렇다고 한다."""
    head = text[:60_000]
    lines = [row for row in head.split("\n") if row.strip()][:200]
    if not lines or len(lines) < 2 and len(head) > 20_000 or re.search(r"[{;]\s*$|^\s*(?:def|import|const|var|let|<)\b", head[:3000], re.M):
        return False
    if sum(len(re.split(r"[\s,;|]+", line.strip()[:400])) > 3 for line in lines) * 3 > len(lines):  # 칸이 많은 줄은 기록이다
        return False
    rows = read_rows("\n".join(lines))
    if len(rows) < max(1, len(lines) * 0.7):
        return False
    if sum(r.kind not in ("raw", "parts") for r in rows) >= len(rows) * 0.7:
        return True
    if len(rows) < 3 or any(r.kind != "raw" or len(r.body) < 16 or readable(r.body) for r in rows):
        return False
    alone = [g[0] for g in groups_of(rows, lambda r: r.body)]
    if all(len(r.body) >= 32 and len(r.body) % 16 == 0 for r in rows) and any(repeats(alone, 16)):
        return True
    mixed = sum(bool(re.search(r"[+/=]", line.rpartition(",")[2])) for line in lines) * 2 > len(lines)  # 세션 번호 같은 난수의 목록과 가른다
    return mixed and len(rows) >= 4 and (len(alone) * 2 <= len(rows) or bool(shared_start(alone, 16)))


def as_text(looked):
    lines = ["암호문 살펴보기 보고서", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", *(f"   {p}" for p in f.proof), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join(lines + looked.notes).replace("`", "") + "\n"


def made_samples():
    """지어낸 값을 실행할 때 잠근다. 열쇠는 시험용이고 남기지 않는다."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = bytes(range(32))
    people = {"가온": "혈액형 A형, 알레르기 없음. 먹는 약 없음.", "나래": "혈액형 O형, 알레르기 땅콩. 먹는 약 없음.", "다솜": "혈액형 A형, 알레르기 없음. 먹는 약 있음(혈압).", "라온": "혈액형 B형, 알레르기 없음. 먹는 약 없음."}

    def ecb(text):
        pad = padding.PKCS7(128).padder()
        run = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return run.update(pad.update(text.encode()) + pad.finalize()) + run.finalize()

    def gcm(n, text, nonce):
        return nonce + AESGCM(key).encrypt(nonce, text.encode(), None)

    lines = {
        "ecb": [f"{who},{base64.b64encode(ecb(text)).decode()}" for who, text in people.items()],
        "nonce": [f"{who},{base64.b64encode(gcm(0, text, bytes(4) + bytes([7] * 8))).decode()}" for who, text in people.items()],
        "good": [f"{who},{base64.b64encode(gcm(0, text, bytes((i * 37 + n * 91 + i * n * 5) % 256 for i in range(12)))).decode()}" for n, (who, text) in enumerate(people.items(), 3)],
    }
    return {k: "\n".join(v) + "\n" for k, v in lines.items()}


def register(app):
    @app.route("/tools/sealed", methods=["GET", "POST"])
    def sealed_tool():
        looked = error = None
        if request.method == "POST":
            text = made_samples().get(request.form.get("sample")) or sent_text()
            try:
                looked = look_sealed(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("sealed_tool.html", looked=looked, error=error, kinds=KINDS, shown=SHOWN)
