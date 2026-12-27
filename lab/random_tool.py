"""무작위 값 살펴보기: 세션 번호, 쿠폰 번호, 재설정 토큰을 여러 개 받아 다음 값을 짐작할 수 있는지 본다.

찾은 규칙은 말하지만, 찾지 못했다고 안전하다고 하지 않는다. 받은 값과 짐작한 값은 화면에 적지 않고 저장하지도 않는다.
"""

import base64
import binascii
import hashlib
import math
import re
import secrets
import time
from collections import Counter
from dataclasses import dataclass, field

from flask import render_template, request

from lab.deep import TOPICS
from lab.pcap_base import Finding

MOST, LONGEST, LEAST = 2000, 300, 3
NAMED = re.compile(r"(?:(?:set-)?cookie[ \t]*:[ \t]*)?([A-Za-z][\w.\-]{0,60})[ \t]*=[ \t]*([^\s;]{3,300})(?:;.*)?$", re.I)
VALUE = re.compile(r"-?[\w.~%+/:|\-]{3,300}={0,2}", re.A)
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-([0-9a-f])[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
START, END, YEAR = 1262304000, 2051222400, 366 * 86400  # 2010년부터 2034년까지를 시각으로 본다
HASHES = {32: hashlib.md5, 40: hashlib.sha1, 64: hashlib.sha256}
NUMBERS, RECENT = 200_000, 2 * 86400
ENOUGH = 64  # OWASP 세션 관리 안내가 말하는 가장 작은 비트 수
SAME, UP, WHEN, MIXED = "=", "+", "T", "?"
BAD = 'token = hashlib.md5(str(time.time()).encode()).hexdigest()\ncoupon = f"SALE-{last_number + 1}"'
GOOD = "import secrets\n\ntoken = secrets.token_urlsafe(32)   # 256비트. 주소에 넣어도 되는 글자만 씀\ncoupon = \"\".join(secrets.choice(\"ABCDEFGHJKMNPQRSTUVWXYZ23456789\") for _ in range(16))   # 손으로 치는 번호, 약 79비트"


@dataclass
class Part:
    mark: str
    size: int
    kind: str
    why: str
    bits: float = 0.0


@dataclass
class Looked:
    count: int
    parts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    bits: float = 0.0

    @property
    def picture(self):
        return " ".join(p.mark * min(p.size, 64) for p in self.parts)

    def add(self, severity, title, why, fix, deep="predictid"):
        self.findings.append(Finding(severity, title, "", why, fix, "", deep=deep))


def read_values(text):
    """줄마다 값 하나. `이름=값`과 쿠키 줄은 값만, 쉼표나 띄어쓰기로 이은 한 줄도 읽는다."""
    rows = [row.strip().strip("\"',") for row in text[:1_000_000].split("\n") if row.strip()]
    if len(rows) == 1:
        rows = [row.strip("\"'") for row in re.split(r"[,\s]+", rows[0]) if row.strip("\"'")]
    out = []
    for row in rows[:MOST]:
        named = NAMED.match(row)
        if named and not re.fullmatch(r"=*", named[2]):
            row = named[2]
        if VALUE.fullmatch(row):
            out.append(row)
    return out


def is_values(text):
    """값만 여러 줄 적은 글인가. 이름 하나에 값이 여럿이거나, 줄마다 숫자가 든 값 하나."""
    rows = [row.strip() for row in text[:100_000].split("\n") if row.strip()]
    if len(rows) < LEAST:
        return False
    named = [NAMED.match(row) for row in rows]
    if all(named):
        return len({m[1] for m in named}) == 1 and "==" not in rows[0][:62] and all(";" not in r or "ookie" in r[:12] for r in rows)
    fits = re.compile(r"-?[A-Za-z0-9_+~\-]{6,300}={0,2}")
    return all(fits.fullmatch(row) for row in rows) and sum(any(c.isdigit() for c in row) for row in rows) * 10 >= len(rows) * 8 and len({len(r) for r in rows}) <= 3 + len(rows) // 4


def show(seconds):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(seconds))


def as_times(values, per_second, kind):
    """모두 그럴듯한 시각이고 서로 가까우면 Part."""
    low, high = min(values) / per_second, max(values) / per_second
    if START <= low and high < END and high - low < 2 * YEAR:
        return Part(WHEN, 0, kind, f"{show(low)}부터 {show(high)} 사이", math.log2(per_second))
    return None


def numbers(col):
    """[(값, 진법)] 또는 None. 십진수를 먼저 본다."""
    if all(re.fullmatch(r"[0-9]{1,40}", v) for v in col):
        return [int(v) for v in col], 10
    ahead = next((n for n in range(min(map(len, col))) if len({v[n] for v in col}) > 1), 0)
    letters = re.match(r".*[a-fA-F]", col[0][:ahead])
    if letters and all(re.fullmatch(r"[0-9]{3,}", v[letters.end():]) for v in col):
        return None  # A1010, A1020처럼 앞 글자가 붙은 십진수
    if all(re.fullmatch(r"[0-9a-fA-F]{2,64}", v) for v in col) and len(set(map(len, col))) == 1:
        return [int(v, 16) for v in col], 16
    return None


def counter(col):
    """차례로 느는 번호면 Part."""
    read = numbers(col)
    if not read or len(set(read[0])) < 3:
        return None
    ints, base = read
    steps = [b - a for a, b in zip(ints, ints[1:])]
    size, room = max(map(len, col)), base ** max(map(len, col))
    spread = max(ints) - min(ints)
    even = len(set(steps)) == 1 and (room >= 20 * spread or len(ints) > 3)
    near = spread <= 50 * len(ints) and room >= 100 * (spread + 1)
    grows = len(ints) >= 7 and (all(s > 0 for s in steps) or all(s < 0 for s in steps))
    if not (even or near or grows):
        return None
    words = "십육진수 " if base == 16 else ""
    if even:
        return Part(UP, size, f"{words}차례로 느는 번호", f"언제나 {abs(steps[0]):,}씩 달라집니다", 0.0)
    ordered = sorted(set(ints))
    widest = max(b - a for a, b in zip(ordered, ordered[1:]))
    if near:
        return Part(UP, size, f"{words}차례로 느는 번호", f"이웃한 값과 많아야 {widest:,} 차이입니다", math.log2(widest))
    return Part(UP, size, f"{words}늘기만 하는 번호", "뒤에 만든 값이 언제나 더 큽니다. 순서나 시각이 들어 있습니다", math.log2(max(map(abs, steps))))


def whole_time(col):
    sizes = set(map(len, col))
    if len(sizes) != 1:
        return None
    size = sizes.pop()
    if all(v.isdecimal() and v.isascii() for v in col) and size in (10, 13, 16, 19):
        found = as_times([int(v) for v in col], 10 ** (size - 10), {10: "시각(초)", 13: "시각(밀리초)", 16: "시각(마이크로초)", 19: "시각(나노초)이나 스노플레이크 번호"}[size])
        if found and size == 19:
            found.why = "어느 쪽이든 만든 시각이 앞에 들어 있습니다"
        return found
    if size == 8 and all(re.fullmatch(r"[0-9a-f]{8}", v, re.I) for v in col):
        return as_times([int(v, 16) for v in col], 1, "시각(십육진수로 적은 초)")
    if size == 13 and all(re.fullmatch(r"[0-9a-f]{13}", v) and int(v[8:], 16) < 1_000_000 for v in col):
        return as_times([int(v[:8], 16) * 1_000_000 + int(v[8:], 16) for v in col], 1_000_000, "시각(PHP의 `uniqid`)")
    if size == 8 and all(re.fullmatch(r"[0-9a-z]{8}", v) for v in col):
        return as_times([int(v, 36) for v in col], 1000, "시각(36진수로 적은 밀리초)")
    return None


def alphabet(col):
    used = set("".join(col))
    for size, letters in ((10, "0-9"), (16, "0-9a-f"), (16, "0-9A-F"), (26, "a-z"), (26, "A-Z"), (32, "A-Z2-7"), (36, "0-9a-z"), (36, "0-9A-Z"), (52, "a-zA-Z"), (62, "0-9a-zA-Z")):
        if all(re.fullmatch(f"[{letters}]", c) for c in used):
            return size
    return max(64, len(used))


def mixed(col):
    """규칙이 보이지 않는 자리. 비트 수는 '많아야 이만큼'이다."""
    size, letters = min(map(len, col)), alphabet(col)
    bits = 0.0
    for spot in range(size):
        kinds = len({v[spot] for v in col})
        few = len(col) >= 30 and kinds <= letters / 4  # 서른 번을 뽑아도 몇 글자만 나오면 정말 그것뿐일 것이다
        bits += math.log2(kinds if few or kinds == 1 else letters)
    same = twins(col) if len(col) >= 8 else 0
    bits = max(0.0, bits - same * math.log2(letters))
    why = f"글자 {letters}가지, 규칙이 보이지 않습니다" + (f". {same}자리는 다른 자리를 되풀이한 것입니다" if same else "")
    return Part(MIXED, size, "바뀌는 자리", why, bits)


def twins(col):
    """다른 자리와 언제나 같은 글자가 나오는 자리의 수."""
    size, seen, same = min(map(len, col)), set(), 0
    for spot in range(size):
        column = tuple(v[spot] for v in col)
        same += len(set(column)) > 1 and column in seen
        seen.add(column)
    return same


def parts_of(col, depth=0):
    if len(set(col)) == 1:
        return [Part(SAME, len(col[0]), "늘 같은 자리", "모든 값에서 같습니다")] if col[0] else []
    if found := whole_time(col) or counter(col):
        found.size = found.size or len(col[0])
        return [found]
    if depth > 6:
        return [mixed(col)]
    marks = {tuple(re.findall(r"[-_.:~|/]", v)) for v in col}
    if len(marks) == 1 and (seps := marks.pop()) and len(seps) <= 8:
        columns = list(zip(*(re.split(r"[-_.:~|/]", v) for v in col)))
        if all(len(set(map(len, c))) == 1 for c in columns) or any(len(set(c)) == 1 and c[0] or all(v.isdecimal() for v in c) for c in columns):
            out = []
            for n, column in enumerate(columns):
                out += parts_of(list(column), depth + 1)
                out += [Part(SAME, 1, "", "")] * (n < len(seps))
            return out
    size = min(map(len, col))
    level = len(set(map(len, col))) == 1
    if level:
        for head in (13, 10, 8):
            if size > head and (len(col) > 3 or head > 8 or numbers([v[:8] for v in col])) and (found := whole_time([v[:head] for v in col])):
                found.size = head
                return [found, *parts_of([v[head:] for v in col], depth + 1)]
    if len(col) >= 4 or len({re.sub(r"\d+\Z", "", v) for v in col}) == 1:
        tails = [re.search(r"\d*\Z", v)[0] for v in col]
        if min(map(len, tails)) >= 1 and (found := counter(tails)) and "늘기만" not in found.kind:
            return [*parts_of([v[:len(v) - len(t)] for v, t in zip(col, tails)], depth + 1), found]
        for k in range(min(size - 1, 40), 2, -1):
            if (found := counter([v[-k:] for v in col])) and "늘기만" not in found.kind:
                return [*parts_of([v[:-k] for v in col], depth + 1), found]
    ahead = next((n for n in range(size) if len({v[n] for v in col}) > 1), size)
    if ahead:
        return [Part(SAME, ahead, "늘 같은 자리", "모든 값에서 같습니다"), *parts_of([v[ahead:] for v in col], depth + 1)]
    behind = next((n for n in range(size) if len({v[-1 - n] for v in col}) > 1), size)
    if behind:
        return [*parts_of([v[:-behind] for v in col], depth + 1), Part(SAME, behind, "늘 같은 자리", "모든 값에서 같습니다")]
    return [mixed(col)]


def known(col):
    """이름난 모양(UUID, ObjectId, ULID, KSUID)이면 (자리 목록, 덧붙일 말)."""
    if all(UUID.fullmatch(v) for v in col):
        versions = {UUID.fullmatch(v)[1] for v in col}
        kind = versions.pop() if len(versions) == 1 else ""
        plain = [v.replace("-", "").lower() for v in col]
        if kind == "1":
            stamps = [(int(v[13:16] + v[8:12] + v[:8], 16) - 0x01B21DD213814000) for v in plain]
            when = as_times(stamps, 10_000_000, "시각(천만분의 1초)")
            if when:
                when.size = 16
                rest = [v[16:] for v in plain]
                return [when, *parts_of(rest)], "UUID 1판입니다. 만든 시각과 컴퓨터의 번호로 만들어, 앞뒤로 만든 값 사이의 것을 좁혀 갈 수 있습니다."
        if kind == "7":
            when = as_times([int(v[:12], 16) for v in plain], 1000, "시각(밀리초)")
            if when:
                when.size = 12
                return [when, Part(MIXED, 19, "바뀌는 자리", "규격이 난수로 채우라고 한 자리입니다", 74)], "UUID 7판입니다. 만든 시각이 그대로 보이고 나머지는 많아야 74비트입니다. 데이터베이스의 번호로는 좋지만, 비밀 값으로는 쓰지 마세요."
        if kind == "4":
            return [Part(MIXED, 32, "바뀌는 자리", "규격이 난수로 채우라고 한 자리입니다", 122)], "UUID 4판입니다. 많아야 122비트입니다. 보안용 난수로 채웠는지는 만든 프로그램에 달려 있어, 값만 보고는 알 수 없습니다."
        return None
    if all(re.fullmatch(r"[0-9a-f]{24}", v) for v in col) and (when := as_times([int(v[:8], 16) for v in col], 1, "시각(초)")):
        when.size = 8
        tail = counter([v[18:] for v in col])
        if tail or len({v[8:18] for v in col}) < len(set(col)):
            return [when, *parts_of([v[8:18] for v in col]), *([tail] if tail else parts_of([v[18:] for v in col]))], "MongoDB의 ObjectId입니다. 만든 시각, 프로그램마다 정해진 값, 하나씩 느는 번호로 되어 있습니다."
    if all(re.fullmatch(f"[0-7][{CROCKFORD}]{{25}}", v) for v in col):
        stamps = [sum(CROCKFORD.index(c) << 5 * (9 - n) for n, c in enumerate(v[:10])) for v in col]
        if when := as_times(stamps, 1000, "시각(밀리초)"):
            when.size = 10
            return [when, *parts_of([v[10:] for v in col])], "ULID입니다. 앞은 만든 시각입니다. 같은 밀리초에 만든 값은 1씩만 커지는 프로그램도 있습니다."
    if all(re.fullmatch(r"[0-9A-Za-z]{27}", v) for v in col):
        raw = [sum(BASE62.index(c) * 62 ** (26 - n) for n, c in enumerate(v)) for v in col]
        if when := as_times([(r >> 128) + 1_400_000_000 for r in raw], 1, "시각(초)"):
            when.size = 6
            return [when, Part(MIXED, 21, "바뀌는 자리", "규격이 난수로 채우라고 한 자리입니다", 128)], "KSUID로 보입니다. 앞은 만든 시각입니다."
    return None


def unwrapped(col):
    """Base64로 감쌌을 뿐이면 안의 글. 아니면 None."""
    out = []
    for v in col:
        if len(v) < 6 or not re.fullmatch(r"[\w+/\-]+={0,2}", v, re.A):
            return None
        try:
            inside = base64.b64decode(v.rstrip("=").replace("-", "+").replace("_", "/") + "=" * (-len(v.rstrip("=")) % 4), validate=True).decode("ascii")
        except (ValueError, binascii.Error):
            return None
        if not re.fullmatch(r"[\x20-\x7e]{3,300}", inside):
            return None
        out.append(inside)
    return out


def hashed(col, now):
    """흔한 해시로 감싼 번호나 시각이면 (안의 값들, 무엇인지)."""
    size = len(col[0])
    if size not in HASHES or not all(re.fullmatch(rf"[0-9a-f]{{{size}}}", v, re.I) for v in col):
        return None
    way, wanted = HASHES[size], {v.lower() for v in col}
    for span, what in ((range(NUMBERS), f"0부터 {NUMBERS:,} 사이의 번호"), (range(now - RECENT, now + 1), "지난 이틀 사이의 시각(초)")):
        found = {}
        for n in span:
            if (h := way(b"%d" % n).hexdigest()) in wanted:
                found[h] = str(n)
        if len(found) * 2 >= len(wanted) and len(found) >= 2:
            return [found[v.lower()] for v in col if v.lower() in found], what
    return None


def signed(n, bits=32):
    return n - (1 << bits) if n >> (bits - 1) else n


def java_random(col):
    """java.util.Random의 nextInt나 nextLong을 잇달아 부른 값인가. 앞의 값으로 셈한 것과 남은 값이 모두 같아야 한다."""
    if not all(re.fullmatch(r"-?\d{1,19}", v) for v in col[:20]):
        return ""
    ints, name = [int(v) for v in col[:20]], "nextInt"
    if any(not -(1 << 31) <= n < 1 << 31 for n in ints):
        if any(not -(1 << 63) <= n < 1 << 63 for n in ints):
            return ""
        name, halves = "nextLong", []
        for n in ints:
            low = signed(n & 0xFFFFFFFF)
            halves += [(n - low) >> 32, low]
        ints = halves
    if len(ints) < 3 or max(map(abs, ints)) < 1 << 20:
        return ""
    want = [n & 0xFFFFFFFF for n in ints]
    for low in range(1 << 16):
        state = want[0] << 16 | low
        for n in want[1:]:
            state = (state * 0x5DEECE66D + 0xB) & (1 << 48) - 1
            if state >> 16 != n:
                break
        else:
            return name
    return ""


def how_long(bits):
    """1초에 천 번 시도할 때 절반을 훑는 시간."""
    seconds = 2 ** min(bits, 200) / 2 / 1000
    for size, unit in ((31_557_600, "년"), (86400, "일"), (3600, "시간"), (60, "분")):
        if seconds >= size:
            n = seconds / size
            return f"{n:,.0f}{unit}" if n < 1e6 else "백만 년이 넘는 시간"
    return "1분도 안 되는 시간"


def look_random(text, now=None):
    col = read_values(text)
    if len(col) < LEAST:
        raise ValueError(f"값을 {LEAST}개 이상 한 줄에 하나씩 넣어 주세요. 10개쯤 있으면 더 잘 보입니다.")
    if all(v.startswith("eyJ") and v.count(".") == 2 for v in col):
        raise ValueError("서명이 든 토큰(JWT)입니다. 바뀌는 자리가 아니라 서명 키가 중요하니, '쿠키와 토큰 풀어 보기'에 하나를 넣어 주세요.")
    looked, once = Looked(len(col)), list(dict.fromkeys(col))
    wrapped = ""
    if len(once) >= LEAST and (inside := unwrapped(once)):
        once, wrapped = inside, "Base64"
    if len(once) >= LEAST and (inside := hashed(once, int(now or time.time()))):
        once, wrapped = inside[0], "해시"
        looked.add("높음", "해시로 감쌌을 뿐 안은 짧은 값", f"안의 값이 {inside[1]}입니다. 해시는 누구나 똑같이 셈할 수 있어서, 번호를 모두 해시해 보면 원래 값과 다음 값을 알아냅니다. 여기서도 그렇게 찾았습니다.", "번호나 시각을 해시하지 말고, 처음부터 보안용 난수를 씁니다.")
    elif wrapped:
        looked.notes.append("값은 Base64로 적은 글입니다. Base64는 누구나 풀 수 있으니 풀어서 안을 봤습니다.")
    if len(once) < 2:
        looked.parts = [Part(SAME, len(once[0]), "늘 같은 자리", "모든 값이 같습니다")]
    elif found := known(once):
        looked.parts = found[0]
        looked.notes.append(found[1])
    else:
        looked.parts = parts_of(once) if len(once) >= LEAST else [mixed(once)]
    if wrapped == "해시" and all(p.mark in (MIXED, SAME) for p in looked.parts):
        looked.parts = [Part(MIXED, len(col[0]), "번호를 해시한 값", "해시가 아니라 안의 번호만 맞히면 됩니다", math.log2(NUMBERS))]
    looked.bits = sum(p.bits for p in looked.parts)
    judge(looked, col, once, wrapped)
    return looked


def judge(looked, col, once, wrapped):
    again = len(col) - len(set(col))
    if again:
        pairs = sum(n * (n - 1) // 2 for n in Counter(col).values())
        looked.add("높음", "같은 값이 또 나옴", f"{len(col):,}개 가운데 {again:,}개가 앞에 나온 값과 같습니다. 고르게 뽑는다면 만들 수 있는 값이 {max(len(set(col)), len(col) * (len(col) - 1) // 2 // pairs):,}가지쯤뿐이라는 뜻입니다. 같은 값을 두 번 붙여 넣은 것이 아닌지 먼저 확인하세요.", "더 긴 난수를 쓰고, 저장할 때 이미 있는 값이면 다시 뽑습니다.")
    if len(once) < 2:
        return
    kinds = {p.mark for p in looked.parts if p.kind}
    spare = sum(p.bits for p in looked.parts if p.mark == MIXED)
    if java := java_random(once):
        looked.bits = spare = 0.0
        looked.add("높음", "앞의 값으로 다음 값이 계산됨", f"자바의 `java.util.Random`이 내는 `{java}` 값입니다. 앞의 값으로 안의 상태를 알아내 셈했더니 나머지 값과 모두 같았습니다.", "비밀 값은 `java.security.SecureRandom`으로 만듭니다.")
    elif UP in kinds and spare < ENOUGH:
        part = next(p for p in looked.parts if p.mark == UP)
        looked.add("높음", "다음 값을 짐작할 수 있음", f"{part.why}. " + ("나머지는 늘 같아서, 내 값에서 숫자만 바꾸면 남의 값이 됩니다." if spare == 0 and WHEN not in kinds else f"나머지에서 규칙 없이 바뀌는 것은 많아야 {spare:.0f}비트입니다.") + " 주문 번호처럼 숨길 필요가 없는 번호라면 괜찮지만, 그때는 볼 때마다 주인인지 확인해야 합니다.", "이 값을 아는 것만으로 무언가를 할 수 있다면 난수로 바꿉니다.")
    if WHEN in kinds and spare < ENOUGH:
        part = next(p for p in looked.parts if p.mark == WHEN)
        looked.add("높음", "만든 시각으로 만든 값", f"{part.kind}이 들어 있습니다. 값을 언제 만들었는지는 메일이 온 때나 응답의 `Date` 헤더로 알 수 있습니다. 1초 안으로 알면 시각에서 맞혀야 하는 것은 {part.bits:.0f}비트" + (f", 나머지에서는 많아야 {spare:.0f}비트입니다." if spare else "뿐입니다."), "시각을 섞지 말고 보안용 난수만으로 만듭니다.")
    elif WHEN in kinds:
        looked.add("낮음", "만든 시각이 값에 보임", "값을 가진 사람은 언제 만들었는지 압니다. 가입한 때나 주문한 때가 드러나도 되는지 생각해 보세요.", "드러나면 안 된다면 난수만으로 만듭니다.", "")
    if not kinds & {UP, WHEN} and not java and wrapped != "해시" and looked.bits < ENOUGH:
        weak = looked.bits < 40
        looked.add("높음" if weak else "중간", "바뀌는 자리가 짧음", f"규칙은 보이지 않지만 많아야 {looked.bits:.0f}비트입니다. 1초에 천 번씩 넣어 보면 {how_long(looked.bits)} 만에 절반을 훑습니다. 쓰이고 있는 값이 천 개라면 천 배 빨리 하나가 맞습니다.", f"로그인 값과 재설정 토큰은 {ENOUGH}비트보다 넉넉하게, 보통 128비트가 넘게 만듭니다. 문자로 보내는 짧은 번호라면 몇 번 틀리면 버리고, 몇 분 뒤에 끝나게 합니다.", "token")
    looked.findings.sort(key=lambda f: ("높음", "중간", "낮음").index(f.severity))
    if len(col) < 10:
        looked.notes.append(f"값이 {len(col)}개뿐이라 규칙을 놓치거나 잘못 볼 수 있습니다. 10개쯤 잇달아 만들어 넣어 보세요.")
    if not again:
        looked.notes.append(f"{len(col):,}개가 겹치지 않은 것으로 알 수 있는 것은, 만들 수 있는 값이 {max(len(col), len(col) ** 2 // 6):,}가지는 넘을 것 같다는 정도입니다.")
    looked.notes.append("값만 보고는 안전하다고 말할 수 없습니다. 보통 난수로 만든 값도 겉으로는 고르게 보입니다. 만드는 코드가 보안용 난수를 쓰는지 확인하세요.")


def samples():
    now = 1_829_500_000
    return {
        "order": ("쿠폰 번호", "\n".join(f"SALE-27-{n:06d}" for n in (418, 419, 421, 422, 425, 426, 429))),
        "time": ("시각으로 만든 재설정 토큰", "\n".join(f"{now + 37 * n:08x}{(n * 377_123 + 90_001) % 1_000_000:05x}" for n in range(8))),
        "hash": ("해시로 감싼 번호", "\n".join(hashlib.md5(b"%d" % n).hexdigest() for n in range(1041, 1049))),
        "good": ("보안용 난수", "\n".join(secrets.token_urlsafe(32) for _ in range(10))),
    }


def register(app):
    @app.route("/tools/random", methods=["GET", "POST"])
    def random_tool():
        looked = error = None
        given = samples()
        if request.method == "POST":
            name = request.form.get("sample", "")
            try:
                looked = look_random(given[name][1] if name in given else request.form.get("text", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("random_tool.html", looked=looked, error=error, samples=given, topics=TOPICS, bad=BAD, good=GOOD, enough=ENOUGH)
