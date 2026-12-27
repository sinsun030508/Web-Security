"""PNG 그림에서 QR 코드를 찾아 담긴 글을 읽는다. 표준 라이브러리만 쓴다.

찾는 차례: 그림 풀기 → 검은 곳과 흰 곳으로 나누기 → 세 귀퉁이의 네모 찾기 → 칸마다 읽기 → 틀린 칸 고치기 → 글로 바꾸기.
읽은 주소를 열거나 그림을 저장하지 않는다.
"""

import re
import struct
import zlib
from dataclasses import dataclass
from itertools import combinations

MAX_BYTES, MAX_SIDE, SIZES = 16_000_000, 6000, (900, 1800)
ECC_WORDS = {  # 묶음마다 고치는 데 쓰는 글자 수(버전 1~40)
    "L": [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    "M": [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    "Q": [13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    "H": [17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
}
BLOCKS = {
    "L": [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    "M": [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    "Q": [1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    "H": [1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
}
LEVELS = "MLHQ"  # 모양 정보에 적힌 두 자리 수의 차례
MASKS = [lambda r, c: (r + c) % 2, lambda r, c: r % 2, lambda r, c: c % 3, lambda r, c: (r + c) % 3, lambda r, c: (r // 2 + c // 3) % 2, lambda r, c: r * c % 2 + r * c % 3, lambda r, c: (r * c % 2 + r * c % 3) % 2, lambda r, c: ((r + c) % 2 + r * c % 3) % 2]
LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
RUN = re.compile(rb"\x01+|\x00+")

EXP, LOG = [1] * 512, [0] * 256
for _i in range(1, 512):
    EXP[_i] = EXP[_i - 1] << 1 ^ (0x11D if EXP[_i - 1] & 128 else 0)
for _i in range(255):
    LOG[EXP[_i]] = _i


@dataclass
class Code:
    """읽은 QR 하나."""
    text: str
    version: int
    level: str
    mended: int  # 고친 글자 수
    kinds: tuple = ()
    place: tuple = (0, 0)


# --- 그림 ---

def read_png(data):
    """PNG를 (너비, 높이, 밝기 바이트)로."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("PNG 그림만 읽습니다. 휴대전화 사진(JPG)이라면 QR이 보이는 화면을 캡처해 PNG로 저장하거나, 카메라에 나온 글을 붙여 넣어 주세요.")
    at, packed, palette, clear, head = 8, [], b"", b"", None
    while at + 8 <= len(data):
        size, kind = struct.unpack(">I4s", data[at:at + 8])
        body = data[at + 8:at + 8 + size]
        if kind == b"IHDR" and len(body) >= 13:
            head = struct.unpack(">IIBBBBB", body[:13])
        elif kind == b"PLTE":
            palette = body
        elif kind == b"tRNS":
            clear = body
        elif kind == b"IDAT":
            packed.append(body)
        elif kind == b"IEND":
            break
        at += 12 + size
    if not head or not packed:
        raise ValueError("그림이 깨져 있어 읽지 못했습니다.")
    wide, high, depth, color, _, _, woven = head
    parts = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color)
    if not parts or depth not in (1, 2, 4, 8, 16) or not wide or not high:
        raise ValueError("그림이 깨져 있어 읽지 못했습니다.")
    if woven:
        raise ValueError("줄을 엇갈려 담은 PNG는 읽지 못합니다. 그림판에서 다시 저장해 주세요.")
    row = (wide * parts * depth + 7) // 8
    if wide > MAX_SIDE or high > MAX_SIDE or (row + 1) * high > MAX_BYTES:
        raise ValueError("그림이 너무 큽니다. QR이 있는 곳만 잘라 다시 넣어 주세요.")
    try:
        raw = zlib.decompressobj().decompress(b"".join(packed), (row + 1) * high)
    except zlib.error:
        raise ValueError("그림이 깨져 있어 읽지 못했습니다.") from None
    if len(raw) < (row + 1) * high:
        raise ValueError("그림이 중간에서 끊겨 있습니다.")
    step, before, out = max(1, parts * depth // 8), bytes(row), bytearray()
    for y in range(high):
        start = y * (row + 1)
        before = unfilter(raw[start], raw[start + 1:start + 1 + row], before, step)
        out += gray(before, wide, depth, color, palette, clear)
    return wide, high, bytes(out)


def unfilter(kind, line, before, step):
    if kind == 0:
        return line
    if kind == 2:
        return bytes([a + b & 255 for a, b in zip(line, before)])
    out = bytearray(step) + bytearray(line)
    old = bytes(step) + before
    if kind == 1:
        for i in range(step, len(out)):
            out[i] = out[i] + out[i - step] & 255
    elif kind == 3:
        for i in range(step, len(out)):
            out[i] = out[i] + (out[i - step] + old[i] >> 1) & 255
    elif kind == 4:
        for i in range(step, len(out)):
            a, b, c = out[i - step], old[i], old[i - step]
            pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - c - c)
            out[i] = out[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c) & 255
    else:
        raise ValueError("그림이 깨져 있어 읽지 못했습니다.")
    return bytes(out[step:])


def gray(line, wide, depth, color, palette, clear):
    """한 줄을 0(검정)~255(흰색)로. 비치는 곳은 흰 종이 위에 놓은 것으로 본다."""
    if depth == 16:
        line, depth = line[::2], 8
    if depth < 8:
        most = (1 << depth) - 1
        line = bytes([b >> s & most for b in line for s in range(8 - depth, -1, -depth)][:wide])
        if color == 0:
            return bytes([v * 255 // most for v in line])
    if color == 3:
        table = bytearray(256)
        for i in range(min(256, len(palette) // 3)):
            r, g, b = palette[i * 3:i * 3 + 3]
            a = clear[i] if i < len(clear) else 255
            table[i] = ((r + 2 * g + b) // 4 * a + 255 * (255 - a)) // 255
        return line.translate(bytes(table))
    if color == 0:
        return line
    if color == 4:
        return bytes([(v * a + 255 * (255 - a)) // 255 for v, a in zip(line[::2], line[1::2])])
    if color == 2 or line[3::4].count(255) == wide:
        n = 3 if color == 2 else 4
        return bytes([r + g + g + b >> 2 for r, g, b in zip(line[::n], line[1::n], line[2::n])])
    return bytes([((r + g + g + b >> 2) * a + 255 * (255 - a)) // 255 for r, g, b, a in zip(line[::4], line[1::4], line[2::4], line[3::4])])


def shrink(wide, high, light, most):
    step = max(1, -(-max(wide, high) // most))
    if step == 1:
        return wide, high, light
    rows = [light[y * wide:(y + 1) * wide][::step] for y in range(0, high, step)]
    return len(rows[0]), len(rows), b"".join(rows)


def split_level(light):
    """검은 곳과 흰 곳을 가장 잘 나누는 밝기(오쓰의 방법)."""
    counts = [light.count(v) for v in range(256)]
    every, total = len(light), sum(v * n for v, n in enumerate(counts))
    best, cut, dark, dark_sum = -1, 127, 0, 0
    for v, n in enumerate(counts):
        dark += n
        dark_sum += v * n
        if dark and dark < every:
            gap = (dark_sum / dark - (total - dark_sum) / (every - dark)) ** 2 * dark * (every - dark)
            if gap > best:
                best, cut = gap, v
    return cut


# --- 찾기 ---

def looks_corner(runs):
    """검정 1, 흰색 1, 검정 3, 흰색 1, 검정 1의 비율인지. 맞으면 한 칸의 크기."""
    size = sum(runs) / 7
    return size if size >= 1 and all(abs(r - size * w) <= max(size * w * 0.5, 0.9) for r, w in zip(runs, (1, 1, 3, 1, 1))) else 0


def across(line, at):
    """line의 at 자리를 가운데로 한 다섯 덩어리와 그 가운데. 귀퉁이가 아니면 None."""
    if not 0 <= at < len(line) or not line[at]:
        return None
    a, b = line.rfind(b"\0", 0, at) + 1, line.find(b"\0", at)
    b = len(line) if b < 0 else b
    a1 = line.rfind(b"\1", 0, a) + 1
    a2 = line.rfind(b"\0", 0, max(0, a1 - 1)) + 1
    b1 = line.find(b"\1", b)
    if b1 < 0 or a1 < 1:
        return None
    b2 = line.find(b"\0", b1)
    b2 = len(line) if b2 < 0 else b2
    size = looks_corner((a1 - a2, a - a1, b - a, b1 - b, b2 - b1))
    return (size, (a + b) / 2) if size else None


def find_corners(wide, high, dark):
    """세 귀퉁이의 겹네모로 보이는 곳 (x, y, 칸 크기, 본 횟수)."""
    found, columns = [], {}
    for y in range(high):
        line = dark[y * wide:(y + 1) * wide]
        runs = [m.span() for m in RUN.finditer(line)]
        for i in range(0 if line[0] else 1, len(runs) - 4, 2):
            five = [b - a for a, b in runs[i:i + 5]]
            if not looks_corner(five):
                continue
            x = sum(runs[i + 2]) // 2
            if x not in columns:
                columns[x] = dark[x::wide]
            down = across(columns[x], y)
            if not down:
                continue
            side = across(dark[int(down[1]) * wide:(int(down[1]) + 1) * wide], x)
            if not side or not 0.5 < side[0] / down[0] < 2:
                continue
            cx, cy, size = side[1], down[1], (side[0] + down[0]) / 2
            for spot in found:
                if abs(spot[0] - cx) < size * 2 and abs(spot[1] - cy) < size * 2:
                    spot[3] += 1
                    break
            else:
                found.append([cx, cy, size, 1])
    return sorted(found, key=lambda s: -s[3] / s[2])[:24]


def threes(corners):
    """직각이고 두 변이 비슷한 세 점을 (왼쪽 위, 오른쪽 위, 왼쪽 아래)로."""
    out = []
    for three in combinations(corners, 3):
        sizes = [s[2] for s in three]
        if max(sizes) > min(sizes) * 1.6:
            continue
        for i in range(3):
            a, (b, c) = three[i], [three[j] for j in range(3) if j != i]
            ux, uy, vx, vy = b[0] - a[0], b[1] - a[1], c[0] - a[0], c[1] - a[1]
            lu, lv = (ux * ux + uy * uy) ** .5, (vx * vx + vy * vy) ** .5
            if min(lu, lv) < min(sizes) * 10 or max(lu, lv) > min(lu, lv) * 1.35:
                continue
            lean = abs(ux * vx + uy * vy) / (lu * lv)
            if lean > 0.3:
                continue
            if ux * vy - uy * vx < 0:
                b, c = c, b
            out.append((lean + abs(lu - lv) / max(lu, lv), a, b, c))
    return [o[1:] for o in sorted(out, key=lambda o: o[0])[:16]]


# --- 칸 읽기 ---

def solve(points, spots):
    """칸의 자리 네 곳과 그림의 자리 네 곳을 잇는 원근 변환의 여덟 수."""
    rows = []
    for (x, y), (u, v) in zip(points, spots):
        rows += [[x, y, 1, 0, 0, 0, -u * x, -u * y, u], [0, 0, 0, x, y, 1, -v * x, -v * y, v]]
    for i in range(8):
        top = max(range(i, 8), key=lambda r: abs(rows[r][i]))
        if abs(rows[top][i]) < 1e-9:
            return None
        rows[i], rows[top] = rows[top], rows[i]
        rows[i] = [v / rows[i][i] for v in rows[i]]
        for r in range(8):
            if r != i and (k := rows[r][i]):
                rows[r] = [a - k * b for a, b in zip(rows[r], rows[i])]
    return [r[8] for r in rows]


def spot_of(h, x, y):
    w = h[6] * x + h[7] * y + 1
    return ((h[0] * x + h[1] * y + h[2]) / w, (h[3] * x + h[4] * y + h[5]) / w) if abs(w) > 1e-9 else (-1, -1)


def middle_square(wide, high, dark, h, side):
    """오른쪽 아래의 작은 겹네모를 어림한 자리 둘레에서 찾는다."""
    best, where = 21, None
    for dy in range(-16, 17):
        for dx in range(-16, 17):
            cx, cy, score = side - 6.5 + dx / 4, side - 6.5 + dy / 4, 0
            for y in range(-2, 3):
                for x in range(-2, 3):
                    px, py = spot_of(h, cx + x, cy + y)
                    px, py = int(px), int(py)
                    if 0 <= px < wide and 0 <= py < high:
                        score += dark[py * wide + px] == (max(abs(x), abs(y)) != 1)
            score -= (dx * dx + dy * dy) / 400
            if score > best:
                best, where = score, spot_of(h, cx, cy)
    return where


def sample(wide, high, dark, three, side):
    """칸마다 가운데의 색을 읽은 표들. 앞의 것이 더 그럴듯하다."""
    (ax, ay, *_), (bx, by, *_), (cx, cy, *_) = three
    far, out = side - 3.5, []
    points = [(3.5, 3.5), (far, 3.5), (3.5, far), (far, far)]
    flat = solve(points, [(ax, ay), (bx, by), (cx, cy), (bx + cx - ax, by + cy - ay)])
    if not flat:
        return
    ways = [flat]
    if side > 21 and (small := middle_square(wide, high, dark, flat, side)):
        if bent := solve(points[:3] + [(side - 6.5, side - 6.5)], [(ax, ay), (bx, by), (cx, cy), small]):
            ways.insert(0, bent)
    for h in ways:
        grid = []
        for r in range(side):
            line = []
            for c in range(side):
                x, y = spot_of(h, c + .5, r + .5)
                x, y = int(x), int(y)
                line.append(dark[y * wide + x] if 0 <= x < wide and 0 <= y < high else 0)
            grid.append(line)
        out.append(grid)
    yield from out


def centers(version):
    if version == 1:
        return []
    count, side = version // 7 + 2, version * 4 + 17
    step = 26 if version == 32 else (version * 4 + count * 2 + 1) // (count * 2 - 2) * 2
    return [6] + [side - 7 - i * step for i in range(count - 1)][::-1]


def fixed_places(version):
    """글이 아니라 모양을 알리는 데 쓰는 칸."""
    side, out = version * 4 + 17, set()
    for r in range(9):
        for c in range(9):
            out.add((r, c))
            if c < 8:
                out |= {(r, side - 1 - c), (side - 1 - c, r)}
    out |= {(6, i) for i in range(side)} | {(i, 6) for i in range(side)}
    spots = centers(version)
    for r in spots:
        for c in spots:
            if (r, c) not in ((6, 6), (6, side - 7), (side - 7, 6)):
                out |= {(r + y, c + x) for y in range(-2, 3) for x in range(-2, 3)}
    if version >= 7:
        out |= {p for i in range(18) for p in ((i // 3, side - 11 + i % 3), (side - 11 + i % 3, i // 3))}
    return out


def shape_codes():
    out = {}
    for value in range(32):
        rest = value << 10
        for i in range(4, -1, -1):
            if rest >> i + 10 & 1:
                rest ^= 0x537 << i
        out[(value << 10 | rest) ^ 0x5412] = value
    return out


SHAPES = shape_codes()


def read_shape(grid):
    """고치는 세기와 가림 무늬. 두 군데에 적혀 있어 덜 망가진 쪽을 쓴다."""
    side = len(grid)
    first = [(8, c) for c in (0, 1, 2, 3, 4, 5, 7, 8)] + [(r, 8) for r in (7, 5, 4, 3, 2, 1, 0)]
    second = [(side - 1 - i, 8) for i in range(7)] + [(8, side - 8 + i) for i in range(8)]
    found = []
    for places in (first, second):
        bits = 0
        for r, c in places:
            bits = bits << 1 | grid[r][c]
        found += [(bin(bits ^ code).count("1"), value) for code, value in SHAPES.items()]
    miss, value = min(found)
    return (LEVELS[value >> 3], value & 7) if miss <= 3 else None


def words_of(grid, version, mask):
    side, fixed, bits, up = len(grid), fixed_places(version), [], True
    hide = MASKS[mask]
    right = side - 1
    while right > 0:
        if right == 6:
            right -= 1
        for r in range(side - 1, -1, -1) if up else range(side):
            for c in (right, right - 1):
                if (r, c) not in fixed:
                    bits.append(grid[r][c] ^ (not hide(r, c)))
        up = not up
        right -= 2
    return [int("".join(map(str, map(int, bits[i:i + 8]))), 2) for i in range(0, len(bits) - 7, 8)]


# --- 틀린 칸 고치기(리드 솔로몬) ---

def times(a, b):
    return EXP[LOG[a] + LOG[b]] if a and b else 0


def value_at(poly, x):
    out = 0
    for p in poly:
        out = times(out, x) ^ p
    return out


def mend(words, extra):
    """(고친 글자들, 고친 수). 너무 많이 망가졌으면 None."""
    checks = [value_at(words, EXP[i]) for i in range(extra)]
    if not any(checks):
        return words[:-extra], 0
    now, old, size, gap, last = [1], [1], 0, 1, 1
    for n in range(extra):
        off = checks[n]
        for i in range(1, size + 1):
            off ^= times(now[-1 - i], checks[n - i]) if i < len(now) else 0
        if not off:
            gap += 1
            continue
        k = times(off, EXP[255 - LOG[last]])
        moved = [times(k, p) for p in old] + [0] * gap
        length = max(len(moved), len(now))
        new = [a ^ b for a, b in zip([0] * (length - len(now)) + now, [0] * (length - len(moved)) + moved)]
        if 2 * size <= n:
            old, size, last, gap = now, n + 1 - size, off, 1
        else:
            gap += 1
        now = new
    while now and not now[0]:
        now.pop(0)
    wrong = len(now) - 1
    if wrong * 2 > extra:
        return None
    places = [i for i in range(len(words)) if value_at(now, EXP[(255 - i) % 255]) == 0]
    if len(places) != wrong:
        return None
    # 포니의 셈: 어긋난 곳마다 얼마나 어긋났는지
    whole = [0] * extra
    for i in range(extra):
        for j in range(min(i, wrong) + 1):
            whole[i] ^= times(now[-1 - j], checks[i - j])
    fixed = list(words)
    for p in places:
        back = EXP[(255 - p) % 255]
        over = value_at(whole[::-1], back)
        under = 0
        for i in range(1, wrong + 1, 2):
            under ^= times(now[-1 - i], EXP[LOG[back] * (i - 1) % 255])
        if not under:
            return None
        fixed[len(words) - 1 - p] ^= times(times(over, EXP[p % 255]), EXP[255 - LOG[under]])
    return (fixed[:-extra], wrong) if not any(value_at(fixed, EXP[i]) for i in range(extra)) else None


def join_blocks(words, version, level):
    extra, count = ECC_WORDS[level][version - 1], BLOCKS[level][version - 1]
    total = len(words)
    short, longer = total // count, total % count
    blocks = [[] for _ in range(count)]
    at = 0
    for i in range(short - extra + 1):
        for b in range(count):
            if i < short - extra or b >= count - longer:
                blocks[b].append(words[at])
                at += 1
    for _ in range(extra):
        for b in range(count):
            blocks[b].append(words[at])
            at += 1
    out, mended = [], 0
    for block in blocks:
        done = mend(block, extra)
        if done is None:
            return None
        out += done[0]
        mended += done[1]
    return out, mended


# --- 글로 바꾸기 ---

def as_letters(data, code):
    names = {3: "latin-1", 4: "cp437", 20: "shift_jis", 26: "utf-8", 29: "gb18030", 30: "euc_kr"}
    for name in ([names[code]] if code in names else []) + ["utf-8", "cp949", "latin-1"]:
        try:
            return data.decode(name)
        except UnicodeDecodeError:
            pass
    return data.decode("latin-1")


def read_text(words, version):
    bits, at, out, kinds, code = "".join(f"{w:08b}" for w in words), 0, [], [], 0
    size = 0 if version < 10 else 1 if version < 27 else 2
    pending = b""

    def take(n):
        nonlocal at
        if at + n > len(bits):
            raise ValueError("QR의 글이 중간에서 끊겼습니다.")
        at += n
        return int(bits[at - n:at], 2) if n else 0

    def flush():
        nonlocal pending
        if pending:
            out.append(as_letters(pending, code))
        pending = b""

    while len(bits) - at >= 4 and (mode := take(4)):
        if mode == 1:
            flush()
            kinds.append("숫자")
            n, digits = take((10, 12, 14)[size]), ""
            while n:
                k = min(3, n)
                digits += f"{take((0, 4, 7, 10)[k]):0{k}d}"
                n -= k
            out.append(digits)
        elif mode == 2:
            flush()
            kinds.append("영문 대문자")
            n = take((9, 11, 13)[size])
            while n:
                v = take(11 if n > 1 else 6)
                pair = [v // 45, v % 45] if n > 1 else [v]
                if max(pair) >= 45:
                    raise ValueError("QR의 글을 읽지 못했습니다.")
                out.append("".join(LETTERS[p] for p in pair))
                n -= len(pair)
        elif mode == 4:
            kinds.append("바이트")
            pending += bytes(take(8) for _ in range(take((8, 16, 16)[size])))
        elif mode == 8:
            flush()
            kinds.append("한자")
            data = b""
            for _ in range(take((8, 10, 12)[size])):
                v = take(13)
                v = v // 0xC0 << 8 | v % 0xC0
                data += struct.pack(">H", v + (0x8140 if v < 0x1F00 else 0xC140))
            out.append(data.decode("shift_jis", "replace"))
        elif mode == 7:
            flush()
            code = take(8)
            if code & 0x80:
                code = (code & 0x3F) << 8 | take(8) if not code & 0x40 else (code & 0x1F) << 16 | take(16)
        elif mode == 3:
            kinds.append("여러 장 가운데 하나")
            take(16)
        elif mode in (5, 9):
            kinds.append("상품 정보")
            if mode == 9:
                take(8)
        else:
            raise ValueError("QR의 글을 읽지 못했습니다.")
    flush()
    return "".join(out), tuple(dict.fromkeys(kinds))


def read_grid(grid):
    """칸의 표 하나를 읽는다. QR이 아니면 None."""
    side = len(grid)
    if side < 21 or side > 177 or side % 4 != 1 or not (shape := read_shape(grid)):
        return None
    version, (level, mask) = (side - 17) // 4, shape
    done = join_blocks(words_of(grid, version, mask), version, level)
    if not done:
        return None
    try:
        text, kinds = read_text(done[0], version)
    except ValueError:
        return None
    return Code(text, version, level, done[1], kinds)


def read_light(wide, high, light):
    cut = split_level(light)
    dark = light.translate(bytes([v <= cut for v in range(256)]))
    out = []
    for turn in range(2):  # 두 번째는 검은 바탕에 흰 QR
        used = []
        for three in threes(find_corners(wide, high, dark)):
            if any(s in used for s in three):
                continue
            (ax, ay, sa, _), (bx, by, sb, _), (cx, cy, sc, _) = three
            far = (((bx - ax) ** 2 + (by - ay) ** 2) ** .5 + ((cx - ax) ** 2 + (cy - ay) ** 2) ** .5) / 2
            guess = round((far / ((sa + sb + sc) / 3) + 7 - 17) / 4)
            code = None
            for version in sorted(range(max(1, guess - 3), min(40, guess + 4) + 1), key=lambda v: abs(v - guess)):
                for grid in sample(wide, high, dark, three, version * 4 + 17):
                    code = read_grid(grid) or read_grid([list(c) for c in zip(*grid)])  # 뒤집힌 것
                    if code:
                        break
                if code:
                    break
            if code:
                code.place = (int(ax), int(ay))
                out.append(code)
                used += three
        if out or turn:
            break
        dark = dark.translate(bytes([1, 0]) + bytes(254))
    return out


def read_qr(data):
    """PNG에 있는 QR들. 하나도 없으면 빈 목록."""
    wide, high, light = read_png(data)
    seen = set()
    for most in SIZES + (MAX_SIDE,):
        small = shrink(wide, high, light, most)
        if small[0] in seen:
            continue
        seen.add(small[0])
        if found := read_light(*small):
            return sorted(found, key=lambda c: (c.place[1], c.place[0]))
    return []
