"""비밀번호와 해시 살펴보기: 비밀번호가 얼마나 버티는지 어림하고, 저장된 해시가 어떤 종류인지 알려 준다.

넣은 값은 이 서버 안에서만 계산하고 저장하지도, 화면에 다시 보여 주지도 않는다. 주소에 남지 않게 POST로만 받는다.
"""

import base64
import hashlib
import math
import re
from dataclasses import dataclass, field

from flask import render_template, request

MAX_PASSWORD, MAX_HASH = 128, 2000
# 새어 나간 비밀번호 목록의 맨 위에 늘 있는 것과 비밀번호에 자주 넣는 낱말. 앞에 있을수록 먼저 맞춰 본다.
COMMON = """123456 password 123456789 12345678 12345 qwerty 1234567890 1234567 111111 123123 abc123 password1 1234 iloveyou 1q2w3e4r 000000
qwerty123 zaq12wsx dragon sunshine princess letmein 654321 monkey 1qaz2wsx 123321 qwertyuiop superman asdfghjkl trustno1 welcome login admin
master hello freedom whatever ninja azerty solo starwars passw0rd football baseball shadow michael jordan hunter killer george charlie
andrew michelle jessica pepper daniel summer winter spring autumn ashley thomas secret love angel flower cookie computer internet samsung google
naver kakao daum korea seoul busan tiger lion eagle happy lucky money coffee chocolate apple banana orange pizza guitar music soccer family
friend mother father sister brother house school student teacher doctor police dog cat bird horse fish star moon sun sky ocean river mountain
red blue green black white yellow purple silver gold diamond january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday test guest user root changeme default pass access server system windows linux network
office company home world peace dream magic power super hero king queen prince baby girl boy man woman life forever always never good best
new old big small hot cold fast correct horse battery staple battle game player gamer pokemon minecraft league legend troubador""".split()
RANK = {word: i for i, word in reversed(list(enumerate(COMMON, 1)))}
LEET = str.maketrans("0134578@$!", "oieastbasi")
WALKS = ["1234567890-=", "qwertyuiop[]", "asdfghjkl;'", "zxcvbnm,./", "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik,", "9ol.", "1q2w3e4r5t6y7u8i9o0p", "abcdefghijklmnopqrstuvwxyz"]
WALKS += [walk[::-1] for walk in WALKS]

# 두벌식 자판: 영문 자판으로 친 한글을 되돌린다
FIRST = dict(zip("r R s e E f a q Q t T d w W c z x v g".split(), range(19)))
VOWEL = dict(zip("k o i O j p u P h hk ho hl y n nj np nl b m ml l".split(), range(21)))
LAST = dict(zip(" r R rt s sw sg e f fr fa fq ft fx fv fg a q qt t T d w c z x v g".split(" "), range(28)))
KOREAN = re.compile(r"([rRseEfaqQtTdwWczxvg])(hk|ho|hl|nj|np|nl|ml|[koiOjpuPhynbml])([rsfaqtd](?![koiOjpuPhynbml]))?")

DAY = r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
SHAPES = [
    (re.compile(r"01[016789]\d{7,8}"), 10**8, "휴대폰 번호 모양"),
    (re.compile(rf"(?:19[3-9]\d|20[0-4]\d){DAY}"), 366 * 100, "날짜"), (re.compile(rf"\d\d{DAY}"), 366 * 100, "날짜"),
    (re.compile(r"19[3-9]\d|20[0-4]\d"), 100, "연도"), (re.compile(DAY), 366, "날짜"),
]
# hashcat을 RTX 4090 한 장으로 잰 공개 기록(MD5 1641억, SHA-256 220억, bcrypt 비용 5에서 18만 4천 번)을 요즘 권하는 설정으로 바꿔 셈한 값
SPEEDS = [
    ("로그인 화면에서 하나씩 (횟수 제한이 없을 때)", 10), ("새어 나간 MD5 해시", 164.1e9), ("새어 나간 SHA-256 해시", 21.98e9),
    ("새어 나간 PBKDF2 해시 (60만 번)", 8_865_700 * 999 / 600_000), ("새어 나간 bcrypt 해시 (비용 12)", 184_000 * 32 / 4096),
]


@dataclass
class Strength:
    guesses: float
    found: list[tuple[str, int]] = field(default_factory=list)  # (어떤 모양, 글자 수)
    times: list[tuple[str, str]] = field(default_factory=list)
    level: str = "중간"  # 위험한 정도
    verdict: str = ""


def korean(text: str) -> int:
    """영문 자판으로 친 한글이면 글자(음절) 수, 아니면 0."""
    pos = count = 0
    while m := KOREAN.match(text, pos):
        pos, count = m.end(), count + 1
    return count if pos == len(text) and count >= 2 else 0


def patterns(text: str):
    """(시작, 끝, 맞추는 데 드는 횟수, 모양 이름)"""
    low = text.lower()
    size = len(text)
    for i in range(size):
        for regex, cost, name in SHAPES:
            if m := regex.match(text, i):
                yield i, m.end(), cost, name
        for j in range(i + 3, min(size, i + 24) + 1):
            part, small = text[i:j], low[i:j]
            plain = small.translate(LEET)
            rank = RANK.get(small) or RANK.get(plain, 0) * 4  # 0을 o로 바꾸는 정도는 도구가 늘 함께 해 본다
            if rank:
                yield i, j, rank * (1 if part == small else 4), "흔한 낱말"
            if len(part) >= 4 and (syllables := korean(part)):
                yield i, j, 5000 * 100 ** (syllables - 2), "영문 자판으로 친 한글"
            if any(small in walk for walk in WALKS):
                yield i, j, 100 * len(part), "자판이나 숫자의 순서"
            if len(set(small)) == 1:
                yield i, j, 100 * len(part), "같은 글자 되풀이"
    for m in re.finditer(r"(.{2,20}?)\1+", text):
        yield m.start(), m.end(), 0, m.group(1)  # 되풀이: 비용은 조각에 달렸다


def alphabet(char: str) -> int:
    if char.isascii():
        return 10 if char.isdigit() else 26 if char.isalpha() else 33
    return 2000


def count_guesses(text: str, deep=0) -> tuple[float, list[tuple[str, int]]]:
    """가장 적은 횟수로 맞추도록 비밀번호를 조각낸다."""
    ending = {}
    for i, j, cost, name in patterns(text):
        if not cost:  # 되풀이
            if deep:
                continue
            cost, name = count_guesses(name, 1)[0] * ((j - i) // len(name)), "같은 조각 되풀이"
        ending.setdefault(j, []).append((i, cost, name))
    best = [(1.0, 0, [])]  # 여기까지의 (횟수, 조각 수, 모양들)
    for j in range(1, len(text) + 1):
        before = best[j - 1]
        choices = [(before[0] * alphabet(text[j - 1]), before[1], before[2])]
        # 조각이 여럿이면 어떤 순서로 붙였는지도 맞춰야 한다.
        choices += [(best[i][0] * cost * (best[i][1] + 1), best[i][1] + 1, [*best[i][2], (name, j - i)]) for i, cost, name in ending.get(j, [])]
        best.append(min(choices, key=lambda c: c[0]))
    return best[-1][0], best[-1][2]


def how_long(seconds: float) -> str:
    if seconds < 1:
        return "바로"
    for size, name in ((60, "초"), (60, "분"), (24, "시간"), (365, "일")):
        if seconds < size:
            return f"약 {math.ceil(seconds)}{name}"
        seconds /= size
    if seconds < 10_000:
        return f"약 {math.ceil(seconds):,}년"
    return f"약 {seconds / 10_000:,.0f}만 년" if seconds < 1e8 else "1억 년 넘게"


def check_password(text: str) -> Strength:
    guesses, found = count_guesses(text[:MAX_PASSWORD])
    result = Strength(guesses, found, [(name, how_long(guesses / speed)) for name, speed in SPEEDS])
    if guesses < 1e6:
        result.level, result.verdict = "높음", "로그인 화면에서 하나씩 넣어도 곧 맞힐 수 있습니다."
    elif guesses < 1e14:
        result.level, result.verdict = "중간", "횟수 제한이 있는 로그인은 버티지만, 사이트에서 해시가 새면 풀릴 수 있습니다."
    else:
        result.level, result.verdict = "낮음", "해시가 새어도 오래 버팁니다."
    return result


# ---- 해시 종류 ----

@dataclass
class Hash:
    name: str
    severity: str  # 높음, 중간, 안전
    why: str
    details: list[tuple[str, str]] = field(default_factory=list)
    common: bool = False  # 흔한 비밀번호의 해시와 같은지


FAST = "빠르게 계산하는 해시라 비밀번호에는 맞지 않습니다. "
NO_SALT = "사용자마다 다른 값(소금)도 섞지 않아, 미리 계산해 둔 표로 바로 찾을 수 있습니다."
OLD = [(r"\$1\$.{1,8}\$[./\w]{22}", "md5crypt"), (r"\$apr1\$.{1,8}\$[./\w]{22}", "Apache md5crypt"), (r"\$[PH]\$[./\w]{31}", "phpass(옛 워드프레스)")]


def rate(name, good, setting, advice):
    return Hash(name, "안전" if good else "중간", "비밀번호 전용의 느린 해시입니다. " + ("설정도 권하는 수준입니다." if good else advice), setting)


def pbkdf2(tool, turns, name=""):
    need = {"sha1": 1_400_000, "sha256": 600_000, "sha512": 220_000}[tool]
    return rate(name or f"PBKDF2-{tool.upper()}", turns >= need, [("반복", f"{turns:,}번")], f"반복을 {need:,}번 이상으로 올리세요.")


def scrypt(name, n, r, p):
    enough = r >= 8 and any(n >= 2**bits and p >= need for bits, need in ((17, 1), (16, 2), (15, 3), (14, 5), (13, 10)))
    return rate(name, enough, [("N", f"{n:,}"), ("r", str(r)), ("p", str(p))], "OWASP가 권하는 것은 N이 131,072(2의 17제곱)일 때 p가 1인 정도입니다. 아주 약한 것은 아니니 다음 변경 때 올리세요.")


def aspnet(text) -> Hash | None:
    """ASP.NET Core Identity는 앞 바이트에 판, 셋째 판은 이어서 함수와 반복 횟수를 적는다."""
    if not re.fullmatch(r"A[A-Q][A-Za-z0-9+/]{64,90}={0,2}", text) or len(text) % 4:
        return None
    data = base64.b64decode(text)
    if data[0] == 0 and len(data) == 49:
        return pbkdf2("sha1", 1000, "PBKDF2-SHA1 (ASP.NET Identity 2판)")
    tool, turns, salt = (int.from_bytes(data[i:i + 4], "big") for i in (1, 5, 9))
    if data[0] == 1 and tool in (0, 1, 2) and turns and salt == 16 and len(data) == 61:
        name = ("sha1", "sha256", "sha512")[tool]
        return pbkdf2(name, turns, f"PBKDF2-{name.upper()} (ASP.NET Core Identity)")
    return None


def check_hash(text: str) -> Hash | None:
    text = text.strip()
    if m := re.fullmatch(r"\$2[abxy]?\$(\d\d)\$[./A-Za-z0-9]{53}", text):
        return rate("bcrypt", int(m[1]) >= 10, [("비용", m[1])], "비용을 10 이상으로 올리세요.")
    if m := re.fullmatch(r"\$(argon2(?:id|i|d))\$(?:v=\d+\$)?m=(\d{1,9}),t=(\d{1,5}),p=(\d{1,4})\$[^$]+\$[^$]+", text):
        memory, turns = int(m[2]), int(m[3])
        enough = m[1] == "argon2id" and (memory >= 47104 or memory >= 19456 and turns >= 2 or memory >= 12288 and turns >= 3 or memory >= 9216 and turns >= 4 or memory >= 7168 and turns >= 5)
        return rate(m[1].capitalize(), enough, [("메모리", f"{memory / 1024:.0f}MB"), ("반복", m[3])], "Argon2id로 메모리 19MB, 반복 2번 이상을 쓰세요.")
    if m := re.fullmatch(r"scrypt:(\d{1,9}):(\d{1,3}):(\d{1,3})\$[^$]+\$[0-9a-f]+", text):
        return scrypt("scrypt (Flask/Werkzeug)", int(m[1]), int(m[2]), int(m[3]))
    if m := re.fullmatch(r"pbkdf2(?:_|:)(sha1|sha256|sha512)(?:\$|:)(\d{1,9})\$[^$]+\$\S+", text):
        return pbkdf2(m[1], int(m[2]))
    if re.fullmatch(r"\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{43}", text):
        return Hash("yescrypt", "안전", "요즘 리눅스가 로그인 비밀번호에 쓰는 느린 해시입니다.")
    if m := re.fullmatch(r"\$([56])\$(?:rounds=(\d{1,9})\$)?[^$]{1,16}\$[./A-Za-z0-9]{43,86}", text):
        turns = int(m[2] or 5000)
        return Hash("sha512crypt" if m[1] == "6" else "sha256crypt", "중간", "예전 리눅스가 쓰던 해시입니다. 여러 번 되풀이하지만 그래픽 카드로 빨리 계산할 수 있어, yescrypt나 Argon2id가 낫습니다.", [("반복", f"{turns:,}번")])
    for pattern, name in OLD:
        if re.fullmatch(pattern, text):
            return Hash(name, "높음", "MD5를 되풀이하는 옛 방식이라 그래픽 카드로 빨리 풀립니다. Argon2id로 바꾸세요.")
    if m := re.fullmatch(r"\{(S?SHA|S?MD5)\}[A-Za-z0-9+/=]{20,60}", text):
        return Hash(f"LDAP {m[1]}", "높음", FAST + ("소금은 섞었습니다." if m[1].startswith("S") and m[1] != "SHA" else NO_SALT))
    if m := re.fullmatch(r"\$pbkdf2(?:-(sha256|sha512))?\$(\d{1,9})\$[^$]+\$[./A-Za-z0-9]+", text):  # passlib
        return pbkdf2(m[1] or "sha1", int(m[2]))
    if m := re.fullmatch(r"\$bcrypt-sha256\$v=\d,t=2[aby],r=(\d{1,2})\$[^$]+\$[./A-Za-z0-9]+", text):
        return rate("bcrypt-sha256", int(m[1]) >= 10, [("비용", m[1])], "비용을 10 이상으로 올리세요.")
    if m := re.fullmatch(r"\$scrypt\$ln=(\d{1,2}),r=(\d{1,3}),p=(\d{1,3})\$[^$]+\$[./A-Za-z0-9+]+", text):
        return scrypt("scrypt", 2 ** min(int(m[1]), 60), int(m[2]), int(m[3]))
    if m := re.fullmatch(r"scrypt\$(\d{1,9})\$[^$]+\$(\d{1,3})\$(\d{1,3})\$[A-Za-z0-9+/=]+", text):  # Django는 순서가 다르다
        return scrypt("scrypt (Django)", int(m[1]), int(m[2]), int(m[3]))
    if m := re.fullmatch(r"SCRAM-SHA-256\$(\d{1,8}):[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+", text):
        return Hash("PostgreSQL SCRAM-SHA-256", "안전" if int(m[1]) >= 4096 else "중간", "PostgreSQL이 계정의 비밀번호를 저장하는 지금의 방식입니다. 처음 값은 4096번이라 웹 사이트의 회원에게 쓰기에는 가볍습니다.", [("반복", f"{int(m[1]):,}번")])
    if re.fullmatch(r"md5[0-9a-f]{32}", text):
        return Hash("PostgreSQL md5", "높음", FAST + "소금 대신 계정의 이름을 섞습니다. `password_encryption`을 `scram-sha-256`으로 두고 비밀번호를 다시 정하세요.")
    if m := re.fullmatch(r"(sha1|md5|sha256)\$[^$]{1,60}\$[0-9a-f]{32,64}", text):
        return Hash(f"소금을 섞은 {m[1].upper()} (옛 Django, Werkzeug)", "높음", FAST + "소금은 섞었습니다.")
    if re.fullmatch(r"\$S\$[./A-Za-z0-9]{52}", text):
        return Hash("phpass SHA-512(옛 드루팔)", "중간", "SHA-512를 되풀이하는 옛 방식입니다. 그래픽 카드로 빨리 계산할 수 있어 Argon2id가 낫습니다.")
    if identity := aspnet(text):
        return identity
    if re.fullmatch(r"\*[0-9A-F]{40}", text):
        return Hash("MySQL 4.1 비밀번호", "높음", FAST + NO_SALT, common=_is_common(text[1:], lambda w: hashlib.sha1(hashlib.sha1(w).digest())))
    if re.fullmatch(r"[0-9a-fA-F]+", text) and (names := {32: "MD5 또는 NTLM(Windows)", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}.get(len(text))):
        tool = {32: hashlib.md5, 40: hashlib.sha1, 56: hashlib.sha224, 64: hashlib.sha256, 96: hashlib.sha384, 128: hashlib.sha512}[len(text)]
        return Hash(names, "높음", FAST + NO_SALT + " 파일의 지문으로 쓴 것이라면 SHA-256부터는 괜찮습니다.", common=_is_common(text, tool))
    return None


def _is_common(text, tool) -> bool:
    return any(tool(word.encode()).hexdigest() == text.lower() for word in COMMON)


GOOD_CODE = """from argon2 import PasswordHasher  # pip install argon2-cffi

hasher = PasswordHasher()
stored = hasher.hash(password)       # 가입할 때
hasher.verify(stored, password)      # 로그인할 때, 틀리면 예외"""


def register(app):
    @app.route("/tools/password", methods=["GET", "POST"])
    def password_tool():
        strength = found = error = None
        if request.method == "POST":
            password, text = request.form.get("password", ""), (request.form.get("hash") or request.form.get("text", "")).strip()
            if password:
                if len(password) > MAX_PASSWORD:
                    error = f"{MAX_PASSWORD}글자까지 볼 수 있습니다."
                else:
                    strength = check_password(password)
            elif text:
                found = check_hash(text[:MAX_HASH])
                if not found:
                    error = "아는 해시 모양이 아닙니다. 앞뒤가 잘리지 않았는지 확인해 주세요."
            else:
                error = "비밀번호나 해시를 넣어 주세요."
        return render_template("password_tool.html", strength=strength, found=found, error=error, good_code=GOOD_CODE)
