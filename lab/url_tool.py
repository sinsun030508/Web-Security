"""주소 살펴보기: 주소를 열지 않고, 브라우저가 실제로 어디로 가는지와 속이는 모양을 보여 준다.

브라우저가 주소를 읽는 규칙(WHATWG URL)을 따라 글자만 풀어 본다. 어디에도 접속하지 않고 이름도 조회하지 않는다.
"""

import inspect
import ipaddress
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

from flask import render_template, request

from lab.deep import TOPICS
from lab.detect import RULES
from lab.mail_check import BRANDS, SHORT, fake_brand, is_real
from lab.pcap_auto import hide
from lab.pcap_base import PASSWORD_FIELD, SEVERITY_ORDER, TOKEN_FIELD, clean, mask
from lab.pcap_leak import EMAIL, site

MAX_TEXT, MAX_ADDRESSES, MAX_PARAMS = 20_000, 10, 100
PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}
CODE_SCHEMES = {"javascript", "data", "vbscript", "file", "blob", "view-source"}
APP_SCHEMES = {"intent", "ms-msdt", "search-ms", "ms-officecmd", "ms-word", "ms-excel", "ms-appinstaller", "itms-services", "android-app"}
SCHEME = re.compile(r"([a-z][a-z0-9+.-]*):", re.I)
HOST_FIRST = re.compile(r"(?!(?:https?|wss?|ftp):)[\w.-]+:\d{1,5}(?:[/?#]|\Z)", re.I)  # localhost:5000처럼 스킴 없이 적은 것
IN_TEXT = re.compile(r"(?:[a-z][a-z0-9+.-]{1,20}://|www\.)[^\s<>\"']+|(?<![\w@.-])(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}(?![\w.-])(?:[/?#:][^\s<>\"']*)?", re.I)
FORBIDDEN = re.compile(r"[\x00-\x20\x7f#/:<>?@\[\\\]^|%]")
SKIPPED = re.compile("[\u00ad\u200b\u2060\ufeff\ufe00-\ufe0f]")  # 브라우저가 이름에서 빼고 읽는, 보이지 않는 글자
HIDDEN = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
FAKE_SLASH = re.compile("[\u2044\u2215\u29f8\uff0f\u2571\u3033]")
NEXT_FIELD = re.compile(r"\A(?:next|url|uri|u|to|go|goto|link|target|dest(?:ination)?|redir(?:ect)?(?:[_-]?ur[li])?|return(?:[_-]?(?:to|ur[li]))?|continue|callback|back(?:url)?|forward|rurl)\Z", re.I)
JWT = re.compile(r"eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*")
PERSON = re.compile(r"(?<!\d)(?:01[016789]-?\d{3,4}-?\d{4}|\d{6}-?[1-8]\d{6})(?!\d)")
LOCAL_NAMES = re.compile(r"(?:\A|\.)(?:localhost|internal|local|localdomain|nip\.io|sslip\.io|localtest\.me|lvh\.me)\Z")
# 영어 글자와 똑같이 보이는 키릴·그리스 글자
LOOKALIKE = str.maketrans("аеорсхуіјѕԁԛԝһӏαορνικυ", "aeopcxyijsdqwhlaopviku")


@dataclass
class Issue:
    severity: str
    title: str
    evidence: str
    why: str
    fix: str
    deep: str = ""


@dataclass
class Address:
    given: str
    scheme: str = ""
    host: str = ""  # 브라우저가 가는 곳(퓨니코드)
    port: int | None = None
    user: str = ""
    password: str = ""
    path: str = ""
    query: str = ""
    fragment: str = ""
    written: bool = True  # 스킴이 주소에 적혀 있었는지
    wrong: str = ""  # 브라우저가 열지 못하는 까닭
    parts: list[tuple[str, str, str]] = field(default_factory=list)
    readers: list[tuple[str, str]] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)


def split_address(text: str) -> Address:
    """브라우저와 같은 규칙으로 주소를 나눈다. 스킴이 없으면 주소창에 친 것처럼 https로 본다."""
    a = Address(text)
    text = re.sub(r"[\t\r\n]", "", text.strip("".join(map(chr, range(33)))))
    found = None if HOST_FIRST.match(text) else SCHEME.match(text)
    if found:
        a.scheme, rest = found[1].lower(), text[found.end():]
    else:
        a.scheme, a.written, rest = "https", False, text
    rest, _, a.fragment = rest.partition("#")
    if a.scheme not in PORTS:
        a.path = rest
        return a
    rest, _, a.query = rest.partition("?")
    rest = rest.replace("\\", "/").lstrip("/")
    place, slash, path = rest.partition("/")
    a.path = "/" + path
    login, at, place = place.rpartition("@")
    a.user, _, a.password = login.partition(":")
    if place.startswith("["):
        name, closed, port = place.partition("]")
        if not closed or port[:1] not in ("", ":"):
            a.wrong = "IPv6 주소의 모양이 틀렸습니다."
            return a
        name, port = name + "]", port[1:]
    else:
        name, _, port = place.partition(":")
    if port and not (port.isascii() and port.isdigit() and int(port[-20:]) < 65536):
        a.wrong = "포트 번호가 잘못되었습니다."
    elif port and int(port) != PORTS[a.scheme]:
        a.port = int(port)
    try:
        a.host = read_host(name)
    except ValueError as exc:
        a.wrong = str(exc)
    return a


def read_host(name: str) -> str:
    """적힌 이름을 브라우저처럼 정리한다. 퍼센트 인코딩, 전각 글자, 숫자로만 적은 IP를 모두 푼다."""
    if name.startswith("["):
        try:
            ip = ipaddress.IPv6Address(name[1:-1])
            return f"[::ffff:{int(ip) >> 16 & 0xffff:x}:{int(ip) & 0xffff:x}]" if ip.ipv4_mapped else f"[{ip}]"
        except ValueError:
            raise ValueError("IPv6 주소의 모양이 틀렸습니다.") from None
    name = urllib.parse.unquote_to_bytes(name).decode("utf-8", "replace")
    name = unicodedata.normalize("NFKC", SKIPPED.sub("", name).lower()).lower().replace("\u3002", ".")
    if not name or FORBIDDEN.search(name) or "\ufffd" in name:
        raise ValueError("브라우저가 열지 못하는 이름입니다.")
    labels = name.split(".")
    last = labels[-2] if len(labels) > 1 and not labels[-1] else labels[-1]
    if last.isascii() and (last.isdigit() or re.fullmatch(r"0x[0-9a-f]*", last)):
        return read_number_host(labels[:-1] if not labels[-1] else labels)
    return ".".join(x if x.isascii() else "xn--" + x.encode("punycode").decode() for x in labels)


def read_number_host(labels) -> str:
    """2130706433, 0x7f.1, 0177.0.0.1 → 127.0.0.1"""
    numbers = []
    for text in labels:
        kind = 16 if text.startswith("0x") else 8 if len(text) > 1 and text.startswith("0") else 10
        digits = text[2:] if kind == 16 else text
        if len(text) > 80 or not re.fullmatch({16: r"[0-9a-f]*", 8: "[0-7]+", 10: r"[0-9]+"}[kind], digits):
            raise ValueError("숫자로 된 주소의 모양이 틀렸습니다.")
        numbers.append(int(digits or "0", kind))
    if len(numbers) > 4 or any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        raise ValueError("숫자로 된 주소의 범위가 틀렸습니다.")
    return str(ipaddress.IPv4Address(sum(n * 256 ** (3 - i) for i, n in enumerate(numbers[:-1])) + numbers[-1]))


def readable(host: str) -> str:
    """xn--... 이름을 사람이 읽는 글자로 되돌린다."""
    out = []
    for label in host.split("."):
        try:
            out.append(label[4:].encode().decode("punycode") if label.startswith("xn--") else label)
        except (UnicodeError, ValueError):
            out.append(label)
    return ".".join(out)


def ip_of(host: str):
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def scripts(label: str) -> set[str]:
    return {unicodedata.name(c, "?").split()[0] for c in label if c.isalpha()}


def near_brand(host: str) -> str:
    """goggle.com처럼 유명한 이름에서 한 글자만 다른 주소면 진짜 주소."""
    label = site(host).split(".")[0]
    for _name, real in BRANDS:
        for name in real:
            word = name.split(".")[0]
            if len(word) >= 5 and label != word and one_apart(label, word):
                return name
    return ""


def one_apart(a: str, b: str) -> bool:
    if len(a) == len(b):
        wrong = [i for i in range(len(a)) if a[i] != b[i]]
        return len(wrong) == 1 or len(wrong) == 2 and wrong[1] == wrong[0] + 1 and a[wrong[0]] == b[wrong[1]] and a[wrong[1]] == b[wrong[0]]
    short, long = sorted((a, b), key=len)
    return len(long) == len(short) + 1 and any(long[:i] + long[i + 1:] == short for i in range(len(long)))


def python_host(text: str) -> str:
    if not SCHEME.match(text) or HOST_FIRST.match(text):
        text = "https://" + text.lstrip("/")
    try:
        return urllib.parse.urlsplit(text).hostname or "(이름 없음)"
    except ValueError:
        return "(오류)"


def is_secret(name: str, value: str) -> bool:
    return bool(value) and bool(PASSWORD_FIELD.search(name) or TOKEN_FIELD.search(name) and not re.search("author", name, re.I) or JWT.search(value))


def show(name: str, value: str) -> str:
    return mask(value) if is_secret(name, value) else hide(clean(value, 300)) or "(빈 값)"


def values_of(text: str) -> list[tuple[str, str]]:
    return urllib.parse.parse_qsl(text[:MAX_TEXT], keep_blank_values=True, errors="replace")[:MAX_PARAMS]


def look_address(text: str) -> Address:
    a = split_address(text)

    def add(severity, title, evidence, why, fix, deep=""):
        a.issues.append(Issue(severity, title, hide(clean(evidence, 200)), why, fix, deep))

    if HIDDEN.search(text) or re.search(r"[\t\r\n]", text.strip()):
        add("높음", "보이지 않는 글자가 들어 있음", "보이지 않는 글자 " + str(len(HIDDEN.findall(text)) + len(re.findall(r"[\t\r\n]", text.strip()))) + "개",
            "브라우저는 이런 글자를 빼고 읽거나 글자의 방향을 뒤집어 보여 줍니다. 눈과 검사를 함께 속일 때 씁니다.", "주소를 직접 쳐서 들어가세요.")
    if a.scheme not in PORTS:
        a.parts = [("스킴", a.scheme, "웹 페이지가 아니라 다른 것을 여는 주소입니다.")]
        if a.scheme in CODE_SCHEMES:
            add("높음", "웹 주소가 아닌 코드나 파일", f"{a.scheme}: {hide(clean(a.path, 100))}", "`javascript:`는 지금 보던 사이트의 권한으로 코드를 실행하고, `data:`와 `file:`은 주소 안의 내용이나 내 컴퓨터의 파일을 엽니다.",
                "누르거나 주소창에 붙여 넣지 마세요. 사이트를 만든다면 링크에 `http`와 `https`만 허용합니다.", "xss")
        elif a.scheme in APP_SCHEMES:
            add("중간", "다른 프로그램을 여는 주소", f"{a.scheme}:", "브라우저가 아니라 설치된 앱을 실행합니다. 앱의 약점을 노리거나 가짜 앱을 설치하게 할 때도 씁니다.", "무엇이 열리는지 모르면 허용하지 마세요.")
        return a
    if a.wrong:
        a.parts = [("진짜로 가는 곳", "없음", a.wrong)]
        return a

    name, ip = readable(a.host), ip_of(a.host)
    a.parts = [("진짜로 가는 곳", name, "이 이름의 주인에게 접속합니다. 주소에서 가장 먼저 볼 곳입니다.")]
    if name != a.host:
        a.parts.append(("컴퓨터가 쓰는 이름", a.host, "영어가 아닌 이름은 실제로 이렇게 바뀌어 조회됩니다."))
    if not ip:
        owner = readable(site(a.host))
        a.parts.append(("주인을 가르는 부분", owner, "앞쪽의 이름은 주인이 마음대로 붙일 수 있어서, 끝부분인 이 이름만 믿을 수 있습니다."))
    a.parts.append(("연결", a.scheme + (f", 포트 {a.port}" if a.port is not None else ""), "주소에 적혀 있지 않아 `https`로 보았습니다." if not a.written else "내용을 암호화합니다. 상대가 믿을 만하다는 뜻은 아닙니다." if a.scheme in ("https", "wss") else "내용을 암호화하지 않습니다."))
    if a.user or a.password:
        a.parts.append(("아이디 자리", clean(urllib.parse.unquote(a.user), 200) + (f" / 비밀번호 {mask(a.password)}" if a.password else ""), "골뱅이(@) 앞은 접속할 때 보내는 아이디와 비밀번호입니다. 가는 곳과 관계가 없습니다."))
    if a.path != "/":
        a.parts.append(("경로", hide(clean(urllib.parse.unquote(a.path), 300)), "그 서버 안에서 보여 달라고 하는 자리입니다."))
    values = values_of(a.query)
    a.parts += [(f"값 {clean(k, 60)}", show(k, v), "주소에 붙여 보내는 값입니다. 누구나 바꿔 보낼 수 있습니다.") for k, v in values]
    if a.fragment:
        inner = values_of(a.fragment) if "=" in a.fragment else []
        a.parts.append(("# 뒤", ", ".join(f"{clean(k, 60)}={show(k, v)}" for k, v in inner) or hide(clean(urllib.parse.unquote(a.fragment), 200)), "서버로 보내지 않고 브라우저 안에서만 씁니다."))

    check_place(a, text, name, ip, add)
    check_values(a, values, add)
    a.readers = [("브라우저", a.host), ("파이썬 urlsplit", python_host(text))]
    python = a.readers[1][1]
    try:
        same = read_host(f"[{python}]" if ":" in python else python) == a.host
    except ValueError:
        same = False
    if not same:
        add("높음", "프로그램마다 다르게 읽는 주소", f"브라우저는 {a.host}, 파이썬은 {python}", "검사하는 프로그램과 실제로 접속하는 프로그램이 서로 다른 곳으로 읽습니다. 허용 목록 검사를 피할 때 씁니다.",
            "역슬래시, 제어 문자, `@`가 든 주소는 거부하고, 검사할 때 읽은 결과로 주소를 새로 만들어 씁니다.", "ssrfip" if ip else "redirect")
    a.issues.sort(key=lambda i: SEVERITY_ORDER.index(i.severity))
    return a


def check_place(a, text, name, ip, add):
    """가는 곳의 이름을 본다."""
    if a.user or a.password:
        login = urllib.parse.unquote(a.user)
        if re.search(r"\.[a-z]{2}|" + FAKE_SLASH.pattern, login, re.I):
            add("높음", "주소 앞부분으로 속임", f"{login}@{name}", f"앞의 이름은 아이디 자리일 뿐이고 실제로는 {name}(으)로 갑니다.", "`@` 뒤부터 첫 빗금(/)까지가 진짜 주소입니다.", "redirect")
        elif a.password:
            add("중간", "주소에 비밀번호가 들어 있음", f"{login}:{mask(a.password)}@{name}", "방문 기록, 서버 기록, 화면 공유로 비밀번호가 새어 나갑니다.", "비밀번호는 로그인 창에만 넣고, 이미 보낸 주소라면 비밀번호를 바꾸세요.")
    if FAKE_SLASH.search(name):
        add("높음", "빗금을 닮은 글자", name, "빗금처럼 보이지만 이름의 일부입니다. 앞쪽이 진짜 이름처럼 보입니다.", "주소를 직접 쳐서 들어가세요.")
    if ip:
        written = re.split(r"[/\\?#]", re.sub(r"\A[a-z]+:[/\\]*", "", text.strip(), flags=re.I))[0].rpartition("@")[2]
        plain = written.startswith("[") or re.match(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d*)?\Z", written) and not re.search(r"(?:\A|\.)0\d", written)
        if not plain:
            add("높음", "다르게 적은 IP 주소", f"{written} → {ip}", "8진수, 16진수, 한 덩어리 숫자로 적어도 브라우저는 같은 곳으로 갑니다. 글자만 비교하는 차단 목록을 피할 때 씁니다.", "글자를 비교하지 말고, 실제로 접속할 IP가 공개된 주소인지 확인합니다.", "ssrfip")
        if not ip.is_global:
            meta = str(ip) == "169.254.169.254"
            add("높음" if meta else "낮음", "클라우드의 비밀 정보 주소" if meta else "내 컴퓨터나 내부망을 가리킴", str(ip),
                "클라우드 서버 안에서만 열리는 주소로, 서버의 접속 권한이 나올 수 있습니다." if meta else "바깥에서는 열리지 않는 주소입니다. 서버가 대신 열게 만들면 내부 화면이 드러납니다.", "서버가 주소를 대신 열어 주는 기능이라면 이런 IP를 막습니다.", "ssrf")
        elif plain:
            add("중간", "이름 없이 숫자로 된 주소", str(ip), "제대로 된 서비스가 숫자 주소를 보내는 일은 드뭅니다.", "보낸 사람을 확실히 알 때만 여세요.")
        return
    if LOCAL_NAMES.search(a.host):
        add("낮음", "내 컴퓨터나 내부망을 가리킴", a.host, "이런 이름은 내부 IP로 이어지게 되어 있습니다. IP 글자만 막는 검사를 피할 때도 씁니다.", "서버가 주소를 대신 열어 주는 기능이라면 이름이 아니라 이어진 IP를 확인합니다.", "ssrfip")
    twin = name.translate(LOOKALIKE)
    mixed = [x for x in name.split(".") if "LATIN" in (kinds := scripts(x)) and kinds & {"CYRILLIC", "GREEK"}]
    if twin != name and twin.isascii() or mixed:
        add("높음", "닮은 글자로 꾸민 이름", f"{name} (실제 이름 {a.host})", f"영어처럼 보이는 다른 나라 글자가 섞여 있습니다. {'눈에는 ' + twin + '처럼 보입니다.' if twin.isascii() else '한 이름에 여러 글자를 섞는 것은 드뭅니다.'}", "주소를 직접 쳐서 들어가세요.")
    real = fake_brand(twin)
    if real:
        add("높음", "유명한 이름을 흉내 냄", name, f"진짜 주소인 {real}과 비슷해 보이지만 주인은 {readable(site(a.host))}입니다.", f"{real}을 직접 쳐서 들어가세요.")
    elif near := near_brand(a.host):
        add("낮음", "유명한 이름과 한 글자 차이", name, f"{near}을 잘못 친 사람을 노린 주소일 수 있습니다. 우연히 비슷한 다른 회사일 수도 있어서 이름만으로는 알 수 없습니다.", "가려던 곳이 맞는지 글자를 하나씩 보세요.")
    if site(a.host) in SHORT or a.host in SHORT:
        add("낮음", "줄인 주소", name, "어디로 가는지 눌러 보기 전에는 알 수 없습니다.", "보낸 사람을 확실히 알 때만 여세요.")
    if a.scheme in ("http", "ws", "ftp") and not LOCAL_NAMES.search(a.host):
        add("낮음", "암호화하지 않는 연결", f"{a.scheme}://{name}", "같은 와이파이에 있는 사람이 내용을 읽거나 바꿀 수 있습니다.", "`https`로 열리는지 먼저 확인하세요.")


def check_values(a, values, add):
    """주소에 붙은 값을 본다."""
    inner = values_of(a.fragment) if "=" in a.fragment else []
    if secret := [k for k, v in values + inner if is_secret(k, v)]:
        add("중간", "주소에 비밀 값이 들어 있음", ", ".join(clean(k, 60) for k in dict.fromkeys(secret)), "주소는 방문 기록, 서버 기록, 다른 사이트로 가는 Referer에 남습니다. 이 주소를 받은 사람은 로그인한 것처럼 쓸 수도 있습니다.",
            "주소를 남에게 보내지 마세요. 사이트를 만든다면 비밀 값은 본문이나 쿠키로 보냅니다.", "token")
    if person := [k for k, v in values if not is_secret(k, v) and (PERSON.search(v) or EMAIL.search(v))]:
        add("낮음", "주소에 개인정보가 들어 있음", ", ".join(clean(k, 60) for k in dict.fromkeys(person)), "메일 주소나 전화번호가 방문 기록과 서버 기록에 남습니다.", "공유하기 전에 그 값을 지우세요.")
    for k, v in values:
        if is_secret(k, v):
            continue
        v = urllib.parse.unquote(v) if re.match(r"https?%3a|%2f", v, re.I) else v
        if NEXT_FIELD.match(k) and re.match(r"\s*(?:[a-z][a-z0-9+.-]*:|[/\\]{2}|[/\\][\t\r\n]+[/\\])", v, re.I):
            there = split_address(v)
            if there.scheme in CODE_SCHEMES:
                add("높음", "이동할 주소에 코드가 들어 있음", f"{clean(k, 60)} → {there.scheme}:", "사이트가 이 값을 그대로 링크나 이동에 쓰면 코드가 실행됩니다.", "링크를 받는 사이트라면 `http`와 `https`만 허용합니다.", "xss")
            elif there.host and site(there.host) != site(a.host):
                add("중간", "열면 다른 곳으로 넘어갈 수 있음", f"{clean(k, 60)} → {readable(there.host)}", f"믿을 만한 {readable(site(a.host))}으로 시작하지만, 이 값대로 이동시키면 {readable(there.host)}에 도착합니다. 실제로 이동시키는지는 주소만으로 알 수 없습니다.",
                    "도착한 뒤 주소창을 다시 확인하세요. 사이트를 만든다면 내부 경로만 허용합니다.", "redirect")
    for rule, pattern, severity, why in RULES[:4]:
        if hit := next((k for k, v in values if not is_secret(k, v) and pattern.search(v)), None):
            add(severity, f"공격에 쓰는 글자: {rule.removesuffix(' 징후')}", f"{clean(hit, 60)}={show(hit, dict(values)[hit])}", why + " 받은 주소라면 누르는 사람을 이용한 공격일 수 있습니다.", "누르지 마세요. 사이트를 만든다면 받은 값을 그대로 쓰지 않습니다.")


def find_addresses(text: str) -> list[str]:
    """붙여 넣은 글에서 주소를 뽑는다. 신고할 때 쓰는 hxxp와 [.] 표기도 되돌린다."""
    text = re.sub(r"\bhxxp", "http", text, flags=re.I).replace("[.]", ".").replace("[:]", ":")
    found = []
    for line in filter(None, (x.strip() for x in text.split("\n"))):
        whole = re.sub(r"[\t\r]", "", line)
        if " " not in whole or re.match(r"[a-z][a-z0-9+.-]*:[/\\]|(?:javascript|data|vbscript):", whole, re.I) and not re.search(r"\s\S*(?:://|www\.)", whole):
            if re.search(r"[.:/\\]", whole):
                found.append(line)
        else:
            found += [m[0].rstrip(".,;:!?)]}…。") for m in IN_TEXT.finditer(line)]
    return list(dict.fromkeys(found))


def safe_target(url, allowed):
    """allowed에 있는 사이트의 주소만 돌려준다."""
    if any(c in url for c in "\\@") or not url.isprintable() or " " in url:
        return None
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or host not in allowed or port not in (None, 443):
        return None
    return urllib.parse.urlunsplit(("https", host, parts.path, parts.query, ""))


SAMPLES = {
    "message": ("의심스러운 문자", "[Web발신] 네이버 계정이 정지됩니다. 확인: https://naver.com.login-check.example/verify?next=//evil.example\n택배 주소가 틀립니다 http://bit.ly/3abcde"),
    "tricks": ("눈을 속이는 주소", "https://www.google.com@evil.example/login\nhttps://аррle.com/\nhttps://safe.example\\@evil.example/\nhttp://0x7f000001:5000/"),
    "leak": ("비밀이 담긴 주소", "https://shop.example/reset?email=alice@example.com&token=8f14e45fceea167a\njavascript:alert(document.cookie)"),
}


def register(app):
    code = inspect.getsource(safe_target)

    @app.route("/tools/url", methods=["GET", "POST"])
    def url_tool():
        looked, error, more = [], None, 0
        sample = SAMPLES.get(request.form.get("sample", ""))
        text = sample[1] if sample else request.form.get("text", "")
        if request.method == "POST":
            found = find_addresses(text) if len(text) <= MAX_TEXT else []
            if len(text) > MAX_TEXT:
                error = f"한 번에 {MAX_TEXT:,}글자까지 살펴봅니다."
            elif not found:
                error = "주소를 찾지 못했습니다. 주소나 주소가 든 글을 붙여 넣어 주세요."
            looked, more = [look_address(x) for x in found[:MAX_ADDRESSES]], max(0, len(found) - MAX_ADDRESSES)
        return render_template("url_tool.html", looked=looked, error=error, more=more, samples=SAMPLES, topics=TOPICS, given=text if sample else "", code=code)
