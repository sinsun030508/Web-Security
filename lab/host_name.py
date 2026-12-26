"""주소에 적힌 이름을 브라우저처럼 읽는다. 숫자로 바꿔 적은 IP도 푼다. 이름을 조회하지 않는다."""

import ipaddress
import re
import unicodedata
import urllib.parse

FORBIDDEN = re.compile(r"[\x00-\x20\x7f#/:<>?@\[\\\]^|%]")
SKIPPED = re.compile("[\u00ad\u200b\u2060\ufeff\ufe00-\ufe0f]")  # 브라우저가 이름에서 빼고 읽는, 보이지 않는 글자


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


def ip_of(host: str):
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def inner_address(value) -> str:
    """값이 내부를 가리키는 주소면 그 IP. 숫자로 바꿔 적은 것도 푼다."""
    if len(value) > 2000 or not re.match(r"(?:https?|ftp|gopher|dict)://", value, re.I):
        return ""
    try:
        host = urllib.parse.urlsplit(value).hostname or ""
        if host == "localhost" or host.endswith(".localhost"):
            return "127.0.0.1"
        ip = ip_of(read_host(host) if ":" not in host else host)
    except ValueError:
        return ""
    return str(ip) if ip and (ip.is_private or ip.is_loopback or ip.is_link_local) and not re.match(r"192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:", str(ip)) else ""


def one_apart(a: str, b: str) -> bool:
    """한 글자를 바꾸거나 넣거나 뺀 것, 또는 이웃한 두 글자의 자리를 바꾼 것인지."""
    if len(a) == len(b):
        wrong = [i for i in range(len(a)) if a[i] != b[i]]
        return len(wrong) == 1 or len(wrong) == 2 and wrong[1] == wrong[0] + 1 and a[wrong[0]] == b[wrong[1]] and a[wrong[1]] == b[wrong[0]]
    short, long = sorted((a, b), key=len)
    return len(long) == len(short) + 1 and any(long[:i] + long[i + 1:] == short for i in range(len(long)))
