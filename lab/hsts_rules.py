"""HSTS의 규칙: 브라우저가 어느 주소를 언제까지 https로만 여는지. 진짜 크로미움과 견주어 맞추었다."""

import ipaddress
import re
from dataclasses import dataclass

YEAR = 365 * 86400
PIECE = re.compile(r'[ \t]*(?:([!#$%&\'*+.^_`|~0-9A-Za-z-]+)[ \t]*(?:(=)[ \t]*("(?:\\.|[^"\\])*"|[!#$%&\'*+.^_`|~0-9A-Za-z-]+)?[ \t]*)?)?(;|\Z)')


@dataclass
class Order:
    """읽어 낸 지시. fine이 거짓이면 브라우저는 줄 전체를 버린다."""
    fine: bool
    seconds: int = 0
    deep: bool = False  # includeSubDomains
    why: str = ""
    preload: bool = False


def read(value):
    """크로미움처럼 앞에서부터 지시를 하나씩 읽는다. 하나라도 어긋나면 모두 버린다."""
    value, at, seen = value[:4000], 0, {}
    while True:
        m = PIECE.match(value, at)
        if not m:
            return Order(False, why=f"`{value[at:at + 40].strip()}`부터 읽을 수 없습니다. 지시는 `이름`이나 `이름=값`이고 `;`로 나눕니다.")
        name, given = (m[1] or "").lower(), m[3]
        if m[2] and given is None:
            return Order(False, why=f"`{m[1]}=` 뒤에 값이 없습니다.")
        if name in ("max-age", "includesubdomains"):
            if name in seen:
                return Order(False, why=f"`{m[1]}`를 두 번 적었습니다.")
            if name == "includesubdomains" and given is not None:
                return Order(False, why="`includeSubDomains`에는 값을 적지 않습니다.")
        if name:
            seen[name] = given
        at = m.end()
        if not m[4]:
            break
    if "max-age" not in seen:
        return Order(False, why="`max-age`가 없습니다.")
    if not re.fullmatch(r'[0-9]+|"[0-9]+"', seen["max-age"] or ""):
        return Order(False, why="`max-age`의 값이 숫자가 아닙니다.")
    return Order(True, min(int(seen["max-age"].strip('"')[:12]), YEAR), "includesubdomains" in seen, preload="preload" in seen)


def is_ip(host):
    try:
        return bool(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return False


class Memory:
    """브라우저 하나가 기억한 것."""

    def __init__(self):
        self.kept = {}  # 이름 -> (끝나는 때, 하위 이름까지)

    def hear(self, scheme, host, values, now=0):
        """응답 하나를 듣는다. (기억했는지, 까닭)"""
        host = host.lower().rstrip(".")
        if not values:
            return False, "HSTS 헤더가 없습니다."
        if scheme != "https":
            return False, "평문으로 받은 HSTS는 버립니다. 중간에서 누가 넣었을 수도 있기 때문입니다."
        if is_ip(host):
            return False, "이름이 아니라 IP 주소라 버립니다."
        order = read(values[0])
        if not order.fine:
            return False, order.why + " 브라우저는 이 줄을 통째로 버립니다."
        if not order.seconds:
            self.kept.pop(host, None)
            return False, "`max-age=0`은 기억을 지우라는 뜻입니다."
        self.kept[host] = now + order.seconds, order.deep
        return True, ""

    def covers(self, host, now=0):
        """이 이름을 https로 바꿔 여는 까닭이 된 이름. 없으면 빈 글."""
        parts = host.lower().rstrip(".").split(".")
        for i in range(len(parts)):
            name = ".".join(parts[i:])
            until, deep = self.kept.get(name, (0, False))
            if until > now and (not i or deep):
                return name
        return ""
