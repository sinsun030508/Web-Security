"""응답을 누가 저장하고 얼마나 다시 쓰는지 정하는 규칙(RFC 9111).

브라우저는 진짜 크로미움에, 중간 캐시는 진짜 nginx(proxy_cache, 기본 설정)에 같은 응답을 두 번 받게 해 견주어 맞추었다.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

NEVER, ASKS, FRESH = "저장 안 함", "저장하지만 쓸 때마다 물음", "묻지 않고 다시 씀"
FOREVER = 10 * 365 * 86400
GUESSED = {200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501}  # 기간을 적지 않아도 짐작해 저장할 수 있는 응답


@dataclass
class Reply:
    """요청과 그 응답."""
    method: str = "GET"
    asked: list = field(default_factory=list)  # 요청 헤더
    status: int = 200
    headers: list = field(default_factory=list)
    url: str = ""

    def get(self, name):
        found = [v.strip() for n, v in self.headers if n.lower() == name]
        return ", ".join(found) if found else None

    def first(self, name):
        return next((v.strip() for n, v in self.headers if n.lower() == name), None)

    def sent(self, name):
        return next((v.strip() for n, v in self.asked if n.lower() == name), "")


@dataclass
class Kept:
    state: str
    seconds: int = 0  # 앞으로 묻지 않고 쓰는 동안
    why: str = ""


def orders(value):
    """Cache-Control을 {이름: 값}으로. 같은 이름은 첫 번째만 본다."""
    out = {}
    for m in re.finditer(r"([^\s,=]{1,60})(?:[ \t]{0,5}=[ \t]{0,5}(?:\"([^\"]{0,300})\"|([^,]{0,300})))?", (value or "")[:4000]):
        out.setdefault(m[1].lower(), (m[2] if m[2] is not None else m[3] or "").strip())
    return out


def seconds(text):
    return min(int(text), FOREVER) if text is not None and re.fullmatch(r"\d{1,18}", text) else None


def moment(text):
    try:
        when = parsedate_to_datetime(text or "")
    except (ValueError, TypeError, IndexError, OverflowError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def age_of(reply, now):
    """서버를 떠난 지 얼마나 되었는지."""
    date, given = moment(reply.first("date")), seconds(reply.first("age")) or 0
    return max(given, int((now - date).total_seconds()) if date else 0, 0)


def lifetime(reply, shared, now):
    """(다시 쓸 수 있는 초, 근거). 정할 수 없으면 (None, "")"""
    said = orders(reply.get("cache-control"))
    if shared and (n := seconds(said.get("s-maxage"))) is not None:
        return n, f"`s-maxage={n}`"
    # 크로미움은 따옴표를 두르거나 `=` 둘레를 띄운 것을 읽지 않고, 여럿이면 처음으로 읽히는 것을 쓴다
    plain = [w.strip()[8:] for w in (reply.get("cache-control") or "").lower().split(",") if w.strip().startswith("max-age=")]
    n = seconds(said.get("max-age")) if shared else next((n for w in plain if (n := seconds(w)) is not None), None)
    if n is not None:
        return n, f"`max-age={n}`"
    date = moment(reply.first("date")) or now
    if reply.first("expires") is not None and (shared or reply.first("expires") == "0" or moment(reply.first("expires"))):
        end = moment(reply.first("expires"))
        return max(int((end - date).total_seconds()), 0) if end else 0, "`Expires`" if end else "읽을 수 없는 `Expires`는 이미 지난 것으로 봅니다"
    return None, ""


def browser(reply, now=None):
    """한 사람만 쓰는 저장소."""
    now, said = now or datetime.now(timezone.utc), orders(reply.get("cache-control"))
    if reply.method.upper() not in ("GET", "HEAD"):
        return Kept(NEVER, 0, f"`{reply.method}`의 답은 저장하지 않습니다.")
    if "no-store" in said:
        return Kept(NEVER, 0, "`no-store`가 있습니다.")
    if "no-cache" in said:
        return Kept(ASKS, 0, "`no-cache`는 저장하지 말라는 뜻이 아니라, 쓰기 전에 서버에 물으라는 뜻입니다. 답은 디스크에 남습니다.")
    if re.search(r"(?:^|,)\s*no-cache\b", reply.get("pragma") or "", re.I):
        return Kept(ASKS, 0, "`Pragma: no-cache`는 쓰기 전에 물으라는 옛 방식입니다. 답은 디스크에 남습니다.")
    if "*" in [w.strip() for w in (reply.get("vary") or "").split(",")]:
        return Kept(ASKS, 0, "`Vary: *`라서 언제나 다시 묻습니다.")
    life, why = lifetime(reply, False, now)
    if life is None:
        if reply.status in (300, 301, 308, 410):
            return Kept(FRESH, FOREVER, f"{reply.status}은 기간을 적지 않으면 지울 때까지 기억합니다.")
        old, date = moment(reply.first("last-modified")), moment(reply.first("date")) or now
        if "must-revalidate" not in said and reply.status in (200, 203, 206) and old and old <= date:
            life, why = int((date - old).total_seconds() / 10), "기간을 적지 않아 `Last-Modified`에서 지난 시간의 10%로 짐작합니다"
        else:
            return Kept(ASKS, 0, "얼마나 쓸지 적지 않아, 저장은 하고 쓸 때마다 묻습니다.")
    left = life - age_of(reply, now)
    if reply.status == 206:
        return Kept(ASKS, 0, "206은 파일의 한 조각이라, 같은 조각을 부를 때만 다시 씁니다.")
    return Kept(FRESH, left, f"{why}입니다." if why.startswith("`") else f"{why}.") if left > 0 else Kept(ASKS, 0, (f"{why}인데 " if why.startswith("`") else f"{why}. ") + "이미 지났습니다.")


def shared(reply, now=None):
    """여러 사람이 함께 쓰는 저장소가 표준대로 할 때."""
    now, said = now or datetime.now(timezone.utc), orders(reply.get("cache-control"))
    if reply.method.upper() not in ("GET", "HEAD"):
        return Kept(NEVER, 0, f"`{reply.method}`의 답은 저장하지 않습니다.")
    for name in ("no-store", "private"):
        if name in said and not said[name]:
            return Kept(NEVER, 0, f"`{name}`이 있습니다." if name == "no-store" else "`private`이 있어 한 사람의 브라우저만 저장합니다.")
    if reply.sent("authorization") and not {"public", "s-maxage", "must-revalidate"} & said.keys():
        return Kept(NEVER, 0, "`Authorization`을 붙인 요청의 답은 `public`이나 `s-maxage`가 있어야 저장합니다.")
    if "no-cache" in said and not said["no-cache"]:
        return Kept(ASKS, 0, "`no-cache`라 쓰기 전에 앱에 묻습니다.")
    if "*" in [w.strip() for w in (reply.get("vary") or "").split(",")]:
        return Kept(ASKS, 0, "`Vary: *`라서 다시 쓰지 못합니다.")
    life, why = lifetime(reply, True, now)
    if life is None:
        if reply.status in GUESSED or "public" in said:
            return Kept(FRESH if reply.status in GUESSED and reply.first("last-modified") and "must-revalidate" not in said else ASKS, 0, "얼마나 쓸지 적지 않았습니다. 저장해도 되고, 기간은 캐시마다 알아서 정합니다.")
        return Kept(NEVER, 0, f"{reply.status} 응답은 기간을 적어야 저장합니다.")
    left = life - age_of(reply, now)
    return Kept(FRESH, left, f"{why}입니다." if why.startswith("`") else f"{why}.") if left > 0 else Kept(ASKS, 0, f"{why}인데 이미 지났습니다." if why.startswith("`") else f"{why}.")


def nginx(reply, now=None):
    """nginx의 proxy_cache를 켜고 다른 것은 정하지 않았을 때(proxy_cache_valid도 없을 때)."""
    now = now or datetime.now(timezone.utc)
    if reply.method.upper() not in ("GET", "HEAD"):
        return Kept(NEVER, 0, f"`{reply.method}`의 답은 저장하지 않습니다.")
    if reply.first("set-cookie") is not None:
        return Kept(NEVER, 0, "`Set-Cookie`가 든 답은 저장하지 않습니다.")
    if "*" in (reply.get("vary") or ""):
        return Kept(NEVER, 0, "`Vary: *`가 있습니다.")
    own = seconds(reply.first("x-accel-expires"))
    if own is not None:
        return Kept(FRESH, own, f"`X-Accel-Expires: {own}`을 가장 먼저 봅니다.") if own else Kept(NEVER, 0, "`X-Accel-Expires: 0`이 있습니다.")
    last = None
    for given in [v.lower() for n, v in reply.headers if n.lower() == "cache-control"]:  # 줄마다 따로 본다
        for name in ("no-cache", "no-store", "private"):
            if name in given:
                return Kept(NEVER, 0, f"`{name}`를 보고 저장하지 않습니다.")
        name = next((x for x in ("s-maxage=", "max-age=") if x in given), "")
        if name:
            m = re.match(r"(\d{1,18})", given.partition(name)[2])
            n = min(int(m[1]), FOREVER) if m else 0
            if not n:
                return Kept(NEVER, 0, f"`{name.rstrip('=')}`가 0이거나 숫자가 아닙니다.")
            last = Kept(FRESH, n, f"`{name}{n}`입니다.")
    if last:
        return last
    if reply.first("expires") is not None:
        end = moment(reply.first("expires"))
        left = int((end - now).total_seconds()) if end else 0
        return Kept(FRESH, left, "`Expires`입니다.") if left > 0 else Kept(NEVER, 0, "`Expires`가 지났습니다.")
    return Kept(NEVER, 0, "얼마나 쓸지 적지 않았습니다. `proxy_cache_valid`를 정해 두었다면 그 기간 동안 저장합니다.")
