"""브라우저가 쿠키를 받아 두고 보내는 규칙(RFC 6265bis와 크로미움).

진짜 크로미움에 같은 쿠키를 주고 같은 요청을 보내게 해, 결과를 견주어 맞추었다.
"""

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

YES, NO, MAYBE = "실림", "안 실림", "브라우저마다 다름"
MAX_PAIR, MAX_ATTR, MAX_DAYS = 4096, 1024, 400
# 여러 사람이 하위 도메인을 나누어 쓰는 이름. 전체 목록(publicsuffix.org)은 만 개가 넘어, 자주 보는 것만 둔다.
SHARED = re.compile(r"(?:[a-z0-9-]{1,63}|(?:ac|co|com|edu|go|gov|hs|kg|ms|mil|ne|net|or|org|pe|re|sc|es)\.(?:kr|uk|jp|au|br|cn|tw|nz|za|in|sg|hk|tr|mx)"
                    r"|github\.io|gitlab\.io|vercel\.app|netlify\.app|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|herokuapp\.com|onrender\.com|fly\.dev|azurewebsites\.net|cloudfront\.net|blogspot\.com|ngrok\.io|ngrok-free\.app|glitch\.me|surge\.sh|appspot\.com|run\.app|railway\.app|streamlit\.app|repl\.co|replit\.app)")


@dataclass
class Cookie:
    name: str
    value: str
    host: str = ""
    host_only: bool = True
    path: str = "/"
    secure: bool = False
    httponly: bool = False
    same: str = ""  # strict, lax, none. 적지 않았거나 모르는 값이면 빈 글
    days: float | None = None  # None이면 창을 닫을 때까지
    partitioned: bool = False
    dropped: str = ""  # 브라우저가 버리는 까닭
    order: int = 0


@dataclass
class Scene:
    key: str
    label: str
    url: str
    how: str  # direct(주소창), same(같은 사이트 안에서), cross-get, cross-post, cross-part


def is_ip(host):
    return bool(re.fullmatch(r"[\d.]+|\[?[0-9a-f:.]*:[0-9a-f:.]*\]?", host))


def local(host):
    return host == "localhost" or host.endswith(".localhost") or bool(re.fullmatch(r"127\.\d+\.\d+\.\d+|\[?::1\]?", host))


def site_of(host):
    """같은 사이트로 치는 이름: www.shop.co.kr → shop.co.kr"""
    if is_ip(host):
        return host
    parts = host.split(".")
    for n in range(len(parts)):
        if SHARED.fullmatch(".".join(parts[n:])):
            return ".".join(parts[max(0, n - 1):])
    return host


def split_url(url):
    try:
        found = urlsplit(url)
        host = (found.hostname or "").rstrip(".").lower()
    except ValueError:
        return "", "", "/"
    return found.scheme.lower(), host, found.path or "/"


def lasting(attrs):
    """며칠 사는지. 지우라는 뜻이면 0"""
    if re.fullmatch(r"-?\d{1,18}", attrs.get("max-age", "")):
        return min(max(int(attrs["max-age"]), 0) / 86400, MAX_DAYS)
    if "expires" in attrs:
        try:
            when = parsedate_to_datetime(attrs["expires"].replace("-", " "))
        except (ValueError, TypeError, IndexError):
            return None
        when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
        return min(max((when - datetime.now(timezone.utc)).total_seconds() / 86400, 0), MAX_DAYS)
    return None


def receive(line, url, order=0):
    """`Set-Cookie:` 뒤의 글 하나를, 이 주소에서 받은 브라우저가 어떻게 적어 두는지."""
    scheme, host, path = split_url(url)
    first, *rest = line.split(";")
    name, equal, value = first.partition("=")
    name, value = (name.strip(" \t"), value.strip(" \t")) if equal else ("", first.strip(" \t"))
    attrs = {}
    for piece in rest:
        key, _, text = piece.partition("=")
        key, text = key.strip(" \t").lower(), text.strip(" \t")
        if len(text) <= MAX_ATTR:
            attrs[key] = text
    cookie = Cookie(name, value, host, order=order)
    cookie.secure, cookie.httponly, cookie.partitioned = "secure" in attrs, "httponly" in attrs, "partitioned" in attrs
    same = attrs.get("samesite", "").lower()
    cookie.same = same if same in ("strict", "lax", "none") else ""
    cookie.days = lasting(attrs)
    given = attrs.get("path", "")
    cookie.path = given if given.startswith("/") else path[:path.rfind("/")] or "/"
    domain = attrs.get("domain", "").lower().removeprefix(".")
    low = name.lower()

    def drop(why):
        cookie.dropped = cookie.dropped or why

    if not name and not value:
        drop("이름과 값이 모두 비어 있습니다.")
    if re.search(r"[\x00-\x08\x0a-\x1f\x7f]", line):
        drop("쓸 수 없는 제어 글자가 들어 있습니다.")
    if len(name.encode()) + len(value.encode()) > MAX_PAIR:
        drop(f"이름과 값을 더해 {MAX_PAIR:,}바이트를 넘습니다.")
    if domain:
        if domain == host:
            cookie.host_only = is_ip(host) or bool(SHARED.fullmatch(host))
        elif is_ip(host) or not host.endswith("." + domain):
            drop(f"`Domain={domain}`은 이 주소가 속한 이름이 아닙니다. 자기 이름과 그 위의 이름만 적을 수 있습니다.")
        elif SHARED.fullmatch(domain):
            drop(f"`{domain}`은 여러 사람이 나누어 쓰는 이름이라, 그 전체에 쿠키를 줄 수 없습니다.")
        else:
            cookie.host, cookie.host_only = domain, False
    safe = scheme == "https" or local(host)
    if cookie.secure and not safe:
        drop("`http` 페이지는 `Secure` 쿠키를 만들 수 없습니다.")
    if cookie.same == "none" and not cookie.secure:
        drop("`SameSite=None`은 `Secure`가 함께 있어야 합니다.")
    if cookie.partitioned and not cookie.secure:
        drop("`Partitioned`는 `Secure`가 함께 있어야 합니다.")
    if low.startswith(("__secure-", "__host-", "__http-")) and not cookie.secure:
        drop(f"`{name[:name.index('-') + 1]}`로 시작하면 `Secure`가 있어야 합니다.")
    if low.startswith("__host-") and ("domain" in attrs and attrs["domain"] or given != "/"):
        drop("`__Host-`로 시작하면 `Path=/`를 적고 `Domain`은 적지 않아야 합니다.")
    if low.startswith(("__http-", "__host-http-")) and not cookie.httponly:
        drop("이름에 `Http-`가 붙은 접두사는 `HttpOnly`가 있어야 합니다.")
    if not name and value.lower().startswith(("__secure-", "__host-", "__http-")):
        drop("이름 없이 접두사만 흉내 낸 쿠키입니다.")
    return cookie


def keep(cookies):
    """이름, 도메인, 경로가 같으면 나중 것이 앞의 것을 바꾼다. 남은 것만 돌려준다."""
    held = {}
    for c in cookies:
        if c.dropped:
            continue
        mark = c.name, c.host, c.host_only, c.path
        if c.days == 0:
            held.pop(mark, None)
            continue
        if mark in held:
            c.order = held[mark].order
        held[mark] = c
    return list(held.values())


def under(path, given):
    return path == given or path.startswith(given) and (given.endswith("/") or path[len(given)] == "/")


def carried(cookie, scene):
    """(실리는지, 까닭)"""
    scheme, host, path = split_url(scene.url)
    if cookie.host_only and host != cookie.host:
        return NO, f"`Domain`이 없어 {cookie.host}에만 보냅니다."
    if not cookie.host_only and host != cookie.host and not host.endswith("." + cookie.host):
        return NO, f"{cookie.host}의 아래가 아닙니다."
    if not under(path, cookie.path):
        return NO, f"`Path={cookie.path}` 밖입니다."
    if cookie.secure and scheme != "https" and not local(host):
        return NO, "`Secure`라서 암호화하지 않은 곳에는 보내지 않습니다."
    if scene.how in ("direct", "same"):
        return YES, ""
    if cookie.same == "strict":
        return NO, "`SameSite=Strict`는 다른 사이트에서 시작한 요청에 보내지 않습니다."
    if scene.how == "cross-get":
        return YES, "링크를 눌러 들어오는 것은 `Lax`도 보냅니다."
    if cookie.partitioned and scene.how == "cross-part":
        return NO, "`Partitioned`라서 남의 사이트 안에서는 따로 둔 쿠키를 씁니다. 여기서 받은 쿠키는 보내지 않습니다."
    if cookie.same == "none":
        return (YES, "") if scene.how == "cross-post" else (MAYBE, "`SameSite=None`이라 크롬은 보냅니다. 사파리와 파이어폭스, 크롬의 시크릿 창은 막거나 사이트마다 따로 둡니다.")
    if cookie.same == "lax":
        return NO, "`SameSite=Lax`는 다른 사이트가 보낸 폼이나 그림에 보내지 않습니다."
    if scene.how == "cross-post":
        return MAYBE, "`SameSite`를 적지 않았습니다. 크롬은 받은 지 2분이 안 된 쿠키를 보내고, 파이어폭스와 사파리는 언제나 보냅니다."
    return MAYBE, "`SameSite`를 적지 않았습니다. 크롬은 보내지 않고, 파이어폭스와 사파리는 `None`과 같게 봅니다(다만 남의 사이트 안에서는 쿠키를 따로 둘 때가 많습니다)."


def scenes_for(url):
    scheme, host, path = split_url(url)
    port = ""
    try:
        port = f":{urlsplit(url).port}" if urlsplit(url).port else ""
    except ValueError:
        pass
    home, site = f"{scheme}://{host}{port}", site_of(host)
    out = [Scene("again", "같은 주소를 다시 열기", home + path, "direct"), Scene("top", "같은 사이트의 첫 화면", home + "/", "direct")]
    if not is_ip(host) and not local(host):
        if scheme == "https":
            out.append(Scene("plain", "`http`로 열기", f"http://{host}{path}", "direct"))
        out.append(Scene("under", "이 주소의 하위 도메인", f"{scheme}://a.{host}{path}", "direct"))
        if site != host:
            out.append(Scene("root", "위의 도메인", f"{scheme}://{site}{path}", "direct"))
        out.append(Scene("beside", "옆의 하위 도메인", f"{scheme}://{'blog' if not host.startswith('blog.') else 'www'}.{site}{path}", "direct"))
    return out + [Scene("link", "남의 사이트에서 링크를 누름", home + path, "cross-get"), Scene("form", "남의 사이트가 폼(POST)을 보냄", home + path, "cross-post"), Scene("part", "남의 사이트가 그림이나 창으로 부름", home + path, "cross-part")]


def in_order(cookies):
    """요청에 적히는 차례: 경로가 긴 것부터, 같으면 먼저 받은 것부터."""
    return sorted(cookies, key=lambda c: (-len(c.path), c.order))
