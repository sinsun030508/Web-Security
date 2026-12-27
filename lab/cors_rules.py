"""다른 출처에 보낸 요청의 답을 브라우저가 스크립트에 읽게 해 주는 규칙(Fetch 표준의 CORS).

진짜 크로미움에 같은 요청과 같은 응답 헤더를 주고, 읽혔는지와 미리 물었는지를 견주어 맞추었다.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

PLAIN_TYPES = {"application/x-www-form-urlencoded", "multipart/form-data", "text/plain"}
NORMAL = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"}
# 스크립트가 정할 수 없거나 브라우저가 알아서 붙이는 헤더. 미리 물을지를 정할 때 세지 않는다.
OWN = re.compile(r"(?:accept-(?:charset|encoding)|access-control-request-[\w-]+|connection|content-length|cookie2?|date|dnt|expect|host|keep-alive|origin|priority|referer|te|trailer|transfer-encoding|upgrade|via|user-agent|(?:sec|proxy)-[\w-]+)", re.I)
UNSAFE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f\"():<>?@\[\\\]{}]")


@dataclass
class Ask:
    """스크립트가 보내려는 요청."""
    origin: str
    url: str
    method: str = "GET"
    headers: list = field(default_factory=list)
    cookies: bool = False


@dataclass
class Answer:
    status: int
    headers: list

    def get(self, name):
        """같은 이름이 여럿이면 쉼표로 이은 것. 없으면 None"""
        found = [v.strip(" \t") for n, v in self.headers if n.lower() == name]
        return ", ".join(found) if found else None


def origin_of(url):
    """https://a.example:443/x → https://a.example"""
    try:
        found = urlsplit(url.strip())
        port, host = found.port, (found.hostname or "").lower()
    except ValueError:
        return ""
    scheme = found.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return ""
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}" + (f":{port}" if port and port != {"http": 80, "https": 443}[scheme] else "")


def simple_header(name, value):
    """미리 묻지 않고 보낼 수 있는 헤더인지."""
    name, size = name.lower(), len(value.encode())
    if size > 128:
        return False
    if name == "accept":
        return not UNSAFE.search(value)
    if name in ("accept-language", "content-language"):
        return not re.search(r"[^0-9A-Za-z *,\-.;=]", value)
    if name == "content-type":
        return not UNSAFE.search(value) and value.partition(";")[0].strip().lower() in PLAIN_TYPES
    if name == "range":
        m = re.fullmatch(r"bytes=(\d{1,18})-(\d{0,18})", value)
        return bool(m) and (not m[2] or int(m[1]) <= int(m[2]))
    return False


def asking(ask):
    """미리 물어야 하는 까닭들. 비어 있으면 묻지 않고 바로 보낸다."""
    method = ask.method.upper() if ask.method.upper() in NORMAL else ask.method
    why = [] if method in ("GET", "HEAD", "POST") else [f"`{method}`는 폼으로는 보낼 수 없는 메서드입니다."]
    mine = [(n, v) for n, v in ask.headers if not OWN.fullmatch(n)]
    odd = [n for n, v in mine if not simple_header(n, v)]
    if not odd and sum(len(v.encode()) for _n, v in mine) > 1024:
        odd = [n for n, _v in mine]
    for name in odd:
        why.append("`Content-Type`이 폼에서 쓰는 세 가지가 아닙니다." if name.lower() == "content-type" else f"`{name}` 헤더는 폼으로는 붙일 수 없습니다.")
    return why, method, sorted({n.lower() for n in odd})


def readable(ask, answer):
    """이 답을 스크립트에 넘겨 주는지: (된다, 까닭)"""
    allowed = answer.get("access-control-allow-origin")
    if allowed is None:
        return False, "`Access-Control-Allow-Origin`이 없습니다."
    if allowed == "*" and not ask.cookies:
        return True, "누구나 읽어도 된다고 적었습니다(`*`)."
    if allowed == "*":
        return False, "쿠키를 함께 보낸 요청에는 `*`를 쓸 수 없습니다."
    if allowed != ask.origin:
        return False, "`Access-Control-Allow-Origin`에는 출처를 하나만 적을 수 있습니다." if "," in allowed or " " in allowed else f"허락한 출처가 `{ask.origin}`와 글자까지 같지 않습니다."
    if ask.cookies and answer.get("access-control-allow-credentials") != "true":
        return False, "쿠키를 함께 보냈는데 `Access-Control-Allow-Credentials: true`가 없습니다. 소문자로 `true`여야 합니다."
    return True, "이 출처를 허락했습니다." + (" 쿠키를 함께 보낸 답도 읽습니다." if ask.cookies else "")


def words(value):
    return [w.strip(" \t") for w in (value or "").split(",") if w.strip(" \t")]


def granted(ask, answer):
    """미리 물은 것의 답이 통과하는지: (된다, 까닭)"""
    _why, method, names = asking(ask)
    fine, why = readable(ask, answer)
    if not fine:
        return False, why
    if not 200 <= answer.status <= 299:
        return False, f"미리 물은 것에는 2로 시작하는 응답을 주어야 하는데 {answer.status}입니다." + (" 로그인 확인이 OPTIONS까지 막고 있을 때 흔합니다." if answer.status in (401, 403) else "")
    methods, headers = words(answer.get("access-control-allow-methods")), {w.lower() for w in words(answer.get("access-control-allow-headers"))}
    if method not in ("GET", "HEAD", "POST") and method not in methods and not ("*" in methods and not ask.cookies):
        return False, f"`Access-Control-Allow-Methods`에 `{method}`가 없습니다." + (" 쿠키를 함께 보낼 때 `*`는 글자 그대로의 이름으로만 봅니다." if "*" in methods else "")
    for name in names:
        if name not in headers and not ("*" in headers and not ask.cookies):
            return False, f"`Access-Control-Allow-Headers`에 `{name}`이 없습니다." + (" 쿠키를 함께 보낼 때 `*`는 글자 그대로의 이름으로만 봅니다." if "*" in headers else "")
    if "authorization" in names and "authorization" not in headers:
        return True, "크롬에서는 통과합니다. 하지만 표준의 `*`는 `Authorization`을 포함하지 않아 다른 브라우저에서는 막힐 수 있습니다. 이름을 적어 주는 것이 맞습니다."
    return True, "메서드와 헤더를 모두 허락했습니다."
