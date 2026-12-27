"""같은 경로를 앞의 서버와 뒤의 프로그램이 저마다 어떻게 읽는지.

앞은 nginx와 Apache, 뒤는 Flask, Express, Go의 net/http다. 기대값은 모두 진짜 프로그램에서 본 것이다.
"""

import posixpath
import re
from urllib.parse import quote, unquote_to_bytes

HEX = re.compile(r"%([0-9A-Fa-f]{2})")
BANNED = re.compile(r"%(?:2f|00)", re.I)
KEPT = "/!$&'()*+,;=:@~-._"  # Go와 Apache가 다시 적을 때 그대로 두는 글자


def decoded(path):
    return unquote_to_bytes(path).decode("utf-8", "replace")


def folded(path, merge=True):
    """`/./`, `/../`, 거듭된 `/`를 정리한다. 맨 위보다 올라가면 None"""
    out, last = [], path.endswith(("/", "/.", "/.."))
    for piece in path.split("/")[1:]:
        if piece == "..":
            if not out:
                return None
            out.pop()
        elif piece != "." and (piece or not merge):
            out.append(piece)
    return "/" + "/".join(out) + ("/" if out and last and (merge or out[-1]) else "")


def nginx_sees(path):
    """nginx가 location과 견주는 경로. 요청을 받지 않으면(400) None"""
    if re.search(r"%(?![0-9A-Fa-f]{2})", path) or "%00" in path:
        return None
    return folded(decoded(path))


def nginx_sends(raw, seen, where, target):
    """proxy_pass가 뒤로 보내는 경로. target은 proxy_pass의 주소에 적은 경로('' 이면 받은 그대로)"""
    if not target:
        return raw
    if "%" not in raw:
        return target + seen[len(where):]
    return quote(target + seen[len(where):], safe=KEPT + "[]")


def apache_sees(path):
    """Apache가 Location과 견주는 경로. 받지 않으면 상태 코드"""
    if re.search(r"%(?![0-9A-Fa-f]{2})", path):
        return 400
    done = folded(decoded(re.sub(r"%(2f|00)", r"%25\1", path, flags=re.I)))  # 이 둘은 풀지 않고 두었다가 남아 있으면 물리친다
    if done is None:
        return 400
    return 404 if BANNED.search(done) else done


def apache_sends(seen):
    return quote(seen, safe=KEPT)


def under(where, path):
    """Apache의 `<Location "/a">`는 `/a`와 `/a/...`에 듣고 `/ab`에는 듣지 않는다."""
    return path == where or path.startswith(where.rstrip("/") + "/")


OPEN, MOVED, NONE = "열림", "돌려보냄", "없음"


def flask(route, path):
    """Flask에 `@app.route(route)`만 있을 때"""
    got = "/" + decoded(path).lstrip("/")  # 맨 앞의 /는 몇 개든 하나로 본다
    if got == route:
        return OPEN, ""
    flat = re.sub(r"/{2,}", "/", got)
    if flat == route:
        return MOVED, flat
    if route.endswith("/") and flat + "/" == route:
        return MOVED, route
    return NONE, ""


def express(route, path):
    """Express의 `app.get(route)`: 대소문자와 끝의 `/`를 가리지 않고, `%`는 풀지 않은 채로 견준다."""
    a, b = path.lower(), route.rstrip("/").lower()
    return (OPEN, "") if a == b or a == b + "/" else (NONE, "")


def go(route, path):
    """Go의 `http.HandleFunc(route)`: 정리한 주소가 다르면 그쪽으로 돌려보낸다."""
    if re.search(r"%(?![0-9A-Fa-f]{2})", path):
        return NONE, ""
    if not re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=:@\[\]%/-]*", path):  # 주소에 쓸 수 없는 글자가 있으면 모두 풀었다가 다시 적는다
        path = quote(decoded(path), safe=KEPT)
    clean = posixpath.normpath("/" + path.lstrip("/")) + ("/" if path.endswith("/") else "")
    clean = "/" if clean == "//" else clean
    if clean != path:
        return MOVED, clean
    pieces = [decoded(p) for p in path.split("/")]
    if pieces == route.split("/"):
        return OPEN, ""
    return (MOVED, route) if [*pieces, ""] == route.split("/") else (NONE, "")


APPS = {"flask": ("Flask", flask), "express": ("Express", express), "go": ("Go net/http", go)}


def ways(path):
    """막은 경로를 다르게 적는 방법들 → [(적은 것, 무엇을 바꿨는지)]"""
    head, _, last = path.rstrip("/").rpartition("/")
    at = next((i for i, c in enumerate(path) if c.isascii() and c.isalpha()), 0)  # 막는 규칙은 경로의 앞쪽을 보므로 첫 글자를 바꾼다
    flip = path[:at] + path[at:at + 1].swapcase() + path[at + 1:]
    code = path[:at] + f"%{ord(path[at]):02x}" + path[at + 1:] if at else path
    twice = code.replace("%", "%25")
    found = [(path, "그대로"), (path + "/", "끝에 `/`"), (flip, "대소문자"), (code, "글자 하나를 `%`로"), (twice, "`%`를 두 번"), ("/" + path, "앞에 `/` 하나 더"), (head + "//" + last, "가운데 `/` 하나 더"), (head + "/./" + last, "`/./`"), (head + "/%2e/" + last, "`/%2e/`"),
             (head + "/x/../" + last, "`/x/../`"), (head + "/x/%2e%2e/" + last, "`/x/%2e%2e/`"), (head + "/x%2f..%2f" + last, "`%2f..%2f`"), (head + "/%2f" + last, "`/%2f`"), (path + ";a=1", "`;` 뒤에 값"), (path + "/.", "끝에 `/.`"), (path + "%20", "끝에 빈칸"), (path + "%2f", "끝에 `%2f`"), (path + "/..;/" + last, "`..;`")]
    return list(dict(reversed(found)).items())[::-1]
