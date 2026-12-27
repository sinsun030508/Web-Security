"""다른 사이트로 새는 정보 찾기: 훔친 로그인 쿠키, 비밀번호, 주소에 담긴 비밀 값, 이메일.

같은 회사의 다른 주소(www.a.com과 api.a.com)는 한 사이트로 본다.
"""

import base64
import binascii
import ipaddress
import re
import urllib.parse

from lab.pcap_base import PASSWORD_FIELD, SESSION_COOKIE, TOKEN_FIELD, clean

EMAIL = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}", re.A)
WIDE = re.compile(r"(?:co|com|or|go|ne|ac|re|pe|net|org|gov|edu)\.[a-z]{2}\Z")  # co.kr처럼 두 칸이 한 묶음인 끝
MAX_SECRETS = 200


def site(host: str) -> str:
    """www.shop.co.kr:443 → shop.co.kr"""
    try:
        name = (urllib.parse.urlsplit("//" + host).hostname or "").rstrip(".")
    except ValueError:
        return ""
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        labels = name.split(".")
        return ".".join(labels[-3 if WIDE.search(name) else -2:])


def page_of(m):
    """이 요청을 보낸 페이지의 주소. 모르면 None."""
    fields = dict(m.headers)
    for name in ("referer", "origin"):
        try:
            parts = urllib.parse.urlsplit(fields.get(name, ""))
            if parts.hostname:
                return parts
        except ValueError:
            pass
    return None


def cookies(m):
    for part in dict(m.headers).get("cookie", "").split(";"):
        name, _, value = part.strip().partition("=")
        if len(value) >= 12 and SESSION_COOKIE.search(name):
            yield name, value


def readable(value):
    """그대로의 값과, Base64로 감싼 것이면 푼 값."""
    text = value[:5000]
    yield text
    if len(text) >= 16 and re.fullmatch(r"[\w+/ -]+={0,2}", text, re.A):
        packed = text.rstrip("=").translate(str.maketrans("-_ ", "+/+"))
        try:
            yield base64.b64decode(packed + "=" * (-len(packed) % 4)).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            pass


def find_leaks(messages, out):
    owners, named = {}, {}  # 로그인 쿠키 값 → 그 쿠키를 받는 사이트, 쿠키의 이름
    for m in messages:
        for cookie, value in cookies(m):
            named.setdefault(value, cookie)
            if len(owners) < MAX_SECRETS or value in owners:
                owners.setdefault(value, set()).add(site(m.host))
    known = re.compile("|".join(map(re.escape, owners)) or r"(?!)")
    passwords = {v for m in messages for k, v in m.params if PASSWORD_FIELD.search(k) and len(v) >= 6}
    typed = {}  # 비밀번호 → 처음 보낸 사이트
    for m in messages:
        here, page = site(m.host), page_of(m)
        home = site(page.netloc.rpartition("@")[2]) if page else ""
        away = bool(home) and home != here
        common = {"where": f"{home or m.client} → {m.host}{clean(m.path)}", "filter": f"frame.number == {m.no}"}
        for name, value in m.params:
            texts = list(readable(value))
            stolen = [hit for text in texts for hit in known.findall(text)]
            if stolen or any(text in passwords for text in texts):
                m.hidden.add(name)  # 다른 이름의 칸에 담겨도 보고서에는 가린다
            if any(here not in owners[secret] for secret in stolen):
                out.add(("leak-cookie", m.host, m.path, name), m.no, f"{clean(name)} 값에 로그인 쿠키가 들어 있음(값은 가림)",
                        severity="높음", title="로그인 쿠키가 다른 사이트로 전송됨", deep="xss",
                        why="XSS로 쿠키를 훔칠 때 나타나는 모습입니다. 이 쿠키를 받은 사람은 로그인된 사용자로 행세할 수 있습니다.",
                        fix="그 쿠키를 바로 무효로 만들고 스크립트가 들어간 곳을 찾아 고칩니다. 쿠키에는 HttpOnly를 붙입니다.",
                        bad='resp.set_cookie("session", value)',
                        good='resp.set_cookie("session", value, httponly=True, secure=True, samesite="Lax")', **common)
            elif any(f"{named[secret]}={secret}" in text for secret in stolen for text in texts):
                # 값만 보내는 것은 CSRF 토큰일 수 있다. '이름=값'은 document.cookie를 통째로 읽은 모양이다.
                out.add(("post-cookie", m.host, m.path, name), m.no, f"{m.client}이 보낸 {clean(name)} 값에 로그인 쿠키가 이름까지 들어 있음(값은 가림)",
                        severity="높음", title="로그인 쿠키가 같은 사이트의 입력값으로 올라감", deep="xss",
                        why="끼어든 스크립트가 `document.cookie`를 읽어 후기나 쪽지 같은 칸에 적는 모습입니다. 바깥으로 나가지 않아 방화벽에는 걸리지 않고, 공격자는 그 칸을 읽기만 하면 됩니다.",
                        fix="그 쿠키를 바로 무효로 만들고, 올라간 글을 지우고, 스크립트가 들어간 곳을 찾아 고칩니다. 쿠키에는 HttpOnly를 붙입니다.",
                        bad='resp.set_cookie("session", value)',
                        good='resp.set_cookie("session", value, httponly=True, secure=True, samesite="Lax")', **common)
            elif away and any(typed.get(text) == home for text in texts):
                out.add(("leak-password", m.host, m.path, name), m.no, f"{clean(name)} 값이 {clean(home)}에 넣은 비밀번호와 같음(값은 가림)",
                        severity="높음", title="비밀번호가 다른 사이트로 전송됨", deep="xss",
                        why="로그인 페이지에 끼어든 스크립트가 입력한 비밀번호를 빼내는 모습입니다. 방문 기록을 모으는 도구가 실수로 보내기도 합니다.",
                        fix="페이지가 불러오는 스크립트를 확인하고, CSP의 `connect-src`와 `form-action`으로 보낼 곳을 제한합니다. 비밀번호도 바꿉니다.",
                        bad="Content-Security-Policy: (없음)",
                        good="Content-Security-Policy: default-src 'self'; form-action 'self'", **common)
            elif away and any(EMAIL.fullmatch(text.strip()) for text in texts):
                m.hidden.add(name)
                out.add(("leak-email", m.host, m.path, name), m.no, f"{clean(name)} 값이 이메일 주소(값은 가림)",
                        severity="낮음", title="이메일 주소가 다른 사이트로 전송됨",
                        why="광고나 통계 도구에 이메일이 넘어가면 사람을 알아볼 수 있습니다. 로그인이나 결제처럼 의도한 것일 수도 있습니다.",
                        fix="꼭 필요한 곳인지 확인하고, 아니면 보내지 않습니다. 보낸다면 개인정보 처리방침에 적습니다.", **common)
            if PASSWORD_FIELD.search(name) and len(value) >= 6 and len(typed) < MAX_SECRETS:
                typed.setdefault(value, here)
        if away:
            _referer(m, page, home, out, common)


def _referer(m, page, home, out, common):
    try:
        query = urllib.parse.parse_qsl(page.query, max_num_fields=200)
    except ValueError:
        return
    names = [k for k, v in query if len(v) >= 6 and (PASSWORD_FIELD.search(k) or TOKEN_FIELD.search(k))]
    if names:
        out.add(("leak-referer", home, page.path, m.host), m.no,
                f"Referer: {clean(home)}{clean(page.path)}?{clean(names[0])}=(가림)",
                severity="중간", title="주소에 담긴 비밀 값이 Referer로 새어 나감",
                why="페이지 주소에 든 토큰이나 비밀번호가, 그 페이지가 부른 다른 사이트에 Referer 헤더로 전달됐습니다.",
                fix="비밀 값을 주소에 넣지 말고, `Referrer-Policy: no-referrer`나 `strict-origin-when-cross-origin`을 붙입니다.",
                bad="Referrer-Policy: unsafe-url", good="Referrer-Policy: strict-origin-when-cross-origin", **common)
