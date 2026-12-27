"""Cookie 머리글 한 줄을 일곱 프로그램이 읽는 규칙. 바이트를 받아 [(이름, 값)]을 읽은 순서로 돌려준다.

값은 글자이거나, PHP의 배열과 cookie-parser의 객체다. 같은 이름이 둘일 때 프로그램이 고르는 것은 `pick`이 정한다.
"""

import json
import re

from lab.param_rules import number, put, tidy

BLANK = " \t"
NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
SLASH = re.compile(r"\\(?:([0-3][0-7][0-7])|(.))")
SLASH_BYTES = re.compile(rb"\\([0-3][0-7]{2}|.)")
FLASK = re.compile(r"[ \t]*([^ \t=\";]+)(?:[ \t]*=[ \t]*(\"(?:[^\\\"]|\\.)*\"|[^ \t\";]*))?[ \t]*(?:;|\Z)")
C_SPACE = " \t\n\r\v\f"


def utf8(text):
    """바이트를 한 글자씩 옮긴 글을 UTF-8로 다시 읽는다."""
    return text.encode("latin-1").decode("utf-8", "replace")


def flask(raw):
    """werkzeug의 parse_cookie. 머리글의 바이트를 한 글자씩 읽고, 따옴표 안의 `\\073` 같은 적기를 푼다."""
    text, out, at = raw.decode("latin-1"), [], 0
    while text:
        m = FLASK.match(text, at)
        if not m:
            at = text.find(";", at) + 1
            if not at:
                break
            continue
        value, at = m[2] or "", m.end()
        if value[:1] == value[-1:] == '"':
            value = SLASH_BYTES.sub(lambda s: s[1] if len(s[1]) == 1 else bytes([int(s[1], 8)]), value[1:-1].encode()).decode("utf-8", "replace")
        out.append((m[1], value))
        if at >= len(text):
            break
    return out


def django(raw):
    """앞뒤의 빈칸을 유니코드의 빈칸까지 떼고, 이름이 없는 조각도 빈 이름으로 넣는다."""
    out = []
    for part in raw.decode("utf-8", "replace").split(";"):
        name, sign, value = part.partition("=")
        if not sign:
            name, value = "", part
        name, value = name.strip(), value.strip()
        if name or value:
            if len(value) > 1 and value[0] == value[-1] == '"':
                value = SLASH.sub(lambda m: chr(int(m[1], 8)) if m[1] else m[2], value[1:-1])
            out.append((name, value))
    return out


def percent(text):
    """자바스크립트의 decodeURIComponent. 풀 수 없으면 그대로 둔다."""
    if "%" not in text:
        return text
    if re.search(r"%(?![0-9A-Fa-f]{2})", text):
        return text
    try:
        return re.sub(r"(?:%[0-9A-Fa-f]{2})+", lambda m: bytes.fromhex(m[0].replace("%", "")).decode("utf-8"), text)
    except UnicodeDecodeError:
        return text


def express(raw):
    """cookie-parser. 머리글의 바이트를 한 글자씩 읽고, `j:`로 시작하는 값은 JSON으로 푼다."""
    text, out = raw.decode("latin-1"), []
    for part in text.split(";") if len(text) > 1 else ():
        name, sign, value = part.partition("=")
        if not sign or name.strip(BLANK) == "__proto__":
            continue
        value = value.strip(BLANK)
        if value[:1] == value[-1:] == '"':
            value = value[1:-1]
        value = percent(value)
        if value.startswith("j:"):
            try:
                found = json.loads(value[2:], parse_constant=refuse)
                value = found if found or isinstance(found, (dict, list)) else value
            except (ValueError, RecursionError):
                pass
        out.append((name.strip(BLANK), value))
    return out


def refuse(name):
    raise ValueError(name)


def php(raw):
    """$_COOKIE. 이름의 점과 빈칸을 밑줄로 바꾸고 `[ ]`로 배열을 만든다. 값의 퍼센트를 풀고 +는 그대로 둔다."""
    box, seen = {}, []
    for part in raw.decode("latin-1").split(";"):
        name, sign, value = part.partition("=")
        bare = name.lstrip(C_SPACE)
        if not bare:
            continue
        value = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m[1], 16)), value) if sign else ""
        head, bracket, rest = bare.partition("[")
        if not head:
            continue
        keys = []
        if bracket:
            left = "[" + rest
            while left.startswith("[") and (end := left.find("]", 1)) > 0:
                key = left[1:end]
                keys.append("" if key and key[0] in C_SPACE and len(key) == 1 else key)
                left = left[end + 1:]
            if not keys:
                head += "_" + re.sub(r"[ .\[]", "_", rest)
        head = re.sub(r"[ .]", "_", head)
        if any(head.startswith(mark) and not bare.startswith(mark) for mark in ("__Host-", "__Secure-")):
            continue
        if len(keys) >= 64:
            box.pop(number(head), None)
            continue
        if not keys and number(head) in box:
            continue  # 먼저 온 것이 이긴다
        put(box, head, keys, value)
        seen.append(head)
    return [(utf8(str(name)), arrays(tidy(value))) for name, value in box.items()]


def arrays(value):
    if isinstance(value, str):
        return utf8(value)
    return [arrays(v) for v in value] if isinstance(value, list) else {utf8(k): arrays(v) for k, v in value.items()}


def go(raw):
    """net/http. 이름이나 값에 허용하지 않는 글자가 있으면 그 쿠키만 버린다. 퍼센트는 풀지 않는다."""
    out, parts = [], raw.decode("latin-1").split(";")
    if len(parts) > 3000:
        return []
    for part in parts:
        name, _sign, value = part.strip(BLANK).partition("=")
        name = name.strip(BLANK)
        if not NAME.fullmatch(name):
            continue
        if len(value) > 1 and value[0] == value[-1] == '"':
            value = value[1:-1]
        if all(" " <= c < "\x7f" and c not in '";\\' for c in value):
            out.append((name, value))
    return out


def tomcat(raw):
    """자바의 Rfc6265CookieProcessor. 따옴표를 값의 일부로 남기고, 쉼표나 빈칸이 든 값은 버린다."""
    text, at, out = raw.decode("latin-1"), 0, []
    more = True
    while more:
        at = skip(text, at)
        m = NAME.match(text, at)
        name = m[0] if m else ""
        at = skip(text, m.end() if m else at)
        value = None
        if text[at:at + 1] == "=":
            at = skip(text, at + 1)
            value, at = octets(text, at)
            if value is None:
                at = after(text, at)
                continue
            at = skip(text, at)
        if at >= len(text):
            more = False
        elif text[at] == ";":
            at += 1
        else:
            at = after(text, at)
            continue
        if name:
            out.append((name, utf8(value or "")))
    return out


def skip(text, at):
    while text[at:at + 1] in (" ", "\t"):
        at += 1
    return at


def after(text, at):
    stop = text.find(";", at)
    return stop + 1 if stop >= 0 else len(text)


def octets(text, at):
    start, quoted = at, False
    while at < len(text):
        c = text[at]
        if c in "; \t":
            break
        if c == '"' and at == start:
            quoted = True
        elif c == '"' and quoted:
            return text[start:at + 1], at + 1
        elif c in '",\\\x7f' or c < "!":
            return None, at + 1
        at += 1
    return text[start:at], at


def rack(raw):
    """루비의 Rack(Rails, Sinatra). 값의 퍼센트를 풀고 +를 빈칸으로 바꾼다. 이름 뒤의 빈칸은 떼지 않는다."""
    parts, out = re.split(r"; *", raw.decode("latin-1")), []
    for part in parts:
        if not part:
            continue
        name, sign, value = part.partition("=")
        if sign and not re.search(r"%(?![0-9A-Fa-f]{2})", value):
            value = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m[1], 16)), value.replace("+", " "))
        out.append((utf8(name), utf8(value)))
    return out


PROGRAMS = {  # 이름: (화면 이름, 판, 읽는 함수, 같은 이름이면 고르는 것, 읽는 코드)
    "flask": ("Flask", "3.1", flask, "앞", "request.cookies.get(이름)"),
    "django": ("Django", "6.1", django, "뒤", "request.COOKIES[이름]"),
    "express": ("Express cookie-parser", "1.4", express, "앞", "req.cookies[이름]"),
    "php": ("PHP", "8.3", php, "앞", "$_COOKIE[이름]"),
    "go": ("Go net/http", "1.27", go, "앞", "r.Cookie(이름)"),
    "tomcat": ("Tomcat", "11", tomcat, "모두", "request.getCookies()"),
    "rack": ("루비 Rack", "3.2", rack, "앞", "request.cookies[이름]"),
}


def read(program, raw):
    """머리글의 앞뒤 빈칸은 서버가 먼저 뗀다."""
    return PROGRAMS[program][2](raw.strip(b" \t"))


def pick(program, rows):
    """{이름: 프로그램이 고르는 값}. 자바는 배열을 주므로 흔히 쓰는 '처음 맞는 것'으로 본다."""
    return dict(rows) if PROGRAMS[program][3] == "뒤" else dict(reversed(rows))
