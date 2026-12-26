"""요청 살펴보기: HTTP 요청이나 curl 명령을 붙여 넣으면 부분마다 뜻을 설명하고 위험한 값을 알려 준다.

요청을 보내지 않고 글자로만 읽는다. 넣은 값은 저장하지 않으며, 비밀번호와 쿠키 값은 가리고 보여 준다.
"""

import base64
import json
import re
import shlex
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field

from flask import render_template, request

from lab import pcap_leak, pcap_web
from lab.deep import TOPICS
from lab.pcap_auto import Bodies, Message, body_params, find_attacks, find_plaintext, hide
from lab.pcap_base import PASSWORD_FIELD, SEVERITY_ORDER, TOKEN_FIELD, Findings, clean

MAX_INPUT, MAX_SHOWN = 100_000, 20_000
METHODS = {
    "GET": "읽어 오는 요청입니다. 값이 주소에 붙어 방문 기록과 서버 기록에 남습니다.", "POST": "값을 본문에 담아 보내는 요청입니다. 글쓰기나 로그인처럼 무언가를 바꿀 때 씁니다.",
    "PUT": "있는 것을 통째로 바꾸는 요청입니다.", "PATCH": "일부만 바꾸는 요청입니다.", "DELETE": "지우는 요청입니다. 서버가 권한을 꼭 확인해야 합니다.",
    "HEAD": "본문 없이 응답 헤더만 받는 요청입니다.", "OPTIONS": "무엇을 할 수 있는지 묻는 요청입니다. 다른 사이트로 보내기 전에 브라우저가 먼저 보내기도 합니다.",
    "TRACE": "받은 요청을 그대로 돌려 달라는 요청입니다. 쓸 일이 없으니 서버에서 끕니다.",
}
HEADERS = {
    "host": "어느 사이트에 보내는지입니다. 서버 하나가 여러 사이트를 맡을 때 이 값으로 고릅니다. 바꿀 수 있는 값이라 주소를 만들 때 믿으면 안 됩니다.",
    "user-agent": "어떤 브라우저나 프로그램인지입니다. 마음대로 바꿀 수 있어 확인 수단이 되지 못합니다.",
    "accept": "받고 싶은 응답의 형식입니다.", "accept-language": "받고 싶은 언어입니다.", "accept-encoding": "풀 수 있는 압축 방식입니다.",
    "content-type": "본문의 형식입니다. 서버는 이것을 보고 본문을 읽습니다.", "content-length": "본문의 바이트 수입니다. 실제와 다르면 서버가 요청의 끝을 잘못 읽습니다.",
    "transfer-encoding": "본문을 조각으로 나눠 보내는 방식입니다. Content-Length와 함께 있으면 요청 밀수에 쓰일 수 있습니다.",
    "cookie": "브라우저가 저장해 둔 값입니다. 로그인 쿠키를 가진 사람은 그 사용자로 행세할 수 있습니다.",
    "authorization": "로그인 정보나 토큰입니다. 비밀번호와 똑같이 다뤄야 합니다.",
    "origin": "요청을 만든 페이지의 사이트입니다. 브라우저가 붙이며 페이지의 스크립트가 바꿀 수 없어, CSRF를 막는 데 씁니다.",
    "referer": "바로 앞에 보던 페이지의 주소입니다. 주소에 비밀 값이 있으면 다른 사이트로 새어 나갑니다.",
    "x-requested-with": "스크립트로 보냈다는 표시입니다.", "x-forwarded-for": "프록시가 적어 주는 원래 접속 주소입니다. 누구나 지어낼 수 있어, 내 프록시가 적은 것만 믿습니다.",
    "x-real-ip": "프록시가 적어 주는 원래 접속 주소입니다. 누구나 지어낼 수 있습니다.", "x-forwarded-host": "프록시가 적어 주는 원래 Host입니다. 주소를 만들 때 믿으면 재설정 메일의 링크가 바뀔 수 있습니다.",
    "connection": "응답 뒤에도 연결을 이어 둘지입니다.", "cache-control": "저장해 둔 응답을 써도 되는지입니다.", "pragma": "저장해 둔 응답을 쓰지 말라는 옛 방식입니다.",
    "upgrade-insecure-requests": "HTTPS 페이지를 더 좋아한다는 표시입니다.", "if-none-match": "바뀌지 않았으면 다시 보내지 말라는 뜻입니다.", "if-modified-since": "이 시각 뒤에 바뀌었을 때만 보내 달라는 뜻입니다.",
    "range": "파일의 일부만 달라는 뜻입니다.", "upgrade": "웹소켓처럼 다른 방식으로 바꾸자는 뜻입니다.", "x-csrf-token": "내 사이트의 페이지가 보낸 요청인지 확인하는 값입니다.", "x-xsrf-token": "내 사이트의 페이지가 보낸 요청인지 확인하는 값입니다.",
    "sec-fetch-site": "같은 사이트에서 보냈는지(same-origin) 다른 사이트에서 보냈는지(cross-site)입니다. 스크립트가 바꿀 수 없습니다.",
    "sec-fetch-mode": "페이지 이동인지 스크립트의 요청인지입니다.", "sec-fetch-dest": "받은 것을 어디에 쓰는지입니다.", "sec-fetch-user": "사용자가 직접 눌러서 생긴 이동이라는 표시입니다.",
    "x-api-key": "프로그램이 쓰는 열쇠입니다. 비밀번호와 똑같이 다뤄야 합니다.",
}
START = re.compile(r"([A-Za-z]{3,20})[ \t]+(\S.*?)(?:[ \t]+HTTP/(\d(?:\.\d)?))?[ \t]*")
WORD = re.compile(r"""\$'((?:[^'\\]|\\.)*)'|'([^']*)'|"((?:[^"\\]|\\.)*)"|\\(.)|([^\s'"\\]+)|(\s+)""", re.S)
WITH_VALUE = {"-X": "method", "--request": "method", "-H": "header", "--header": "header", "-d": "data", "--data": "data", "--data-raw": "data", "--data-binary": "data",
              "--data-ascii": "data", "--data-urlencode": "encode", "--json": "json", "-F": "form", "--form": "form", "--form-string": "form", "-b": "cookie", "--cookie": "cookie",
              "-u": "user", "--user": "user", "-A": "agent", "--user-agent": "agent", "-e": "referer", "--referer": "referer", "--url": "url"}
SKIP_VALUE = {"-o", "--output", "-x", "--proxy", "-m", "--max-time", "--connect-timeout", "-c", "--cookie-jar", "-w", "--write-out", "-T", "--upload-file", "--resolve", "--cacert",
              "-E", "--cert", "--key", "--retry", "-r", "--range", "--ciphers", "-D", "--dump-header", "--limit-rate", "--max-redirs", "-K", "--config"}
ANTI_CSRF = re.compile(r"csrf|xsrf|authenticity|__requestverification", re.I)
CHANGES = re.compile(r"/(?:\w+[-_])?(?:delete|remove|transfer|withdraw|pay|purchase|update|approve|change[-_]?\w*)(?:[/.?]|$)", re.I)
NUMBER_NAME = re.compile(r"(?:^|[._-])(?:id|no|num|seq|idx|uid)$|(?<=[a-z])(?:Id|No|Seq|Idx)$|^(?:id|no|num|seq|idx|uid)$|_(?:id|no)$")
ADDRESS_NAME = re.compile(r"url|uri|next|redirect|return|dest|callback|continue|link|image_?src|webhook", re.I)
SAMPLES = {
    "login": ("로그인 우회", "POST /login HTTP/1.1\nHost: shop.example\nOrigin: http://shop.example\nContent-Type: application/x-www-form-urlencoded\nCookie: session=8f1c2a9b7d\nUser-Agent: Mozilla/5.0\n\n"
              "username=admin' --&password=whatever1&next=https://shop.example/home"),
    "curl": ("curl 명령", "curl 'https://shop.example/account/transfer?orderId=1024' \\\n  -H 'Cookie: session=8f1c2a9b7d; role=user' \\\n  -H 'X-Forwarded-For: 127.0.0.1' \\\n"
             "  --data-raw 'to=bob&amount=50000' -k"),
    "json": ("JSON API", 'POST /api/login HTTP/1.1\nHost: api.example\nContent-Type: application/json\nAuthorization: Bearer eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWxpY2UifQ.\n\n'
             '{"id": "admin", "password": {"$ne": ""}, "avatar": "http://169.254.169.254/latest/meta-data/"}'),
}


@dataclass
class Asked:
    message: Message
    scheme: str = ""
    version: str = ""
    kind: str = ""  # 본문 형식
    notes: list[str] = field(default_factory=list)
    parts: list[tuple[str, str, str]] = field(default_factory=list)  # (이름, 값, 설명)
    findings: list = field(default_factory=list)
    forms: list[tuple[str, str]] = field(default_factory=list)  # 같은 요청의 다른 모양


# ---- 읽기 ----

def split_shell(text) -> list[str]:
    """셸처럼 낱말로 나눈다. 크롬이 복사해 주는 $'...'와 Windows의 ^ 표시도 읽는다."""
    if '^"' in text:
        text = re.sub(r"\^\r?\n", " ", text)
        text = re.sub(r"\^(.)", r"\1", text)
    text = re.sub(r"\\\r?\n", " ", text)
    words, now = [], None
    pos = 0
    while m := WORD.match(text, pos):
        pos = m.end()
        if m[6] is not None:
            if now is not None:
                words.append(now)
            now = None
            continue
        if m[1] is not None:
            piece = re.sub(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(.))", lambda e: chr(int(e[1] or e[2], 16)) if e[1] or e[2] else {"n": "\n", "r": "\r", "t": "\t"}.get(e[3], e[3]), m[1], flags=re.S)
        elif m[3] is not None:
            piece = re.sub(r"\\([\"\\$`])", r"\1", m[3])
        else:
            piece = next(p for p in (m[2], m[4], m[5]) if p is not None)
        now = (now or "") + piece
    if pos < len(text):
        raise ValueError("따옴표가 닫히지 않았습니다. 명령이 잘리지 않았는지 확인해 주세요.")
    return words + [now] if now is not None else words


def read_curl(text) -> Asked:
    words = split_shell(text)[1:]
    got = {"header": [], "data": [], "form": []}
    flags, at = set(), 0
    while at < len(words):
        word, value = words[at], None
        at += 1
        if word in ("|", ">", "&&", ";", "2>&1"):
            break
        if not word.startswith("-") or word == "-":
            got.setdefault("url", word)
            continue
        if word.startswith("--"):
            name, equal, inline = word.partition("=")
            value = inline if equal else None
        else:  # -sXPOST처럼 붙여 쓴 짧은 옵션
            while len(word) > 2 and word[:2] not in WITH_VALUE and word[:2] not in SKIP_VALUE:
                flags.add(word[:2])
                word = "-" + word[2:]
            name, value = word[:2], word[2:] or None
        if name not in WITH_VALUE and name not in SKIP_VALUE:
            flags.add(name)
            continue
        if value is None:
            value = words[at] if at < len(words) else ""
            at += 1
        kind = WITH_VALUE.get(name)
        if kind == "encode":
            key, equal, rest = value.partition("=")
            got["data"].append((key + equal if key else "") + urllib.parse.quote_plus(rest) if equal else urllib.parse.quote_plus(value))
        elif kind == "json":
            got["data"].append(value)
            got["header"] += ["Content-Type: application/json", "Accept: application/json"]
        elif kind in ("header", "data", "form"):
            got[kind].append(value)
        elif kind:
            got[kind] = value
    if not got.get("url"):
        raise ValueError("curl 명령에서 주소를 찾지 못했습니다.")
    headers = [(n.strip().lower(), v.strip()) for n, colon, v in (h.partition(":") for h in got["header"]) if colon]
    for key, name in (("cookie", "cookie"), ("agent", "user-agent"), ("referer", "referer")):
        if got.get(key):
            headers.append((name, got[key]))
    if got.get("user"):
        headers.append(("authorization", "Basic " + base64.b64encode(got["user"].encode()).decode()))
    body, url = "&".join(got["data"]), got["url"]
    if body and flags & {"-G", "--get"}:
        url, body = url + ("&" if "?" in url else "?") + body, ""
    names = dict(headers)
    if got["form"]:
        body = "".join(f'--form\r\nContent-Disposition: form-data; name="{n}"' + ('; filename="file"' if v.startswith("@") else "") + f"\r\n\r\n{v}\r\n" for n, _e, v in (f.partition("=") for f in got["form"])) + "--form--"
        headers = [h for h in headers if h[0] != "content-type"] + [("content-type", "multipart/form-data; boundary=form")]
    elif body and "content-type" not in names:
        headers.append(("content-type", "application/x-www-form-urlencoded"))
    method = got.get("method") or ("HEAD" if flags & {"-I", "--head"} else "POST" if body else "GET")
    asked = build(method, url if "://" in url else "http://" + url, headers, body)
    if flags & {"-k", "--insecure"}:
        asked.notes.append("`-k`는 HTTPS 인증서를 확인하지 않는다는 뜻입니다. 가짜 서버에 쿠키와 비밀번호를 보내도 알 수 없습니다.")
    return asked


def read_raw(text) -> Asked:
    text = text.replace("\r\n", "\n").lstrip("\n")
    head, _, body = text.partition("\n\n")
    first, *rows = head.split("\n")
    m = START.fullmatch(first.strip())
    if not m or not re.match(r"/|https?://|\*$|[\w.-]+:\d+$", m[2], re.I):
        raise ValueError("첫 줄이 `GET /주소 HTTP/1.1` 모양이어야 합니다. curl 명령이면 `curl`로 시작해야 합니다.")
    headers, bad = [], 0
    for row in rows[:300]:
        name, colon, value = row.partition(":")
        if colon and re.fullmatch(r"[\w!#$%&'*+.^`|~-]{1,100}", name.strip()):
            headers.append((name.strip().lower(), value.strip()))
        elif row.strip():
            bad += 1
    if "multipart/" in dict(headers).get("content-type", ""):
        body = body.replace("\n", "\r\n")
    asked = build(m[1].upper(), m[2], headers, body)
    asked.version = m[3] or ""
    if bad:
        asked.notes.append(f"`이름: 값` 모양이 아닌 줄 {bad}개는 건너뛰었습니다.")
    return asked


def build(method, url, headers, body) -> Asked:
    try:
        parts = urllib.parse.urlsplit(url)
        name = parts.hostname or ""
        _ = parts.port
        origin = next((v for n, v in headers if n in ("origin", "referer") and "://" in v), "")
        scheme = (parts.scheme if "://" in url else urllib.parse.urlsplit(origin).scheme).lower()
    except ValueError:
        raise ValueError("주소를 읽지 못했습니다.") from None
    if parts.username or parts.password:
        headers = [*headers, ("authorization", "Basic " + base64.b64encode(f"{parts.username or ''}:{parts.password or ''}".encode()).decode())]
    host = dict(headers).get("host") or parts.netloc.rpartition("@")[2] or name
    if "host" not in dict(headers) and host:
        headers = [("host", host), *headers]
    kind = dict(headers).get("content-type", "")
    if not kind and body.lstrip()[:1] in ("{", "["):
        kind = "application/json"
    data = body.encode("utf-8", "replace")
    try:
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True, max_num_fields=1000)
    except ValueError:
        query = []
    message = Message(1, 0.0, "보낸 쪽", clean(host) or "서버", clean(method, 20), clean(host), urllib.parse.unquote(parts.path) or "/",
                      query + body_params(kind, data), headers, query, body=data, encrypted=scheme != "http")
    return Asked(message, scheme, kind=kind)


# ---- 살펴보기 ----

ALIAS = re.compile(r"\b[A-Za-z_]\w{0,60}\s{0,5}:\s{0,5}([A-Za-z_]\w{0,60})\s{0,5}\((?=\s{0,5}\w{1,60}\s{0,5}:)")  # GraphQL의 별명: `a1: login(`

def add(out, severity, title, evidence, why, fix, deep, bad="", good=""):
    out.add((title, evidence), 1, evidence, severity=severity, title=title, where="", why=why, fix=fix, filter="", deep=deep, bad=bad, good=good)


def find_shape(m, out, kind):
    """공격 문자열이 없어도 이 요청의 모양에서 확인해 볼 것."""
    names, shown = dict(m.headers), masker(m)
    simple = not kind or re.match(r"application/x-www-form-urlencoded|multipart/form-data|text/plain", kind, re.I)
    if "cookie" in names and not any(ANTI_CSRF.search(k) for k, _v in [*m.params, *m.headers]):
        if m.method == "POST" and simple:
            add(out, "중간", "다른 사이트에서도 보낼 수 있는 요청(CSRF)", f"{m.method} {clean(m.path)}", "로그인 쿠키만으로 확인하고, 내 페이지가 보냈다는 표시가 없습니다. 쿠키에 `SameSite`가 있거나 서버가 Origin을 확인하면 막히니 함께 보세요.",
                "폼마다 추측할 수 없는 토큰을 넣고 서버에서 확인합니다.", "csrf", '@app.post("/transfer")\ndef transfer():\n    send(request.form["to"])',
                'if not hmac.compare_digest(request.form.get("csrf_token", ""), session["csrf_token"]):\n    abort(400)')
        elif m.method == "GET" and CHANGES.search(m.path[:500]):
            add(out, "중간", "주소만 열어도 바뀌는 요청일 수 있음", f"GET {clean(m.path)}", "무언가를 바꾸는 기능이 GET이면, 그림 태그 하나로 다른 사람에게 실행시킬 수 있습니다.",
                "바꾸는 기능은 POST로만 받고 CSRF 토큰을 확인합니다.", "csrf", '@app.get("/delete")', '@app.post("/delete")')
    for name, value in m.params:
        if NUMBER_NAME.search(name) and re.fullmatch(r"\d{1,18}", value):
            add(out, "낮음", "번호를 바꿔 볼 수 있는 값", f"{clean(name)} = {value}", "번호를 바꿨을 때 남의 자료가 나오면 권한 확인이 빠진 것입니다. 이 요청만으로는 알 수 없습니다.",
                "자료를 찾을 때 로그인한 사용자의 것인지 함께 확인합니다.", "access", 'db.execute("SELECT * FROM orders WHERE id = ?", (order_id,))',
                'db.execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, user_id))')
        elif ADDRESS_NAME.search(name) and re.match(r"(?:https?:)?//", value.strip(), re.I):
            add(out, "낮음", "주소를 입력으로 받는 값", f"{clean(name)} = {clean(shown(name, value))}", "그 주소로 사용자를 보내면 오픈 리다이렉트, 서버가 직접 열면 SSRF가 될 수 있습니다.",
                "사이트 안의 경로나 허용한 주소만 받습니다.", "redirect", 'redirect(request.args["next"])', 'redirect(target if is_internal_path(target) else "/")')
        elif pcap_web.PRICE_NAME.fullmatch(name):
            add(out, "낮음", "금액을 입력으로 받는 값", f"{clean(name)} = {clean(value)}", "상품 가격을 이 값으로 정한다면 사용자가 1원으로 바꿀 수 있습니다. 보낼 금액처럼 사용자가 정하는 값이면 음수와 한도를 확인합니다.",
                "가격은 상품 번호로 서버의 DB에서 찾습니다.", "price", 'total = int(request.form["price"]) * count', 'total = PRICES[request.form["item"]] * count')
    if m.body and re.search(rb"\b(?:query|mutation)\b", m.body[:2000]):
        calls = Counter(ALIAS.findall(m.body[:500_000].decode("utf-8", "replace")))
        for name, count in calls.most_common(1):
            if count >= 3:
                add(out, "중간", "한 요청에서 같은 기능을 여러 번 부름", f"{clean(name)} {count}번", "GraphQL에서 별명을 붙이면 요청 하나로 같은 기능을 수백 번 부를 수 있습니다. 로그인이나 번호 확인이라면 횟수 제한을 지나치는 데 쓰입니다.",
                    "틀린 횟수를 요청이 아니라 계정마다 세고, 한 요청에 담을 수 있는 별명의 수에 한도를 둡니다.", "brute", "app.use(rateLimit({ limit: 30 }))  // 요청의 수만 센다", "if ((await failures.add(phone)) > 5) throw new Error('잠시 뒤에 다시 하세요')")
    for name in ("x-forwarded-for", "x-real-ip", "x-forwarded-host"):
        if name in names:
            add(out, "낮음", "지어낼 수 있는 프록시 헤더", f"{name}: {clean(names[name])}", "보내는 사람이 마음대로 적을 수 있습니다. 서버가 이 값으로 관리자 주소인지, 몇 번 시도했는지 확인하면 속일 수 있습니다.",
                "내 프록시가 적은 값만 쓰고, 밖에서 온 값은 프록시에서 덮어씁니다.", "xff", 'ip = request.headers["X-Forwarded-For"]', "app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)\nip = request.remote_addr")


def masker(m):
    def shown(name, value):
        if name in m.hidden or PASSWORD_FIELD.search(name) or TOKEN_FIELD.search(name) or ANTI_CSRF.search(name):
            return "****" if value else ""
        return hide(value[:MAX_SHOWN])
    return shown


def show_header(name, value, shown):
    if name == "cookie":
        return re.sub(r"=([^;]*)", "=****", value[:MAX_SHOWN])
    if name in ("authorization", "proxy-authorization"):
        kind, space, _rest = value.partition(" ")
        return f"{clean(kind, 20)} ****" if space else "****"
    if name in ("referer", "origin") and "?" in value:
        base, _, query = value.partition("?")
        return base + "?" + show_query(query, shown)
    return shown(name, value)


def show_query(query, shown):
    """비밀 값만 별표로 바꾸고 나머지는 보낸 그대로 둔다."""
    rows = []
    for part in query[:MAX_SHOWN].split("&"):
        name, equal, value = part.partition("=")
        plain = urllib.parse.unquote_plus(value)
        safe = shown(urllib.parse.unquote_plus(name), plain)
        rows.append(name + equal + (value if safe == plain else safe if safe == "****" else urllib.parse.quote_plus(safe, safe="*")))
    return "&".join(rows)


def show_json(name, value, shown):
    if isinstance(value, dict):
        # 비밀번호 자리에 객체를 넣는 공격은 모양을 보여 준다.
        return {clean(k, 200): show_json(k if not k.startswith("$") else name, v, shown) for k, v in list(value.items())[:200]}
    if isinstance(value, list):
        return [show_json(name, v, shown) for v in value[:200]]
    return shown(name, value) if isinstance(value, str) else "****" if value is not None and shown(name, "1") == "****" else value


def show_body(asked, shown):
    text, kind = asked.message.body.decode("utf-8", "replace"), asked.kind.lower()
    if "x-www-form-urlencoded" in kind:
        return show_query(text.strip("\n"), shown)
    if "json" in kind:
        try:
            return json.dumps(show_json("", json.loads(text), shown), ensure_ascii=False)[:MAX_SHOWN]
        except (ValueError, RecursionError):
            pass
    if "multipart/" in kind:
        return ""
    return hide(text[:MAX_SHOWN])


def tidy(text):
    return "".join(c if c.isprintable() or c == "\n" else "·" for c in text)[:MAX_SHOWN]


def write_forms(asked, headers, target, body):
    """같은 요청을 다른 모양으로 적는다. 비밀 값은 별표라서 직접 채워야 한다."""
    m = asked.message
    url = f"{asked.scheme or 'https'}://{m.host}{target}"
    fields = [(clean(k), masker(m)(k, v)) for k, v in m.params[len(m.query):]] if "multipart/" in asked.kind.lower() else []
    sent = [(n, v) for n, v in headers if n not in ("host", "content-length", "connection") and not (fields and n == "content-type")]
    curl = [f"curl {shlex.quote(url)}"] + ([f"-X {m.method}"] if m.method != ("POST" if body or fields else "GET") else [])
    curl += [f"-H {shlex.quote(f'{n}: {v}')}" for n, v in sent] + ([f"--data-raw {shlex.quote(body)}"] if body else []) + [f"--form-string {shlex.quote(f'{k}={v}')}" for k, v in fields]
    python = ["import requests", "", f"response = requests.request(", f"    {m.method!r}, {url!r},"]
    python += ["    headers={", *[f"        {n!r}: {v!r}," for n, v in sent], "    },"] if sent else []
    python += [f"    data={body!r}.encode(),"] if body else [f"    files={{{', '.join(f'{k!r}: (None, {v!r})' for k, v in fields)}}},"] if fields else []
    python += ["    timeout=5,", ")", "print(response.status_code, response.text[:500])"]
    raw = f"{m.method} {target} HTTP/1.1\n" + "\n".join(f"{n.title()}: {v}" for n, v in headers) + (f"\n\n{body}" if body else "")
    return [("HTTP 요청", tidy(raw)), ("curl", tidy(" \\\n  ".join(curl))), ("파이썬 requests", tidy("\n".join(python)))]


def read_request(text: str) -> Asked:
    text = text[:MAX_INPUT].strip().removeprefix("$ ")
    asked = read_curl(text) if re.match(r"curl(?:\.exe)?\s", text, re.I) else read_raw(text)
    m, out = asked.message, Findings()
    pcap_leak.find_leaks([m], out)
    find_plaintext(m, out)
    find_attacks([m], out, Bodies())
    pcap_web.find_web_attacks([m], [], out, Bodies())
    find_shape(m, out, asked.kind)
    asked.findings = sorted(out.items.values(), key=lambda f: SEVERITY_ORDER.index(f.severity))
    for item in asked.findings:
        item.evidence = [hide(text.replace(" (응답이 캡처에 없음)", "")) for text in item.evidence]
    shown = masker(m)
    asked.parts = [("메서드", m.method, METHODS.get(m.method, "흔히 쓰지 않는 메서드입니다.")),
                   ("주소", f"{asked.scheme + '://' if asked.scheme else ''}{m.host}{clean(m.path, 500)}",
                    {"http": "암호화하지 않는 HTTP입니다. 중간에서 내용을 읽을 수 있습니다.", "https": "HTTPS라서 오가는 내용이 암호화됩니다."}.get(asked.scheme, "HTTP인지 HTTPS인지는 이 글에 적혀 있지 않습니다."))]
    asked.parts += [(f"주소의 값 {clean(k)}", clean(shown(k, v), 500) or "(빈 값)", "주소의 `?` 뒤에 붙은 값입니다. 누구나 바꿔 보낼 수 있습니다.") for k, v in m.query[:100]]
    headers = [(n, show_header(n, v, shown)) for n, v in m.headers[:100]]
    asked.parts += [(f"헤더 {clean(n)}", clean(v, 500) or "(빈 값)", HEADERS.get(n, "")) for n, v in headers]
    asked.parts += [(f"본문의 값 {clean(k)}", clean(shown(k, v), 500) or "(빈 값)", "본문에 담은 값입니다. 화면에 안 보이는 칸도 누구나 바꿔 보낼 수 있습니다.") for k, v in m.params[len(m.query):][:100]]
    if m.body and len(m.params) == len(m.query):
        asked.parts.append(("본문", clean(show_body(asked, shown), 500) or f"{len(m.body)}바이트", "값으로 나눌 수 없는 본문입니다."))
    target = urllib.parse.quote(m.path, safe="/%:@!$&'()*+,;=~-._") + ("?" + show_query(urllib.parse.urlencode(m.query), shown) if m.query else "")
    asked.forms = write_forms(asked, headers, target, show_body(asked, shown))
    return asked


def register(app):
    @app.route("/tools/request", methods=["GET", "POST"])
    def request_tool():
        asked = error = None
        sample = SAMPLES.get(request.form.get("sample", ""))
        text = sample[1] if sample else request.form.get("text", "")
        if request.method == "POST":
            try:
                if not text.strip():
                    raise ValueError("살펴볼 요청을 붙여 넣어 주세요.")
                asked = read_request(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("request_tool.html", asked=asked, error=error, samples=SAMPLES, topics=TOPICS, given=text if sample else "")
