"""패킷 자동 분석의 웹 공격 탐지: 공격 도구, 헤더를 이용한 공격, 응답이 흘린 정보, 느린 연결."""

import base64
import binascii
import html
import ipaddress
import json
import re
import urllib.parse
from collections import defaultdict

from lab.pcap_base import VERDICTS, burst, clean, filter_text, show
from lab.pcap_reader import ACK, SYN

SECRET_FILE = re.compile(
    r"/\.(?:env|git/|svn/|aws/|ssh/|htpasswd|DS_Store)|/(?:phpinfo|wp-config)\.php|/server-status$|/actuator/(?:env|heapdump)"
    r"|/[\w.-]{0,40}(?:backup|dump|database|db|site|www)[\w.-]{0,40}\.(?:zip|sql|tar|gz|7z|rar|bak)$|\.(?:sql|bak|old|swp)$", re.I)
SECRET_BODY = re.compile(rb"\A(?:[A-Z][A-Z0-9_]{2,40}=|ref: refs/|\[core\]|PK\x03\x04|\x1f\x8b)|INSERT INTO|CREATE TABLE|<title>phpinfo\(\)|PRIVATE KEY")
TOOLS = re.compile(r"\b(sqlmap|nikto|nmap|gobuster|dirbuster|feroxbuster|ffuf|wfuzz|hydra|masscan|nuclei|"
                   r"acunetix|wpscan|zgrab|havij|commix|xsstrike)\b", re.I)
JNDI = re.compile(r"\$\{\s*(jndi\s*:|\$\{\s*(lower|upper|env|::-))", re.I)
JNDI_HOST = re.compile(r"(?:ldaps?|rmi|dns)://([^/:}\s]{1,200})", re.I)
JWT = re.compile(r"\b(eyJ[\w-]{5,2000})\.eyJ[\w-]{0,5000}\.")
ENTITY = re.compile(rb"<!ENTITY\s[^>]{0,500}\b(SYSTEM|PUBLIC)\b", re.I)
OPERATOR = re.compile(r"(\[|\.|^)\$(ne|gt|gte|lt|lte|regex|where|in|nin|exists)\b\]?", re.I)
OPERATOR_VALUE = re.compile(r"""["']\$(ne|gt|gte|lt|lte|regex|where|in|nin|exists)["']\s*:""", re.I)
PROTOTYPE = re.compile(r"__proto__|\bconstructor\b.{0,5}\bprototype\b")
LDAP = re.compile(r"\)\([|&!]?\(?\w{1,30}[~<>]?=|\*\)\([|&!(\w]")
ROLE_COOKIE = re.compile(r"(?:^|;\s*)((?:user_?)?role|user_?(?:level|grade)|(?:is_?)?admin)=([\w-]{1,12})(?=;|$)", re.I)
ROLE_NAME = re.compile(r"(?:user_?)?(?:role|is_?admin|is_?staff|is_?superuser)", re.I)
PRICE_NAME = re.compile(r"(?:unit_?|total_?)?(?:price|amount)\Z", re.I)
HEADER_LINE = re.compile(r"[\r\n]+\s*([A-Za-z][\w-]{1,40}):\s*(\S[^\r\n]*)")
TRACE = re.compile(r"Traceback \(most recent call last\)|\bat [\w$.]+\([\w$]+\.java:\d+\)|"
                   r"(?:Fatal error|Warning|Parse error)(?:</b>)?:.{1,300} on line (?:<b>)?\d+|Stack trace:|"
                   r"Werkzeug Debugger")
LISTING = re.compile(r"<title>\s*(Index of /|Directory listing for /)", re.I)
FILE_LEAK = re.compile(r"root:[^:\s]{0,20}:0:0:")
CLOUD_ANSWER = re.compile(r"\b(ami-id|instance-id|local-ipv4|security-credentials|AccessKeyId)\b")
CLOUD = {"169.254.169.254", "metadata.google.internal", "100.100.100.200"}
SLOW_COUNT, SLOW_SECONDS = 20, 10
UPLOAD_BYTES = 5_000_000
ID_COUNT = 10


def _verdict(m):
    return VERDICTS[2] if m.status in (400, 403, 406, 429) else VERDICTS[1]


def _where(m):
    return f"{m.client} → {m.method} {m.host}{clean(m.path)}"


def _host(text):
    try:
        parts = urllib.parse.urlsplit(text.strip())
        return parts.hostname or "", parts.netloc.rpartition("@")[2].lower()
    except ValueError:
        return "", ""


def _price_changes(messages, out):
    """같은 상품을 사는데 요청에 적힌 가격만 다르면, 가격을 고쳐 보낸 것일 수 있다."""
    seen = {}
    for m in messages:
        prices = [(k, v) for k, v in m.params if PRICE_NAME.match(k) and v.strip()]
        rest = tuple(sorted((k, v[:100]) for k, v in m.params if not PRICE_NAME.match(k) and "csrf" not in k.lower()))
        if len(prices) != 1 or not rest:
            continue
        name, price = prices[0]
        key = (m.server, m.method, m.path.partition("?")[0], name, rest)
        first = seen.setdefault(key, price)
        if first != price:
            out.add(("price", m.client, *key[:3]), m.no, f"{clean(name)}: {clean(first[:30])} → {clean(price[:30])}",
                    severity="중간", title="같은 상품의 가격이 요청마다 다름", where=_where(m), actor=m.client,
                    why="가격을 브라우저가 보낸 값으로 정하면, 값을 고쳐 싸게 살 수 있습니다. 할인처럼 정상인 경우도 있으니 확인하세요.",
                    fix="브라우저에서는 상품 번호와 수량만 받고, 가격은 서버의 DB에서 찾습니다.", deep="price",
                    filter=f"frame.number == {m.no}", verdict=_verdict(m),
                    bad='total = int(request.args["price"]) * quantity', good="total = PRICES[item] * quantity")


def find_web_attacks(messages, packets, out, bodies):
    calls = {(p.src, p.dst) for p in packets if p.proto == "TCP" and p.flags & SYN and not p.flags & ACK}
    for m in messages:
        common = {"where": _where(m), "actor": m.client, "filter": f"frame.number == {m.no}"}
        _tool(m, out, common)
        _jndi(m, calls, out, common)
        _smuggling(m, out, common)
        _jwt(m, out, common)
        _internal_url(m, out, common)
        _redirect(m, out, common)
        _header_injection(m, out, common)
        _operators(m, out, common)
        _role_cookie(m, out, common)
        _role_input(m, out, common)
        _secret_file(m, out, common)
        _cors(m, out)
        _leaks(m, bodies, out, common)
    _price_changes(messages, out)


def find_id_sweep(messages, out):
    """주소의 번호만 바꿔 가며 남의 자료를 여는지(IDOR) 본다."""
    groups = defaultdict(list)
    for m in messages:
        for name, value in m.query:
            if re.fullmatch(r"[0-9]{1,18}", value) and not re.search(r"page|offset|limit|size|^p$|^_|time|^t$|^v$", name, re.I):
                groups[m.client, m.server, m.host, m.path, name].append((m, value))
    for (client, server, host, path, name), found in groups.items():
        found.sort(key=lambda item: item[0].no)
        if not burst([(m.ts, v) for m, v in found], ID_COUNT):
            continue
        opened = {v for m, v in found if m.status == 200}
        for m, _value in found:
            out.add(("ids", client, server, path, name), m.no,
                    f"{clean(name)} 값 {len({v for _m, v in found})}가지 가운데 {len(opened)}가지가 200 응답",
                    severity="중간", title="번호를 바꿔 가며 자료 열기 의심", where=f"{client} → {host}{clean(path)}",
                    actor=client, why="짧은 시간에 번호만 바꿔 여러 자료를 열었습니다. 남의 주문이나 글을 훑는 모습일 수 있고, "
                    "목록을 넘겨 본 것일 수도 있습니다.",
                    fix="자료마다 요청한 사람의 것인지 서버에서 확인하고, 추측하기 어려운 번호를 씁니다.",
                    filter=f'http.request.uri contains "{filter_text(name)}="', deep="access", verdict=VERDICTS[1],
                    bad='SELECT * FROM orders WHERE id = ?', good='SELECT * FROM orders WHERE id = ? AND owner = ?')


def _tool(m, out, common):
    agent = dict(m.headers).get("user-agent", "")
    hit = TOOLS.search(agent)
    if hit:
        out.add(("tool", m.client, m.server, hit.group().lower()), m.no, clean(agent),
                severity="중간", title="공격 도구로 보낸 요청", why="자동으로 취약점을 찾는 도구가 자기 이름을 그대로 적어 보냈습니다. "
                "내가 돌린 것이 아니라면 누군가 사이트를 조사하는 중입니다.",
                fix="이 주소의 요청 속도를 제한하고, 도구가 찾은 곳이 있는지 응답을 확인합니다. "
                    "이름은 쉽게 바꿀 수 있어 이름만으로 막는 것은 부족합니다.",
                **{**common, "filter": f'http.user_agent contains "{filter_text(hit.group())}"'})


def _jndi(m, calls, out, common):
    for name, value in [*m.params, ("주소 경로", m.path), *m.headers]:
        if not JNDI.search(value[:5000]):
            continue
        target = JNDI_HOST.search(value)
        called = target and (m.server.rsplit(":", 1)[0], target.group(1)) in calls
        item = out.add(("jndi", m.client, m.server), m.no,
                       f"{clean(name)} = {show(name, value)}" + (" → 서버가 그 주소로 접속함" if called else ""),
                       severity="높음", title="Log4Shell 시도 의심",
                       why="기록에 남긴 글을 Log4j가 명령으로 해석해, 서버가 공격자의 프로그램을 받아 실행하게 하는 공격입니다.",
                       fix="Log4j를 2.17.1 이상으로 올리고, 서버가 밖으로 나가는 접속을 제한합니다.",
                       verdict=VERDICTS[0] if called else _verdict(m), **common)
        if called:
            item.verdict = VERDICTS[0]
        return


def _smuggling(m, out, common):
    lengths = [v for n, v in m.headers if n == "content-length"]
    chunked = any(n == "transfer-encoding" for n, _v in m.headers)
    if not (lengths and chunked) and len(set(lengths)) < 2:
        return
    out.add(("smuggle", m.client, m.server, m.path), m.no,
            "Content-Length와 Transfer-Encoding이 함께 있음" if chunked else "서로 다른 Content-Length가 둘",
            severity="높음", title="HTTP 요청 밀수 의심",
            why="본문 길이를 두 가지로 적으면 앞의 프록시와 뒤의 서버가 요청의 끝을 다르게 읽습니다. "
                "남은 조각이 다른 사용자의 요청 앞에 붙을 수 있습니다.",
            fix="길이가 모호한 요청은 400으로 거부하고, 프록시와 서버 사이에 HTTP/2를 씁니다.",
            verdict=_verdict(m), **common)


def _jwt(m, out, common):
    for name, value in [*m.params, *m.headers]:
        for hit in JWT.finditer(value[:10_000]):
            part = hit.group(1)
            try:
                head = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
            except (ValueError, binascii.Error, RecursionError):
                continue
            if isinstance(head, dict) and str(head.get("alg", "")).lower() == "none":
                out.add(("jwt", m.client, m.server, m.path), m.no, f"{clean(name)}의 토큰 머리말: alg = none",
                        severity="높음", title="서명 없는 JWT 사용",
                        why="서명 방식을 none으로 바꾼 토큰입니다. 서버가 받아 주면 누구나 관리자 토큰을 만들 수 있습니다.",
                        fix="서버가 허용할 서명 방식을 하나로 정해 검증합니다.", deep="jwt", verdict=_verdict(m),
                        bad='jwt.decode(token, options={"verify_signature": False})',
                        good='jwt.decode(token, KEY, algorithms=["HS256"])', **common)


def _internal_url(m, out, common):
    for name, value in m.params:
        if not re.match(r"\s*(https?|gopher|dict|file):", value, re.I):
            continue
        host, place = _host(value)
        local = value.strip().lower().startswith("file:") or host.lower() == "localhost"
        try:
            address = ipaddress.ip_address(host)
            local = local or address.is_private or address.is_loopback or address.is_link_local
        except ValueError:
            pass
        cloud = host.lower() in CLOUD
        if not (local or cloud) or place == m.host.lower():
            continue
        answer = CLOUD_ANSWER.search(m.reply_body[:200_000].decode("utf-8", "replace")) if cloud else None
        opened = answer and answer.group() not in value
        out.add(("ssrf", m.client, m.server, m.path, name), m.no,
                f"{clean(name)} = {show(name, value)}" + (f" → 응답에 {answer.group()}" if opened else ""),
                severity="높음" if cloud else "중간", title="서버에게 내부 주소를 열게 하는 요청(SSRF) 의심",
                why="밖에서는 닿지 않는 주소를 서버가 대신 열게 하려는 값입니다."
                    + (" 클라우드의 이 주소는 서버의 접속 키를 알려 줍니다." if cloud else ""),
                fix="허용한 사이트만 열고, 이름을 IP로 바꾼 뒤 내부 주소인지 한 번 더 확인합니다.",
                deep="ssrf", verdict=VERDICTS[0] if opened else _verdict(m), bad="requests.get(url)",
                good="if not is_public_http_url(url):\n    abort(400)\nrequests.get(url, allow_redirects=False)", **common)


def _redirect(m, out, common):
    target = dict(m.reply_headers).get("location", "")
    if not 300 <= m.status < 400 or not target:
        return
    _name, place = _host(target)
    if not place or place == m.host.lower():
        return
    for name, value in m.query:
        if value.strip() == target.strip():
            out.add(("redirect", m.server, m.path, name), m.no, f"{clean(name)} = {show(name, value)} → 그 주소로 이동시킴",
                    severity="중간", title="입력한 다른 사이트로 이동시킴(오픈 리다이렉트)",
                    why="내 사이트 주소로 시작하는 링크가 피싱 사이트로 이어질 수 있습니다. 로그인 연동처럼 의도한 것일 수도 있습니다.",
                    fix="사이트 안의 경로나 미리 정한 주소로만 이동시킵니다.", deep="redirect", verdict=VERDICTS[0],
                    bad='redirect(request.args["next"])',
                    good='target = request.args["next"]\nredirect(target if is_internal_path(target) else "/")', **common)
            return


def _header_injection(m, out, common):
    for name, value in m.query:
        hit = HEADER_LINE.search(urllib.parse.unquote(value[:2000]))
        if not hit:
            continue
        planted = any(n == hit.group(1).lower() and v.startswith(hit.group(2).strip()[:50]) for n, v in m.reply_headers)
        out.add(("crlf", m.client, m.server, m.path, name), m.no,
                f"{clean(name)}에 줄바꿈과 {clean(hit.group(1))} 헤더" + (" → 응답 헤더에 그대로 나옴" if planted else ""),
                severity="높음" if planted else "중간", title="HTTP 헤더 주입 시도 의심",
                why="입력의 줄바꿈이 응답 헤더로 들어가면 쿠키를 심거나 응답을 둘로 나눌 수 있습니다.",
                fix="헤더에 넣는 값에서 줄바꿈을 거부합니다.", deep="crlf",
                verdict=VERDICTS[0] if planted else _verdict(m), **common)


def _operators(m, out, common):
    hit = next((k for k, v in m.params if OPERATOR.search(k) or OPERATOR_VALUE.search(v[:5000])), None)
    if hit:
        out.add(("nosql", m.client, m.server, m.path), m.no, f"입력 이름: {clean(hit)}",
                severity="높음", title="NoSQL 인젝션 시도 의심",
                why="글자 대신 `$ne` 같은 연산자를 보내, 비밀번호를 몰라도 조건이 참이 되게 하는 공격입니다.",
                fix="값이 글자인지 확인한 뒤 DB에 넘깁니다.", deep="nosql", verdict=_verdict(m),
                bad='users.find_one({"id": data["id"], "pw": data["pw"]})',
                good='if not isinstance(data["pw"], str):\n    abort(400)', **common)
    hit = next((k for k, v in m.params if PROTOTYPE.search(k) or PROTOTYPE.search(v[:5000])), None)
    if hit:
        out.add(("proto", m.client, m.server, m.path), m.no, f"입력 이름: {clean(hit)}",
                severity="높음", title="프로토타입 오염 시도 의심",
                why="자바스크립트 서버가 받은 객체를 합칠 때 `__proto__`까지 옮기면, 모든 객체에 권한 같은 값이 생깁니다.",
                fix="`__proto__`, `constructor`, `prototype` 이름을 거부하고, 정해 둔 항목만 옮깁니다.", deep="proto",
                verdict=_verdict(m), bad="target[key] = value;",
                good='if (["__proto__", "constructor", "prototype"].includes(key)) continue;\ntarget[key] = value;', **common)
    hit = next(((k, v) for k, v in m.params if LDAP.search(v[:2000])), None)
    if hit:
        out.add(("ldap", m.client, m.server, m.path), m.no, f"{clean(hit[0])} = {show(*hit)}",
                severity="높음", title="LDAP 인젝션 시도 의심",
                why="괄호로 검색 조건을 끊고 새 조건을 붙여, 비밀번호 확인을 건너뛰려는 요청입니다.",
                fix="입력값의 `( ) * \\`를 이스케이프한 뒤 검색 조건에 넣습니다.", deep="ldap", verdict=_verdict(m),
                bad='f"(&(uid={uid})(userPassword={pw}))"',
                good='f"(&(uid={escape_filter_chars(uid)})(userPassword={escape_filter_chars(pw)}))"', **common)
    entity = ENTITY.search(m.body[:50_000]) or next(
        (x for _k, v in m.params if (x := ENTITY.search(v[:50_000].encode()))), None)
    if entity:
        leaked = FILE_LEAK.search(m.reply_body[:200_000].decode("utf-8", "replace"))
        out.add(("xxe", m.client, m.server, m.path), m.no,
                clean(entity.group().decode("utf-8", "replace")) + (" → 응답에 /etc/passwd 내용" if leaked else ""),
                severity="높음", title="XXE 시도 의심",
                why="XML의 외부 개체로 서버의 파일을 읽으려는 요청입니다.",
                fix="XML 해석기에서 DTD와 외부 개체를 끕니다.", deep="xxe",
                verdict=VERDICTS[0] if leaked else _verdict(m), **common)


def _secret_file(m, out, common):
    if not SECRET_FILE.search(m.path):
        return
    seen = bool(SECRET_BODY.search(m.reply_body[:200_000]))
    opened = m.status in (200, 206) and (seen or not m.reply_body)  # 본문이 있는데 표시가 없으면 다른 페이지를 준 것이다
    out.add(("secretfile", m.client, m.server, opened), m.no,
            f"{clean(m.path)} → " + (f"응답 {m.status}" if m.status else "응답 없음") + (" (파일 내용이 보임)" if seen and opened else ""),
            severity="높음" if opened else "낮음",
            title="숨겨야 할 파일이 열렸을 수 있음" if opened else "숨은 파일을 찾는 요청",
            why="설정 파일, 소스 저장소, 백업에는 비밀번호와 키가 들어 있어 자동 도구가 늘 찾아다닙니다.",
            fix="이런 파일은 웹 폴더 밖에 두고, 점으로 시작하는 이름은 웹 서버에서 막습니다. 열렸다면 들어 있던 비밀번호와 키를 모두 바꿉니다.",
            verdict=VERDICTS[0] if opened and seen else VERDICTS[1] if opened or not m.status or m.status < 400 else VERDICTS[2],
            bad="root /var/www/app;  # .env와 .git도 이 안에 있음",
            good="root /var/www/app/public;\nlocation ~ /\\. { deny all; }",
            **{**common, "where": f"{m.client} → {m.host}"})


def _role_input(m, out, common):
    hit = next(((k, v) for k, v in m.params if ROLE_NAME.fullmatch(k)
                and v.strip().lower() in ("admin", "administrator", "root", "true", "1", "yes", "staff")), None)
    if hit:
        out.add(("roleinput", m.client, m.server, m.path), m.no, f"{clean(hit[0])} = {clean(hit[1])}",
                severity="중간", title="권한을 정하는 값을 입력으로 보냄",
                why="서버가 받은 값을 통째로 저장하면 사용자가 스스로 관리자가 될 수 있습니다. 관리자 화면에서 보낸 정상 요청일 수도 있습니다.",
                fix="사용자가 바꿀 수 있는 항목만 골라 저장합니다.", deep="mass", verdict=_verdict(m),
                bad="profile.update(request.form)", good='profile["name"] = request.form["name"]', **common)


def _role_cookie(m, out, common):
    hit = ROLE_COOKIE.search(dict(m.headers).get("cookie", ""))
    if hit:
        out.add(("role", m.server, m.host, hit.group(1).lower()), m.no, f"{clean(hit.group(1))} = {clean(hit.group(2))}",
                severity="중간", title="권한이 쿠키에 그대로 적혀 있음",
                why="쿠키는 사용자가 개발자 도구로 바꿀 수 있습니다. 서버가 이 값을 믿으면 누구나 관리자가 됩니다.",
                fix="권한은 로그인한 사용자를 보고 서버의 DB에서 확인합니다.", deep="access",
                bad='is_admin = request.cookies.get("role") == "admin"', good="is_admin = ROLES[session_user] == \"admin\"",
                **{**common, "actor": ""})


def _cors(m, out):
    origin, given = dict(m.headers).get("origin", ""), dict(m.reply_headers)
    if (not origin or given.get("access-control-allow-origin") != origin
            or given.get("access-control-allow-credentials", "").lower() != "true"):
        return
    if _host(origin)[1] == m.host.lower():
        return
    out.add(("cors", m.server, m.host, m.path, origin), m.no, f"{clean(origin)}에게 쿠키를 실은 요청의 응답을 허락함",
            severity="중간", title="다른 사이트에 로그인한 화면을 열어 줌(CORS)", where=f"{m.host}{clean(m.path)}",
            why="허락받은 사이트는 로그인한 사용자의 자료를 읽을 수 있습니다. 어떤 Origin이든 그대로 허락한다면 위험합니다.",
            fix="허락할 사이트를 목록으로 정하고, 그 밖에는 헤더를 붙이지 않습니다.",
            filter=f"frame.number == {m.response_no}", deep="cors",
            bad='resp.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]',
            good='if origin in ALLOWED:\n    resp.headers["Access-Control-Allow-Origin"] = origin')


def _leaks(m, bodies, out, common):
    seen = {"actor": "", "where": f"{m.host}{clean(m.path)}", "filter": f"frame.number == {m.response_no}"}
    if m.status >= 500:
        hit = TRACE.search(html.unescape(bodies.text(m)))
        if hit:
            out.add(("trace", m.server, m.path), m.response_no, f"응답 {m.status}: {clean(hit.group(), 80)}",
                    severity="중간", title="오류 화면이 내부 정보를 보여 줌",
                    why="파일 경로, 코드, 사용하는 프로그램이 드러나 다음 공격에 도움이 됩니다.",
                    fix="디버그 모드를 끄고, 자세한 내용은 서버 기록에만 남깁니다.", deep="errors",
                    bad="app.run(debug=True)", good='@app.errorhandler(500)\ndef failed(e):\n    return "오류가 났습니다", 500',
                    **{**common, **seen})
    elif m.status == 200 and b"<title>" in m.reply_body[:2000].lower():
        if LISTING.search(m.reply_body[:2000].decode("utf-8", "replace")):
            out.add(("listing", m.server, m.path), m.response_no, clean(m.path),
                    severity="중간", title="폴더 목록이 공개됨",
                    why="폴더 안의 파일 이름이 모두 보여, 백업이나 설정 파일을 찾아 내려받을 수 있습니다.",
                    fix="웹 서버의 폴더 목록 기능을 끕니다(nginx `autoindex off`, Apache `Options -Indexes`).",
                    **{**common, **seen})


def slow_request(stream, chunks):
    """요청 헤더를 끝맺지 않은 채 오래 열린 연결이면 (클라이언트, 서버, 첫 패킷, 버틴 시간)."""
    if len(chunks[True]) != 1 or chunks[False] or b"\r\n\r\n" in chunks[True][0][0]:
        return None
    if not re.match(rb"(GET|POST|HEAD|PUT) \S{1,2000} HTTP/1\.", chunks[True][0][0]):
        return None
    sent = [p for p in stream.sides[True] if p.payload]
    held = sent[-1].ts - sent[0].ts
    return (stream.client[0], "%s:%d" % stream.server, sent[0].no, held) if held >= SLOW_SECONDS else None


def find_slow_requests(slow, out):
    groups = defaultdict(list)
    for client, server, no, held in slow:
        groups[client, server].append((no, held))
    for (client, server), found in groups.items():
        if len(found) < SLOW_COUNT:
            continue
        for no, _held in found:
            out.add(("slow", client, server), no,
                    f"끝나지 않은 요청 {len(found)}개, 가장 긴 것은 {max(h for _n, h in found):.0f}초",
                    severity="높음", title="느린 연결 공격(Slowloris) 의심", where=f"{client} → {server}", actor=client,
                    why="요청을 조금씩만 보내며 끝내지 않아, 서버의 연결 자리를 다 차지하는 공격입니다.",
                    fix="헤더를 다 받는 제한 시간과 주소마다의 연결 수를 정합니다(nginx `client_header_timeout`, `limit_conn`).",
                    filter=f"ip.src == {client} && tcp.dstport == {server.rsplit(':', 1)[1]}")


def find_large_upload(packets, out):
    """안쪽 컴퓨터가 바깥 한 곳으로 받은 것보다 훨씬 많이 보냈는지."""
    sent, first = defaultdict(int), {}
    for p in packets:
        if p.payload:
            sent[p.src, p.dst] += len(p.payload)
            first.setdefault((p.src, p.dst), p.no)
    for (src, dst), size in sent.items():
        if size < UPLOAD_BYTES or size < 5 * sent.get((dst, src), 0):
            continue
        if not ipaddress.ip_address(src).is_private or not ipaddress.ip_address(dst).is_global:
            continue
        out.add(("large", src, dst), first[src, dst], f"{size / 1e6:.1f}MB를 보냄",
                severity="낮음", title="밖으로 많은 자료가 나감", where=f"{src} → {dst}",
                why="사진 백업이나 영상 통화일 수도 있지만, 자료를 빼돌릴 때도 이렇게 보입니다.",
                fix="어떤 프로그램이 보낸 것인지 확인합니다(Windows는 `netstat -bno`).",
                filter=f"{'ipv6' if ':' in src else 'ip'}.dst == {dst}")


def count_quic(packets) -> int:
    """HTTP/3(QUIC) 연결을 시작하는 패킷 수."""
    return sum(p.proto == "UDP" and p.dport == 443 and len(p.payload) >= 1200 and p.payload[0] & 0xC0 == 0xC0
               for p in packets)
