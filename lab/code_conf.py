"""웹 서버 설정 검사: nginx와 Apache 설정에서 위험한 줄을 찾는다. 설정을 적용하지 않고 글자로만 읽는다."""

import re
from dataclasses import dataclass, field

from lab import code_server, code_waf
from lab.code_base import Problem, Problems, cover
from lab.pcap_base import clean

NGINX = re.compile(r"^[ \t]*(?:server|location\b[^{\n]*|http|events|upstream\s+\S+)\s*\{", re.M)
APACHE = re.compile(r"^[ \t]*(?:<(?:VirtualHost|Directory|Location|Files|IfModule)|(?:RewriteRule|RewriteEngine|ServerName|DocumentRoot|Options|AllowOverride|HttpProtocolOptions|ServerTokens)[ \t]+(?![=:.,({]))", re.M | re.I)
TOKEN = re.compile(r"\s+|#[^\n]*|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[{};]|(?:\$\{\w+\}|\\.|[^\s{};\"'])+(?:\{\d+,?\d*\}[^\s{};]*)*|.", re.S)
MAX_DEPTH = 20
HEADERS = ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options")
OLD_TLS = re.compile(r"\b(SSLv2|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)(?![\w.])", re.I)
FROM_USER = re.compile(r"\$\{?(?:arg_\w+|args|query_string|http_\w+|cookie_\w+|request_uri|uri|document_uri)\b")
WIDE = re.compile(r"/(?:etc|home|root|var|usr|proc)?/?")


@dataclass
class Rule:
    name: str
    args: list
    line: int
    rules: list = field(default_factory=list)  # { } 안의 규칙
    parent: "Rule | None" = None

    def all(self, name):
        return [r for r in self.rules if r.name == name]

    def first(self, name, index=0):
        found = self.all(name)
        return found[0].args[index] if found and len(found[0].args) > index else ""

    def walk(self):
        for r in self.rules:
            yield r
            yield from r.walk()


def read_nginx(text) -> Rule:
    top = here = Rule("", [], 0)
    words, line, start, depth = [], 1, 1, 0
    for m in TOKEN.finditer(text):
        token = m.group()
        if token in (";", "{"):
            if words and words != ["add_header"]:  # 값이 빠진 줄은 헤더로 세지 않는다
                rule = Rule(words[0].lower(), words[1:], start, parent=here)
                here.rules.append(rule)
                if token == "{":
                    depth += 1
                    if depth > MAX_DEPTH:
                        raise ValueError("너무 깊게 겹친 설정입니다.")
                    here = rule
            words = []
        elif token == "}":
            here, depth, words = here.parent or top, max(depth - 1, 0), []
        elif not token.isspace() and token[0] != "#":
            if not words:
                start = line
            words.append(token[1:-1] if len(token) > 1 and token[0] in "\"'" else token)
        line += token.count("\n")
    return top


PASSES = ("proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass", "scgi_pass")


def tells_early(rule) -> bool:
    """앱으로 넘기는 규칙이 0-RTT로 온 요청임을 알려 주나. 안쪽에 헤더를 하나라도 적으면 바깥의 것은 이어받지 않는다."""
    setters = {"proxy_pass": "proxy_set_header", "grpc_pass": "grpc_set_header"}
    setter = setters.get(rule.name, rule.name.replace("_pass", "_param"))
    here = rule.parent
    while here:
        if rows := here.all(setter):
            return any("$ssl_early_data" in " ".join(r.args) for r in rows)
        here = here.parent
    return False


def check_early(rule, out):
    scope = rule.parent
    if any(r.name == "if" and "$ssl_early_data" in " ".join(r.args) for r in scope.walk()):
        return  # 스스로 425로 돌려보낸다
    if any(r.name in PASSES and not tells_early(r) for r in scope.walk()):
        out.add("중간", "미리 온 요청(0-RTT)을 앱에 알리지 않음", rule.line,
                "0-RTT는 전에 만난 손님이 인사와 요청을 한꺼번에 보내게 합니다. 엿들은 사람은 내용을 몰라도 그 패킷을 그대로 다시 보낼 수 있고, 앱은 같은 주문을 한 번 더 처리합니다.",
                "미리 온 요청임을 앱에 알리고, 앱은 값을 바꾸는 요청이면 425로 돌려보냅니다. `proxy_set_header`를 안쪽에 하나라도 적으면 바깥의 것이 사라지므로 같은 곳에 적습니다. 쓰지 않는다면 끕니다.",
                "proxy_set_header Early-Data $ssl_early_data;   # 또는 ssl_early_data off;", "")


class Out:
    def __init__(self, problems, key="conf"):
        self.problems, self.key = problems, key

    def add(self, severity, title, line, why, fix, good, deep="errors"):
        rows = self.problems.rows
        source = clean(cover(rows[line - 1].strip()[:2000]), 200) if 0 < line <= len(rows) else ""
        self.problems.found.setdefault((title, line), Problem(severity, title, line, source, why, fix, good, deep, self.key))


def check_nginx(text, out):
    top = read_nginx(text)
    check_cache(top, out)
    for rule in [r for r in top.walk() if r.name == "ssl_early_data" and r.args == ["on"]][:20]:
        check_early(rule, out)
    for rule in top.walk():
        words = " ".join(rule.args)
        if rule.name == "location":
            check_location(rule, out)
        elif rule.name == "server" and not rule.args:
            check_server(rule, out)
        elif rule.name == "autoindex" and words == "on":
            out.add("중간", "폴더 목록을 보여 줌", rule.line, "주소를 몰라도 백업이나 올린 파일의 이름을 모두 볼 수 있습니다.", "목록 기능을 끕니다.", "autoindex off;")
        elif rule.name == "ssl_protocols" and OLD_TLS.search(words):
            out.add("중간", "오래된 TLS를 허용함", rule.line, "TLS 1.1까지는 알려진 약점이 있어 브라우저도 더는 쓰지 않습니다.", "TLS 1.2와 1.3만 켭니다.",
                    "ssl_protocols TLSv1.2 TLSv1.3;", "")
        elif rule.name == "server_tokens" and words == "on":
            out.add("낮음", "서버 버전을 알려 줌", rule.line, "버전을 보고 그 버전의 알려진 취약점을 바로 시도할 수 있습니다.", "버전을 숨기고, 업데이트를 꾸준히 합니다.", "server_tokens off;")
        elif rule.name in ("return", "rewrite", "add_header") and re.search(r"\$\{?(?:uri|document_uri)\b", words) and (
                rule.name == "add_header" or re.search(r"\b30[1278]\b|\bredirect\b|\bpermanent\b|https?://", words)):
            out.add("높음", "이동 주소에 $uri를 씀", rule.line, "`$uri`는 `%0d%0a`를 진짜 줄바꿈으로 푼 값이라, 응답에 공격자의 헤더를 끼워 넣을 수 있습니다(CRLF 주입).",
                    "풀지 않은 값인 `$request_uri`를 씁니다.", re.sub(r"\$\{?(?:document_)?uri\b\}?(?:\$is_args\$args)?", "$request_uri", f"{rule.name} {words};"), "crlf")
        elif rule.name in ("proxy_pass", "fastcgi_pass", "uwsgi_pass"):
            host = re.match(r"(?:https?://)?([^/]*)", words).group(1)
            if FROM_USER.search(host):
                out.add("높음", "요청이 정한 곳으로 대신 접속함", rule.line, "서버만 닿을 수 있는 내부 주소를 열게 만들 수 있습니다(SSRF).",
                        "넘길 서버를 설정에 적어 두고, 여러 곳이면 `map`으로 허용한 이름만 고릅니다.", "proxy_pass http://127.0.0.1:8000;", "ssrf")
        elif rule.name == "stub_status" and rule.parent and not rule.parent.all("deny") and not rule.parent.all("auth_basic"):
            out.add("낮음", "서버 상태를 누구나 봄", rule.line, "접속 수 같은 내부 상태가 바깥에 보입니다.", "내 컴퓨터에서만 열리게 합니다.", "stub_status;\nallow 127.0.0.1;\ndeny all;", "access")
        elif rule.name == "user" and rule.args[:1] == ["root"]:
            out.add("중간", "관리자 권한으로 돌림", rule.line, "서버가 뚫리면 컴퓨터 전체를 빼앗깁니다.", "전용 사용자로 돌립니다.", "user www-data;", "")
        elif rule.name == "root" and WIDE.fullmatch(words):
            out.add("높음", "시스템 폴더를 웹에 공개함", rule.line, "설정 파일이나 사용자 폴더가 주소만 알면 열립니다.", "웹에 보일 파일만 모은 폴더를 가리킵니다.", "root /var/www/my.site/public;", "traversal")
        if rule.name in ("server", "location", "http"):
            headers = {r.args[0].lower(): " ".join(r.args[1:]) for r in rule.all("add_header") if len(r.args) > 1}
            echo = next((r.line for r in rule.all("add_header") if r.args[0].lower() == "access-control-allow-origin" and "$http_origin" in " ".join(r.args)), 0)
            if echo and headers.get("access-control-allow-credentials", "").startswith("true"):
                cors(out, echo, 'map $http_origin $allowed_origin {\n    "https://my.site" $http_origin;\n}\nadd_header Access-Control-Allow-Origin $allowed_origin always;')


def cors(out, line, good):
    out.add("높음", "로그인한 응답을 아무 사이트에나 보여 줌", line, "요청한 사이트를 그대로 허락해, 공격자의 사이트가 로그인한 사용자의 자료를 읽을 수 있습니다.",
            "믿는 사이트만 허용 목록에 적습니다.", good, "cors")


def check_location(rule, out):
    path = rule.args[-1] if rule.args else ""
    kind = rule.args[0] if len(rule.args) > 1 else ""
    alias = rule.first("alias")
    if alias.endswith("/") and kind in ("", "^~") and not path.endswith("/") and path.startswith("/"):
        out.add("높음", "alias로 폴더 밖이 열림", rule.line, f"`{clean(path, 60)}../`로 시작하는 주소를 보내면 한 단계 위 폴더의 파일이 열립니다. `location`은 빗금 없이, `alias`는 빗금으로 끝나서 생깁니다.",
                "둘 다 빗금으로 끝냅니다.", f"location {kind + ' ' if kind else ''}{path}/ {{\n    alias {alias};\n}}", "traversal")
    php = rule.first("fastcgi_pass")
    if php and kind.startswith("~") and "php" in path and not rule.all("try_files") and not any(r.name == "if" for r in rule.rules):
        if not rule.all("include") or not any("fastcgi-php" in " ".join(r.args) for r in rule.all("include")):
            out.add("중간", "없는 PHP 파일도 PHP에 넘김", rule.line, "`/uploads/cat.jpg/x.php`처럼 보내면, PHP 설정에 따라 올린 그림이 코드로 실행될 수 있습니다.",
                    "파일이 진짜 있을 때만 넘깁니다.", f"location {kind} {path} {{\n    try_files $uri =404;\n    fastcgi_pass {php};", "upload")
    # 안쪽에서 add_header를 하나라도 쓰면 바깥의 것은 모두 사라진다.
    own = {r.args[0].lower() for r in rule.all("add_header") if r.args}
    outer = rule.parent
    while outer and not outer.all("add_header"):
        outer = outer.parent
    if own and outer and not rule.all("include"):
        lost = [r.args[0] for r in outer.all("add_header") if r.args and r.args[0].lower() not in own]
        lost = [n for n in lost if n.lower() in {h.lower() for h in HEADERS} | {"strict-transport-security", "referrer-policy"}]
        if lost:
            line = rule.all("add_header")[0].line
            out.add("중간", "안쪽 add_header 때문에 보안 헤더가 빠짐", line, f"`location` 안에 `add_header`를 쓰면 바깥에 적은 헤더는 모두 무시됩니다. 여기서는 {', '.join(map(clean, lost))}이(가) 빠집니다.",
                    "바깥의 헤더를 파일로 빼서 두 곳에서 모두 불러옵니다.", "include snippets/security-headers.conf;  # 바깥과 이 안에 모두 적는다", "xss")


def check_cache(top, out):
    """앱이 저장하지 말라고 한 응답까지 저장하는 곳."""
    for rule in top.walk():
        ignored = {a.lower() for a in rule.args} & {"cache-control", "set-cookie"} if rule.name == "proxy_ignore_headers" else set()
        around = rule.parent
        while ignored and around and not any(a != "off" for r in around.all("proxy_cache") for a in r.args):
            around = around.parent
        if not ignored or not around:
            continue
        where = rule.parent.args[-1] if rule.parent and rule.parent.name == "location" and rule.parent.args else ""
        by_end = "\\." in where and "|" in where  # \.(css|js|png)$
        out.add("높음" if by_end and "cache-control" in ignored else "중간", "저장하지 말라는 화면까지 저장함", rule.line,
                "앱이 `Cache-Control: private`이나 쿠키를 붙인 응답도 저장해 다른 사람에게 줍니다. " + ("주소의 끝만 보고 파일로 여기므로, `/me/orders/a.css`처럼 붙인 링크를 회원이 누르면 그 회원의 화면이 모두에게 보입니다." if by_end else "로그인한 화면이 섞여 있으면 남에게 보입니다."),
                "이 줄을 지우고, 파일만 있는 폴더를 정해 저장합니다.", "location /static/ {\n    proxy_cache files;\n    proxy_cache_valid 200 10m;\n    proxy_pass http://127.0.0.1:8000;\n}", "cachetrick")


def check_server(rule, out):
    inside = list(rule.walk())
    if any(r.name == "return" and re.match(r"30\d", " ".join(r.args)) for r in rule.rules) or any(r.name == "include" for r in rule.rules):
        return  # HTTPS로 넘기기만 하거나, 다른 파일에 적혀 있을 수 있다
    around, headers = rule, set()
    while around:
        headers |= {r.args[0].lower() for r in around.all("add_header") if r.args}
        around = around.parent
    missing = [h for h in HEADERS if h.lower() not in headers and not (h == "X-Frame-Options" and "content-security-policy" in headers)]
    if missing:
        out.add("낮음", "보안 헤더가 없음", rule.line, f"{', '.join(missing)} 헤더가 없습니다. 앱이 직접 붙이고 있다면 괜찮습니다.", "보안 설정 만들기(/harden)에서 사이트에 맞는 헤더를 만들어 넣습니다.",
                'add_header X-Content-Type-Options "nosniff" always;\nadd_header Content-Security-Policy "default-src \'self\'" always;', "xss")
    if any(r.name in ("root", "alias") for r in inside) and not any(r.name == "location" and re.search(r"\\?/\\\.|/\.(?:git|env|ht)", " ".join(r.args)) for r in inside):
        out.add("낮음", "숨은 파일을 막지 않음", rule.line, "`.env`나 `.git`이 웹 폴더에 섞여 들어가면 누구나 내려받을 수 있습니다.", "점으로 시작하는 이름을 모두 막습니다.",
                "location ~ /\\.(?!well-known) { deny all; }")


# ---- Apache ----

def check_apache(text, out):
    rows, sections = re.sub(r"\\\n", " \n", text).split("\n"), []
    host_line, headers, host_secret, host_proxy, included = 0, set(), False, False, False
    # 여러 가상 호스트가 있으면 하나씩 본다.
    credentials = re.search(r"^[ \t]*Header\b.*Access-Control-Allow-Credentials[\"'\s]+true", text, re.M | re.I)
    hidden = re.search(r"<(?:Files|Directory|Location)Match\s[^>\n]{0,300}\\?\.(?:git|env|ht|\(\?!)|RedirectMatch\s+40[34]\s+\S*\\\.", text, re.I)
    outside, inside = set(), False  # 가상 호스트 바깥에 적어 모두에게 붙는 헤더
    for row in rows:
        inside = (inside or bool(re.match(r"\s*<VirtualHost", row, re.I))) and not re.match(r"\s*</VirtualHost", row, re.I)
        if not inside and (m := re.match(r"\s*Header\s+(?:always\s+)?(?:set|append|add)\s+\"?([\w-]+)", row, re.I)):
            outside.add(m.group(1).lower())
    for no, row in enumerate(rows, 1):
        row = row.strip()[:4000]
        if not row or row[0] == "#":
            continue
        if m := re.match(r"</(\w+)", row):
            if m.group(1).lower() == "virtualhost" and host_line and not included and not host_proxy:
                missing = [h for h in HEADERS if h.lower() not in headers and not (h == "X-Frame-Options" and "content-security-policy" in headers)]
                if missing:
                    out.add("낮음", "보안 헤더가 없음", host_line, f"{', '.join(missing)} 헤더가 없습니다. 앱이 직접 붙이고 있다면 괜찮습니다.", "보안 설정 만들기(/harden)에서 사이트에 맞는 헤더를 만들어 넣습니다.",
                            'Header always set X-Content-Type-Options "nosniff"\nHeader always set Content-Security-Policy "default-src \'self\'"', "xss")
                if host_secret and not hidden:
                    out.add("낮음", "숨은 파일을 막지 않음", host_line, "`.env`나 `.git`이 웹 폴더에 섞여 들어가면 누구나 내려받을 수 있습니다.", "점으로 시작하는 이름을 모두 막습니다.",
                            '<LocationMatch "/\\.(?!well-known)">\n    Require all denied\n</LocationMatch>')
            sections = sections[:-1]
            continue
        if m := re.match(r"<(\w+)\s*([^>]*)", row):
            name = m.group(1).lower()
            sections = [*sections[-MAX_DEPTH:], (name, m.group(2).strip().strip("\"'"))]
            if name == "virtualhost":
                host_line, headers, host_secret, host_proxy, included = no, set(outside), False, False, False
            continue
        name, _, rest = row.partition(" ")
        name, rest = name.lower(), rest.strip()
        words = rest.split()
        where = sections[-1] if sections else ("", "")
        if name == "documentroot":
            host_secret = True
        elif name in ("include", "includeoptional"):
            included = True
        elif name == "redirect" and re.search(r"\s/?\s+https://", " " + rest) or name == "redirect" and re.search(r"(^|\s)/\s+https://", rest):
            host_proxy = True  # HTTPS로 넘기기만 하는 호스트
        elif name == "header":
            if m := re.match(r"(?:always\s+)?(?:set|append|add|merge)\s+\"?([\w-]+)\"?\s*(.*)", rest, re.I):
                headers.add(m.group(1).lower())
                if m.group(1).lower() == "access-control-allow-origin" and "%{" in m.group(2) and credentials and "env=" not in m.group(2):
                    cors(out, no, 'SetEnvIf Origin "^https://my\\.site$" ALLOWED=$0\nHeader set Access-Control-Allow-Origin "%{ALLOWED}e" env=ALLOWED')
        check_apache_row(out, no, name, rest, words, where)


def check_apache_row(out, no, name, rest, words, where):
    lower = [w.lower() for w in words]
    if name == "options" and ({"indexes", "+indexes", "all"} & set(lower)):
        out.add("중간", "폴더 목록을 보여 줌", no, "주소를 몰라도 백업이나 올린 파일의 이름을 모두 볼 수 있습니다.", "목록 기능을 끕니다.", "Options -Indexes")
    elif name == "sslprotocol" and _old_apache_tls(lower):
        out.add("중간", "오래된 TLS를 허용함", no, "TLS 1.1까지는 알려진 약점이 있어 브라우저도 더는 쓰지 않습니다.", "TLS 1.2와 1.3만 켭니다.", "SSLProtocol -all +TLSv1.2 +TLSv1.3", "")
    elif name == "servertokens" and lower[:1] in (["full"], ["os"], ["minor"], ["min"], ["minimal"]) or name == "serversignature" and lower[:1] == ["on"]:
        out.add("낮음", "서버 버전을 알려 줌", no, "버전을 보고 그 버전의 알려진 취약점을 바로 시도할 수 있습니다.", "버전을 숨기고, 업데이트를 꾸준히 합니다.", "ServerTokens Prod\nServerSignature Off")
    elif name == "traceenable" and lower[:1] == ["on"]:
        out.add("낮음", "TRACE 메서드를 켬", no, "보낸 요청을 그대로 돌려주어, 쿠키 같은 헤더가 드러날 수 있습니다.", "쓰지 않으므로 끕니다.", "TraceEnable Off", "method")
    elif name == "httpprotocoloptions" and "unsafe" in lower:
        out.add("중간", "규격에 어긋난 요청도 받음", no, "줄 끝이나 이름에 이상한 글자가 든 요청을 막던 확인이 꺼집니다. 뒤에 놓인 서버와 요청을 다르게 끊으면, 앞에서 막은 주소가 열리거나 남의 요청에 섞입니다(요청 밀수).", "이 줄을 지웁니다. 기본값이 `Strict`입니다.", "HttpProtocolOptions Strict", "")
    elif name == "proxyrequests" and lower[:1] == ["on"]:
        out.add("높음", "누구나 쓰는 프록시를 엶", no, "아무나 이 서버를 거쳐 다른 곳을 공격하거나 내부 주소에 접속할 수 있습니다.", "역방향 프록시(ProxyPass)에는 이 설정이 필요 없으니 끕니다.", "ProxyRequests Off", "ssrf")
    elif name in ("rewriterule", "proxypassmatch") and (m := re.search(r"https?://([^/\s\"]*)", rest)) and re.search(r"[$%]\d|%\{(?:QUERY_STRING|HTTP|REQUEST_URI)", m.group(1)):
        if name == "proxypassmatch" or re.search(r"\[[^\]]*\bP\b", rest):
            out.add("높음", "요청이 정한 곳으로 대신 접속함", no, "서버 이름 자리에 요청의 값이 들어갑니다. `@내부주소`를 붙여 서버만 닿을 수 있는 곳을 열게 만들 수 있습니다(SSRF).",
                    "서버 이름 뒤에 빗금(/)을 적어 이름을 고정합니다.", f"{'RewriteRule' if name == 'rewriterule' else 'ProxyPassMatch'} ^/(.*)$ http://127.0.0.1:8000/$1" + (" [P]" if name == "rewriterule" else ""), "ssrf")
    elif name == "require" and lower[:2] == ["all", "granted"]:
        if where[0] == "directory" and where[1] == "/":
            out.add("높음", "컴퓨터 전체 폴더를 허용함", no, "경로 조작 취약점이 하나라도 있으면 모든 파일을 읽을 수 있게 됩니다.", "최상위 폴더는 막고, 웹 폴더만 엽니다.",
                    "<Directory />\n    Require all denied\n</Directory>", "traversal")
        elif where[0] == "location" and re.match(r"/server-(?:status|info)", where[1]):
            out.add("중간", "서버 상태를 누구나 봄", no, "다른 방문자가 연 주소와 IP 주소까지 보입니다.", "내 컴퓨터에서만 열리게 합니다.", "Require local", "access")
    elif name in ("php_flag", "php_admin_flag", "php_value") and lower[:2] in (["display_errors", "on"], ["display_errors", "1"]):
        out.add("중간", "오류 내용을 화면에 보여 줌", no, "파일 경로와 SQL 문장이 드러나 다음 공격의 단서가 됩니다.", "기록에만 남깁니다.", "php_flag display_errors off\nphp_flag log_errors on")
    elif name == "documentroot" and WIDE.fullmatch(rest.strip("\"'")):
        out.add("높음", "시스템 폴더를 웹에 공개함", no, "설정 파일이나 사용자 폴더가 주소만 알면 열립니다.", "웹에 보일 파일만 모은 폴더를 가리킵니다.", "DocumentRoot /var/www/my.site/public", "traversal")


def _old_apache_tls(words):
    """앞에서부터 켜고 끄는 말을 차례로 적용한다."""
    on, every = set(), {"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
    for word in words:
        some = every if word.strip("+-") == "all" else {word.strip("+-")}
        on = on - some if word[0] == "-" else on | some
    return bool(on & {"sslv2", "sslv3", "tlsv1", "tlsv1.1"})


def looks_like_conf(text) -> bool:
    return bool(NGINX.search(text) or APACHE.search(text) or code_waf.WAF.search(text) or code_server.kind_of(text))


def check(text: str) -> Problems:
    problems = Problems(text, "conf")
    out = Out(problems)
    if NGINX.search(text):
        check_nginx(text, out)
    elif APACHE.search(text):
        check_apache(text, out)
    elif not code_waf.WAF.search(text):
        code_server.check(text, out)
    if code_waf.WAF.search(text):
        code_waf.check(text, out)
    return problems
