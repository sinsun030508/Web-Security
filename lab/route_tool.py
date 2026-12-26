"""같은 주소를 서버마다 다르게 읽는 것: 앞의 서버에서만 막은 경로를 다르게 적으면 뒤의 프로그램이 여는지 보여 준다.

어디에도 접속하지 않는다. 붙여 넣은 설정을 읽고 셈만 하며, 저장하지 않는다.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from flask import render_template, request

from lab.code_conf import read_nginx
from lab.code_routes_front import Picker, closed_by
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.route_rules import APPS, MOVED, NONE, OPEN, apache_sees, apache_sends, nginx_sees, nginx_sends, under, ways
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_CLOSED, MAX_ASKED = 300_000, 6, 20
ASK = re.compile(r"^[ \t]*(?:GET|POST|PUT|PATCH|DELETE)[ \t]+(/[^\s?#]{0,500})\S{0,2000}(?:[ \t]+HTTP/[\d.]{1,3})?[ \t]*$", re.M)
NGINX = re.compile(r"^[ \t]*location\s[^{}\n]{1,300}\{", re.M)
APACHE = re.compile(r"^[ \t]*<Location(Match)?[ \t]+[\"']?([^\"'>\n]{1,300})[\"']?[ \t]*>(.{0,3000}?)</Location", re.I | re.M | re.S)
PASS = re.compile(r"^[ \t]*ProxyPass[ \t]+[\"']?(/[^\s\"']{0,300})[\"']?[ \t]+[\"']?(\S{1,300}?)[\"']?(?:[ \t].{0,200})?$", re.I | re.M)
SHUT = re.compile(r"^[ \t]*(Require[ \t]+(?:all[ \t]+denied|valid-user|user\b|group\b|ip\b|host\b|local\b)|Deny[ \t]+from[ \t]+all|AuthType\b).{0,200}$", re.I | re.M)


@dataclass
class Row:
    path: str
    how: str
    front: str
    shut: bool
    sent: str
    apps: list  # (프로그램, 결과, 덧붙이는 말)


@dataclass
class Closed:
    path: str
    line: int
    rule: str
    how: str
    rows: list


@dataclass
class Looked:
    server: str
    closed: list
    findings: list
    notes: list = field(default_factory=list)


class Nginx:
    name = "nginx"

    def __init__(self, text):
        top = read_nginx(text)
        servers = [r for r in top.walk() if r.name == "server" and not r.args and r.all("location")]
        self.box = max(servers, key=self.shut_in, default=None) or (top if top.all("location") else None)
        if not self.box:
            raise ValueError("nginx 설정에서 `location`을 찾지 못했습니다.")
        self.picker = Picker()
        self.several = len(servers) > 1
        self.odd = [w for w in ("rewrite", "merge_slashes", "if") if any(r.name == w for r in top.walk())]

    @staticmethod
    def shut_in(box):
        return sum(bool(closed_by(r, "GET")) for r in box.all("location"))

    def gates(self):
        for rule in self.box.all("location"):
            how = closed_by(rule, "GET")
            kind, written = (rule.args[0], rule.args[1]) if len(rule.args) > 1 else ("", rule.args[0] if rule.args else "")
            if how and kind in ("", "=", "^~") and written.startswith("/") and written != "/":
                yield written, rule.line, "location " + " ".join(rule.args), how
            elif how and kind in ("~", "~*") and (m := re.match(r"\^(/[\w/-]{1,100})", written)):
                yield m[1], rule.line, "location " + " ".join(rule.args), how

    def read(self, path):
        """(걸린 규칙, 막혔는지, 뒤로 보내는 경로, 뒤에서 본 원래 경로를 셈하는 함수)"""
        seen = nginx_sees(path)
        if seen is None:
            return "받지 않음 (400)", True, "", None
        rule = self.picker.pick(self.box, seen)
        shown = "location " + " ".join(rule.args) if rule else "(걸리는 location 없음)"
        if how := closed_by(rule or self.box, "GET"):
            return f"{shown}: {how}", True, "", None
        passed = next(iter(rule.all("proxy_pass")), None) if rule else None
        if not passed or not passed.args:
            return f"{shown}: 뒤로 넘기지 않음", True, "", None
        target = "" if "$" in passed.args[0] else urlsplit(passed.args[0]).path
        where = rule.args[-1] if len(rule.args) < 2 or rule.args[0] in ("=", "^~") else ""
        return shown, False, nginx_sends(path, seen, where, target if where else ""), lambda plain: target + plain[len(where):] if target and where and plain.startswith(where) else plain


class Apache:
    name = "Apache"
    several, odd = False, []

    def __init__(self, text):
        self.places = []
        for m in APACHE.finditer(text):
            if shut := SHUT.search(m[3]):
                self.places.append((bool(m[1]), m[2].lstrip("~ ").strip("\"'"), " ".join(shut[0].split()), text.count("\n", 0, m.start()) + 1))
        self.passes = [(a, urlsplit(b).path) for a, b in PASS.findall(text)]
        self.odd = [w for w in ("RewriteRule", "AllowEncodedSlashes", "nocanon") if re.search(rf"\b{w}\b", text, re.I)]

    def gates(self):
        for pattern, written, how, line in self.places:
            if not pattern and written.startswith("/") and written != "/":
                yield written, line, f"<Location {written}>", how
            elif pattern and (m := re.match(r"\^(/[\w/-]{1,100})", written)):
                yield m[1], line, f"<LocationMatch {written}>", how

    def read(self, path):
        seen = apache_sees(path)
        if isinstance(seen, int):
            return f"받지 않음 ({seen})", True, "", None
        for pattern, written, how, _line in self.places:
            literal = re.fullmatch(r"\^(/[\w/-]{1,100})(\$?)", written) if pattern else None
            if (seen == literal[1] if literal[2] else seen.startswith(literal[1])) if literal else not pattern and under(written, seen):
                return f"<Location{'Match' if pattern else ''} {written}>: {how}", True, "", None
        for where, target in self.passes or [("/", "/")]:
            if where == "/" or under(where, seen) or seen.startswith(where):
                return f"ProxyPass {where}", False, apache_sends(target + seen[len(where):]), lambda plain: target + plain[len(where):] if plain.startswith(where) else plain
        return "뒤로 넘기지 않음", True, "", None


def is_route(text):
    """요청 줄과, 어떤 경로를 막는 nginx나 Apache의 설정이 함께 든 글"""
    head = text[:60_000]
    first = next((r for r in head.split("\n", 50) if r.strip()), "")
    return bool(ASK.fullmatch(first) and (NGINX.search(head) or APACHE.search(head)) and re.search(r"\bproxy_?pass\b", head, re.I))


def try_apps(front, sent, route, deeper=True):
    """뒤의 프로그램마다 이 경로를 여는지. 돌려보내면 그 주소로 다시 앞의 서버를 지나 본다."""
    out = []
    for name, app in APPS.values():
        result, where = app(route, sent)
        more = ""
        if result == MOVED:
            more = f"{where} 쪽으로"
            if deeper:
                _rule, shut, again, back = front.read(where)
                if not shut and back and app(route, again)[0] == OPEN:
                    result = OPEN
                    more = f"{where}로 돌려보낸 뒤 열림"
                else:
                    more += ", 거기서 막힘" if shut else ""
        out.append((name, result, clean(more, 200)))
    return out


def look_route(text):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 경로를 막는 설정이 든 부분만 넣어 주세요.")
    asked = list(dict.fromkeys(ASK.findall(text)))[:MAX_ASKED]
    config = ASK.sub("", text)  # 줄 번호는 그대로 둔다
    if not NGINX.search(config) and not APACHE.search(config):
        raise ValueError("nginx의 `location`이나 Apache의 `<Location>`이 든 설정을 넣어 주세요.")
    front = Nginx(config) if NGINX.search(config) else Apache(config)
    gates = list({g[0]: g for g in reversed(list(front.gates()))}.values())[::-1]
    if not gates:
        raise ValueError("경로를 막는 규칙을 찾지 못했습니다. `deny all`, `return 403`, `auth_basic`, `Require` 같은 줄이 `location`이나 `<Location>` 안에 있어야 합니다.")
    looked = Looked(front.name, [], [])
    for path, line, rule, how in gates[:MAX_CLOSED]:
        plain = path + "list" if path.endswith("/") else path  # /a/만 막았으면 그 아래의 주소 하나를 예로 든다
        rows = []
        for written, changed in [*ways(plain), *((a, "넣은 요청") for a in asked)]:
            shown, shut, sent, back = front.read(written)
            apps = [] if shut else try_apps(front, sent, back(plain))
            if changed == "넣은 요청" and not shut and not any(r != NONE for _n, r, _m in apps) and len(gates) > 1:
                continue
            rows.append(Row(clean(written, 200), changed, clean(shown, 200), shut, clean(sent, 200), apps))
        looked.closed.append(Closed(clean(path, 200), line, clean(rule, 200), clean(how, 100), rows))
    judge(looked, front)
    if front.several:
        looked.notes.append("`server` 묶음이 여럿이라 막는 규칙이 가장 많은 묶음만 보았습니다.")
    if front.odd:
        looked.notes.append(f"설정에 {', '.join(f'`{w}`' for w in front.odd)}가 있습니다. 이 도구는 이것을 셈에 넣지 않으므로 결과가 다를 수 있습니다.")
    if len(gates) > MAX_CLOSED:
        looked.notes.append(f"막은 곳이 많아 앞의 {MAX_CLOSED}곳만 보았습니다.")
    return looked


def judge(looked, front):
    for number, (name, _app) in enumerate(APPS.values()):
        proof = [f"{c.line}번째 줄 {c.rule}   {r.path} ({r.how.replace('`', '')})  → {r.front}" for c in looked.closed for r in c.rows if not r.shut and r.apps[number][1] == OPEN]
        if proof:
            why = {"Express": "Express는 처음에 대소문자와 끝의 `/`를 가리지 않습니다. 앞의 서버는 가리므로 다른 주소로 보고 넘깁니다.", "Flask": "Flask는 `%`를 풀고 맨 앞의 `/`를 하나로 줄인 뒤에 견줍니다.", "Go net/http": "Go는 `%`를 풀어 견주고, 정리하면 달라지는 주소는 돌려보냅니다."}[name]
            looked.findings.append(Finding(HIGH, f"뒤가 {name}이면 막은 곳이 열림", [clean(p, 300) for p in proof[:8]], why + " 막은 규칙은 그대로인데 이 요청에는 걸리지 않습니다.", "권한은 뒤의 프로그램에서 주소마다 확인합니다. 앞의 서버에서 막는 것은 한 겹 더 두는 것으로만 씁니다.",
                                           {"Express": "app.use('/admin', requireAdmin);  // 프로그램이 같은 눈으로 보고 막는다", "Flask": "@app.get(\"/admin\")\n@login_required\ndef admin(): ...", "Go net/http": "mux.Handle(\"/admin\", requireAdmin(http.HandlerFunc(admin)))"}[name]))
    exact = [f"{c.line}번째 줄 {c.rule}" for c in looked.closed if c.rule.startswith("location = ")]
    if exact:
        looked.findings.append(Finding(MIDDLE, "그 글자 그대로일 때만 막음", exact, "`location = /admin`은 `/admin/`이나 `/admin/users`에는 듣지 않습니다.", "아래까지 함께 막으려면 `=` 없이 적습니다.", "location /admin {\n    deny all;\n}"))
    ends = [f"{c.line}번째 줄 {c.rule}" for c in looked.closed if c.path.endswith("/")]
    if ends:
        looked.findings.append(Finding(LOW, "끝의 `/`가 없는 주소는 막지 않음", ends, "`/internal/`로 막으면 `/internal`에는 듣지 않습니다. 프로그램에 그 주소가 있으면 그대로 열립니다.", "`/` 없이 적거나, 두 가지를 함께 적습니다."))
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))


SAMPLE = """\
GET /Admin/ HTTP/1.1

server {
    listen 80;

    location = /admin {
        deny all;
    }
    location /internal/ {
        return 403;
    }
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
"""


def register(app):
    @app.route("/tools/route", methods=["GET", "POST"])
    def route_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_route(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("route_tool.html", looked=looked, error=error, text=text)
