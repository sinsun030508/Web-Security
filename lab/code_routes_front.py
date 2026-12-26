"""주소 목록과 nginx 설정을 견준다: 앞단에서만 막은 주소와, 적는 모양을 바꾸면 막은 곳을 지나가는 주소를 찾는다."""

import re
from dataclasses import dataclass

from lab.code_conf import read_nginx
from lab.code_routes_use import example, loose
from lab.regex_check import judge

MAX_LOCATIONS = 300
STRICT = re.compile(r"\.(?:py|go)$", re.I)  # 끝의 /가 다르면 다른 주소로 본다


@dataclass
class Behind:
    route: object
    line: int  # 막는 줄
    where: str  # location에 적은 것
    how: str
    detours: list  # [(다르게 적은 주소, 걸리는 location, 그 줄)]


def says_no(rule):
    """이 묶음이 아무나 들이지 않는지. 막는 방법을 돌려준다."""
    for r in rule.rules:
        words = " ".join(r.args)
        if r.name == "deny" and words == "all":
            return "deny all"
        if r.name in ("auth_basic", "auth_request") and words != "off":
            return r.name
        if r.name == "auth_jwt" and words != "off":
            return r.name
        if r.name == "return" and r.args[:1] and r.args[0] in ("401", "403", "404", "444"):
            return f"return {r.args[0]}"
    return ""


def closed_by(rule, method):
    """위쪽 묶음에 적은 것도 물려받는다. 안에서 다시 적으면 안의 것을 쓴다."""
    for r in rule.all("limit_except"):
        if method not in r.args and says_no(r):
            return f"limit_except {' '.join(r.args)}"
    while rule and rule.name:
        if how := says_no(rule):
            return how
        if any(r.name in ("allow", "deny") for r in rule.rules) or any(r.name in ("auth_basic", "auth_request") for r in rule.rules):
            return ""
        rule = rule.parent
    return ""


class Picker:
    """nginx가 location을 고르는 차례대로 고른다: =, 가장 긴 앞부분(^~이면 끝), 적힌 차례의 정규식, 가장 긴 앞부분."""

    def __init__(self):
        self.patterns = {}

    def matches(self, rule, path):
        if id(rule) not in self.patterns:
            text, flags = rule.args[1], re.I if rule.args[0] == "~*" else 0
            try:
                risk = judge(text[:301], flags)
                safe = len(text) <= 300 and not risk.exponential and risk.level != "알 수 없음"
                self.patterns[id(rule)] = re.compile(text, flags) if safe else None
            except (re.error, ValueError, OverflowError, RecursionError):
                self.patterns[id(rule)] = None
        found = self.patterns[id(rule)]
        return bool(found and found.search(path))

    def pick(self, box, path):
        best, patterns = None, []
        for rule in box.all("location")[:MAX_LOCATIONS]:
            kind, written = (rule.args[0], rule.args[1]) if len(rule.args) > 1 else ("", rule.args[0] if rule.args else "")
            if kind == "=" and written == path:
                return rule
            if kind in ("~", "~*"):
                patterns.append(rule)
            elif kind in ("", "^~") and written.startswith("/") and path.startswith(written) and (not best or len(written) > len(best.args[-1])):
                best = rule
        inner = self.pick(best, path) if best and best.all("location") else None
        if inner and inner.args[0] in ("=", "~", "~*"):
            return inner
        if not (best and best.args[0] == "^~"):
            for rule in patterns:
                if self.matches(rule, path):
                    return (self.pick(rule, path) if rule.all("location") else None) or rule
        return inner or best


def other_ways(route):
    """프로그램은 같은 주소로 알아들을 수 있지만 글자는 다른 모양."""
    path = example(route.path)
    ways = []
    if loose(route) and re.search(r"[a-z]", path):
        first = re.search(r"[a-z]", path).start()
        ways.append(path[:first] + path[first].upper() + path[first + 1:])
    if not STRICT.search(route.file) and path != "/":
        ways.append(path + "/")
    return ways


def look(routes, text):
    """-> (막힌 주소, 서버 묶음의 수). 코드에서도 확인하는 주소는 돌아가더라도 막히므로 뺀다."""
    top = read_nginx(text)
    servers = [r for r in top.walk() if r.name == "server" and not r.args and r.all("location")]
    if not servers and top.all("location"):
        servers = [top]
    if not servers:
        raise ValueError("nginx 설정에서 `location`이 든 `server` 묶음을 찾지 못했습니다.")
    found = []
    for server in servers[:20]:
        picker = Picker()
        for route in routes:
            if route.guard or not route.path.startswith("/"):
                continue
            method = "POST" if route.method == "모두" else route.method.split(", ")[0]
            rule = picker.pick(server, example(route.path))
            how = closed_by(rule, method) if rule else ""
            if not how:
                continue
            detours = []
            for way in other_ways(route):
                other = picker.pick(server, way)
                if other is not rule and not closed_by(other or server, method):
                    detours.append((way, " ".join(other.args) if other else "(없음)", other.line if other else server.line))
            found.append(Behind(route, rule.line, " ".join(rule.args), how, detours))
    found.sort(key=lambda b: (not b.detours, b.route.rank))
    return found, len(servers)
