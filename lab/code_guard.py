"""권한 확인이 한 곳만 빠진 주소: 같은 파일의 비슷한 주소에는 있는 확인이 그 주소에만 없을 때 짚는다."""

import re
from bisect import bisect_right

LANGS = {"python", "js", "php", "go", "cs"}
ROUTES = re.compile(r"@\w{1,40}\.(?:get|post|put|patch|delete|route|api_route)\(|\b\w{1,40}\.(?:get|post|put|patch|delete|GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc)\(\s{0,5}[\"'`]|\bRoute::|\[Http(?:Get|Post|Put|Patch|Delete)\b", re.I)
ADMIN = re.compile(r"(?:^|/)(?:admin|manage|manager|management|backoffice|staff|internal)(?:/|$)", re.I)
STAFF = re.compile(r"admin|staff|superuser", re.I)
LOGIN = re.compile(r"/(?:log-?in|log-?out|sign-?in|sign-?out|session|auth|forgot|reset|health|status|static|assets?)(?:/|$)", re.I)
INHERITS = re.compile(r"\bclass\s+\w{0,80}Controller\b[^:{;]{0,600}:\s*(?!(?:[\w.]{0,60}\.)?Controller(?:Base)?\b)\w")  # 물려받은 클래스에 [Authorize]가 있을 수 있다
FILES = {"python": "a.py", "js": "a.js", "php": "a.php", "go": "a.go", "cs": "a.cs"}


def add_guards(text, out):
    from lab.code_routes import find_routes  # 그 파일이 서버 코드 검사를 쓴다
    if not ROUTES.search(text) or not re.search(r"admin|manage|staff|internal", text, re.I):
        return
    every = sorted(find_routes([(FILES[out.lang], text)]).routes, key=lambda r: r.line)
    lines = [r.line for r in every]
    for spot, issue in list(out.found.items()):  # 관리자만 쓰는 주소는 누구의 자료든 볼 수 있어야 한다
        at = bisect_right(lines, issue.line) - 1
        if issue.key == "owner" and at >= 0 and STAFF.search(every[at].guard):
            del out.found[spot]
    if out.lang == "cs" and not INHERITS.search(text):
        add_siblings(every, out)
    routes = [r for r in every if ADMIN.search(r.path) and not LOGIN.search(r.path)]
    if not any(r.guard for r in routes):
        return
    for r in routes:
        if not r.guard and not r.hint:
            out.add("noguard", r.line, "중간", unsure=True)


def add_siblings(every, out):
    """같은 자료를 다루는 다른 주소는 관리자만 쓰는데, 고치거나 지우는 주소 하나에만 확인이 없는 것."""
    groups = {}
    for r in every:
        groups.setdefault(re.split(r"/[{*]", r.path)[0].rstrip("/").lower(), []).append(r)
    for path, same in groups.items():
        locked = [r for r in same if STAFF.search(r.guard)]
        for r in same:
            if len(locked) >= 2 and not r.guard and not r.hint and r.method in ("POST", "PUT", "PATCH", "DELETE") and not LOGIN.search(path):
                out.add("noguard", r.line, "중간", unsure=True)
