"""주소 목록 쓰기: 접속 기록과 견주고, 로그인하지 않은 채로 불러 보는 테스트 코드를 만든다. 테스트는 보여 주기만 하고 돌리지 않는다."""

import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass, field

from lab.access_log import Reader
from lab.docker_log import unwrap, web_rows
from lab.log_check import MAX_LINES, MAX_LOG, to_entry
from lab.pcap_base import clean

ANY_CASE = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".cs")  # 익스프레스와 ASP.NET은 대문자와 소문자를 같은 주소로 본다
NEXT = re.compile(r"(?:^|/)(?:app/(?:.*/)?route|pages/api/.+)\.[jt]sx?$")
PLACE = re.compile(r"[<{:*\[(]|#\{")
REST = re.compile(r"<path:|\*\*|^\*|\[\.\.\.|\{\*|\.\*|\.\+")
FILE = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|txt|xml|webmanifest|mp4|pdf)$", re.I)
MAX_TESTS = 200


def parts(path):
    return [p for p in path.split("/") if p]


def loose(route):
    """대문자와 소문자를 같은 주소로 알아들을 수 있는 프로그램인지. Next.js의 폴더 주소는 구별한다."""
    return route.file.lower().endswith(ANY_CASE) and not NEXT.search(route.file)


def kind(part):
    """주소 한 칸: 글자 그대로면 그 글, 바뀌는 자리면 None, 나머지 전부면 ..."""
    return ... if REST.search(part) else None if PLACE.search(part) else part


class Finder:
    """주소가 많아도 빠르게 찾도록 칸마다 갈라지는 나무로 담는다."""

    def __init__(self, routes):
        self.top = {}
        for route in routes:
            if not route.path.startswith("/") or "서버 액션" in route.path:
                continue
            spot = self.top
            for part in parts(route.path):
                k = kind(part)
                spot = spot.setdefault(k.lower() if isinstance(k, str) else k, {})
                if k is ...:
                    break
            spot.setdefault("", []).append(route)

    def find(self, method, path):
        """-> (주소, 코드에 적힌 것과 다른 모양인가)"""
        asked = parts(path)
        for route in self.walk(self.top, [p.lower() for p in asked], 0):
            if route.method != "모두" and ("GET" if method == "HEAD" else method) not in route.method.split(", "):
                continue
            written = [kind(p) for p in parts(route.path)]
            other_case = any(isinstance(w, str) and w != a for w, a in zip(written, asked, strict=False))
            if other_case and not loose(route):
                continue
            return route, other_case or "//" in path
        return None, False

    def walk(self, spot, asked, at):
        if at == len(asked):
            yield from spot.get("", ())
        elif at < 30:
            if asked[at] in spot:
                yield from self.walk(spot[asked[at]], asked, at + 1)
            if None in spot:
                yield from self.walk(spot[None], asked, at + 1)
        if ... in spot:
            yield from spot[...].get("", ())


@dataclass
class Use:
    route: object
    calls: int = 0
    passed: int = 0
    clients: Counter = field(default_factory=Counter)
    lines: list = field(default_factory=list)
    odd: list = field(default_factory=list)  # 코드에 적힌 것과 다른 모양으로 부른 주소

    @property
    def who(self):
        return [ip for ip, _count in self.clients.most_common(3)]


@dataclass
class Compared:
    total: int
    uses: list  # 확인이 보이지 않는 주소 가운데 불린 곳
    odd: list  # 다른 모양으로 부른 요청이 있는 모든 주소
    unknown: list  # (방법, 주소, 횟수): 성공했는데 코드에서 찾지 못한 주소
    quiet: int  # 확인이 보이지 않지만 한 번도 불리지 않은 주소


def compare(routes, text):
    from lab.code_routes import UNSEEN  # 그 파일이 이 파일의 것을 쓴다
    finder, reader = Finder(routes), Reader()
    uses, unknown, total, seen = {}, Counter(), 0, {}
    for no, row in enumerate(unwrap(text, web_rows)[:MAX_LOG].splitlines()[:MAX_LINES], 1):
        try:
            found = reader.read(row)
            if not found:
                continue
            ipaddress.ip_address(found[2])
            e = to_entry(no, found, reader.who, reader.action)
        except ValueError:
            continue
        total += 1
        key = (e.method, e.path)
        if key not in seen:
            seen[key] = finder.find(*key)
        route, odd = seen[key]
        passed = 200 <= e.status < 400
        if route is None:
            if passed and e.status != 304 and not FILE.search(e.path):
                unknown[clean(e.method, 10), clean(re.sub(r"(?<=/)\d+(?=/|$)", "…", e.path), 120)] += 1
            continue
        use = uses.setdefault(id(route), Use(route))
        use.calls += 1
        use.passed += passed
        use.clients[e.client] += 1
        if len(use.lines) < 3 and (passed or not use.passed):
            use.lines.append(no)
        if odd and len(use.odd) < 5:
            use.odd.append((no, e.client, clean(e.path, 120), e.status))
    if not total:
        raise ValueError("접속 기록으로 읽을 수 있는 줄이 없습니다. nginx, Apache, IIS, AWS의 기본 형식 기록을 넣어 주세요.")
    unsure = [r for r in routes if r.state == UNSEEN or r.rank == 0]
    called = [uses[id(r)] for r in unsure if id(r) in uses]
    called.sort(key=lambda u: (u.route.rank, not u.passed, -u.passed, -u.calls))
    return Compared(total, called, [u for u in uses.values() if u.odd], [(m, p, n) for (m, p), n in unknown.most_common(15)], len(unsure) - len(called))


def example(path):
    """바뀌는 자리에 1을 넣은 주소."""
    return "/" + "/".join(p if kind(p) is not None and kind(p) is not ... else "1" for p in parts(path))


PYTEST = '''\
# tests/test_login_needed.py
# 테스트용 데이터베이스에서만 돌리세요. 막혀 있지 않은 주소는 정말로 실행됩니다.
import pytest

# 누구나 봐도 되는 주소는 이 목록에서 지웁니다. 바뀌는 자리에는 1을 넣었습니다.
NEEDS_LOGIN = [
{rows}
]


@pytest.mark.parametrize("method, path", NEEDS_LOGIN)
def test_needs_login(client, method, path):  # client는 로그인하지 않은 테스트 클라이언트
    reply = client.{call}
    to_login = reply.status_code in (301, 302, 303, 307) and "login" in {where}
    assert reply.status_code in (401, 403) or to_login, f"{{method}} {{path}} -> {{reply.status_code}}"
'''
OWNER_PYTEST = '''\
# tests/test_not_mine.py
# 테스트용 데이터베이스에 회원 두 명(alice, bob)을 만들어 두고 돌립니다.
import pytest

# bob의 것의 번호로 바꿔 적습니다. alice의 번호를 적으면 뜻이 없는 테스트가 됩니다.
BOBS = {{
{numbers}
}}
# 모두가 함께 보는 자료의 주소는 이 목록에서 지웁니다.
NOT_MINE = [
{rows}
]


def login(client, name):
    client.post("/login", data={{"name": name, "pw": name + "-pass"}})  # 내 사이트의 로그인에 맞게 고칩니다


@pytest.mark.parametrize("method, path", NOT_MINE)
def test_other_members_things_are_closed(client, method, path):
    login(client, "alice")
    reply = client.{call}
    assert reply.status_code in (401, 403, 404), f"alice가 {{method}} {{path}} -> {{reply.status_code}}"


@pytest.mark.parametrize("path", [path for method, path in NOT_MINE if method == "GET"])
def test_bob_can_see_his_own(client, path):  # 번호를 잘못 적어 404가 온 것은 아닌지 확인한다
    login(client, "bob")
    reply = client.get(path.format(**BOBS))
    assert reply.status_code == 200, f"bob이 {{path}} -> {{reply.status_code}}"
'''
OWNER_NODE = '''\
// tests/not-mine.test.mjs   실행: node --test tests/not-mine.test.mjs
// 테스트용 데이터베이스에 회원 두 명(alice, bob)을 만들어 두고 돌립니다.
import test from "node:test";
import assert from "node:assert/strict";

const BASE = "http://127.0.0.1:3000";
// bob의 것의 번호로 바꿔 적습니다. alice의 번호를 적으면 뜻이 없는 테스트가 됩니다.
const BOBS = {{
{numbers}
}};
// 모두가 함께 보는 자료의 주소는 이 목록에서 지웁니다.
const NOT_MINE = [
{rows}
];

async function login(name) {{  // 내 사이트의 로그인에 맞게 고칩니다
  const reply = await fetch(BASE + "/login", {{ method: "POST", redirect: "manual", body: new URLSearchParams({{ name, pw: name + "-pass" }}) }});
  return {{ cookie: reply.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ") }};
}}

const fill = (path) => BASE + path.replace(/{{(\\w+)}}/g, (_all, name) => BOBS[name]);

for (const [method, path] of NOT_MINE) {{
  test(`alice는 ${{method}} ${{path}} 로 bob의 것에 닿지 못한다`, async () => {{
    const reply = await fetch(fill(path), {{ method, redirect: "manual", headers: await login("alice") }});
    assert.ok([401, 403, 404].includes(reply.status), `응답 ${{reply.status}}`);
    if (method !== "GET") return;
    const mine = await fetch(fill(path), {{ redirect: "manual", headers: await login("bob") }});
    assert.equal(mine.status, 200, "bob도 볼 수 없습니다. 번호를 확인하세요");
  }});
}}
'''
NODE = '''\
// tests/login-needed.test.mjs   실행: node --test tests/login-needed.test.mjs
// 테스트용 데이터베이스로 켠 서버에만 쓰세요. 막혀 있지 않은 주소는 정말로 실행됩니다.
import test from "node:test";
import assert from "node:assert/strict";

const BASE = "http://127.0.0.1:3000";
// 누구나 봐도 되는 주소는 이 목록에서 지웁니다. 바뀌는 자리에는 1을 넣었습니다.
const NEEDS_LOGIN = [
{rows}
];

for (const [method, path] of NEEDS_LOGIN) {{
  test(`${{method}} ${{path}} 는 로그인해야 한다`, async () => {{
    const reply = await fetch(BASE + path, {{ method, redirect: "manual" }});
    const toLogin = reply.status >= 300 && reply.status < 400 && /login|signin/i.test(reply.headers.get("location") ?? "");
    assert.ok([401, 403].includes(reply.status) || toLogin, `응답 ${{reply.status}}`);
  }});
}}
'''


def named(path):
    """바뀌는 자리를 {이름}으로 적은 주소와 그 이름들. 이름을 모르는 자리가 있으면 빈 글."""
    out, names = [], []
    for part in parts(path):
        if kind(part) is None:
            m = re.fullmatch(r"<(?:\w+:)?(\w+)>|:(\w+)|\{(\w+)(?:\W[^{}]*)?\}|\[(\w+)\]", part)
            if not m:
                return "", []
            names.append(next(filter(None, m.groups())))
            part = "{" + names[-1] + "}"
        elif kind(part) is ...:
            return "", []
        out.append(part)
    return "/" + "/".join(out), names


@dataclass
class Changed:
    lost: list  # [(예전, 지금)] 확인이 사라진 주소
    fresh: list  # 새로 생겼는데 확인이 보이지 않는 주소
    added: int  # 새로 생긴 주소
    gone: list  # 없어진 주소
    fixed: list  # 확인이 새로 붙은 주소


def difference(old, new):
    """바뀌는 자리의 이름만 달라진 것은 같은 주소로 본다."""
    def spot(route):
        return route.method, "/".join("*" if kind(p) is None else "**" if kind(p) is ... else p for p in route.path.split("/"))
    before, now = {}, {}
    for box, routes in ((before, old), (now, new)):
        for r in routes:
            box.setdefault(spot(r), r)
    both = [(before[k], r) for k, r in now.items() if k in before]
    added = [r for k, r in now.items() if k not in before]
    return Changed([(a, b) for a, b in both if a.guard and not b.guard], sorted((r for r in added if not r.guard), key=lambda r: r.rank), len(added),
                   [r for k, r in before.items() if k not in now], [(a, b) for a, b in both if b.guard and not a.guard])


def make_tests(found, texts=()):
    """-> [(이름, 코드)]. 파이썬 코드가 있으면 pytest를 먼저 보여 준다."""
    from lab.code_routes import OPEN
    picked = [r for r in found.routes if r.state != OPEN or r.rank == 0]
    picked = [r for r in picked if r.path.startswith("/") and not re.search(r"[\\^$\"'`\s]", example(r.path))]
    rows = list(dict.fromkeys(("GET" if r.method == "모두" else r.method.split(", ")[0], example(r.path)) for r in picked))[:MAX_TESTS]
    if not rows:
        return []
    python = any(r.file.endswith(".py") for r in picked)
    whole = [text for name, text in texts if name.endswith(".py")]
    call = "open(path, method=method)"  # Flask
    if any(re.search(r"\burlpatterns\b", text) for text in whole):
        call = "generic(method, path)"
    elif any(re.search(r"\bfrom fastapi\b", text) for text in whole):
        call = "request(method, path, follow_redirects=False)"
    where = 'reply.headers.get("Location", "")'
    out = [("어느 언어로 만든 서버든 쓸 수 있는 Node 테스트", NODE.format(rows="\n".join(f"  [{json.dumps(m)}, {json.dumps(p, ensure_ascii=False)}]," for m, p in rows)))]
    if python:
        out.insert(0, ("pytest", PYTEST.format(rows="\n".join(f"    ({json.dumps(m)}, {json.dumps(p, ensure_ascii=False)})," for m, p in rows), call=call, where=where)))
    mine = [(r, *named(r.path)) for r in picked if not re.search(r"admin|manage|internal|staff", r.path, re.I)]
    mine = [(("GET" if r.method == "모두" else r.method.split(", ")[0]), path, names) for r, path, names in mine if names]
    if mine:
        numbers = list(dict.fromkeys(n for _m, _p, names in mine for n in names))[:40]
        rows = list(dict.fromkeys((m, p) for m, p, names in mine if set(names) <= set(numbers)))[:MAX_TESTS]
        if python:
            out.append(("남의 번호를 넣어 보는 pytest", OWNER_PYTEST.format(numbers="\n".join(f'    "{n}": 1002,' for n in numbers), rows="\n".join(f"    ({json.dumps(m)}, {json.dumps(p, ensure_ascii=False)})," for m, p in rows),
                                                                call=call.replace("path,", "path.format(**BOBS),").replace("path)", "path.format(**BOBS))"))))
        out.append(("남의 번호를 넣어 보는 Node 테스트", OWNER_NODE.format(numbers="\n".join(f"  {n}: 1002," for n in numbers), rows="\n".join(f"  [{json.dumps(m)}, {json.dumps(p, ensure_ascii=False)}]," for m, p in rows))))
    return out
