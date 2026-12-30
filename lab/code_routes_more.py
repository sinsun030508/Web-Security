"""주소 목록에서 Go, C#(ASP.NET), Next.js의 코드를 읽는다."""

import re
from bisect import bisect_right
from pathlib import PurePosixPath

from lab.code_other import drop_comments, split_args
from lab.code_routes import closing, is_guard, join, js_name

GO_ROUTE = re.compile(r"((?:\b(?!(?:Header|Query|URL|client|cache|params)\b)\w{1,40}|\bWith\([^()\n]{0,200}\)))\s{0,3}\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Any|Handle|HandleFunc|Method|MethodFunc)\(\s{0,20}(?=[\"`]|http\.Method)")
GO_GROUP = re.compile(r"\b(\w{1,40})\s{0,3}:?=\s{0,3}(\w{1,40})\.Group\(")
GO_COMBO = re.compile(r"\b\w{1,40}\.Combo\(\s{0,5}(?=[\"`])")
GO_CHAIN = re.compile(r"\s*\.\s*(Get|Post|Put|Patch|Delete)\(")
GO_BLOCK = re.compile(r"\b\w{1,40}\.(?:Route|Group)\(\s{0,5}(?=[\"`]|func\b)")
GO_USE = re.compile(r"\b(\w{1,40})\.Use\(")
GO_NEEDS = re.compile(r"(?:^|\.)(?:req|require|must|ensure|with)[A-Z]?\w{0,30}(?:Token|Writer|Access|Session|User|ApiKey)$")
GO_INSIDE = re.compile(r"Status(?:Unauthorized|Forbidden)|\b(?:\w{0,30}(?:Current|Session|Authenticated)\w{0,10}User\w{0,20}|\w{0,30}UserFrom\w{0,20}|require\w{0,20}(?:User|Auth|Admin|Login)\w{0,20}|check\w{0,20}(?:Auth|Perm|Admin)\w{0,20}|IsAdmin|GetSession|VerifyToken|ParseWithClaims)\(|\.(?:Get|MustGet)\(\s{0,3}\"(?:user\w{0,20}|claims|uid|member\w{0,10})\"\)|\bctx\.User\b", re.I)


def starts_of(text):
    return [0, *(m.end() for m in re.finditer("\n", text))]


def go_guard(arg):
    """미들웨어로 넘긴 이름. auth.Required()처럼 부른 것과 requireLogin(handler)처럼 감싼 것도 읽는다."""
    m = re.match(r"\s*([\w.]{1,100})\s*(\(?)", arg)
    if not m or m[1] == "func":
        return ""
    return m[1] if is_guard(m[1]) or GO_NEEDS.search(m[1]) else ""


def read_go(texts, out):
    bodies = [(name, drop_comments(text, "go")) for name, text in texts]
    functions = {}
    for _name, text in bodies:
        for m in re.finditer(r"^func\s+(?:\([^()\n]{1,100}\)\s*)?(\w{1,100})\s*\(", text, re.M):
            functions.setdefault(m[1], (text, m.start(), m.end()))

    def inside(name):
        text, start, end = functions.get(name, ("", 0, 0))
        if not text:
            return None
        found = GO_INSIDE.search(text[start:closing(text, text.find("{", end))][:12_000])
        return f"{name} 안의 {found.group().rstrip('(')}" if found else ""

    for name, text in bodies:
        if not re.search(r"net/http|gin|echo|chi|fiber|mux|macaron|flamego|HandleFunc", text):
            continue
        starts, groups, blocks = starts_of(text), {}, []
        uses = [(m.start(), m[1], g) for m in GO_USE.finditer(text) for g in [next(filter(None, map(go_guard, split_args(text, m.end()))), "")] if g]
        for m in GO_GROUP.finditer(text):
            args = split_args(text, m.end())
            path = re.fullmatch(r"\s*[\"`]([^\"`]*)[\"`]\s*", args[0]) if args else None
            above, guard = groups.get(m[2], ("", ""))
            groups[m[1]] = (above + (path[1] if path else ""), next(filter(None, map(go_guard, args[1:])), "") or guard)
        for m in GO_BLOCK.finditer(text):
            path = re.match(r"\s*[\"`]([^\"`\n]*)[\"`]\s*,", text[m.end():m.end() + 300])
            func = re.match(r"[^\n]{0,300}?\bfunc\s*\([^)\n]{0,100}\)\s*\{", text[m.end():m.end() + 500])
            if not func:
                continue
            brace = m.end() + func.end() - 1
            end = closing(text, brace)
            rest = split_args(text, end + 1) if text[end:end + 1] == "," else []
            blocks.append((brace, end, path[1] if path else "", next(filter(None, map(go_guard, rest)), "")))

        def add(m, at, owner, verb, args):
            size = len(",".join(args))
            method = "모두" if verb in ("Any", "Handle", "HandleFunc") else verb.upper()
            if verb in ("Handle", "Method", "MethodFunc") and len(args) > 2:
                method, args = args[0].strip(" \"\n\t").replace("http.Method", "").upper(), args[1:]
            path = re.fullmatch(r"\s*[\"`](?:([A-Z]{3,7}) +)?(?:[\w.-]+)?(/[^\"`\n]*|)[\"`]\s*", args[0]) if len(args) > 1 else None
            if not path or path[2] == "" and owner not in groups and not any(b[0] < at < b[1] for b in blocks):
                return
            method = path[1] or method
            tail = text[m.end() + size:][:200]
            if chained := re.match(r"\s*\)\s*\.Methods\(([^)]{1,100})\)", tail):
                method = ", ".join(re.findall(r"[A-Z]{3,7}", chained[1].replace("http.Method", "").upper())) or method
            within = [b for b in blocks if b[0] < at < b[1]]
            handlers = [a.strip() for a in args[1:]]
            last = handlers[-1]
            called = re.match(r"[\w.]+", last)
            plain = [h for h in handlers[:-1]] + ([last] if re.match(r"[\w.]+\s*\(", last) else [])
            seen = next(filter(None, map(go_guard, plain)), "") or (go_guard(owner[5:]) if owner.startswith("With(") else "")
            if not seen and owner in groups and groups[owner][1]:
                seen = f"{owner} 묶음의 {groups[owner][1]}"
            if not seen:
                def reach(spot):  # 이 줄을 둘러싼 묶음 안에서 부른 Use만 걸린다
                    around = [b for b in blocks if b[0] < spot < b[1]]
                    return all(b in within for b in around)
                seen = next((f"위의 {o}.Use({g})" for spot, o, g in uses if spot < at and (o == owner or within and o in ("r", "m")) and reach(spot)), "") or next((f"묶음의 {b[3]}" for b in reversed(within) if b[3]), "")
            hint = ""
            if not seen:
                names = re.findall(r"[\w.]+", last)[:4] if "(" in last and not last.startswith("func") else [called[0]] if called and not last.startswith("func") else []
                results = [inside(n.rsplit(".", 1)[-1]) for n in names]
                seen = next(filter(None, results), "")
                if last.startswith("func") and (found := GO_INSIDE.search(last)):
                    seen = f"함수 안의 {found.group().rstrip('(')}"
                hint = "" if seen or last.startswith("func") or any(r is not None for r in results) else "처리하는 함수가 다른 곳에 있어 그 안은 보지 못했습니다."
            full = join(*(b[2] for b in within), groups.get(owner, ("", ""))[0], path[2])
            out.add(method, full, name, bisect_right(starts, at), called[0] if called and called[0] != "func" else "그 자리의 함수", seen, hint)

        for m in GO_ROUTE.finditer(text):
            add(m, m.start(), m[1], m[2], split_args(text, m.end()))
        for m in GO_COMBO.finditer(text):
            first, at = split_args(text, m.end()), m.end()
            at += len(",".join(first)) + 1
            while chain := GO_CHAIN.match(text, at):
                args = split_args(text, chain.end())
                add(chain, chain.start(1), "", chain[1], [*first, *args])
                at = chain.end() + len(",".join(args)) + 1


CS_HTTP = re.compile(r"\[\s{0,3}(?:[\w()\", ]{0,80},\s{0,3})?Http(Get|Post|Put|Patch|Delete)\b(?:\(\s{0,3}(?:@?\"([^\"\n]{0,200})\")?)?")
CS_MAP = re.compile(r"\b(\w{1,40})\s{0,3}\.Map(Get|Post|Put|Patch|Delete)(?:<[^<>\n]{0,100}>)?\(")
CS_GROUP = re.compile(r"\b(\w{1,40})\s{0,3}=\s{0,3}(\w{1,40})\.MapGroup\(\s{0,3}\$?\"([^\"\n]{0,200})\"\s{0,3}\)([^;]{0,600})")
CS_CLASS = re.compile(r"\bclass\s+(\w{1,100})(?:\([^()]{0,1000}\))?(?:\s*:\s*([\w.<>, \n]{1,300}))?")
CS_INSIDE = re.compile(r"\bUser\??\.(?:Identity|Claims|FindFirst\w{0,10}|IsInRole)|\b(?:Unauthorized|Forbid|Challenge)\(|_?userManager\.GetUser\w{0,10}\(|GetUserId\(|Session\.Get\w{0,10}\(|IAuthorizationService|AuthorizeAsync\(|ClaimsPrincipal\b|Status40[13]\w{0,20}", re.I)
CS_LOCK, CS_OPEN = re.compile(r"\[[^\]\n]{0,200}\b(\w{0,30}Authorize\w{0,30})"), re.compile(r"\bAllowAnonymous\b")


def role_of(head, lock):
    """`[Authorize(Roles = "admin")]`에서 괄호 안의 것."""
    m = re.match(r"\([^()\[\]\n]{1,120}\)", head[lock.end():])
    return m[0] if m else ""


def read_cs(texts, out):
    bodies = [(name, drop_comments(text, "cs")) for name, text in texts]
    whole, classes = "", {}
    for _name, text in bodies:
        if re.search(r"FallbackPolicy|new\s+AuthorizeFilter|MapControllers\(\)\s*\.RequireAuthorization", text):
            whole = "모든 주소에 거는 기본 정책"
        for m in CS_CLASS.finditer(text):
            before = text[max(text.rfind("}", 0, m.start()), text.rfind(";", 0, m.start()), 0):m.start()]
            route = re.search(r"\bRoute\(\s*@?\"([^\"\n]*)\"", before)
            lock = CS_LOCK.search(before)
            classes.setdefault(m[1], (lock[1] if lock else "", route[1] if route else None, re.split(r"[<,\s]", (m[2] or "").strip())[0].rsplit(".", 1)[-1]))

    def climb(cls, at, depth=0):
        """이 클래스나 물려받은 클래스에 적힌 것."""
        if cls not in classes or depth > 5:
            return None
        return classes[cls][at] or climb(classes[cls][2], at, depth + 1)

    for name, text in bodies:
        starts = starts_of(text)
        tops = [(m.start(), m[1]) for m in CS_CLASS.finditer(text)]
        actions = list(CS_HTTP.finditer(text))
        for n, m in enumerate(actions):
            following = actions[n + 1].start() if n + 1 < len(actions) else len(text)
            cls = next((c for at, c in reversed(tops) if at < m.start()), "")
            top = next((at for at, c in tops if c == cls), 0)
            low, high = max(0, top, m.start() - 2000), m.end() + 2000  # 꾸밈말은 가까이에 있다
            begin = max(low, text.rfind("}", low, m.start()), text.rfind(";", low, m.start()), text.find("{", top, m.start()))
            brace = min((at for at in (text.find("{", m.end(), high), text.find("=>", m.end(), high)) if at >= 0), default=min(high, len(text)))
            head = text[begin:brace]
            method = re.search(r"\b(\w{1,100})\s*\((?![^\[\]]{0,300}\]\s*(?:\[|public|private|internal|protected))", text[m.end():brace][re.search(r"public\b|$", text[m.end():brace]).start():])
            action = method[1] if method else ""
            end = closing(text, brace) if text[brace:brace + 1] == "{" else text.find(";", brace)
            if following < brace:  # 한 함수에 [HttpGet]을 여럿 붙인 것
                following = end if end > 0 else following
            body = CS_INSIDE.search(text[m.end():min(end if end > 0 else following, following, m.end() + 12_000)])
            lock = CS_LOCK.search(head)
            seen = "" if CS_OPEN.search(head) else f"[{lock[1]}{role_of(head, lock)}]" if lock else f"{cls}의 [{climb(cls, 0)}]" if climb(cls, 0) else whole or (f"함수 안의 {body.group().rstrip('(')}" if body else "")
            local = m[2] or next(iter(re.findall(r"\bRoute\(\s*@?\"([^\"\n]*)\"", head)), "")
            path = local.lstrip("~") if local.startswith(("/", "~/")) else join(climb(cls, 1) or "", local) if climb(cls, 1) else join(re.sub(r"Controller$", "", cls), local or action)
            path = path.replace("[controller]", re.sub(r"Controller$", "", cls)).replace("[action]", action)
            out.add(m[1].upper(), path, name, bisect_right(starts, m.start()), f"{cls}.{action}", seen, "로그인 없이 열도록 `[AllowAnonymous]`를 붙였습니다." if CS_OPEN.search(head) else "")
        groups = {}
        for m in CS_GROUP.finditer(text):
            above = groups.get(m[2], ("", False))
            groups[m[1]] = (above[0] + "/" + m[3].strip("/"), "RequireAuthorization" in m[4] or above[1])
        for m in CS_MAP.finditer(text):
            args = split_args(text, m.end())
            path = re.fullmatch(r"\s*\$?@?\"([^\"\n]*)\"\s*", args[0]) if len(args) > 1 else None
            if not path:
                continue
            after = m.end() + len(",".join(args))
            stop = text.find(";", after)
            chain = text[after:stop if stop > 0 else None][:1500]
            prefix, locked = groups.get(m[1], ("", False))
            handler, open_ = ",".join(args[1:]), CS_OPEN.search(chain + ",".join(args[1:])[:500])
            lock, body = CS_LOCK.search(handler[:500]), CS_INSIDE.search(handler)
            seen = "" if open_ else "RequireAuthorization()" if "RequireAuthorization" in chain else f"[{lock[1]}]" if lock else f"{m[1]} 묶음의 RequireAuthorization()" if locked else whole or (f"함수 안의 {body.group().rstrip('(')}" if body else "")
            out.add(m[2].upper(), join(prefix, path[1]), name, bisect_right(starts, m.start()), js_name(args[1]) or "그 자리의 함수", seen)


NEXT_FILE = re.compile(r"(?:^|/)(?:src/)?app/(?:(.*)/)?route\.[jt]sx?$|(?:^|/)pages/(api/.+)\.[jt]sx?$")
NEXT_EXPORT = re.compile(r"^export\s+(?:async\s+)?(?:function\s+|const\s+)(\w{1,100})", re.M)
NEXT_INSIDE = re.compile(r"\b(?:auth|getServerSession|getSession|currentUser|getUser|getCurrentUser|requireUser|requireAuth|requireAdmin|requireSession|verifySession|validateRequest|getToken|getIronSession|withAuth|constructEvent|checkAuth\w{0,20}|assert\w{0,20}(?:User|Auth|Admin)\w{0,10})\s{0,3}\(|status:\s{0,3}40[13]\b|status\(\s{0,3}40[13]\b|\breq\.session\b|\bjwtVerify\(", re.I)


def read_next(texts, out):
    guarded = False
    for name, text in texts:
        path = PurePosixPath(name.replace("\\", "/"))
        body = drop_comments(text, "js")
        spot, actions = NEXT_FILE.search(str(path)), re.match(r"\s*[\"']use server[\"']", body)
        if re.fullmatch(r"(?:middleware|proxy)\.[jt]s", path.name) and re.search(r"next/server|NextRe", body):
            guarded = guarded or bool(NEXT_INSIDE.search(body) or re.search(r"cookies|authorization|token|session", body, re.I))
        if not spot and not actions:
            continue
        starts, exports = starts_of(body), list(NEXT_EXPORT.finditer(body))
        url = join(*(p for p in re.sub(r"/index$", "", spot[1] or spot[2] or "").split("/") if not re.fullmatch(r"\(.*\)|@.*", p))) if spot else ""
        if spot and spot[2]:
            found = NEXT_INSIDE.search(body)
            out.add("모두", url, name, 1, "handler", f"파일 안의 {found.group().rstrip('( ')}" if found else "")
            continue
        for n, m in enumerate(exports):
            if spot and m[1] not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                continue
            part = body[m.start():exports[n + 1].start() if n + 1 < len(exports) else None][:12_000]
            found = NEXT_INSIDE.search(part)
            seen = f"함수 안의 {found.group().rstrip('( ')}" if found else ""
            if not seen and (called := next((c for c in re.findall(r"\b(\w{3,60})\s{0,3}\(", part) if is_guard(c) and c != m[1] and not re.search(r"sign|update|create|reset|log|type|url|error|status|redirect|format", c, re.I)), "")):
                seen = f"함수 안의 {called}()"
            out.add(m[1] if spot else "POST", url if spot else f"서버 액션 {m[1]}", name, bisect_right(starts, m.start()), m[1], seen, "" if spot or seen else "화면에 단추가 없어도 누구나 직접 부를 수 있습니다.")
    if guarded:
        out.notes.append("Next.js의 `middleware`에서 로그인을 확인하는 것으로 보입니다. 거기서만 막지 말고, 자료를 다루는 함수 안에서도 확인하세요. 표에는 함수 안에서 보이는 것만 적었습니다.")
