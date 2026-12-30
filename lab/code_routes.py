"""주소 목록: 코드에서 주소(라우트)를 모두 뽑아, 주소마다 로그인이나 권한을 확인하는 곳이 보이는지 표로 보여 준다.

한 줄씩 보는 코드 검사와 달리 '빠진 것'을 찾는다. 코드를 실행하지 않으므로, 보이지 않는다고 해서 꼭 없는 것은 아니다.

실행: python -m lab.code_routes 폴더
"""

import argparse
import ast
import csv
import io
import re
import struct
import sys
import textwrap
import warnings
import zipfile
import zlib
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from flask import Response, render_template, request

from lab.code_check import MAX_CODE, MAX_UPLOADS, MAX_ZIP_FILES, MAX_ZIP_TOTAL, SUFFIXES, TEST_FILE, find_files, guess_lang, skipped, suffix
from lab.code_other import blank, drop_comments, split_args
from lab.pcap_base import clean

LANGS = {"python", "js", "php", "java", "ruby", "go", "cs"}
ENDS = {"python": ".py", "js": ".js", "php": ".php", "java": ".java", "ruby": ".rb", "go": ".go", "cs": ".cs"}
MAX_ROUTES = 2000
SEEN, UNSEEN, OPEN = "보임", "보이지 않음", "열어 둘 만한 곳"
VERBS = ("get", "post", "put", "patch", "delete")
CHANGING = {"POST", "PUT", "PATCH", "DELETE", "모두"}
# 확인하는 함수나 미들웨어의 이름
GUARD = re.compile(r"login|log_?in|logged|validate_?(?:token|session|jwt|user)|auth|permission|perm_|role|admin|staff|member|owner|jwt|protect|session_?required|signed_?in|acl|policy|polic|scope|api_?key|token_?required|verify_?(?:token|user|session)|require_?user|current_?(?:\w{1,20}_)?user|get_?user|can[A-Z_]|restrict|passport", re.I)
NOT_GUARD = re.compile(r"csrf|allow_?any|allow_?anonymous|permit_?all|guest|optional|login_?exempt|public|author(?!i)|cache|rate_?limit|throttle|no_?auth|unauth|schema|obtain|profiler|no_admin|LoginView|LogoutView|^(?:set|store|log|clear|skip|load|track|init|generate|build|hide|redirect_if)_|login_allowed|allowed_login", re.I)
# 함수 안에서 직접 확인하는 모양
INSIDE = re.compile(r"current_user|request\.user\b|request\.auth\b|\bg\.user|session\s*(?:\[|\.get\()|get_jwt_identity|verify_jwt|is_authenticated|abort\(\s*40[13]\b|status(?:_code)?\s*=\s*40[13]\b|check_\w*(?:perm|auth|access|owner)|"
                    r"\breq\.(?:user|session|auth|isAuthenticated|currentUser)\b|\bstatus\(\s*40[13]\b|sendStatus\(\s*40[13]\b|jwt\.verify|res\.locals\.user|"
                    r"\bAuth::|\bauth\(\)|->user\(\)|\$this->(?:authorize|checkPermission|checkOwnablePermission|preventGuestAccess)\w*\(|Gate::|userCan\w*\(|abort\(\s*40[13]\b|"
                    r"SecurityContextHolder|\bPrincipal\b|@AuthenticationPrincipal|\bAuthentication\s+\w{1,40}\s*[,)]|HttpSession|getAttribute\(\s*\"\w*(?:user|login|member)|\bauthorize!?\b|\bcurrent_\w*user\b|\bguardian\b", re.I)
PUBLIC = re.compile(r"log-?in|log-?out|sign-?(?:in|up|on|out)|register|regist|oauth|\bsso\b|saml|forgot|reset|verif|confirm|captcha|callback|health|ping\b|status\b|robots|favicon|sitemap|static|assets?\b|well-known|about|contact|terms|privacy|docs?\b|setup|install|invit|activat|csp|metrics|manifest|opensearch|^/?$|index|home\b", re.I)
HOOK = re.compile(r"web-?hooks?\b|\bipn\b", re.I)


@dataclass
class Route:
    method: str
    path: str
    file: str
    line: int
    name: str
    guard: str = ""  # 확인하는 곳. 없으면 빈 글
    hint: str = ""

    @property
    def changes(self):
        return bool(set(self.method.split(", ")) & CHANGING)

    @property
    def state(self):
        if self.guard:
            return SEEN
        return OPEN if PUBLIC.search(self.path) or PUBLIC.search(self.name.rsplit(".", 1)[-1]) else UNSEEN

    @property
    def rank(self):
        """급한 차례: 0은 확인이 보이지 않는데 무언가를 바꾸거나 관리자용인 곳."""
        if self.state == SEEN:
            return 3
        admin = re.search(r"admin|manage|internal|staff", self.path + self.name, re.I)
        return 0 if admin or self.state == UNSEEN and self.changes else 1 if self.state == UNSEEN else 2


@dataclass
class Found:
    routes: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    files: int = 0
    unread: list = field(default_factory=list)

    def add(self, method, path, file, line, name, guard="", hint=""):
        if len(self.routes) < MAX_ROUTES:
            self.routes.append(Route(method, clean(path, 160), clean(file, 160), line, clean(name, 100), clean(guard, 120), hint))


def is_guard(name: str) -> bool:
    return bool(name) and bool(GUARD.search(name)) and not NOT_GUARD.search(name)


def join(*parts) -> str:
    return "/" + "/".join(p.strip("/") for p in parts if p and p.strip("/")) if any(parts) else "/"


class Python:
    """Flask, FastAPI, Django. 함수와 클래스를 모든 파일에서 이름으로 찾는다."""

    def __init__(self, texts, out):
        self.out, self.trees = out, {}
        for name, text in texts:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    self.trees[name] = ast.parse(textwrap.dedent(text))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                out.unread.append(clean(name, 160))
        self.classes, self.functions = {}, {}
        for tree in self.trees.values():
            for node in tree.body:
                if isinstance(node, ast.ClassDef):
                    self.classes.setdefault(node.name, node)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.functions.setdefault(node.name, node)
        self.everywhere = self.find_default()
        for name, tree in self.trees.items():
            self.read(name, tree)

    @staticmethod
    def dotted(node):
        while isinstance(node, ast.Call):
            node = node.func
        return ast.unparse(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""

    @staticmethod
    def word(node):
        return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""

    def find_default(self):
        """앱 전체에 걸린 확인: Django의 기본 권한과 미들웨어."""
        for tree in self.trees.values():
            for node in ast.walk(tree):
                if isinstance(node, ast.Dict):
                    for key, value in zip(node.keys, node.values):
                        if self.word(key) == "DEFAULT_PERMISSION_CLASSES" and "IsAuth" in ast.unparse(value):
                            return "설정의 DEFAULT_PERMISSION_CLASSES"
                elif isinstance(node, ast.Assign) and self.dotted(node.targets[0]) == "MIDDLEWARE" and "LoginRequiredMiddleware" in ast.unparse(node.value):
                    return "LoginRequiredMiddleware"
        return ""

    def names_in(self, nodes):
        for node in nodes:
            for n in ast.walk(node):
                if isinstance(n, ast.Name):
                    yield n.id
                elif isinstance(n, ast.Attribute):
                    yield n.attr

    def guard_of(self, function, extra=()):
        """장식자, 매개변수(Depends), 함수의 글 차례로 본다."""
        for decorator in function.decorator_list:
            name = self.dotted(decorator).rsplit(".", 1)[-1]
            found = next((n for n in [name, *self.names_in(getattr(decorator, "args", []) if name in ("method_decorator", "decorator") else [])] if is_guard(n)), "")
            if found:
                return f"@{found}"
        for node in [*function.args.defaults, *filter(None, function.args.kw_defaults), *(a.annotation for a in function.args.args + function.args.kwonlyargs if a.annotation), *extra]:
            for call in ast.walk(node):
                if isinstance(call, ast.Call) and self.dotted(call).rsplit(".", 1)[-1] in ("Depends", "Security"):
                    if found := next((n for n in self.names_in(call.args) if is_guard(n)), ""):
                        return f"Depends({found})"
        body = "\n".join(ast.unparse(node) for node in function.body[:60])[:20_000]
        found = INSIDE.search(body)
        return f"함수 안의 {found.group().strip()}" if found else ""

    def class_guard(self, name, depth=0):
        node = self.classes.get(name)
        if is_guard(name) and depth and node is None:
            return name
        if node is None or depth > 5:
            return ""
        for decorator in node.decorator_list:
            if found := next((n for n in self.names_in([decorator]) if is_guard(n)), ""):
                return f"@{found}"
        for item in node.body:
            if isinstance(item, ast.Assign) and self.dotted(item.targets[0]) in ("permission_classes", "decorators", "method_decorators", "permission_required"):
                words = list(self.names_in([item.value])) + [self.word(item.value)]
                if found := next((n for n in words if is_guard(n) or n.startswith("Is")), "") or (self.word(item.value) and "permission_required"):
                    return found
                if "AllowAny" in words:
                    return ""
            elif isinstance(item, ast.FunctionDef) and item.name in ("dispatch", "prepare", "initial", "test_func", "before_request", "setup"):
                if found := self.guard_of(item):
                    return found
        return next(filter(None, (self.class_guard(self.dotted(base).rsplit(".", 1)[-1], depth + 1) for base in node.bases)), "")

    def open_class(self, name):
        node = self.classes.get(name)
        return node is not None and any(isinstance(i, ast.Assign) and "AllowAny" in ast.unparse(i.value) for i in node.body)

    def view_guard(self, node):
        """Django의 urls.py에 적힌 뷰. login_required(뷰)처럼 감싸 두기도 한다."""
        if isinstance(node, ast.Call):
            name = self.dotted(node.func)
            if name.endswith(".as_view"):
                view = name.split(".")[-2]
                return view, self.class_guard(view) or ("" if self.open_class(view) else self.everywhere or self.methods_guard(view)), self.view_verbs(view)
            if is_guard(name.rsplit(".", 1)[-1]):
                inner = self.view_guard(node.args[0]) if node.args else (name, "", "")
                return inner[0], name.rsplit(".", 1)[-1], inner[2]
            if node.args:
                return self.view_guard(node.args[0])
        name = self.dotted(node).rsplit(".", 1)[-1]
        function = self.functions.get(name)
        verbs = ""
        if function is not None:
            for d in function.decorator_list:
                if self.dotted(d).endswith(("require_POST",)):
                    verbs = "POST"
                elif isinstance(d, ast.Call) and self.dotted(d).endswith(("api_view", "require_http_methods")) and d.args:
                    verbs = ", ".join(v.value for v in ast.walk(d.args[0]) if isinstance(v, ast.Constant) and isinstance(v.value, str))
            if not verbs:
                verbs = "GET, POST" if re.search(r"request\.(?:POST|FILES)\b|['\"]POST['\"]", ast.unparse(function)[:20_000]) else "GET"
        return name, (self.guard_of(function) if function is not None else "") or self.everywhere, verbs

    def view_verbs(self, name):
        node = self.classes.get(name)
        verbs = [i.name.upper() for i in node.body if isinstance(i, (ast.FunctionDef, ast.AsyncFunctionDef)) and i.name in VERBS] if node else []
        if not verbs and node:
            verbs = ["GET", "POST"] if re.search(r"Create|Update|Delete|Form", " ".join(map(self.dotted, node.bases))) else ["GET"]
        return ", ".join(verbs)

    def methods_guard(self, name):
        node = self.classes.get(name)
        methods = [i for i in node.body if isinstance(i, (ast.FunctionDef, ast.AsyncFunctionDef)) and i.name in VERBS] if node else []
        guards = [self.guard_of(m) for m in methods]
        return guards[0] if guards and all(guards) else ""

    def read(self, file, tree):
        prefixes, guards = {}, {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                kind = self.dotted(node.value).rsplit(".", 1)[-1]
                if kind in ("Blueprint", "APIRouter", "FastAPI", "APIBlueprint"):
                    keys = {k.arg: k.value for k in node.value.keywords}
                    target = self.dotted(node.targets[0])
                    prefixes[target] = self.word(keys.get("url_prefix")) or self.word(keys.get("prefix"))
                    if "dependencies" in keys and (found := next((n for n in self.names_in([keys["dependencies"]]) if is_guard(n)), "")):
                        guards[target] = f"{target} 전체의 Depends({found})"
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for d in node.decorator_list:
                    owner, _, last = self.dotted(d).rpartition(".")
                    if last in ("before_request", "before_app_request") and (found := self.guard_of(node)):
                        guards[owner] = f"{owner}.before_request의 {node.name} ({found.replace('함수 안의 ', '')})"
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.read_function(file, node, prefixes, guards)

        self.read_calls(file, tree, "")

    def read_calls(self, file, node, prefix, depth=0):
        """path("api/", include([...]))처럼 겹쳐 적은 주소는 앞부분을 이어 붙인다."""
        for child in ast.iter_child_nodes(node):
            inner = prefix
            if isinstance(child, ast.Call):
                self.read_call(file, child, prefix)
                if self.dotted(child).rsplit(".", 1)[-1] in ("path", "re_path", "url") and len(child.args) >= 2 and self.word(child.args[0]) and self.dotted(child.args[1]).rsplit(".", 1)[-1] == "include":
                    inner = prefix + child.args[0].value.lstrip("^")
            if depth < 200:
                self.read_calls(file, child, inner, depth + 1)

    def read_function(self, file, node, prefixes, guards):
        for d in node.decorator_list:
            owner, _, last = self.dotted(d).rpartition(".")
            if not isinstance(d, ast.Call) or not owner or last not in ("route", "api_route", *VERBS):
                continue
            first = d.args[0] if d.args else next((k.value for k in d.keywords if k.arg in ("path", "rule")), None)
            path = self.word(first)
            if first is None or not path and not isinstance(first, ast.Constant) or path and not path.startswith(("/", "<", "{")):
                if not isinstance(first, (ast.JoinedStr, ast.BinOp, ast.Call)):
                    continue
                path = ast.unparse(first)[:80]
            methods = next((k.value for k in d.keywords if k.arg == "methods"), None)
            verbs = sorted({v.value.upper() for v in ast.walk(methods) if isinstance(v, ast.Constant) and isinstance(v.value, str)}) if methods is not None else [last.upper() if last in VERBS else "GET"]
            guard = self.guard_of(node, [k.value for k in d.keywords if k.arg == "dependencies"]) or guards.get(owner, "")
            self.out.add(", ".join(verbs) or "GET", join(prefixes.get(owner, ""), path) if path.startswith("/") else path, file, d.lineno, node.name, guard or self.everywhere)

    def read_call(self, file, node, prefix):
        last = self.dotted(node).rsplit(".", 1)[-1]
        if last in ("path", "re_path", "url") and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            if self.dotted(node.args[1]).rsplit(".", 1)[-1] == "include" or not isinstance(node.args[1], (ast.Name, ast.Attribute, ast.Call)):
                return
            name, guard, verbs = self.view_guard(node.args[1])
            if ast.unparse(node.args[1]).endswith("site.urls"):
                name, guard, verbs = "admin.site.urls", "Django 관리자 화면의 로그인", "모두"
            if name and name not in ("RedirectView", "TemplateView"):
                self.out.add(verbs or "모두", "/" + (prefix + node.args[0].value.lstrip("^")).lstrip("/"), file, node.lineno, name, guard, "" if name in self.functions or name in self.classes else "뷰의 코드가 넣은 파일에 없습니다.")
        elif last == "register" and len(node.args) >= 2 and self.word(node.args[0]) and self.dotted(node.args[1]).endswith(("ViewSet", "View")):
            name = self.dotted(node.args[1]).rsplit(".", 1)[-1]
            self.out.add("모두", "/" + self.word(node.args[0]), file, node.lineno, name, self.class_guard(name) or ("" if self.open_class(name) else self.everywhere), "" if name in self.classes else "뷰의 코드가 넣은 파일에 없습니다.")
        elif re.fullmatch(r"add_\w{0,20}resource", last) and len(node.args) >= 2 and self.word(node.args[1]):
            name = self.dotted(node.args[0]).rsplit(".", 1)[-1]
            shared, cls = self.class_guard(name), self.classes.get(name)
            methods = [i for i in cls.body if isinstance(i, (ast.FunctionDef, ast.AsyncFunctionDef)) and i.name in VERBS] if cls else []
            for m in methods or [None]:
                self.out.add(m.name.upper() if m else "모두", self.word(node.args[1]), file, node.lineno, f"{name}.{m.name}" if m else name, shared or (self.guard_of(m) if m else ""), "" if cls else "클래스의 코드가 넣은 파일에 없습니다.")


JS_CALL = re.compile(r"\b(\w{1,40})\s{0,3}\.(get|post|put|patch|delete|all)\s{0,3}\(\s{0,20}(?=[\"'`/\[])")
JS_USE = re.compile(r"\b(\w{1,40})\s{0,3}\.use\s{0,3}\(")
JS_CHAIN = re.compile(r"\b(\w{1,40})\s{0,3}\.route\s{0,3}\(\s{0,5}[\"'`]([^\"'`\n]{0,200})[\"'`]\s{0,5}\)((?:\s{0,60}\.(?:get|post|put|patch|delete|all)\s{0,3}\()?)")
JS_FROM = re.compile(r"(?:(?:const|let|var)\s{1,5}(\w{1,60})\s{0,3}=\s{0,3}require\(\s{0,3}|import\s{1,5}(\w{1,60})\s{1,5}from\s{1,5})[\"'](\.{1,2}/[^\"'\n]{1,200})[\"']")
JS_NAMES = re.compile(r"(?:const|let|var|import)\s{0,5}\{([^{}]{1,600})\}\s{0,5}(?:=\s{0,3}require\(\s{0,3}|from\s{1,5})[\"'](\.{1,2}/[^\"'\n]{1,200})[\"']")
JS_EXPRESS = re.compile(r"\b(?:app|\w{0,30}router)\.(?:get|post|put|delete)\(\s{0,5}[\"'`]/[^\"'`\n]{0,200}[\"'`]\s{0,5},|express|fastify|koa-router|@koa/router|\brouter\b|\bhono\b", re.I)


def js_name(text):
    """미들웨어 하나의 이름. requireRole('admin')처럼 부른 것과 auth.check도 읽는다."""
    m = re.match(r"\s*(?:\.\.\.)?([\w.$]{1,100})", text)
    return m[1] if m and not re.match(r"\s*(?:async\b|function\b|\(|\w{1,40}\s*=>)", text) else ""


def stem(path):
    parts = PurePosixPath(re.sub(r"\.(?:[cm]?js|tsx?|jsx)$", "", path)).parts
    return tuple(p for p in parts[-2:] if p not in (".", "..")) if parts and parts[-1] != "index" else tuple(parts[-2:-1])


def read_js(texts, out):
    mounts = defaultdict(list)  # 파일 -> [(앞에 붙는 주소, 확인하는 이름)]
    bodies = [(name, drop_comments(text, "js")) for name, text in texts]
    for name, text in bodies:
        known = {(m[1] or m[2]): m[3] for m in JS_FROM.finditer(text)}
        for m in JS_USE.finditer(text):
            args = split_args(text, m.end())
            path = re.fullmatch(r"\s*[\"'`]([^\"'`]*)[\"'`]\s*", args[0]) if args else None
            guard = next((n for a in args for n in [js_name(a)] if is_guard(n) and n not in known), "")
            for arg in args:
                source = known.get(js_name(arg)) or next(iter(re.findall(r"^\s*require\(\s*[\"'](\.{1,2}/[^\"'\n]+)[\"']", arg)), "")
                if source and stem(source):
                    mounts[stem(source)[-1:]].append((path[1] if path else "", guard))
    files, twins = {stem(name): text for name, text in bodies if stem(name)}, defaultdict(list)
    for name, text in bodies:
        twins[stem(name)[-1:]].append(text)

    def elsewhere(source, member):
        """다른 파일에 적은 처리 함수를 찾아, 그 안에서 확인하는지 본다. (찾았는지, 확인하는 모양)"""
        same = twins.get(stem(source)[-1:], [])
        text = files.get(stem(source)) or (same[0] if len(same) == 1 else "")
        m = re.search(rf"(?:function\s+{re.escape(member)}\s*\(|\b{re.escape(member)}\s*[:=]\s*(?:async\s*)?(?:function\b|\(|\w+\s*=>)|^[ \t]*(?:async\s+)?{re.escape(member)}\s*\([^()\n]*\)\s*\{{)", text, re.M) if text else None
        if not m:
            return False, ""
        brace = text.find("{", m.end() - 1)
        hit = INSIDE.search(text[m.start():closing(text, brace) if brace >= 0 else m.end()][:12_000])
        return True, f"{member} 안의 {hit.group().strip()}" if hit else ""

    for name, text in bodies:
        if not JS_EXPRESS.search(text):
            continue
        starts = [0, *(m.end() for m in re.finditer("\n", text))]
        known = {(m[1] or m[2]): m[3] for m in JS_FROM.finditer(text)}
        known.update({word.strip(): m[2] for m in JS_NAMES.finditer(text) for word in m[1].split(",")})
        for m in re.finditer(r"\b(?:const|let|var)\s+(\w{1,60})\s*=\s*new\s+(\w{1,60})\(", text):
            if m[2] in known:
                known[m[1]] = known[m[2]]
        spots = mounts.get(stem(name)[-1:], [])
        prefix, above = spots[0] if len(spots) == 1 else ("", "")
        uses = []
        for m in JS_USE.finditer(text):
            args = split_args(text, m.end())
            path = re.fullmatch(r"\s*[\"'`]([^\"'`]*)[\"'`]\s*", args[0]) if args else None
            for arg in args:
                if is_guard(js_name(arg)) and not re.search(r"router|routes|passport\.initialize|passport\.session", js_name(arg), re.I) and not (path and len(args) > 2 and arg is args[-1]):
                    uses.append((m.start(), m[1], path[1] if path else "", js_name(arg)))

        def add(owner, verb, path, args, start):
            names = [js_name(a) for a in args]
            guard = next((n for n in names[:-1] if is_guard(n)), "")
            if not guard:
                body = args[-1][:8000] if args else ""
                found = INSIDE.search(body)
                guard = f"함수 안의 {found.group().strip()}" if found else ""
                if not guard and names and names[-1]:
                    guard = names[-1] if is_guard(names[-1].rsplit(".", 1)[-1]) and len(names) > 1 else ""
            guard = guard or next((f"위의 {o}.use({n})" for at, o, p, n in uses if at < start and o == owner and (not p or path.startswith(p))), "") or (f"이 파일을 붙이는 곳의 {above}" if above else "")
            unseen = names and names[-1] and not guard
            if unseen:
                first, _, member = names[-1].partition(".")
                there, guard = elsewhere(known[first], member or first) if first in known else (re.search(rf"function\s+{re.escape(names[-1])}\b", text), "")
                unseen = not there
            out.add("모두" if verb == "all" else verb.upper(), join(prefix, path) if path.startswith("/") or prefix else path, name, bisect_right(starts, start), names[-1] if names and names[-1] else "그 자리의 함수", guard, "처리하는 함수가 다른 곳에 있어 그 안은 보지 못했습니다." if unseen else "")

        for m in JS_CALL.finditer(text):
            args = split_args(text, m.end())
            path = re.match(r"\s*\[?\s*[\"'`]([^\"'`\n]*)[\"'`]|\s*(/(?:[^/\n\\]|\\.)+/)", args[0]) if args else None
            if path and len(args) > 1 and (path[2] or path[1].startswith(("/", "*", ":")) or path[1] == "") and not re.search(r"axios|http|client|request|agent|cache|redis|map|params|headers|config|store|api$|\$", m[1], re.I):
                add(m[1], m[2], path[1] or path[2] or "/", args[1:], m.start())
        for m in JS_CHAIN.finditer(text):
            pos = m.end(2)
            while (n := re.compile(r"[\"'`]?\s*\)\s*\.(get|post|put|patch|delete|all)\s*\(").match(text, pos)):
                args = split_args(text, n.end())
                add(m[1], n[1], m[2], args, n.start(1))
                pos = n.end() + len(",".join(args)) if args else n.end()
                pos = text.find(")", pos) if text[pos:pos + 1] != ")" else pos
                if pos < 0:
                    break


PHP_ROUTE = re.compile(r"\bRoute::(?:[\w]{1,30}\([^()\n;]{0,200}\)\s*->\s*){0,5}(get|post|put|patch|delete|any|match|resource|apiResource)\s*\(", re.I)
PHP_GROUP = re.compile(r"\bRoute::((?:[^;{]{0,600}?))\bgroup\s*\(\s*(\[[^\]]{0,400}\]\s*,\s*)?(?:static\s+)?(?:function\s*\([^)]{0,60}\)(?:\s*use\s*\([^)]{0,60}\))?\s*(?::\s*void\s*)?|fn\s*\([^)]{0,60}\)\s*=>\s*)\{")
PHP_GUARD = re.compile(r"[\"']((?:auth|can|role|permission|verified|admin|password\.confirm|ability|abilities|signed)(?:[.:][^\"']{0,60})?)[\"']|\b(\w*(?:Auth|Admin|Permission|Role|Login)\w*)::class", re.I)


def closing(text, start):
    level = 0
    for m in re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[{}]", re.S).finditer(text, start):
        if m.group() == "{":
            level += 1
        elif m.group() == "}":
            level -= 1
            if level <= 0:
                return m.end()
    return len(text)


def read_php(texts, out):
    bodies = [(name, drop_comments(text, "php")) for name, text in texts]
    classes = {}
    for _name, text in bodies:
        for m in re.finditer(r"\bclass\s+(\w{1,100})(?:\s+extends\s+([\w\\]{1,100}))?", text):
            classes.setdefault(m[1], (text[m.start():closing(text, text.find("{", m.end()))] if "{" in text[m.end():m.end() + 500] else "", (m[2] or "").rsplit("\\", 1)[-1]))

    def in_class(name, method, depth=0):
        body, parent = classes.get(name, ("", ""))
        if not body:
            return "", "컨트롤러의 코드가 넣은 파일에 없습니다."
        build = re.search(r"function\s+__construct\b", body)
        if build:
            part = body[build.start():closing(body, body.find("{", build.end()))][:5000]
            if hit := INSIDE.search(part) or re.search(r"middleware\s*\([^;]{0,60}\b(?:Permission|Role|Auth)\w*(?:::|->)", part):
                return f"{name}의 __construct 안의 {hit.group().strip()[:60]}", ""
        if build and (hit := re.search(r"middleware\s*\((.{0,200})", body[build.start():closing(body, body.find("{", build.end()))])) and (g := PHP_GUARD.search(hit[1])) and not re.search(rf"except.{{0,200}}['\"]{re.escape(method)}['\"]", hit[1]):
            return f"{name}의 middleware({g[1] or g[2]})", ""
        found = re.search(rf"function\s+{re.escape(method)}\s*\(", body)
        if found:
            part = body[found.start():closing(body, body.find("{", found.end()))][:8000]
            if hit := INSIDE.search(part):
                return f"{name}.{method} 안의 {hit.group().strip()}", ""
        if not found and parent in classes and depth < 4:
            return in_class(parent, method, depth + 1)
        return "", "" if found else "컨트롤러에서 이 함수를 찾지 못했습니다."

    for name, text in bodies:
        if "Route::" not in text:
            continue
        starts = [0, *(m.end() for m in re.finditer("\n", text))]
        groups = []
        for m in PHP_GROUP.finditer(text):
            words = m[1] + (m[2] or "")
            guard = PHP_GUARD.search(words)
            prefix = re.search(r"prefix\s*\(\s*[\"']([^\"']{0,100})|[\"']prefix[\"']\s*=>\s*[\"']([^\"']{0,100})", words)
            groups.append((m.end() - 1, closing(text, m.end() - 1), prefix and (prefix[1] or prefix[2]) or "", (guard[1] or guard[2]) if guard else ""))
        for m in PHP_ROUTE.finditer(text):
            verb, args = m[1].lower(), split_args(text, m.end())
            verbs = {"any": "모두", "resource": "모두", "apiresource": "모두"}.get(verb, verb.upper())
            if verb == "match" and len(args) > 2:
                verbs = ", ".join(v.upper() for v in re.findall(r"\w+", args[0]))
                args = args[1:]
            path = re.fullmatch(r"\s*[\"']([^\"']*)[\"']\s*", args[0]) if args else None
            if not path or len(args) < 2:
                continue
            inside = [g for g in groups if g[0] < m.start() < g[1]]
            end = text.find(";", m.end() + len(",".join(args)))
            around = text[m.start():m.start(1)] + text[m.end() + len(",".join(args)):end if end > 0 else None][:600]
            to = re.search(r"([\w\\]+)::class(?:\s*,\s*[\"'](\w+)[\"'])?|[\"']([\w\\]+)@(\w+)[\"']", args[1])
            cls, method = ((to[1] or to[3]).rsplit("\\", 1)[-1], to[2] or to[4] or ("__invoke" if "resource" not in verb else "store")) if to else ("", "")
            guard = PHP_GUARD.search(around) if "middleware" in around or "can(" in around else None
            seen = f"middleware({guard[1] or guard[2]})" if guard else next((f"묶음의 middleware({g[3]})" for g in reversed(inside) if g[3]), "")
            hint = ""
            if not seen:
                hit = INSIDE.search(args[1][:8000]) if not cls else None
                seen, hint = in_class(cls, method) if cls else (f"함수 안의 {hit.group().strip()}" if hit else "", "")
            out.add(verbs, join(*(g[2] for g in inside), path[1]), name, bisect_right(starts, m.start()), f"{cls}.{method}" if cls else "그 자리의 함수", seen, hint)


SPRING = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b(?:\s*\(([^)]{0,400})\))?")
SPRING_GUARD = re.compile(r"@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|RequiresPermissions|RequiresRoles|RequiresAuthentication|SaCheck\w+|LoginRequired|Auth\w*)\b(?!\s*\(\s*\"permitAll)")


def read_java(texts, out):
    bodies = [(name, drop_comments(text, "java")) for name, text in texts]
    default, opened, limited = "", [], []
    for _name, text in bodies:
        if re.search(r"anyRequest\(\)\s*\.\s*(?:authenticated|hasRole|hasAuthority|hasAnyRole|fullyAuthenticated)", text):
            default = "보안 설정의 anyRequest()"
        for m in re.finditer(r"(?:requestMatchers|antMatchers|mvcMatchers)\s*\(([^()]{0,600}(?:\([^()]{0,200}\)[^()]{0,200}){0,8})\)\s*\.\s*(\w+)", text):
            (opened if m[2] in ("permitAll", "anonymous") else limited).extend(re.findall(r"\"(/[^\"\n]{0,200})\"", m[1]))

    def fits(patterns, path):
        return any(re.fullmatch(re.escape(p).replace(r"\*\*", ".*").replace(r"\*", "[^/]*") + ("/?" if not p.endswith("**") else ""), path) or p.endswith("/**") and path == p[:-3] for p in patterns[:200])

    for name, text in bodies:
        if not re.search(r"@(?:Rest)?Controller\b", text):
            continue
        starts = [0, *(m.end() for m in re.finditer("\n", text))]
        head = re.search(r"\b(?:class|interface)\s+(\w{1,100})", text)
        at = head.start() if head else 0
        base, whole = "", SPRING_GUARD.search(text[:at])
        for m in SPRING.finditer(text):
            path = re.search(r"\"([^\"\n]{0,200})\"", re.sub(r"\b(?:produces|consumes|params|headers|name)\s*=\s*(?:\{[^}]*\}|\"[^\"]*\")", "", m[2] or ""))
            path = path[1] if path else ""
            if m.start() < at:
                base = path
                continue
            verbs = m[1].upper() if m[1] != "Request" else ", ".join(re.findall(r"RequestMethod\.(\w+)", m[2] or "")) or "모두"
            begin, brace = max(text.rfind("}", 0, m.start()), text.rfind(";", 0, m.start()), at), text.find("{", m.end())
            method = re.search(r"\b(\w{1,100})\s*\(", re.sub(r"@\w+(?:\s*\([^)]*\))?", "", text[m.end():m.end() + 1500]))
            full = join(base, path)
            head_text = text[begin:brace if brace > 0 else None][:3000]
            guard = SPRING_GUARD.search(head_text) or whole
            body = INSIDE.search(text[m.end():closing(text, brace) if brace > 0 else m.end() + 500][:8000])
            seen = f"@{guard[1]}" if guard else "보안 설정의 주소 규칙" if fits(limited, full) and not fits(opened, full) else default if default and not fits(opened, full) else f"함수 안의 {body.group().strip()}" if body else ""
            out.add(verbs, full, name, bisect_right(starts, m.start()), method[1] if method else "", seen, "보안 설정이 로그인 없이 열어 둔 주소입니다." if fits(opened, full) and not seen else "")


RUBY_BEFORE = re.compile(r"^[ \t]*(?:prepend_)?before_(?:action|filter)\s+:(\w{1,80}[?!]?)([^\n]{0,400})", re.M)
RUBY_SKIP = re.compile(r"^[ \t]*skip_before_(?:action|filter)\s+([^\n]{0,400})", re.M)
RUBY_CHANGES = re.compile(r"create|update|destroy|delete|remove|add|save|edit_|set_|toggle|import|upload|send|reset|approve|cancel", re.I)


def only(words, action):
    """only:와 except:가 이 동작에 맞는지."""
    for key, wanted in (("only", True), ("except", False)):
        if m := re.search(rf"\b{key}(?::|\s*=>)\s*(\[[^\]]*\]|%i\[[^\]]*\]|:\w+)", words):
            return (action in re.findall(r"\w+", m[1].removeprefix("%i"))) is wanted
    return True


def read_ruby(texts, out):
    classes = {}
    for name, text in texts:
        text = re.sub(r"(?m)^[ \t]*#[^\n]*", lambda m: blank(m.group()), text)
        for m in re.finditer(r"^[ \t]*class\s+([\w:]{1,100}Controller)\s*(?:<\s*([\w:]{1,100}))?", text, re.M):
            classes.setdefault(m[1].rsplit("::", 1)[-1], (name, text, m.start(), (m[2] or "").rsplit("::", 1)[-1], m[1]))

    def guards(cls, action, depth=0):
        if cls not in classes or depth > 5:
            return ""
        _name, text, at, parent, _full = classes[cls]
        for m in RUBY_BEFORE.finditer(text, at):
            if is_guard(m[1]) and only(m[2], action):
                return f"before_action :{m[1]}"
        if m := re.search(r"^[ \t]*(requires_login|requires_plugin|load_and_authorize_resource|authorize_resource)\b([^\n]{0,300})", text[at:], re.M):
            if m[1] != "requires_plugin" and only(m[2], action):
                return m[1]
        above = guards(parent, action, depth + 1)
        for m in RUBY_SKIP.finditer(text, at):
            if above.rpartition(":")[2].rstrip("?!") in re.findall(r":(\w+)", m[1]) and only(m[1], action):
                return ""
        return above

    for cls, (name, text, at, _parent, full) in classes.items():
        if cls == "ApplicationController":
            continue
        starts = [0, *(m.end() for m in re.finditer("\n", text))]
        private = re.compile(r"^[ \t]*(?:private|protected)[ \t]*$", re.M).search(text, at)
        part = text[at:private.start() if private else None]
        actions = list(re.finditer(r"^([ \t]*)def\s+(\w{1,80})\b[^\n]*", part, re.M))
        for n, m in enumerate(actions):
            body = part[m.end():actions[n + 1].start() if n + 1 < len(actions) else None][:8000]
            hit = INSIDE.search(body)
            path = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", full.removesuffix("Controller")).lower().replace("::", "/")
            out.add("POST" if RUBY_CHANGES.match(m[2]) else "GET", f"{path}#{m[2]}", name, bisect_right(starts, at + m.start()), m[2], guards(cls, m[2]) or (f"함수 안의 {hit.group().strip()}" if hit else ""))


CSRF = [
    ("python", r"\bCSRFProtect\b|flask_wtf", "Flask-WTF가 폼의 CSRF 토큰을 확인합니다."), ("python", r"CsrfViewMiddleware", "Django가 CSRF 토큰을 확인합니다."), ("python", r"@csrf_exempt\b|csrf\.exempt", "CSRF 확인을 끈 함수가 있습니다(`csrf_exempt`). 로그인 쿠키로 쓰는 기능이면 다시 켜세요."),
    ("js", r"\bcsurf\b|csrf-csrf|lusca|csrfProtection|@fastify/csrf", "CSRF 토큰을 확인하는 미들웨어가 보입니다."), ("php", r"VerifyCsrfToken|validateCsrfTokens", "라라벨의 CSRF 설정을 바꾼 곳이 있습니다. 빼 둔 주소(`$except`)를 확인하세요."),
    ("java", r"csrf\s*\(\s*\)\s*\.\s*disable|csrf\s*\([^)]{0,80}disable", "스프링의 CSRF 확인을 껐습니다. 로그인을 쿠키로 기억한다면 다시 켜세요."), ("ruby", r"skip_before_action\s+:verify_authenticity_token", "CSRF 확인을 건너뛰는 컨트롤러가 있습니다(`verify_authenticity_token`)."),
]


def find_routes(texts) -> Found:
    """[(파일 이름, 글)] -> 주소 목록"""
    from lab.code_routes_more import read_cs, read_go, read_next  # 그 파일이 이 파일의 것을 쓴다

    out, by_lang = Found(), defaultdict(list)
    for name, text in texts:
        text = re.sub(r"(?<!\w)\w{1000,}", "x", text.replace("\r\n", "\n").lstrip("\ufeff")[:MAX_CODE])
        lang = SUFFIXES.get(suffix(name)) or guess_lang(text)
        if lang in LANGS and not TEST_FILE.search(name) and not re.search(r"(?:^|[/\\])(?:migrations|locale|spec)[/\\]", name):
            by_lang[lang].append((name, text))
            out.files += 1
    if by_lang["python"]:
        Python(by_lang["python"], out)
    for lang, read in (("js", read_js), ("php", read_php), ("js", read_next), ("java", read_java), ("ruby", read_ruby), ("go", read_go), ("cs", read_cs)):
        if by_lang[lang]:
            read(by_lang[lang], out)
    for lang, pattern, said in CSRF:
        if any(re.search(pattern, text) for _name, text in by_lang[lang]):
            out.notes.append(said)
    if by_lang["js"] and any(r.changes and r.file.endswith((".js", ".ts", ".mjs", ".cjs")) for r in out.routes) and not any("미들웨어가 보입니다" in n for n in out.notes):
        out.notes.append("CSRF 토큰을 확인하는 미들웨어가 보이지 않습니다. 로그인을 쿠키로 기억한다면 `SameSite`와 토큰을 확인하세요.")
    if len(out.routes) >= MAX_ROUTES:
        out.notes.append(f"주소가 많아 앞에서부터 {MAX_ROUTES:,}개만 보았습니다.")
    if out.unread:
        out.notes.append(f"문법을 읽지 못해 건너뛴 파일이 {len(out.unread)}개 있습니다: " + ", ".join(f"`{n}`" for n in out.unread[:5]))
    out.routes.sort(key=lambda r: (r.rank, not r.changes, r.file, r.line))
    return out


def zip_texts(data: bytes) -> list[tuple[str, str]]:
    texts, total = [], 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            for info in box.infolist():
                path = PurePosixPath(info.filename.replace("\\", "/"))
                if info.is_dir() or skipped(path.parts[:-1]) or SUFFIXES.get(suffix(str(path))) not in LANGS:
                    continue
                if len(texts) >= MAX_ZIP_FILES or total >= MAX_ZIP_TOTAL:
                    break
                with box.open(info) as member:
                    code = member.read(MAX_CODE)
                total += len(code)
                texts.append((str(path), code.decode("utf-8", "replace")))
    except (zipfile.BadZipFile, zlib.error, struct.error, EOFError, OSError, NotImplementedError, RuntimeError, ValueError):
        raise ValueError("압축 파일을 읽을 수 없습니다. 깨졌거나 암호가 걸려 있는지 확인해 주세요.") from None
    return texts


SAMPLE = '''from flask import Blueprint, abort, request, session
from flask_login import current_user, login_required

shop = Blueprint("shop", __name__, url_prefix="/shop")
admin = Blueprint("admin", __name__, url_prefix="/admin")


@shop.get("/products")
def products():
    return listing()


@shop.post("/orders/<int:number>/cancel")
def cancel_order(number):
    db.execute("UPDATE orders SET status = 'canceled' WHERE id = ?", (number,))
    return "", 204


@shop.get("/me")
@login_required
def me():
    return show(current_user)


@admin.before_request
def only_staff():
    if session.get("role") != "admin":
        abort(403)


@admin.post("/refund")
def refund():
    return give_back(request.form["order"])


@shop.get("/cart/clear")
@login_required
def clear_cart():
    db.execute("DELETE FROM cart_items WHERE member_id = ?", (current_user.id,))
    return "", 204


@shop.post("/login")
def login():
    return check(request.form)
'''


SAMPLE_LOG = """\
198.51.100.20 - - [26/Jul/2027:10:00:01 +0900] "GET /shop/products HTTP/1.1" 200 5120 "-" "Mozilla/5.0"
198.51.100.20 - - [26/Jul/2027:10:01:10 +0900] "GET /shop/me HTTP/1.1" 200 880 "-" "Mozilla/5.0"
198.51.100.20 - - [26/Jul/2027:10:02:44 +0900] "POST /shop/orders/3120/cancel HTTP/1.1" 204 0 "-" "Mozilla/5.0"
203.0.113.60 - - [26/Jul/2027:10:30:02 +0900] "POST /shop/orders/3121/cancel HTTP/1.1" 204 0 "-" "curl/8.20"
203.0.113.60 - - [26/Jul/2027:10:30:03 +0900] "POST /shop/orders/3122/cancel HTTP/1.1" 204 0 "-" "curl/8.20"
203.0.113.60 - - [26/Jul/2027:10:31:20 +0900] "GET /old/export HTTP/1.1" 200 90210 "-" "curl/8.20"
203.0.113.60 - - [26/Jul/2027:10:31:40 +0900] "POST /admin/refund HTTP/1.1" 403 120 "-" "curl/8.20"
"""


SAMPLE_CONF = """\
server {
    listen 443 ssl;
    server_name shop.example;

    # 주문은 회사의 상담 화면에서만 취소한다
    location /shop/orders/ {
        allow 192.0.2.0/24;
        deny all;
        proxy_pass http://127.0.0.1:8000;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
"""


def as_csv(routes) -> str:
    """엑셀에서 열 표. 칸이 수식으로 읽히지 않게 앞에 작은따옴표를 붙인다."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["확인", "먼저 볼 곳", "방법", "주소", "파일", "줄", "처리하는 곳", "근거"])
    for r in routes:
        row = [r.state, "예" if r.rank == 0 else "", r.method, r.path, r.file, r.line, r.name, r.guard or r.hint]
        writer.writerow(["'" + c if isinstance(c, str) and c[:1] in ("=", "+", "-", "@", "\t", "\r") else c for c in row])
    return "\ufeff" + out.getvalue()


def register(app):
    @app.route("/code/routes", methods=["GET", "POST"])
    def code_routes():
        from lab.code_routes_use import compare, difference, make_tests  # 그 파일이 이 파일의 것을 쓴다
        from lab.code_routes_change import find_changes
        from lab.code_routes_front import look
        from lab.log_check import unpack

        def sent(name):
            texts = []
            for f in [f for f in request.files.getlist(name) if f.filename][:MAX_UPLOADS]:
                data = f.read()
                texts += zip_texts(data) if f.filename.lower().endswith(".zip") else [(f.filename, data[:MAX_CODE].decode("utf-8", "replace"))]
            return texts

        found = error = used = front = change = None
        tests, pulls = [], []
        sample, text = "sample" in request.form, request.form.get("code") or request.form.get("text", "")
        if request.method == "POST":
            texts = []
            try:
                texts = sent("files")
                if sample or text.strip() and not texts:
                    texts = [("예제.py", SAMPLE) if sample else ("붙여 넣은 코드" + ENDS.get(guess_lang(text), ""), text)]
                found = find_routes(texts)
                if not found.routes:
                    error = "주소를 정하는 코드를 찾지 못했습니다. Flask, FastAPI, Django, Express, Next.js, 라라벨, 스프링, Rails, Go, ASP.NET의 코드를 읽습니다. Django와 라라벨은 주소를 적은 파일과 처리하는 파일을 함께 압축해 넣으세요." + (f" 읽지 못한 파일: {', '.join(found.unread[:3])}" if found.unread else "")
                    found = None
                else:
                    tests = make_tests(found, texts)
                    pulls = find_changes(found.routes, texts)
                    log = request.files.get("log")
                    rows = SAMPLE_LOG if sample else unpack(log.read()) if log and log.filename else request.form.get("log_text", "")
                    used = compare(found.routes, rows) if rows.strip() else None
                    conf = SAMPLE_CONF if sample else request.form.get("nginx", "")[:MAX_CODE]
                    front = look(found.routes, conf) if conf.strip() else None
                    old = sent("before")
                    change = difference(find_routes(old).routes, found.routes) if old else None
            except ValueError as exc:
                error = str(exc)
        if found and not error and request.form.get("format") == "csv":
            return Response(as_csv(found.routes), content_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=routes.csv"})
        count = Counter(r.state for r in found.routes) if found else {}
        return render_template("code_routes.html", found=found, error=error, used=used, front=front, change=change, pulls=pulls, tests=tests, count=count, urgent=sum(r.rank == 0 for r in found.routes) if found else 0, given=SAMPLE if sample else "", states=(SEEN, UNSEEN, OPEN))


def folder_texts(path):
    root = path if path.is_dir() else path.parent
    return [(p.relative_to(root).as_posix(), p.read_bytes()[:MAX_CODE].decode("utf-8", "replace")) for p in find_files(path) if SUFFIXES.get(suffix(str(p))) in LANGS]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.code_routes", description="코드에서 주소를 뽑아 로그인 확인이 보이는지 적는다")
    parser.add_argument("path", type=Path)
    parser.add_argument("--log", type=Path, help="함께 견줄 접속 기록")
    parser.add_argument("--nginx", type=Path, help="함께 견줄 nginx 설정")
    parser.add_argument("--before", type=Path, help="견줄 옛 코드의 폴더. 확인이 사라졌거나 확인 없이 새로 생긴 주소가 있으면 끝날 때 1을 돌려준다")
    parser.add_argument("--all", action="store_true", help="확인이 보이는 곳까지 모두 적기")
    args = parser.parse_args(argv)
    if not args.path.exists():
        print("그런 파일이나 폴더가 없습니다.", file=sys.stderr)
        return 2
    from lab.code_routes_change import find_changes
    texts = folder_texts(args.path)
    found = find_routes(texts)
    count = Counter(r.state for r in found.routes)
    print(f"파일 {found.files}개에서 주소 {len(found.routes)}개를 찾았습니다. " + ", ".join(f"{s} {count[s]}" for s in (SEEN, UNSEEN, OPEN)))
    for note in found.notes:
        print("*", note.replace("`", ""))
    for r in found.routes:
        if args.all or r.state != SEEN:
            print(f"[{r.state}] {r.method} {r.path}  {r.file}:{r.line} {r.name}" + (f"  <- {r.guard}" if r.guard else "") + (f"  ({r.hint})" if r.hint else ""))
    for c in find_changes(found.routes, texts):
        print(f"[값을 바꾸는 GET] {c.route.method} {c.route.path}  {c.file}:{c.line} {c.what}" + (f"  ({c.route.name} -> {' -> '.join(c.through)})" if c.through else ""))
    if args.log:
        from lab.code_routes_use import compare
        from lab.log_check import unpack
        try:
            used = compare(found.routes, unpack(args.log.read_bytes()))
        except (OSError, ValueError) as exc:
            print(f"기록을 읽지 못했습니다: {exc}", file=sys.stderr)
            return 2
        print(f"\n접속 기록 {used.total:,}줄과 견주었습니다.")
        for u in used.uses:
            print(f"[확인이 보이지 않는데 불림] {u.route.method} {u.route.path}  {u.calls}번, 성공 {u.passed}번, {', '.join(u.who)}")
        for u in used.odd:
            for no, client, path, status in u.odd:
                print(f"[다른 모양으로 부름] {no}행 {client} {path} -> {status}  (코드에는 {u.route.path})")
        for method, path, count in used.unknown:
            print(f"[코드에서 찾지 못함] {method} {path}  성공 {count}번")
    if args.nginx:
        from lab.code_routes_front import look
        try:
            behind, _servers = look(found.routes, args.nginx.read_text("utf-8", "replace")[:MAX_CODE])
        except (OSError, ValueError) as exc:
            print(f"nginx 설정을 읽지 못했습니다: {exc}", file=sys.stderr)
            return 2
        print(f"\nnginx에서만 막은 주소 {len(behind)}개")
        for b in behind:
            print(f"[{'돌아갈 수 있음' if b.detours else 'nginx에서만 막음'}] {b.route.method} {b.route.path}  설정 {b.line}행 location {b.where}" + "".join(f"  {way} 는 location {other}" for way, other, _line in b.detours))
    if args.before:
        from lab.code_routes_use import difference
        if not args.before.exists():
            print("옛 코드의 폴더가 없습니다.", file=sys.stderr)
            return 2
        change = difference(find_routes(folder_texts(args.before)).routes, found.routes)
        print(f"\n옛 코드와 견주면 새 주소 {change.added}개, 없어진 주소 {len(change.gone)}개")
        for old, r in change.lost:
            print(f"[확인이 사라짐] {r.method} {r.path}  {r.file}:{r.line}  (예전: {old.guard})")
        for r in change.fresh:
            print(f"[확인 없이 새로 생김] {r.method} {r.path}  {r.file}:{r.line}")
        return 1 if change.lost or any(r.state == UNSEEN for r in change.fresh) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
