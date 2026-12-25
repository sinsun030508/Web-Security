"""파이썬 코드 살펴보기: 웹 코드에서 위험한 줄을 찾고 고친 코드를 보여 준다.

코드를 실행하지 않고 문법 나무(ast)로만 읽는다. 요청에서 받은 값이 어디로 흘러가는지 위에서 아래로 따라간다.
함수 하나 안에서만 따라가므로, 다른 함수나 파일을 거친 값은 놓칠 수 있다.
"""

import ast
import bisect
import io
import re
import struct
import sys
import textwrap
import zipfile
import zlib
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from flask import render_template, request

from lab import template_check
from lab.deep import TOPICS
from lab.pcap_base import SESSION_COOKIE, SEVERITY_ORDER, clean, mask

MAX_CODE, NEAR = 200_000, 3
MAX_FILES, MAX_TOTAL, MAX_SHOWN = 1_000, 10_000_000, 100
SKIP_DIRS = {"venv", "env", "node_modules", "site-packages", "__pycache__", "dist", "build"}
TEMPLATES = (".html", ".htm", ".jinja", ".jinja2", ".j2")
SECRET_FILES = re.compile(r"\.env(\.(?!example|sample|template)\w+)?|id_(rsa|dsa|ecdsa|ed25519)|.+\.(pem|key|pfx|p12)|credentials\.json", re.I)
SOURCES = {"args", "form", "values", "cookies", "headers", "json", "files", "data", "get_json", "get_data", "query_string",
           "full_path", "GET", "POST", "COOKIES", "FILES", "body", "query_params", "path_params"}
ROUTES = {"route", "get", "post", "put", "delete", "patch"}
# 거치고 나면 특정 공격에는 쓸 수 없는 값이 되는 함수. "*"는 모든 공격
CLEANERS = {
    **dict.fromkeys(("int", "float", "bool", "len", "ord", "UUID", "round", "abs", "sum", "to_int", "isdigit", "hexdigest", "digest",
                     "generate_password_hash", "check_password_hash", "url_for", "jsonify", "dumps", "render_template", "startswith",
                     "endswith", "execute", "fetchone", "fetchall", "compare_digest", "range", "enumerate"), "*"),
    "escape": "html", "clean": "html", "secure_filename": "path", "basename": "path", "safe_join": "path", "quote": "shell html",
    "quote_plus": "html",
}
SAME_VALUE = {"str", "list", "dict", "set", "sorted", "reversed", "unquote", "unquote_plus", "Markup", "Path", "next", "iter", "repr"}
SQL = re.compile(r"\s*(select|insert|update|delete|replace|create|drop|alter|with|pragma)\b", re.I)
SQL_CALLS = {"execute", "executemany", "executescript", "query", "raw", "text", "read_sql", "read_sql_query"}
SQL_NAME_SPOT = re.compile(r"\b(from|join|into|update|table|order\s+by|group\s+by|asc|desc|limit|offset|select|set|column)\s*[\"`\[]?$|[.\"`\[]$", re.I)
SECRET_NAME = re.compile(r"(^|_)(secret|secret_?key|password|passwd|pwd|api_?key|access_?key|private_?key|token)$", re.I)
RANDOM_USE = re.compile(r"token|secret|otp|session|sid|reset|password|passwd|(^|_)(code|pin|key)$", re.I)
PASSWORD_WORD = re.compile(r"passw|pwd|(^|_)pw($|_)", re.I)
CHECKED = "조건문에서 이 값을 확인하는 것으로 보입니다. 그 확인을 피해 갈 방법이 없는지 살펴보세요."


@dataclass
class Issue:
    severity: str
    title: str
    line: int
    end: int
    why: str
    good: str
    deep: str
    flow: str = ""  # 값이 어디서 왔는지
    code: str = ""


@dataclass(frozen=True)
class Taint:
    source: str
    line: int
    sure: bool = True  # 요청에서 온 것이 분명한지, 함수가 받은 값이라 알 수 없는지
    cleaned: frozenset = frozenset()
    checked: int = 0  # 조건문에서 확인한 줄


@dataclass
class Report:
    issues: list[Issue] = field(default_factory=list)
    source: list[tuple[int, str, list[Issue]]] = field(default_factory=list)  # (줄 번호, 글, 문제), 건너뛴 곳은 번호 0
    lines: int = 0
    name: str = ""  # 여러 파일을 볼 때의 파일 이름


def last_name(node) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def dotted(node) -> str:
    names = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    return ".".join(reversed([*names, last_name(node)]))


def text_of(node) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def write(node) -> str:
    return ast.unparse(node)


def keyword(call, name):
    return next((k.value for k in call.keywords if k.arg == name), None)


def is_const(node, value) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def leaves(stmts) -> bool:
    """이 묶음이 끝나면 함수나 반복에서 빠져나가는지."""
    end = stmts[-1]
    return isinstance(end, (ast.Return, ast.Raise, ast.Continue, ast.Break)) or (
        isinstance(end, ast.Expr) and isinstance(end.value, ast.Call) and last_name(end.value.func) == "abort")


class Reader:
    def __init__(self):
        self.issues, self.secrets, self.seen = [], [], set()

    # ---- 값 따라가기 ----

    def taint(self, node, env) -> Taint | None:
        if isinstance(node, ast.Name):
            return env.get(node.id, (None, None))[0]
        if isinstance(node, ast.Attribute):
            if node.attr in SOURCES and last_name(node.value) == "request":
                return Taint(f"request.{node.attr}", node.lineno)
            return self.taint(node.value, env)
        if isinstance(node, ast.Subscript):
            return self.taint(node.value, env)  # 표에서 꺼낸 값은 찾는 말이 아니라 표가 정한다
        if isinstance(node, ast.Call):
            return self.call_taint(node, env)
        if isinstance(node, (ast.Compare, ast.Constant, ast.Lambda)) or isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return None
        if isinstance(node, ast.IfExp):
            found = self.first([node.body, node.orelse], env)
            return replace(found, checked=node.lineno) if found and self.guarded(node.test, env) else found
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for loop in node.generators:
                self.bind(loop.target, loop.iter, inner)
            return self.first([node.value, node.key] if isinstance(node, ast.DictComp) else [node.elt], inner)
        return self.first(ast.iter_child_nodes(node), env)

    def first(self, nodes, env):
        """가장 위험한 값 하나: 요청에서 온 것이 분명하고 확인을 거치지 않은 쪽."""
        found = [t for n in nodes if (t := self.taint(n, env))]
        return max(found, key=lambda t: (t.sure, not t.checked, -len(t.cleaned)), default=None)

    def call_taint(self, node, env):
        name = last_name(node.func)
        if name == "input" and isinstance(node.func, ast.Name):
            return Taint("input()", node.lineno, sure=False)
        clean = CLEANERS.get(name, "")
        if clean == "*" or re.match(r"(is|has|valid|check|verify)_", name):
            return None
        method = isinstance(node.func, ast.Attribute)
        owner = self.taint(node.func, env)
        found = owner
        if not owner and not (method and name in ("get", "pop", "index", "count")):
            found = self.first([*node.args, *(k.value for k in node.keywords)], env)
            if found and not method and name not in SAME_VALUE and not clean:
                found = replace(found, sure=False)  # 처음 보는 함수를 거치면 무엇이 되는지 알 수 없다
        return replace(found, cleaned=found.cleaned | set(clean.split())) if found else None

    def parts(self, node, env) -> list:
        """문자열을 이어 붙인 조각들: 적힌 글은 str, 나머지는 노드."""
        if isinstance(node, ast.Constant):
            return [str(node.value)]
        if isinstance(node, ast.Name) and env.get(node.id, (None, None))[1]:
            return env[node.id][1]
        if isinstance(node, ast.JoinedStr):
            return [p for v in node.values for p in (self.parts(v.value, env) if isinstance(v, ast.FormattedValue) else self.parts(v, env))]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.parts(node.left, env) + self.parts(node.right, env)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and (form := self.parts(node.left, env)) and all(isinstance(p, str) for p in form):
            values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
            return self.fill(re.split(r"%[sdr]", "".join(form).replace("%%", "%")), values, env, node)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            form = self.parts(node.func.value, env)
            if all(isinstance(p, str) for p in form):
                pieces = re.split(r"\{([^{}]*)\}", "".join(form))
                named = {k.arg: k.value for k in node.keywords}
                values = [named.get(key) or (node.args[int(key) if key.isdecimal() else i] if (int(key) if key.isdecimal() else i) < len(node.args) else None)
                          for i, key in enumerate(pieces[1::2])]
                if all(values):
                    return self.fill(pieces[::2], values, env, node)
        return [node]

    def fill(self, texts, values, env, node):
        if len(texts) != len(values) + 1:
            return [node]
        out = [texts[0]]
        for value, text in zip(values, texts[1:]):
            out += [*self.parts(value, env), text]
        return out

    def bind(self, target, value, env):
        found = self.taint(value, env)
        if isinstance(target, (ast.Tuple, ast.List)):
            same = isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
            for i, one in enumerate(target.elts):
                self.bind(one, value.elts[i] if same else value, env)
        elif isinstance(target, ast.Name):
            pieces = self.parts(value, env)
            built = len(pieces) > 1 or isinstance(pieces[0], str)
            env[target.id] = (found, pieces[:500] if built else None)

    def guarded(self, test, env) -> set:
        """조건문이 함수나 허용 목록으로 확인하는 이름들."""
        names = set()
        for node in ast.walk(test):
            if isinstance(node, ast.Call) and last_name(node.func) not in ("len", "get", "strip", "lower"):
                looked = [*node.args, node.func.value] if isinstance(node.func, ast.Attribute) else node.args
            elif isinstance(node, ast.Compare) and isinstance(node.ops[0], (ast.In, ast.NotIn, ast.Eq, ast.NotEq)):
                if isinstance(node.ops[0], (ast.Eq, ast.NotEq)) and not (text_of(node.comparators[0]) or "").strip():
                    continue  # 비었는지만 본 것은 확인이 아니다
                looked = [node.left]
            else:
                continue
            names |= {n.id for part in looked for n in ast.walk(part) if isinstance(n, ast.Name) and env.get(n.id, (None,))[0]}
        return names

    @staticmethod
    def mark(names, env, line):
        for name in names:
            found, _pieces = env[name]
            env[name] = (replace(found, checked=line), None)

    # ---- 문장 읽기 ----

    def run(self, stmts, env, web):
        later = []
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                later.append(stmt)
            elif isinstance(stmt, ast.ClassDef):
                self.run(stmt.body, dict(env), False)
            elif isinstance(stmt, ast.If):
                self.calls(stmt.test, env)
                names, inside = self.guarded(stmt.test, env), dict(env)
                self.mark(names, inside, stmt.lineno)
                self.run(stmt.body, inside, web)
                other = dict(env)
                self.run(stmt.orelse, other, web)
                if leaves(stmt.body):
                    env.update(other)
                    self.mark(names & env.keys(), env, stmt.lineno)
                else:
                    for key in other.keys() | inside.keys():  # 두 갈래 중 더 위험한 쪽을 이어 간다
                        ways = [way[key] for way in (other, inside) if key in way]
                        env[key] = max(ways, key=lambda w: (w[0] is not None, w[0] and w[0].sure, w[0] and not w[0].checked))
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                self.calls(stmt.iter, env)
                self.bind(stmt.target, stmt.iter, env)
                self.run(stmt.body + stmt.orelse, env, web)
            elif isinstance(stmt, ast.While):
                self.calls(stmt.test, env)
                self.run(stmt.body + stmt.orelse, env, web)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    self.calls(item.context_expr, env)
                    if item.optional_vars:
                        self.bind(item.optional_vars, item.context_expr, env)
                self.run(stmt.body, env, web)
            elif isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                self.run([*stmt.body, *stmt.orelse, *stmt.finalbody], env, web)
                for handler in stmt.handlers:
                    self.run(handler.body, dict(env), web)
            elif isinstance(stmt, ast.Match):
                self.calls(stmt.subject, env)
                for case in stmt.cases:
                    self.run(case.body, dict(env), web)
            else:
                self.simple(stmt, env, web)
        for stmt in later:
            self.function(stmt, dict(env))

    def function(self, stmt, env):
        route = next((d for d in stmt.decorator_list if isinstance(d, ast.Call) and last_name(d.func) in ROUTES and isinstance(d.func, ast.Attribute)), None)
        path = (text_of(route.args[0]) or "") if route and route.args else ""
        numbers = set(re.findall(r"<(?:int|float|uuid):(\w+)>", path))
        for arg in [*stmt.args.posonlyargs, *stmt.args.args, *stmt.args.kwonlyargs]:
            safe = arg.arg in numbers or arg.annotation is not None and last_name(arg.annotation) in ("int", "float", "bool", "UUID")
            skip = safe or arg.arg in ("self", "cls", "request", "app", "db")
            env[arg.arg] = (None if skip else Taint(f"주소에 든 {arg.arg}" if route else f"함수가 받은 {arg.arg}", stmt.lineno, sure=bool(route)), None)
        self.run(stmt.body, env, route is not None)

    def simple(self, stmt, env, web):
        self.calls(stmt, env)
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value:
            for target in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                self.check_assign(target, stmt.value, stmt)
                self.bind(target, stmt.value, env)
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.Add):
            self.bind(stmt.target, ast.copy_location(ast.BinOp(ast.copy_location(ast.Name(stmt.target.id), stmt), ast.Add(), stmt.value), stmt)
                      if isinstance(stmt.target, ast.Name) else stmt.value, env)
        elif isinstance(stmt, ast.Return) and stmt.value and web:
            self.check_html(stmt.value.elts[0] if isinstance(stmt.value, ast.Tuple) and stmt.value.elts else stmt.value, stmt, env)

    def calls(self, node, env):
        waiting = [node]
        while waiting:
            node = waiting.pop()
            if isinstance(node, ast.Call):
                self.check_call(node, env)
            waiting.extend(n for n in ast.iter_child_nodes(node) if not isinstance(n, ast.Lambda))

    # ---- 위험한 곳 ----

    def add(self, severity, title, node, why, good, deep, found=None):
        if (title, node.lineno) in self.seen:
            return
        self.seen.add((title, node.lineno))
        flow = ""
        if found:
            flow = f"{found.source} 값이 {found.line}번째 줄에서 들어옵니다."
            if found.checked:
                severity, flow = "낮음", f"{flow} {found.checked}번째 줄의 {CHECKED}"
            elif not found.sure:
                severity = "중간" if severity == "높음" else severity
                flow = f"{found.line}번째 줄에서 온 값({found.source})이 사용자가 정하는 값이라면 위험합니다."
        self.issues.append(Issue(severity, title, node.lineno, node.end_lineno or node.lineno, why, good, deep, flow))

    def risky(self, pieces, env, kind):
        found = []
        for piece in pieces:
            if not isinstance(piece, str) and (t := self.taint(piece, env)) and kind not in t.cleaned:
                found.append(t)
        return max(found, key=lambda t: (t.sure, not t.checked), default=None)

    def check_call(self, node, env):
        name, full = last_name(node.func), dotted(node.func)
        first = node.args[0] if node.args else None
        pieces = self.parts(first, env) if first is not None else []
        if name in SQL_CALLS and len(pieces) > 1 and SQL.match("".join(p if isinstance(p, str) else "x" for p in pieces)):
            if (found := self.risky(pieces, env, "sql")):
                self.add("높음", "SQL 인젝션", node, "값을 SQL 문장에 이어 붙이면 값 속 따옴표가 문장을 끝내고 새 명령을 붙일 수 있습니다.",
                         sql_fix(node, pieces), "sqli", found)
        shell = is_const(keyword(node, "shell"), True)
        if full in ("os.system", "os.popen") or full.startswith("subprocess.") and shell:
            if (found := self.risky(pieces, env, "shell")):
                self.add("높음", "명령어 주입", node, "셸이 `;`나 `|` 뒤를 새 명령으로 읽기 때문에, 값에 다른 명령을 붙일 수 있습니다.",
                         shell_fix(pieces), "cmdi", found)
        if full in ("eval", "exec") and first is not None and not all(isinstance(p, str) for p in pieces):
            self.add("높음" if (found := self.first([first], env)) else "중간", "글자를 코드로 실행", node,
                     "값이 파이썬 코드로 실행되어, 파일을 읽거나 서버를 멈추는 코드도 그대로 돌아갑니다.",
                     f"ast.literal_eval({write(first)})  # 숫자, 목록 같은 값만 읽는다", "ssti", found)
        if re.fullmatch(r"(c?pickle|marshal|dill|shelve)\.(loads?|open|Unpickler)", full, re.I) and first is not None:
            self.add("높음" if (found := self.first([first], env)) else "중간", "안전하지 않은 역직렬화", node,
                     "이 형식은 푸는 순간 안에 적힌 명령이 실행될 수 있습니다.", f"json.loads({write(first)})", "deserialize", found)
        if full == "yaml.load" and first is not None and "Safe" not in write(node):
            self.add("높음", "안전하지 않은 역직렬화", node, "YAML에 파이썬 객체를 만들라는 표시를 넣어 명령을 실행시킬 수 있습니다.",
                     f"yaml.safe_load({write(first)})", "deserialize", self.first([first], env))
        if name in ("render_template_string", "from_string", "Template") and (found := self.risky(pieces, env, "template")):
            self.add("높음", "템플릿 인젝션(SSTI)", node, "값 속의 `{{ }}`가 서버에서 계산됩니다. 비밀 키를 읽거나 명령을 실행할 수 있습니다.",
                     template_fix(node, pieces), "ssti", found)
        if name in ("Markup", "mark_safe", "HTMLResponse") and (found := self.risky(pieces, env, "html")):
            self.add("높음", "XSS", node, "안전한 HTML이라고 표시해서, 값 속의 `<script>`가 그대로 실행됩니다.", html_fix(pieces, env, self), "xss", found)
        if name in ("redirect", "RedirectResponse", "HttpResponseRedirect") and (found := self.open_address(pieces, env)):
            if found.sure:
                self.add("중간", "오픈 리다이렉트", node, "링크를 받은 사람이 이 사이트를 믿고 눌러도 가짜 사이트로 옮겨 갑니다.",
                         f'{name}({write(first)} if is_internal_path({write(first)}) else "/")', "redirect", found)
        if re.fullmatch(r"((requests|httpx)\.(get|post|put|delete|head|request|patch)|(urllib\.request\.)?urlopen)", full):
            target = node.args[1] if name == "request" and len(node.args) > 1 else first
            if target is not None and (found := self.open_address(self.parts(target, env), env)) and found.sure:
                self.add("높음", "SSRF", node, "서버가 대신 요청하므로, 바깥에서 못 여는 내부 주소도 열어 볼 수 있습니다.",
                         f"if urlsplit({write(target)}).hostname not in ALLOWED_HOSTS:\n    abort(400)\n{write(node)}", "ssrf", found)
            if is_const(keyword(node, "verify"), False):
                self.add("중간", "인증서 확인을 끔", node, "중간에서 통신을 가로채도 알아채지 못합니다.", without(node, "verify"), "")
        files = full in ("open", "io.open", "os.remove", "os.unlink", "os.listdir", "os.rename", "shutil.copy", "shutil.rmtree") or name in (
            "send_file", "FileResponse", "read_text", "read_bytes", "write_text", "write_bytes")
        path = self.parts(node.func.value, env) if name.startswith(("read_", "write_")) and isinstance(node.func, ast.Attribute) else pieces
        if files and (found := self.risky(path, env, "path")) and found.sure:
            shown = next(p for p in path if not isinstance(p, str) and self.taint(p, env))
            self.add("높음", "경로 조작", node, "값에 `../`를 넣어 정해 둔 폴더 밖의 파일을 고를 수 있습니다.",
                     f"send_from_directory(FILES_DIR, {write(shown)})" if name in ("send_file", "FileResponse")
                     else f"path = safe_join(FILES_DIR, {write(shown)})\nif path is None:\n    abort(404)", "traversal", found)
        if name == "save" and first is not None and isinstance(node.func, ast.Attribute) and (found := self.risky(pieces, env, "path")) and self.taint(node.func.value, env):
            self.add("높음", "올린 파일의 이름을 그대로 씀", node, "이름에 `../`를 넣어 다른 파일을 덮어쓰거나, 실행되는 종류의 파일을 올릴 수 있습니다.",
                     "name = secrets.token_hex(16) + \".png\"  # 이름은 서버가 정하고 종류도 확인한다\n"
                     f"{write(node.func)}(os.path.join(UPLOAD_DIR, name))", "upload", found)
        self.check_settings(node, name, full, first)

    def check_settings(self, node, name, full, first):
        if re.fullmatch(r"(hashlib\.)?(md5|sha1|sha256|sha512)", full) and first is not None and PASSWORD_WORD.search(write(first)):
            self.add("높음" if name in ("md5", "sha1") else "중간", "비밀번호를 빠른 해시로 저장", node,
                     "빠른 해시는 1초에 수십억 번 계산할 수 있어, 새어 나가면 흔한 비밀번호부터 금방 풀립니다.",
                     "generate_password_hash(password)  # 확인은 check_password_hash", "storage")
        if name == "run" and is_const(keyword(node, "debug"), True):
            self.add("높음", "디버그 모드로 켬", node, "오류 화면에서 코드와 변수 값이 보이고, 파이썬 명령을 실행하는 창도 열릴 수 있습니다.", without(node, "debug"), "errors")
        if name == "run" and text_of(keyword(node, "host")) == "0.0.0.0":
            self.add("낮음", "모든 주소에서 접속을 받음", node, "같은 와이파이의 다른 기기도 접속할 수 있습니다. 개발 중이라면 내 컴퓨터로 좁히세요.",
                     write(node).replace("0.0.0.0", "127.0.0.1"), "")
        if name == "decode" and "jwt" in full.lower():
            shown = write(node)
            if re.search(r"verify_signature'?: False|verify=False", shown) or re.search(r"algorithms=[\[(].*'none'", shown, re.I):
                self.add("높음", "JWT 서명을 확인하지 않음", node, "토큰의 내용을 admin으로 고쳐도 그대로 믿습니다.",
                         f'jwt.decode({write(first) if first is not None else "token"}, SECRET_KEY, algorithms=["HS256"])', "jwt")
        if name == "set_cookie" and SESSION_COOKIE.search(text_of(first) or ""):
            missing = [k for k in ("httponly", "samesite") if keyword(node, k) is None or is_const(keyword(node, k), False)]
            if missing:
                self.add("중간", "로그인 쿠키의 보호 속성 빠짐", node, "HttpOnly가 없으면 XSS로 쿠키를 훔칠 수 있고, SameSite가 없으면 다른 사이트에서 온 요청에도 쿠키가 붙습니다.",
                         without(node, "httponly", "samesite")[:-1] + ', httponly=True, samesite="Lax")  # HTTPS면 secure=True도', "csrf")
        if name == "XMLParser" and is_const(keyword(node, "resolve_entities"), True):
            self.add("높음", "XML 외부 엔티티(XXE)", node, "XML 안에서 서버의 파일을 가리켜 읽어 갈 수 있습니다.", "etree.XMLParser(resolve_entities=False, no_network=True)", "xxe")
        if name == "CORS" and is_const(keyword(node, "supports_credentials"), True) and "'*'" in write(node):
            self.add("중간", "모든 사이트에 로그인된 응답을 허용", node, "다른 사이트가 로그인한 사용자의 자료를 읽을 수 있습니다.",
                     'CORS(app, origins=["https://내사이트"], supports_credentials=True)', "cors")
        for key in node.keywords:
            if key.arg:
                self.check_secret(key.arg, key.value, node)

    def check_assign(self, target, value, stmt):
        name = text_of(target.slice) or "" if isinstance(target, ast.Subscript) else last_name(target)
        self.check_secret(name, value, stmt, f"{write(target)} = ")
        if RANDOM_USE.search(name):
            for node in ast.walk(value):
                if isinstance(node, ast.Call) and re.fullmatch(r"random\.(random|randint|randrange|choices?|sample|getrandbits)", dotted(node.func)):
                    self.add("중간", "추측할 수 있는 난수", stmt, "`random`은 앞서 나온 값을 모으면 다음 값을 계산할 수 있습니다.",
                             f"{write(target)} = secrets.token_urlsafe(32)", "token")
                    break
        if name == "DEBUG" and is_const(value, True):
            self.add("중간", "디버그 모드로 켬", stmt, "오류 화면에서 코드와 변수 값이 그대로 보입니다.", f"{write(target)} = False", "errors")

    def check_secret(self, name, value, node, start=""):
        secret = text_of(value)
        if secret and len(secret) >= 4 and SECRET_NAME.search(name) and not re.search(r"\s|^<|^\{|^\$", secret) and secret.lower() != name.lower():
            self.secrets.append(value)
            self.add("중간", "코드에 적힌 비밀 값", node, "코드를 보는 사람은 누구나 알게 되고, GitHub에 올리면 지워도 기록에 남습니다. 이미 올렸다면 새 값으로 바꾸세요.",
                     f'{start or name + "="}os.environ["{name.upper()}"]', "storage")

    def check_html(self, value, stmt, env):
        pieces = self.parts(value, env)
        if any(isinstance(p, (ast.Dict, ast.List)) for p in pieces) or isinstance(value, ast.Call) and last_name(value.func) not in ("format", "get", "strip", "str", "make_response"):
            return
        if isinstance(value, ast.Call) and last_name(value.func) == "make_response" and value.args:
            pieces = self.parts(value.args[0], env)
        found = self.risky(pieces, env, "html")
        if found and found.sure:
            self.add("높음", "XSS", stmt, "문자열을 그대로 돌려주면 브라우저가 HTML로 읽어, 값 속의 `<script>`가 실행됩니다.",
                     f"return {html_fix(pieces, env, self)}", "xss", found)

    def open_address(self, pieces, env):
        """주소의 앞부분(어느 사이트인지)을 값이 정할 때만 위험하다."""
        head = ""
        for piece in pieces:
            if isinstance(piece, str):
                head += piece
            elif re.match(r"(https?:)?//[^/]+/|/[^/\\]", head):
                return None
            elif (t := self.taint(piece, env)):
                return t
        return None


# ---- 고친 코드 만들기 ----

def without(call, *names) -> str:
    kept = ast.Call(call.func, call.args, [k for k in call.keywords if k.arg not in names])
    return write(kept)


def sql_fix(call, pieces) -> str:
    """이어 붙인 자리를 물음표로 바꾸고 값은 따로 넘긴다."""
    sql, values, names = "", [], []
    pieces = list(pieces)
    for i, piece in enumerate(pieces):
        if isinstance(piece, str):
            sql += piece
            continue
        shown = write(piece)
        after = pieces[i + 1] if i + 1 < len(pieces) and isinstance(pieces[i + 1], str) else ""
        before = re.search(r"(['\"])(%?)$", sql)
        end = re.match(rf"(%?){before.group(1)}", after) if before else None
        if before and end:
            sql = sql[:before.start()] + "?"
            pieces[i + 1] = after[end.end():]
            values.append(f'f"{before.group(2)}{{{shown}}}{end.group(1)}"' if before.group(2) or end.group(1) else shown)
        elif SQL_NAME_SPOT.search(sql):
            names.append(shown)
            sql += f"{{{shown}}}"
        else:
            sql += "?"
            values.append(shown)
    sql = " ".join(sql.split())
    quote = '"' if '"' not in sql else "'''"
    lines = [f"if {name} not in ALLOWED_NAMES:  # 표나 열 이름, 정렬 방향은 물음표로 못 넘기니 허용 목록으로 확인\n    abort(400)" for name in dict.fromkeys(names)]
    params = f", ({', '.join(values)}{',' if len(values) == 1 else ''})" if values else ""
    return "\n".join([*lines, f"{write(call.func)}({'f' if names else ''}{quote}{sql}{quote}{params})"])


def shell_fix(pieces) -> str:
    words, glued = [""], False
    for piece in pieces:
        if isinstance(piece, str):
            glued |= bool(re.search(r"[|;&<>$`]", piece))
            first, *rest = re.split(r"\s+", piece.replace('"', "").replace("'", ""))
            words[-1] += first
            words += rest
        else:
            words[-1] += "\0" + write(piece) + "\0"
    items = []
    for word in filter(None, words):
        inside = re.fullmatch(r"\0([^\0]*)\0", word)
        items.append(inside.group(1) if inside else 'f"' + re.sub(r"\0([^\0]*)\0", r"{\1}", word) + '"' if "\0" in word else f'"{word}"')
    note = "  # 셸의 | ; > 는 파이썬 코드로 나눠서 처리" if glued else "  # 셸을 거치지 않는다. 값이 -로 시작하지 않는지도 확인"
    return f"subprocess.run([{', '.join(items)}]){note}"


def template_fix(call, pieces) -> str:
    text, names = "", []
    for piece in pieces:
        if isinstance(piece, str):
            text += piece
            continue
        name = piece.id if isinstance(piece, ast.Name) else f"value{len(names) + 1}"
        text += f"{{{{ {name} }}}}"
        names.append(f"{name}={write(piece)}")
    values = ", ".join(dict.fromkeys(names))
    if last_name(call.func) == "render_template_string":
        return f"render_template_string({text!r}, {values})"
    return f"{write(call.func)}({text!r}).render({values})"


def html_fix(pieces, env, reader) -> str:
    if len(pieces) == 1:
        return f"escape({write(pieces[0])})"
    text = "".join(p.replace("{", "{{").replace("}", "}}") if isinstance(p, str) else
                   f"{{escape({write(p)})}}" if reader.taint(p, env) else f"{{{write(p)}}}" for p in pieces)
    return f"f'''{text}'''" if '"' in text or "\n" in text else f'f"{text}"'


def read_code(code: str) -> Report:
    code = textwrap.dedent(code.replace("\r\n", "\n").replace("\t", "    ").strip("\n"))
    if not code.strip():
        raise ValueError("파이썬 코드를 넣어 주세요.")
    if len(code) > MAX_CODE:
        raise ValueError(f"코드가 너무 깁니다. {MAX_CODE:,}글자까지 넣을 수 있습니다.")
    try:
        tree = ast.parse(code)
        reader = Reader()
        reader.run(tree.body, {}, True)
        issues = reader.issues
    except SyntaxError as exc:
        raise ValueError(f"{exc.lineno or 1}번째 줄을 파이썬 코드로 읽을 수 없습니다. 빠진 괄호나 들여쓰기를 확인해 주세요.") from None
    except (RecursionError, MemoryError):
        raise ValueError("너무 깊게 겹친 코드라 읽지 않았습니다.") from None
    except ValueError:
        raise ValueError("파이썬 코드로 읽을 수 없는 글자가 들어 있습니다.") from None

    def hide(text):
        return re.sub(r"(['\"])([^'\"\n]*)\1", lambda m: f"{m[1]}{mask(m[2])}{m[1]}" if m[2] in secrets else m[0], text)
    secrets = {node.value for node in reader.secrets}
    lines = code.split("\n")
    for node in sorted(reader.secrets, key=lambda n: (n.lineno, n.col_offset), reverse=True):  # 뒤에서부터 바꿔야 자리가 안 밀린다
        first, last = lines[node.lineno - 1].encode(), lines[node.end_lineno - 1].encode()
        lines[node.lineno - 1:node.end_lineno] = [
            f'{first[:node.col_offset].decode()}"{mask(node.value)}"{last[node.end_col_offset:].decode()}', *[""] * (node.end_lineno - node.lineno)]
    lines = hide("\n".join(lines)).split("\n")
    report = make_report(issues, lines)
    for issue in report.issues:
        issue.good = hide(issue.good)
    return report


def make_report(issues, lines) -> Report:
    report = Report(sorted(issues, key=lambda i: (SEVERITY_ORDER.index(i.severity), i.line)), lines=len(lines))
    for issue in report.issues:
        issue.code = textwrap.dedent("\n".join(lines[issue.line - 1:min(issue.end, issue.line + 9)]))
    shown = {n for i in issues for n in range(i.line - NEAR, i.line + NEAR + 1) if 0 < n <= len(lines)}
    before = 0
    for no in sorted(shown):
        if no != before + 1:
            report.source.append((0, "", []))
        report.source.append((no, lines[no - 1], [i for i in report.issues if i.line == no]))
        before = no
    return report


def read_template(text: str, script=False) -> Report:
    text = text.replace("\r\n", "\n").replace("\t", "    ")
    if len(text) > MAX_CODE:
        raise ValueError(f"코드가 너무 깁니다. {MAX_CODE:,}글자까지 넣을 수 있습니다.")
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    issues = [Issue(severity, title, bisect.bisect(starts, start), bisect.bisect(starts, max(start, end - 1)), why, good, deep)
              for severity, title, start, end, why, good, deep in (template_check.find_js if script else template_check.find)(text)]
    return make_report(issues, [line[:500] for line in text.split("\n")])


def read_one(name: str, text: str) -> Report:
    """파일 이름으로, 붙여 넣은 글이면 생김새로 종류를 정한다."""
    kind = PurePosixPath(name).suffix.lower()
    if kind in TEMPLATES or not kind and re.match(r"\s*(<[!a-zA-Z]|\{%|\{#)", text):
        report = read_template(text)
    elif kind == ".js":
        report = read_template(text, script=True)
    else:
        report = read_code(text)
    report.name = name
    return report


def read_files(files) -> tuple[list[Report], list[str]]:
    """(문제가 있는 파일들, 알릴 말). files는 (이름, 내용을 읽는 함수)의 묶음."""
    reports, notes, broken, seen, total = [], [], [], 0, 0
    for name, load in files:
        path = PurePosixPath(name)
        if any(part.lower() in SKIP_DIRS or part.startswith(".") for part in path.parts[:-1]):
            continue
        if SECRET_FILES.fullmatch(path.name):
            notes.append(f"{clean(name)}: 비밀 값이 담기는 파일입니다. GitHub에 올라가지 않게 .gitignore에 적으세요. 내용은 읽지 않았습니다.")
            continue
        if path.suffix.lower() not in (".py", ".js", *TEMPLATES) or path.name.endswith(".min.js"):
            continue
        if seen >= MAX_FILES or total >= MAX_TOTAL:
            notes.append(f"파일이 많아 앞의 {seen}개만 살펴봤습니다.")
            break
        data = load()
        seen, total = seen + 1, total + len(data)
        if not data.strip():
            continue
        try:
            report = read_one(clean(name), data.decode("utf-8-sig", "replace"))
        except ValueError as exc:
            broken.append(f"{clean(name)}: {exc}")
            continue
        if report.issues:
            reports.append(report)
    notes += broken[:10] + ([f"그 밖에 {len(broken) - 10}개 파일도 읽지 못했습니다."] if len(broken) > 10 else [])
    if not seen and not notes:
        raise ValueError("살펴볼 파이썬, HTML, 자바스크립트 파일이 없습니다.")
    reports.sort(key=lambda r: (SEVERITY_ORDER.index(r.issues[0].severity), r.name))
    return reports, [f"파일 {seen}개를 살펴봤습니다.", *notes]


def read_zip(data: bytes) -> tuple[list[Report], list[str]]:
    """압축을 디스크에 풀지 않고 메모리에서 정해진 크기까지만 읽는다."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            def load(info):
                with box.open(info) as member:
                    return member.read(MAX_CODE * 4 + 1)
            return read_files((info.filename, lambda info=info: load(info)) for info in box.infolist() if not info.is_dir())
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, NotImplementedError, RuntimeError, struct.error):  # RuntimeError: 암호가 걸린 파일
        raise ValueError("압축 파일을 읽을 수 없습니다. 깨졌거나 암호가 걸려 있는지 확인해 주세요.") from None


SAMPLE = '''\
import hashlib, os, random, sqlite3
from flask import Flask, redirect, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "my-shop-key-2026"
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/search")
def search():
    word = request.args.get("q", "")
    rows = db.execute(f"SELECT name FROM items WHERE name LIKE '%{word}%'").fetchall()
    return f"<h1>{word} 검색 결과 {len(rows)}개</h1>"


@app.route("/item/<int:item_id>")
def item(item_id):
    row = db.execute("SELECT name FROM items WHERE id = ?", (item_id,)).fetchone()
    return {"name": row[0]}


@app.route("/ping", methods=["POST"])
def ping():
    host = request.form["host"]
    os.system("ping -c 1 " + host)
    return redirect(request.form.get("next", "/"))


@app.route("/join", methods=["POST"])
def join():
    password = hashlib.md5(request.form["password"].encode()).hexdigest()
    reset_token = random.randint(100000, 999999)
    db.execute("INSERT INTO users VALUES (?, ?, ?)", (request.form["name"], password, reset_token))
    return "가입했습니다."


app.run(debug=True)
'''


def register(app):
    @app.route("/tools/code", methods=["GET", "POST"])
    def code_check():
        reports, notes, error = None, [], None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    reports = [read_code(SAMPLE)]
                elif upload and upload.filename.lower().endswith(".zip"):
                    reports, notes = read_zip(upload.read())
                elif upload and upload.filename:
                    reports = [read_one(clean(upload.filename), upload.read().decode("utf-8-sig", "replace"))]
                else:
                    reports = [read_one("", request.form.get("code", ""))]
            except ValueError as exc:
                error = str(exc)
        total = sum(len(r.issues) for r in reports or [])
        return render_template("code_check.html", reports=reports, notes=notes, total=total, limit=MAX_SHOWN, error=error, topics=TOPICS), 400 if error else 200


def main(argv) -> int:
    """python -m lab.code_check 폴더나_파일"""
    if len(argv) != 1 or not (root := Path(argv[0])).exists():
        print("쓰는 법: python -m lab.code_check 폴더나_파일")
        return 2
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    base = root.parent if root.is_file() else root
    try:
        reports, notes = read_files((p.relative_to(base).as_posix(), p.read_bytes) for p in paths)
    except ValueError as exc:
        print(exc)
        return 2
    print("\n".join(notes))
    for report in reports:
        for issue in report.issues:
            print(f"\n[{issue.severity}] {issue.title}  {report.name}:{issue.line}\n  {issue.why} {issue.flow}".rstrip())
            print(textwrap.indent(f"문제: {issue.code}\n고침: {issue.good}", "  "))
    return 1 if reports else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="replace")
    sys.exit(main(sys.argv[1:]))
