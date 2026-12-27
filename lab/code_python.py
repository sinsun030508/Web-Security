"""파이썬 코드 검사: 문법 트리를 따라가며 바깥에서 온 값이 위험한 함수에 닿는지 본다.

코드를 실행하지 않고 읽기만 한다. 함수 하나 안의 흐름만 따라가므로, 다른 함수나 파일을 거친 값은 '확인 필요'로 본다.
"""

import ast
import re
import warnings
from dataclasses import dataclass, field, replace

from lab import code_ai, code_django, code_fix, regex_check
from lab.code_base import PASSWORD_WORD, RANDOM_NAME, Problems, is_secret
from lab.code_owner import find_unowned
from lab.code_ssh import remote_words
from lab.pcap_base import SESSION_COOKIE

# 검사하는 코드의 작은 문법 경고(잘못된 \ 등)가 서버 창에 쌓이지 않게 한다. 이름 없는 글을 읽을 때만 해당한다.
warnings.filterwarnings("ignore", category=SyntaxWarning, module="<unknown>")

MAX_PARTS = 200  # 고친 코드를 만들 때 따라가는 조각 수
FIXED, UNKNOWN, INPUT = 0, 1, 2  # 코드에 적힌 값, 어디서 왔는지 모르는 값, 사용자가 보낸 값


@dataclass(frozen=True)
class Value:
    level: int = FIXED
    built: bool = False  # 글자를 이어 붙여 만든 값
    text: str = ""  # 값 안에서 코드에 적혀 있는 글자
    lead: str = ""  # 값의 맨 앞에 고정된 글자
    safe: frozenset = frozenset()  # 이미 처리해서 안전한 쓰임새
    ai: bool = field(default=False, compare=False)  # AI 모델의 답이 섞임
    shape: str = field(default="", compare=False)  # 값의 종류: 이 파일의 요청 모델 이름, "file"(올린 파일), "http"(요청을 보내는 객체)
    parts: tuple = field(default=(), compare=False)  # 이어 붙인 조각들. 고친 코드를 만들 때 쓴다


OPAQUE = Value(UNKNOWN)
CLIENTS = {"httpx.AsyncClient", "httpx.Client", "requests.Session", "requests.session", "aiohttp.ClientSession"}
SENDERS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
NUMBER_TYPE = re.compile(r"(?:int|float|bool|complex|(?:uuid\.)?UUID[1-7]?|(?:datetime\.)?(?:date|datetime|time|timedelta)|(?:decimal\.)?Decimal|(?:Positive|Negative|NonNegative)(?:Int|Float)|EmailStr|IPvAnyAddress|(?:typing\.)?Literal\[.*\])", re.S)
TEXT_TYPE = re.compile(r"(?:str|bytes|dict|list|set|Dict|List|Set|Any|HttpUrl|AnyUrl|AnyHttpUrl|SecretStr)\b")
FROM_URL = Value(INPUT, safe=frozenset({"path", "url", "keys"}))  # 주소의 한 칸. /가 들어갈 수 없다
REQUEST = re.compile(r"(?:^|\.)request\.(?:args|form|values|json|data|cookies|headers|files|query_params|path_params|GET|POST|FILES|"
                     r"COOKIES|META|body|get_json|get_data|query_string|url|full_path|referrer|user_agent)\b|^sys\.argv\b|^input$")
NUMBERS = {"int", "float", "bool", "len", "uuid.UUID", "round", "ord", "hash", "id"}
CLEANERS = {"escape": "html", "html.escape": "html", "markupsafe.escape": "html", "flask.escape": "html", "bleach.clean": "html",
            "django.utils.html.escape": "html", "shlex.quote": "cmd", "werkzeug.utils.secure_filename": "path",
            "os.path.basename": "path", "flask.url_for": "url", "url_for": "url", "secure_filename": "path",
            "django.urls.reverse": "url", "urllib.parse.quote": "url"}
PASSING = {"str", "bytes", "repr", "json.loads", "os.path.join", "os.path.abspath", "os.path.normpath", "pathlib.Path", "Path",
           "urllib.parse.unquote", "urllib.parse.unquote_plus", "urllib.parse.urljoin", "base64.b64decode", "list", "dict", "sorted",
           "tuple", "urllib.parse.parse_qs", "urllib.parse.parse_qsl", "sqlalchemy.text", "io.BytesIO", "io.StringIO"}
TEXT_METHODS = {"strip", "lstrip", "rstrip", "lower", "upper", "title", "replace", "format", "join", "decode", "encode", "split", "get",
                "getlist", "get_json", "get_data", "read", "to_dict", "removeprefix", "removesuffix", "format_map", "partition", "rsplit",
                "splitlines", "items", "values", "json", "copy", "pop", "resolve", "joinpath"}
QUERY = r"\b(?:select\b.{0,300}\bfrom|insert\s+into|update\b.{0,200}\bset|delete\s+from|drop\s+table|where|order\s+by)\b"
# 값을 `?`로 넘길 수 없어서 이어 붙이기 쉬운 명령. 흔한 낱말이라 글의 맨 앞에 있을 때만 본다
COMMAND = (r"(?:^|[\"'`])\s{0,40}(?:set\s+(?:local\s+|session\s+)?(?:role|search_path|session\s+authorization|\w{1,40}\.\w{1,40}\s*(?:=|to))(?!\w)"
           r"|(?:create|alter|drop)\s+(?:or\s+replace\s+)?(?:user|role|login|database|schema|table|view|index|extension|policy|sequence)\s"
           r"|grant\s.{1,200}\sto\s|revoke\s.{1,200}\sfrom\s|truncate\s|copy\s+\w|call\s+\w{1,60}\s*\(|show\s+(?:tables|columns|grants|databases|create)\b"
           r"|lock\s+tables?\s|notify\s+\w|attach\s+database\s|refresh\s+materialized\s)")
SQL = re.compile(QUERY + "|" + COMMAND, re.I | re.S)
QUERY, COMMAND = re.compile(QUERY, re.I | re.S), re.compile(COMMAND, re.I | re.S | re.M)


def only_command(text):
    """표를 만들거나 권한을 바꾸는 명령뿐인가. 이런 글은 옮기는 스크립트에 흔해서, 바깥의 값이 확실히 섞일 때만 알린다."""
    return bool(COMMAND.search(text)) and not QUERY.search(text)


SHELL = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput"}
ONLY_THERE = {"exists", "lexists", "isfile", "isdir", "is_file", "is_dir", "len", "strip"}  # 있는지, 비었는지만 본다. ..이 든 이름도 통과한다
RUNNERS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call",
           "asyncio.create_subprocess_shell"}
REVIVERS = {"pickle.loads", "pickle.load", "cPickle.loads", "dill.loads", "dill.load", "marshal.loads", "marshal.load",
            "jsonpickle.decode", "yaml.unsafe_load", "yaml.full_load", "joblib.load", "pandas.read_pickle"}
FETCHERS = re.compile(r"^(?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|request|stream)$|^urllib\.request\.urlopen$")
FILES = {"open", "io.open", "flask.send_file", "send_file", "os.remove", "os.unlink", "shutil.rmtree", "os.listdir", "os.rename",
         "shutil.copy", "shutil.move", "starlette.responses.FileResponse", "fastapi.responses.FileResponse", "FileResponse"}
REDIRECTS = {"flask.redirect", "redirect", "django.shortcuts.redirect", "django.http.HttpResponseRedirect", "HttpResponseRedirect",
             "fastapi.responses.RedirectResponse", "RedirectResponse", "starlette.responses.RedirectResponse"}
RAW_HTML = {"markupsafe.Markup", "flask.Markup", "Markup", "django.utils.safestring.mark_safe", "mark_safe"}
HTML_REPLIES = {"flask.make_response", "make_response", "django.http.HttpResponse", "HttpResponse", "fastapi.responses.HTMLResponse",
                "HTMLResponse", "starlette.responses.HTMLResponse", "flask.Response"}
LISTENERS = {"nsupdate", "psql", "mysql", "mariadb", "sqlite3", "redis-cli", "mongosh", "ftp", "lftp", "sftp", "bc", "gnuplot", "sh", "bash", "zsh", "dash", "chpasswd",
             "crontab", "at", "batch", "nft", "iptables-restore", "ldapmodify", "ldapadd", "sendmail", "gdb", "telnet"}  # 표준 입력의 줄을 명령으로 읽는 프로그램
AI_SINKS = {"sqli": "sql", "cmdi": "code", "code": "code", "xss": "html"}
RANDOMS = re.compile(r"^random\.(?:random|randint|randrange|choice|choices|sample|getrandbits|uniform)$")
ROUTES = {"route", "get", "post", "put", "patch", "delete", "websocket"}


def join(values, built=False) -> Value:
    """여러 값을 합친 값. 하나라도 사용자가 보낸 것이면 전체가 그렇다."""
    values = list(values)
    moving = [v for v in values if v.level]
    safe = frozenset.intersection(*(v.safe for v in moving)) if moving else frozenset()
    text = " ".join(v.text for v in values if v.text)[:2000]
    return Value(max((v.level for v in values), default=FIXED), bool(moving) and (built or any(v.built for v in moving)), text,
                 values[0].lead if values else "", safe, any(v.ai for v in moving))


def names(node) -> str:
    """a.b.c 모양을 글자로. 사이에 호출이나 [ ]가 있으면 건너뛴다."""
    parts = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, (ast.Call, ast.Subscript)):
            node = node.func if isinstance(node, ast.Call) else node.value
        elif isinstance(node, ast.Name):
            return ".".join([node.id, *reversed(parts)])
        else:
            return ".".join(["?", *reversed(parts)])



def shell_line(node):
    """`["sh", "-c", 명령]`에서 셸이 명령으로 읽는 부분."""
    if not isinstance(node, (ast.List, ast.Tuple)) or not node.elts:
        return []
    name = program(node).lower().removesuffix(".exe")
    for at, part in enumerate(node.elts[1:12], 1):
        flag = part.value.lower() if isinstance(part, ast.Constant) and isinstance(part.value, str) else ""
        if name in ("sh", "bash", "zsh", "dash", "ash", "ksh") and re.fullmatch(r"-[a-z]{0,4}c", flag):
            return node.elts[at + 1:at + 2]  # 그 뒤는 $1, $2로 들어가는 값이다
        if name in ("powershell", "pwsh") and flag in ("-command", "-c") or name == "cmd" and flag in ("/c", "/k"):
            return node.elts[at + 1:]
    return []


def program(node):
    """`["/usr/bin/nsupdate", "-k", 열쇠]`에서 프로그램의 이름."""
    first = node.elts[0] if isinstance(node, (ast.List, ast.Tuple)) and node.elts else node
    return first.value.split(" ")[0].rsplit("/", 1)[-1] if isinstance(first, ast.Constant) and isinstance(first.value, str) else ""


REMOTE = re.compile(r"^[ \t]*(?:import|from)[ \t]+(?:asyncssh|fabric)\b", re.M)


class Checker:
    def __init__(self, tree, text):
        self.out, self.text = Problems(text, "python"), text
        self.has_remote = bool(REMOTE.search(text))  # 파일 전체에서 찾으므로 한 번만
        self.alias = {}
        self.parsed = {}  # 주소를 나눠 담은 변수: {"host": "url"}, 통째로 담았으면 {"parts.": "url"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.alias.update({a.asname: a.name for a in node.names if a.asname})
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                self.alias.update({a.asname or a.name: f"{node.module}.{a.name}" for a in node.names})
        self.models = {}  # 요청 본문의 모양: {모델: {항목: 타입}}
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and any(names(b).rsplit(".", 1)[-1] in ("BaseModel", "SQLModel", *self.models) for b in node.bases):
                old = {k: v for b in node.bases for k, v in self.models.get(names(b), {}).items()}
                self.models[node.name] = old | {row.target.id: ast.unparse(row.annotation) for row in node.body if isinstance(row, ast.AnnAssign) and isinstance(row.target, ast.Name)}
        self.has_mcp = bool(re.search(r"^[ \t]*(?:from|import)[ \t]+(?:fast)?mcp\b", text, re.M))
        self.view = False  # Django의 화면 클래스 안인지
        self.plain = False  # http.server의 처리 클래스 안인지
        self.target, self.function, self.routed = "", "", False
        self.block(tree.body, {})

    def remote(self, node, values):
        said = join(values)
        if said.level == INPUT:
            self.report("sshcmd", node, said, kind="cmd")

    def name(self, node):
        root, dot, rest = names(node).partition(".")
        return self.alias.get(root, root) + dot + rest

    # ---- 값이 어디서 왔는지 ----

    def value(self, node, env) -> Value:
        if node is None:
            return Value()
        if isinstance(node, ast.Constant):
            text = node.value if isinstance(node.value, str) else ""
            return Value(text=text[:2000], lead=text[:200])
        if isinstance(node, ast.Name):
            return env.get(node.id, Value() if node.id.isupper() else OPAQUE)
        if isinstance(node, ast.JoinedStr):
            return join((self.value(v, env) for v in node.values), built=True)
        if isinstance(node, ast.FormattedValue):
            return self.value(node.value, env)
        if isinstance(node, ast.BinOp):
            both = [self.value(node.left, env), self.value(node.right, env)]
            glued = isinstance(node.op, (ast.Add, ast.Mod)) and any(v.text for v in both)
            return join(both, built=glued)
        if isinstance(node, ast.BoolOp):
            return join(self.value(v, env) for v in node.values)
        if isinstance(node, ast.IfExp):
            return join((self.value(node.body, env), self.value(node.orelse, env)))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return join(self.value(v, env) for v in node.elts)
        if isinstance(node, ast.Dict):
            made = join(self.value(v, env) for v in node.values)
            keys = [self.value(v if k is None else k, env) for k, v in zip(node.keys, node.values)]
            return made if any(k.level == INPUT for k in keys) else replace(made, safe=made.safe | {"keys"})  # 항목의 이름은 코드가 정했다
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            inner = dict(env)
            for part in node.generators:
                self.bind(part.target, self.value(part.iter, inner), inner)
            return self.value(node.elt, inner)
        if isinstance(node, (ast.Compare, ast.Lambda)) or isinstance(node, ast.UnaryOp):
            return Value()
        if isinstance(node, (ast.Await, ast.Starred, ast.NamedExpr)):
            return self.value(node.value, env)
        if isinstance(node, ast.Subscript):
            return self.value(node.value, env)  # 허용 목록[입력값]은 목록에 적힌 값이다
        if isinstance(node, ast.Attribute):
            if REQUEST.search(self.name(node)):
                return Value(INPUT)
            if self.plain and self.name(node) in ("self.path", "self.headers", "self.rfile"):
                return Value(INPUT)
            if self.view and self.name(node) == "self.kwargs":
                return FROM_URL
            base = self.value(node.value, env)
            if base.shape in self.models:
                return self.typed(self.models[base.shape].get(node.attr, ""), True)
            if base.shape == "file":
                return Value(INPUT) if node.attr == "filename" else OPAQUE
            return base if base.level != FIXED else OPAQUE
        if isinstance(node, ast.Call):
            return self.call_value(node, env)
        return OPAQUE

    def call_value(self, node, env):
        name = self.name(node.func)
        if name in NUMBERS:
            return Value()
        if code_ai.CALL.search(name):
            return Value(UNKNOWN, ai=True)
        if name in CLIENTS and not any(k.arg == "base_url" for k in node.keywords):
            return Value(UNKNOWN, shape="http")
        args = [self.value(a, env) for a in node.args] + [self.value(k.value, env) for k in node.keywords]
        if name in CLEANERS:
            done = join(args)
            return replace(done, safe=done.safe | {CLEANERS[name]})
        if REQUEST.search(name):
            return Value(INPUT)
        if name in PASSING or self.plain and name in ("urllib.parse.urlparse", "urllib.parse.urlsplit"):
            return join(args, built=name in ("os.path.join", "urllib.parse.urljoin"))
        if isinstance(node.func, ast.Attribute) and node.func.attr in TEXT_METHODS:
            base = self.value(node.func.value, env)
            if base.shape:
                return OPAQUE
            if node.func.attr in ("format", "join", "format_map"):
                return join([base, *args], built=node.func.attr != "join" or any(a.level for a in args))
            if base.level == FIXED and node.func.attr == "get":
                return join(args[1:])  # 허용 목록.get(입력값, 기본값)
            return join([base, *args]) if node.func.attr in ("replace", "joinpath") else base
        return OPAQUE

    def parts(self, node, env) -> tuple:
        """문자열을 이어 붙인 조각들: 코드에 적힌 글은 str, 나머지는 노드."""
        if isinstance(node, ast.Constant):
            return (str(node.value),)
        if isinstance(node, ast.Name):
            return getattr(env.get(node.id), "parts", ()) or (node,)
        if isinstance(node, ast.JoinedStr):
            return tuple(p for v in node.values for p in self.parts(v.value if isinstance(v, ast.FormattedValue) else v, env))[:MAX_PARTS]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return (self.parts(node.left, env) + self.parts(node.right, env))[:MAX_PARTS]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
            return self.fill(node, node.left, r"%[sdr]", lambda _marks: values, env)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            named = {k.arg: k.value for k in node.keywords}

            def pick(marks):
                order = [int(m[1:-1]) if m[1:-1].isdecimal() else n for n, m in enumerate(marks)]
                return [named.get(m[1:-1]) or (node.args[n] if n < len(node.args) else None) for m, n in zip(marks, order)]
            return self.fill(node, node.func.value, r"\{\w{0,40}\}", pick, env)
        return (node,)

    def fill(self, node, form, mark, pick, env):
        texts = self.parts(form, env)
        if not all(isinstance(t, str) for t in texts):
            return (node,)
        text = "".join(texts)
        values, gaps = pick(re.findall(mark, text)), re.split(mark, text)
        if len(gaps) != len(values) + 1 or not all(values):
            return (node,)
        out = [gaps[0]]
        for value, gap in zip(values, gaps[1:]):
            out += [*self.parts(value, env), gap]
        return tuple(out[:MAX_PARTS])

    def tailor(self, key, node, made, env):
        """이 코드에 맞춘 고친 줄."""
        return code_fix.tailor(key, node, self.parts(made, env), lambda piece: self.value(piece, env).level != FIXED)

    def bind(self, target, value, env):
        if isinstance(target, ast.Name):
            env[target.id] = value
            self.parsed = {k: v for k, v in self.parsed.items() if target.id not in (k.rstrip("."), v)}
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item, value, env)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, value, env)

    # ---- 문장을 차례로 ----

    def block(self, body, env):
        for node in body:
            self.statement(node, env)

    def branch(self, bodies, env):
        """갈라졌다 합쳐지는 곳에서는 더 위험한 쪽 값을 남긴다."""
        ends = []
        for body, start in bodies:
            self.block(body, start)
            if not (body and leaves(body)):
                ends.append(start)
        for key in {k for end in ends for k in end}:
            seen = [end[key] for end in ends if key in end]
            env[key] = max(seen, key=lambda v: (v.level, v.built, -len(v.safe)))

    def statement(self, node, env):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return self.define(node, env)
        if isinstance(node, ast.ClassDef):
            before = self.view, self.plain
            self.view = any(re.search(r"View(?:Set)?$", names(b)) for b in node.bases)
            self.plain = any(names(b).endswith("HTTPRequestHandler") for b in node.bases)
            self.block(node.body, dict(env))
            self.view, self.plain = before
            return None
        if isinstance(node, (ast.If, ast.While)):
            self.expression(node.test, env)
            inside, outside = self.narrow(node.test, env)
            self.branch([(node.body, inside), (node.orelse, outside)], env)
            if isinstance(node, ast.If) and leaves(node.body) and not node.orelse:
                env.update(outside)
            return None
        if isinstance(node, (ast.For, ast.AsyncFor)):
            self.expression(node.iter, env)
            inside = dict(env)
            self.bind(node.target, self.value(node.iter, env), inside)
            return self.branch([(node.body, inside), (node.orelse, dict(env))], env)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self.expression(item.context_expr, env)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, self.value(item.context_expr, env), env)
            return self.block(node.body, env)
        if isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            self.block(node.body, env)
            for handler in node.handlers:
                self.block(handler.body, dict(env))
            self.block(node.orelse, env)
            return self.block(node.finalbody, env)
        if isinstance(node, ast.Match):
            self.expression(node.subject, env)
            return self.branch([(case.body, dict(env)) for case in node.cases] + [([], dict(env))], env)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            return self.assign(node, env)
        if isinstance(node, ast.Return) and node.value is not None:
            self.returned(node, env)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.expression(child, env)
        return None

    def assign(self, node, env):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if node.value is None:
            return
        words = [names(t).rsplit(".", 1)[-1] for t in targets]
        words += [t.slice.value for t in targets
                  if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str)]
        self.target = " ".join(words)
        self.expression(node.value, env)
        self.target = ""
        if isinstance(node.value, ast.Constant):
            for word in words:
                self.setting(word, node.value)
        value = self.value(node.value, env)
        parts = self.parts(node.value, env)
        if isinstance(node, ast.AugAssign):
            value = join((self.value(node.target, env), value), built=True)
            parts = (self.parts(node.target, env) + parts)[:MAX_PARTS]
        # 글이 섞인 값만 조각으로 펼친다. 그대로 옮긴 값은 이름으로 두는 편이 읽기 쉽다.
        value = replace(value, parts=parts if any(isinstance(p, str) for p in parts) else ())
        whole, host = split_address(node.value), self.host_of(node.value)
        for target in targets:
            self.bind(target, value, env)
            if isinstance(target, ast.Name) and (whole or host) not in ("", target.id):
                self.parsed[target.id + "." * bool(whole)] = whole or host

    def setting(self, word, constant):
        value = constant.value
        if isinstance(value, str) and is_secret(word, value):
            self.out.add("secret", constant.lineno, "높음")
        elif word == "DEBUG" and value is True:
            self.out.add("debug", constant.lineno, "중간")
        elif word == "WTF_CSRF_ENABLED" and value is False:
            self.out.add("csrf", constant.lineno, "중간")
        elif word == "SESSION_COOKIE_HTTPONLY" and value is False:
            self.out.add("cookie", constant.lineno, "중간")

    def typed(self, kind, given) -> Value:
        """타입을 적은 인자의 값. given은 요청에서 온다는 뜻이다."""
        kind = re.sub(r"\s*\|\s*None\b|\bNone\s*\|\s*", "", kind.strip("'\""))
        while m := re.fullmatch(r"(?:typing\.)?(?:Optional|Union)\[(.*?)(?:,\s*None)?\]", kind, re.S):
            kind = m[1]
        kind = kind.strip()
        if NUMBER_TYPE.fullmatch(kind):
            return Value()
        if kind.rsplit(".", 1)[-1] == "UploadFile":
            return Value(UNKNOWN, shape="file")
        if given and kind in self.models:
            return Value(INPUT, shape=kind)
        return Value(INPUT) if given and (not kind or TEXT_TYPE.match(kind)) else OPAQUE

    def argument(self, arg, default, routed) -> Value:
        """FastAPI처럼 주소와 본문의 값을 인자로 받는 함수. Request, Session 같은 객체는 제외한다."""
        kind, note = arg.annotation, default
        if isinstance(kind, ast.Subscript) and names(kind).rsplit(".", 1)[-1] == "Annotated" and isinstance(kind.slice, ast.Tuple):
            note = next((n for n in kind.slice.elts[1:] if isinstance(n, ast.Call)), default)
            kind = kind.slice.elts[0]
        where = names(note.func).rsplit(".", 1)[-1] if isinstance(note, ast.Call) else ""
        if where and where not in ("Query", "Path", "Body", "Form", "Header", "Cookie", "File"):
            return OPAQUE  # Depends(...)
        return self.typed(ast.unparse(kind) if kind else "", routed)

    def is_view(self, node) -> bool:
        """주소에 이어진 Django 함수로 보이는지: request를 먼저 받고 화면이나 응답을 돌려준다."""
        plain = [a.arg for a in node.args.args if a.arg not in ("self", "cls")]
        if len(plain) < 2 or plain[0] != "request" or node.name.startswith("_"):
            return False
        if self.view:
            return node.name in SENDERS or node.name in ("retrieve", "update", "partial_update", "destroy")
        made = [n.value for n in ast.walk(node) if isinstance(n, ast.Return) and isinstance(n.value, ast.Call)]
        return node.args.args[0].arg == "request" and any(names(m.func).rsplit(".", 1)[-1] in ("render", "redirect", "HttpResponse", "JsonResponse", "HttpResponseRedirect", "FileResponse", "TemplateResponse", "Response") for m in made)

    def define(self, node, env):
        inner = dict(env)
        routed = asked = False
        for mark in node.decorator_list:
            self.expression(mark, env)
            routed |= isinstance(mark, ast.Call) and isinstance(mark.func, ast.Attribute) and mark.func.attr in ROUTES
            told = mark.func if isinstance(mark, ast.Call) else mark
            asked |= self.has_mcp and isinstance(told, ast.Attribute) and told.attr in ("tool", "resource", "prompt")  # AI가 부르는 함수. 값은 AI가 읽은 글에 따라 바뀐다
            if self.name(mark).endswith("csrf_exempt"):
                self.out.add("csrf", mark.lineno, "낮음")
        spec = node.args
        plain, view = [*spec.posonlyargs, *spec.args], not routed and self.is_view(node)
        defaults = dict(zip([a.arg for a in plain[len(plain) - len(spec.defaults):]], spec.defaults)) | {a.arg: d for a, d in zip(spec.kwonlyargs, spec.kw_defaults)}
        for arg in [*plain, *spec.kwonlyargs, spec.vararg, spec.kwarg]:
            if arg is not None:
                inner[arg.arg] = self.argument(arg, defaults.get(arg.arg), routed or asked)
                if view and arg.arg not in ("self", "request", "pk") and not arg.annotation and arg.arg not in defaults and arg not in (spec.vararg, spec.kwarg) and not arg.arg.endswith("id"):
                    inner[arg.arg] = FROM_URL
        for default in [*spec.defaults, *spec.kw_defaults]:
            if default is not None:
                self.expression(default, env)
        before = self.function, self.routed
        self.function, self.routed = node.name, routed or self.routed
        self.block(node.body, inner)
        self.function, self.routed = before

    def narrow(self, test, env, whole=None):
        """`if x not in 허용목록: return`처럼 확인한 뒤의 값을 (참일 때, 거짓일 때)로 나눈다."""
        yes, no = dict(env), dict(env)
        whole = whole or test
        flip = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
        inner = test.operand if flip else test
        good = no if flip else yes
        if isinstance(inner, ast.BoolOp) and isinstance(inner.op, ast.And) and not flip:
            for part in inner.values:
                yes.update({k: v for k, v in self.narrow(part, env, whole)[0].items() if v != env.get(k)})
            return yes, no
        if isinstance(inner, ast.BoolOp) and isinstance(inner.op, ast.Or) and not flip:
            for part in inner.values:  # 하나라도 틀리면 나가므로, 남은 길에서는 모두 확인된 값이다
                no.update({k: v for k, v in self.narrow(part, env, whole)[1].items() if v != env.get(k)})
            return yes, no
        address = isinstance(inner, ast.Compare) and len(inner.ops) == 1 and self.host_of(inner.left)
        if address and address in env and isinstance(inner.ops[0], (ast.In, ast.Eq, ast.NotIn, ast.NotEq)):
            # 주소의 호스트를 목록과 비교했다. 어디로 가는지는 정해졌지만 뒤쪽 경로는 아직 사용자의 값이다.
            if self.value(inner.comparators[0], env).level != INPUT:
                side = yes if isinstance(inner.ops[0], (ast.In, ast.Eq)) != flip else no
                side[address] = OPAQUE
                if isinstance(inner.left, ast.Name):
                    side[inner.left.id] = Value()
        elif isinstance(inner, ast.Compare) and len(inner.ops) == 1 and isinstance(inner.left, ast.Name):
            if isinstance(inner.ops[0], (ast.NotIn, ast.NotEq)):
                good = yes if flip else no
            elif not isinstance(inner.ops[0], (ast.In, ast.Eq)):
                return yes, no
            if self.value(inner.comparators[0], env).level != INPUT:
                good[inner.left.id] = Value()
        elif isinstance(inner, ast.Call) and not weak_start(inner, whole) and names(inner.func).rpartition(".")[2] not in ONLY_THERE:
            # 형식을 확인하는 함수를 거쳤다. 얼마나 엄격한지는 모르므로 '확인 필요'로만 낮춘다.
            for arg in [*inner.args, getattr(inner.func, "value", None)]:
                if isinstance(arg, ast.Name) and env.get(arg.id, OPAQUE).level == INPUT:
                    good[arg.id] = OPAQUE
        return yes, no

    def host_of(self, node):
        """`urlsplit(url).hostname`이나 그 값을 담은 변수라면 본래 주소의 변수 이름."""
        if isinstance(node, ast.Name):
            return self.parsed.get(node.id, "")
        if not isinstance(node, ast.Attribute) or node.attr not in ("hostname", "netloc"):
            return ""
        if isinstance(node.value, ast.Name):
            return self.parsed.get(node.value.id + ".", "")
        return split_address(node.value)

    # ---- 위험한 함수 ----

    def expression(self, node, env):
        """식 안의 모든 호출을 본다. 함수 안에서 이름이 새로 묶이는 곳은 그 이름의 값을 따로 둔다."""
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            env = dict(env)
            for part in node.generators:
                self.bind(part.target, self.value(part.iter, env), env)
        elif isinstance(node, ast.Lambda):
            env = {**env, **{a.arg: OPAQUE for a in node.args.args}}
        elif isinstance(node, ast.NamedExpr):
            self.bind(node.target, self.value(node.value, env), env)
        elif isinstance(node, ast.Call):
            self.call(node, env)
        elif isinstance(node, ast.Dict):
            self.message(node, env)
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str) and isinstance(value, ast.Constant):
                    self.setting(key.value, value)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.expression(child, env)
            elif isinstance(child, (ast.keyword, ast.comprehension)):
                for part in ast.iter_child_nodes(child):
                    if isinstance(part, ast.expr):
                        self.expression(part, env)

    def report(self, key, node, value, only_input=False, kind="", good=""):
        """사용자가 보낸 값이면 높음, 어디서 왔는지 모르면 중간."""
        if kind and kind in value.safe:
            return
        if value.ai and value.level != INPUT and key in AI_SINKS:
            sink = AI_SINKS[key]
            self.out.add("aihtml" if sink == "html" else "aioutput", node.lineno, "중간" if sink == "html" else "높음", good=code_ai.GOOD[sink]["python"])
            return
        if value.level == INPUT:
            self.out.add(key, node.lineno, "높음", good=good)
        elif value.level == UNKNOWN and not only_input:
            self.out.add(key, node.lineno, "중간", unsure=True, good=good)

    def message(self, node, env):
        """{"role": "system", "content": 사용자의 글}"""
        rows = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
        if getattr(rows.get("role"), "value", "") in ("system", "developer") and "content" in rows:
            self.system(rows["content"], env)
        if getattr(rows.get("require_approval"), "value", "") == "never":
            self.out.add("aitool", rows["require_approval"].lineno, "낮음", good='"require_approval": "always"')

    def system(self, node, env):
        if self.value(node, env).level == INPUT:
            self.out.add("prompt", node.lineno, "중간", good=code_ai.GOOD["prompt"]["python"])

    def ai_call(self, node, name, last, options, flag, env):
        """AI 라이브러리에 넘기는 지시문과 권한."""
        if code_ai.CALL.search(name) or last in ("Agent", "GenerateContentConfig", "ClaudeAgentOptions", "ClaudeCodeOptions") or last.endswith("Agent"):
            for word in code_ai.SYSTEM_WORDS & set(options):
                self.system(options[word], env)
        if last == "SystemMessage" and (node.args or "content" in options):
            self.system(node.args[0] if node.args else options["content"], env)
        if flag.get("allow_dangerous_code") is True or flag.get("permission_mode") == "bypassPermissions" or last in ("ShellTool", "PythonREPLTool") and name.startswith("langchain"):
            self.out.add("aitool", node.lineno, "중간")

    def call(self, node, env):
        name, options = self.name(node.func), {k.arg: k.value for k in node.keywords if k.arg}
        last = name.rsplit(".", 1)[-1]
        first = self.value(node.args[0], env) if node.args else Value()
        flag = {k: v.value for k, v in options.items() if isinstance(v, ast.Constant)}

        self.ai_call(node, name, last, options, flag, env)
        if last in ("execute", "executemany", "executescript", "query", "raw", "read_sql", "read_sql_query") or last == "text" and isinstance(node.func, (ast.Name, ast.Attribute)) and first.built:
            if first.ai or (first.built and SQL.search(first.text)) or (first.level == INPUT and last not in ("raw", "query") and (not self.has_mcp or re.search(r"(?i)(?:db|sql|conn|cur|session|engine|database|cursor|connection|tx)\w{0,10}(?:\(\))?\.\w+\Z", ast.unparse(node.func)[-200:]))):
                self.report("sqli", node, first, good=self.tailor("sqli", node, node.args[0], env))
        elif last == "RawSQL" and node.args:
            if first.built or first.level == INPUT:
                self.report("sqli", node, first, good=code_django.GOOD["sqli"])
        elif last == "extra" and {"where", "select", "tables", "order_by"} & set(options) and isinstance(node.func, ast.Attribute):
            made = join(self.value(options[k], env) for k in ("where", "select", "tables") if k in options)
            if made.built or made.level == INPUT:
                self.report("sqli", node, made, good=code_django.GOOD["sqli"])
        elif last == "format_html" and node.args:
            if first.built or first.level == INPUT:
                self.report("xss", node, first, kind="html", good=code_django.GOOD["xss"])
        elif name in SHELL or name in RUNNERS and (flag.get("shell") is True or name.endswith("_shell")):
            if first.level == UNKNOWN and not first.built and not first.ai:
                self.out.add("cmdi", node.lineno, "낮음", unsure=True)
            else:
                self.report("cmdi", node, first, kind="cmd", good=self.tailor("cmdi", node, node.args[0], env) if node.args else "")
        elif name in RUNNERS and node.args and (typed := shell_line(node.args[0])):
            made = join(self.value(n, env) for n in typed)
            if made.level == INPUT or made.built or made.ai:
                self.report("cmdi", node, made, kind="cmd")
        elif name in RUNNERS and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) and program(node.args[0]) in ("ssh", "ssh.exe"):
            parts = node.args[0].elts[1:]
            said = remote_words([f'"{p.value}"' if isinstance(p, ast.Constant) else "?" for p in parts])
            self.remote(node, [self.value(p, env) for p in parts[len(parts) - len(said):]])
        elif last == "exec_command" and node.args or last in ("run", "sudo", "create_process") and node.args and self.has_remote and re.search(r"(?i)^(?:self\.)?\w*(?:conn|ssh|remote|host|server|^c)\w*\.\w+$", name):
            self.remote(node, [first])
        elif name in RUNNERS and "input" in options and node.args and program(node.args[0]) in LISTENERS:
            typed = self.value(options["input"], env)
            if typed.level == INPUT:
                self.report("typedcmd", options["input"], typed, kind="cmd")
        elif name in ("eval", "exec", "builtins.eval", "builtins.exec"):
            self.report("code", node, first)
        elif name in REVIVERS or (name == "yaml.load" and "Safe" not in " ".join(
                names(a) for a in [*node.args[1:], *options.values()])):
            self.report("deserialize", node, first)
        elif name in ("flask.render_template_string", "render_template_string", "jinja2.Template") or last == "from_string" and not name.startswith(("pdfkit.", "imgkit.")):
            if first.built or first.level == INPUT:
                self.report("ssti", node, first, good=self.tailor("ssti", node, node.args[0], env))
        elif name in RAW_HTML:
            self.report("xss", node, first, only_input=not first.built, kind="html")
        elif self.plain and name == "self.wfile.write" and "<" in first.text or name in HTML_REPLIES and ("<" in first.text or first.ai and last == "HTMLResponse"):
            self.report("xss", node, first, only_input=True, kind="html")
        elif name in FILES:
            self.report("traversal", node, first, only_input=True, kind="path")
        elif last in ("read_text", "read_bytes", "write_text", "write_bytes", "unlink") and isinstance(node.func, ast.Attribute):
            self.report("traversal", node, self.value(node.func.value, env), only_input=True, kind="path")
        elif last == "save" and "filename" in ast.unparse(node):
            self.report("upload", node, first, only_input=True, kind="path")
        elif name in REDIRECTS:
            if not re.match(r"/[^/\\]|https?://[^/]+/", first.lead):
                self.report("redirect", node, first, only_input=True, kind="url")
        elif FETCHERS.match(name) or last in SENDERS and isinstance(node.func, ast.Attribute) and self.value(node.func.value, env).shape == "http":
            where = self.value(node.args[-1] if name.endswith((".request", ".stream")) and len(node.args) > 1 else
                               node.args[0] if node.args else options.get("url"), env)
            if not re.match(r"https?://[^/]+/", where.lead):
                self.report("ssrf", node, where, only_input=True)
            if flag.get("verify") is False:
                self.out.add("tls", node.lineno, "중간")
        elif re.match(r"hashlib\.(?:md5|sha1|sha224|sha256|sha512|new)$", name):
            if PASSWORD_WORD.search(" ".join(ast.unparse(a) for a in node.args).replace("surrogatepass", "")):
                self.out.add("storage", node.lineno, "중간")
        elif RANDOMS.match(name):
            if RANDOM_NAME.search(self.target or self.function):
                self.out.add("token", node.lineno, "중간")
        elif last == "run" and flag.get("debug") is True:
            self.out.add("debug", node.lineno, "높음")
        elif name in ("jwt.decode", "jwt.encode"):
            key = self.value(node.args[1] if len(node.args) > 1 else options.get("key"), env)
            if key.level == FIXED and not key.built and 0 < len(key.text) < 32 and "none" not in ast.unparse(node).lower():
                self.out.add("weakkey", node.lineno, "높음")
            text = " ".join(ast.unparse(v) for v in options.values())
            if flag.get("verify") is False or re.search(r"['\"]verify_signature['\"]:\s*False|['\"]none['\"]", text, re.I):
                self.out.add("jwt", node.lineno, "높음")
        elif last == "extractall" and "filter" not in options and re.search(r"\btar", ast.unparse(node.func), re.I):
            self.out.add("zipslip", node.lineno, "중간")
        elif last == "XMLParser" and flag.get("resolve_entities") is True:
            self.out.add("xxe", node.lineno, "높음")
        elif last == "set_cookie":
            if first.text and SESSION_COOKIE.search(first.text) and flag.get("httponly") is not True and "httponly" not in options:
                self.out.add("cookie", node.lineno, "중간")
        elif last == "CORS" and flag.get("supports_credentials") is True:
            if "origins" not in options and "resources" not in options or flag.get("origins") == "*":
                self.out.add("cors", node.lineno, "중간")
        elif last == "add_middleware" and flag.get("allow_credentials") is True and "'*'" in ast.unparse(options.get("allow_origins", node)):
            self.out.add("cors", node.lineno, "중간")
        elif name == "setattr" and len(node.args) == 3:
            self.report("mass", node, self.value(node.args[1], env), only_input=True, kind="keys")
        for keyword in node.keywords:
            if keyword.arg is None and last not in ("render_template", "dict", "url_for"):
                self.report("mass", node, self.value(keyword.value, env), only_input=True, kind="keys")
            elif keyword.arg and isinstance(keyword.value, ast.Constant):
                self.setting(keyword.arg, keyword.value)

    def returned(self, node, env):
        made = node.value.elts[0] if isinstance(node.value, ast.Tuple) and node.value.elts else node.value
        value = self.value(made, env)
        if self.routed and "<" in value.text and value.built:
            self.report("xss", node, value, only_input=True, kind="html", good=self.tailor("xss", node, made, env))
        if "traceback.format_exc" in ast.unparse(node.value):
            self.out.add("errors", node.lineno, "중간")


def split_address(node) -> str:
    """`urlsplit(url)`이면 url이라는 변수 이름."""
    if (isinstance(node, ast.Call) and names(node.func).rsplit(".", 1)[-1] in ("urlsplit", "urlparse")
            and node.args and isinstance(node.args[0], ast.Name)):
        return node.args[0].id
    return ""


def weak_start(call, whole) -> bool:
    """`url.startswith("https://shop.example")`처럼 지나갈 수 있는 앞부분 확인인지.

    `/`로 끝나지 않은 주소는 `https://shop.example.evil.test`도 지나가고, `/`만 보면 `//evil.test`도 지나간다.
    """
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "startswith" or not call.args:
        return False
    first = call.args[0]
    starts = [i.value for i in (first.elts if isinstance(first, ast.Tuple) else [first]) if isinstance(i, ast.Constant)]
    if not starts or not all(isinstance(i, str) for i in starts):
        return False
    if all(i == "/" for i in starts):
        return not any(isinstance(i, ast.Constant) and isinstance(i.value, str) and i.value[:2] in ("//", "/\\") for i in ast.walk(whole))
    return any(re.fullmatch(r"(?i)https?:(?:/{0,2}|//[^/?#]+)", i) for i in starts)


def leaves(body) -> bool:
    """이 블록이 끝까지 가지 않고 나가는지."""
    last = body[-1]
    return isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)) or (
        isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and names(last.value.func) in ("abort", "flask.abort", "sys.exit"))


def find_slow_regex(tree, out):
    """코드에 그대로 적힌 정규식 가운데 짧은 글로 멈추는 것."""
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
             and n.func.value.id == "re" and n.func.attr in ("compile", "match", "fullmatch", "search", "sub", "subn", "split", "findall", "finditer")
             and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)]
    for call in calls[:200]:
        pattern = call.args[0].value
        try:
            risk = regex_check.judge(pattern, search=False) if re.search(r"[*+}]", pattern) else None
        except (re.error, ValueError):
            continue
        if risk and regex_check.LOOKS not in risk.notes and (risk.level == "높음" or risk.level == "중간" and risk.exponential and call.func.attr == "fullmatch"):
            fixed = next((p for p in risk.fixes if '"' not in p and "\n" not in p), "")
            rest = ")" if call.func.attr == "compile" else ", ...)"
            out.add("redos", call.args[0].lineno, "중간", unsure=True, good=f're.{call.func.attr}(r"{fixed}"{rest}' if fixed else "")


def check(text: str) -> Problems:
    tree = ast.parse(text)
    out = Checker(tree, text).out
    find_slow_regex(tree, out)
    find_unowned(tree, out)
    code_django.check(tree, out)
    return out
