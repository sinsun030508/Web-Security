"""Go 코드 검사: 함수 하나씩 떼어, 요청에서 온 값이 위험한 함수에 닿는지 본다.

문법 전체를 읽지는 않는다. 다른 함수에 넘겨 돌려받은 값은 그 함수가 무엇을 했는지 모르므로 따라가지 않는다.
"""

import re
from bisect import bisect_right

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_other import FAST_HASH, MAX_ARGS, PIECES, split_args
from lab.code_owner import CHECKS, GUARD, MODEL
from lab.code_python import SQL
from lab.code_ssh import is_ssh, remote_calls, remote_words
from lab.pcap_base import SESSION_COOKIE

REQUEST = r"\b(?:r|req|request|c\.Request|ctx\.Request)\."
SOURCE = re.compile(
    REQUEST + r"(?:(?:FormValue|PostFormValue|PathValue|Cookie|FormFile)\s*\(|URL\.(?:Query\s*\(|Path\b|RawQuery\b|RawPath\b)|(?:Form|PostForm|MultipartForm|Header|Body|RequestURI)\b)"
    r"|\bmux\.Vars\s*\(|\bchi\.URLParam\s*\("
    r"|\b(?:c|ctx)\.(?:Query|DefaultQuery|QueryArray|Param|PostForm|DefaultPostForm|GetHeader|GetRawData|FormValue|QueryParam|QueryParams|QueryString|Queries|Params|Cookie|Cookies|BodyRaw|Body|OriginalURL)\s*\(")
ASSIGN = re.compile(r"^[ \t]*(?:\}[ \t]*else[ \t]+)?(?:(?:if|for|switch|var|const)[ \t]+)?(?:_\s*,\s*)?([A-Za-z]\w*)(?:\s*,\s*\w+){0,3}(?:[ \t]+(?:string|\[\]byte|any))?[ \t]*(?::=|\+?=(?!=))[ \t]*", re.M)
FILLED = re.compile(r"NewDecoder\(\s*\w+(?:\.Request)?\.Body\s*\)\.Decode\(\s*&(\w+)|\b(?:c|ctx)\.(?:ShouldBind\w*|Bind\w*|BodyParser|QueryParser|ParamsParser)\(\s*&(\w+)|\b(?:c|ctx)\.Bind\(\)\.\w+\(\s*&(\w+)|\b(?:render\.(?:DecodeJSON|Decode|Bind))\(\s*\w+(?:\.Body)?\s*,\s*&(\w+)")
UNPACKED = re.compile(r"\bjson\.Unmarshal\(\s*(\w+)\s*,\s*&(\w+)")
MARKS = re.compile(r"[()\[\]{};\n]")
NAME = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
PACKAGES = {"strconv", "fmt", "strings", "html", "template", "url", "filepath", "path", "os", "time", "http", "sql", "errors", "string", "byte", "nil", "true", "false", "err", "bytes"}
NUMBER = re.compile(r"^\s*(?:strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool|Itoa|FormatInt)|uuid\.Parse|netip\.ParseAddr|net\.ParseIP|time\.Parse|len)\s*\([^;]*\)\s*$")
SIZE = re.compile(r"\b(?:len|cap)\s*\(")
HOLDER = re.compile(r"\b\w{0,40}[pP]laceholders?\s*\(")  # `?`나 `$1`을 만들어 주는 함수
ITOA = re.compile(r"\bstrconv\.(?:Itoa|FormatInt|FormatUint|FormatFloat|FormatBool)\s*\(")
PRINTF = re.compile(r"\bfmt\.Sprintf\s*\(")
VERB = re.compile(r"%(?:%|[-+# 0]{0,4}[\d*]{0,4}(?:\.[\d*]{0,4})?([a-zA-Z]))")
CLEAN = {
    "html": re.compile(r"\b(?:html\.EscapeString|template\.HTMLEscapeString|template\.HTMLEscaper|url\.QueryEscape|url\.PathEscape)\s*\("),
    "path": re.compile(r"\b(?:filepath|path)\.(?:Base|Ext)\s*\("),
    "url": re.compile(r"\burl\.(?:QueryEscape|PathEscape)\s*\("),
    "sql": re.compile(r"\b(?:pq\.Quote(?:Literal|Identifier)|pgx\.Identifier\{[^}]{0,200}\}\.Sanitize)\s*\("),
}
KINDS = frozenset({*CLEAN, "cmd", ""})
# 이 함수들은 받은 글을 거의 그대로 돌려준다.
KEEPS = re.compile(r"(?:strings|bytes|filepath|path|url|fmt|io|ioutil|html|template)\.\w+|string|append|byte|\w+\.(?:String|Get|TrimSpace)")
FIXED_START = re.compile(r"""^[\s(]*["`](?:/[^/\\"`%]|https?://[^/"`%]+/)""", re.I)
QUERIES = re.compile(r"\.(?:Query|QueryRow|Exec|Prepare|Queryx|QueryRowx|NamedExec|NamedQuery|MustExec|Raw|Get|Select|QueryContext|QueryRowContext|ExecContext|PrepareContext|GetContext|SelectContext)\s*\(")
GORM = re.compile(r"\.(Where|Order|Having|Joins|Group)\s*\(")
RUN = re.compile(r"\bexec\.Command(Context)?\s*\(")
SHELL = re.compile(r"""^\s*["`](?:/bin/|/usr/bin/)?(?:ba|z|da)?sh["`]|^\s*["`](?:cmd|powershell|pwsh)(?:\.exe)?["`]""", re.I)
WRITER = r"(?:w|rw|writer|resp|c\.Writer|ctx\.Writer)"
PRINTS = re.compile(rf"\bfmt\.(Fprintf|Fprint|Fprintln)\s*\(\s*{WRITER}\s*,|\bio\.(WriteString)\s*\(\s*{WRITER}\s*,|(?<![\w.]){WRITER}\.(Write|WriteString)\s*\(|\b(template)\.(?:HTML|JS|URL|HTMLAttr)\s*\(")
ANSWERS = re.compile(r"\b(?:c|ctx)(?:\.Type\([^()\n]{1,60}\))?\.(HTML|Data|Blob|SendString)\s*\(")
OWN_LOOKUP = re.compile(r"\.(First|Take|Find|Delete)\s*\(")
OPEN_CORS = re.compile(r"\bcors\.Config\s*\{|\bmiddleware\.CORSConfig\s*\{")
KIND = re.compile(r"""["`]Content-Type["`]\s*,\s*["`]([^"`\n]{1,100})""", re.I)
# (문제, 함수, 몇 번째 값, 쓰임새)
CALLS = [(key, re.compile(rf"(?:{pattern})\s*\("), index, kind) for key, pattern, index, kind in [
    ("redirect", r"\bhttp\.Redirect", 2, "url"),
    ("redirect", r"\b(?:c|ctx)\.Redirect(?!\s*\(\s*\))", -1, "url"),
    ("redirect", r"\b(?:c|ctx)\.Redirect\(\)(?:\.Status\([\w.]{1,60}\))?\.To", 0, "url"),
    ("traversal", r"\bhttp\.ServeFile", 2, "path"),
    ("traversal", r"\b(?:os|ioutil)\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll|ReadDir)", 0, "path"),
    ("traversal", r"\b(?:c|ctx)\.(?:File|FileAttachment|SendFile|Attachment)", 0, "path"),
    ("ssrf", r"\b(?:http|client|httpClient|\w+Client)\.(?:Get|Head|Post|PostForm)", 0, "url"),
    ("ssrf", r"\bhttp\.NewRequest", 1, "url"),
    ("ssrf", r"\bhttp\.NewRequestWithContext", 2, "url"),
    ("ssti", r"\btemplate\.New\s*\([^()\n]{0,100}\)(?:\.Funcs\s*\([^()\n]{0,100}\))?\.Parse", 0, ""),
]]
SAVES = re.compile(r"\bos\.(?:Create|OpenFile|WriteFile)\s*\(|\.(SaveUploadedFile|SaveFile)\s*\(")
FILENAME = re.compile(r"\b\w+\.Filename\b")
VALUE = r"(\w+)(\.Host(?:name\(\))?)?"
# 틀리면 돌아가는 확인. 이름만 적힌 것은 값 전체를, `.Host`가 붙은 것은 갈 곳만 확인한 것이다.
GUARDS = [re.compile(p) for p in (
    rf"if\s*!\s*[\w.]+\[{VALUE}\]", rf"_\s*,\s*\w+\s*:?=\s*[\w.]+\[{VALUE}\]", rf"!\s*slices\.Contains\(\s*[^,\n]{{1,100}},\s*{VALUE}\s*\)",
    rf"!\s*\w+\.MatchString\(\s*{VALUE}\s*\)", rf"""if\s+(?:\w+\s*!=\s*nil\s*\|\|\s*|\w+\.Scheme\s*!=\s*"https"\s*\|\|\s*){{0,2}}{VALUE}\s*!=\s*"[^"\n]+"(?:\s*&&\s*\1(?:\.\w+(?:\(\))?)?\s*!=\s*"[^"\n]+"){{0,20}}\s*\{{""",
    rf"switch\s+{VALUE}\s*\{{(?=[\s\S]{{0,2000}}?\bdefault\s*:)")]
LOCAL = re.compile(r"!\s*filepath\.IsLocal\(\s*(\w+)")
PREFIX = re.compile(r"""!\s*strings\.HasPrefix\(\s*(\w+)\s*,\s*([^\n]{1,200}?)\)\s*(?:\{|\|\||&&)""")
CHECKED = [re.compile(p) for p in (
    r"(?:!\s*|\bif\s+)(?:\w+\.){0,3}(?i:is(?!empty|blank|zero|nil)|valid|check|allow|match|safe|verify)\w*\(\s*(?:[^,()\n]{1,60},\s*)?(\w+)\s*[,)]",
    r"\berr\s*:?=\s*(?:\w+\.){0,3}(?i:valid|check|allow|verify)\w*\(\s*(?:[^,()\n]{1,60},\s*)?(\w+)\s*[,)]")]
PARSED = re.compile(r"\b(\w+)\s*,\s*\w+\s*:?=\s*url\.(?:Parse|ParseRequestURI)\(\s*(\w+)\s*\)")
SHAPES = [(key, severity, re.compile(pattern)) for key, severity, pattern in [
    ("tls", "중간", r"\bInsecureSkipVerify\s*[:=]\s*true\b"),
    ("jwt", "높음", r"\bUnsafeAllowNoneSignatureType\b"),
    ("jwt", "중간", r"\.ParseUnverified\s*\("),
    ("weakkey", "높음", r"""\.SignedString\(\s*\[\]byte\(\s*["`][^"`\n]{1,31}["`]"""),
    ("errors", "낮음", r"\bhttp\.Error\(\s*\w+\s*,[^\n]{0,100}\berr\.Error\(\)[^\n]{0,60}(?:500|InternalServerError)|\.JSON\(\s*(?:500|http\.StatusInternalServerError)\s*,[^\n]{0,200}\berr\.Error\(\)"),
]]
ECHO_ORIGIN = re.compile(r"""["`]Access-Control-Allow-Origin["`]\s*,\s*(?:\w+\.Header\.Get\(\s*["`]Origin["`]\s*\)|origin\b)""")
HASH = re.compile(r"\b(?:md5|sha1|sha256|sha512)\.(?:Sum\w*|New\w*)\s*\(")
WEAK_RANDOM = re.compile(r"\brand\.(Intn|IntN|Int31n?|Int63n?|Int32N|Int64N|Int|Read|Uint32|Uint64|Perm|N)\s*\(")
TOKEN_NAME = re.compile(r"token|secret|session|otp|nonce|passw|csrf", re.I)
SECRET = re.compile(r"""([\w]{1,60})["`]?\]?[ \t]{0,9}(?:string[ \t]{0,3})?(?::=|:|=)[ \t]{0,9}(?:\[\]byte\([ \t]{0,3})?["`]([^"`\n]{6,300})["`]""")
FUNC = re.compile(r"^func\b[ \t]*(?:\([^()\n]{0,100}\)[ \t]*)?(\w*)", re.M)


def drop_calls(text, pattern, keep=None):
    """pattern에 맞는 호출을 통째로 0으로 바꾼다. keep이 True를 주면 그대로 둔다."""
    at = 0
    for _ in range(200):
        match = pattern.search(text, at)
        if not match:
            break
        if keep and keep(match):
            at = match.end()
            continue
        size = sum(len(a) + 1 for a in split_args(text, match.end()))
        text = text[:match.start()] + "0" + text[match.end() + max(size, 1):]
        at = match.start() + 1
    return text


def fill_format(args) -> str:
    """`Sprintf("a/%s/b", x)`를 `"a/" + x + "/b"`로 편다. 숫자(%d)와 16진수(%x)로 들어가는 값은 0으로 둔다."""
    form = args[0].strip() if args else ""
    if len(form) < 2 or form[0] not in "\"`" or form[0] != form[-1]:
        return " + ".join(args)
    quote, values, out, at = form[0], iter(args[1:]), [], 0
    for match in VERB.finditer(form):
        if match.group(1):
            value = next(values, "0")
            out += [form[at:match.start()] + quote, f"({value})" if match.group(1) in "svqT" else "0"]
            at, form = match.end() - 1, form[:match.end() - 1] + quote + form[match.end():]
    return " + ".join([*out, form[at:]])


def unformat(text) -> str:
    for _ in range(20):
        found = list(PRINTF.finditer(text))
        if not found:
            break
        match = found[-1]  # 안쪽 것부터
        args = split_args(text, match.end())
        size = max(1, sum(len(a) + 1 for a in args))
        text = f"{text[:match.start()]}({fill_format(args)}){text[match.end() + size:]}"
    return text


class GoChecker:
    def __init__(self, text):
        self.out = Problems(text, "go")
        # 주석은 같은 길이의 빈칸으로 바꿔 줄 번호를 지킨다. bare에서는 글자 안쪽도 지운다.
        self.text = PIECES["go"].sub(lambda m: m.group() if m.group()[0] in "\"'`" else re.sub(r"[^\n]", " ", m.group()), text)
        self.far = remote_calls("go", self.text)  # 파일 전체에서 찾으므로 한 번만
        self.bare = PIECES["go"].sub(lambda m: m.group()[0] + re.sub(r"[^\n]", "x", m.group()[1:-1]) + m.group()[-1] if len(m.group()) > 1 else "x", self.text)
        self.starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        heads = [(m.start(), m.group(1)) for m in FUNC.finditer(self.bare)]
        weak = '"math/rand' in self.text and '"crypto/rand"' not in self.text
        self.weak_random = weak or '"crypto/rand"' not in self.text and "import" not in self.text
        for (self.begin, self.function), (self.end, _name) in zip([(0, ""), *heads], [*heads, (len(self.text), "")]):
            if self.begin < self.end:
                self.part = self.text[self.begin:self.end]
                self.follow()
                self.calls()
                self.unowned()
                self.shapes()
        self.whole_file()

    def add(self, key, position, severity, unsure=False):
        self.out.add(key, bisect_right(self.starts, position), severity, unsure=unsure)

    def find(self, pattern):
        return pattern.finditer(self.text, self.begin, self.end)

    # ---- 값 따라가기 ----

    def level(self, text, kind="") -> int:
        """2: 사용자가 보낸 값이 섞임, 1: 어디서 왔는지 모르는 값을 이어 붙임, 0: 고정된 값."""
        if NUMBER.search(text):
            return 0
        text = drop_calls(unformat(text), ITOA)
        if kind in CLEAN:
            text = drop_calls(text, CLEAN[kind])
        if kind == "sql":
            text = drop_calls(text, HOLDER)
        if kind == "url":
            # 앞에 경로가 적혀 있으면(prefix + "/orders/" + id) 갈 사이트는 바뀌지 않는다. path.Join의 결과도 `//`로 시작하지 않는다.
            text = re.sub(r"\+\s*\w+\.URL\.(?:Path|RawQuery)\b", "", text)
            text = drop_calls(re.split(r"""["`]/[^/\\"`%\n]""", text, maxsplit=1)[0], re.compile(r"\bpath\.Join\s*\("))
        live = PIECES["go"].sub("''", text)
        for _ in range(3):  # 목록에서 고른 값(pages[name])은 목록에 적힌 값이다
            live = re.sub(r"(?<=[\w)])\[[^\[\]]{1,300}\]", "", live)
        if SOURCE.search(live):
            return 2
        names = NAME.findall(live)
        risky = {n for n in names if n in self.hot and kind not in self.hot[n]}
        if risky:
            return 2 if risky - self.checked else 1
        moving = [n for n in names if n not in self.hot and not (kind == "sql" and n in self.whole) and n not in self.numbers and n not in PACKAGES and not n.isupper()]
        return 1 if moving and re.search(r"''\s*\)*\s*\+|\+\s*\(*\s*''", live) else 0

    def right_side(self, start) -> str:
        """대입한 값: 괄호가 모두 닫히고 줄이 끝나는 곳까지."""
        row = self.bare[self.bare.rfind("\n", 0, start) + 1:start].lstrip()
        block = re.match(r"(?:\}\s*else\s+)?(?:if|for|switch)\b", row)
        depth, stop = 0, min(self.end, start + MAX_ARGS)
        for match in MARKS.finditer(self.bare, start, stop):
            c, at = match.group(), match.start()
            if block and c == "{" and not depth and not self.bare[at + 1:at + 200].split("\n", 1)[0].strip():
                return self.text[start:at]
            depth += (c in "([{") - (c in ")]}")
            if depth < 0 or not depth and (c == ";" or c == "\n" and self.bare[max(start, at - 100):at].rstrip()[-1:] not in tuple("+(,.&|=")):
                return self.text[start:at]
        return self.text[start:stop]

    def follow(self):
        self.hot, self.numbers, self.sql, self.guard = {}, set(), set(), {}
        self.checked = {name for pattern in CHECKED for name in pattern.findall(self.part)}  # 확인은 했지만 얼마나 엄격한지 모르는 값
        self.rows = rows = [(m.group(1), self.right_side(m.end())) for m in ASSIGN.finditer(self.bare, self.begin, self.end)]
        rows = [(name, right) for name, right in rows if not re.match(r"\s*func\b", right)]
        self.numbers = {name for name, right in rows if NUMBER.search(right)} - {name for name, right in rows if not NUMBER.search(right)}
        self.sql = {name for name, right in rows if SQL.search(right)}
        self.whole = self.made_here(rows)
        self.guards()
        self.hot = {name: self.guard.get(name, frozenset()) for row in FILLED.findall(self.part) for name in row if name}
        for _ in range(4):  # 변수에서 변수로 옮겨 가는 것을 몇 번 따라간다
            before = dict(self.hot)
            for name, right in rows:
                # 무엇을 하는지 모르는 함수를 거친 값은 따라가지 않는다.
                right = drop_calls(right, re.compile(r"(?<![\w.\"])[A-Za-z_][\w.]{0,100}\("), lambda m: bool(KEEPS.fullmatch(m.group()[:-1]) or SOURCE.match(m.string, m.start())))
                if self.level(right) == 2:
                    done = {kind for kind in CLEAN if self.level(right, kind) < 2} | self.guard.get(name, frozenset())
                    if FIXED_START.match(unformat(right)):
                        done.add("url")
                    self.hot[name] = self.hot[name] & done if name in self.hot else frozenset(done)
            for raw, name in UNPACKED.findall(self.part):
                if raw in self.hot:
                    self.hot.setdefault(name, self.guard.get(name, frozenset()))
            if before == self.hot:
                break

    def made_here(self, rows) -> set:
        """코드에 적힌 글자만 모은 이름: where = append(where, "id = ?")와 strings.Join(where, " AND ")."""
        parts = {}
        for name, right in rows:
            right = drop_calls(right, SIZE)
            parts.setdefault(name, set()).update(set(NAME.findall(PIECES["go"].sub("''", right))) - PACKAGES - {name, "append", "make", "int", "len", "any", "interface"} if not SOURCE.search(right) else {"?"})
        good = set(parts)
        while bad := {name for name in good if parts[name] - good}:
            good -= bad
        return good

    def guards(self):
        parsed = dict(PARSED.findall(self.part))

        def allow(name, kinds):
            for each in (name, parsed.get(name)):
                if each:
                    self.guard[each] = self.guard.get(each, frozenset()) | kinds

        for pattern in GUARDS:
            for name, host in pattern.findall(self.part):
                allow(name, frozenset({"url"}) if host else KINDS)
        for name in LOCAL.findall(self.part):
            allow(name, frozenset({"path"}))
        for name, start in PREFIX.findall(self.part):
            if re.fullmatch(r'\s*"https?://[^/"]+/[^"]*"\s*', start) or start.strip() == '"/"' and re.search(r'"//"|"/\\\\"|\[1\]', self.part):
                allow(name, frozenset({"url"}))
            elif not start.strip().startswith('"') and re.search(r"\bfilepath\.(?:Join|Clean|Abs)\(", self.part):
                allow(name, frozenset({"path"}))

    # ---- 위험한 함수 ----

    def report(self, key, position, level, unsure=False):
        if level == 2:
            self.add(key, position, "높음")
        elif level == 1 and unsure:
            self.add(key, position, "중간", unsure=True)

    def remote(self, start, words):
        if self.level(" + ".join(words), "cmd") == 2:
            self.report("sshcmd", start, 2)

    def calls(self):
        for match in self.find(QUERIES):
            for value in split_args(self.text, match.end())[:3]:
                if not re.match(r"\s*func\b", value) and (SQL.search(value) or value.strip() in self.sql):
                    self.report("sqli", match.start(), self.level(value, "sql"), True)
                    break
        for match in self.find(GORM):
            value = (split_args(self.text, match.end()) or [""])[0]
            # 구조체나 `?`를 쓴 조건은 안전하다. 글을 이어 붙였거나 열 이름을 통째로 받을 때만 본다.
            if match.group(1) in ("Order", "Group") or "+" in value or "Sprintf" in value:
                self.report("sqli", match.start(), self.level(value, "sql"))
        for match in self.find(RUN):
            args = split_args(self.text, match.end())[1 if match.group(1) else 0:]
            if args and SHELL.search(args[0]):
                self.report("cmdi", match.start(), self.level(" + ".join(args[1:]), "cmd"), True)
            elif args and is_ssh(args[0]):
                self.remote(match.start(), remote_words(args[1:]))
            elif args:
                self.report("cmdi", match.start(), self.level(args[0], "cmd"))
        for call, at in self.far:
            for match in self.find(call):
                self.remote(match.start(), split_args(self.text, match.end())[at:at + 1])
        for match in self.find(PRINTS):
            args = split_args(self.text, match.end())
            kinds = KIND.findall(self.text, self.begin, match.start())
            if args and not (kinds and "html" not in kinds[-1].lower() and "svg" not in kinds[-1].lower()):
                self.report("xss", match.start(), self.level(fill_format(args) if match.group(1) == "Fprintf" else " + ".join(args), "html"))
        for match in self.find(ANSWERS):  # Gin과 Echo의 HTML 답. 템플릿 이름을 넘기는 Gin의 c.HTML은 값이 셋이다
            args = split_args(self.text, match.end())
            if match.group(1) == "HTML" and len(args) == 2:
                self.report("xss", match.start(), self.level(args[1], "html"))
            elif match.group(1) in ("Data", "Blob") and len(args) == 3 and "text/html" in args[1]:
                self.report("xss", match.start(), self.level(args[2], "html"))
            elif match.group(1) == "SendString" and args and re.search(r"MIMETextHTML|text/html|\.Type\(\s*\"html", self.text[self.begin:match.start()]):
                self.report("xss", match.start(), self.level(args[0], "html"))
        saved = set(self.saved_names())
        for match in self.find(SAVES):
            args = split_args(self.text, match.end())
            value = args[1] if match.group(1) and len(args) > 1 else (args or [""])[0]
            named = drop_calls(value, re.compile(r"\bfilepath\.Ext\s*\("))
            if FILENAME.search(named) or saved & set(NAME.findall(named)):
                self.add("upload", match.start(), "높음")
        for key, pattern, index, kind in CALLS:
            for match in self.find(pattern):
                args = split_args(self.text, match.end())
                if not args or index >= len(args) or FILENAME.search(args[index]):
                    continue
                if kind == "url" and FIXED_START.match(unformat(args[index])):
                    continue
                self.report(key, match.start(), self.level(args[index], kind))

    def saved_names(self):
        """올린 파일의 이름을 담은 변수."""
        for name, right in self.rows:
            if FILENAME.search(drop_calls(right, re.compile(r"\bfilepath\.Ext\s*\(|\b\w+\.\w+\(\s*filepath\.Ext\s*\("))):
                yield name

    def unowned(self):
        """`db.First(&order, c.Param("id"))`처럼 주소의 번호만으로 주인이 있는 자료를 찾는 것."""
        for match in self.find(OWN_LOOKUP):
            args = split_args(self.text, match.end())
            name = re.fullmatch(r"\s*&(\w+)(?:\{\})?\s*", args[0]) if args else None
            if not name or not MODEL.fullmatch(name[1]):
                continue
            row = self.text[max(self.begin, self.text.rfind("\n", 0, match.start())):match.start()]
            by = args[1:] if len(args) == 2 or len(args) == 3 and re.fullmatch(r"\s*\"(?:\w+\.)?id\s*=\s*\?\"\s*", args[1]) else []
            where = re.search(r"\.Where\(\s*\"(?:\w+\.)?id\s*=\s*\?\"\s*,([^()]{1,80}(?:\([^()]{0,80}\))?)\)\s*$", row)
            value = by[-1] if by else where[1] if where and len(args) == 1 else ""
            known = value and (SOURCE.search(value) or {n for n in NAME.findall(value)} & {n for n, right in self.rows if SOURCE.search(right)})
            others = re.sub(rf"\b{re.escape(name[1])}\b(?!\.)", " ", SOURCE.sub(" ", self.part.partition("{")[2]))
            if known and not any(CHECKS.search(w) for w in re.findall(r"[A-Za-z_]\w*", others)) and not GUARD.search(self.function):
                self.add("owner", match.start(), "중간")

    # ---- 모양만으로 알 수 있는 것 ----

    def shapes(self):
        for key, severity, pattern in SHAPES:
            for match in self.find(pattern):
                self.add(key, match.start(), severity)
        if re.search(r"Access-Control-Allow-Credentials", self.part):
            for match in self.find(ECHO_ORIGIN):
                if "origin" not in self.guard:
                    self.add("cors", match.start(), "중간")
        for match in self.find(OPEN_CORS):
            inside = ",".join(split_args(self.text, match.end()))
            if re.search(r"AllowCredentials\s*:\s*true", inside) and re.search(r"AllowOrigins\s*:\s*(?:\[\]string\{\s*)?\"\*\"|AllowOriginFunc\s*:\s*func\([^)]*\)\s*bool\s*\{\s*return true", inside):
                self.add("cors", match.start(), "중간")
        for match in self.find(HASH):
            line = self.text[match.start():self.text.find("\n", match.start()) % (len(self.text) + 1)][:300]
            later = re.search(r"\.Write\(([^\n]{1,200})", self.text[match.end():self.end]) if ".New" in match.group() else None
            if FAST_HASH.search(line) and PASSWORD_WORD.search(line.replace("_", " ") + " " + (later[1] if later else "")):
                self.add("storage", match.start(), "중간")
        if self.weak_random:
            for match in self.find(WEAK_RANDOM):
                line = self.text[self.text.rfind("\n", 0, match.start()) + 1:match.start()]
                if (TOKEN_NAME.search(line) or TOKEN_NAME.search(self.function)) and ("import" in self.text or match.group(1) not in ("Int", "Read")):
                    self.add("token", match.start(), "중간")
        for match in self.find(re.compile(r"\bhttp\.Cookie\s*\{")):
            args = split_args(self.text, match.end())
            name = next((a for a in args if re.match(r"\s*Name\s*:", a)), "")
            rest = " ".join(args)
            if SESSION_COOKIE.search(name.partition(":")[2]) and not re.search(r"\bHttpOnly\s*:\s*true|\bMaxAge\s*:\s*-", rest) and not re.search(r"\.HttpOnly\s*=\s*true", self.part):
                self.add("cookie", match.start(), "중간")
        for match in self.find(re.compile(r"\b(?:c|ctx)\.SetCookie\s*\(")):
            args = split_args(self.text, match.end())
            if len(args) == 7 and SESSION_COOKIE.search(args[0]) and args[6].strip() == "false" and not args[2].strip().startswith("-"):
                self.add("cookie", match.start(), "중간")
        if re.search(r"\b(?:zip|tar)\.(?:OpenReader|NewReader)\b|\brange\s+\w+\.File\b|\*zip\.File\b", self.part) and not re.search(r"\bHasPrefix\(|\bIsLocal\(|\bfilepath\.Rel\(|\bos\.OpenRoot\(", self.part):
            for match in self.find(re.compile(r"\bfilepath\.Join\([^()\n]{1,200},\s*\w+\.Name\s*\)")):
                self.add("zipslip", match.start(), "중간")

    def whole_file(self):
        plain = re.search(r'"text/template"', self.text)
        if plain and re.search(r"\bhttp\.ResponseWriter\b|\*gin\.Context\b|\becho\.Context\b", self.text) and '"html/template"' not in self.text:
            self.add("xss", plain.start(), "중간")
        for match in SECRET.finditer(self.text):
            if is_secret(match.group(1), match.group(2)):
                self.add("secret", match.start(), "높음")


def check(text: str) -> Problems:
    return GoChecker(text).out
