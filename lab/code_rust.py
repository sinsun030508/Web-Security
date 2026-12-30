"""러스트 서버 코드(Axum, Actix Web, Rocket) 검사. 실행하지 않고 글자로만 읽는다.

함수 하나씩 떼어, 요청에서 꺼낸 값(`Query`, `Path`, `Json`, `Form` 등)이 위험한 함수에 닿는지 본다.
`format!("… {name}")`처럼 글자 안에 이름을 적은 것도 이어 붙인 것으로 본다. `sqlx::query!` 같은 매크로는 고정된 글만 받으므로 보지 않는다.
"""

import re
from bisect import bisect_right

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_laravel import pairs
from lab.code_other import NAME_OF, blank
from lab.code_python import SQL
from lab.code_spring import split_params

TOKEN = re.compile(r"//[^\n]*|/\*(?:(?!\*/).)*(?:\*/|\Z)|\bb?r(#{0,4})\"(?:(?!\"\1).)*(?:\"\1|\Z)|\"(?:\\.|[^\"\\])*(?:\"|\Z)|'(?:\\[^'\n]{1,10}|[^'\\\n])'", re.S)
HEAD = re.compile(r"\bfn\s+(\w+)\s*(?:<[^(){}]{0,300}>\s*)?\(")
TESTS = re.compile(r"#\[cfg\((?:all\()?test\b[^\]\n]{0,100}\]\s*(?:pub\s+)?mod\s+\w+\s*\{|#\[(?:\w+::)?test(?:\([^\]\n]{0,100}\))?\]\s*(?:async\s+)?fn\s+\w+\s*\([^()]{0,300}\)[^{};]{0,200}\{")
STRUCT = re.compile(r"\bstruct\s+(\w+)\s*(?:<[^{}()]{0,100}>\s*)?\{([^{}]{0,5000})\}")
FIELD = re.compile(r"\b(\w+)\s*:\s*([^,\n]{1,120})")
EXTRACT = re.compile(r"\b(?:web\s*::\s*|extract\s*::\s*)?(?:(Query|Path|Json|Form|TypedHeader|TypedMultipart)\s*<(.*)>|(RawQuery|OriginalUri|HeaderMap|CookieJar|HttpRequest|Multipart)\b)", re.S)
NUMBER = re.compile(r"\s*(?:&\s*)?(?:Option\s*<\s*)?(?:[iu](?:8|16|32|64|128|size)|f32|f64|bool|(?:\w+::)*(?:Uuid|Ulid|NaiveDate|NaiveDateTime|DateTime<\w+>|IpAddr|Ipv4Addr|NonZero\w+)|\w*Id)\s*>?\s*$")
ROUTE = re.compile(r"#\[(?:get|post|put|delete|patch|head|route)\s*\(([^\]\n]{0,300})\)\s*\]")
ASSIGN = re.compile(r"\blet\s+(?:(?:Some|Ok|Err)\s*\(\s*)?(?:ref\s+)?(?:mut\s+)?(\w+)\s*\)?\s*(?::\s*([^=;]{1,120}))?=(?!=)|(?<=[;{}\n])[ \t]*(\w+)\s*=(?![=>])")
PUSHED = re.compile(r"\b(\w+)\s*\.\s*push_str\s*\(|\bwrite(?:ln)?!\s*\(\s*(?:&mut\s+)?(\w+)\s*,")
NAME = re.compile(r"(?<![\w.:'])([a-z_]\w*)\b(?!\s*(?:::|!|\())(?:\s*\.\s*(\w+)\b(?!\s*\())?")
CALL = re.compile(r"(\.\s*)?((?:\w+\s*::\s*)*\w+)\s*(?:::\s*<[^()<>]{0,100}(?:<[^()<>]{0,100}>)?>\s*)?(!?)\s*\(")
HOLE = re.compile(r"(?<!\{)\{(\w+)?(?::[^{}\n]{0,30})?\}(?!\})")
FILE_NAME = re.compile(r"\b(?:field|part|item|file|upload|multipart)\w*\s*\.\s*(?:file_name|raw_name|get_filename)\s*\(")
FROM_REQUEST = re.compile(r"\breq(?:uest)?\s*\.\s*(?:query_string|uri|headers|match_info|path|cookie)\s*\(")
KEEPS = {"String::from", "PathBuf::from", "Path::new", "format", "format_args", "concat", "Some", "Ok", "Cow::from", "Url::parse", "AssertSqlSafe", "Html", "RawHtml", "Uri::from_str", "Command::new", "vec", "Box::new", "Arc::new", "Origin::parse"}
PASSES = {"join", "push_str", "unwrap_or", "push", "chain", "concat", "arg", "args", "body"}
ENDS = {"len", "is_empty", "is_some", "is_none", "contains", "starts_with", "ends_with", "eq", "hash", "count", "parse"}
CHECKED = re.compile(r"\bmatch\s+(\w+)(?:\.(\w+))?(?:\s*\.\s*(?:as_str|as_deref|as_ref|trim)\(\))*\s*\{|\b\w*(?i:allow|white|valid|permit|safe|known|trust)\w*\s*\.\s*contains(?:_key)?\s*\(\s*&?(\w+)(?:\.(\w+))?|\bis_(?:valid|safe|allowed)\w*\s*\(\s*&?(\w+)(?:\.(\w+))?|\bmatches!\s*\(\s*(\w+)(?:\.(\w+))?")
INSIDE = re.compile(r"\bcanonicalize\s*\(|\bComponent\s*::\s*(?:Normal|ParentDir)|\.\s*contains\s*\(\s*\"\.\.\"|\.\s*strip_prefix\s*\(|\bsanitize\w*\s*[:(]|\bcontains\s*\(\s*&?\[?\s*'/'")
HOSTED = re.compile(r"\bhost(?:_str)?\s*\(\s*\)|\.\s*starts_with\s*\(\s*(?:\"(?:https?://|/)|'/')|\bis_(?:loopback|private|relative|local)\w*\s*\(|\ballowed_?hosts?\b", re.I)
PICKED = re.compile(r"\s*if\s[^{};\"]{0,200}(?:\"[^\"\n]{0,100}\"[^{};\"]{0,100}){0,3}\{\s*\"[^\"\n]{0,200}\"\s*\}\s*else\s*\{\s*\"[^\"\n]{0,200}\"\s*\}")  # 둘 가운데 하나를 고른 글
BUILDER = re.compile(r"\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;\n]{1,200})?=\s*(?:(?:sqlx\s*::\s*)?QueryBuilder\b|\w+\s*\.\s*separated\s*\()")
SHELL = re.compile(r"\bCommand\s*::\s*new\s*\(\s*\"(?:/\w+/|/usr/bin/)?(?:ba|z|da)?sh\"\s*\)|\bCommand\s*::\s*new\s*\(\s*\"(?:cmd|powershell|pwsh)(?:\.exe)?\"\s*\)")
SINKS = [(key, re.compile(pattern), kind) for key, pattern, kind in [
    ("sqli", r"\b(?:sqlx\s*::\s*)?(?:query|query_as|query_scalar|query_with|query_as_with|raw_sql|sql_query)\s*(?:::\s*<[^()]{0,150}>\s*)?\(|\bStatement\s*::\s*from_(?:string|sql_and_values)\s*\(|\bQueryBuilder\s*::\s*new\s*\(|\.\s*(?:execute|query|query_row|query_one|query_opt|prepare|batch_execute|simple_query|execute_batch|query_drop|exec_drop|query_map|query_first)\s*\(", "sql"),
    ("cmdi", r"\bCommand\s*::\s*new\s*\(", "cmd"),
    ("traversal", r"\b(?:fs\s*::\s*)?(?:read_to_string|read_dir|remove_file|remove_dir_all)\s*\(|\bfs\s*::\s*(?:read|write|copy|rename|create_dir_all)\s*\(|\bFile\s*::\s*(?:open|create)\s*\(|\bNamedFile\s*::\s*open(?:_async)?\s*\(|\bServeFile\s*::\s*new\s*\(", "path"),
    ("xss", r"\b(?:RawHtml|Html|PreEscaped)\s*\(", "html"),
    ("redirect", r"\bRedirect\s*::\s*(?:to|temporary|permanent|found|see_other|moved)\s*\(", "url"),
    ("ssrf", r"\breqwest\s*::\s*(?:blocking\s*::\s*)?get\s*\(|\b(?:\w*client|http)\s*\.\s*(?:get|post|put|request)\s*\(|\bClient\s*::\s*new\s*\(\s*\)\s*\.\s*(?:get|post|put)\s*\(", "url"),
]]
SHAPES = [(key, severity, re.compile(pattern, re.S)) for key, severity, pattern in [
    ("tls", "높음", r"\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)|\bSslVerifyMode\s*::\s*NONE\b"),
    ("cors", "중간", r"\bCorsLayer\s*::\s*very_permissive\s*\(|\bCors\s*::\s*permissive\s*\(|\bmirror_request\s*\(\s*\)(?=.{0,500}\ballow_credentials\s*\(\s*true)"),
    ("cookie", "중간", r"\.\s*(?:http_only|cookie_http_only|with_http_only)\s*\(\s*false\s*\)"),
    ("jwt", "중간", r"\binsecure_disable_signature_validation\s*\(|\bdangerous(?:_insecure_decode|\s*::\s*insecure_decode)\w*\s*(?:::\s*<[^()]{0,80}>\s*)?\("),
]]
SECRET_LINE = re.compile(r"\b(?:const|static|let)\s+(?:mut\s+)?(\w{1,60})\s*(?::\s*&\s*(?:'static\s+)?(?:str|\[u8\]))?\s*=\s*b?\"([^\"\n\\]{6,300})\"|\b(\w{1,60})\s*:\s*\"([^\"\n\\]{6,300})\"\s*\.\s*(?:to_string|into|to_owned)\s*\(")
KEY_TEXT = re.compile(r"\b(?:EncodingKey|DecodingKey)\s*::\s*from_secret\s*\(\s*(?:b\"([^\"\n]{1,300})\"|\"([^\"\n]{1,300})\"\s*\.\s*as_(?:bytes|ref)\s*\(\s*\))")
HASHED = re.compile(r"\b(?:md5\s*::\s*compute|(?:Md5|Sha1|Sha256|Sha512)\s*::\s*digest)\s*\(([^;\n]{1,200})")
WEAK_RANDOM = re.compile(r"\blet\s+(?:mut\s+)?\w*(?:token|secret|password|session|otp)\w*\s*(?::[^=;\n]{1,60})?=[^;\n]{0,200}\b(?:fastrand\s*::|SmallRng\b|oorandom\b)")
GRAPHQL = re.compile(r"\bSchema\s*::\s*build\s*\(\s*\w*Query")
GOOD = {
    "sqli": 'sqlx::query("SELECT * FROM users WHERE name = $1").bind(&name).fetch_all(&db).await?;',
    "cmdi": 'Command::new("ping").args(["-c", "1", &host]).output().await?;  // 셸을 거치지 않는다',
    "traversal": 'let name = std::path::Path::new(&name).file_name().ok_or(StatusCode::BAD_REQUEST)?;  // 이름만 남긴다\nlet text = tokio::fs::read_to_string(FOLDER.join(name)).await?;',
    "upload": 'let name = format!("{}.png", Uuid::new_v4());  // 이름은 서버가 짓고, 내용의 앞부분으로 종류를 확인한다\ntokio::fs::write(FOLDER.join(name), &bytes).await?;',
    "xss": 'Html(format!("<h1>안녕 {}</h1>", html_escape::encode_text(&name)))  // 되도록 Askama 같은 템플릿을 쓴다',
    "redirect": 'let page = match next.as_str() { "orders" => "/orders", _ => "/" };\nRedirect::to(page)',
    "ssrf": 'let url = ALLOWED.get(name.as_str()).ok_or(StatusCode::BAD_REQUEST)?;  // 이름과 주소의 표\nlet text = reqwest::get(*url).await?.text().await?;',
    "tls": 'let client = reqwest::Client::builder().add_root_certificate(company_ca).build()?;', "cors": 'CorsLayer::new().allow_origin("https://my.site".parse::<HeaderValue>()?).allow_credentials(true)',
    "cookie": 'Cookie::build(("session", id)).http_only(true).secure(true).same_site(SameSite::Lax)', "jwt": 'let data = decode::<Claims>(&token, &key, &Validation::new(Algorithm::HS256))?;',
    "secret": 'let key = std::env::var("JWT_KEY")?;', "storage": 'let hash = Argon2::default().hash_password(password.as_bytes(), &salt)?.to_string();',
    "token": 'let mut bytes = [0u8; 32];\nrand::rng().fill_bytes(&mut bytes);  // 운영체제의 난수에서 시작하는 안전한 난수', "gqldepth": 'Schema::build(Query, Mutation, EmptySubscription).limit_depth(8).limit_complexity(200).finish()',
}


class Rust:
    def __init__(self, text, out):
        self.out = out
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.texts, whole, bare, last = [], [], [], 0
        for m in TOKEN.finditer(text):
            note = m[0][0] == "/"
            whole += [text[last:m.start()], blank(m[0]) if note else m[0]]
            bare += [text[last:m.start()], blank(m[0]) if note else '"' + blank(m[0][1:-1]) + '"' if len(m[0]) > 1 else m[0]]
            if not note:
                self.texts.append((m.start(), m.end()))
            last = m.end()
        self.whole, self.bare = "".join([*whole, text[last:]]), "".join([*bare, text[last:]])
        self.begins = [a for a, _ in self.texts]
        self.ends = pairs(self.bare)
        self.tests = [(m.start(), self.ends.get(m.end() - 1, m.end())) for m in TESTS.finditer(self.bare)]
        self.numeric = {(m[1], f[1]) for m in STRUCT.finditer(self.bare) for f in FIELD.finditer(m[2]) if NUMBER.match(f[2].strip())}
        rows, self.passed, seen = list(self.functions()), {}, {}
        names = "|".join(sorted({re.escape(r[2]) for r in rows if r[3]}))
        self.local = re.compile(rf"(?<![\w.])(?:self\s*\.\s*|Self\s*::\s*)?({names})\s*\(") if names else None
        for _ in range(3):
            again = False
            for i, row in enumerate(rows):
                taken = frozenset(self.passed.get(row[2], ()))
                if seen.get(i) != taken:
                    seen[i], again = taken, True
                    self.look(row, taken)
            if not again:
                break
        self.shapes()

    def line(self, position):
        return bisect_right(self.starts, position)

    def add(self, key, position, severity, unsure=False):
        if not any(a <= position <= b for a, b in self.tests):
            self.out.add(key, self.line(position), severity, unsure, GOOD[key])

    def functions(self):
        """(본문의 시작, 끝, 이름, [(이름표, 종류)], 앞에 적은 주소)"""
        routes = [(m.end(), m[1]) for m in ROUTE.finditer(self.whole)]
        spots = [a for a, _ in routes]
        for m in HEAD.finditer(self.bare):
            close = self.ends.get(m.end() - 1)
            brace = re.compile(r"[^{};]{0,600}\{").match(self.bare, close + 1) if close else None
            if not brace or brace.end() - 1 not in self.ends:
                continue
            inputs = []
            for part in split_params(self.bare[m.end():close]):
                label, colon, kind = re.sub(r"::", "\0", part).partition(":")
                if colon:
                    inputs.append((label.replace("\0", "::").strip(), kind.replace("\0", "::").strip()))
            i = bisect_right(spots, m.start()) - 1
            near = routes[i][1] if i >= 0 and "fn " not in self.bare[routes[i][0]:m.start()] and "{" not in self.bare[routes[i][0]:m.start()] else ""
            yield brace.end(), self.ends[brace.end() - 1], m[1], inputs, near

    def look(self, row, taken):
        self.begin, self.end, _name, inputs, route = row
        part = self.bare[self.begin:self.end]
        self.hot, self.kinds, self.upload = set(), {}, False
        from_route = set(re.findall(r"<(\w+)(?:\.\.)?>", route)) | set(re.findall(r"(?:data|form)\s*=\s*\"<(\w+)>", route))
        self.multipart = any("Multipart" in kind for _l, kind in inputs)
        for place, (label, kind) in enumerate(inputs):
            names = [n for n in re.findall(r"\b[a-z_]\w*\b", re.sub(r"\b(?:mut|ref|web|extract)\b", " ", label))]
            found = EXTRACT.search(kind)
            if found:
                inner = found[2] or ""
                if found[1] == "TypedMultipart" or found[3] in ("Multipart", "HttpRequest", "CookieJar"):  # 값을 꺼내는 곳에서 본다
                    continue
                types = split_params(inner.strip()[1:-1]) if inner.strip().startswith("(") else []
                types = types or [inner]
                for i, name in enumerate(names):
                    type_ = types[min(i, len(types) - 1)].strip()
                    if not NUMBER.match(type_):
                        self.hot.add(name)
                        self.kinds[name] = re.sub(r"<.*", "", type_).rsplit("::", 1)[-1].strip()
            elif names and (names[0] in from_route or place in taken) and not NUMBER.match(kind) and (place in taken or re.search(r"\bstr\b|\bString\b|\b(?:Form|Json)\s*<", kind)):  # Rocket에서 직접 만든 형은 대개 확인을 거친다
                self.hot.add(names[0])
                self.kinds[names[0]] = re.sub(r".*<|>.*|[&\s]|'\w+", "", kind)
        whole = self.whole[self.begin:self.end]
        self.checked = {(m[i], m[i + 1] or "") for m in CHECKED.finditer(part) for i in (1, 3, 5, 7) if m[i]}
        self.inside, self.hosted = bool(INSIDE.search(whole)), bool(HOSTED.search(whole))
        self.sql, self.fixed = {}, set()
        if self.hot or self.multipart or SQL.search(whole):
            self.follow()
            self.sinks()
        for m in self.local.finditer(self.bare, self.begin, self.end) if self.local and self.hot else ():
            for i, (a, b) in enumerate(self.args(m.end() - 1)):
                if self.level(a, b):
                    self.passed.setdefault(m[1], set()).add(i + (1 if "self" in m[0].lower() else 0))

    def args(self, at):
        end, rows, begin = self.ends.get(at, at + 1), [], at + 1
        spot = begin
        while m := re.compile(r"[(\[{,]").search(self.bare, spot, end):
            if m[0] == ",":
                rows.append((begin, m.start()))
                begin = spot = m.end()
            elif m[0] == "[":
                shut = self.bare.find("]", m.end(), end)
                spot = shut + 1 if shut >= 0 else m.end()
            else:
                spot = max(self.ends.get(m.start(), m.start()) + 1, m.end())
        if self.bare[begin:end].strip():
            rows.append((begin, end))
        return rows

    def live(self, a, b):
        """식에서 값이 그대로 남는 이름만 남긴 글. 글자는 지우고, `format!`에 끼운 이름은 꺼내 적는다."""
        rows, last = [], a
        for i in range(bisect_right(self.begins, a - 1), len(self.texts)):
            x, y = self.texts[i]
            if x >= b:
                break
            before = self.bare[max(a - 40, x - 60, 0):x]
            names = " ".join(n for n in HOLE.findall(self.whole[x:y][:20_000]) if n and not n.isdigit()) if re.search(r"\b(?:format|format_args|write|writeln)!\s*\((?:[^()\"]{0,40},)?\s*$", before) else ""
            rows += [self.bare[last:x], f"'' , {names} , ''" if names else "''"]
            last = min(y, b)
        text = "".join([*rows, self.bare[last:b]])
        at = 0
        for _ in range(80):
            m = CALL.search(text, at)
            if not m:
                break
            name, depth, end = re.sub(r"\s", "", m[2]), 1, len(text)
            for c in re.compile(r"[()]").finditer(text, m.end()):
                depth += 1 if c[0] == "(" else -1
                if not depth:
                    end = c.end()
                    break
            short = name.rsplit("::", 1)[-1]
            if m[1]:
                if short in ENDS:  # 길이나 참거짓, 숫자가 된다
                    start = re.search(r"[&\w.?*\s]*$", text[:m.start()]).start()
                    text, at = text[:start] + " 0 " + text[end:], start
                elif short in PASSES or m.end() + 1 >= end:
                    at = m.end()
                else:
                    text, at = text[:m.end()] + text[end - 1:], m.end()
            elif m[3] or short in KEEPS or "::".join(name.split("::")[-2:]) in KEEPS:
                at = m.end()
            else:
                text, at = text[:m.start()] + " 0 " + text[end:], m.start()
        return text

    def level(self, a, b) -> int:
        raw = self.bare[a:b]
        if self.multipart and FILE_NAME.search(raw) or FROM_REQUEST.search(raw) and not re.search(r"\.\s*parse\b", raw):
            return 2
        for m in NAME.finditer(self.live(a, b)):
            name, field = m[1], m[2] or ""
            if name in self.hot and (name, field) not in self.checked and (name, "") not in self.checked and (self.kinds.get(name), field) not in self.numeric:
                return 2
        return 0

    def until_end(self, at):
        limit = min(self.end, at + 2000)
        while m := re.compile(r"[;({}]").search(self.bare, at, limit):
            if m[0] != "(":
                return m.start()
            at = max(self.ends.get(m.start(), m.start()), m.start()) + 1
        return max(at, limit)

    def follow(self):
        rows = [(m[1] or m[3], m.end(), self.until_end(m.end()), m[2] or "") for m in ASSIGN.finditer(self.bare, self.begin, self.end) if not PICKED.match(self.whole, m.end())]
        for m in PUSHED.finditer(self.bare, self.begin, self.end):
            at = m.start() + m[0].index("(")
            rows.append((m[1] or m[2], at + 1, self.ends.get(at, at + 1), ""))
        rows = rows[:2000]  # 사람이 쓴 함수에는 이만큼 많지 않다
        for _ in range(3):
            before = len(self.hot)
            for name, a, b, kind in rows:
                if name not in self.hot and not NUMBER.match(kind or "x!") and self.level(a, b):
                    if self.multipart and FILE_NAME.search(self.bare, a, b):
                        self.upload = True
                    self.hot.add(name)
            if before == len(self.hot):
                break
        for name, a, b, _kind in rows:
            if SQL.search(self.whole[a:min(b, a + 3000)]):
                self.sql[name] = max(self.sql.get(name, 0), self.loose(a, b))

    def loose(self, a, b):
        """모르는 값을 따옴표 안에 끼운 SQL인지."""
        return int(bool(re.search(r"\bformat!\s*\(\s*(?:r#{0,3})?\"(?:[^\"\\]|\\.){0,5000}'%?\{", self.whole[a:min(b, a + 6000)])))

    def sinks(self):
        for key, pattern, _kind in SINKS:
            for m in pattern.finditer(self.bare, self.begin, self.end):
                args = self.args(m.end() - 1)
                if not args:
                    continue
                a, b = args[0]
                if m[0].startswith("Statement") and len(args) > 1:
                    a, b = args[1]
                value = self.whole[a:b].strip()
                if key == "sqli":
                    name = re.sub(r"\.\s*(?:as_str|as_ref|clone)\s*\(\s*\)$", "", value.lstrip("&").strip())
                    if not SQL.search(value[:3000]) and name not in self.sql:
                        continue
                    level = self.level(a, b)
                    if level or self.sql.get(name) or self.loose(a, b):
                        self.add(key, m.start(), "높음" if level else "중간", not level)
                    continue
                if key == "cmdi":
                    if SHELL.match(self.whole, m.start()):
                        a, b = m.end(), self.until_end(m.start())
                    if self.level(a, b):
                        self.add(key, m.start(), "높음")
                    continue
                if key == "traversal" and self.inside or key in ("redirect", "ssrf") and self.hosted:
                    continue
                if key in ("redirect", "ssrf") and re.match(r"&?\s*format!\s*\(\s*\"(?:https?://[\w.:-]+/|/[^/{\"])", value):
                    continue
                if not self.level(a, b):
                    continue
                if key == "traversal":
                    text = self.bare[self.begin:m.end()]
                    if re.search(r"\bPath\s*::\s*new\s*\([^()]*(?:\([^()]*\))?[^()]*\)\s*\.\s*file_name\s*\(", text):
                        continue
                    if self.upload:
                        key = "upload"
                self.add(key, m.start(), "높음")
        self.builders()
        if re.search(r"text/html", self.whole[self.begin:self.end]):
            for m in re.compile(r"\.\s*body\s*\(").finditer(self.bare, self.begin, self.end):
                if self.level(m.end(), self.ends.get(m.end() - 1, m.end())):
                    self.add("xss", m.start(), "높음")

    def builders(self):
        """sqlx의 QueryBuilder. push는 글을 그대로 잇고, push_bind만 값을 따로 넘긴다."""
        makers = {m[1] for m in BUILDER.finditer(self.bare, self.begin, self.end)}
        if not makers:
            return
        for m in re.compile(r"\.\s{0,40}push\s*\(").finditer(self.bare, self.begin, self.end):
            begin = max(self.bare.rfind(c, self.begin, m.start()) for c in ";{}") + 1
            owner = re.match(r"\s*(?:let\s+(?:mut\s+)?)?(\w+)", self.bare[max(begin, m.start() - 3000):m.start()])
            args = self.args(m.end() - 1)
            if owner and owner[1] in makers and args and self.level(*args[0]):
                self.add("sqli", m.start(), "높음")

    def shapes(self):
        for key, severity, pattern in SHAPES:
            for m in pattern.finditer(self.bare):
                self.add(key, m.start(), severity)
        for m in SECRET_LINE.finditer(self.whole):
            name, value = m[1] or m[3], m[2] or m[4]
            if is_secret(name, value) and not NAME_OF.match(name) and not re.fullmatch(r"[a-z]+(?:[_ -][a-z]+)*|[A-Z_]+|.*[{}].*", value):
                self.out.secrets.add(value)
                self.add("secret", m.start(), "높음")
        for m in KEY_TEXT.finditer(self.whole):
            self.out.secrets.add(m[1] or m[2]) if len(m[1] or m[2]) >= 6 else None
            self.add("secret", m.start(), "높음")
        for m in HASHED.finditer(self.whole):
            if PASSWORD_WORD.search(m[1]):
                self.add("storage", m.start(), "중간")
        for m in WEAK_RANDOM.finditer(self.bare):
            self.add("token", m.start(), "중간")
        if (m := GRAPHQL.search(self.bare)) and not re.search(r"\blimit_(?:depth|complexity)\b", self.bare):
            self.add("gqldepth", m.start(), "낮음")


def looks_like_rust(text) -> bool:
    return bool(re.search(r"^[ \t]*(?:pub(?:\([\w ]{1,20}\))?[ \t]+)?(?:async[ \t]+)?fn[ \t]+\w+[ \t]*(?:<[^\n(]{0,200}>)?[ \t]*\(|^[ \t]*use[ \t]+(?:std|crate|super|axum|actix_web|tokio|serde|sqlx|rocket|reqwest)(?:::|;)", text, re.M)) and bool(
        re.search(r"\blet[ \t]+(?:mut[ \t]+)?\w+|->|::|&(?:mut|str)\b|#\[", text))


def check(text) -> Problems:
    out = Problems(text, "rust")
    code = Rust(text, out)
    # 시험과 설명에 적은 접속 주소는 대개 지어낸 것이다.
    out.quiet = {n for a, b in code.tests for n in range(code.line(a), code.line(b) + 1)} | {n for n, row in enumerate(out.rows, 1) if row.lstrip().startswith("//")}
    return out
