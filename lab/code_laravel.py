"""라라벨(PHP) 코드와 Blade 화면 검사: 함수 하나씩 떼어, 요청에서 온 값이 위험한 함수에 닿는지 본다.

`$_GET` 같은 PHP의 기본 입력은 code_other.py가 본다. 여기서는 `$request->input()`처럼 라라벨이 건네는 값과 라라벨의 함수를 더한다.
검증 규칙(`integer`, `in:`)을 거친 항목과 허용 목록에 있는지 확인한 변수는 알리지 않는다.
"""

import re
from bisect import bisect_right

from lab import code_template
from lab.code_base import Problems
from lab.code_other import FIXED_START, PICK, Checker, clean_php, split_args
from lab.code_owner import LARAVEL_GUARD, find_unowned_laravel
from lab.code_python import SQL

WEB = re.compile(r"\bIlluminate\\|\bHttpFoundation\\|\bextends\s+\w*Controller\b|\bRoute::|(?<![\w>:$])request\(|@(?:csrf|php|extends)\b")
FUNCTION = re.compile(r"\bfunction\b\s*&?\s*(\w*)\s*\(")
AFTER_HEAD = re.compile(r"\s*(?:use\s*\([^()]{0,500}\)\s*)?(?::\s*[?\w\\| ]{1,200}?\s*)?\{")
INPUT = re.compile(r"(?:(\??[A-Za-z_\\][\w\\|]*)\s+)?&?(?:\.\.\.)?(\$\w+)")
METHODS = r"(?:input|query|get|post|all|json|cookie|header|string|str|only|except|collect|validated|validate|safe|toArray|path|url|fullUrl|fullUrlWithQuery|getContent|getPathInfo|getRequestUri|getQueryString|userAgent|route|segment|segments|bearerToken)"
NOT_VALUES = r"(?:user|session|server|attributes|files|route|query|request|cookies|headers|method|json)"
BARE = r"(?<![\w>:$\\])"
STRICT_RULE = re.compile(r"\b(?:integer|numeric|boolean|uuid|ulid|date|alpha|alpha_num|alpha_dash|digits|ip|in:|exists:|date_format:|enum:|Rule::(?:in|exists|enum)|new\s+Enum)", re.I)
RULE = re.compile(r"""["']([\w.*]+)["']\s*=>\s*(\[[^\[\]]{0,600}(?:\[[^\[\]]{0,300}\][^\[\]]{0,300}){0,3}\]|["'][^"'\n]{0,500}["']|(?:Rule::|new\s+)[^\n]{0,300})""")
CHECKED = re.compile(r"\b(?:in_array|array_key_exists|is_numeric|ctype_\w+|preg_match|filter_var|match|parse_url|realpath|str_contains|Str::(?:startsWith|contains|isUuid)|str_starts_with|Arr::has|URL::isExternalToApplication|URL::isValidUrl)\s*\(([^;{]{1,300})|\bisset\s*\(\s*\$\w+\[([^\]]{1,100})\]")
FOREACH = re.compile(r"\bforeach\s*\(\s*([^;{}]{1,300}?)\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)\s*\)")
CAST = re.compile(r"\((?:int|integer|float|double|bool|boolean)\)\s*(?:\((?:[^()]|\([^()]{0,100}\)){0,300}\)|\$\w+|request)(?:->\w+(?:\([^()]{0,100}\))?|\[[^\[\]]{0,100}\]|\([^()]{0,100}\))*")
CALL = re.compile(r"(?<![\w$>:\\])(?:new\s+)?(?:\\?[A-Za-z_][\w\\]*|\$\w+|0)(?:(?:\??->|::)\$?\w+(?:\[[^\[\]]{0,100}\])?){0,8}\s*\(")
# 이 함수들은 받은 글을 거의 그대로 돌려준다.
KEEPS = set("""trim ltrim rtrim strtolower strtoupper ucfirst ucwords lcfirst str_replace preg_replace sprintf vsprintf implode join explode substr mb_substr strrev urldecode rawurldecode base64_decode json_decode stripslashes nl2br
    lower upper title studly camel snake kebab of replace finish start ascii limit after before between append prepend squish array_merge array_values array_filter array_map array_unique array_reverse collect current end reset head last
    storage_path public_path base_path app_path resource_path database_path config_path strval tap value optional array if return elseif while and or not echo print list
    toString jsonSerialize sortBy first to""".split())
CLEANERS = {**{name: "html" for name in ("e", "htmlspecialchars", "htmlentities", "strip_tags", "clean", "from")},
            "escapeshellarg": "cmd", "escapeshellcmd": "", "basename": "path", "quote": "sql", "escape": "sql", "wrap": "sql", "wrapTable": "sql",
            "urlencode": "url", "rawurlencode": "url", "http_build_query": "url", "route": "url", "action": "url"}
OURS = re.compile(r"\$\w+(?:\??->\w+)*\??->\w*(?:prefix|table|column|grammar|driver|id|count|class|key|name__)\b(?!\s*\()|\$\w*(?:prefix|table|column|grammar|driver|placeholder|binding|expression)\w*", re.I)
OURS_CALL = re.compile(r"(?:prefix|table|column|grammar|driver|wrap|count|uuid|random|time|date|now|id|key|class|config|env|str_repeat|array_fill|round|floor|ceil|max|min|abs|number_format|format|intval|floatval|integer|float|boolean|hash|md5|sha1)\w*\s*\($", re.I)

LINK = r"(?:->\w+\((?:[^()]|\([^()]*\)){0,200}\)\s*){0,6}"
GLUE_SQL, RAW = "sql", r"(?:where|orWhere|select|orderBy|having|orHaving|groupBy|from)Raw"
CALLS = [(key, re.compile(rf"(?:{pattern})\s*\("), index, kind) for key, pattern, index, kind in [
    ("sqli", BARE + r"\\?DB::(?:connection\([^()]{0,100}\)->)?(?:raw|select|selectOne|scalar|statement|unprepared|insert|update|delete)", 0, "sql"),
    ("sqli", rf"->\s*(?:{RAW}|unprepared|statement|selectOne)|::{RAW}|\bnew\s+Expression", 0, "sql"),
    ("redirect", BARE + r"redirect(?:\(\s*\)->(?:to|away))?|\bRedirect::(?:to|away)|\bnew\s+RedirectResponse", 0, "url"),
    ("traversal", r"\bresponse\(\s*\)->(?:download|file)|\bResponse::(?:download|file)|\bFile::(?:get|put|delete|copy|move|append|sharedGet|deleteDirectory|allFiles|files)"
                  r"|\bStorage::(?:disk\([^()]{0,100}\)->)?path|\bnew\s+BinaryFileResponse", 0, "path"),
    ("ssrf", rf"\bHttp::(?:\w+\((?:[^()]|\([^()]*\)){{0,200}}\)\s*->\s*){{0,6}}(?:get|post|put|patch|delete|head)|\bnew\s+\\?(?:GuzzleHttp\\)?Client\([^()]{{0,200}}\)\)?\s*->(?:get|post|put|head)", 0, "url"),
    ("cmdi", r"\bProcess::(?:\w+\([^()]{0,200}\)\s*->\s*){0,4}(?:run|start|fromShellCommandline)", 0, "cmd"),
    ("ssti", r"\bBlade::(?:render|compileString)", 0, ""),
    ("xss", r"\bnew\s+HtmlString|\bresponse", 0, "html"),
]]
UPLOAD = re.compile(r"->\s*(move|storeAs|storePubliclyAs)\s*\(|\bStorage::(?:disk\([^()]{0,100}\)->)?(putFileAs|put)\s*\(")
CLIENT_NAME = re.compile(r"getClientOriginal(Name|Extension)\b")
IMAGE_RULE = re.compile(r"\b(?:mimes|mimetypes|extensions|image|dimensions)\b|\bFile::(?:image|types)\b|getClientOriginalExtension\(\)[^;]{0,60}(?:\bin_array|[=!]==)|\bin_array\s*\([^;]{0,60}(?:ext|getClientOriginalExtension)", re.I)
MASS = re.compile(r"(?:::|->)\s*(create|createQuietly|update|updateQuietly|fill|forceFill|forceCreate|insert|insertGetId|updateOrCreate|firstOrCreate|updateOrInsert)\s*\(|\bnew\s+([A-Z]\w*)\s*\(")
ANSWER = re.compile(r"(?:\breturn\b|\bfn\s*\([^()]{0,200}\)\s*=>)\s*([\"'][^;]{1,1000}|[^;\"']{1,100}\.\s*[\"'][^;]{1,900})")
TRACE = re.compile(r"(?:\bresponse\s*\(|->json\s*\(|\breturn\b|\becho\b)[^;]{0,300}->getTrace(?:AsString)?\s*\(")
SHAPES = [(key, severity, re.compile(pattern)) for key, severity, pattern in [
    ("mass", "낮음", r"\$guarded\s*=\s*(?:\[\s*\]|array\(\s*\)|false)"),
    ("mass", "중간", r"(?<![\w$>])[A-Z]\w*::unguard\s*\(\s*(?:true\s*)?\)"),
    ("csrf", "중간", r"(?:\$except\s*=\s*\[|\bvalidateCsrfTokens\s*\(\s*(?:except\s*:\s*)?\[)[^\]]{0,1000}?[\"']/?\*[\"']"),
    ("csrf", "낮음", r"\bwithoutMiddleware\s*\([^;)]{0,200}(?:VerifyCsrfToken|ValidateCsrfToken|PreventRequestForgery)"),
    ("debug", "중간", r"[\"']debug[\"']\s*=>\s*true\b(?=[^\n]*\n)|[\"']app\.debug[\"']\s*(?:=>|,)\s*true\b"),
    ("debug", "낮음", r"\benv\s*\(\s*[\"']APP_DEBUG[\"']\s*,\s*true\s*\)"),
    ("debug", "중간", r"(?<![\w$>:])(?<!function )phpinfo\s*\("),
    ("cookie", "중간", r"[\"']http_only[\"']\s*=>\s*(?:false\b|env\s*\([^()]{0,100},\s*false\s*\))"),
]]
OPEN_ORIGIN = re.compile(r"[\"']allowed_origins[\"']\s*=>\s*\[\s*[\"']\*[\"']")
CREDENTIALS = re.compile(r"[\"']supports_credentials[\"']\s*=>\s*true\b")
GOOD = {
    "sqli": "User::where('name', $name)->get();\nDB::select('SELECT * FROM users WHERE name = ?', [$name]);\n// 정렬: $sort = in_array($request->sort, ['name', 'price'], true) ? $request->sort : 'name';",
    "redirect": "return redirect()->intended('/');  // 로그인 전에 보던 곳으로\nreturn redirect()->route(['home' => 'home', 'orders' => 'orders.index'][$request->next] ?? 'home');",
    "traversal": "return Storage::disk('files')->download(basename($request->name));  // Storage는 `../`를 거절한다",
    "ssrf": "Http::withoutRedirecting()->timeout(5)->get(ALLOWED[$name]);",
    "cmdi": "Process::run(['ping', '-c', '1', $host]);  // 배열로 넘기면 셸을 거치지 않는다",
    "ssti": "return view('hello', ['name' => $request->name]);  // hello.blade.php에는 {{ $name }}",
    "xss": "return view('search', ['word' => $request->word]);  // {{ $word }}는 자동으로 이스케이프한다",
    "upload": "$request->validate(['photo' => ['required', 'image', 'mimes:png,jpg', 'max:2048']]);\n$path = $request->file('photo')->store('photos');  // 이름은 라라벨이 무작위로 정한다",
    "mass": "$data = $request->validate(['name' => 'required|string', 'email' => 'required|email']);\n$user->update($data);",
    "csrf": "->withMiddleware(function (Middleware $middleware) {\n    $middleware->validateCsrfTokens(except: ['webhook/pay']);  // 서명으로 따로 확인하는 주소만\n})",
    "debug": "'debug' => (bool) env('APP_DEBUG', false),",
    "cookie": "'http_only' => true,",
    "cors": "'allowed_origins' => ['https://my.site'],\n'supports_credentials' => true,",
    "errors": "report($e);\nreturn response()->json(['message' => '처리하지 못했습니다.'], 500);",
    "owner": "$order = $request->user()->orders()->findOrFail($id);  // 남의 번호이면 404가 된다\n// 주소로 받은 모델은: Gate::authorize('view', $order);",
}


def looks_like_blade(text) -> bool:
    return bool(re.search(r"\{!!|\{\{--|\{\{[^{}]{0,200}(?:\$\w|\b(?:route|asset|csrf_token|__)\()|^[ \t]*@(?:extends|section|yield|foreach|forelse|if|include|csrf|php|auth|guest|endif|endforeach)\b|@csrf\b", text, re.M)
                and not re.search(r"\{%|<\?php\s+(?:namespace|declare|use)\b", text) and re.search(r"<[a-zA-Z!/]|^[ \t]*@(?:extends|section)\b", text, re.M))


def pairs(bare) -> dict:
    """여는 괄호의 위치 → 닫는 괄호의 위치. 한 번만 훑는다."""
    found, stack = {}, []
    for m in re.finditer(r"[(){}]", bare):
        if m[0] in "({":
            stack.append(m.start())
        elif stack and bare[stack[-1]] == ("(" if m[0] == ")" else "{"):
            found[stack.pop()] = m.start()
    return found


class Laravel(Checker):
    def __init__(self, text, out):
        self.lang, self.out = "php", out
        self.whole = self.text = clean_php(text)
        self.bare = re.sub(r'"(?<!\\")(?:\\.|[^"\\])*"|' r"'(?<!\\')(?:\\.|[^'\\])*'", lambda m: m[0][0] + re.sub(r"[^\n]", " ", m[0][1:-1]) + m[0][0], self.whole)
        self.starts = [0] + [m.end() for m in re.finditer("\n", self.whole)]
        self.name = re.compile(r"(?<![\w$.>])\$[A-Za-z_]\w*")
        self.web = bool(WEB.search(self.whole)) or not re.search(r"^\s*(?:namespace|class|trait)\s", self.whole, re.M)
        self.controller = bool(re.search(r"\bclass\s+\w*Controller\b", self.bare))
        self.shift, rest, at = 0, [], 0
        staff = bool(LARAVEL_GUARD.search(self.bare))  # 파일 전체에서 찾으므로 한 번만
        for begin, body, end, name, inputs in self.functions():
            rest.append(self.whole[at:begin] + re.sub(r"[^\n]", " ", self.whole[begin:end]))
            at = end
            self.look(self.whole[begin:end], begin, inputs)
            self.shift = 0
            if self.controller or not name:
                before = self.whole[max(0, begin - 300):begin]
                bare = self.bare[max(0, begin - 300):begin]
                before = before[max(bare.rfind("}"), bare.rfind(";")) + 1:]
                if name.startswith("__") and name != "__invoke" or re.search(r"\b(?:private|protected)\b", before) or not name and "Route::" not in before:
                    continue
                for place in find_unowned_laravel(before + self.whole[end:end + 200].split(";")[0] if not name else before, staff, inputs, self.whole[body:end], self.from_url):
                    self.add("owner", place + body if place >= 0 else begin, "중간")
        self.look("".join([*rest, self.whole[at:]]), 0, [])
        self.shift, self.text = 0, self.whole
        for key, severity, pattern in SHAPES:
            for m in pattern.finditer(self.whole):
                self.add(key, m.start(), severity)
        if (m := OPEN_ORIGIN.search(self.whole)) and CREDENTIALS.search(self.whole):
            self.add("cors", m.start(), "중간")

    def functions(self):
        """(시작, 본문의 시작, 끝, 이름, [(종류, 이름)]). 다른 함수 안에 있는 함수는 바깥 함수에 넣어 본다."""
        ends, last = pairs(self.bare), 0
        for m in FUNCTION.finditer(self.bare):
            if m.start() < last or m.end() - 1 not in ends:
                continue
            close = ends[m.end() - 1] + 1
            head = AFTER_HEAD.match(self.bare, close)
            if not head or head.end() - 1 not in ends:
                continue
            last = ends[head.end() - 1] + 1
            yield m.start(), head.end(), last, m[1], INPUT.findall(self.bare[m.end():close - 1])

    def line(self, position):
        return bisect_right(self.starts, position + self.shift)

    def add(self, key, position, severity, unsure=False):
        old = self.out.found.get((key, self.line(position)))
        if not old or old.severity != severity:  # PHP의 기본 검사가 이미 찾은 줄은 그쪽의 고친 예를 남긴다
            self.out.add(key, self.line(position), severity, unsure, GOOD.get(key, ""))

    def report(self, key, position, level, unsure):
        if level == 2:
            self.add(key, position, "높음")
        elif level == 1 and unsure:
            self.add(key, position, "중간", True)

    def look(self, part, shift, inputs):
        """함수 하나를 본다."""
        if not self.web or "(" not in part:
            self.hot = {}
            return
        self.shift, self.text = shift, part
        typed = {name for kind, name in inputs if kind.endswith("Request")} | {"$request"}
        typed |= set(re.findall(r"\bfn\s*\([^()]{0,200}?\w*Request\s+(\$\w+)", part))
        this = rf"(?:(?:{'|'.join(map(re.escape, sorted(typed)))})(?!\w)|\$this->request\b|{BARE}request\(\s*\))"
        self.source = re.compile(rf"{this}(?:\??->(?:(?:query|request|cookies|headers|json)->\w+|{METHODS}\b|(?!{NOT_VALUES}\b)\w+\b(?!\s*\())|\[)|{BARE}(?:request|old)\(\s*(?=['\"$])"
                                 r"|\b(?:Request|Input)::(?:input|get|all|query|post|json|cookie|header|except|only)\b|\bRoute::input\b|\$_(?:GET|POST|REQUEST|COOKIE)\b")
        self.all = re.compile(rf"(?:{this}->|\b(?:Request|Input)::)(?:all|input|post|toArray|except|json)(?:\(\s*\)|(?<=except)\()|\$_(?:POST|REQUEST)\b(?!\s*\[)")
        self.request = this
        strict = {m[1] for m in RULE.finditer(part) if STRICT_RULE.search(m[2])}
        self.guarded = set()
        for m in CHECKED.finditer(part):
            inside = m[1] or m[2]
            self.guarded |= set(re.findall(r"(?<![\w$>])\$\w+(?!->|\w|\[)", inside)) - {"$request"}
            strict |= {n for row in re.findall(rf"{this}->(?:(?!{METHODS}\b)(\w+)|\w+\(\s*[\"'](\w+)[\"'])", inside) for n in row if n}
        if strict:
            names = "|".join(map(re.escape, sorted(strict)))
            safe = re.compile(rf"{this}(?:->(?:{names})\b(?!\s*\()|->\w+\(\s*[\"'](?:{names})[\"'][^()]{{0,100}}\)|\[[\"'](?:{names})[\"']\])|{BARE}request\(\s*[\"'](?:{names})[\"'][^()]{{0,100}}\)|\$\w+\[[\"'](?:{names})[\"']\]")
            self.text = part = safe.sub(lambda m: "0" + re.sub(r"[^\n]", " ", m[0][1:]), part)
        self.hot, self.sql = {}, set()
        self.numbers = {name for kind, name in inputs if kind.lstrip("?") in ("int", "float", "bool")} | self.guarded
        self.follow()
        for name in self.guarded:
            self.hot.pop(name, None)
        self.sinks()
        self.calls()

    def from_url(self, text) -> bool:
        return self.level(text) == 2

    def drop(self, text, kind):
        """값을 그대로 돌려주지 않는 함수의 호출은 모르는 값 하나로 바꾼다."""
        at = 0
        for _ in range(150):
            m = CALL.search(text, at)
            if not m:
                break
            name = re.search(r"(\w+)\s*\($", m[0])
            name = name[1] if name else ""
            if name in CLEANERS and CLEANERS[name] != kind or name in KEEPS and not re.match(r"new\b", m[0]) or self.source.match(text, m.start()):
                at = m.end()
                continue
            size = sum(len(a) + 1 for a in split_args(text, m.end()))
            fixed = name in CLEANERS or m[0].startswith("0") or OURS_CALL.search(m[0])
            text = text[:m.start()] + ("0" if fixed else "$call__") + text[m.end() + max(size, 1):]
            at = m.start()
        return text

    def level(self, text, kind="") -> int:
        text = re.sub(r"\$_SERVER\b", "$server", CAST.sub("0", self.live(re.sub(r"\brequest\(\s*[\"'][^\"'\n]{0,100}[\"']", "$_GET[0](0", text))))
        text = re.sub(r"[^?:;]{1,300}\?(?![?:-])", " ", text, count=1) if "?" in text else text  # 조건 ? 값 : 값
        text = PICK.sub(r"\1[0]", text)
        if kind == "url":  # 지금 요청받은 주소는 우리 사이트의 것이다
            text = re.sub(rf"{self.request}\??->(?:url|fullUrl|getRequestUri|getPathInfo|path|fullUrlWithQuery|getUri)\b", "0", text)
        text = self.drop(text, kind)
        if self.source.search(text):
            return 2
        names = self.name.findall(text)
        if any(n in self.hot and kind not in self.hot[n] for n in names):
            return 2
        text = OURS.sub("0", text)
        names = self.name.findall(text)
        moving = [n for n in names if n not in self.hot and n not in self.numbers and n != "$this" or n == "$this" and re.search(r"\$this->\w", text)]
        return 1 if moving and re.search(r"''\s*\)*\s*\.|\.\s*\(*\s*''", text) else 0

    def follow(self):
        super().follow()
        again = False
        for right, name in FOREACH.findall(self.text):
            if name not in self.hot and self.level(right) == 2:
                self.hot[name], again = frozenset(), True
        if again:
            kept = dict(self.hot)
            super().follow()
            self.hot = {**kept, **self.hot}

    def sinks(self):
        text = self.text
        for key, pattern, index, kind in CALLS:
            for m in pattern.finditer(text):
                if re.search(r"\bfunction\s+$", text[max(0, m.start() - 20):m.start()]):
                    continue
                args = split_args(text, m.end())
                if not args or key in ("redirect", "ssrf") and FIXED_START.match(args[0]) or key == "cmdi" and args[0].lstrip().startswith("["):
                    continue
                if key == "xss" and not re.search(r"[\"'][^\"']*<\w", args[0]) and "HtmlString" not in m[0]:
                    continue
                self.report(key, m.start(), self.level(args[index], kind), key in ("sqli", "cmdi") and (key == "cmdi" or bool(SQL.search(args[0]) or "aw" in m[0])))
        for m in ANSWER.finditer(text):
            if re.search(r"[\"'][^\"']*<\w", m[1]) and self.level(m[1], "html") == 2:
                self.add("xss", m.start(), "높음")
        for m in TRACE.finditer(text):
            self.add("errors", m.start(), "중간")
        client = {name: found[1] for name, right in re.findall(r"(\$\w+)\s*=(?![=>])\s*([^;]{1,400})", text) if (found := CLIENT_NAME.search(right)) and "pathinfo" not in right}
        for _ in range(2):
            client |= {name: client[used[0]] for name, right in re.findall(r"(\$\w+)\s*=(?![=>])\s*([^;]{1,400})", text)
                       if name not in client and (used := [n for n in re.findall(r"\$\w+", self.live(right)) if n in client]) and not re.search(r"\b(?:slug|hash|md5|random)\w*\(", right, re.I)}
        for m in UPLOAD.finditer(text):
            inside = ",".join(split_args(text, m.end()))
            found = CLIENT_NAME.search(inside)
            kind = found[1] if found else next((client[n] for n in re.findall(r"\$\w+", self.live(inside)) if n in client), "")
            if kind and not IMAGE_RULE.search(text):
                public = m[1] == "move" or "public" in inside.lower()
                if public or kind == "Name":
                    self.add("upload", m.start(), "높음" if public else "중간")
        every = {name for name, right in re.findall(r"(\$\w+)\s*=(?![=>])\s*([^;]{1,300})", text) if self.all.match(right.strip())}
        for m in MASS.finditer(text):
            if m[2] and re.search(r"Request|Response|Resource|Collection|Event|Job|Mail|Exception|Validator|DTO|Bag$|Data$", m[2]):
                continue
            if re.search(r"\$(?:this|creator|updater)$|\$this->(?:creator|updater)$|\w\)$", text[max(0, m.start() - 40):m.start()].rstrip()) and "model(" not in text[max(0, m.start() - 40):m.start()] and not re.search(self.request + r"->user\(\s*\)\s*$|\bauth\(\)->user\(\)\s*$|Auth::user\(\)\s*$", text[:m.start()][-80:]):
                continue
            inside = ",".join(split_args(text, m.end()))
            if re.match(r"\s*(?:array_merge\s*\(\s*)?(?:\[\s*[^\[\]]{0,200}\]\s*,\s*)?", inside) and (
                    self.all.search(inside) and not re.search(r"->only\(|Arr::only|array_intersect_key", inside)
                    or any(re.search(rf"{re.escape(n)}(?![\w\[]|->)", inside) for n in every)):
                self.add("mass", m.start(), "높음" if m[1] in ("forceFill", "forceCreate", "insert", "insertGetId", "updateOrInsert") else "중간")


BLADE_COMMENT = re.compile(r"\{\{--(?:(?!\{\{--|--\}\}).)*--\}\}|<!--(?!\[if)(?:(?!<!--|-->).)*-->", re.S)
BLADE_OUT = re.compile(r"(?<!@)\{!!((?:(?!\{!!|!!\}).){1,2000})!!\}|(?<![@{])\{\{(?!--)((?:(?!\{\{|\}\}).){1,2000})\}\}", re.S)
BLADE_PHP = re.compile(r"@php\b(?!\s*\()((?:(?!@php\b|@endphp).)*)@endphp|<\?(?:php|=)((?:(?!<\?(?:php|=)|\?>).)*)\?>", re.S)
OUR_HTML = re.compile(r"\s*(?:\\?(?:csrf_field|method_field|trans|trans_choice|__|csrf_token|vite|mix|view|config|json_encode|e|clean|route|url|asset|view_render_event|nl2br\s*\(\s*e|app)\s*\("
                      r"|\\?(?:Form|Html|File|Js|Purifier|Captcha|Lang|Vite|Blade|Str::markdown)::|\\?(?:\w+\\)+\w+::\w+\(|\$slot\b|\$attributes\b|\$errors->|\$loop->|\$\w+->(?:links|render|toHtml|container|script|scripts|table)\s*\(|core\(\)|(?:\"[^\"$]*\"|'[^'$]*')\s*$|\d+\s*$"
                      r"|[^?]{1,200}\?\s*(?:\"[^\"$]*\"|'[^'$]*')\s*:\s*(?:\"[^\"$]*\"|'[^'$]*')\s*$)", re.I)
OUR_VALUE = re.compile(r"\s*\(?\s*(?:\\?(?:route|url|asset|secure_asset|csrf_token|config|__|trans|trans_choice|mix|action|app|json_encode|count|auth|time|date|now|intval|round|number_format|storage_path|uniqid|md5|rand|core|bagisto_asset|current_\w+|session)\s*\(|[\w\\]+::[A-Z]\w*(?:->value)?\s*$|\\?(?:\w+\\)*Carbon::|\\?(?:Js|Vite|Illuminate\\Support\\Js|Auth|Route|URL|Session)::"
                       r"|\((?:int|float|bool)\)|\$loop->|(?:\"[^\"$]*\"|'[^'$]*')\s*$|\d+\s*$|\$\w+(?:\??->\w+)*\??->format\(|\$\w+(?:\??->\w+)*\??->(?:id|\w+_id|count\(\)|getKey\(\)|getId\(\)|\w+_at)\b|\$\w*(?:[iI]d|[cC]ount|index|[uU]rl|route|[tT]otal|[uU]niqid)\s*$"
                       r"|[^?]{1,200}\?(?![?:-])\s*(?:(?:\"[^\"$]*\"|'[^'$]*')|\d+)\s*:\s*(?:(?:\"[^\"$]*\"|'[^'$]*')|\d+)\s*$)")
BLADE_SOURCE = re.compile(r"(?<![\w>$])(?:old|request)\(|\$request\b|\bRequest::|\bInput::|\$_(?:GET|POST|REQUEST|COOKIE)\b")
JS_ATTRIBUTE = re.compile(r"on\w+|x-(?!slot|bind:class|persist|ref|teleport|transition|cloak|id)\w[\w:.-]*|@\w[\w:.-]*|v-(?:html|on)[\w:.-]*|wire:\w[\w.-]*", re.I)


def find_blade(text) -> list[tuple]:
    """화면에서 (심각도, 제목, 시작, 끝, 까닭, 고친 코드, 심화 편)."""
    hide = lambda m: re.sub(r"[^\n]", " ", m[0])  # noqa: E731
    text, found = BLADE_COMMENT.sub(hide, text), []
    # 값 안의 `<`, `>`, 따옴표가 태그의 경계로 읽히지 않게 같은 길이의 글자로 바꾼 것
    flat = BLADE_OUT.sub(lambda m: "{{" + re.sub(r"[^\n]", "x", m[0][2:-2]) + "}}", BLADE_PHP.sub(hide, text))
    flat = re.sub(r"->|=>|<=|\?>|<\?(?:php|=)?", lambda m: "x" * len(m[0]), flat)
    scripts, place = [(m.end(), end) for m, end in code_template.blocks(flat, code_template.SCRIPT, code_template.SCRIPT_END)], 0
    for m in BLADE_OUT.finditer(text):
        raw, value = m[1] is not None, (m[1] or m[2]).strip()
        while place < len(scripts) and scripts[place][1] < m.start():
            place += 1
        in_script = place < len(scripts) and scripts[place][0] <= m.start()
        if raw and not OUR_HTML.match(value) or raw and BLADE_SOURCE.search(value) and re.match(r"\s*(?:__|trans|trans_choice)\s*\(", value):
            sure = BLADE_SOURCE.search(value)
            found.append(("높음" if sure else "중간", "자동 이스케이프를 끔", *m.span(), "`{!! !!}`는 값을 그대로 HTML로 내보냅니다. 값 속의 `<script>`가 실행됩니다."
                          + ("" if sure else " 사용자가 쓸 수 없는 값이라면 괜찮습니다."),
                          f"{{{{ {value} }}}}\n{{{{-- HTML을 허용해야 하면 저장하거나 보여 줄 때 허용한 태그만 남긴다(HTML Purifier) --}}}}", "xss"))
        if raw or OUR_VALUE.match(value):
            continue
        before = flat[max(0, m.start() - 500):m.start()]
        if in_script:
            row = before[before.rfind("\n") + 1:]
            quoted = bool(re.search(r"[\"'`]", re.sub(r"'(?<!\\')(?:\\.|[^'\\])*'|\"(?<!\\\")(?:\\.|[^\"\\])*\"|`[^`]*`", "", row)))
            found.append(("중간" if quoted else "높음", "스크립트 안에 값을 그대로 넣음", *m.span(), "HTML 이스케이프는 자바스크립트 문법을 막지 못합니다. "
                          + ("값이 역슬래시로 끝나면 닫는 따옴표가 풀려, 뒤에 오는 값이 코드가 될 수 있습니다." if quoted else "따옴표가 없는 자리라 값이 그대로 코드로 읽힙니다."),
                          f"{{{{ Js::from({value}) }}}}  // 둘레의 따옴표는 지운다", "xss"))
            continue
        tag = code_template.TAG_START.search(before[before.rfind("<"):]) if "<" in before else None
        attr = re.search(r"([\w:@.-]+)\s*=\s*([\"']?)((?:(?!\2)[^\s]|(?<=[\"'\w(;:,{ ]) )*)$", tag.group()) if tag else None
        if not attr:
            continue
        name = attr[1].lower()
        if JS_ATTRIBUTE.fullmatch(name) and attr[2]:
            found.append(("높음", "이벤트 속성에 값을 넣음", *m.span(), "브라우저가 이스케이프를 푼 다음 자바스크립트로 실행하기 때문에, 값이 코드가 될 수 있습니다.",
                          f"{attr[1]}=\"… {{{{ Js::from({value}) }}}} …\"  {{{{-- 둘레의 따옴표는 지운다 --}}}}", "xss"))
        elif not attr[2] and not attr[3]:
            found.append(("높음", "따옴표 없는 속성에 값을 넣음", *m.span(), "값에 빈칸을 넣어 `onmouseover=...` 같은 새 속성을 붙일 수 있습니다. 이스케이프로는 막히지 않습니다.",
                          f'{attr[1]}="{{{{ {value} }}}}"', "xss"))
        elif name in ("href", "action", "formaction") and not attr[3] and BLADE_SOURCE.search(value):
            found.append(("중간", "주소 전체를 값으로 정함", *m.span(), "값이 `javascript:`로 시작하면 누를 때 코드가 실행됩니다.",
                          f'@if (Str::startsWith({value}, ["https://", "http://"])) … @endif', "xss"))
    for m, end in code_template.blocks(flat, code_template.FORM, code_template.FORM_END):
        inside = text[m.start():end]
        if re.search(r"\bmethod\s*=\s*[\"']?post", m[1], re.I) and not re.search(r"csrf|_token|authenticity|@honeypot", inside, re.I) and not re.search(r"\baction\s*=\s*[\"']?https?://", m[1], re.I):
            parts = re.search(r"@(?:include|livewire|component)\w*\b|<x-", inside)  # 불러오는 조각 안에 토큰이 있을 수 있다
            found.append(("낮음" if parts else "중간", "POST 폼에 CSRF 토큰이 없음", *m.span(), ("이 폼이 불러오는 조각에 `@csrf`가 있으면 괜찮습니다. " if parts else "") + "다른 사이트가 로그인한 사용자의 브라우저로 같은 요청을 대신 보낼 수 있습니다. 라라벨은 토큰이 없으면 419로 거절하므로, 이 폼은 확인을 뺀 주소일 때만 동작합니다.",
                          '<form method="post" action="…">\n    @csrf', "csrf"))
    for start, end in scripts:
        found += code_template.find_js(flat[start:end], start)
    return found


def check_blade(text: str) -> Problems:
    out, at, php = Problems(text, "php"), 0, []
    for m in BLADE_PHP.finditer(text):
        php += [re.sub(r"[^\n]", " ", text[at:m.start()]), re.sub(r"^(?:@php|<\?php|<\?=)", lambda k: ("echo " if k[0] == "<?=" else "").ljust(len(k[0]))[:len(k[0]) + 2], m[0])[:-len("@endphp") if m[1] is not None else -2] + ";"]
        at = m.end()
    if php:
        code = "".join(php)
        inner = Checker(code, "php").out
        Laravel(code, inner)
        for key, row in inner.found.items():
            row.source = Problems(text, "php").rows[row.line - 1].strip()[:200]
            out.found[key] = row
    code_template.add_found(out, find_blade(text))
    for row in out.found.values():
        row.fix = row.fix.replace("`tojson`으로", "`Js::from`으로")
    return out


def add(text: str, out: Problems):
    Laravel(text, out)
