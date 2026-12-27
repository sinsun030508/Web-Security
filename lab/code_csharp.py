"""C#(ASP.NET Core와 예전 ASP.NET) 코드 검사: 함수 하나씩 떼어, 요청에서 온 값이 위험한 함수에 닿는지 본다.

문법 전체를 읽지는 않는다. 다른 함수에 넘겨 돌려받은 값은 그 함수가 무엇을 했는지 모르므로 따라가지 않는다.
기본값과 안전한 함수는 2026-12-26에 마이크로소프트의 문서와 소스에서 확인했다.
"""

import re
from bisect import bisect_right

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_go import drop_calls
from lab.code_other import MAX_ARGS, split_args
from lab.code_owner import SHARP_LOOKUP, find_unowned_sharp
from lab.code_python import SQL
from lab.code_ssh import is_ssh, remote_calls, remote_words
from lab.pcap_base import SESSION_COOKIE

STRING = re.compile(r'"(?<!\\")(?:\\.|[^"\\\n])*"|\'(?<!\\\')(?:\\.|[^\'\\\n])*\'')
START = re.compile(r"""//|/\*|[$@]{0,4}"|'""")
SOURCE = re.compile(r"\bnew\s+StreamReader\s*\(\s*(?:\w+\.)?[Rr]equest\.Body\b|\b(?:request|req)\s*\.\s*(?:Query|QueryString|Form|Cookies|RouteValues|ReadFormAsync|ReadFromJsonAsync)\b|\bRequest\s*(?:\.\s*(?:Query|QueryString|Form|Headers|Cookies|Params|Path|RawUrl|Url|Body|InputStream|RouteValues|UserAgent|ReadFormAsync|ReadFromJsonAsync|GetDisplayUrl|GetEncodedUrl)\b|\[)"
                    r"|\b(?:txt|tb|TextBox)\w*\.Text\b")
TYPE = r"[A-Za-z_][\w.]{0,80}(?:<[^()=;{}]{0,120}>)?(?:\[\])?\??"
METHOD = re.compile(rf"^[ \t]*(?:\[[^\n]{{0,300}}\][ \t]*)?(?:(public|private|protected|internal|static|async|virtual|override|sealed|partial|new|unsafe)[ \t]+)(?:(?:private|protected|internal|static|async|virtual|override|sealed|partial|new|unsafe)[ \t]+){{0,5}}(?:({TYPE})[ \t]+)?(\w{{1,100}})(?:<[\w, ]{{1,60}}>)?[ \t]*\(", re.M)
MAPPED = re.compile(r"\.Map(?:Get|Post|Put|Delete|Patch|Methods)\s*\(")
LAMBDA = re.compile(r"(?:async\s*|static\s*){0,2}\(")
PARAMETER = re.compile(rf"\s*((?:\[[^\[\]]{{0,200}}\]\s*){{0,4}})(?:(?:this|in|ref|params|required)\s+)?({TYPE})\s+(\w{{1,100}})\s*(?:=.*)?", re.S)
SERVICE = re.compile(r"I[A-Z]\w*(?:<.*>)?|CancellationToken|\w*(?:DbContext|Context|Db|Service|Services|Repository|Logger|Manager|Factory|Client|Mediator|Options|Sender)\??|ClaimsPrincipal|HttpRequest|HttpResponse|TimeProvider")
NUMBERS = re.compile(r"(?:u?int|u?long|s?byte|u?short|decimal|double|float|bool|Guid|DateTime|DateTimeOffset|DateOnly|TimeOnly|TimeSpan|Int32|Int64|Boolean)\??")
ASSIGN = re.compile(rf"(?:\b{TYPE}[ \t]+)?(?<![\w.])([A-Za-z_]\w*)[ \t]*(?:\+|\?\?)?=(?![=>])[ \t]*")
DECLARED = re.compile(rf"\b({NUMBERS.pattern})\s+(\w+)\s*(?=[=;,)])")
NAME = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
WORDS = {"new", "await", "string", "null", "true", "false", "var", "this", "base", "return", "nameof", "typeof", "default", "is", "not", "and", "or", "as", "switch", "when", "out", "ref"}
NUMBER = re.compile(r"^\s*(?:(?:int|long|decimal|double|Guid|DateTime|bool|Convert)\.(?:Parse|TryParse|ToInt\w*|ToDecimal|ToDouble|ToBoolean)\s*\([^;]*\)|.{0,200}\.(?:Length|Count|Ticks))\s*$|^\s*\((?:int|long|decimal|double)\)", re.S)
OUT_NUMBER = re.compile(r"\b(?:int|long|decimal|double|Guid|DateTime|bool)\.TryParse\([^;{}]{0,200}?\bout\s+(?:[\w?]+\s+)?(\w+)")
CLEAN = {
    "html": re.compile(r"\b(?:\w+\.){0,3}(?:HtmlEncode|HtmlAttributeEncode|JavaScriptStringEncode|JavaScriptEncode|UrlEncode|EscapeDataString|Sanitize|Default\.Encode|Serialize)\s*\("),
    "path": re.compile(r"\bPath\.(?:GetFileName|GetFileNameWithoutExtension|GetExtension|GetRandomFileName)\s*\("),
    "url": re.compile(r"\b(?:\w+\.){0,2}(?:EscapeDataString|UrlEncode)\s*\("),
    "sql": re.compile(r"\b\w*(?:QuoteIdentifier|DelimitIdentifier)\s*\("),
}
KINDS = frozenset({*CLEAN, "cmd", ""})
# 이 함수들은 받은 글을 거의 그대로 돌려준다.
KEEPS = {"Format", "Concat", "Join", "Combine", "GetFullPath", "Trim", "TrimStart", "TrimEnd", "ToString", "ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant", "Replace", "Substring", "Append",
         "AppendLine", "AppendFormat", "Insert", "PadLeft", "UrlDecode", "HtmlDecode", "UnescapeDataString", "Uri", "StringBuilder", "StreamReader", "ReadToEnd", "ReadToEndAsync", "FirstOrDefault", "First", "MapPath",
         "ConfigureAwait", "GetString", "GetBytes", "FromBase64String", "Normalize", "Split", "HtmlString", *(name for name in ("GetFileName", "GetExtension", "GetFileNameWithoutExtension"))}
CALL = re.compile(r"(?<![\w.\"])(?:new\s+)?[A-Za-z_]\w*(?:\s*[?!]?\.\s*\w+){0,8}(?:<[\w<>,?\[\] ]{1,80}>)?\s*\(")
FIXED_START = re.compile(r"""^[\s(]*"(?:~?/[^/\\"]|https?://[^/"]+/)""", re.I)
GENERIC = r"(?:<[^<>()\n]{0,80}(?:<[^<>()\n]{0,60}>[^<>()\n]{0,20})?>)?"
QUERIES = re.compile(rf"\bnew\s+\w*(?:Command|DataAdapter)\s*\(|\.(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw|ExecuteSqlCommand|ExecuteSqlCommandAsync|SqlQuery|CreateSQLQuery|CreateQuery|ExecuteScalarAsync|ExecuteReaderAsync|QueryMultipleAsync"
                     rf"|Query|QueryAsync|QueryFirst|QueryFirstAsync|QueryFirstOrDefault|QueryFirstOrDefaultAsync|QuerySingle|QuerySingleAsync|QuerySingleOrDefault|QuerySingleOrDefaultAsync|Execute|ExecuteAsync|ExecuteScalar|ExecuteReader|QueryMultiple){GENERIC}\s*\(")
COMMAND_TEXT = re.compile(r"\bCommandText\s*=(?!=)\s*")
SHELL = re.compile(r'"(?:[^"\n]{0,60}[/\\])?(?:cmd|powershell|pwsh|bash|sh|zsh)(?:\.exe)?"', re.I)
RUN = re.compile(r"\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\(")
ARGUMENTS = re.compile(r"\bArguments\s*=(?!=)\s*")
SHELL_FLAG = re.compile(r"\bArgumentList\s*\.\s*Add\s*\(\s*\"(?:-(?:c|lc|command)|/[ck])\"", re.I)
SSH_START = re.compile(r'\bProcessStartInfo\s*\(\s*"(?:[^"\n]{0,60}[/\\])?ssh(?:\.exe)?"', re.I)
ADDED = re.compile(r"\bArgumentList\s*\.\s*Add\s*\(")
FILE_NAME = re.compile(r"\bFileName\s*=(?!=)\s*")
MARKUP = re.compile(r"\b(Html\.Raw|new\s+(?:Mvc)?HtmlString|MvcHtmlString\.Create|Response\.Write|(?:\w+\.)?Content|(?:Response|response|context\.Response)\.WriteAsync)\s*\(|\(MarkupString\)\s*")
# (문제, 함수, 몇 번째 값, 쓰임새)
CALLS = [(key, re.compile(rf"(?:{pattern})\s*\("), index, kind) for key, pattern, index, kind in [
    ("redirect", r"(?<![\w.])(?:Response\.|Results\.|TypedResults\.|this\.|context\.Response\.)?Redirect(?:Permanent|PreserveMethod|PermanentPreserveMethod)?|\bnew\s+RedirectResult", 0, "url"),
    ("traversal", r"(?<![\w])(?:System\.IO\.)?File\.(?:Open\w*|Read\w*|Write\w*|Append\w*|Create\w*|Delete|Copy|Move)|\bnew\s+(?:FileStream|StreamReader|StreamWriter|FileInfo)|(?<![\w.])(?:PhysicalFile|TransmitFile)|\bResponse\.(?:TransmitFile|WriteFile|SendFileAsync)"
                  r"|\bDirectory\.(?:Delete|CreateDirectory|GetFiles|EnumerateFiles)", 0, "path"),
    ("ssrf", r"\b\w*(?:[cC]lient|[hH]ttp)\.(?:Get\w*Async|PostAsync|PutAsync|DeleteAsync|PatchAsync|PostAsJsonAsync|GetFromJsonAsync(?:<[^<>()\n]{1,80}>)?|Download\w+|OpenRead\w*|UploadString\w*)|\b(?:Http)?WebRequest\.Create(?:Http)?|\bnew\s+RestClient", 0, "url"),
    ("ssrf", r"\bnew\s+HttpRequestMessage", 1, "url"),
    ("code", r"\bCSharpScript\.(?:EvaluateAsync|RunAsync|Create)(?:<[^<>()\n]{1,60}>)?", 0, ""),
]]
FILENAME = re.compile(r"\b\w+\.FileName\b")
SAVES = re.compile(r"\bnew\s+FileStream\s*\(|\bFile\.(?:Create|OpenWrite|WriteAllBytes(?:Async)?)\s*\(|\.SaveAs\s*\(")
WORD = r"(\w+)((?:\.(?:Host|Authority|IdnHost))?)"
# 틀리면 돌아가는 확인. 갈 곳(`.Host`)만 본 것은 주소로 쓸 때만 안전하다.
GUARDS = [re.compile(p) for p in (
    rf"\.Contains(?:Key)?\(\s*{WORD}\s*(?:,[^()\n]{{1,60}})?\)", rf"\.TryGetValue\(\s*{WORD}\s*,", rf"\bRegex\.IsMatch\(\s*{WORD}\s*,", rf"\.IsMatch\(\s*{WORD}\s*\)",
    rf"""if\s*\([^()\n]{{0,120}}?\b{WORD}\s*!=\s*"[^"\n]+"\s*(?:\)|\|\||&&)""")]
LOCAL_URL = re.compile(r"\bIsLocalUrl\(\s*(\w+)(?:\.\w+)?\s*\)")
INSIDE = re.compile(r"\b(\w+)\.StartsWith\(")
CHECKED = re.compile(r"\b(?:\w+\.){0,3}(?:Is(?!NullOr|Match|Local)|Valid|Check|Allow|Verify|Ensure)\w*\(\s*(\w+)\s*[,)]")
SHAPES = [(key, severity, re.compile(pattern)) for key, severity, pattern in [
    ("deserialize", "높음", r"\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter)\s*\("),
    ("deserialize", "중간", r"\bTypeNameHandling\.(?:All|Auto|Objects|Arrays)\b|\bnew\s+SimpleTypeResolver\s*\("),
    ("xxe", "중간", r"\bXmlResolver\s*=\s*new\s+XmlUrlResolver\b|\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b|\bProhibitDtd\s*=\s*false"),
    ("jwt", "높음", r"\bRequireSignedTokens\s*=\s*false\b|\bSignatureValidator\s*=[^;]{0,120}?=>\s*new\s+(?:JwtSecurityToken|JsonWebToken)\b"),
    ("jwt", "중간", r"\bValidateLifetime\s*=\s*false\b|\bRequireExpirationTime\s*=\s*false\b"),
    ("weakkey", "높음", r"""\bnew\s+SymmetricSecurityKey\(\s*(?:\w+\.){0,3}Encoding\.\w+\.GetBytes\(\s*"[^"\n]{1,31}"\s*\)"""),
    ("tls", "중간", r"\bDangerousAcceptAnyServerCertificateValidator\b|\bServerCertificate(?:Custom)?ValidationCallback\s*\+?=[^;]{0,200}?(?:=>\s*true\b|return\s+true\b)"),
    ("csrf", "중간", r"\[(?:[\w, ]{0,60},\s*)?IgnoreAntiforgeryToken\b"),
    ("csrf", "낮음", r"\.DisableAntiforgery\s*\("),
    ("errors", "낮음", r"\bStatusCode\(\s*(?:500|StatusCodes\.Status500InternalServerError)\s*,\s*(?:ex|e|exception|error)\b(?:\.(?:Message|ToString\(\)|StackTrace))?"),
]]
ANY_ORIGIN = re.compile(r"\bSetIsOriginAllowed\(\s*\(?\s*\w+\s*\)?\s*=>\s*true\s*\)")
HASH = re.compile(r"\b(?:MD5|SHA1|SHA256|SHA512)(?:\.(?:HashData|Create)|Managed|CryptoServiceProvider)?\s*[(.]|\.ComputeHash\s*\(")
FAST = re.compile(r"\b(?:MD5|SHA1|SHA256|SHA512)(?:\b|Managed|Crypto)")
WEAK_RANDOM = re.compile(r"\bnew\s+Random\s*\(|\bRandom\.Shared\.")
TOKEN_NAME = re.compile(r"token|secret|session|otp|nonce|passw|csrf", re.I)
SECRET = re.compile(r"""([\w]{1,60})"?\]?[ \t]{0,9}(?:=|:)[ \t]{0,9}"([^"\n]{6,300})\"""")
CONNECTION = re.compile(r"""[";][ \t]*(?:Password|Pwd)[ \t]{0,3}=[ \t]{0,3}([^;"'{}\s]{4,100})(?=[;"'])""", re.I)
SERVER = re.compile(r"\b(?:Server|Host|Data Source|User(?: ?Id)?|Uid)\s*=", re.I)
STREAM = re.compile(r"\.(?:Body|InputStream|OpenReadStream|GetRequestStream|GetResponseStream)\b")


def normal(text) -> str:
    """주석을 빈칸으로, 여러 모양의 글자(`$"..{x}.."`, `@"..."`, `\"\"\"...\"\"\"`)를 `"..." + (x) + "..."`로 바꾼다. 줄 수는 그대로다."""
    out, at, size = [], 0, len(text)
    while m := START.search(text, at):
        begin, mark = m.start(), m[0]
        out.append(text[at:begin])
        if mark == "//":
            at = text.find("\n", begin)
            at = size if at < 0 else at
            continue
        if mark == "/*":
            end = text.find("*/", begin + 2)
            at = size if end < 0 else end + 2
            out.append(" " + "\n" * text.count("\n", begin, at))
            continue
        if mark == "'":
            q = STRING.match(text, begin)
            at = q.end() if q else begin + 1
            out.append('"c"' if q else " ")
            continue
        at, piece = read_string(text, m.end(), mark)
        out.append(piece + "\n" * text.count("\n", begin, at))
    return "".join([*out, text[at:]])


def read_string(text, at, mark):
    """여는 따옴표 다음부터 읽어 (끝난 곳, 보통 모양으로 바꾼 글)."""
    holes, exact, close = "$" in mark, "@" in mark, 1
    if text.startswith('""', at) and not exact:
        run = re.compile(r'"{2,20}').match(text, at)
        if len(run[0]) == 2 and not text.startswith('"', at + 2):
            close, at = 3, at + 2
        elif len(run[0]) > 2:
            close, at = len(run[0]) + 1, at + len(run[0])
    width = max(1, mark.count("$"))
    out, plain, size = [], [], len(text)

    def flush():
        out.append('"' + "".join(plain).replace("\\", "/").replace('"', "'").replace("\n", " ") + '"')
        plain.clear()

    stop = re.compile(r'["{}\\\n]')
    while at < size:
        m = stop.search(text, at)
        if not m:
            plain.append(text[at:])
            at = size
            break
        plain.append(text[at:m.start()])
        c, at = m[0], m.start()
        if c == '"':
            if close > 1:
                if text.startswith('"' * close, at):
                    at += close
                    break
            elif exact and text.startswith('""', at):
                at += 1
            else:
                at += 1
                break
            plain.append("'")
            at += 1
        elif c == "\n":
            if close == 1 and not exact:  # 닫지 않은 글자
                break
            plain.append(" ")
            at += 1
        elif c == "\\":
            skip = 1 if exact or close > 1 else 2
            plain.append("/" if skip == 1 or text[at + 1:at + 2] == "\\" else " ")
            at += skip
        elif c == "{" and holes and not (width == 1 and text.startswith("{{", at)) and text.startswith("{" * width, at):
            flush()
            end = hole_end(text, at + width)
            value, _, form = text[at + width:end].partition(":") if "?" not in text[at + width:end] else (text[at + width:end], "", "")
            out.append("0" if form.strip() else f"({normal(value) if len(value) < 2000 else 'x'})")
            at = min(size, end + width)
        else:
            plain.append("(" if c == "{" else ")")
            at += 2 if holes and width == 1 and text.startswith(c * 2, at) else 1
    flush()
    return at, " + ".join(out)


def hole_end(text, at):
    depth, end = 0, min(len(text), at + 2000)
    while at < end:
        c = text[at]
        if c == '"':
            q = STRING.match(text, at)
            at = q.end() if q else at + 1
            continue
        if c in "({[":
            depth += 1
        elif c in ")]" or c == "}" and depth:
            depth -= 1
        elif c == "}" or c == "\n" and not depth:
            break
        at += 1
    return at


class SharpChecker:
    def __init__(self, text, page=False):
        self.out = Problems(text, "cs")
        self.text = normal(text) if not page else text
        self.bare = STRING.sub(lambda m: '"' + "x" * (len(m[0]) - 2) + '"' if len(m[0]) > 1 else "x", self.text)
        self.left = 2_000_000  # 짝이 맞지 않는 글에서 같은 곳을 끝없이 다시 읽지 않게, 모두 합쳐 이만큼만 읽는다
        self.starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        if page:
            for m in re.finditer(r"@?\bHtml\.Raw\s*\(|@\(new\s+HtmlString\s*\(", text):
                value = " ".join(self.values(m.end()))
                if not STRING.fullmatch(value.strip()) and not re.search(r"Serialize\s*\(|Localizer|\bJson\.|\bResource|Sanitiz|Encode|\bT\(|\bUrl\.", value):
                    self.add("xss", m.start(), "중간", unsure=True)
            return
        self.controller = bool(re.search(r"\bclass\s+\w+[^{\n]{0,200}(?::|,)\s*(?:\w+\.)?\w*(?:Controller|ControllerBase|PageModel|Hub)\b|\[ApiController\]", self.text))
        self.far = remote_calls("cs", self.text)  # 파일 전체에서 찾으므로 한 번만
        for self.begin, self.end, self.function, self.inputs, self.safe in self.functions():
            self.part = self.text[self.begin:self.end]
            self.follow()
            self.calls()
            self.random_and_hash()
            if self.inputs | self.safe and SHARP_LOOKUP.search(self.part) and (self.controller and re.match(r"[^\n(]*\bpublic\b", self.part) or self.part.startswith(".Map")):
                marks = re.split(r"[;{}]", self.bare[max(0, self.begin - 500):self.begin])[-1] + self.part.split("(", 1)[0] + self.part[:200].split("\n", 1)[0]
                head = self.text[:self.begin].rfind("class ")
                klass = re.split(r"[;{}]", self.bare[max(0, head - 500):head])[-1] + self.bare[head:head + 200].split("{", 1)[0] if head >= 0 else ""
                for at in find_unowned_sharp(self.part, marks + klass, self.inputs | self.safe):
                    self.add("owner", self.begin + at, "중간")
        self.whole_file()

    def functions(self):
        """(시작, 끝, 이름, 요청에서 온 매개변수, 숫자 매개변수)"""
        heads = [(0, "", set(), set())]
        for m in METHOD.finditer(self.bare):
            inputs, safe = self.parameters(m.end(), m[1] == "public" and " static " not in m[0] and self.controller and bool(m[2]))
            heads.append((m.start(), m[3], inputs, safe))
        for m in MAPPED.finditer(self.bare):
            args = self.values(m.end())
            found = next((n for n, a in enumerate(args) if n and LAMBDA.match(a.strip())), None)
            if found is not None:
                where = self.text.find(args[found], m.end())
                opened = self.text.find("(", where)
                inputs, safe = self.parameters(opened + 1, True)
                heads.append((m.start(), "", inputs, safe))
        heads.sort(key=lambda head: head[0])
        for head, after in zip(heads, [*heads[1:], (len(self.text),)]):
            if head[0] < after[0]:
                yield head[0], after[0], *head[1:]

    def parameters(self, start, action):
        inputs, safe = set(), set()
        for piece in self.values(start):
            m = PARAMETER.fullmatch(piece[:1000])
            if not m:
                continue
            if NUMBERS.fullmatch(m[2]):
                safe.add(m[3])
            elif action and "FromServices" not in m[1] and "Injected" not in m[1] and (re.search(r"\[From(?:Query|Body|Form|Route|Header)", m[1]) or not SERVICE.fullmatch(m[2].rpartition(".")[2])):
                inputs.add(m[3])
        return inputs, safe

    def values(self, start):
        """여는 괄호 다음에 있는 값들."""
        if self.left <= 0:
            return []
        pieces = split_args(self.text, start)
        self.left -= sum(map(len, pieces)) + 20
        return pieces

    def add(self, key, position, severity, unsure=False):
        self.out.add(key, bisect_right(self.starts, position), severity, unsure=unsure)

    def find(self, pattern):
        """글자 안에 적힌 것은 코드가 아니므로 bare에서 찾는다."""
        return pattern.finditer(self.bare, self.begin, self.end)

    # ---- 값 따라가기 ----

    def level(self, text, kind="") -> int:
        """2: 사용자가 보낸 값이 섞임, 1: 어디서 왔는지 모르는 값을 이어 붙임, 0: 고정된 값."""
        if NUMBER.search(text):
            return 0
        text = re.sub(r"\b[\w.]{1,100}\s+switch\s*\{", "{", text)  # 고를 때만 쓰고 결과는 적어 둔 값이다
        text = drop_calls(text, re.compile(r"\b(?:Convert\.ToInt\w*|(?:int|long|Guid)\.Parse|nameof)\s*\("))
        if kind in CLEAN:
            text = drop_calls(text, CLEAN[kind])
        if kind == "url":
            text = re.split(r'"[^"\n]*[^/:"\n]/[^"\n]*"', text, maxsplit=1)[0] if not re.match(r"\s*(?:new\s+Uri\s*\(\s*)?\w[\w.]*\s*(?:\)|$|\?\?)", text) else text
        live = STRING.sub("''", text)
        live = re.sub(r"(?<![\w.])(?!Request\b)(\w+)((?:[!?]?\.\w+)*?)[!?]?\.\w*(?:Id|Count|Length|Page|Size|Quantity|Year)\b(?!\s*\()", "0", live)
        if SOURCE.search(live):
            return 2
        for _ in range(3):  # 목록에서 고른 값(Pages[name])은 목록에 적힌 값이다
            live = re.sub(r"(?<=[\w)])\[[^\[\]]{1,300}\]", "", live)
        names = NAME.findall(live)
        risky = {n for n in names if n in self.hot and kind not in self.hot[n]}
        if risky:
            return 2 if risky - self.checked else 1
        moving = [n for n in names if n not in self.hot and n not in self.numbers and n not in WORDS and n[0].islower()]
        return 1 if moving and re.search(r"''\s*\)*\s*\+|\+\s*\(*\s*''", live) else 0

    def right_side(self, start) -> str:
        """대입한 값: `;`가 나오거나 바깥 괄호가 닫히는 곳까지."""
        depth, stop = 0, min(self.end, start + (MAX_ARGS if self.left > 0 else 100))
        for m in re.compile(r"[()\[\]{};,]").finditer(self.bare, start, stop):
            c = m[0]
            depth += (c in "([{") - (c in ")]}")
            if depth < 0 or not depth and c in ";,":
                self.left -= m.start() - start
                return self.text[start:m.start()]
        self.left -= stop - start
        return self.text[start:stop]

    def keep(self, match):
        name = re.search(r"(\w+)(?:<[^()]*>)?\s*\($", match[0])
        if not name or name[1] in KEEPS or re.match(r"(?:new\s+)?(?:if|return|await|switch|foreach|while|using|lock)\s*\(", match[0]):
            return True
        return bool(SOURCE.match(match.string, match.start()))

    def follow(self):
        self.numbers = self.safe | {name for _type, name in DECLARED.findall(self.part)} | set(OUT_NUMBER.findall(self.part))
        self.checked, self.guard = set(CHECKED.findall(self.part)), {}
        self.rows = [(m[1], self.right_side(m.end())) for m in ASSIGN.finditer(self.bare, self.begin, self.end)]
        self.numbers |= {name for name, right in self.rows if NUMBER.search(right)} - {name for name, right in self.rows if not NUMBER.search(right)}
        loose = {name for name, right in self.rows if re.search(r"[a-z]\w*", STRING.sub("", re.sub(r"[\w.]{1,100}\s+switch\b", "", right)))}
        self.numbers |= {name for name, _right in self.rows} - loose  # 적어 둔 글자만 담는 변수
        self.sql = {name for name, right in self.rows if SQL.search(right)}
        self.guards()
        self.hot = {name: self.guard.get(name, frozenset()) for name in self.inputs}
        rows = [(name, drop_calls(right, CALL, self.keep)) for name, right in self.rows if name not in self.numbers]
        for _ in range(4):
            before = dict(self.hot)
            for name, right in rows:
                if self.level(right) == 2:
                    done = {kind for kind in CLEAN if self.level(right, kind) < 2} | self.guard.get(name, frozenset())
                    if FIXED_START.match(right):
                        done.add("url")
                    self.hot[name] = self.hot[name] & done if name in self.hot else frozenset(done)
            for name, value in re.findall(r"\bforeach\s*\(\s*[\w<>?.]+\s+(\w+)\s+in\s+(\w+(?:\.\w+)*)", self.part):
                if self.level(value) == 2:
                    self.hot.setdefault(name, frozenset())
            if before == self.hot:
                break

    def guards(self):
        def allow(name, kinds):
            self.guard[name] = self.guard.get(name, frozenset()) | kinds

        uris = {name: found[1] for name, right in self.rows if (found := re.search(r"\bnew\s+Uri\s*\(\s*(\w+)\s*[,)]", right))}
        uris |= {name: raw for raw, name in re.findall(r"\bUri\.TryCreate\(\s*(\w+)\s*,[^;{}]{0,100}?\bout\s+(?:[\w?]+\s+)?(\w+)", self.part)}
        for pattern in GUARDS:
            for name, host in pattern.findall(self.part):
                for each in {name, uris.get(name, name)}:
                    allow(each, frozenset({"url"}) if host else KINDS)
        for name in LOCAL_URL.findall(self.part):
            allow(name, frozenset({"url"}))
        if re.search(r"\bGetFullPath\s*\(", self.part):
            for name in INSIDE.findall(self.part):
                allow(name, frozenset({"path"}))

    # ---- 위험한 함수 ----

    def report(self, key, position, level, unsure=False):
        if level == 2:
            self.add(key, position, "높음")
        elif level == 1 and unsure:
            self.add(key, position, "중간", unsure=True)

    def query_level(self, value):
        """SQL을 변수에 담아 넘겼으면, 그 변수를 만든 줄까지 본다."""
        parts = [value, *(right for name, right in self.rows if name == value.strip())]
        return max(self.level(drop_calls(part, CALL, self.keep), "sql") for part in parts)

    def calls(self):
        for m in self.find(QUERIES):
            for value in self.values(m.end())[:2]:
                if SQL.search(value) or value.strip() in self.sql or value.strip() in self.hot and m[0].lstrip()[:3] == "new":
                    self.report("sqli", m.start(), self.query_level(value), True)
                    break
        for m in self.find(COMMAND_TEXT):
            value = self.right_side(m.end())
            if SQL.search(value) or value.strip() in self.sql:
                self.report("sqli", m.start(), self.query_level(value), True)
        self.commands()
        for m in self.find(MARKUP):
            args = self.values(m.end()) if m[1] else [self.right_side(m.end())]
            if not args:
                continue
            if m[1] and m[1].endswith("Content") and not (len(args) > 1 and "html" in " ".join(args[1:]).lower()):
                continue
            if m[1] and m[1].endswith("WriteAsync") and not re.search(r'"[^"\n]*<\w', args[0]) and "text/html" not in self.part:
                continue
            self.report("xss", m.start(), self.level(drop_calls(args[0], CALL, lambda n: self.keep(n) or bool(CLEAN["html"].match(n[0]))), "html"), bool(m[1]) and "Raw" in m[1])
        extension = re.compile(r"\bPath\.GetExtension\s*\(")
        named = {name for name, right in self.rows if FILENAME.search(drop_calls(right, extension))}
        whole = {name for name, right in self.rows if FILENAME.search(drop_calls(right, CLEAN["path"]))}
        for m in self.find(SAVES):
            value = drop_calls((self.values(m.end()) or [""])[0], extension)
            if FILENAME.search(value) or named & set(NAME.findall(value)):
                # 폴더를 떼어 냈으면 밖으로 나가지는 못하지만, 남의 파일을 덮어쓰거나 확장자를 고를 수 있다
                bare = drop_calls(value, CLEAN["path"])
                self.add("upload", m.start(), "높음" if FILENAME.search(bare) or whole & set(NAME.findall(bare)) else "중간")
        for key, pattern, index, kind in CALLS:
            for m in self.find(pattern):
                args = self.values(m.end())
                if index >= len(args) or key == "traversal" and (STREAM.search(args[index]) or FILENAME.search(args[index]) or named & set(NAME.findall(args[index]))):
                    continue
                value = drop_calls(args[index], CALL, lambda n: self.keep(n) or kind in CLEAN and bool(CLEAN[kind].match(n[0])))
                if kind == "url" and FIXED_START.match(value):
                    continue
                self.report(key, m.start(), self.level(value, kind))

    def commands(self):
        shell = bool(SHELL.search(self.part))
        for m in self.find(RUN):
            args = self.values(m.end())
            if args and SHELL.search(args[0]):
                self.report("cmdi", m.start(), self.level(" + ".join(args[1:]), "cmd"), True)
            elif args and not args[0].lstrip().startswith("new "):
                self.report("cmdi", m.start(), self.level(args[0], "cmd"))
        if re.search(r"\bProcess(?:StartInfo)?\b", self.part):
            for pattern in (ARGUMENTS, FILE_NAME):
                for m in self.find(pattern):
                    if pattern is FILE_NAME or shell:
                        self.report("cmdi", m.start(), self.level(drop_calls(self.right_side(m.end()), CALL, self.keep), "cmd"), pattern is ARGUMENTS)

            if shell and (flag := SHELL_FLAG.search(self.part)):  # "-Command" 뒤에 더한 인자는 셸이 명령으로 읽는다
                for m in self.find(ADDED):
                    if m.start() > flag.start():
                        self.report("cmdi", m.start(), self.level(drop_calls(self.values(m.end())[0], CALL, self.keep), "cmd"), False)

        added = [(m.start(), self.values(m.end())[0]) for m in self.find(ADDED)] if SSH_START.search(self.part) else []
        tell = [(at, value) for at, value in added if value in remote_words([v for _at, v in added])]
        tell += [(m.start(), (self.values(m.end())[at:at + 1] or [""])[0]) for call, at in self.far for m in self.find(call)]
        for at, value in tell:
            if self.level(drop_calls(value, CALL, self.keep), "cmd") == 2:
                self.report("sshcmd", at, 2)

    # ---- 모양만으로 알 수 있는 것 ----

    def random_and_hash(self):
        for m in self.find(HASH):
            begin = self.text.rfind("\n", 0, m.start()) + 1
            row = self.text[begin:self.text.find("\n", m.start()) % (len(self.text) + 1)][:300]
            if FAST.search(self.part) and PASSWORD_WORD.search(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", row)) and "HMAC" not in row and "Pbkdf2" not in row:
                self.add("storage", m.start(), "중간")
        for m in self.find(WEAK_RANDOM):
            row = self.text[self.text.rfind("\n", 0, m.start()) + 1:m.start()]
            if TOKEN_NAME.search(row) or TOKEN_NAME.search(self.function):
                self.add("token", m.start(), "중간")
            elif made := re.search(r"\b(\w{1,60})\s*=\s*\Z", row):  # var random = new Random();을 뒤에서 쓰는 곳
                for use in self.find(re.compile(r"[^\n]{0,200}\b" + made[1] + r"\.Next\w{0,10}\(")):
                    if TOKEN_NAME.search(use[0]):
                        self.add("token", use.end() - 1, "중간")
        for m in self.find(re.compile(r"\bCookies\.Append\s*\(")):
            args = self.values(m.end())
            if len(args) < 2 or not SESSION_COOKIE.search(args[0]):
                continue
            options = args[2] if len(args) > 2 else ""
            if options.strip() and re.fullmatch(r"\s*\w+\s*", options):
                options = next((right for name, right in self.rows if name == options.strip()), "HttpOnly = true") + (" HttpOnly = true" if re.search(r"\.HttpOnly\s*=\s*true", self.part) else "")
            if not re.search(r"\bHttpOnly\s*=(?!\s*false)", options):
                self.add("cookie", m.start(), "중간")

    def whole_file(self):
        for key, severity, pattern in SHAPES:
            for m in pattern.finditer(self.text):
                if self.bare[m.start():m.start() + 8] == self.text[m.start():m.start() + 8]:
                    self.add(key, m.start(), severity)
        if re.search(r"\.AllowCredentials\s*\(", self.text):
            for m in ANY_ORIGIN.finditer(self.text):
                self.add("cors", m.start(), "높음")
        if (m := re.search(r"\.UseDeveloperExceptionPage\s*\(", self.text)) and not re.search(r"\bIsDevelopment\s*\(|\bEnvironmentName\b|#if\s+DEBUG", self.text):
            self.add("debug", m.start(), "중간")
        for m in SECRET.finditer(self.text):
            same = re.sub(r"\W|_", "", m[2]).lower() in re.sub(r"_", "", m[1]).lower() or re.sub(r"_", "", m[1]).lower() in re.sub(r"\W|_", "", m[2]).lower()
            # 이름만 적은 상수(`UserSecret = "user_secret"`)와 구별하려고 숫자나 특수문자가 있는지 본다
            if is_secret(m[1], m[2]) and not same and re.search(r"[\d!@#$%^&*]", m[2]) and self.text[m.end():m.end() + 4].strip()[:1] != "+":
                self.add("secret", m.start(), "높음")
        for each in STRING.finditer(self.text):
            if (m := CONNECTION.search(each[0])) and SERVER.search(each[0]) and is_secret("password", m[1]):
                self.out.secrets.add(m[1])
                self.add("secret", each.start(), "높음")


def is_page(text):
    return bool(re.search(r"^[ \t]*@(?:model|page|using|\{)", text, re.M) and re.search(r"<\w", text))


def looks_like_csharp(text):
    return bool(re.search(r"^[ \t]*(?:using\s+(?:System|Microsoft)\b[\w.]{0,100};|namespace\s+[\w.]{1,100}\s*[;{]?\s*$|\[(?:ApiController|Http(?:Get|Post|Put|Delete)|Route|Authorize|FromBody)\b)", text, re.M)
                or re.search(r"\bWebApplication\.CreateBuilder\(|\b(?:public|private)\s+(?:async\s+)?(?:Task<)?I?ActionResult\b|\bnew\s+SqlCommand\(|\bFromSqlRaw\(", text))


def check(text: str) -> Problems:
    return SharpChecker(text, page=is_page(text)).out
