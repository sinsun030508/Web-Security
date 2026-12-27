"""스위프트 코드 검사: iOS 앱과 Vapor 서버.

값을 따라가는 방법은 코틀린(code_kotlin.py)과 같다. 스위프트는 `"\\(name)"`으로 글자 안에 값을 끼운다.
앱에서 바깥은 링크로 앱을 연 사람이다. `myapp://`로 시작하는 링크는 어떤 사이트나 앱도 만들 수 있다.
"""

import re

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_kotlin import HIDDEN, PREFS_NAME, PRIVATE, WORDS, Kotlin, chain_start
from lab.code_laravel import pairs
from lab.code_other import FAST_HASH, FIXED_START, NAME_OF, blank
from lab.code_owner import MODEL, says_who
from lab.code_python import SQL
from lab.code_spring import DTO, OURS_NAME, split_params

TOKEN = re.compile(r'(#{0,3})("""|")|//[^\n]*|/\*(?:(?!\*/).)*(?:\*/|\Z)', re.S)
INSIDE_TEXT = {False: re.compile(r'\\\(|\\.|"|\n', re.S), True: re.compile(r'\\\(|\\.|"""', re.S)}
RAW_END = {n: re.compile(rf'\\{"#" * n}\(|"(?:"")?{"#" * n}') for n in (1, 2, 3)}
BRACES = re.compile(r'[()]|"""|"')


def read_text(text, at, triple, marks, holes, deep=0):
    """여는 따옴표 다음부터 닫는 따옴표까지. holes에는 끼워 넣은 식의 (시작, 끝)을 적는다."""
    pattern = RAW_END[marks] if marks else INSIDE_TEXT[triple]
    while m := pattern.search(text, at):
        at = m.end()
        if m[0][0] == '"':
            return at
        if m[0] == "\n":
            return m.start()
        if m[0][-1] == "(":
            end = read_hole(text, at, deep + 1)
            holes.append((at, end))
            at = end + 1
    return len(text)


def read_hole(text, at, deep):
    level = 1
    while m := BRACES.search(text, at):
        at = m.end()
        if m[0] == "(":
            level += 1
        elif m[0] == ")":
            level -= 1
            if not level:
                return m.start()
        elif deep < 6:
            at = read_text(text, at, m[0] == '"""', 0, [], deep)
    return len(text)


def scan(text):
    """(주석을 지운 글, 글자 안까지 지운 글, [(글자의 시작, 끝, 끼워 넣은 식들)]). 길이와 줄은 그대로다."""
    whole, bare, texts, at, last = [], [], [], 0, 0
    while m := TOKEN.search(text, at):
        whole.append(text[last:m.start()])
        bare.append(text[last:m.start()])
        at, holes = m.end(), []
        if m[2] is None:
            whole.append(blank(m[0]))
            bare.append(blank(m[0]))
        else:
            at = max(read_text(text, at, m[2] == '"""', len(m[1]), holes), m.end())
            texts.append((m.start(), at, holes))
            whole.append(text[m.start():at])
            bare.append('"' + blank(text[m.start() + 1:at - 1]) + '"' if at - m.start() > 1 else '"')
        last = at
    return "".join([*whole, text[last:]]), "".join([*bare, text[last:]]), texts


HEAD = re.compile(r"\bfunc\s+(\w+)\s*(?:<[^<>()]{1,100}>\s*)?\(")
AFTER_HEAD = re.compile(r"\s*(?:(?:async|throws|rethrows)\s*){0,2}(?:->\s*([\w.<>?\[\]:, ]{1,120}?))?\s*(?:where\s+[\w.:, =]{1,120}?)?\s{0,50}\{")
ROUTE = re.compile(r"\b(?:app|routes?|router|grouped|group|\w*[rR]outes|protected|api|auth\w*|\w*[gG]roup)\s*\.\s*(?:get|post|put|delete|patch|on)\s*(?:\([^(){}]{0,300}\)\s*)?\{")
ASSIGN = re.compile(r"(?<![\w.])(?:(if|guard|while)\s+)?(?:(?:let|var)\s+)?(\w+)(?:\s*:\s*[\w.<>?\[\]!, ]{1,80}?)?\s*\+?=(?!=)[ \t]*")
GOES_ON = re.compile(r"[+\-*/(\[,.?:&|=<]\s*$|\breturn\s*$")
CONTINUES = re.compile(r"\s*(?:\?*\.(?!\.)|\?\?|[+&|)])")
FROM_WEB = re.compile(r"\b(?:req|request)\s*\.\s*(?:query\b|parameters\b|content\b|headers\b|cookies\b|url\b|body\b)")
FROM_LINK = re.compile(r"\bURLContexts\s*\.\s*first|\bcontext\s*\.\s*url\b(?=.{0,1}\s*$)")
OPENED = re.compile(r"\.\s*onOpenURL\s*(?:\(\s*perform\s*:\s*)?\{\s*(?:\(?\s*(\w+)\s*\)?\s+in\b)?")
OPEN_LABEL = re.compile(r"^\s*(?:open|openURL|handleOpen|handleDeepLink|deepLink|deeplink)\s+(?:url|\w*[uU][rR][lL])\s*:|^\s*(?:openURLContexts|handleOpenURL)\s+\w+\s*:")
LAST_PART = re.compile(r"(?:\?|!)?\s*\.\s*lastPathComponent\b")
TO_NUMBER = re.compile(r"\b(?:Int|UInt|Int64|Double|Float|Bool|UUID|URLComponents)\s*(?:\(\s*(?:uuidString\s*:\s*)?)(?=[\w.?!'\[]{1,200})|\.\s*count\b|,\s*as\s*:\s*(?:Int|UUID|Double|Bool)\.self")
CALL = re.compile(r"(?<![\w\"])[A-Za-z_]\w*(?:<[\w, ?.]{0,60}>)?(?:\s*[?!]?\s*\.\s*\w+){0,8}\s*\(")
KEEPS = frozenset("String URL URI URLRequest Substring Data NSString get decode decodeIfPresent first last trimmingCharacters lowercased uppercased replacingOccurrences appending appendingPathComponent absoluteString addingPercentEncoding utf8 description joined dropFirst dropLast prefix suffix split components map compactMap flatMap filter value queryItems unwrap init concat format URLComponents "
                  "string raw unsafeRaw literal SQLQueryString removingPercentEncoding expandingTildeInPath standardized".split())
CLEAN = {"escapeHTML": "html", "htmlEscaped": "html", "addingUnicodeEntities": "html", "escapingHTML": "html", "addingPercentEncoding": "url", "lastPathComponent": "path"}
CHECKED = re.compile(r"\bswitch\s+(\w+)\b|\b\w*(?:allow|white|valid|permit|safe|known|trust)\w*\s*\.\s*contains\s*\(\s*(\w+)|\b(?:is(?:Valid|Safe|Allowed|Trusted|Internal)\w*|validate\w*)\s*\(\s*(?:\w+\s*:\s*)?(\w+)|\[[^\[\]\n]{1,300}\]\s*\.\s*contains\s*\(\s*(\w+)", re.I)
HOST_CHECK = re.compile(r"\bhost\s*(?:\(\s*\)\s*)?(?:==|!=|\?\?|\?\.|\.\s*hasSuffix)|\bscheme\s*[=!]=\s*\"https|\bcase\s+\"|\bhasPrefix\s*\(\s*\"https?://|\bcontains\s*\(\s*\w*[hH]ost\b")
INSIDE = re.compile(r"\bhasPrefix\s*\((?!\s*\")|\bcontains\s*\(\s*\"\.\.\"", re.I)
WEB = re.compile(r"^\s*import\s+(?:Vapor|Hummingbird|Fluent)\b|\bapp\s*\.\s*(?:get|post)\s*\([^)\n]{0,200}\)\s*\{\s*req\b|\breq\s*:\s*Request\b", re.M)

CALLS = [(key, re.compile(rf"(?:{pattern})\s*\("), kind) for key, pattern, kind in [
    ("sqli", r"\bsqlite3_(?:exec|prepare(?:_v[23])?)|\.\s*(?:executeQuery|executeUpdate|executeStatements|raw|simpleQuery|execute|fetchAll|fetchOne|prepare|run)|\bSQLRequest|\bSQLRaw", "sql"),
    ("redirect", r"\b(?:req|request)\s*\.\s*redirect|\bResponse\s*\.\s*redirect", "url"),
    ("ssrf", r"\bclient\s*\.\s*(?:get|post|put|delete|patch|send)|\bURLSession\s*\.\s*shared\s*\.\s*data(?:Task)?", "url"),
    ("traversal", r"\bstreamFile|\basyncStreamFile|\bcollectFile|\bURL\s*(?=\(\s*fileURLWithPath)|\bcontents\s*(?=\(\s*atPath)|\b(?:String|Data)\s*(?=\(\s*contentsOfFile)|\.\s*appendingPathComponent|\bremoveItem\s*(?=\(\s*atPath)", "path"),
    ("cmdi", r"\bshellOut|\bshell", "cmd"),
]]
OPEN_PAGE = re.compile(r"\b\w*[wW]eb\w*(?:\?|!)?\s*\.\s*(?:load|loadHTMLString|evaluateJavaScript)\s*\(")
LOG = re.compile(r"(?<![\w.])(?:print|debugPrint|NSLog|os_log|dump)\s*\(")
ARGUMENTS = re.compile(r"\.\s*arguments\s*=\s*\[")
SHAPES = [(key, severity, re.compile(pattern, re.S)) for key, severity, pattern in [
    ("keychain", "중간", r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b|\baccessibility\s*\(\s*\.always(?:ThisDeviceOnly)?\s*\)"),
    ("tls", "높음", r"\bDisabled(?:TrustEvaluator|Evaluator)\s*\(|\.\s*disableEvaluation\b|\bcertificateVerification\s*[:=]\s*\.none\b"),
    ("webfile", "중간", r"\bsetValue\s*\(\s*true\s*,\s*forKey\s*:\s*\"allow(?:UniversalAccess|FileAccess)FromFileURLs\""),
    ("cookie", "중간", r"\bisHTTPOnly\s*[:=]\s*false"),
    ("cors", "중간", r"\ballowedOrigin\s*:\s*\.originBased(?=.{0,400}\ballowCredentials\s*:\s*true)"),
    ("deserialize", "중간", r"\bNSKeyedUnarchiver\s*\.\s*(?:unarchiveObject|unarchiveTopLevelObjectWithData)\s*\(|\brequiresSecureCoding\s*=\s*false"),
]]
TRUST = re.compile(r"\bURLCredential\s*\(\s*trust\s*:")
TRUST_CHECK = re.compile(r"\bSecTrustEvaluate\w*|\bSecTrustCopy\w*|\bpin\w*|\bfingerprint|\bcertificate\w*\s*==|\bevaluate\w*\s*\(|\bisTrusted|\bcheck\w*\s*\(|\bcontains\s*\(", re.I)
OWN_HOST = re.compile(r"\bhost\s*==\s*\"(?:localhost|127\.0\.0\.1|10\.[\d.]+|192\.168\.[\d.]+|[^\"\n]{1,100}\.(?:local|test|localhost))\"", re.I)  # 개발용 서버. 진짜 서버의 이름은 누구나 내세울 수 있어 확인이 아니다
SECRET_LINE = re.compile(r"\b(?:let|var)\s+(\w{1,60})\s*(?::\s*String\??\s*)?=\s*\"([^\"\n\\]{6,300})\"")
DEFAULTS = re.compile(r"\b(?:\w*[dD]efaults|standard)\s*(?:\?|!)?\s*\.\s*(?:set|setValue)\s*\(")
STORED = re.compile(r"@AppStorage\s*\(\s*\"([^\"\n]{1,100})\"")
PLAIN_LINK = re.compile(r"\bURL\s*\(\s*string\s*:\s*\"http://(?!localhost|127\.|10\.|(?:www\.)?example\.|192\.168\.|\[::1|[\w.-]*\.(?:local|test|example)\b)[\w.-]+\.[a-z]{2,}")
FIND = re.compile(r"\b([A-Z]\w*)\s*\.\s*find\s*\(\s*(?:req|request)\s*\.\s*parameters\s*\.\s*(?:get|require)\s*\(")
DECODED = re.compile(r"\b(?:let|var)\s+(\w+)\s*(?::\s*\w+\s*)?=\s*(?:try\s+)?(?:await\s+)?(?:req|request)\s*\.\s*content\s*\.\s*decode\s*\(\s*(\w+)\s*\.\s*self")
GOOD = {
    "sqli": 'try await sql.raw("SELECT * FROM users WHERE name = \\(bind: name)").all()  // Vapor\ntry db.executeQuery("SELECT * FROM memo WHERE title = ?", values: [title])  // FMDB',
    "redirect": 'let pages = ["home": "/", "orders": "/orders"]\nreturn req.redirect(to: pages[next] ?? "/")',
    "ssrf": 'guard let url = allowed[name] else { throw Abort(.badRequest) }  // [이름: 주소]\nlet answer = try await req.client.get(URI(string: url))',
    "traversal": 'let name = URL(fileURLWithPath: given).lastPathComponent  // 폴더를 떼고 이름만 쓴다\nlet file = folder.appendingPathComponent(name)',
    "xss": 'return try await req.view.render("hello", ["name": name])  // Leaf의 #(name)은 이스케이프한다',
    "cmdi": 'process.executableURL = URL(fileURLWithPath: "/sbin/ping")\nprocess.arguments = ["-c", "1", host]  // 셸을 거치지 않는다',
    "webview": 'guard url.scheme == "https", url.host == "shop.example" else { return }\nwebView.load(URLRequest(url: url))',
    "applog": 'logger.info("로그인 성공")', "prefs": '// 키체인에 넣는다. 잠금을 푼 동안에만, 이 기기에서만 읽힌다\nquery[kSecValueData as String] = Data(token.utf8)\nquery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly\nSecItemAdd(query as CFDictionary, nil)',
    "keychain": 'query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly', "tls": '// 확인을 끄는 코드를 지우고 시스템에 맡긴다\ncompletionHandler(.performDefaultHandling, nil)',
    "webfile": 'webView.loadFileURL(page, allowingReadAccessTo: page.deletingLastPathComponent())', "cookie": 'HTTPCookies.Value(string: id, isSecure: true, isHTTPOnly: true, sameSite: .lax)',
    "cors": 'CORSMiddleware.Configuration(allowedOrigin: .custom("https://my.site"), allowedMethods: [.GET, .POST], allowedHeaders: [.contentType], allowCredentials: true)',
    "deserialize": 'let order = try JSONDecoder().decode(Order.self, from: data)\n// 또는 NSKeyedUnarchiver.unarchivedObject(ofClass: Order.self, from: data)', "cleartext": 'URL(string: "https://shop.example/api")',
    "secret": 'let key = Environment.get("API_KEY")  // Vapor 서버\n// 앱에 넣은 열쇠는 누구나 꺼낼 수 있으니, 열쇠는 서버에 두고 서버가 대신 부른다', "storage": 'let hashed = try Bcrypt.hash(password)  // Vapor',
    "appdebug": '#if DEBUG\nwebView.isInspectable = true\n#endif', "mass": 'struct ProfileForm: Content { let name: String; let email: String }\nlet form = try req.content.decode(ProfileForm.self)\nmember.name = form.name',
    "owner": 'let me = try req.auth.require(User.self)\nguard let order = try await Order.query(on: req.db).filter(\\.$id == id).filter(\\.$user.$id == me.requireID()).first() else { throw Abort(.notFound) }',
}


class Swift(Kotlin):
    scan = staticmethod(scan)
    kotlin = True

    def __init__(self, text, out):
        self.out = out
        self.whole, self.bare, self.texts = scan(text)
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.begins = [t[0] for t in self.texts]
        self.ends = pairs(self.bare)
        self.web = bool(WEB.search(self.whole))
        self.app = not self.web
        self.outside = FROM_WEB if self.web else FROM_LINK
        self.name = re.compile(r"(?<![\w.\"@])[a-z_]\w*(?!\w|\s*\(|\s*:)")
        rows, self.passed, seen = self.split_routes(list(self.functions())), {}, {}
        names = "|".join(sorted({re.escape(r[3]) for r in rows if r[3] and r[4]}))
        self.local = re.compile(rf"(?<![\w.])(?:self\s*\.\s*)?({names})\s*\(") if names else None
        for _ in range(3):
            again = False
            for i, row in enumerate(rows):
                taken = frozenset(self.passed.get((row[3], len(row[4])), ()))
                if seen.get(i) != taken:
                    seen[i], again = taken, True
                    self.look(row, taken)
            if not again:
                break
        self.shapes()

    def add(self, key, position, severity, unsure=False):
        self.out.add(key, self.line(position), severity, unsure, GOOD.get(key, ""))

    def functions(self):
        """(시작, 본문의 시작, 끝, 이름, [(표시, 종류, 이름)], "", 돌려주는 종류)"""
        last = 0
        for m in HEAD.finditer(self.bare):
            if m.start() < last or m.end() - 1 not in self.ends:
                continue
            close = self.ends[m.end() - 1] + 1
            head = AFTER_HEAD.match(self.bare, close)
            if not head or head.end() - 1 not in self.ends:
                continue
            last = self.ends[head.end() - 1]
            inputs = []
            for part in split_params(self.whole[m.end():close - 1]):
                if found := re.match(r"\s*(?:@\w+\s+)?(?:\w+\s+)?(\w+)\s*:\s*(.+)", part, re.S):
                    inputs.append((part, found[2].split("=")[0].strip().rstrip("?"), found[1]))
            yield m.start(), head.end(), last, m[1], inputs, "", head[1] or ""
        for m in OPENED.finditer(self.bare):
            brace = m.start() + m[0].index("{")
            if brace in self.ends:
                yield m.start(), m.end(), self.ends[brace], "", [("open url:", "URL", m[1] or "$0")], "", ""

    def split_routes(self, rows):
        routes = [m for m in ROUTE.finditer(self.bare) if m.end() - 1 in self.ends] if self.web else []
        spans = [(m.end(), self.ends[m.end() - 1]) for m in routes]
        return [r for r in rows if not any(r[1] <= a <= r[2] for a, _ in spans)] + [(m.start(), a, b, "", [], "", "") for m, (a, b) in zip(routes, spans)]

    def until_end(self, at):
        """식의 끝. `if let a = b, let c = d {`에서는 쉼표나 여는 중괄호까지다."""
        limit = min(len(self.bare), at + 4000)
        bound = re.search(r"\b(?:if|guard|while)\b[^{}]{0,1500}$", self.bare[max(0, at - 1500):at])
        deep = 0
        for m in re.compile(r"[(\[{\n;,)}\]]|\belse\b").finditer(self.bare, at, limit):
            if m.start() < at:
                continue
            if m[0] == "[" or deep and m[0] in "],":
                deep += {"[": 1, "]": -1}.get(m[0], 0)
                continue
            if m[0] == "{" and bound or m[0] in (";", ")", "}", "]", ",", "else"):
                return m.start()
            if m[0] in "({":
                at = self.ends.get(m.start(), m.start()) + 1
            elif m[0] == "\n" and self.bare[at:m.start()].strip() + self.bare[max(0, at - 1):at].strip() and not GOES_ON.search(self.bare[max(0, m.start() - 40):m.start()]) and not CONTINUES.match(self.bare[m.end():m.end() + 200]):
                return m.start()
        return limit

    def drop(self, text, kind):
        at = 0
        for _ in range(100):
            m = CALL.search(text, at)
            if not m:
                break
            name = re.search(r"(\w+)\s*(?:<[^<>]*>)?\s*\($", m[0])[1]
            clean = CLEAN.get(name) == kind
            depth, end = 1, m.end()
            for c in re.compile(r"[()]").finditer(text, m.end()):
                depth += 1 if c[0] == "(" else -1
                if not depth:
                    end = c.end()
                    break
            empty = not text[m.end():end - 1].strip()
            if kind == "path" and (only := LAST_PART.match(text, end)):
                text, at = text[:m.start()] + "0" + text[only.end():], m.start()
                continue
            if not clean and (name in KEEPS or empty and name[0].islower()) or self.outside.search(m[0]):
                at = m.end()
                continue
            at = chain_start(text, m.start()) if clean else m.start()
            text = text[:at] + ("0" if clean else "call__") + text[end:]
        return text

    def level(self, begin, end, kind="") -> int:
        if kind == "path" and self.inside or kind in ("url", "page") and self.hosted:
            return 0
        live = self.live(begin, end)
        if kind == "sql":  # 값을 따로 넘기는 끼워 넣기
            live = re.sub(r"\+\(\s*(?:bind|binds|literal|ident)\s*:[^()]*(?:\([^()]*\)[^()]*){0,3}\)", "+(0)", live)
        if TO_NUMBER.search(live):
            live = re.sub(r"\b(?:Int|UInt|Int64|Double|Float|Bool|UUID)\s*\((?:[^()]|\([^()]*\)){0,300}\)|[\w.?!]+\s*\.\s*count\b", "0", live)
            live = re.sub(r"[\w.?!]+\s*\([^()]*,\s*as\s*:\s*(?:Int|UUID|Double|Bool)\.self\s*\)", "0", live)
        live = self.drop(live, kind)
        if kind == "path":
            live = re.sub(r"[\w.?!]+\.\s*lastPathComponent\b", "0", live)
        live = re.sub(r"\w+\s*(?:==|!=)\s*(?:''|\w+)", " ", live)
        live = re.sub(r"(?<![\w.])\w+\s*\[(?:[^\[\]]|\[[^\[\]]{0,100}\]){0,200}\]", "0", live)  # 표[입력값]은 표에 적힌 값이다
        if self.outside.search(live):
            return 2
        names = [n for n in self.name.findall(live) if n not in self.numbers]
        if any(n in self.hot and kind not in self.hot[n] for n in names) or "$0" in self.hot and "$0" in live:
            return 2
        moving = [n for n in names if n not in self.hot and n not in WORDS_OF_SWIFT and not OURS_NAME.search(n)]
        return 1 if moving and re.search(r"''\s*\)*\s*\+|\+\s*\(*\s*''", live) else 0

    def look(self, row, taken):
        begin, body, end, name, inputs, _marks, _kind = row
        self.begin, self.end = body, end
        part = self.whole[body:end]
        self.hot, self.numbers, self.objects, self.lets = {}, set(), {}, []
        for place, (label, type_, given) in enumerate(inputs):
            if re.fullmatch(r"U?Int\d*|Double|Float|Bool|UUID|CGFloat|Date", type_):
                self.numbers.add(given)
            elif place in taken or self.app and OPEN_LABEL.search(label):
                self.hot[given] = frozenset()
        self.checked = {n for m in CHECKED.finditer(part) for n in m.groups() if n}
        self.inside, self.hosted = bool(INSIDE.search(part)), bool(HOST_CHECK.search(part))
        for n in self.checked:
            self.hot.pop(n, None)
        self.numbers |= self.checked
        self.sql, self.cold = set(), set()
        self.follow()
        self.sinks()
        for m in self.local.finditer(self.bare, body, end) if self.local else ():
            args = self.args(m.end() - 1)
            for i, (a, b) in enumerate(args):
                if self.level(self.value(a, b), b, "url" if self.hosted else "") == 2:
                    self.passed.setdefault((m[1], len(args)), set()).add(i)

    def value(self, a, b):
        """`url: page`에서 이름표를 뺀 값의 시작."""
        m = re.compile(r"\s*\w+\s*:(?!:)\s*").match(self.bare, a, b)
        return m.end() if m else a

    def follow(self):
        rows = [(m[2], m.end(), self.until_end(m.end())) for m in ASSIGN.finditer(self.bare, self.begin, self.end)]
        for _ in range(3):
            before = len(self.hot)
            for name, a, b in rows:
                if name not in self.hot and name not in self.checked and b - a <= 1500 and self.level(a, b) == 2:
                    self.hot[name] = frozenset(k for k in ("html", "url", "path", "sql") if self.level(a, b, k) < 2 or k == "path" and re.search(r"fileURLWithPath|appendingPathComponent", self.bare[a:b]))
            if before == len(self.hot):
                break
        for name, a, b in rows:
            if SQL.search(self.whole[a:min(b, a + 3000)]):
                self.sql.add(name)
                if self.level(a, b, "sql") == 1 and QUOTED.search(self.whole, a, b):
                    self.cold.add(name)

    def sinks(self):
        for key, pattern, kind in CALLS:
            if self.app and key in ("redirect", "ssrf", "cmdi"):
                continue
            for m in pattern.finditer(self.bare, self.begin, self.end):
                args = self.args(m.end() - 1)
                if not args:
                    continue
                a, b = args[1] if m[0].startswith("sqlite3") and len(args) > 1 else next((x for x in args if key == "sqli" and re.match(r"\s*sql\s*:", self.bare[x[0]:x[1]])), args[0])
                a = self.value(a, b)
                value = self.whole[a:b].strip()
                if key == "sqli" and (not (SQL.search(value[:3000]) or value.split(",")[0] in self.sql) or re.search(r"\bliteral\s*:", self.bare[m.end():b])) or key in ("redirect", "ssrf") and FIXED_START.match(re.sub(r"^URI\s*\(\s*(?:string\s*:\s*)?", "", value)):
                    continue
                if key == "traversal" and LAST_PART.match(self.bare, self.ends[m.end() - 1] + 1):
                    continue  # 폴더를 떼고 이름만 쓴다
                level = self.level(a, b, kind)
                if key == "sqli" and level < 2:
                    level = int(value in self.cold or level == 1 and bool(QUOTED.search(value)))
                self.found(key, m.start(), level, key == "sqli")
        if self.app:
            for m in OPEN_PAGE.finditer(self.bare, self.begin, self.end):
                args = self.args(m.end() - 1)
                if args and self.level(*args[0], "page") == 2:
                    self.add("webview", m.start(), "중간", True)
            return
        for m in ARGUMENTS.finditer(self.bare, self.begin, self.end):
            first = re.compile(r"\s*\"-l?c\"\s*,").match(self.whole, m.end())  # 셸이 명령으로 읽는 것은 바로 다음 값이다
            if first and self.level(first.end(), re.compile(r"[^,\]]*").match(self.bare, first.end()).end(), "cmd") == 2:
                self.add("cmdi", m.start(), "높음")
        for m in re.compile(r"\bResponse\s*\(").finditer(self.bare, self.begin, self.end):
            args = self.args(m.end() - 1)
            if args and re.search(r"text/html|\.html\b|\"text\",\s*subType:\s*\"html\"", self.whole[self.begin:self.end]) and any(self.level(a, b, "html") == 2 for a, b in args if "body" in self.bare[a:b]):
                self.add("xss", m.start(), "높음")
        for m in FIND.finditer(self.bare, self.begin, self.end):
            others = re.sub(r"\"[^\"\n]*\"|\b[A-Z]\w*\b", " ", self.whole[self.begin:m.start()] + " " + self.whole[self.ends.get(m.end() - 1, m.end()):self.end])
            if MODEL.fullmatch(m[1]) and not says_who(others, {m[1].lower()}):
                self.add("owner", m.start(), "중간")
        for m in DECODED.finditer(self.bare, self.begin, self.end):
            saved = re.compile(rf"\b{re.escape(m[1])}\s*\.\s*(?:save|create|update)\s*\(").search(self.bare, m.end(), self.end)
            if saved and not DTO.search(m[2]):
                self.add("mass", saved.start(), "중간")

    def shapes(self):
        tests = bool(re.search(r"^[ \t]*(?:@testable[ \t]+)?import[ \t]+(?:XCTest|Testing)\b", self.bare, re.M))
        for key, severity, pattern in SHAPES:
            for m in pattern.finditer(self.whole) if key != "deserialize" or not tests else ():
                self.add(key, m.start(), severity)
        for m in TRUST.finditer(self.bare):
            begin = max(self.bare.rfind("func ", 0, m.start()), m.start() - 2500, 0)
            if not TRUST_CHECK.search(self.bare, begin, m.start()) and not OWN_HOST.search(self.whole, begin, m.start()):
                sure = "useCredential" in self.bare[max(0, m.start() - 300):m.start() + 300]
                self.add("tls", m.start(), "높음" if sure else "중간")
        for m in re.finditer(r"(?<!var )\bisInspectable\s*=\s*true\b", self.bare):
            if not re.search(r"(?i)debug|internal", self.bare[max(0, m.start() - 300):m.start()]):
                self.add("appdebug", m.start(), "낮음")
        for m in LOG.finditer(self.bare):
            end = self.ends.get(m.end() - 1)
            if end and end - m.end() <= 1500 and PRIVATE.search(self.live(m.end(), end)):
                self.add("applog", m.start(), "낮음")
        for m in DEFAULTS.finditer(self.bare):
            args = self.args(m.end() - 1)
            if len(args) == 2:
                name = re.sub(r"^\s*(?:forKey|key)\s*:\s*", "", self.whole[slice(*args[1])]).strip().strip('"')
                name = re.sub(r"\.rawValue$", "", name).rsplit(".", 1)[-1] if '"' not in name else name
                if PREFS_NAME.search(name) and not HIDDEN.search(name + self.whole[slice(*args[0])]) and not re.search(r"\b(?:nil|true|false|Bool|Date)\b", self.whole[slice(*args[0])]):
                    self.add("prefs", m.start(), "낮음")
        for m in STORED.finditer(self.whole):
            if PREFS_NAME.search(m[1]):
                self.add("prefs", m.start(), "낮음")
        for m in re.finditer(r"\b(?:Insecure\.(?:MD5|SHA1)|SHA(?:256|512))\s*\.\s*hash\s*\(|\bCC_(?:MD5|SHA1|SHA256)\s*\(", self.whole):
            line = self.whole[m.start():m.start() + 300].split("\n", 1)[0]
            if (FAST_HASH.search(line) or "MD5" in line) and PASSWORD_WORD.search(line):
                self.add("storage", m.start(), "중간")
        for m in PLAIN_LINK.finditer(self.whole) if not tests else ():
            self.add("cleartext", m.start(), "낮음")
        for m in SECRET_LINE.finditer(self.whole):
            if is_secret(m[1], m[2]) and not NAME_OF.match(m[1]) and not WORDS.fullmatch(m[2]):
                self.add("secret", m.start(), "높음")


QUOTED = re.compile(r"[\'%]\"?(?:\\\((?!\s*(?:bind|literal|ident)\s*:)|\s*\+)")
WORDS_OF_SWIFT = frozenset("self nil true false return try await in let var if else guard as is some any unsafeRaw raw string to call__".split())


def looks_like_swift(text) -> bool:
    if re.search(r"^[ \t]*import[ \t]+(?:UIKit|SwiftUI|Foundation|Vapor|Fluent\w*|WebKit|Security|Combine|CryptoKit)[ \t]*$", text, re.M):
        return True
    return bool(re.search(r"^[ \t]*(?:(?:private|public|internal|override|static|final|open|@\w+)[ \t]+){0,4}func[ \t]+\w+[^\n{]{0,300}(?:->|\)[ \t]*(?:async|throws)?[ \t]*\{)", text, re.M) and re.search(r"\b(?:guard|if)[ \t]+let\b|\blet[ \t]+\w+(?:[ \t]*:[ \t]*\w+)?[ \t]*=|\\\(\w|\bself\.\w", text))


def check(text) -> Problems:
    out = Problems(text, "swift")
    Swift(text, out)
    return out
