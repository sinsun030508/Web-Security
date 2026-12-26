"""코틀린 코드(스프링, Ktor)와 안드로이드 앱 코드(코틀린, 자바) 검사.

함수 하나씩 떼어, 바깥에서 온 값이 위험한 함수에 닿는지 본다. 코틀린은 `"$name"`처럼 글자 안에서 바로 값을 끼우므로 그 부분도 이어 붙인 것으로 본다.
앱에서 바깥은 다른 앱이다. 다른 앱이 준 값은 그 화면이 다른 앱에 열려 있을 때만 위험하므로 `중간`으로 알리고 확인하라고 적는다.
"""

import re
from bisect import bisect_right

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_laravel import pairs
from lab.code_other import FAST_HASH, FIXED_START, NAME_OF, blank, open_xml
from lab.code_owner import find_unowned_spring
from lab.code_python import SQL
from lab.code_spring import CLEANERS, DTO, FROM_SERVER, GIVEN, KEEPS, MAPPING, NOT_TEXT, NUMBERS, OURS_NAME, SHAPES, SQL_RECEIVER, TEXTS, split_params
from lab.code_spring import GOOD as SPRING_GOOD

TOKEN = re.compile(r'"""|"|\'(?:\\.[^\'\n]{0,6}|[^\'\\\n])\'|//[^\n]*|/\*(?:(?!\*/).)*(?:\*/|\Z)', re.S)
INSIDE_TEXT = {False: re.compile(r'\\.|\$\{|\$[A-Za-z_]\w*|"|\n', re.S), True: re.compile(r'\$\{|\$[A-Za-z_]\w*|"""+')}
PLAIN_TEXT = {False: re.compile(r'\\.|"|\n', re.S), True: re.compile(r'\\.|"""', re.S)}
BRACES = re.compile(r'[{}]|"""|"')


def read_text(text, at, triple, holes, deep=0):
    """여는 따옴표 다음부터 닫는 따옴표까지. holes에는 끼워 넣은 식의 (시작, 끝)을 적는다. None이면 끼워 넣지 않는 언어(자바)."""
    pattern = (PLAIN_TEXT if holes is None else INSIDE_TEXT)[triple]
    while m := pattern.search(text, at):
        at = m.end()
        if m[0][0] == '"' or m[0] == "\n":
            return at if m[0] != "\n" else m.start()
        if m[0] == "${":
            end = read_hole(text, at, deep + 1)
            holes.append((at, end))
            at = end + 1
        elif m[0][0] == "$":
            holes.append((m.start() + 1, m.end()))
    return len(text)


def read_hole(text, at, deep):
    level = 1
    while m := BRACES.search(text, at):
        at = m.end()
        if m[0] == "{":
            level += 1
        elif m[0] == "}":
            level -= 1
            if not level:
                return m.start()
        elif deep < 6:
            at = read_text(text, at, m[0] == '"""', [], deep)
    return len(text)


def scan(text, kotlin=True):
    """(주석을 지운 글, 글자 안까지 지운 글, [(글자의 시작, 끝, 끼워 넣은 식들)]). 길이와 줄은 그대로다."""
    whole, bare, texts, at, last = [], [], [], 0, 0
    while m := TOKEN.search(text, at):
        whole.append(text[last:m.start()])
        bare.append(text[last:m.start()])
        at, holes = m.end(), [] if kotlin else None
        if m[0][0] == "/":
            whole.append(blank(m[0]))
            bare.append(blank(m[0]))
        else:
            if m[0][0] == '"':
                at = max(read_text(text, at, m[0] == '"""', holes), m.end())
            texts.append((m.start(), at, holes or []))
            whole.append(text[m.start():at])
            bare.append('"' + blank(text[m.start() + 1:at - 1]) + '"' if at - m.start() > 1 else '"')
        last = at
    return "".join([*whole, text[last:]]), "".join([*bare, text[last:]]), texts


HEAD = re.compile(r"\bfun\s+(?:<[^<>()]{1,100}>\s*)?(?:[\w<>?, *]{1,80}\.)?(`[^`\n]{1,200}`|\w+)\s*\(")
JAVA_HEAD = re.compile(r"(?<![\w.@])(?!(?:new|return|else|throw|case|if|for|while|switch|catch|synchronized|try)\b)[A-Za-z_][\w.]*(?:<[^(){};=]{0,200}>)?(?:\[\])?[ \t\n]+([a-z_]\w*)\s*\(")
ASSIGN = re.compile(r"(?<![\w.])(?:va[lr]\s+)?(\w+)(?:\s*:\s*[\w.<>?, ]{1,80}?)?\s*\+?=(?!=)[ \t]*")
UNPACK = re.compile(r"\bva[lr]\s*\(([\w, ]{1,200})\)\s*=\s*")
GOES_ON = re.compile(r"[+\-*/(\[{,.?:&|=<]\s*$|\b(?:else|return)\s*$")
CONTINUES = re.compile(r"\s*(?:\?\.|\?:|\.|[+&|)])")
CALL = re.compile(r"(?<![\w\"])[A-Za-z_]\w*(?:<[\w, ?.]{0,60}>)?(?:\s*(?:\?\.|!!\s*\.|\.|::)\s*\w+){0,8}\s*\(")
TO_NUMBER = re.compile(r"[\w.]+(?:\[[^\[\]]{0,100}\])?(?:\([^()]{0,100}\))?(?:\?|!!)?\s*\.\s*(?:to(?:Int|Long|Short|Byte|Double|Float|Boolean|UUID|BigDecimal|LocalDate)(?:OrNull|StrictOrNull)?\s*\(\s*\)|(?:length|size|indices|lastIndex|javaClass)\b)")
SOURCE = re.compile(r"\bcall\s*\.\s*(?:parameters\b|pathParameters\b|queryParameters\b|receive\w*\s*(?:<|\()|request\s*\.\s*(?:queryParameters|rawQueryParameters|headers|cookies|uri|header\s*\(|queryString))|\b(?:ctx|context)\s*\.\s*(?:queryParam|pathParam|formParam|header|body|cookie)\s*\("
                    r"|\b(?:req|request|servletRequest)\s*\.\s*(?:get(?:Parameter|Header|QueryString|Cookies)\s*\(|parameterMap\b|queryString\b|cookies\b|queryParams?\b|pathVariable\b)")
FROM_APP = re.compile(r"\b(?:getIntent\s*\(\s*\)|\w*[iI]ntent)\s*(?:\?|!!)?\s*\.\s*(?:get(?:String|CharSequence)Extra\s*\(|getData(?:String)?\s*\(|data(?:String)?\b(?!\s*=(?!=))|(?:extras|getExtras\s*\(\s*\))\s*(?:\?|!!)?\s*\.\s*get(?:String)?\s*\()")
GIVEN_INTENT = re.compile(r"\bget(?:Intent\s*\(\s*\)|\w*)\s*\.\s*getParcelableExtra\s*\(|\bintent\s*(?:\?|!!)?\s*\.\s*getParcelableExtra\s*<\s*Intent\s*>|\bgetParcelableExtra\s*\(\s*\"[^\"\n]{1,100}\"\s*,\s*Intent(?:::class\.java|\.class)")
CHECKED = re.compile(r"(?<![\w.])(?-i:[A-Z][A-Z_\d]+)\s*\.\s*(?:matches|matchEntire)\s*\(\s*(\w+)|\b(\w+)\s+!?in\s+\w|\b\w*(?:allow|white|valid|permit|safe|known|trust)\w*\s*\.\s*(?:contains|containsKey|matches|any)\s*\(\s*(\w+)|\bwhen\s*\(\s*(\w+)\s*\)|\b(\w+)\s*(?:\?|!!)?\s*\.\s*matches\s*\(|\.matches\s*\(\s*(\w+)\s*\)"
                     r"|\b(?:is(?:Valid|Safe|Allowed|Trusted|Internal|Our)\w*|check\w*|validate\w*|require(?:Valid|Safe)\w*)\s*\(\s*(\w+)|(?<![\w.])[A-Z][A-Z_\d]+\s*\.\s*(?:contains|containsKey)\s*\(\s*(\w+)|\bswitch\s*\(\s*(\w+)\s*\)", re.I)
HOST_CHECK = re.compile(r"\b(?:host|authority|getHost\s*\(\s*\)|getAuthority\s*\(\s*\))\s*(?:\)\s*)?(?:==|!=|\?\.|\.\s*(?:equals|endsWith)|!?in\b)|\bstartsWith\s*\(\s*\"https?://|\.equals\s*\([^()]{0,80}\.getHost\(")
INSIDE = re.compile(r"\bstartsWith\s*\((?!\s*\")|\bcontains\s*\(\s*\"\.\.\"|\"\.\.\"\s*!?in\b|\bcanonical(?:Path|File)\b|\bgetCanonical|\bisInside\w*\(|\bcombineSafe\s*\(", re.I)
WEB = re.compile(r"\bio\.ktor\.server\b|\bcall\s*\.\s*(?:respond|receive|parameters|request)|@(?:Rest)?Controller\b|@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|\bHttpServletRequest\b|\bio\.javalin\b")
ANDROID = re.compile(r"^[ \t]*import\s+(?:static\s+)?androidx?\.|\b(?:webView|WebView|Activity|Intent|BroadcastReceiver|ContentProvider|SharedPreferences|SQLiteDatabase|HostnameVerifier|X509TrustManager)\b", re.M)

RECEIVER = SQL_RECEIVER[:-1] + r"|\w*[dD]atabase|\w*Db|dbHelper|mDb|\w+[wW]ritableDatabase|\w+[rR]eadableDatabase|\w*Jdbi|handle)"
GOT = r"(?:\(\s*\))?(?:\?|!!)?\s*\.\s*"
CALLS = [(key, re.compile(rf"(?:{pattern})\s*\("), kind) for key, pattern, kind in [
    ("sqli", rf"\b{RECEIVER}{GOT}(?:query\w*|update|batchUpdate|execute\w*|sql|createUpdate|createQuery|prepareStatement|prepareCall)|\.\s*(?:createQuery|createNativeQuery|nativeQuery|rawQuery\w*|execSQL|compileStatement)|(?<![\w.])(?:exec|SimpleSQLiteQuery|SupportSQLiteQuery|RoomRawQuery)", "sql"),
    ("redirect", r"\bcall\s*\.\s*respondRedirect|\bRedirectView|\.sendRedirect|\bctx\s*\.\s*redirect", "url"),
    ("ssrf", rf"\b\w*(?:[rR]estTemplate|[rR]estClient|[hH]ttpClient|(?<![\w])client){GOT}(?:getFor\w+|postFor\w+|patchForObject|exchange|get|post|put|delete|patch|head|request|prepareGet|preparePost)|\bWebClient\.create|\bRestClient\.create"
             r"|\.\s*(?:get|post|put|delete|patch|head)\(\)\s*\.\s*uri|\bJsoup\.connect|(?<![\w.])(?:java\.net\.)?(?:URL|UrlResource)(?=\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*\.\s*(?:read|open)|\s*\([^()]*\)\s*$)|\bHttpRequest\.newBuilder", "url"),
    ("traversal", r"(?<![\w.])(?:java\.io\.)?(?:File|FileInputStream|FileReader|FileOutputStream|RandomAccessFile|FileSystemResource|ClassPathResource|PathResource|Path)|\bPaths?\.(?:get|of)|\b\w*(?:[pP]ath|[dD]ir|[rR]oot|[fF]older|[bB]ase)\w*\s*\.\s*resolve", "path"),
    ("code", r"\.\s*parseExpression|\b\w*(?:[eE]ngine|[sS]cript\w*)(?:\?|!!)?\s*\.\s*eval", "code"),
    ("cmdi", r"\bRuntime\.getRuntime\(\s*\)\s*\.\s*exec|(?<![\w.])ProcessBuilder", "cmd"),
]]
OPEN_PAGE = re.compile(r"\.\s*(?:loadUrl|loadData|loadDataWithBaseURL|postUrl)\s*\(|(?<![\w.])loadUrl\s*\(")
START = re.compile(r"\b(?:startActivity(?:ForResult)?|startService|sendBroadcast|startForegroundService)\s*\(")
HTML = re.compile(r"<\w")
MADE_PATH = re.compile(r"(?<![\w.])File\s*\(|\bPaths?\.(?:get|of)\s*\(|\.\s*resolve\s*\(")
LOG = re.compile(r"\b(?:Log|Timber|logger|log|LOG)\s*\.\s*(?:v|d|i|w|e|wtf|debug|info|warn|error|trace)\s*[({]|\bSystem\.out\.println\s*\(|(?<![\w.])println\s*\(")
PRIVATE = re.compile(r"(?:^|(?<=[^A-Za-z]))(?:[a-z]\w{0,40}\s*(?:\?|!!)?\s*\.\s*)?(\w{0,40}?(?:[pP]assword|[pP]asswd|[aA]ccess_?[tT]oken|[rR]efresh_?[tT]oken|[aA]uth_?[tT]oken|[sS]ession_?[tT]oken|[cC]lient_?[sS]ecret|[pP]rivate_?[kK]ey|[cC]ard_?[nN]umber|[cC]vv|[cC]vc))\b(?!\s*(?:\?|!!)?\s*(?:[=!]=|\.\s*(?:length|size|is\w+|count|hash\w*|take|redact\w*|mask\w*)|\())")
PREFS_NAME = re.compile(r"(?i)(?:^|_|\b)(?:\w*(?:password|passwd|access_?token|refresh_?token|auth_?token|session_?(?:id|token)|client_?secret|private_?key|card_?number|pin_?code)|token|jwt|pin)$")
HIDDEN = re.compile(r"(?i)encrypt|cipher|crypto|sealed|hash")
WORLD = re.compile(r"\bMODE_WORLD_(?:READABLE|WRITE?ABLE)\b")
APP_SHAPES = [(key, severity, re.compile(pattern, re.S)) for key, severity, pattern in [
    ("webfile", "중간", r"\b(?:setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs)\s*\(\s*true|\ballow(?:UniversalAccess|FileAccess)FromFileURLs\s*=\s*true"),
    ("tls", "높음", r"\bfun\s+checkServerTrusted\s*\([^()]{0,300}\)\s*(?::\s*Unit\s*)?(?:=\s*Unit\b|\{\s*\})|\bvoid\s+checkServerTrusted\s*\([^()]{0,300}\)\s*(?:throws\s+[\w., ]{1,100})?\{\s*\}"),
    ("tls", "높음", r"\b(?:hostnameVerifier|HostnameVerifier|setHostnameVerifier|setDefaultHostnameVerifier|[hH]ostnameVerifier\s*=)\s*\(?\s*(?:HostnameVerifier\s*)?\{\s*(?:\w+\s*,\s*\w+\s*->)?\s*true\s*\}|\bboolean\s+verify\s*\(\s*(?:final\s+)?String\s+\w+\s*,\s*(?:final\s+)?SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;\s*\}"
                    r"|\bfun\s+verify\s*\([^()]{0,100}SSLSession\??\s*\)\s*(?::\s*Boolean\s*)?(?:=\s*true\b|\{\s*return\s+true\s*\})|\bALLOW_ALL_HOSTNAME_VERIFIER\b|\b(?:setH|setDefaultH|h)ostnameVerifier\s*\(\s*\([\w, ]{1,60}\)\s*->\s*true\s*\)"),
]]
KOTLIN_SHAPES = [(key, severity, re.compile(pattern, re.S)) for key, severity, pattern in [
    ("cookie", "중간", r"\b(?:isHttpOnly|httpOnly)\s*=\s*false"),
    ("cors", "중간", r"\banyHost\s*\(\s*\)(?=.{0,600}\ballowCredentials\s*=\s*true)|\ballowCredentials\s*=\s*true(?=.{0,600}\banyHost\s*\(\s*\))|\ballowedOriginPatterns\s*=\s*listOf\s*\(\s*\"\*\"(?=.{0,600}\ballowCredentials\s*=\s*true)|\ballowCredentials\s*=\s*true(?=.{0,600}\ballowedOriginPatterns\s*=\s*listOf\s*\(\s*\"\*\")"),
    ("csrf", "낮음", r"\bcsrf\s*\{\s*(?:it\s*\.\s*)?disable\s*\(\s*\)|\.csrf\s*\(\s*\)\s*\.disable\s*\("),
    ("token", "중간", r"(?i:token|secret|session|otp|nonce|password)\w{0,20}\s*=[^;\n]{0,80}(?:\bRandom\s*(?:\(|\.\s*next)|\.random\s*\(\s*\)|Math\.random\s*\()"),
    ("deserialize", "중간", r"\bObjectInputStream\s*\((?!\s*\))"),
    ("errors", "중간", r"\bcall\s*\.\s*respond(?:Text)?\s*\([^\n]{0,120}\b(?:stackTraceToString\s*\(|stackTrace\b)"),
]]
ERROR_PAGE = re.compile(r"\bonReceivedSslError\s*\(")
BRIDGE = re.compile(r"\.\s*addJavascriptInterface\s*\(|(?<![\w.])addJavascriptInterface\s*\(")
DEBUGGING = re.compile(r"\bsetWebContentsDebuggingEnabled\s*\(\s*true\s*\)")
SECRET_LINE = re.compile(r"\b(\w{1,60})\s*(?::\s*String\??\s*)?=\s*\"([^\"\n$]{6,300})\"")
QUOTED = re.compile(r"['%](?:\$\{?\w|\"\s*\+)")  # 앱의 SQL은 값을 따옴표로 감싼 곳만 알린다. 나머지는 대개 앱이 정한 조건이나 번호다
WORDS = re.compile(r"[a-z]+(?:[A-Z][a-z]+|[._ -][a-z]+)*:?|[A-Z]+(?:_[A-Z]+)*")
LET = re.compile(r"(?:\?\.|\.)\s*(?:let|also|takeIf|map)\s*\{\s*(?:(\w+)\s*->)?")
GOOD = SPRING_GOOD | {
    "sqli": 'jdbc.query("SELECT * FROM users WHERE name = ?", mapper, name)\ndb.rawQuery("SELECT * FROM memo WHERE title = ?", arrayOf(title))  // 안드로이드',
    "redirect": 'val pages = mapOf("home" to "/", "orders" to "/orders")\ncall.respondRedirect(pages[next] ?: "/")',
    "ssrf": 'val url = ALLOWED[name] ?: return call.respond(HttpStatusCode.BadRequest)  // mapOf(이름 to 주소)',
    "traversal": 'val file = File(root, name).canonicalFile\nif (!file.toPath().startsWith(root.canonicalFile.toPath())) return call.respond(HttpStatusCode.NotFound)',
    "xss": 'call.respondHtml { body { p { +"$name님" } } }  // kotlinx.html의 +는 이스케이프한다',
    "cmdi": 'require(host.matches(Regex("[a-z0-9][a-z0-9.-]*")))\nProcessBuilder("ping", "-c", "1", host).start()',
    "code": 'val price = count * PRICES.getValue(item)  // 식은 코드에 적고 값만 받는다',
    "mass": 'data class ProfileForm(val name: String, val email: String)\nmember.name = form.name\nmember.email = form.email',
    "owner": 'orders.findByIdAndUserId(id, me.id) ?: throw ResponseStatusException(HttpStatus.NOT_FOUND)',
    "cookie": "cookie<Session>(\"session\") { cookie.httpOnly = true; cookie.secure = true; cookie.extensions[\"SameSite\"] = \"Lax\" }",
    "cors": 'allowHost("my.site", schemes = listOf("https"))\nallowCredentials = true',
    "csrf": '// 쿠키로 로그인하면 이 줄을 지운다. 머리글의 토큰으로만 로그인하는 API라면 꺼도 된다.',
    "clocktoken": 'val token = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHexString()',
    "token": 'val token = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHexString()', "secret": 'val password = System.getenv("DB_PASSWORD")',
    "deserialize": 'val order = Json.decodeFromString<Order>(text)', "storage": 'val hashed = BCryptPasswordEncoder().encode(password)',
    "errors": 'log.error("주문 실패", e)\ncall.respond(HttpStatusCode.InternalServerError, "처리하지 못했습니다.")', "tls": "// 확인을 끄는 코드를 지운다. 개발 서버의 인증서는 network_security_config.xml의 debug-overrides에 적는다",
}
APP_GOOD = {
    "webview": ('val uri = intent.data\nif (uri?.scheme == "https" && uri.host == "shop.example") webView.loadUrl(uri.toString())', 'Uri uri = getIntent().getData();\nif (uri != null && "https".equals(uri.getScheme()) && "shop.example".equals(uri.getHost())) webView.loadUrl(uri.toString());'),
    "relay": ('startActivity(Intent(this, OrderActivity::class.java))  // 갈 화면을 앱이 정한다', 'startActivity(new Intent(this, OrderActivity.class));  // 갈 화면을 앱이 정한다'),
    "applog": ('Log.d(TAG, "로그인 성공")', 'Log.d(TAG, "로그인 성공");'),
    "prefs": ('// 안드로이드 키 저장소의 키로 암호화한 뒤에 넣는다\nprefs.edit { putString("token", encryptWithKeystore(token)) }', '// 안드로이드 키 저장소의 키로 암호화한 뒤에 넣는다\nprefs.edit().putString("token", encryptWithKeystore(token)).apply();'),
    "worldread": ('getSharedPreferences("user", Context.MODE_PRIVATE)', 'getSharedPreferences("user", Context.MODE_PRIVATE);'),
    "webfile": ('settings.allowUniversalAccessFromFileURLs = false\nsettings.allowFileAccessFromFileURLs = false', 'settings.setAllowUniversalAccessFromFileURLs(false);\nsettings.setAllowFileAccessFromFileURLs(false);'),
    "webbridge": ('@JavascriptInterface\nfun showToast(text: String) = toast(text)  // 해로운 일을 할 수 없는 함수만 연다', '@JavascriptInterface\npublic void showToast(String text) { toast(text); }  // 해로운 일을 할 수 없는 함수만 연다'),
    "appdebug": ('if (BuildConfig.DEBUG) WebView.setWebContentsDebuggingEnabled(true)', 'if (BuildConfig.DEBUG) WebView.setWebContentsDebuggingEnabled(true);'),
    "tls": ('override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) = handler.cancel()', '@Override\npublic void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) { handler.cancel(); }'),
    "sqli": ('db.rawQuery("SELECT * FROM memo WHERE title = ?", arrayOf(title))', 'db.rawQuery("SELECT * FROM memo WHERE title = ?", new String[]{title});'),
    "traversal": ('val file = File(filesDir, File(name).name)  // 폴더를 떼고 이름만 쓴다', 'File file = new File(getFilesDir(), new File(name).getName());  // 폴더를 떼고 이름만 쓴다'),
}


ROUTE = re.compile(r"\b(?:get|post|put|delete|patch|head|webSocket|handle)\s*(?:<[\w.]{1,80}>\s*)?(?:\([^(){}]{0,200}\)\s*)?\{")
CLEAN = CLEANERS | {"escapeHTML": "html", "encodeURLParameter": "url", "encodeURLPathPart": "url", "encodeURLPath": "url"}
ONLY_NAME = re.compile(r"\s*(?:\?|!!)?\s*\.\s*(?:name\b|getName\s*\(\s*\))")


def chain_start(text, at):
    """`a.b(c)?.d()`에서 d 앞에 이어진 부분의 시작."""
    while at > 0:
        c = text[at - 1]
        if c.isalnum() or c in "_.?!'":
            at -= 1
        elif c in ")]":
            depth, at = 1, at - 1
            while at > 0 and depth:
                at -= 1
                depth += (text[at] in ")]") - (text[at] in "([")
        else:
            break
    return at


class Kotlin:
    scan = staticmethod(scan)

    def __init__(self, text, out, kotlin=True):
        self.out, self.kotlin = out, kotlin
        self.whole, self.bare, self.texts = scan(text, kotlin)
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.begins = [t[0] for t in self.texts]
        self.ends = pairs(self.bare)
        self.web = kotlin and bool(WEB.search(self.whole))
        self.app = not self.web and bool(ANDROID.search(self.whole))
        self.classes = [m.start() for m in re.finditer(r"\bclass\s+\w", self.bare)]
        self.name = re.compile(r"(?<![\w.\"@])[a-z_]\w*(?!\w|\s*\()")
        if self.web or self.app:
            rows, self.passed, seen = self.split_routes(list(self.functions())), {}, {}
            names = "|".join(sorted({re.escape(r[3]) for r in rows if r[4]}))
            self.local = re.compile(rf"(?<![\w.])(?:this\s*\.\s*)?({names})\s*\(") if names else None
            for _ in range(3):
                again = False
                for i, row in enumerate(rows):
                    taken = frozenset() if MAPPING.search(row[5]) else frozenset(self.passed.get((row[3], len(row[4])), ()))
                    if seen.get(i) != taken:
                        seen[i], again = taken, True
                        self.look(row, taken)
                if not again:
                    break
        if self.app:
            self.app_shapes()
        if kotlin:
            self.shapes()

    def line(self, position):
        return bisect_right(self.starts, position)

    def add(self, key, position, severity, unsure=False):
        good = (APP_GOOD[key][0 if self.kotlin else 1] if self.app and key in APP_GOOD else GOOD.get(key, "") if self.kotlin else "")
        self.out.add(key, self.line(position), severity, unsure, good)

    def args(self, position):
        """여는 괄호의 위치에서 (시작, 끝)의 목록."""
        end = self.ends.get(position)
        if end is None:
            return []
        rows, depth, begin = [], 0, position + 1
        for m in re.compile(r"[(){}\[\],]").finditer(self.bare, position + 1, min(end, position + 6000)):
            if m[0] in "({[":
                depth += 1
            elif m[0] in ")}]":
                depth -= 1
            elif not depth:
                rows.append((begin, m.start()))
                begin = m.end()
        rows.append((begin, end))
        return [r for r in rows if self.bare[r[0]:r[1]].strip()]

    def functions(self):
        """(시작, 본문의 시작, 끝, 이름, [(표시, 종류, 이름)], 위에 붙은 표시, 돌려주는 종류)"""
        last = 0
        for m in (HEAD if self.kotlin else JAVA_HEAD).finditer(self.bare):
            if m.start() < last or m.end() - 1 not in self.ends:
                continue
            close = self.ends[m.end() - 1] + 1
            head = re.compile(r"\s*(?::\s*([\w.<>?*, ]{1,120}?))?\s*(\{|=(?!=))" if self.kotlin else r"\s*(?:throws\s+[\w.,\s]{1,300}?)?()\s*(\{)").match(self.bare, close)
            if not head:
                continue
            if head[2] == "=":
                body, end = head.end(), self.until_end(head.end())
            elif head.end() - 1 in self.ends:
                body, end = head.end(), self.ends[head.end() - 1]
            else:
                continue
            marks = max(last, self.bare.rfind("}\n", 0, m.start()) + 1, self.bare.rfind("\n\n", 0, m.start()) + 1, m.start() - 1500)
            inputs, last = [], end
            for part in split_params(self.whole[m.end():close - 1]):
                part = part.split("=")[0] if self.kotlin and not re.match(r"\s*@", part) else part
                found = re.search(r"(\w+)\s*:\s*([\w.]+(?:\s*<.*>)?)\??\s*(?:=(?!=).*)?$", part, re.S) if self.kotlin else re.search(r"([A-Za-z_][\w.]*(?:\s*<.*>)?(?:\[\]|\.\.\.)?)\s+(\w+)\s*$", part, re.S)
                if found:
                    kind, name = (found[2], found[1]) if self.kotlin else (found[1], found[2])
                    inputs.append((part[:found.start()], re.sub(r"\s+", "", kind), name))
            yield m.start(), body, end, m[1], inputs, self.whole[marks:m.start()], head[1] or ""

    def split_routes(self, rows):
        """Ktor의 `get("/a") { }`는 하나하나를 함수로 본다. 이름이 같은 변수가 섞이지 않게 한다."""
        routes = [(self.ends[m.end() - 1], m) for m in ROUTE.finditer(self.bare) if m.end() - 1 in self.ends] if self.web else []
        if not routes:
            return rows
        starts = [m.start() for _, m in routes]
        kept = [r for r in rows if bisect_right(starts, r[1]) == bisect_right(starts, r[2])]
        return kept + [(m.start(), m.end(), end, "", [], "", "") for end, m in routes]

    def until_end(self, at):
        """식의 끝. 괄호 안은 건너뛰고, 줄이 이어지는지 본다."""
        limit = min(len(self.bare), at + 4000)
        for m in re.compile(r"[({\n;)}]").finditer(self.bare, at, limit):
            if m.start() < at:
                continue
            if m[0] in "({":
                at = self.ends.get(m.start(), m.start()) + 1
                if at > limit:
                    return limit
            elif m[0] in ");}":
                return m.start()
            elif self.kotlin and not GOES_ON.search(self.bare[max(0, m.start() - 40):m.start()]) and not CONTINUES.match(self.bare[m.end():m.end() + 200]) and self.bare[at:m.start()].strip() + self.bare[max(0, at - 1):at].strip():
                return m.start()
        return limit

    def live(self, begin, end):
        """글자를 지우고, 끼워 넣은 식은 이어 붙인 것으로 바꾼다."""
        out, at = [], begin
        for i in range(bisect_right(self.begins, begin - 1), len(self.texts)):
            start, stop, holes = self.texts[i]
            if start >= end:
                break
            out += [self.whole[at:start], "''", *(f"+({self.inner(a, b)})" for a, b in holes)]
            at = stop
        return "".join([*out, self.whole[at:end]])

    def inner(self, begin, end):
        piece = self.whole[begin:end]
        if '"' not in piece:
            return piece
        text, _, texts = self.scan(piece)
        out, at = [], 0
        for start, stop, holes in texts:
            out += [text[at:start], "''", *(f"+({text[a:b]})" for a, b in holes)]
            at = stop
        return "".join([*out, text[at:]])

    def drop(self, text, kind):
        """값을 그대로 돌려주지 않는 함수의 호출은 모르는 값 하나로 바꾼다."""
        at = 0
        for _ in range(100):
            m = CALL.search(text, at)
            if not m:
                break
            name = re.search(r"(\w+)\s*(?:<[^<>]*>)?\s*\($", m[0])[1]
            clean = CLEAN.get(name) == kind
            fixed = clean or name not in ("getString", "getStringExtra", "getData") and NOT_TEXT.match(name)
            depth, end = 1, m.end()
            for c in re.compile(r"[()]").finditer(text, m.end()):
                depth += 1 if c[0] == "(" else -1
                if not depth:
                    end = c.end()
                    break
            empty = not text[m.end():end - 1].strip()
            if name == "File" and kind == "path" and (only := ONLY_NAME.match(text, end)):  # 폴더를 떼고 이름만 쓴다
                text, at = text[:m.start()] + "0" + text[only.end():], m.start()
                continue
            if not fixed and (name in KEEPS or name in CLEAN or name in KEPT or empty and not m[0][0].isupper()) or self.outside.search(m[0]):
                at = m.end()
                continue
            at = chain_start(text, m.start()) if clean and empty else m.start()
            text = text[:at] + ("0" if fixed else "call__") + text[end:]
        return text

    def level(self, begin, end, kind="") -> int:
        """2: 바깥에서 온 값이 섞임, 1: 모르는 값을 이어 붙임, 0: 고정된 값."""
        if kind == "path" and self.inside or kind in ("url", "page") and self.hosted:
            return 0
        live = re.sub(r"\b(?:if|when)\s*\([^()]{0,300}\)", " ", self.live(begin, end))
        live = self.drop(TO_NUMBER.sub("0", live), kind)
        live = re.sub(r"\w+\s*(?:==|!=)\s*(?:''|\w+)", " ", live)
        live = re.sub(r"\b(?!call\b|intent\b|request\b|headers\b)\w+\s*\[[^\[\]]{0,100}\]", "0", live) if not self.outside.search(live) else live  # 표[입력값]은 표에 적힌 값이다
        if self.outside.search(live):
            return 2
        names = [n for n in self.name.findall(live) if n not in self.numbers]
        if any(n in self.hot and kind not in self.hot[n] or n == "it" and self.in_let(begin) for n in names):
            return 2
        moving = [n for n in names if n not in self.hot and n not in ("this", "null", "true", "false", "return", "new", "it", "else", "is", "in", "as", "if", "when") and not OURS_NAME.search(n)]
        return 1 if moving and re.search(r"''\s*\)*\s*\+|\+\s*\(*\s*''", live) else 0

    def in_let(self, position):
        return any(a <= position < b for a, b in self.lets)

    def look(self, row, taken):
        begin, body, end, name, inputs, marks, kind = row
        self.begin, self.end, self.marks, self.kind = body, end, marks, kind
        self.outside = SOURCE if self.web else FROM_APP
        part = self.whole[body:end]
        handler = self.web and bool(MAPPING.search(marks))
        self.hot, self.numbers, self.objects, self.lets = {}, set(), {}, []
        for place, (signs, type_, given) in enumerate(inputs):
            asked = re.search(r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|ModelAttribute|RequestPart)\b", signs)
            if NUMBERS.fullmatch(type_) or type_ in ("Int", "UInt", "ULong"):
                self.numbers.add(given)
            elif place in taken:
                self.hot[given] = frozenset()
            elif not handler or FROM_SERVER.search(signs) or not asked and GIVEN.fullmatch(type_) or "MultipartFile" in type_:
                continue
            elif TEXTS.fullmatch(type_):
                self.hot[given] = frozenset()
            elif not re.search(r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue)\b", signs):
                self.hot[given], self.objects[given] = frozenset(), type_
        self.checked = {n for m in CHECKED.finditer(part) for n in m.groups() if n}
        self.inside, self.hosted = bool(INSIDE.search(part)), bool(HOST_CHECK.search(part))
        for n in self.checked:
            self.hot.pop(n, None)
        self.numbers |= self.checked
        self.sql, self.cold = set(), set()
        self.follow()
        self.sinks()
        if handler:
            self.answers()
            i = bisect_right(self.classes, begin)
            at = self.classes[i - 1] if i else 0
            head = self.whole[max(self.bare.rfind("}", 0, at), self.bare.rfind("import ", 0, at)) + 1:self.bare.find("{", at) if at else 0]
            for place in find_unowned_spring(marks, head, inputs, self.whole[body:end]):
                self.add("owner", body + place, "중간")
            for m in SAVE.finditer(self.whole, body, end):
                kind = self.objects.get(m[1], "")
                if kind and not DTO.search(kind):
                    self.add("mass", m.start(), "중간")
        for m in self.local.finditer(self.bare, body, end) if self.local else ():
            args = self.args(m.end() - 1)
            for i, (a, b) in enumerate(args):
                if self.level(a, b) == 2:
                    self.passed.setdefault((m[1], len(args)), set()).add(i)

    def follow(self):
        rows = [([m[1]], m.end(), self.until_end(m.end())) for m in ASSIGN.finditer(self.bare, self.begin, self.end)]
        rows += [([n.strip() for n in m[1].split(",")], m.end(), self.until_end(m.end())) for m in UNPACK.finditer(self.bare, self.begin, self.end)]
        blocks = [(m[1], max(self.begin, self.bare.rfind("\n", 0, m.start()), m.start() - 300), m.start(), m.start() + m[0].index("{")) for m in LET.finditer(self.bare, self.begin, self.end)]
        self.numbers |= {names[0] for names, a, b in rows if CHECKED.search(self.whole, a, min(b, a + 1000))}
        for _ in range(3):
            before = len(self.hot), len(self.lets)
            for names, a, b in rows:
                if b - a > 1500 or self.level(a, b) != 2:
                    continue
                done = frozenset(k for k in ("html", "url", "path") if self.level(a, b, k) < 2 or k == "path" and MADE_PATH.search(self.bare, a, b) or k == "url" and "URLBuilder(" in self.bare[a:b])  # 파일을 만든 줄에서 한 번만 알린다
                for name in names:
                    if name not in self.checked:
                        self.hot.setdefault(name, done)
            for name, a, b, brace in blocks:
                if self.level(a, b) == 2 and brace in self.ends:
                    if name:
                        self.hot.setdefault(name, frozenset())
                    elif (brace, self.ends[brace]) not in self.lets:
                        self.lets.append((brace, self.ends[brace]))
            if before == (len(self.hot), len(self.lets)):
                break
        for names, a, b in rows:
            if SQL.search(self.whole[a:min(b, a + 3000)]):
                self.sql.add(names[0])
                if self.level(a, b, "sql") == 1 and (not self.app or QUOTED.search(self.whole, a, b)):
                    self.cold.add(names[0])

    def found(self, key, position, level, unsure=False):
        if level == 2:
            self.add(key, position, "중간" if self.app else "높음", self.app)
        elif level == 1 and unsure:
            self.add(key, position, "중간", True)

    def sinks(self):
        for key, pattern, kind in CALLS:
            if self.app and key in ("redirect", "ssrf", "code"):
                continue
            for m in pattern.finditer(self.bare, self.begin, self.end):
                args = self.args(m.end() - 1)
                if not args:
                    continue
                a, b = args[0] if key not in ("traversal", "cmdi") else (args[0][0], args[-1][1])
                value = self.whole[a:b].strip()
                if key == "sqli" and not (SQL.search(value[:3000]) or value in self.sql or self.sql.intersection(re.findall(r"\w+", value[:200]))) or key in ("redirect", "ssrf") and FIXED_START.match(value):
                    continue
                if key == "cmdi" and "ProcessBuilder" in m[0] and not re.search(r"\"(?:sh|bash|/(?:system/)?bin/(?:ba)?sh|cmd(?:\.exe)?)\"", value):
                    a, b = args[0]
                if key == "traversal" and ONLY_NAME.match(self.bare, self.ends[m.end() - 1] + 1):
                    continue  # 폴더를 떼고 이름만 쓴다
                level = self.level(a, b, kind)
                if key == "sqli" and level < 2:
                    level = int(value in self.cold or level == 1 and (not self.app or bool(QUOTED.search(value))))
                self.found(key, m.start(), level, key == "sqli")
        if self.app:
            for m in OPEN_PAGE.finditer(self.bare, self.begin, self.end):
                if any(self.level(a, b, "page") == 2 for a, b in self.args(m.end() - 1)[:2]):
                    self.add("webview", m.start(), "중간", True)
            taken = {m[1] for m in ASSIGN.finditer(self.bare, self.begin, self.end) if GIVEN_INTENT.search(self.whole, m.end(), min(self.end, m.end() + 200)) and re.search(r"\bIntent\b", self.whole[m.start() - 30 if m.start() > 30 else 0:m.end() + 200])}
            for m in START.finditer(self.bare, self.begin, self.end):
                args = self.args(m.end() - 1)
                if args and (self.whole[slice(*args[0])].strip().rstrip("!") in taken or GIVEN_INTENT.search(self.whole, *args[0])) and not re.search(r"\bresolveActivity\b|\bgetCallingPackage\b|\bcallingPackage\b|\bcomponent\b", self.whole[self.begin:self.end]):
                    self.add("relay", m.start(), "중간", True)
        if self.web:
            for i in range(bisect_right(self.begins, self.begin - 1), len(self.texts)):
                a, b, _ = self.texts[i]
                if a >= self.end:
                    break
                if re.match(r'"redirect:(?!/[^/$\\"]|https?://[^/$"]+/)', self.whole[a:a + 300]) and self.level(a, self.until_end(b), "url") == 2:
                    self.add("redirect", a, "높음")
            for m in re.compile(r"\bcall\s*\.\s*respondText\s*\(|\bunsafe\s*\{|(?<![\w.])raw\s*\(").finditer(self.bare, self.begin, self.end):
                close = self.ends.get(m.end() - 1)
                if close is None or "respondText" in m[0] and "Text.Html" not in self.whole[m.end():close]:
                    continue
                a, b = (self.args(m.end() - 1) or [(m.end(), close)])[0]
                if self.level(a, b, "html") == 2:
                    self.add("xss", m.start(), "높음")

    def answers(self):
        """스프링이 화면으로 바로 내보내는 글자."""
        if not re.search(r"@RestController\b", self.whole) and "@ResponseBody" not in self.marks or re.search(r"\bproduces\s*=[^)]*(?:json|JSON|text/plain|TEXT_PLAIN|xml|XML)", self.marks):
            return
        rows = [(m.end(), self.until_end(m.end())) for m in re.compile(r"\breturn\b").finditer(self.bare, self.begin, self.end)]
        if self.bare[self.begin - 1:self.begin] == "=":
            rows.append((self.begin, self.end))
        for a, b in rows:
            if HTML.search(self.whole[a:b]) and self.kind in ("", "String", "ResponseEntity<String>", "ResponseEntity<Any>", "Any") and self.level(a, b, "html") == 2:
                at = re.compile(r"\s*").match(self.whole, a).end()
                self.add("xss", at, "높음")

    def app_shapes(self):
        for key, severity, pattern in APP_SHAPES:
            for m in pattern.finditer(self.whole):
                self.add(key, m.start(), severity)
        for m in WORLD.finditer(self.bare):
            if not self.whole[self.bare.rfind("\n", 0, m.start()) + 1:m.start()].lstrip().startswith("import"):
                self.add("worldread", m.start(), "중간")
        for m in DEBUGGING.finditer(self.bare):
            if not re.search(r"(?i)debug|FLAG_DEBUGGABLE", self.bare[max(0, m.start() - 200):m.start()]):
                self.add("appdebug", m.start(), "낮음")
        for m in BRIDGE.finditer(self.bare):
            if m.end() - 1 in self.ends and len(self.args(m.end() - 1)) == 2:
                self.add("webbridge", m.start(), "낮음")
        for m in ERROR_PAGE.finditer(self.bare):
            close = self.ends.get(m.end() - 1)
            start = self.bare.find("{", close) if close else -1
            if start < 0 or start - close > 100 or start not in self.ends:
                continue
            body = self.bare[start:self.ends[start]]
            go = re.search(r"\.\s*proceed\s*\(", body)
            if go and not re.search(r"\bcancel\s*\(|\bif\b|\bwhen\b|Dialog", body):
                self.add("tls", start + go.start(), "높음")
        for m in LOG.finditer(self.bare):
            end = self.ends.get(m.end() - 1)
            if end is None or end - m.end() > 1500:
                continue
            if PRIVATE.search(self.live(m.end(), end)):
                self.add("applog", m.start(), "낮음")
        if not re.search(r"\bEncryptedSharedPreferences\b", self.bare):
            for m in re.compile(r"\bputString\s*\(").finditer(self.bare):
                args = self.args(m.end() - 1)
                if len(args) == 2 and re.search(r"(?i)pref|\bedit\b|editor", self.bare[max(0, m.start() - 300):m.start()]) and not re.search(r"(?i)bundle|\bput(?:Extra|Bundle)|argument", self.bare[max(0, m.start() - 100):m.start()]):
                    name, value = self.whole[slice(*args[0])].strip().strip('"'), self.whole[slice(*args[1])].strip()
                    if PREFS_NAME.search(name) and not HIDDEN.search(name + value) and not re.fullmatch(r'null|""', value):
                        self.add("prefs", m.start(), "낮음")

    def shapes(self):
        for key, severity, pattern in [*KOTLIN_SHAPES, *(SHAPES if self.web else ())]:
            for m in pattern.finditer(self.whole):
                self.add(key, m.start(), severity)
        for m in re.finditer(r"\bMessageDigest\.getInstance\s*\(|\bDigestUtils\.\w+\s*\(", self.whole):
            line = self.whole[m.start():m.start() + 300].split("\n", 1)[0]
            if FAST_HASH.search(line) and PASSWORD_WORD.search(line):
                self.add("storage", m.start(), "중간")
        if not self.app:
            for at in open_xml(self.whole):
                self.add("xxe", at, "중간")
        for m in SECRET_LINE.finditer(self.whole):
            if is_secret(m[1], m[2]) and not NAME_OF.match(m[1]) and not WORDS.fullmatch(m[2]):
                self.add("secret", m.start(), "높음")


KEPT = frozenset("getParameter getHeader getStringExtra getString getData getDataString getQueryParameter getOrFail receive receiveText receiveNullable queryParam pathParam formParam pathVariable header parse File Path orEmpty trimIndent trimMargin buildString listOf arrayOf mapOf ifEmpty ifBlank let run removePrefix removeSuffix lowercase uppercase plus first last single parameters".split())
SAVE = re.compile(r"\b\w*(?:[rR]epository|[rR]epo|[dD]ao|[mM]apper|entityManager|em|[a-z]+s)\s*\.\s*(?:save|saveAndFlush|persist|merge|insert)\s*\(\s*(\w+)\s*\)")


def looks_like_kotlin(text) -> bool:
    return bool(re.search(r"^[ \t]*(?:(?:private|override|suspend|public|internal|open|inline|protected)[ \t]+){0,4}fun[ \t]+(?:<[^<>\n]{1,60}>[ \t]*)?[\w.`<>?]+[ \t]*\(|^[ \t]*(?:data|sealed|enum)[ \t]+class[ \t]+\w|^[ \t]*val[ \t]+\w+(?:[ \t]*:[ \t]*[\w<>?, ]+)?[ \t]*=(?!=)", text, re.M))


def check(text) -> Problems:
    out = Problems(text, "kotlin")
    Kotlin(text, out)
    return out


def add_android(text, out):
    """안드로이드 앱의 자바 코드. 다른 검사가 찾은 것에 더한다."""
    if ANDROID.search(text):
        if "javax.servlet" not in text and "jakarta.servlet" not in text:  # 서버에만 있는 문제
            out.found = {at: found for at, found in out.found.items() if at[0] not in ("xss", "redirect", "ssrf")}
        Kotlin(text, out, kotlin=False)
