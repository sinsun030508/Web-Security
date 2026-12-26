"""화면 프레임워크(React, Vue, Svelte, Angular)와 Next.js, NestJS 코드 검사.

Express의 `req.query` 같은 값은 code_other.py가 본다. 여기서는 브라우저에서 도는 코드의 문제와, 함수의 인자로 받는 요청 값을 더한다.
zod 같은 검사 함수를 거친 값은 알리지 않는다. 다만 무엇을 확인하는지까지는 보지 않는다.
"""

import re
from bisect import bisect_right

from lab import code_ai
from lab.code_base import Problems
from lab.code_laravel import pairs
from lab.code_other import FIXED_START, SOURCE, Checker, blank, drop_comments, split_args
from lab.code_owner import find_unowned_front
from lab.code_python import SQL

FRONT = re.compile(r"dangerously|bypassSecurityTrust|postMessage|addEventListener|localStorage|sessionStorage|(?:NEXT|NUXT)_PUBLIC_|VITE_|REACT_APP_|\bPUBLIC_|v-html|\{@html|\$route\b|earchParams|window\.location|location\.(?:href|assign|replace)")
SERVER = re.compile(r"\bNext(?:Request|Response|ApiRequest)\b|['\"]next/(?:server|navigation|headers|cache)['\"]|^\s*['\"]use server['\"]|@(?:Controller|Query|Body|Param)\b\s*\(|\bgetServerSideProps\b|\bexport\s+(?:async\s+function|const)\s+(?:GET|POST|PUT|PATCH|DELETE)\b", re.M)
STRING = r"(?:\"[^\"\n]*\"|'[^'\n]*'|`[^`$]*`)"
SAFE_HTML = re.compile(r"(?i)\b\w*(?:sanitiz|purif|escape|safe(?!t)|xss|highlight|hljs|shiki|katex|mermaid|\bt\b\s*\(|\$t\b\s*\()\w*|\.toSVG\b")
CLIENT_SOURCE = re.compile(r"\b(?:search|query|url)Params?\s*(?:\(\))?\s*\??\.?\s*(?:get\s*\(|\.\w|\[)|\b(?:useSearchParams|URLSearchParams)\s*\([^;\n]{0,80}\.get\s*\(|\brouter\.query\b|\b(?:\$?route|\$page\.url|page\.url)\.(?:query|searchParams|snapshot\.queryParam\w*)\b|\bqueryParam\w*\b|\blocation\.(?:hash|search)\b|\bsearchParams\.get\s*\(")
ASSIGNED = re.compile(r"(?:\b(?:const|let|var)\s+)?(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*[\w<>\[\]| ]{1,60})?=(?![=>])\s*([^;\n]{1,300})")
DANGER = re.compile(r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:")
TEMPLATE_HTML = re.compile(r"\bv-html\s*=\s*(\"[^\"]{1,500}\"|'[^']{1,500}')|\{@html\s+([^{}]{1,300}(?:\{[^{}]{0,200}\}[^{}]{0,200}){0,2})\}")
TRUST = re.compile(r"\.\s*bypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)\s*\(")
LINK = re.compile(r"(?<![\w-])(?:href|src|action|formAction)\s*=\s*\{([^{}]{1,300})\}|(?<![\w-])(?::|v-bind:)(?:href|src)\s*=\s*\"([^\"]{1,300})\"")
MOVE = re.compile(r"\b(?:window\.|document\.|self\.|top\.)?location(?:\.href)?\s*=(?![=>])\s*([^;\n]{1,300})|\blocation\.(?:assign|replace)\s*\(([^;\n]{1,300})")
POST = re.compile(r"(?<![\w.])(?:window\.)?(?:parent|top|opener|[\w.$?!]*(?:contentWindow|opener|parent|[pP]opup|[wW]indow|[iI]frame|source))[?!]?\.\s*postMessage\s*\(")
LISTEN = re.compile(r"(?:(?<![\w.$)])|\bwindow\s*\.\s*|\bglobalThis\s*\.\s*)addEventListener\s*(?:<[^<>()]{0,60}>)?\(\s*(['\"])message\1\s*,\s*|\bwindow\.onmessage\s*=\s*")
STORE = re.compile(r"\b(localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*([^,\n]{1,120}),|\b(localStorage|sessionStorage)\s*(?:\.\s*(\w+)|\[\s*['\"]([^'\"\n]{1,80})['\"]\s*\])\s*=(?!=)")
TOKEN_NAME = re.compile(r"(?i)(?:^|[^a-z])(?:access|auth|id|refresh|session|bearer)?[_-]?(?:token|jwt)\b|(?:access|auth|refresh|session|bearer)[_-]?token|jwt|passw(?:or)?d|secret|api[_-]?key")
NOT_TOKEN = re.compile(r"(?i)csrf|xsrf|tokens?[_-]?(?:count|limit|usage|used|type|expir|per)|max[_-]?token|show|visible|toggle|device|push|fcm")
PUBLIC = re.compile(r"\b((?:NEXT_PUBLIC|NUXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|GATSBY|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|(?:DB|DATABASE|ADMIN|ROOT|SMTP|MAIL)_PASS(?:WORD|WD)?|ACCESS_KEY_SECRET|(?:OPENAI|ANTHROPIC|SENDGRID)_API_KEY)[A-Z0-9_]*)\b")
BROWSER_KEY = re.compile(r"\bdangerouslyAllowBrowser\s*:\s*true\b")
SECRET_GOOD = "// .env (접두사 없이 적으면 서버에서만 읽힌다)\nPAY_SECRET=...\n// app/api/pay/route.ts\nconst secret = process.env.PAY_SECRET;"
GOOD = {
    "html": "<p>{comment.text}</p>  // React가 알아서 이스케이프한다\n// HTML을 허용해야 하면\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />",
    "vue": '<p>{{ comment.text }}</p>  <!-- Vue가 알아서 이스케이프한다 -->\n<!-- HTML을 허용해야 하면 -->\n<div v-html="DOMPurify.sanitize(html)"></div>',
    "svelte": "<p>{comment.text}</p>\n<!-- HTML을 허용해야 하면 -->\n{@html DOMPurify.sanitize(html)}",
    "angular": '<p>{{ comment.text }}</p>\n<div [innerHTML]="html"></div>  <!-- bypassSecurityTrustHtml 없이 넣으면 Angular가 위험한 태그를 지운다 -->',
    "link": 'const safe = /^https?:\\/\\//.test(url) ? url : "/";\n<a href={safe}>열기</a>',
    "vuelink": 'const next = computed(() => (/^https?:\\/\\//.test(url.value) ? url.value : "/"));\n<a :href="next">열기</a>',
    "move": 'const pages = { home: "/", orders: "/orders" };\nlocation.href = Object.hasOwn(pages, next) ? pages[next] : "/";',
    "redirect": 'const pages = { home: "/", orders: "/orders" };\nredirect(Object.hasOwn(pages, next) ? pages[next] : "/");',
    "xss": 'return NextResponse.json({ word });  // JSON으로 보내고 화면에서 {word}로 그린다',
    "sqli": 'await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;  // 괄호 없이 쓰면 값이 따로 넘어간다\nawait db.query("SELECT * FROM users WHERE name = $1", [name]);',
    "owner": 'const session = await auth();\nconst order = await prisma.order.findFirst({ where: { id, userId: session.user.id } });\nif (!order) notFound();',
    "mass": 'const { name, email } = schema.parse(await request.json());\nawait prisma.user.update({ where: { id: session.user.id }, data: { name, email } });',
}

# 함수의 머리: function a(…) {, a(…) {, a = async (…) => {
HEADS = re.compile(r"\bfunction\b\s*\*?\s*([\w$]*)\s*(?:<[^<>()]{0,100}>)?\s*\(|(?<![\w$.])(?!(?:if|for|while|switch|catch|return|function|await|new|typeof)\b)([\w$]+)\s*\(|(?:=|=>|\(|,|\bdefault)\s*(?:async\s*)?(\()(?=[^()]{0,1000}(?:\([^()]{0,300}\)[^()]{0,300}){0,5}\)\s*(?::\s*[^={}]{1,100})?=>\s*\{)")
AFTER_HEAD = re.compile(r"\s*(?::\s*(?:[\w$.<>\[\]|,]|\s(?=[\w$.<>\[\]|,{])|\{[^{}]{0,300}\}){1,300}\s*)?(?:=>\s*)?\{")
METHOD = re.compile(r"\bexport\s+(?:async\s+)?(?:function\s+|const\s+)(?:GET|POST|PUT|PATCH|DELETE)\b|\bgetServerSideProps\b")
NEST = re.compile(r"@(?:Get|Post|Put|Patch|Delete|All)\s*\(")
FILE_ACTION = re.compile(r"\A\s*['\"]use server['\"]")
BODY_ACTION = re.compile(r"\A\s*['\"]use server['\"]")
REQUEST = r"(?:req|request|_req|_request)"
VALUES = (rf"\b{REQUEST}\.(?:nextUrl\.(?:searchParams|search|href)|json\s*\(|formData\s*\(|text\s*\(|headers|cookies|url|query|body|params)|\bnew\s+URL\s*\(\s*{REQUEST}\.url|(?<![\w$.])searchParams\b|\b(?:formData|form|data)\.get(?:All)?\s*\(|\b(?:await\s+)?(?:cookies|headers)\s*\(\s*\)\s*\)?\s*\.\s*get\s*\("
          r"|\b(?:context|ctx)\.(?:query|params|req)\b")
CALL = re.compile(r"(?<![\w.$'\"])(?:new\s+)?[A-Za-z_$][\w$]*(?:\s*\??\.\s*[\w$]+){0,8}\s*(?:<[^<>()]{0,60}>)?\(")
KEEPS = set("""trim toString toLowerCase toUpperCase replace replaceAll concat slice substring substr join split get getAll json formData text URL String decodeURIComponent decodeURI atob Object fromEntries entries values keys assign map filter flat at pop shift
    format normalize cookies headers searchParams URLSearchParams if return await find reverse sort raw unsafe stringify toSorted Buffer from resolve""".split())
CHECKED = re.compile(r"\b(?:\w*(?:[aA]llow|[wW]hite|[vV]alid|[sS]afe|ALLOWED|KNOWN)\w*)\s*\.\s*(?:includes|has)\s*\(\s*([\w$]+)|\[[^\[\]]{1,300}\]\s*\.\s*includes\s*\(\s*([\w$]+)|\b(?:is|assert|validate|check|verify)[A-Z]\w*\s*\(\s*([\w$]+)|\b([\w$]+)\s+in\s+[A-Za-z]|\bObject\.hasOwn\s*\([^,()]{1,60},\s*([\w$]+)|/\s*\.\s*test\s*\(\s*([\w$]+)|\b([\w$]+)\s*\.\s*startsWith\s*\(")
NUMBER = re.compile(r"(?:^|[\s(,+])(?:Number|parseInt|parseFloat|BigInt|Boolean)\s*\(|\.length\b")
CALLS = [(key, re.compile(rf"(?:{pattern})\s*\("), index, kind) for key, pattern, index, kind in [
    ("redirect", r"(?<![\w.$])(?:redirect|permanentRedirect)|\b(?:Next)?Response\.redirect|\bres\.redirect", 0, "url"),
    ("sqli", r"\.\s*(?:query|execute|\$queryRawUnsafe|\$executeRawUnsafe|raw|unsafe|createQueryBuilder)|\b(?:sql|Prisma)\.raw|\.\s*(?:where|andWhere|orWhere|orderBy|addSelect|having)", 0, "sql"),
    ("cmdi", r"(?<![\w.$])(?:exec|execSync|execAsync)|\b(?:child_process|cp)\.exec(?:Sync)?|\$\.unsafe", 0, "cmd"),
    ("ssrf", r"(?<![\w.$])(?:fetch|axios|got|ky|ofetch)|\b(?:axios|got|ky|httpService|http)\.(?:get|post|put|request|head)", 0, "url"),
    ("traversal", r"\b(?:fs|fsp|fsPromises|promises)\.\w+|(?<![\w.$])(?:readFile|readFileSync|createReadStream|writeFile|unlink)", 0, "path"),
    ("code", r"(?<![\w.$])eval|\bnew\s+Function|\bvm\.runIn\w+", 0, "code"),
]]
CLEAN = {"path": re.compile(r"\bbasename\s*\("), "url": re.compile(r"\bencodeURIComponent\s*\(")}
HTML_ANSWER = re.compile(r"\bnew\s+(?:Next)?Response\s*\(")
SAVE = re.compile(r"\.\s*(?:create|update|upsert|insert|values|set|save|createMany|updateMany)\s*\(")


def looks_like_vue(text) -> bool:
    return bool(re.match(r"\s*<(?:template|script\s+(?:setup|lang=|context=))[^<>]*>", text) and re.search(r"</template>|\{@html|\{#(?:if|each)\b|<script\s+setup", text))


def script_only(text) -> str:
    """Vue와 Svelte 파일에서 스크립트만 남긴다. 줄 번호와 길이는 바꾸지 않는다."""
    out, at = [], 0
    for m in re.finditer(r"<script\b[^<>]{0,300}>((?:(?!</script|<script)[\s\S])*)</script", text, re.I):
        out += [blank(text[at:m.start(1)]), m[1]]
        at = m.end(1)
    return "".join([*out, blank(text[at:])])


class Front:
    """브라우저에서 도는 코드. 모양으로 찾고, 주소에서 온 값인지만 파일 안에서 따라간다."""

    def __init__(self, text, out, name=""):
        self.text, self.out = re.sub(r"<!--(?:(?!<!--|-->)[\s\S])*-->", lambda m: blank(m[0]), drop_comments(text, "js")), out
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.hot, self.safe = set(), set()
        for m in ASSIGNED.finditer(self.text):
            if CLIENT_SOURCE.search(m[2]) and not re.search(r"\b(?:Number|parseInt|Boolean|has)\s*\(|[!=]==|\?\s*['\"]", m[2]):
                self.hot.add(m[1])
            if SAFE_HTML.search(m[2]):
                self.safe.add(m[1])
        self.html()
        self.links()
        self.messages("worker" in name.lower() or bool(re.search(r"\bimportScripts\b|\bself\.onmessage\b|ServiceWorkerGlobalScope", self.text)))
        self.storage()

    def add(self, key, place, severity, unsure=False, good=""):
        self.out.add(key, bisect_right(self.starts, place), severity, unsure, good)

    def from_url(self, value) -> bool:
        return bool(CLIENT_SOURCE.search(value)) or any(n in self.hot for n in re.findall(r"(?<![\w$.'\"])[A-Za-z_$][\w$]*", value))

    def shown(self, place, value, good, title=""):
        value = value.strip()
        bare = re.sub(rf"^{STRING}$|^\s*(?:''|\"\")\s*$", "", value)
        if not bare or re.fullmatch(STRING, value) or SAFE_HTML.search(value) or set(re.findall(r"[A-Za-z_$][\w$]*", value)) & self.safe or re.fullmatch(r"[A-Z][A-Z_\d]*", value):
            return
        if re.match(r"JSON\.stringify\s*\(", value):
            if "replace" not in value:
                self.add("xss", place, "낮음", True, 'JSON.stringify(data).replace(/</g, "\\\\u003c")  // 값 속의 </script>가 스크립트를 끝내지 못하게')
            return
        sure = self.from_url(value)
        self.add("xss", place, "높음" if sure else "중간", not sure, good)

    def html(self):
        for m in DANGER.finditer(self.text):
            depth, pos = 0, m.end() + 800
            for c in re.compile(r"[(){}\[\]]").finditer(self.text, m.end(), pos):
                if c[0] in ")}]" and not depth:
                    pos = c.start()
                    break
                depth += 1 if c[0] in "({[" else -1
            self.shown(m.start(), self.text[m.end():pos].rstrip().rstrip(","), GOOD["html"])
        for m in TEMPLATE_HTML.finditer(self.text):
            self.shown(m.start(), m[1][1:-1] if m[1] else m[2], GOOD["vue" if m[1] else "svelte"])
        for m in TRUST.finditer(self.text):
            args = split_args(self.text, m.end())
            if args:
                self.shown(m.start(), args[0], GOOD["angular"])

    def links(self):
        for m in LINK.finditer(self.text):
            value = m[1] or m[2]
            if self.from_url(value) and not re.match(r"\s*[\w$.]+\(", CLIENT_SOURCE.sub("", value)) and not FIXED_START.match(value) and not re.match(r"\s*`[^`$]", value) and not re.match(r"\s*['\"]", value):
                self.add("link", m.start(), "중간", good=GOOD["link" if m[1] else "vuelink"])
        for m in MOVE.finditer(self.text):
            value = m[1] or m[2]
            if self.from_url(value) and not FIXED_START.match(value) and not re.match(r"\s*(?:`(?:\?|/[^/$]|https?:)|['\"][?#])", value) and not re.search(r"\b\w*(?:[sS]afe|[vV]alid|[sS]anitiz|[iI]nternal)\w*\(", value):
                self.add("redirect", m.start(), "높음", good=GOOD["move"])

    def messages(self, worker):
        for m in POST.finditer(self.text):
            args = split_args(self.text, m.end())
            if len(args) >= 2 and re.fullmatch(r"\s*['\"]\*['\"]\s*", args[1]):
                private = re.search(r"(?i)token|passw|secret|session|jwt|email|credential", args[0])
                self.add("postmessage", m.start(), "중간" if private else "낮음")
        if worker:
            return
        known = {}
        for m in LISTEN.finditer(self.text):
            rest = self.text[m.end():m.end() + 200]
            name = re.match(r"\s*(?:this\.)?([\w$]+)(?:\.bind\([^()]*\))?\s*[,);\n]", rest)
            if name and name[1] not in known:
                known[name[1]] = re.search(rf"(?:\bfunction\s+{re.escape(name[1])}\s*\(|(?<![\w$.]){re.escape(name[1])}\s*(?::[^=\n]{{1,100}})?=\s*(?:useCallback\s*\(\s*)?(?:async\s*)?(?:function\b|\(|[\w$]+\s*=>)|^[ \t]*(?:private\s+|async\s+)*{re.escape(name[1])}\s*\([^()\n]*\)[^;\n]{{0,40}}\{{)", self.text, re.M)
            if name:
                made = known[name[1]]
                if not made:
                    continue
                body = self.text[made.start():made.start() + 3000]
            else:
                body = self.text[m.end():m.end() + 3000]
            body = self.function(body)
            if "origin" not in body and not re.search(r"\.\s*source\s*[!=]==?|\bsource\s*[!=]==?", body) and re.search(r"\bdata\b", body):
                self.add("listener", m.start(), "중간")

    @staticmethod
    def function(text):
        """첫 중괄호의 짝까지."""
        depth, start = 0, text.find("{", (text.find("=>") if "=>" in text[:200] else text.find(")")) + 1)
        for pos in range(max(start, 0), len(text)):
            depth += (text[pos] == "{") - (text[pos] == "}")
            if depth == 0 and pos > start:
                return text[:pos + 1]
        return text

    def storage(self):
        for m in STORE.finditer(self.text):
            name = m[2] or m[4] or m[5] or ""
            after = self.text[m.end():m.end() + 120].split("\n")[0]
            words = name if re.match(r"\s*['\"`]", name) else re.sub(r"([a-z])([A-Z])", r"\1_\2", name)
            if m[4] in ("getItem", "setItem", "removeItem", "length") or NOT_TOKEN.search(words) or re.match(r"\s*(?:['\"](?:true|false|1|0)?['\"]|''|null)\s*[);]", after):
                continue
            if TOKEN_NAME.search(words) or re.match(r"\s*(?:\w+\.)*(?:access_?|auth_?|refresh_?|id_?)?[tT]oken\b", after):
                self.add("webstorage", m.start(), "중간" if re.search(r"(?i)passw|secret|refresh", words) else "낮음")
        for pattern in (PUBLIC, BROWSER_KEY):
            for m in pattern.finditer(self.text):
                if not re.search(r"PUBLIC_KEY|PUBLISHABLE|DISABLE|ENABLE|ALLOW|SIGN|RESET|FORGOT|_URL", m[0].partition("PUBLIC_")[2] or ""):
                    self.add("publickey", m.start(), "높음" if pattern is PUBLIC else "중간", good=SECRET_GOOD)


class Server(Checker):
    """Next.js와 NestJS의 서버 함수 하나씩."""

    def __init__(self, text, out):
        self.lang, self.out = "js", out
        self.whole = self.text = drop_comments(text, "js")
        self.bare = re.sub(r'"(?<!\\")(?:\\.|[^"\\\n])*"|' r"'(?<!\\')(?:\\.|[^'\\\n])*'|`(?<!\\`)(?:\\.|[^`\\])*`", lambda m: m[0][0] + re.sub(r"[^\n]", " ", m[0][1:-1]) + m[0][0], self.whole)
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.name = re.compile(r"(?<![\w$.'\"])[A-Za-z_$][\w$]*(?!\s*[\w$]*\s*(?:\(|:(?!:)))")
        self.actions = bool(FILE_ACTION.search(self.whole))
        self.nest = bool(re.search(r"@Controller\s*\(", self.whole))
        self.shift = 0
        for before, inputs, begin, end in self.functions():
            self.look(before, inputs, self.whole[begin:end], begin)

    def functions(self):
        ends, last = pairs(self.bare), 0
        for m in HEADS.finditer(self.bare):
            if m.start() < last:
                continue
            opened = m.end() - 1 if not m[3] else m.start(3)
            if opened not in ends:
                continue
            head = AFTER_HEAD.match(self.bare, ends[opened] + 1)
            if not head or head.end() - 1 not in ends:
                continue
            begin, end = head.end(), ends[head.end() - 1]
            edge = max(last, m.start() - 600, self.bare.rfind(";", 0, m.start()) + 1, self.bare.rfind("}\n", 0, m.start()) + 1)
            before, inputs = self.whole[edge:m.start() + 1] + (m[1] or m[2] or ""), self.whole[opened + 1:ends[opened]]
            action = BODY_ACTION.search(self.whole[begin:begin + 100])
            nest = self.nest and NEST.search(before)
            if METHOD.search(before + " ") or METHOD.search(self.whole[edge:m.end()]) or action or nest or self.actions and re.search(r"\bexport\b", before):
                last = end
                yield before, inputs, begin, end
            elif self.nest or not re.search(r"\bclass\b", before):
                continue

    def line(self, position):
        return bisect_right(self.starts, position + self.shift)

    def add(self, key, position, severity, unsure=False):
        old = self.out.found.get((key, self.line(position)))
        if not old or old.severity != severity:
            self.out.add(key, self.line(position), severity, unsure, GOOD.get(key, ""))

    def report(self, key, position, level, unsure):
        if level == 2:
            self.add(key, position, "높음")
        elif level == 1 and unsure:
            self.add(key, position, "중간", True)

    def look(self, before, inputs, body, shift):
        self.shift, self.text = shift, body
        self.source = re.compile(SOURCE["js"].pattern + "|" + VALUES)
        self.numbers, given, ids = set(), {}, set()
        if NEST.search(before):
            for kind, name, typed in re.findall(r"@(Query|Body|Param|Headers|Cookies)\s*\(((?:[^()]|\([^()]*\)){0,200})\)\s*(?:readonly\s+)?(\w+\s*\??\s*(?::\s*[\w<>\[\], |]+)?)", inputs):
                arg, _, sort = typed.partition(":")
                arg, sort = arg.strip(" ?\n"), sort.strip()
                if re.search(r"Parse(?:Int|UUID|Float|Bool|Enum|Date)Pipe", name) or re.match(r"(?:number|boolean|Date)\b", sort):
                    self.numbers.add(arg)
                elif sort in ("", "any", "string", "string[]", "unknown", "object") or kind != "Body":
                    given[arg] = frozenset()
                if kind == "Param":
                    ids.add(arg)
        else:
            if self.actions or BODY_ACTION.search(body):  # 서버 액션의 인자는 브라우저가 정한다
                for part in split_args(inputs + ")", 0):
                    m = re.match(r"\s*([A-Za-z_$][\w$]*)\s*\??\s*(?::\s*([\s\S]+))?", part)
                    if m and re.match(r"(?:number|boolean|Date)\b", (m[2] or "").strip()):
                        self.numbers.add(m[1])
                    elif m and m[1] not in ("prevState", "_prevState", "_", "state"):
                        given[m[1]] = frozenset()
                        ids.add(m[1])
            if re.search(r"\bparams\b", inputs):
                given["params"] = frozenset()
                ids |= {n.strip().split(":")[-1].strip() for m in re.findall(r"\{([^{}]{1,200})\}\s*=\s*(?:await\s+)?(?:\w+\.)?params\b", body) for n in m.split(",")}
            if re.search(r"\bsearchParams\b", inputs):
                given["searchParams"] = frozenset()
        checked = {n for m in CHECKED.finditer(body) for n in m.groups() if n}
        self.numbers |= checked
        self.given = {name: done for name, done in given.items() if name not in checked}
        self.hot, self.sql = dict(self.given), set()
        self.follow()
        for name in checked:
            self.hot.pop(name, None)
        self.sinks()
        guards = self.whole[max(0, self.whole.rfind("@Controller", 0, shift) - 300):self.whole.find("{", self.whole.rfind("@Controller", 0, shift))] if self.nest else ""
        for place in find_unowned_front(before + guards, inputs, body, ids - {""}, split_args):
            self.add("owner", place, "중간")

    def follow(self):
        keep = self.numbers
        super().follow()
        self.numbers |= keep
        for _ in range(3):  # const { a, b } = body
            size = len(self.hot)
            for inside, right in re.findall(r"\b(?:const|let|var)\s*\{([^{}]{1,500})\}\s*(?::[^=]{1,100})?=\s*([^;\n]{1,300})", self.text):
                if self.level(right) == 2:
                    for part in inside.split(","):
                        name = re.split(r"[:=]", part.replace("...", ""))
                        name = (name[1] if ":" in part and len(name) > 1 else name[0]).strip()
                        if name and name not in keep:
                            self.hot[name] = frozenset()
            if size == len(self.hot):
                break
            kept = dict(self.hot)
            super().follow()
            self.numbers |= keep
            self.hot = {**kept, **self.hot}

    def drop(self, text, kind):
        at = 0
        for _ in range(150):
            m = CALL.search(text, at)
            if not m:
                break
            name = re.search(r"([\w$]+)\s*(?:<[^<>]*>)?\($", m[0])[1]
            cleaned = kind in CLEAN and CLEAN[kind].search(m[0])
            if not cleaned and (name in KEEPS and not re.search(r"(?i)\b(?:prisma|db|repo\w*|service|api|client|redis|kv|map)\b|\b\w*(?:Map|Cache|Service|Repository|Store)\s*\.", m[0]) or self.source.match(text, m.start())
                                or name in ("encodeURIComponent", "basename") and kind not in ("url", "path")):
                at = m.end()
                continue
            size = sum(len(a) + 1 for a in split_args(text, m.end()))
            fixed = cleaned or name in ("Number", "parseInt", "parseFloat", "BigInt", "Boolean", "encodeURIComponent", "basename")
            text = text[:m.start()] + ("0" if fixed else "call__") + text[m.end() + (size or text[m.end():m.end() + 20].find(")") + 1):]
            at = m.start()
        return text

    def level(self, text, kind="") -> int:
        text = re.sub(r"[?!]\.", ".", re.sub(r"(?<=[\w)\]])!(?=[.,;)\s]|$)", "", text))
        live = self.live(text)
        if re.match(r"[^?:;]{1,300}\?(?![?.])[^:]{1,300}:", live):
            live = re.sub(r"^[^?:;]{1,300}\?(?![?.])", " ", live)
        live = self.drop(live, kind)
        if self.source.search(live):
            return 2
        names = self.name.findall(live)
        if any(n in self.hot and kind not in self.hot[n] for n in names):
            return 2
        moving = [n for n in names if n not in self.hot and n not in self.numbers and not n.isupper() and n not in ("await", "new", "null", "undefined", "true", "false", "this", "process", "return")]
        return 1 if moving and re.search(r"''\s*\+|\+\s*''", live) else 0

    def sinks(self):
        for key, pattern, index, kind in CALLS:
            for m in pattern.finditer(self.text):
                args = split_args(self.text, m.end())
                if not args or re.search(r"\bfunction\s+$", self.text[max(0, m.start() - 12):m.start()]):
                    continue
                value = args[index]
                if key in ("redirect", "ssrf") and (FIXED_START.match(value) or re.match(r"\s*`\$\{\s*(?:process\.env|[A-Z][A-Z_\d]+|\w*(?:[bB]ase|[oO]rigin|[dD]omain|[hH]ost|URL)\w*)\b", value)):
                    continue
                if key == "redirect" and re.match(r"\s*new\s+URL\s*\(\s*(?:['\"`]/|[`'\"][^$`]{2}|`\$\{\s*(?:\w*(?:[bB]ase|[oO]rigin)\w*|[A-Z][A-Z_\d]+)\s*\})", value):
                    continue
                if key == "sqli" and (not SQL.search(value) and value.strip() not in self.sql and not re.search(r"\.(?:raw|unsafe)\W", m[0]) or "=>" in value):
                    continue
                if key == "sqli" and re.match(r"\.\s*(?:where|andWhere|orWhere|orderBy|having|addSelect)", m[0]) and not re.search(r"[`'\"]", value):
                    continue
                made = key in ("redirect", "ssrf") and re.match(r"\s*new\s+URL\s*\(", value)
                if made:  # new URL(갈 곳, 우리 주소)에서는 갈 곳만 본다
                    value = (split_args(value, made.end()) or [""])[0]
                self.report(key, m.start(), self.level(value, kind), False)
        for m in HTML_ANSWER.finditer(self.text):
            args = split_args(self.text, m.end())
            if len(args) == 2 and "text/html" in args[1] and self.level(args[0], "html") == 2:
                self.add("xss", m.start(), "높음")
        for m in SAVE.finditer(self.text):
            inside = ",".join(split_args(self.text, m.end()))
            inside = re.sub(r"([{,]\s*)data(?=\s*[,}])", r"\1data: data", inside)
            whole = re.search(rf"\bdata\s*:\s*(?:\{{\s*\.\.\.)?(?:await\s+{REQUEST}\.json\(\)|([\w$]+))\s*[,}}]|^\s*(?:\{{\s*\.\.\.)?(?:await\s+{REQUEST}\.json\(\)|([\w$]+))\s*[,}})]?\s*$", inside)
            name = whole and (whole[1] or whole[2])
            if whole and (not name or name in self.hot and re.search(rf"\b{re.escape(name)}\s*(?::[^=\n]{{1,80}})?=\s*(?:\(?\s*await\s+)?{REQUEST}\.(?:json\(|body\b)|@Body\(\)\s*{re.escape(name)}\b", self.text)):
                self.add("mass", m.start(), "중간")


class Reader(Checker):
    """문자열을 지우는 규칙만 빌려 쓴다."""

    def __init__(self):
        self.lang = "js"


def add(text: str, out: Problems, name=""):
    out.rows = text.split("\n")
    if FRONT.search(text):
        Front(text, out, name)
    if code_ai.looks_like_ai(text):
        script = script_only(text) if name.lower().endswith((".vue", ".svelte")) or looks_like_vue(text) else text
        code_ai.Script(drop_comments(script, "js"), out, split_args, Reader().live)
    if SERVER.search(text) and not name.lower().endswith((".vue", ".svelte")):
        Server(text, out)
