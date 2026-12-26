"""스프링(자바) 코드, MyBatis, 설정 파일 검사: 함수 하나씩 떼어, 요청에서 온 값이 위험한 함수에 닿는지 본다.

`request.getParameter()` 같은 서블릿의 기본 입력은 code_other.py가 본다. 여기서는 `@RequestParam`처럼 스프링이 건네는 값과 스프링의 함수를 더한다.
숫자, UUID, 열거형으로 받은 값은 스프링이 먼저 바꾸므로 알리지 않는다.
"""

import re
from bisect import bisect_right

from lab.code_base import Problems, is_secret
from lab.code_laravel import pairs
from lab.code_other import FIXED_START, SOURCE, Checker, blank, clean_java, split_args
from lab.code_owner import find_unowned_spring
from lab.code_python import SQL

WEB = re.compile(r"@(?:Rest)?Controller\b|@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|\bHttpServletRequest\b|@(?:RequestParam|PathVariable|RequestBody|ModelAttribute)\b")
FUNCTION = re.compile(r"(?<![\w.@])(?!(?:new|return|else|throw|case|if|for|while|switch|catch|synchronized|try)\b)([A-Za-z_][\w.]*(?:<[^(){};=]{0,200}>)?(?:\[\])?)[ \t\n]+([a-z_]\w*)\s*\(")
AFTER_HEAD = re.compile(r"\s*(?:throws\s+[\w.,\s]{1,300}?)?\s*\{")
MAPPING = re.compile(r"@(Get|Post|Put|Delete|Patch|Request|Message)Mapping\b")
NUMBERS = re.compile(r"(?:java\.\w+\.)?(?:int|long|short|byte|double|float|boolean|char|Integer|Long|Short|Double|Float|Boolean|BigDecimal|BigInteger|UUID|Date|Instant|Local\w+|ZonedDateTime|Pageable|Sort)")
GIVEN = re.compile(r"(?:\w+\.)*(?:HttpServletRequest|HttpServletResponse|ServletRequest|ServletResponse|ServerWebExchange|ServerHttpRequest|ServerHttpResponse|WebRequest|NativeWebRequest|Model|ModelMap|ModelAndView|Principal|Authentication|HttpSession|BindingResult|Errors|RedirectAttributes|"
                   r"Locale|UriComponentsBuilder|SessionStatus|MultipartFile|MultipartFile\[\]|List<MultipartFile>|FilePart|InputStream|OutputStream|Writer|\w*(?:User|UserDetails|Session|Context|Token)|Jwt|OidcUser|OAuth2User)")
FROM_SERVER = re.compile(r"@(?:AuthenticationPrincipal|SessionAttribute|RequestAttribute|CurrentUser|CurrentSecurityContext|Value|Autowired|Login\w*)\b")
TEXTS = re.compile(r"(?:Optional<|List<|Set<|Map<String,\s*|MultiValueMap<String,\s*)?(?:String|Object|CharSequence)(?:>|\[\])?|JsonNode|ObjectNode|JSONObject|HttpHeaders|Map|(?:Request|Http)Entity<String>")
CALL = re.compile(r"(?<![\w.\"])(?:new\s+)?[A-Za-z_]\w*(?:<[\w, ?]{0,60}>)?(?:\s*(?:\.|::)\s*\w+){0,8}\s*\(")
# 이 함수들은 받은 글을 거의 그대로 돌려준다.
KEEPS = set("""trim strip toLowerCase toUpperCase toString valueOf format formatted concat replace replaceAll replaceFirst substring append insert join split String StringBuilder StringBuffer decode of ofNullable orElse orElseGet
    get getOrDefault getFirst getHeader getParameter resolve normalize toAbsolutePath create URI URL Path Paths File toPath cleanPath path pathSegment fromUriString fromHttpUrl query queryParam build toUriString toUri asList nonNull requireNonNull
    requireNonNullElse defaultString defaultIfBlank defaultIfEmpty like body ok if return text asText textValue getString stream map collect reduce intern repeat wrap getInputStream getReader""".split())
CLEANERS = {"htmlEscape": "html", "forHtml": "html", "forHtmlContent": "html", "forHtmlAttribute": "html", "escapeHtml4": "html", "escapeHtml3": "html", "escapeHtml": "html", "escapeXml": "html", "clean": "html", "sanitize": "html",
            "encode": "url", "encodeQueryParam": "url", "encodePathSegment": "url", "encodeUriComponent": "url", "forUriComponent": "url", "getFilename": "path", "getName": "path"}
NOT_TEXT = re.compile(r"(?:length|size|count|isEmpty|isBlank|equals|equalsIgnoreCase|contains|startsWith|endsWith|matches|indexOf|hashCode|intValue|longValue|parseInt|parseLong|fromString|ordinal|getId|getPage\w*|getSize|getLimit|getOffset|getNum|getTotal|getClass|getSimpleName|getTime|getStatus|"
                      r"currentTimeMillis|nanoTime|randomUUID|\w*Id|is[A-Z]\w*|has[A-Z]\w*)$")
OURS_NAME = re.compile(r"^(?:log|logger|LOG)$|table|column|prefix|schema|placeholder|dialect|where|sql|query|columns|fields|orderBy|sb|builder|page|limit|offset|size|count|id$|index", re.I)
CHECKED = re.compile(r"\b(?:\w*(?:allow|white|valid|permit|safe|known)\w*)\s*\.\s*(?:contains|containsKey|get)\s*\(\s*(\w+)|\b(?:Set|List)\.of\([^()]{0,300}\)\.contains\(\s*(\w+)|\b(\w+)\s*\.\s*matches\s*\(|\.\s*matcher\s*\(\s*(\w+)\s*\)\s*\.\s*matches\s*\(|\b(?:is(?:Valid|Safe|Allowed|Trusted)\w*|check\w*|validate\w*|\w*(?:Validator|Checker)\.\w+|\w*[fF]ilter\w*)\s*\(\s*(\w+)")
CONSTANT_CHECK = re.compile(r"(?<![\w.])[A-Z][A-Z_\d]+\s*\.\s*(?:contains|containsKey)\s*\(\s*(\w+)")
FIXED_MAP = re.compile(r"\bMap\s*(?:<[\w<>, ?]{1,80}>)?\s+(\w+)\s*=\s*Map\s*\.\s*(?:of|ofEntries)\s*\(")
SWITCH = re.compile(r"\bswitch\s*\(\s*(\w+)\s*\)")
FOR_EACH = re.compile(r"\bfor\s*\(\s*(?:final\s+)?[\w<>\[\]]+\s+(\w+)\s*:\s*([^;{}]{1,200}?)\)\s*[\{\w]")
INSIDE = re.compile(r"\.\s*startsWith\s*\(|\bcontains\s*\(\s*\"\.\.\"|\bisDescendant\w*\(|\bcheckDirectoryTraversal\(|\b(?:path|dir|folder)\w{0,30}?(?:Check|Filter|Valid)\w{0,30}\(", re.I)

SQL_RECEIVER = r"(?:jdbc\w*|\w*[jJ]dbc\w*|\w*[tT]emplate|em|entityManager|\w*EntityManager|session|\w*Session|stmt|\w*[sS]tatement|con|conn|connection|client|db)"
CALLS = [(key, re.compile(rf"(?:{pattern})\s*\("), index, kind) for key, pattern, index, kind in [
    ("sqli", rf"\b{SQL_RECEIVER}(?:\(\))?\s*\.\s*(?:query\w*|update|batchUpdate|execute\w*|sql|create(?:Native|SQL)?Query|prepareStatement|prepareCall)|\.\s*(?:createQuery|createNativeQuery|createSQLQuery|nativeQuery)|\bJpaSort\.unsafe|\bnew\s+SQL(?:Query)?", 0, "sql"),
    ("redirect", r"\bnew\s+RedirectView|\b(?:setLocation|location)\s*\(\s*(?:new\s+URI|URI\.create)|\.sendRedirect", 0, "url"),
    ("ssrf", r"\b\w*(?:[rR]est(?:Template|Client|Operations)?|[hH]ttp(?:Client|Template)?)(?:\(\))?\s*\.\s*(?:getFor\w+|postFor\w+|patchForObject|exchange|headForHeaders|optionsForAllow|put|delete)|\bWebClient\.create|\bRestClient\.create|\.\s*baseUrl"
             r"|\.\s*(?:get|post|put|delete|patch|head|method)\([^()]{0,60}\)\s*\.\s*uri|\bJsoup\.connect|\bnew\s+(?:HttpGet|HttpPost|UrlResource)|\bRequest\.(?:get|Get)|\bHttpRequest\.newBuilder|\bnew\s+URL|\bImageIO\.read\s*\(\s*new\s+URL|(?<!location\()(?<!Location\()\bURI\.create", 0, "url"),
    ("traversal", r"\bnew\s+(?:FileSystemResource|ClassPathResource|PathResource|File|FileInputStream|FileReader|FileOutputStream|RandomAccessFile)|\bPaths?\.(?:get|of)|(?:\b\w*(?:[pP]ath|[dD]ir|[rR]oot|[fF]older|[lL]ocation|[bB]ase)\w*(?:\(\))?|\))\s*\.\s*resolve"
                  r"|\b\w*[lL]oader\s*\.\s*getResource|\bResourceUtils\.getFile", None, "path"),
    ("code", r"\.\s*parseExpression|\b\w*(?:[eE]ngine|[sS]cript\w*)\s*\.\s*eval|\bOgnl\.(?:getValue|parseExpression)|\bMVEL\.eval\w*|\b(?:new\s+GroovyShell\([^()]*\)|\w*[sS]hell)\s*\.\s*(?:evaluate|parse)|\bnew\s+SimpleEvaluationContext\.\w+", 0, "code"),
    ("ssti", r"\b\w*(?:templateEngine|TemplateEngine)\s*\.\s*process|\bVelocity\.evaluate|\bnew\s+StringTemplateSource|\.\s*compileInline", None, ""),
    ("cmdi", r"\bRuntime\.getRuntime\(\s*\)\s*\.\s*exec|\brt\.exec|\bnew\s+ProcessBuilder", None, "cmd"),
    ("deserialize", r"\b\w*[xX][sS]tream\s*\.\s*fromXML|\bnew\s+XMLDecoder|\bnew\s+Yaml\(\s*\)\s*\.\s*load\w*|\bJSON\.parse(?:Object)?(?=[^;]{0,200}SupportAutoType)", 0, ""),
]]
REDIRECT_TEXT = re.compile(r"(\"(?:redirect|forward):[^\"]*\"\s*(?:\+[^;]{1,500}|\.\s*(?:concat|formatted)\s*\([^;]{1,300}))")
RETURN = re.compile(r"\breturn\b\s*([^;]{1,2000});")
SAVE = re.compile(r"\b\w*(?:[rR]epository|[rR]epo|[dD]ao|[mM]apper|entityManager|em)\s*\.\s*(?:save|saveAndFlush|saveAll|persist|merge|insert|insertSelective|update\w*)\s*\(\s*(\w+)\s*\)")
DTO = re.compile(r"(?:DTO|Dto|Request|Req|Form|Command|Cmd|Param|Params|Input|Payload|VO|Vo|Query|Body|Record|String|Map<.*>|List<String>|Object)$")
SHAPES = [(key, severity, re.compile(pattern, re.S)) for key, severity, pattern in [
    ("cors", "중간", r"\b(?:allowedOriginPatterns|addAllowedOriginPattern|setAllowedOriginPatterns)\s*\(\s*(?:List\.of\(|Arrays\.asList\(|Collections\.singletonList\()?\s*(?:\"\*\"|CorsConfiguration\.ALL)(?=.{0,800}\b(?:allowCredentials|setAllowCredentials)\s*\(\s*true)"),
    ("cors", "중간", r"\b(?:allowCredentials|setAllowCredentials)\s*\(\s*true\s*\)(?=.{0,500}\b(?:allowedOriginPatterns|addAllowedOriginPattern|setAllowedOriginPatterns)\s*\(\s*(?:List\.of\(|Arrays\.asList\(|Collections\.singletonList\()?\s*(?:\"\*\"|CorsConfiguration\.ALL))"),
    ("cors", "중간", r"@CrossOrigin\s*\((?=[^()]{0,300}originPatterns\s*=\s*\{?\s*\"\*\")(?=[^()]{0,300}allowCredentials\s*=\s*\"true\")"),
    ("cookie", "중간", r"\b(?:setHttpOnly|httpOnly|setCookieHttpOnly)\s*\(\s*false\s*\)"),
    ("storage", "중간", r"\bNoOpPasswordEncoder\.getInstance\s*\("),
    ("deserialize", "중간", r"\.\s*(?:enableDefaultTyping|setAutoTypeSupport\s*\(\s*true)\b|\bactivateDefaultTyping\s*\((?=[^;]{0,200}LaissezFaire)"),
    ("weakkey", "높음", r"\b(?:Algorithm\.HMAC(?:256|384|512)|Keys\.hmacShaKeyFor)\s*\(\s*\"[^\"\n]{1,200}\"|\.\s*(?:signWith|setSigningKey|verifyWith)\s*\(\s*(?:SignatureAlgorithm\.\w+\s*,\s*)?\"[^\"\n]{1,200}\""),
    ("jwt", "높음", r"\bparseClaimsJwt\s*\(|\bparseUnsecuredClaims\s*\(|\bAlgorithm\.none\s*\("),
    ("tls", "중간", r"\bNoopHostnameVerifier\b(?!\s*;)|\bsetHostnameVerifier\s*\(\s*\([^()]*\)\s*->\s*true|\bInsecureTrustManagerFactory\.INSTANCE\b|\bvoid\s+checkServerTrusted\s*\([^()]*\)\s*(?:throws\s+\w+\s*)?\{\s*\}"),
    ("actuator", "중간", r"\"/actuator(?:/\*\*|/\*)?\"[^;]{0,200}?\)\s*\.\s*permitAll\s*\("),
    ("errors", "중간", r"\bprintStackTrace\s*\(\s*(?:new\s+PrintWriter\s*\(\s*)?(?:resp|res|response|\w*Response)\s*\.\s*(?:getWriter|getOutputStream)\b"),
]]
TRACE = re.compile(r"\breturn\b[^;]{0,300}\b(?:getStackTrace(?:AsString)?|getFullStackTrace|getStackFrames)\s*\(")
GOOD = {
    "sqli": 'jdbc.query("SELECT * FROM users WHERE name = ?", mapper, name);\n@Query("SELECT u FROM User u WHERE u.name = :name")  // JPA\n// 정렬: Sort.by(Set.of("name", "price").contains(sort) ? sort : "name")',
    "redirect": 'Map<String, String> pages = Map.of("home", "/", "orders", "/orders");\nreturn "redirect:" + pages.getOrDefault(next, "/");',
    "ssrf": 'String body = restTemplate.getForObject("https://api.my.site/items/{id}", String.class, id);  // 서버 이름은 고정하고 값만 넘긴다',
    "traversal": 'Path file = root.resolve(name).normalize();\nif (!file.startsWith(root)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);',
    "upload": 'String name = UUID.randomUUID() + ".png";  // 확장자와 내용을 확인한 뒤\nphoto.transferTo(uploads.resolve(name));',
    "code": 'ExpressionParser parser = new SpelExpressionParser();\nparser.parseExpression("price * count").getValue(context);  // 식은 고정하고 값은 context에 넣는다',
    "ssti": 'Set<String> langs = Set.of("ko", "en");\nreturn "hello/" + (langs.contains(lang) ? lang : "ko");',
    "xss": 'return HtmlUtils.htmlEscape(name) + "님";\n// 글자만 보낼 때: @GetMapping(value = "/hello", produces = MediaType.TEXT_PLAIN_VALUE)',
    "mass": 'record ProfileForm(String name, String email) {}\nmember.setName(form.name());\nmember.setEmail(form.email());',
    "owner": 'Order order = orders.findByIdAndUserId(id, me.getId())\n    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));',
    "cors": 'registry.addMapping("/api/**").allowedOrigins("https://my.site").allowCredentials(true);',
    "cookie": 'ResponseCookie.from("session", value).httpOnly(true).secure(true).sameSite("Lax").build();',
    "deserialize": 'Order order = objectMapper.readValue(json, Order.class);  // 받을 클래스를 정해 읽는다',
    "cmdi": 'if (!host.matches("[a-z0-9][a-z0-9.-]*")) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);\nnew ProcessBuilder("ping", "-c", "1", host).start();',
}


def split_params(text) -> list[str]:
    """쉼표로 나눈 매개변수. 괄호와 `<>` 안의 쉼표는 세지 않는다."""
    rows, depth, begin = [], 0, 0
    for i, c in enumerate(text[:5000]):
        if c in "(<{[":
            depth += 1
        elif c in ")>}]":
            depth -= 1
        elif c == "," and depth <= 0:
            rows.append(text[begin:i])
            begin = i + 1
    return [row for row in [*rows, text[begin:5000]] if row.strip()]


class Spring(Checker):
    def __init__(self, text, out):
        self.lang, self.out = "java", out
        self.whole = self.text = clean_java(text)
        self.bare = re.sub(r'"(?<!\\")(?:\\.|[^"\\\n])*"|' r"'(?<!\\')(?:\\.|[^'\\\n])*'", lambda m: '"' + " " * (len(m[0]) - 2) + '"', self.whole)
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.name = re.compile(r"(?<![\w.\"])[a-z_]\w*(?!\w|\s*\()")
        self.source = SOURCE["java"]
        self.web = bool(WEB.search(self.whole))
        self.rest = bool(re.search(r"@RestController\b", self.whole))
        self.shift, self.classes = 0, [m.start() for m in re.finditer(r"\bclass\s+\w", self.bare)]
        if self.web:
            rows = list(self.functions())
            self.passed, seen = {}, {}  # 요청의 값을 받아 가는 같은 파일의 함수 → 몇 번째 값인지
            names = "|".join(sorted({re.escape(row[4]) for row in rows if not MAPPING.search(row[6]) and row[5]}))
            self.local = re.compile(rf"(?<![\w.])(?:this\s*\.\s*)?({names})\s*\(") if names else None
            for turn in range(3):
                again = False
                for i, (begin, body, end, kind, name, inputs, marks) in enumerate(rows):
                    taken = frozenset() if MAPPING.search(marks) else frozenset(self.passed.get((name, len(inputs)), ()))
                    if seen.get(i) == taken:
                        continue
                    seen[i], again = taken, True
                    self.marks, self.kind = marks, kind
                    self.look(self.whole[body:end], body, inputs, taken)
                if not again:
                    break
            self.shift = 0
            for begin, body, end, kind, name, inputs, marks in rows:
                if MAPPING.search(marks):
                    for place in find_unowned_spring(marks, self.head(begin), inputs, self.whole[body:end]):
                        self.add("owner", body + place, "중간")
        self.shift, self.text = 0, self.whole
        for key, severity, pattern in SHAPES:
            for m in pattern.finditer(self.whole):
                self.add(key, m.start(), severity)
        last = 0
        for m in re.finditer(r"@(?:Select|Update|Insert|Delete)\s*\(", self.whole):
            if m.start() < last:
                continue
            parts = split_args(self.whole, m.end())
            last = m.end() + sum(map(len, parts))
            for part in parts:
                if (hit := MYBATIS.search(part)) and not SAFE_PLACE.fullmatch(hit[1]):
                    self.out.add("sqli", self.line(m.end() + self.whole[m.end():].find(hit[0])), "중간", True, MYBATIS_GOOD)

    def head(self, place):
        """이 함수를 담은 클래스의 이름과 표시."""
        i = bisect_right(self.classes, place)
        at = self.classes[i - 1] if i else 0
        begin = max(self.bare.rfind(";", 0, at), self.bare.rfind("}", 0, at)) + 1
        return self.whole[begin:self.bare.find("{", at) if at else 0]

    def functions(self):
        """(시작, 본문의 시작, 끝, 돌려주는 종류, 이름, [(표시, 종류, 이름)], 위에 붙은 표시)"""
        ends, last, marks_from = pairs(self.bare), 0, 0
        for m in FUNCTION.finditer(self.bare):
            if m.start() < last or m.end() - 1 not in ends:
                continue
            close = ends[m.end() - 1] + 1
            head = AFTER_HEAD.match(self.bare, close)
            if not head or head.end() - 1 not in ends:
                continue
            marks_from = max(last, self.bare.rfind(";", 0, m.start()) + 1, self.bare.rfind("}\n", 0, m.start()) + 1, m.start() - 1500)
            last = ends[head.end() - 1] + 1
            inputs = []
            for part in split_params(self.whole[m.end():close - 1]):
                if found := re.search(r"([A-Za-z_][\w.]*(?:\s*<.*>)?(?:\[\]|\.\.\.)?)\s+(\w+)\s*$", part, re.S):
                    inputs.append((part[:found.start()], re.sub(r"\s+", "", found[1]), found[2]))
            yield m.start(), head.end(), last, m[1], m[2], inputs, self.whole[marks_from:m.start()]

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

    def look(self, part, shift, inputs, taken):
        """함수 하나를 본다. taken은 요청에서 온 값을 받는 매개변수의 자리."""
        self.shift, self.text = shift, part
        handler = bool(MAPPING.search(self.marks))
        self.given, self.numbers, self.objects = {}, set(), {}
        for place, (marks, kind, name) in enumerate(inputs):
            if place in taken and not NUMBERS.fullmatch(kind):
                self.given[name] = frozenset()
                continue
            asked = re.search(r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|ModelAttribute|MatrixVariable|RequestPart)\b", marks)
            if NUMBERS.fullmatch(kind):
                self.numbers.add(name)
            elif FROM_SERVER.search(marks) or not asked and (not handler or GIVEN.fullmatch(kind)):
                continue
            elif TEXTS.fullmatch(kind):
                self.given[name] = frozenset()
            elif "MultipartFile" not in kind and not re.search(r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue)\b", marks):
                self.given[name] = frozenset()
                self.objects[name] = kind
        self.checked = {name for m in [*CHECKED.finditer(part), *CONSTANT_CHECK.finditer(part), *SWITCH.finditer(part)] for name in m.groups() if name}
        self.inside = bool(INSIDE.search(part))
        self.given = {name: done for name, done in self.given.items() if name not in self.checked}
        self.numbers |= self.checked | set(re.findall(r"\b(\w+)\s*=\s*switch\s*\(", part))
        self.hot, self.sql = dict(self.given), set()
        self.follow()
        for name in self.checked:
            self.hot.pop(name, None)
        self.cold = {name for name, right in re.findall(r"\b(\w+)\s*\+?=(?!=)\s*([^;]{1,2000});", part) if name not in self.hot and SQL.search(right) and self.level(right, "sql") == 1}
        self.sinks()
        for m in self.local.finditer(part) if self.local else ():
            args = split_args(part, m.end())
            for i, value in enumerate(args):
                if self.level(value) == 2:
                    self.passed.setdefault((m[1], len(args)), set()).add(i)

    def follow(self):
        keep = self.numbers
        for turn in range(2):
            super().follow()
            self.numbers |= keep
            again = False
            for name, right in FOR_EACH.findall(self.text):
                if name not in self.hot and self.level(right) == 2:
                    self.hot[name], again = frozenset(), True
            for name, right in re.findall(r"\b(\w+)\s*\.\s*(?:append|insert)\s*\(([^;]{1,1000})\)\s*;", self.text):
                if name not in self.hot and self.level(right) == 2:
                    self.hot[name], again = frozenset(), True
                    self.sql.add(name)
            if not again:
                break

    def from_fixed(self, call):
        """정해 둔 표(`Map.of(...)`)에서 고르는 호출인지. 고른 값은 우리가 적은 것이다."""
        if not hasattr(self, "maps"):
            self.maps = set(FIXED_MAP.findall(self.whole))
        return call.split(".")[0].strip() in self.maps

    def drop(self, text, kind):
        """값을 그대로 돌려주지 않는 함수의 호출은 모르는 값 하나로 바꾼다."""
        at = 0
        for _ in range(150):
            m = CALL.search(text, at)
            if not m:
                break
            name = re.search(r"(\w+)\s*(?:<[^<>]*>)?\s*\($", m[0])[1]
            args = split_args(text, m.end())
            if name in CLEANERS and args:  # 이름만으로 부르는 encode()는 이 파일에서 만든 것이라 무엇에 맞춘 것인지 모른다
                kept = CLEANERS[name] != kind and not (name == "encode" and "." not in m[0])
            else:
                kept = not NOT_TEXT.match(name) and (name in KEEPS or not args and not m[0].startswith("new"))
            chosen = name in ("get", "getOrDefault") and self.from_fixed(m[0]) and (len(args) == 1 or len(args) == 2 and re.fullmatch(r"\s*(?:''|\"[^\"]*\"|null|[A-Z][A-Z_\d]+)\s*", args[1]))
            if (kept or self.source.search(m[0])) and not chosen:
                at = m.end()
                continue
            fixed = name in CLEANERS or NOT_TEXT.match(name) or chosen
            size = sum(len(a) + 1 for a in args)
            text = text[:m.start()] + ("0" if fixed else "call__") + text[m.end() + (size or text[m.end():m.end() + 20].find(")") + 1):]
            at = m.start()
        return text

    def level(self, text, kind="") -> int:
        if kind == "path" and self.inside:
            return 0
        live = self.live(text)
        if re.match(r"\s*[^?:;]{1,300}\?(?!\s*>)[^:]{1,300}:", live):  # 조건 ? 값 : 값
            live = re.sub(r"^\s*[^?:;]{1,300}\?", " ", live)
        live = self.drop(live, kind)
        if self.source.search(live):
            return 2
        names = [n for n in self.name.findall(live) if n not in self.numbers]
        if any(n in self.hot and kind not in self.hot[n] for n in names):
            return 2
        moving = [n for n in names if n not in self.hot and n not in ("this", "null", "true", "false", "new", "return") and not OURS_NAME.search(n)]
        return 1 if moving and re.search(r"''\s*\)*\s*\+|\+\s*\(*\s*''", live) else 0

    def sinks(self):
        text, handler = self.text, bool(MAPPING.search(self.marks))
        upload = {name for name, right in re.findall(r"\b(\w+)\s*=(?!=)\s*([^;]{1,300})", text) if "getOriginalFilename" in right and not re.search(r"\b(?:getFilenameExtension|getExtension|lastIndexOf|FilenameUtils\.getName|equals|endsWith|isEmpty)\b", right)}
        for _ in range(2):
            upload |= {name for name, right in re.findall(r"\b(\w+)\s*=(?!=)\s*([^;]{1,300})", text) if {*re.findall(r"\b\w+\b", self.live(right))} & upload and re.search(r"\+|\b(?:Paths?\.|new\s+File|resolve|cleanPath)", right)
                       and not NOT_TEXT.search(right.split("(")[0].rstrip()) and not re.search(r"\b(?:lastIndexOf|endsWith|equals|getExtension)\b", right)}
        for key, pattern, index, kind in CALLS:
            for m in pattern.finditer(text):
                args = split_args(text, m.end())
                if not args:
                    continue
                value = args[0] if index == 0 else ", ".join(args)
                if key == "sqli":
                    known = SQL.search(value) or value.strip() in self.cold or self.sql.intersection(self.name.findall(self.live(value))) or "JpaSort" in m[0]
                    if not known or "->" in value:
                        continue
                if key in ("redirect", "ssrf") and FIXED_START.match(value):
                    continue
                if key == "traversal" and (not self.inside and (("getOriginalFilename" in value and "getFilenameExtension" not in value) or {*re.findall(r"\b\w+\b", self.live(value))} & upload)):
                    self.add("upload", m.start(), "높음")
                    continue
                if key == "traversal" and re.match(r"\s*(?:\w+\s*\.\s*toPath|file|path)\s*$", value) and value.strip() not in self.given:
                    continue
                if key == "cmdi" and "ProcessBuilder" in m[0] and not re.search(r"\"(?:sh|bash|/bin/(?:ba)?sh|cmd(?:\.exe)?)\"", value):
                    value = args[0] if not re.match(r"\s*(?:(?:List\s*\.\s*of|Arrays\s*\.\s*asList)\s*\(\s*)?\"", args[0]) or len(args) == 1 and "+" in args[0] and "," not in args[0] else '""'
                level = self.level(value, kind) or int(value.strip() in self.cold)
                old = self.out.found.get((key, self.line(m.start())))
                if not level and key in ("sqli", "cmdi") and old and old.severity == "중간":
                    del self.out.found[key, self.line(m.start())]  # 함수 안의 흐름을 보니 고정된 값이다
                self.report(key, m.start(), level, key == "sqli")
        for m in REDIRECT_TEXT.finditer(text):
            if m[1].startswith('"redirect:') and not re.match(r"\"redirect:(?:/[^/\\\"]|https?://[^/\"]+/)", m[1]) and self.level(m[1], "url") == 2:
                self.add("redirect", m.start(), "높음")
        if handler:
            self.answers(text)
        for m in SAVE.finditer(text):
            kind = self.objects.get(m[1], "")
            if kind and not DTO.search(kind):
                self.add("mass", m.start(), "중간")
        for m in TRACE.finditer(text):
            self.add("errors", m.start(), "중간")

    def answers(self, text):
        body = self.rest or "@ResponseBody" in self.marks or self.kind.startswith("ResponseEntity")
        plain = re.search(r"\bproduces\s*=[^)]*(?:json|JSON|text/plain|TEXT_PLAIN|xml|XML|OCTET|image|EVENT_STREAM)", self.marks)
        if not re.fullmatch(r"String|Object|(?:Mono<)?(?:ResponseEntity|HttpEntity)<(?:String|\?|Object)>>?|ResponseEntity", self.kind):
            return
        for m in RETURN.finditer(text):
            value = m[1]
            tag = re.search(r"\"[^\"]*<\w", value)
            if body and not plain and (self.kind != "Object" and "String" in self.kind or tag):
                if self.kind.startswith(("ResponseEntity", "Mono", "HttpEntity")):
                    found = re.search(r"\.\s*(?:body|ok)\s*\(|\bnew\s+ResponseEntity\s*<[^<>]*>\s*\(", value)
                    value = (split_args(value, found.end()) or [""])[0] if found else ""
                level = self.level(value, "html")
                if level == 2:
                    self.add("xss", m.start(), "높음" if tag else "중간")
            elif not body and self.kind == "String" and re.search(r"\"\s*\+|\+\s*\"|^\w+$", value) and not re.match(r"\s*\"(?:redirect|forward):", value) and self.level(value) == 2:
                self.add("ssti", m.start(), "중간")


MYBATIS = re.compile(r"\$\{\s*([\w.\[\]]+)[^{}]*\}")
SAFE_PLACE = re.compile(r"(?i)(?:criterion\.condition|orderByClause|ew\.\w+|\w*(?:table|column|prefix|schema)\w*|_databaseId|(?:\w+\.)?(?:params\.)?dataScope)")
MYBATIS_GOOD = "WHERE name = #{name}  <!-- #{ }는 ? 자리로 따로 넘긴다 -->\n<!-- 정렬 열처럼 ${ }를 써야 하면 자바에서 허용 목록으로 고른 값만 넘긴다 -->"
MAPPER_NOTE = "MyBatis의 `${ }`는 값을 SQL 문장에 그대로 끼워 넣습니다."


def check_mapper(text) -> Problems:
    """MyBatis의 XML에서 `${ }`로 끼워 넣은 값."""
    out = Problems(text, "java")
    shown = re.sub(r"<!--(?:(?!<!--|-->).)*-->", lambda m: blank(m[0]), text, flags=re.S)
    fixed = set(re.findall(r"<bind\s+name=\"(\w+)\"\s+value=\"'[^\"]*'\"", shown)) | set(re.findall(r"<property\s+name=\"(\w+)\"", shown))
    for number, row in enumerate(shown.split("\n"), 1):
        for m in MYBATIS.finditer(row[:5000]):
            if not SAFE_PLACE.fullmatch(m[1]) and m[1] not in fixed:
                out.add("sqli", number, "중간", True, MYBATIS_GOOD)
    return out


PROPERTY = re.compile(r"[ \t]*([\w.\[\]-]+)[ \t]*[=:][ \t]*(.*)")
YAML_ROW = re.compile(r"( *)(?:- )?([\w.\[\]-]+|\"[^\"]+\"):(?:[ \t]+(.*))?$")
SETTINGS = [(re.compile(pattern), re.compile(value, re.I), key, severity, good) for pattern, value, key, severity, good in [
    (r"management\.endpoints\.web\.exposure\.include", r"\*", "actuator", "중간", "management.endpoints.web.exposure.include=health,info"),
    (r"management\.endpoint\.(?:heapdump|env|shutdown)\.(?:enabled|access)", r"true|unrestricted", "actuator", "중간", "management.endpoints.web.exposure.include=health,info"),
    (r"management\.endpoint\.(?:env|configprops)\.show-values", r"always", "actuator", "중간", "management.endpoint.env.show-values=never"),
    (r"server\.error\.include-stacktrace", r"always|on_trace_param|on_param", "errors", "중간", "server.error.include-stacktrace=never"),
    (r"spring\.h2\.console\.enabled", r"true", "h2", "중간", "spring.h2.console.enabled=false"),
    (r"spring\.h2\.console\.settings\.web-allow-others", r"true", "h2", "높음", "spring.h2.console.settings.web-allow-others=false"),
    (r"server\.servlet\.session\.cookie\.http-only", r"false", "cookie", "중간", "server.servlet.session.cookie.http-only=true\nserver.servlet.session.cookie.secure=true"),
]]
EASY_SECRET = re.compile(r"(?:^|\.)(?:password|passwd|secret|secret-key|jwt-secret|api-key|access-key|private-key|client-secret|token-secret)$")


def check_settings(text) -> Problems:
    """application.properties와 application.yml."""
    out, path = Problems(text, "java"), []
    dotted = not re.search(r"^[\w-]+:[ \t]*(?:#.*)?$", text, re.M)
    for number, row in enumerate(text.split("\n"), 1):
        if re.match(r"\s*[#!]", row):
            continue
        if dotted:
            m = PROPERTY.match(row[:2000])
            if not m:
                continue
            name, value = m[1], m[2].strip()
        else:
            m = YAML_ROW.match(row[:2000].rstrip())
            if not m:
                continue
            deep = len(m[1])
            path = [p for p in path if p[0] < deep] + [(deep, m[2].strip('"'))]
            name, value = ".".join(p[1] for p in path), re.sub(r"\s+#.*$", "", m[3] or "").strip()
        value = value.strip("\"'")
        for pattern, bad, key, severity, good in SETTINGS:
            if pattern.fullmatch(name) and bad.fullmatch(value):
                out.add(key, number, severity, good=good)
        last = name.rsplit(".", 1)[-1]
        if EASY_SECRET.search(name) and value and not value.startswith(("${", "ENC(", "{cipher}", "@", "<")) and (is_secret(last.replace("-", "_"), value) or len(value) >= 3 and not value.startswith("$")):
            out.secrets.add(value)
            out.add("secret", number, "높음", good=f"{name}=${{DB_PASSWORD}}  # 환경 변수에서 읽는다" if dotted else f"{last}: ${{DB_PASSWORD}}  # 환경 변수에서 읽는다")
    return out


def looks_like_settings(text) -> bool:
    return bool(re.search(r"^(?:spring|server|management)\.[\w.-]+[ \t]*=|^(?:spring|management):[ \t]*\n[ \t]+[\w-]+:", text, re.M))


def add(text: str, out: Problems):
    Spring(text, out)
