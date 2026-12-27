"""자바스크립트(Node), PHP, 자바 코드 검사: 함수에 넘기는 값을 떼어 내 바깥에서 온 값이 섞였는지 본다.

문법 전체를 읽지는 않으므로 파이썬 검사보다 거칠다. 변수 이름으로 흐름을 따라가고, 함수의 경계는 보지 않는다.
"""

import re
from bisect import bisect_left, bisect_right

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_owner import find_unowned_js
from lab.code_python import SQL
from lab.code_ssh import SPAWN, is_ssh, remote_calls, remote_words
from lab.pcap_base import SESSION_COOKIE

MAX_ARGS = 3000
PIECES = {
    "js": r"//[^\n]*|/\*.*?\*/|" r'"(?<!\\")(?:\\.|[^"\\\n])*"|' r"'(?<!\\')(?:\\.|[^'\\\n])*'|`(?<!\\`)(?:\\.|[^`\\])*`",
    "php": r"//[^\n]*|\#(?!\[)[^\n]*|/\*.*?\*/|" r'"(?<!\\")(?:\\.|[^"\\])*"|' r"'(?<!\\')(?:\\.|[^'\\])*'",
    "java": r"//[^\n]*|/\*.*?\*/|" r'"(?<!\\")(?:\\.|[^"\\\n])*"|' r"'(?<!\\')(?:\\.|[^'\\\n])*'",
    "cs": r"//[^\n]*|/\*.*?\*/|" r'"(?<!\\")(?:\\.|[^"\\\n])*"|' r"'(?<!\\')(?:\\.|[^'\\\n])*'",
    "go": r"//[^\n]*|/\*.*?\*/|" r'"(?<!\\")(?:\\.|[^"\\\n])*"|' r"'(?<!\\')(?:\\.|[^'\\\n])*'|`[^`]*`",
}
PIECES = {lang: re.compile(pattern, re.S) for lang, pattern in PIECES.items()}
SOURCE = {
    "js": r"\b(?:req|request|ctx|ctx\.request)\.(?:query|body|params|headers|cookies|url|originalUrl)\b",
    "php": r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['\"](?:HTTP_|REQUEST_URI|QUERY_STRING|PHP_SELF)|php://input",
    "java": r"\.get(?:Parameter|Header|QueryString|Cookies|InputStream|Reader)\s*\(",
}
SOURCE = {lang: re.compile(pattern) for lang, pattern in SOURCE.items()}
NAME = {"js": r"[A-Za-z_$][\w$]*", "php": r"\$[A-Za-z_]\w*", "java": r"[A-Za-z_]\w*"}
ASSIGN = {
    "js": r"(?:\b(?:const|let|var)\s+)?(?<![\w$.])([A-Za-z_$][\w$]*)\s*\+?=(?![=>])\s*",
    "php": r"(\$[A-Za-z_]\w*)\s*\.?=(?![=>])\s*",
    "java": r"(?:\b[A-Z][\w<>\[\]]{0,80}\s+)?(?<![\w.])([A-Za-z_]\w*)\s*\+?=(?!=)\s*",
}
ASSIGN = {lang: re.compile(pattern) for lang, pattern in ASSIGN.items()}
UNPACK = re.compile(r"\b(?:const|let|var)\s*\{([^{}]{1,500})\}\s*=\s*([^;\n]{1,300})")
MCP_TOOL = re.compile(r"\.(?:registerTool|tool)\s*\((?=\s*['\"`])")
MCP_TAKER = re.compile(r"(?:async\s*)?(?:\(\s*(?:\{([^{}]{1,500})\}|([\w$]{1,60}))[^()]{0,200}\)(?:\s*:[^={]{1,100})?\s*=>)")
# 이 함수를 거치면 그 쓰임새에서는 안전하다. 숫자로 바꾸면 어디서나 안전하다.
NUMBER = re.compile(r"^\s*(?:parseInt|parseFloat|Number|intval|floatval|Integer\.parseInt|Long\.parseLong|UUID\.fromString|"
                    r"absint|count|strlen|substr_count)\s*\([^;]*\)\s*$|^\s*(?:(?:Math\.)?(?:max|min)\s*\(\s*(?:-?\d{1,9}\s*,\s*)?){1,3}(?:\((?:int|integer|float)\)|(?:intval|parseInt|parseFloat|Number)\s*\()(?!.{0,300},\s*[$a-zA-Z])"
                    r"|^(?=[^*%-]{1,80}[*%-])[\s()$\w*%-]{3,120}$|^\s*\((?:int|integer|float|bool)\)|^\s*\+\s*req\b|\.length\s*$")
FROM_TABLE = re.compile(r"\s*(?:await\s+)?(?:[\w$]{1,60}\.){1,4}(?:(?:get|all|query|execute|one|oneOrNone|first)\s*\(\s*[\"'`]\s*(?:SELECT|WITH)\b|(?:findOne|findUnique|findFirst|findById|findByPk)\s*\()", re.I)
CLEAN = {
    "html": re.compile(r"\b(?:base64_encode|htmlspecialchars|htmlentities|escapeHtml|escapeHTML|sanitizeHtml|DOMPurify\.sanitize|forHtml|escapeHtml4|"
                       r"_\.escape|validator\.escape|strip_tags|esc_(?:html|attr|url|textarea|js|xml)\w{0,10}|wp_kses\w{0,20}|sanitize_(?:key|html_class|url))\s*\("),
    "cmd": re.compile(r"\b(?:escapeshellarg)\s*\("),
    "path": re.compile(r"\b(?:basename|path\.basename)\s*\("),
    "url": re.compile(r"\b(?:encodeURIComponent|urlencode|rawurlencode)\s*\("),
    "head": re.compile(r"\b(?:filter_var|filter_input|preg_replace|str_i?replace|sanitize_\w{1,30}|urlencode|base64_encode|mb_encode_mimeheader)\s*\("),
    "nosql": re.compile(r"\bString\s*\(|\.toString\s*\("),
    "sql": re.compile(r"\b(?:mysqli_real_escape_string|real_escape_string|quote|mysql\.escape|connection\.escape|pool\.escape)\s*\("),
}

# (문제, 함수 이름, 몇 번째 값(None이면 전부), 쓰임새, 모르는 값도 알릴지)
CALLS = {
    "js": [
        ("sqli", r"\.(?:query|execute|raw|prepare|\$queryRawUnsafe|\$executeRawUnsafe)", 0, "sql", True),
        ("cmdi", r"(?<![\w.$])(?:exec|execSync)|\b(?:child_process|cp|childProcess)\.(?:exec|execSync)", 0, "cmd", True),
        ("code", r"(?<![\w.$])eval|\bnew\s+Function|\bvm\.runIn(?:New|This)Context", None, "", True),
        ("code", r"\bmath(?:js)?\.eval(?:uate)?", 0, "", False),
        ("deserialize", r"\bserialize\.unserialize|(?<![\w.$])unserialize", 0, "", True),
        ("xss", r"\bres(?:ponse)?(?:\.status\s*\(\s*\d+\s*\))?\.(?:send|write|end)", 0, "html", False),
        ("redirect", r"\bres(?:ponse)?\.redirect", -1, "url", False),
        ("traversal", r"\.sendFile|\.download|\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync)", 0, "path", False),
        ("ssrf", r"(?<![\w.$])(?:fetch|axios|got|needle)|\b(?:axios|got|http|https|superagent|needle|request)\.(?:get|post|put|request)", 0, "", False),
        ("nosql", r"\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments)", 0, "nosql", False),
    ],
    "php": [
        ("sqli", r"->\s*(?:query|exec|prepare|multi_query)|(?<![\w>$])(?:mysql_query|pg_query)", 0, "sql", True),
        ("sqli", r"(?<![\w>$])mysqli_(?:query|multi_query|prepare)", 1, "sql", True),
        ("cmdi", r"(?<![\w>$:])(?:exec|shell_exec|system|passthru|popen|proc_open)", 0, "cmd", True),
        ("code", r"(?<![\w>$:])(?:eval|assert|create_function)", None, "", True),
        ("deserialize", r"(?<![\w>$:])unserialize", 0, "", True),
        ("traversal", r"(?<![\w>$:])(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents|scandir)", 0, "path", False),
        ("upload", r"(?<![\w>$:])move_uploaded_file", 1, "", False),
        ("ssrf", r"(?<![\w>$:])curl_init", 0, "", False),
        ("mailhead", r"(?<![\w>$:])(?:mb_send_)?mail", 3, "head", False),
    ],
    "java": [
        ("sqli", r"\.(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|queryForObject|queryForList)", 0, "sql", True),
        ("cmdi", r"\.exec|\bnew\s+ProcessBuilder", None, "cmd", True),
        ("xss", r"(?:getWriter\s*\(\s*\)|(?<!System\.)\bout|\bwriter)\.(?:print|println|write)", 0, "html", False),
        ("redirect", r"\.sendRedirect", 0, "url", False),
        ("traversal", r"\bnew\s+(?:File|FileInputStream|FileReader|FileOutputStream)|\bPaths\.get|\bPath\.of", None, "path", False),
        ("ssrf", r"\bnew\s+URL|\bURI\.create", 0, "", False),
    ],
}
CALLS = {lang: [(key, re.compile(rf"(?:{pattern})\s*\("), *rest) for key, pattern, *rest in rows] for lang, rows in CALLS.items()}

# 모양만으로 알 수 있는 것: (문제, 심각도, 모양)
SHAPES = {
    "js": [
        ("tls", "중간", r"(?<!\.)rejectUnauthorized\s*:\s*false\b|\brejectUnauthorized\s*=\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]{0,2}\s*=\s*[\"']?0"),
        ("weakkey", "높음", r"\bjwt\.(?:sign|verify)\([^,\n]{1,200},\s{0,9}([\"'])[^\"'\n]{1,31}\1"),
        ("jwt", "높음", r"algorithms?\s*:\s*\[?\s*[\"']none[\"']"),
        ("cors", "중간", r"\bcors\s*\(\s*\{(?=[^}]{0,300}credentials\s*:\s*true)(?=[^}]{0,300}origin\s*:\s*(?:true|[\"']\*[\"']))"),
        ("cookie", "중간", r"httpOnly\s*:\s*false"),
        ("mass", "중간", r"Object\.assign\s*\(\s*(?!\{)[\w.$]+\s*,\s*req\.body\s*[,)]|\bnew\s+[A-Z]\w*\s*\(\s*req\.body\s*\)|"
                       r"\.(?:create|insertOne|insertMany|update|updateOne|updateMany|replaceOne|findOneAndUpdate|findByIdAndUpdate)\s*\((?:[^()]{0,100},)?\s*(?:\{\s*\$set\s*:\s*|\.\.\.)?req\.body\s*[,)}]"),
        ("proto", "중간", r"\b(?:_|lodash|\$)\.(?:merge|defaultsDeep|extend)\s*\([^;]{0,200}\breq\.(?:body|query)\b"),
        ("nosql", "중간", r"\$where[\"']?\s*:\s*(?:`[^`]{0,500}?\$\{|[\"'][^\n]{0,300}?[\"']\s*\+)"),
        ("token", "중간", r"(?i:token|secret|session|otp|nonce|password)\w{0,20}\s*[:=][^;\n]{0,80}Math\.random\s*\("),
        ("errors", "중간", r"\bres(?:\.status\s*\(\s*\d+\s*\))?\.(?:send|json|end)\s*\([^;\n]{0,80}\.stack\b"),
    ],
    "php": [
        ("debug", "중간", r"display_errors[\"']?\s*,\s*[\"']?(?:1|on|true)\b"),
        ("tls", "중간", r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:,|=>)\s*(?:0|false)\b|[\"']verify_peer(?:_name)?[\"']\s*=>\s*(?:0|false)\b"),
        ("token", "중간", r"(?i:token|secret|session|otp|nonce|password)\w{0,20}\s*=[^;\n]{0,80}\b(?:rand|mt_rand|uniqid)\s*\("),
        ("mass", "중간", r"\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    ],
    "java": [
        ("deserialize", "중간", r"\bnew\s+ObjectInputStream\s*\("),
        ("token", "중간", r"(?i:token|secret|session|otp|nonce|password)\w{0,20}\s*=[^;\n]{0,80}(?:new\s+Random\s*\(|Math\.random\s*\()"),
        ("csrf", "낮음", r"\.csrf\s*\(\s*\)\s*\.disable\s*\(|csrf\s*->\s*csrf\.disable\s*\(|AbstractHttpConfigurer::disable"),
    ],
}
SHAPES = {lang: [(key, severity, re.compile(pattern, re.I if lang == "php" else 0)) for key, severity, pattern in rows]
          for lang, rows in SHAPES.items()}
HASHES = re.compile(r"\b(?:md5|sha1|hash|crc32)\s*\(|createHash\s*\(|MessageDigest\.getInstance\s*\(", re.I)
FAST_HASH = re.compile(r"\b(?:md5|sha-?1|sha-?256|sha-?512)\b", re.I)
SECRET_LINE = re.compile(r"""([\w$-]{1,60})["']?\]?\s{0,9}(?::|=>|=)\s{0,9}["']([^"'\n]{6,300})["']|"""
                         r"""\bdefine\s*\(\s*["'](\w{1,60})["']\s*,\s*["']([^"'\n]{6,300})["']""")
# 'password' => 'required|min:8'처럼 라라벨의 검증 규칙이나 형 변환을 적은 것
RULE_WORD = re.compile(r"(?:required\w*|nullable|sometimes|filled|present|bail|confirmed|string|current_password|hashed|encrypted|min|max|same|different|exclude\w*)(?:[|:,]|$)")
# 비밀 값이 아니라 그 값을 담는 곳의 이름을 적은 상수: ENV_API_KEY = "SHOP_API_KEY"
NAME_OF = re.compile(r"(?:ENV|KEY|ACTION|HEADER|PARAM|FIELD|PROP|PROPERTY|CLAIM|COLUMN|EXTRA|ARG|PREF|METHOD|GET|REQUEST|BUNDLE)_")
FIXED_HOST = re.compile(r"\s*\{(?=[^{}]{0,400}?(?:\bhost(?:name)?\s*:\s*(?:[\"'][\w.-]+[\"']|process\.env\.\w+|[A-Z][A-Z_\d]+\b)|\.\.\.[A-Z][A-Z_\d]+\b))(?![^{}]{0,400}?\b(?:(?:url|baseURL)\s*:|host(?:name)?\s*:\s*(?:req|request|ctx)\b))")  # http.request에서 접속할 곳은 host가 정하고 path는 바꾸지 못한다
FIXED_START = re.compile(r"""^\s*["'`](?:/[^/\\"'`$]|https?://[^/"'`$]+/|Location:\s*(?:/[^/\\"'$]|https?://[^/"'$]+/))""", re.I)


# 셸을 직접 부르고 명령을 글로 넘기는 곳: spawn("sh", ["-c", 명령]). PowerShell과 cmd는 뒤의 인자까지 모두 이어서 읽는다
SHELL_CALLS = [
    (re.compile(r"\b(?:execFile|spawn)(?:Sync)?\s*\(\s*[\"'`](?:[^\"'`\n]{0,60}/)?(?:ba|z|da)?sh[\"'`]\s*,\s*\[\s*[\"'`]-[a-z]{0,4}c[\"'`]\s*,"), False),
    (re.compile(r"\b(?:execFile|spawn)(?:Sync)?\s*\(\s*[\"'`](?:[^\"'`\n]{0,60}[/\\])?(?:powershell|pwsh|cmd)(?:\.exe)?[\"'`]\s*,\s*\[\s*(?:[\"'`][/-]?\w{1,20}[\"'`]\s*,\s*){0,6}[\"'`](?:-command|-c|/[ck])[\"'`]\s*,", re.I), True),
]


def split_args(text, start):
    """여는 괄호 다음부터 짝이 맞는 닫는 괄호까지를 쉼표로 나눈다. 글자 안의 괄호와 쉼표는 세지 않는다."""
    depth, quote, pieces, begin = 1, "", [], start
    pos, end = start, min(len(text), start + MAX_ARGS)
    while pos < end:
        c = text[pos]
        if quote:
            if c == "\\":
                pos += 1
            elif c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if not depth:
                break
        elif c == "," and depth == 1:
            pieces.append(text[begin:pos])
            begin = pos + 1
        pos += 1
    return [p for p in [*pieces, text[begin:pos]] if p.strip()]


def blank(text) -> str:
    return re.sub(r"[^\n]", " ", text)


def drop_comments(text, lang) -> str:
    """주석을 같은 길이의 빈칸으로 바꿔 줄 번호를 지킨다."""
    return PIECES[lang].sub(lambda m: m.group() if m.group()[0] in "\"'`" else blank(m.group()), text)


def clean_java(text) -> str:
    """주석을 지우고, 여러 줄 글자(text block)는 길이가 같은 한 줄 글자로 바꾼다."""
    if '"""' in text:
        text = re.sub(r'"""[ \t]*\n((?:(?!""").)*)"""', lambda m: '"' + " " * (len(m[0]) - len(m[1]) - 5) + re.sub(r"[\"\\\n]", " ", m[1]) + '   "', text, flags=re.S)
    return drop_comments(text, "java")


HEREDOC = re.compile(r"<<<[ \t]*([\"']?)([A-Za-z_]\w*)\1[ \t]*\n")


def clean_php(text) -> str:
    """길이를 바꾸지 않고 PHP 코드만 남긴다. `<?php ?>` 바깥의 HTML과 주석은 지우고, 여러 줄 글자(heredoc)는 따옴표로 감싼 글자로 바꾼다."""
    if re.search(r"<\?(?:php|=)", text):
        out, at = [], 0
        for m in re.finditer(r"<\?(?:php|=)?", text):
            if m.start() < at:
                continue
            end = text.find("?>", m.end())
            end = end if end >= 0 else len(text)
            out += [blank(text[at:m.start()]), text[m.start():end]]
            at = end
        text = "".join([*out, blank(text[at:]) if text[at:at + 2] != "?>" else "?>" + blank(text[at + 2:])])
    if "<<<" in text:
        ends = {}
        for m in re.finditer(r"^[ \t]*([A-Za-z_]\w*)\b", text, re.M):
            ends.setdefault(m[1], []).append(m)
        out, at = [], 0
        for m in HEREDOC.finditer(text):
            rows = ends.get(m[2], [])
            place = bisect_left(rows, m.end(), key=lambda row: row.start())
            if m.start() < at or place == len(rows):
                continue
            quote, end = "'" if m[1] == "'" else '"', rows[place]
            inside = re.sub(r"[\"'\\]", " " if quote == "'" else "'", text[m.end():end.start()])
            out += [text[at:m.start()], quote + blank(m[0][1:]), inside, end[0][:-1].replace(end[1][:-1], " " * (len(end[1]) - 1)) + quote]
            at = end.end()
        text = "".join([*out, text[at:]])
    return drop_comments(text, "php")


# 배열에서 고르는 데 쓴 값은 결과에 섞이지 않는다: $pages[$_GET['next']]
PHP_MADE = re.compile(r"\$_FILES\s{0,2}\[[^\]\n]{1,40}\]\s{0,2}\[['\"](?:tmp_name|size|error)['\"]\]")  # 사람이 아니라 PHP가 정하는 값
PICK = re.compile(r"(\$(?!_)\w+|\]|::[A-Z_\d]+)\[[^\[\]]{0,200}(?:\[[^\[\]]{0,100}\][^\[\]]{0,100}){0,3}\]")


TAGGED = re.compile(r"(?<![\w$])(?:\w{0,30}[sS]ql|SQL|Prisma\.sql)(?:<[^<>`]{0,100}>)?`(?:\\.|[^`\\])*`")  # 값을 따로 넘기는 태그 템플릿


# 묻기만 하고 내보내지 않는 값: isset($a[0]), 'x' === $a, $a ? 'b' : 'c'의 $a. `$a ?: 'b'`는 $a를 내보내므로 뺀다.
ASKED = re.compile(r"\b(?:isset|empty)\s*\([^()]{0,300}\)|(?:'[^'\n]{0,60}'|\w{1,40})\s*[!=]==?\s*\$\w{1,40}(?:\[[^\[\]]{0,80}\])?(?=\s*[?)&|])|"
                   r"\$\w{1,40}(?:\[[^\[\]]{0,80}\])?\s*(?:[!=]==?\s*(?:'[^'\n]{0,60}'|\w{1,40})\s*)?\?(?![:?>-])")
VERIFIED = re.compile(r"\b(?:jwt|jsonwebtoken|JWT)\.verify\s*\(")
BUILT_HTML = re.compile(r"(?:(?<![=!<>])\.?=(?![=>])|\breturn\b)\s*([^;]{1,2000});")  # 나중에 내보내려고 모아 두는 HTML
TAG_TEXT = re.compile(r"[\"'][^\"'<]{0,200}</?[a-zA-Z][\w-]{0,20}[\s>/]")
SWAPPED = re.compile(r"\b(?:str_i?replace|preg_\w+|str\w*pos|explode|substr_count|in_array)\s*\(\s*(?:\"[^\"]*\"|'[^']*')")
GUESSED = re.compile(r"(?<![\w$>])(?:time|microtime|rand|mt_rand|uniqid)\s*\(")  # 맞힐 수 있는 값
PHP_FUNCTION = re.compile(r"(?<![\w$>])function\s+&?\s*\w+\s*\(")


def php_scopes(text) -> list[tuple[int, str]]:
    """변수를 함께 쓰는 덩어리: [(시작 위치, 코드)]. 맨 앞은 함수 바깥이다. 이름 없는 함수는 바깥 함수에 그대로 둔다."""
    bare = PIECES["php"].sub(lambda m: re.sub(r"[^\n]", "_", m.group()), text)
    ends, opened = {}, []
    for m in re.finditer(r"[{}]", bare):
        if m.group() == "{":
            opened.append(m.start())
        elif opened:
            ends[opened.pop()] = m.end()
    spots, body, first = [], None, True
    for m in PHP_FUNCTION.finditer(bare):
        if first or body and body.start() < m.end():  # 앞에서 찾은 자리가 아직 뒤에 있으면 다시 찾지 않는다
            body, first = re.compile(r"[{;]").search(bare, m.end()), False
        if body and body.group() == "{" and (not spots or m.start() >= spots[-1][1]):
            spots.append((m.start(), ends.get(body.start(), len(text))))
    outside, at = [], 0
    for start, end in spots:
        outside += [text[at:start], re.sub(r"[^\n]", " ", text[start:end])]
        at = end
    return [(0, "".join(outside) + text[at:]), *((start, text[start:end]) for start, end in spots)]


class Checker:
    def __init__(self, text, lang):
        self.lang, self.out = lang, Problems(text, lang)
        self.text = clean_php(text) if lang == "php" else clean_java(text) if lang == "java" else drop_comments(text, lang)
        self.source = SOURCE[lang]
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.name = re.compile(r"(?<![\w$.>])" + NAME[lang])
        # 바깥에서 온 변수 → 이미 처리한 쓰임새, SQL 문장을 담은 변수, 숫자만 담는 변수
        self.hot, self.sql, self.numbers, self.shift = {}, set(), set(), 0
        whole, outside = self.text, {}
        for self.shift, self.text in php_scopes(whole) if lang == "php" else [(0, whole)]:
            shared = re.findall(r"\$\w+", " ".join(re.findall(r"(?<![\w$])global\s+([^;]{1,500});", self.text))) if self.shift else []
            self.hot, self.sql = {name: outside[name] for name in shared if name in outside}, set()
            self.follow()
            self.calls()
            outside = outside if self.shift else self.hot
        self.shift, self.text = 0, whole
        self.shapes()

    def line(self, position):
        return bisect_right(self.starts, self.shift + position)

    def live(self, text):
        """글자로 적힌 부분을 지우고, 변수로 바뀌는 부분만 남긴다."""
        def keep(match):
            word = match.group()
            if self.lang == "js" and word[0] == "`":
                return "''" + " ".join(f"+({part})" for part in re.findall(r"\$\{([^{}]*)\}", word))
            if self.lang == "php" and word[0] == '"':
                inside = re.findall(r"\{?(\$[A-Za-z_]\w*(?:\[[^\]\"]*\]|->\w+)?)", word)
                return "''" + "".join(f" . {part}" for part in inside)
            return "''"
        if self.lang == "js" and "`" in text:
            text = TAGGED.sub("0", text)
        if self.lang == "js" and "[" in text:
            text = re.sub(r"(?<=[\w$)])\[[^\[\]`]{1,200}\]", "", text)  # 표[입력값]은 표에 적힌 값이다
        return PIECES[self.lang].sub(keep, text)

    def level(self, text, kind="") -> int:
        """2: 사용자가 보낸 값이 섞임, 1: 어디서 왔는지 모르는 값을 이어 붙임, 0: 고정된 값."""
        if NUMBER.search(text):
            return 0
        # 처리한 부분은 빼고 나머지를 본다.
        if kind in CLEAN:
            for match in reversed(list(CLEAN[kind].finditer(text))):
                size = sum(len(a) + 1 for a in split_args(text, match.end()))
                text = text[:match.start()] + "0" + text[match.end() + size:]
        if self.lang == "js" and "verify" in text:
            for match in reversed(list(VERIFIED.finditer(text))):  # 서명을 확인한 토큰에서 나온 값
                text = text[:match.start()] + "0" + text[match.end() + sum(len(a) + 1 for a in split_args(text, match.end())):]
        if self.lang == "php":
            text = ASKED.sub("0", PICK.sub(r"\1[0]", PHP_MADE.sub("0", text)))
        source = self.source.search(text)
        live = self.live(text)
        if source and (self.lang != "js" or SOURCE["js"].search(live)):
            return 2
        names = [n for n in self.name.findall(live)]
        if any(n in self.hot and kind not in self.hot[n] for n in names):
            return 2
        glue = {"js": r"''\s*\+|\+\s*''", "php": r"''\s*\.|\.\s*''", "java": r"''\s*\+|\+\s*''"}[self.lang]
        moving = [n for n in names if n not in self.hot and n not in self.numbers and not n.isupper()]
        return 1 if moving and re.search(glue, live) else 0

    def follow(self):
        rows = [(m.group(1), self.text[m.end():m.end() + MAX_ARGS]) for m in ASSIGN[self.lang].finditer(self.text)]
        rows = list(dict.fromkeys((name, self.until_end(rest)) for name, rest in rows))
        self.numbers = {name for name, right in rows if NUMBER.search(right)} - {
            name for name, right in rows if not NUMBER.search(right)}
        if self.lang == "js":
            typed = dict.fromkeys(re.findall(r"([\w$]+)\??\s*:\s*number\b(?!\s*[|\[])", self.text))
            self.numbers |= set(typed) - set(re.findall(r"([\w$]+)\??\s*:\s*(?:string|any|unknown)\b", self.text))
            for inside, right in UNPACK.findall(self.text):
                if SOURCE["js"].search(right):
                    for part in inside.split(","):
                        name = re.split(r"[:=]", part.replace("...", ""))
                        self.hot[(name[1] if ":" in part and len(name) > 1 else name[0]).strip()] = frozenset()
            if "modelcontextprotocol" in self.text or "fastmcp" in self.text:
                for m in MCP_TOOL.finditer(self.text):  # AI가 부르는 도구. 인자는 AI가 읽은 글에 따라 바뀐다
                    whole = ",".join(split_args(self.text, m.end()))
                    if taker := MCP_TAKER.search(whole):
                        fixed = set(re.findall(r"([\w$]+)\s*:\s*(?:z|zod)\.(?:number|int|boolean|enum|literal|uuid|coerce)\b", whole[:taker.start()]))
                        self.numbers |= set(re.findall(r"([\w$]+)\s*:\s*(?:z|zod)\.(?:coerce\.)?(?:number|int)\b", whole[:taker.start()]))
                        names = [re.split(r"[:=]", part.replace("...", "")) for part in (taker[1] or taker[2]).split(",")]
                        self.hot.update({(n[1] if len(n) > 1 else n[0]).strip(): frozenset() for n in names if n[0].strip() not in fixed})
        for _ in range(4):  # 변수에서 변수로 옮겨 가는 것을 몇 번 따라간다
            before = dict(self.hot)
            for name, right in rows:
                if self.level(right) == 2:
                    done = frozenset(kind for kind in CLEAN if self.level(right, kind) < 2)
                    if self.lang == "js" and FROM_TABLE.match(right):  # 받은 값으로 찾은 줄. 파일 이름은 서버가 정해 둔 것이다
                        done |= {"path"}
                    self.hot[name] = self.hot[name] & done if name in self.hot else done
                    if SQL.search(right):
                        self.sql.add(name)
            if before == self.hot:
                break

    def until_end(self, text):
        """이 문장의 끝까지. 세미콜론이 없으면 줄이 이어지는지 본다."""
        out, rows = [], text.split("\n")[:15]
        for row, after in zip(rows, [*rows[1:], ""]):
            bare = PIECES[self.lang].sub("''", row)
            if ";" in bare:
                same = PIECES[self.lang].sub(lambda m: "x" * len(m.group()), row)
                out.append(row[:same.index(";")])
                break
            out.append(row)
            goes_on = re.search(r"[+(\[{,.?:&|=]\s*$", bare) or re.match(r"\s*[+.?:&|]", after)
            if self.lang == "js" and not goes_on and row.count("`") % 2 == 0:
                break
        return "\n".join(out)

    def remote(self, start, words):
        if self.level(",".join(words), "cmd") == 2:
            self.report("sshcmd", start, 2, False)

    def calls(self):
        for key, pattern, index, kind, unsure in CALLS[self.lang]:
            for match in pattern.finditer(self.text):
                before = self.text[max(0, match.start() - 20):match.start()]
                if re.search(r"\bfunction\s+$", before):
                    continue
                if key == "ssrf" and self.lang == "java" and re.search(r"\b(?:setL|l)ocation\s*\(\s*$", before):
                    continue  # 응답의 Location 머리글에 넣는 주소
                args = split_args(self.text, match.end())
                if key == "sqli" and self.lang == "js" and args:  # 직접 만든 이스케이프 함수를 거친 부분만 뺀다
                    args[0] = re.sub(r"(?i)\$\{\s*(?:\w+\.){0,5}(?:sanitiz|escape)\w*\([^{}]*\)\s*\}", "", args[0])
                if not args or index is not None and index >= len(args):
                    continue
                if key == "traversal" and re.match(r"\s*[\"']php://(?:input|stdin|output|memory|temp)\b", args[0]):
                    continue  # 파일이 아니라 요청의 본문
                value = ",".join(args) if index is None else args[index]
                if key == "cmdi" and "ProcessBuilder" in match[0]:
                    each = split_args(self.text, match.end() + inside.end()) if (inside := re.match(r"\s*(?:(?:List|Arrays)\s*\.\s*(?:of|asList)|new\s+String\s*\[\s*\])\s*[({]", args[0])) else args
                    if each and is_ssh(each[0]):
                        self.remote(match.start(), remote_words(each[1:]))
                if key == "cmdi" and "ProcessBuilder" in match[0] and not re.search(r"\"(?:sh|bash|/bin/(?:ba)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)\"", value):
                    value = re.sub(r"^\s*(?:List\s*\.\s*of|Arrays\s*\.\s*asList)\s*\(\s*(\"[^\"]{0,200}\")\s*,.*", r"\1", args[0], flags=re.S)  # 인자를 따로 넘기면 셸이 읽지 않는다
                if key == "cmdi" and match[0].startswith("proc_open") and (first := re.match(r"\s*(?:array\s*\(|\[)\s*(\"[^\"$]{0,200}\"|'[^']{0,200}')\s*,", args[0])) and not re.search(r"[\"'](?:/bin/)?(?:ba|da)?sh[\"']", args[0]):
                    value = first[1]  # 배열로 넘기면(PHP 7.4부터) 셸을 거치지 않는다
                if key == "nosql" and ("=>" in value or re.search(r"\bfunction\b", value)):
                    continue  # 배열의 find
                if key == "nosql" and self.lang == "js" and (re.search(r"\bwhere\s*:", ",".join(args)) or re.search(r"(?i)service$", before)):
                    continue  # Sequelize나 Prisma처럼 SQL을 쓰는 모델, 직접 만든 서비스
                if key == "nosql":
                    value = re.sub(r"\breq\.params(?:\.\w+|\[['\"]\w+['\"]\])", "''", value)  # 주소의 칸은 늘 글자다
                    value = re.sub(r"([{,]\s*)[\w$]+\s*:", r"\1", value)  # { id: ... }의 id는 변수가 아니라 항목 이름
                if key == "traversal" and self.lang == "js" and len(args) == 1 and "writeFile" in match[0]:
                    continue  # 이미 연 파일에 내용을 쓴다. 인자가 경로가 아니다
                if key == "traversal" and any(re.search(r"\broot\s*:", a) for a in args[1:]):
                    continue
                if key == "xss" and self.lang == "js" and re.match(r"\s*[{\[]", value):
                    continue  # Express는 객체를 JSON으로 보낸다
                if key == "mailhead" and re.match(r"\s*(?:\[|array\s*\()", value):
                    continue  # 배열로 넘기면 PHP가 줄바꿈이 든 값을 거절한다
                if key == "ssrf" and self.lang == "js" and FIXED_HOST.match(value):
                    continue
                if key in ("redirect", "ssrf") and (FIXED_START.match(value) or self.lang == "js" and re.match(r"\s*`(?:\.?/[^/$]|\./|\$\{[A-Z][A-Z_\d]+\})", value)):
                    continue
                if key == "deserialize" and len(args) > 1 and re.search(r"allowed_classes[\"']\s*=>\s*false\b", args[1]):
                    continue
                if key == "sqli" and self.lang == "php":
                    value = self.without_prepared(value)
                level = self.level(value, kind)
                if match.group().startswith("assert") and re.search(r"\binstanceof\b|[!=]=|[<>]|\bis_\w+\(|^\s*!", value):
                    continue
                if key == "sqli" and not SQL.search(value) and value.strip() not in self.sql:
                    continue
                if key == "cmdi" and self.lang == "java" and match.group().startswith("new") and level < 2:
                    continue
                if key in ("code", "deserialize") and level == 0 and self.name.search(self.live(value)):
                    level = 1
                self.report(key, match.start(), level, unsure)
        for call, at in remote_calls(self.lang, self.text):
            for m in call.finditer(self.text):
                self.remote(m.start(), split_args(self.text, m.end())[at:at + 1])
        if self.lang == "js":
            for m in SPAWN.finditer(self.text):
                self.remote(m.start(), remote_words(split_args(self.text, m.end())))
            for pattern, whole in SHELL_CALLS:
                for m in pattern.finditer(self.text):
                    rest = split_args(self.text, m.end())
                    self.report("cmdi", m.start(), self.level(",".join(rest) if whole else "".join(rest[:1]), "cmd"), False)
        if self.lang == "php":
            for match in BUILT_HTML.finditer(self.text):
                made = re.split(r"\bor\s+die\b", (split_args(match.group(1) + ")", 0) or [""])[0])[0]
                if TAG_TEXT.search(made) and TAG_TEXT.search(SWAPPED.sub("", made)) and self.level(made, "html") == 2:
                    self.out.add("xss", self.line(match.start(1)), "중간")
            for match in re.finditer(r"(?<![\w$>'\"])(?:echo|print)\b([^;]{1,1000})|<\?=(.{1,1000}?)(?:\?>|;)", self.text, re.S):
                for part in re.split(r"(?<!\w),(?![^()]*\))", match.group(1) or match.group(2)):
                    self.report("xss", match.start(), self.level(part, "html"), False)
            for match in re.finditer(r"(?<![\w$>'\"])(?:include|require)(?:_once)?\b([^;]{1,500});", self.text):
                self.report("traversal", match.start(), self.level(match.group(1), "path"), False)
            for match in re.finditer(r"(?<![\w$>])header\s*\(\s*([\"']Location:[^;]{1,500});", self.text, re.I):
                if not FIXED_START.match(match.group(1)):
                    self.report("redirect", match.start(), self.level(match.group(1), "url"), False)

    def without_prepared(self, text):
        """안쪽의 `->prepare(...)`는 따로 살펴보므로 빼고, 워드프레스가 정한 표 이름($wpdb->posts)은 값으로 치지 않는다."""
        for match in reversed(list(re.finditer(r"\$\w{1,40}\s*->\s*prepare\s*\(", text))):
            size = sum(len(a) + 1 for a in split_args(text, match.end()))
            text = text[:match.start()] + "0" + text[match.end() + size:]
        return re.sub(r"\$wpdb->\w{1,60}\b(?!\s*\()", "0", text)

    def report(self, key, position, level, unsure):
        if level == 2:
            self.out.add(key, self.line(position), "높음")
        elif level == 1 and unsure:
            self.out.add(key, self.line(position), "중간", unsure=True)

    def shapes(self):
        for key, severity, pattern in SHAPES[self.lang]:
            for match in pattern.finditer(self.text):
                if key == "mass" and re.search(r"create(?:Hmac|Hash|Sign|Verify)\s*\([^()\n]{0,100}\)\s*\Z", self.text[max(0, match.start() - 200):match.start()]):
                    continue  # 본문으로 서명을 만드는 update다
                self.out.add(key, self.line(match.start()), severity)
        for match in HASHES.finditer(self.text):
            line = self.text[match.start():].split(";", 1)[0][:300]
            if self.lang == "java" and re.match(r"\w+\s*\(\s*(?:final\s+)?(?:String|byte\[\]|char\[\])\s+\w", line):
                continue  # 함수를 만드는 줄
            if FAST_HASH.search(line) and PASSWORD_WORD.search(re.sub(r"\$|_", " ", line)):
                self.out.add("storage", self.line(match.start()), "중간")
        if self.lang == "php":
            weak = {name for name, right in re.findall(r"(\$\w{1,60})(?:\[[^\[\]\n]{0,80}\])?\s*=(?![=>])\s*([^;\n]{1,300})", self.text) if GUESSED.search(right)}
            weak |= set(re.findall(r"(\$\w{1,60})(?:\[[^\[\]\n]{0,80}\])?\s*\+\+", self.text))
            for match in re.finditer(r"(?<![\w$>:])setcookie\s*\(", self.text):
                args = split_args(self.text, match.end())
                if len(args) > 1 and re.search(r"sess|token|auth", args[0], re.I) and (GUESSED.search(args[1]) or weak & set(re.findall(r"\$\w+", args[1]))):
                    self.out.add("token", self.line(match.start()), "중간")
        if self.lang == "js":
            for position in find_unowned_js(self.text, split_args, self.live):
                self.out.add("owner", self.line(position), "중간")
            for match in re.finditer(r"\bres\.cookie\s*\(", self.text):
                args = split_args(self.text, match.end())
                if args and SESSION_COOKIE.search(args[0]) and len(args) in (2, 3) and "httpOnly" not in args[-1]:
                    if len(args) == 2 or args[2].lstrip().startswith("{"):
                        self.out.add("cookie", self.line(match.start()), "중간")
        if self.lang == "java":
            for at in open_xml(self.text):
                self.out.add("xxe", self.line(at), "중간")
        for match in SECRET_LINE.finditer(self.text):
            name, value = match.group(1) or match.group(3), match.group(2) or match.group(4)
            if is_secret(name.lstrip("$"), value) and not (self.lang == "php" and RULE_WORD.match(value)) and not NAME_OF.match(name):
                self.out.add("secret", self.line(match.start()), "높음")


def check(text: str, lang: str) -> Problems:
    return Checker(text, lang).out


XML_MADE = re.compile(r"(?:\b(\w{1,60})\s{0,3}=\s{0,3})?\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(")
XML_SHUT = re.compile(r"disallow-doctype-decl|ACCESS_EXTERNAL_DTD|SUPPORT_DTD|external-general-entities")


def open_xml(text):
    """바깥 개체를 막지 않은 채 XML을 읽는 자리들. 자바와 코틀린이 함께 쓴다."""
    guarded = XML_SHUT.search(text)
    for match in XML_MADE.finditer(text):
        # 같은 파일의 다른 곳을 막았다고 이곳까지 막힌 것은 아니다. 다만 다른 함수에 넘겨 막는 모양은 믿어 준다
        after = text[match.end():match.end() + 1500]
        used = re.search(rf"\b{match[1]}\.(?:newDocumentBuilder|newSAXParser|createXML\w{{0,20}})\(", after) if match[1] else None
        if not guarded or used and not XML_SHUT.search(after[:used.start()]) and not re.search(rf"\(\s*{match[1]}\s*[,)]", after[:used.start()]):
            yield match.start()
