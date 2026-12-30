"""루비(Rails, Sinatra) 코드와 ERB 화면 검사: 함수 하나씩 떼어, 요청에서 온 값이 위험한 함수에 닿는지 본다.

문법 전체를 읽지는 않는다. 같은 파일의 짧은 함수가 돌려주는 값까지만 따라가고, 다른 함수가 돌려준 값은 모르는 것으로 둔다.
다른 사이트로의 이동과 `order`를 막는 기본값은 2026-12-26에 Rails 7.2의 소스에서 확인했다.
"""

import re
from bisect import bisect_right

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_go import drop_calls
from lab.code_other import MAX_ARGS
from lab.code_owner import find_unowned_ruby, rails_guards
from lab.code_python import SQL
from lab.code_ssh import is_ssh, remote_calls, remote_words
from lab.pcap_base import SESSION_COOKIE

CLOSE = {"(": ")", "[": "]", "{": "}", "<": ">"}
START = re.compile(r"""^=begin\b|\#|["'`]|<<[~-]?(["'`]?)([A-Z_a-z]\w*)\1|%[wWiIqQxr]?[^\w\s=]|/|\n|\$[!@&~'`"/;,.<>_0-9*$?:]|\?["'`#/](?!\w)|^__END__$""", re.M)
VALUE_NEXT = re.compile(r"(?:^|[(\[{,=~!|&;:?<>+*%-]|\b(?:if|unless|when|and|or|not|return|elsif|while|until|puts|in|then|do|split|match|match\?|scan|gsub|sub|assert_match))\s*$")
STRING = re.compile(r'"[^"\n]*"')
WEB = re.compile(r"\bclass\s+[\w:]*Controller\b|<\s*(?:[\w:]*Controller|Sinatra::\w+|Grape::API|Roda)\b|\brequire\s+\"sinatra|\bActionController::")
SINATRA = re.compile(r"\brequire\s+\"sinatra|<\s*Sinatra::")
REQUEST = re.compile(r"\brequest\.(?:params|query_string|query_parameters|request_parameters|GET|POST|path|path_info|fullpath|original_url|original_fullpath|url|referer|referrer|user_agent|body|raw_post|headers|env|cookies|host|host_with_port|subdomain)\b"
                     r"|(?<![\w.:@])(?:cookies|params)(?=[\[.)\s,]|$)(?!\s*=[^=])")
PARAM = re.compile(r"""(?<![\w.:@])params((?:\[(?::\w+|"\w+")\]|\.(?:fetch|dig|require|expect)\((?::\w+|"\w+")(?:,\s*(?::\w+|"\w+"))*(?:,[^(),\n]{0,40})?\))+)""")
HEAD = re.compile(r"^[ \t]*(?:(?:private|protected|public|memoize)[ \t]+)?def[ \t]+(?:self\.)?([A-Za-z_]\w*[?!=]?)[ \t]*(\([^()\n]{0,400}(?:\([^()\n]{0,100}\)[^()\n]{0,200}){0,3}\)|[^\n=;]{0,300})|^[ \t]*(?:get|post|put|patch|delete|before|after|resource|namespace)\b[^\n]{0,300}\bdo\b[^\n]{0,60}$", re.M)
ASSIGN = re.compile(r"(?<![\w.@:$\]])(@{0,2}[a-z_]\w*)[ \t]*(?:\+|\|\||<<)?=(?![=~>])[ \t]*|(?<![\w.@:$\]])(@{0,2}[a-z_]\w*)[ \t]*<<[ \t]*(?=[(\"@a-z])")
NAME = re.compile(r"(?<![\w.:@$])@{0,2}[A-Za-z_]\w*(?![\w]*:(?!:))")
WORDS = set("if unless else elsif end do then and or not nil true false self super yield return case when while until begin rescue ensure in new lambda proc puts".split())
NUMBER_METHOD = re.compile(r"(?<![\w.])(?:@{0,2}[\w:]+)(?:(?:&?\.|::)\w+[?!]?(?:\([^()]{0,200}\))?|\[[^\[\]]{0,100}\])*?&?\.(?:to_i|to_f|to_d|to_r|to_date|to_time|to_datetime|size|length|count|id|year|month|day|hash|present\?|blank\?|nil\?|empty\?|any\?|zero\?|positive\?|is_a\?|object_id|hexdigest|parameterize|underscore_id)\b(?![?!\w])")
CLEAN = {
    "html": re.compile(r"(?<![\w])(?:(?:[A-Z]\w*(?:::|\.)){0,3}(?:h|html_escape|html_escape_once|escape_html|escapeHTML|escape_once|sanitize|strip_tags|strip_links|simple_format|json_escape|escape_javascript|j|url_encode|link_to\w*|button_to|content_tag|tag|image_tag|render|t|translate|l|escape))\s*\("),
    "sql": re.compile(r"(?<![\w])(?:[\w:]+\.){0,4}(?:quote\w*|sanitize_sql(?!_like)\w*|escape|escape_string|escape_literal|escape_identifier)\s*\("),
    "cmd": re.compile(r"(?<![\w])(?:Shellwords(?:\.|::)(?:escape|shellescape|join)|Shellwords\.shelljoin)\s*\("),
    "path": re.compile(r"(?<![\w])(?:File\.(?:basename|extname)|SecureRandom\.\w+)\s*\("),
    "url": re.compile(r"(?<![\w])(?:(?:CGI|ERB::Util|URI)(?:\.|::)(?:escape|encode_www_form_component|encode_www_form|encode_uri_component|url_encode|escapeURIComponent)|url_encode|url_from|url_for|\w+_(?:path|url))\s*\("),
}
CLEAN_TAIL = {"cmd": r"shellescape", "html": r"to_json|to_param", "url": r"to_query|to_param|path", "sql": r"to_param", "path": r"to_param"}
KINDS = frozenset({*CLEAN, "code", ""})
# 이 함수들은 받은 글을 거의 그대로 돌려준다.
KEEPS = set("""to_s strip lstrip rstrip chomp chop downcase upcase capitalize titleize camelize classify underscore gsub sub tr delete join format sprintf concat prepend insert presence dup freeze squish truncate String Array URI parse
    unescape decode decode64 strict_decode64 urlsafe_decode64 unescapeHTML permit permit! require fetch dig to_unsafe_h to_h to_hash html_safe raw expand_path new read first last split force_encoding encode unpack unpack1 Pathname Arel sql
    try send values merge except slice then tap symbolize_keys with_indifferent_access heredoc strip_heredoc""".split())
CALL = re.compile(r"(?<![\w.@\"])(?:::)?@{0,2}[A-Za-z_]\w*(?:(?:&?\.|::)\w+[?!]?){0,8}\(")
FIXED_URL = re.compile(r"""^[\s(]*"(?:/[^/\\"]|https?://[^/"]+/)""", re.I)

# 괄호를 쓰지 않고도 부르는 함수들. (문제, 모양, 몇 번째 값, 쓰임새)
BEFORE = r"(?<![\w.:@$\"])"
AFTER = r"(?![ \t]+(?:if|unless|and|or|do|then|while|until|rescue|end)\b)(?=[ \t]*\(|[ \t]+[^\s=.,)}&|<>*/?+-]|[ \t]+[&*:]?[\"\w@(])"
CALLS = [(key, re.compile(pattern + AFTER), index, kind) for key, pattern, index, kind in [
    ("redirect", BEFORE + r"(?:redirect_to|redirect|redirect_back_or_to)\b", 0, "url"),
    ("traversal", BEFORE + r"(?:send_file|(?:File|IO)\.(?:read|readlines|binread|write|binwrite|open|new|foreach|delete|unlink|rename)|FileUtils\.(?:rm|rm_f|rm_rf|cp|mv|mkdir_p|touch)|Dir\.(?:glob|entries|children|mkdir))", 0, "path"),
    ("ssrf", BEFORE + r"(?:Net::HTTP\.(?:get|get_response|post|post_form|start)|(?:HTTParty|RestClient|Faraday|Excon|HTTP|Typhoeus)\.(?:get|post|put|patch|delete|head)|URI\.open|OpenURI\.open_uri)", 0, "url"),
    ("deserialize", BEFORE + r"(?:Marshal\.(?:load|restore)|YAML\.(?:unsafe_load|load_documents)|Psych\.unsafe_load|Oj\.object_load)", 0, ""),
    ("code", r"(?<![\w@$\"])(?:eval|instance_eval|class_eval|module_eval)\b(?![ \t(]*(?:&|do\b|\{))", 0, "code"),
    ("ssti", BEFORE + r"(?:ERB|Erubi::Engine|Haml::Template|Haml::Engine|Slim::Template)\.new", 0, ""),
]]
SQL_CALL = re.compile(r"(?:\.|(?<![\w@$\":]))(where|not|or|rewhere|having|group|order|reorder|in_order_of|joins|left_joins|from|select|reselect|pluck|pick|lock|exists\?|find_by|find_by_sql|count_by_sql|delete_all|destroy_all|delete_by|destroy_by|update_all"
                      r"|sum|average|minimum|maximum|calculate|execute|execute_batch|exec|exec_query|exec_params|exec_update|exec_delete|query|select_all|select_one|select_value|select_values|select_rows|async_exec|prepare|fetch|run|get_first_row|get_first_value)" + AFTER)
RAW_SQL = {"execute", "execute_batch", "exec", "exec_query", "exec_params", "exec_update", "exec_delete", "query", "select_all", "select_one", "select_value", "select_values", "select_rows", "async_exec", "prepare", "fetch", "run", "get_first_row", "get_first_value", "find_by_sql", "count_by_sql", "select", "or", "not"}
# 열 이름처럼 생기지 않은 글은 Rails 6부터 오류로 막는다.
GUARDED_SQL = {"order", "reorder", "pluck", "pick"}
WHOLE_SQL = {"where", "having", "joins", "from", "group", "lock", "find_by", "delete_by", "destroy_by", "update_all", "rewhere", "reselect", "calculate"}
SHELL_CALL = re.compile(r"(?<![\w.@$\":])(?:Kernel\.)?(?:system|exec|spawn)" + AFTER + r"|\bIO\.popen" + AFTER + r"|\bOpen3\.(?:capture2e?|capture3|popen2e?|popen3|pipeline\w*)" + AFTER + r"|\bPTY\.spawn" + AFTER)
SHELL = re.compile(r'"(?:[^"\n]{0,60}/)?(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell)"')
OPEN = re.compile(r"(?<![\w.@$\":])(?:Kernel\.)?open" + AFTER)
SEND = re.compile(r"\.(?:send|public_send|__send__|try)" + AFTER)
CONSTANT = re.compile(r"\.(?:safe_)?constantize\b|\b(?:Object|Kernel|Module)\.const_get\s*\(")
RENDER = re.compile(r"(?<![\w.@$\":])(?:render|render_to_string|erb|haml|slim)" + AFTER)
UPLOADED = re.compile(r"\.original_filename\b|\[(?::filename|\"filename\")\]|params__\w*filename\b")
SAVES = re.compile(BEFORE + r"(?:File\.(?:open|new|write|binwrite|rename)|IO\.(?:write|binwrite|copy_stream)|FileUtils\.(?:cp|mv|copy|move))" + AFTER)
WORD = r"(@{0,2}\w+)((?:\.(?:host|hostname))?)"
GUARDS = [re.compile(p) for p in (
    rf"\.(?:include|member|key|has_key|exclude|cover)\?[ (]\s*{WORD}(?:\.\w+)?\s*\)?", rf"(?<![\w.]){WORD}(?:&?\.\w+){{0,2}}&?\.in\?", rf"(?<![\w.]){WORD}\.presence_in\b",
    rf"(?<![\w.]){WORD}\s*(?:=~|!~)\s*RX_FULL", rf"(?<![\w.]){WORD}(?:&?\.\w+)?&?\.match\??\(\s*RX_FULL", rf"RX_FULL(?:\s*=~\s*|\.match\??\(\s*|\s*===\s*){WORD}",
    rf"\bcase\s+{WORD}(?:\.\w+)?[ \t]*\n\s*when\s+[\"\[:]", rf"\b(?:unless|if)\s+{WORD}\s*(?:==|!=)\s*\"[^\"\n]+\"\s*$")]
LOOSE = re.compile(r"(?<![\w.])(@{0,2}\w+)(?:&?\.\w+)?\s*(?:=~|!~)\s*RX_LINE|(?<![\w.])(@{0,2}\w+)(?:&?\.\w+)?&?\.match\??\(\s*RX_LINE|RX_LINE(?:\s*=~\s*|\.match\??\(\s*)(@{0,2}\w+)")
CHECKED = re.compile(r"\b(?:valid|allowed|safe|permitted|authorized|verify|check|ensure)\w*[?!]?[ (]\s*(@{0,2}\w+)\s*[,)\n]")
INSIDE = re.compile(r"(@{0,2}\b\w+)(?:\.to_s)?\.start_with\?")
SHAPES = [(key, severity, re.compile(pattern)) for key, severity, pattern in [
    ("csrf", "중간", r"\bskip_forgery_protection\b|\bskip_before_(?:action|filter)[ (]+:verify_authenticity_token\b"),
    ("csrf", "중간", r"\b(?:set[ (]+:protection,\s*false|disable[ (]+:protection)\b"),
    ("tls", "중간", r"(?<=::)VERIFY_NONE\b|\b(?:ssl:\s*\{\s*verify|verify_ssl|verify):\s*false\b"),
    ("xxe", "중간", r"\bParseOptions::(?:NOENT|DTDLOAD)\b|\.(?:noent|dtdload)\b(?!\w)"),
    ("jwt", "높음", r"\bJWT\.decode[ (]+[^\n,]{1,200},[^\n,]{1,100},\s*false\b|\balgorithms?:\s*\[?\"none\""),
    ("weakkey", "높음", r"\bJWT\.(?:encode|decode)[ (]+[^\n,]{1,200},\s*\"[^\"\n]{1,31}\""),
    ("errors", "낮음", r"\b(?:render|json|body|halt)\b[^\n]{0,200}\b\w+\.(?:backtrace|full_message)\b"),
    ("cookie", "중간", r"\bhttponly:\s*false\b"),
]]
HASH = re.compile(r"\bDigest::(?:MD5|SHA1|SHA2|SHA256|SHA384|SHA512)\b|\bDigest::SHA2\.new")
WEAK_RANDOM = re.compile(r"(?<![\w.@$\":])(?:Kernel\.|Random\.)?rand\b(?!\w)|\.(?:sample|shuffle)\b")
TOKEN_NAME = re.compile(r"token|secret|session|otp|nonce|passw|csrf|reset_code", re.I)
SECRET = re.compile(r"""([\w]{1,60})"?\]?[ \t]{0,9}(?:=>|=|:|,)[ \t]{0,9}"([^"\n]{6,300})\"""")
ADMIN_FIELD = re.compile(r":(?:admin|is_admin|role|role_ids?|roles|superuser|permissions?|balance|user_id|account_id|owner_id)\b")


def normal(text) -> str:
    """주석은 지우고, 여러 모양의 글자를 `("..." + (x) + "...")`로, 정규식을 이름 하나로 바꾼다. 줄 수는 그대로다."""
    out, at, size, waiting = [], 0, len(text), []
    while m := START.search(text, at):
        begin, sign = m.start(), m[0]
        out.append(text[at:begin])
        at = m.end()
        if sign == "\n":
            out.append("\n")
            for word, exact, shell in waiting:  # 이 줄에 적힌 히어독의 내용은 다음 줄부터 있다
                end = re.compile(rf"^[ \t]*{word}[ \t]*$", re.M).search(text, at)
                stop = end.end() if end else size
                out.append("\n" * text.count("\n", at, stop))
                at = stop
            waiting = []
        elif sign == "__END__":
            at = size
            out.append("\n" * text.count("\n", begin))
        elif sign == "=begin":
            end = re.compile(r"^=end\b.*$", re.M).search(text, at)
            at = end.end() if end else size
            out.append("\n" * text.count("\n", begin, at))
        elif sign == "#":
            end = text.find("\n", at)
            at = size if end < 0 else end
        elif sign == "`" and re.search(r":$|\bdef $", text[max(0, begin - 5):begin]):  # 함수의 이름
            out.append("x")
        elif sign[0] in "$?":
            out.append("x" if sign[0] == "$" or VALUE_NEXT.search(text, max(0, begin - 20), begin) else sign[0])
            at = at if out[-1] == "x" else begin + 1
        elif sign[:2] == "<<":
            before = text[max(0, begin - 20):begin]
            if m[2].upper() != m[2] and sign[2] not in "~-" or re.search(r"\bclass\s*$|\w$", before) or not (sign[2] in "~-\"'" or re.search(r"[(=,\s]$", before)):
                out.append("<<")
                at = begin + 2
                continue
            if len(waiting) > 20:
                continue
            line = text.find("\n", at)
            if line < 0:
                continue
            for word, *_rest in waiting:  # 한 줄에 여러 개면 앞의 것이 끝난 다음부터다
                end = re.compile(rf"^[ \t]*{word}[ \t]*$", re.M).search(text, line + 1)
                line = end.end() if end else size
            end = re.compile(rf"^[ \t]*{m[2]}[ \t]*$", re.M).search(text, line + 1)
            body = text[line + 1:end.start() if end else size]
            waiting.append((m[2], m[1] == "'", m[1] == "`"))
            _stop, piece = read_string(body, 0, "", "", m[1] != "'")
            out.append(f"shell__({piece})" if m[1] == "`" else piece)
        elif sign == "/" or sign[:2] == "%r":
            tight = re.search(r"[\w)\]}] $", text[max(0, begin - 2):begin]) and text[at:at + 1] not in ("", " ", "=", "\n")
            if sign == "/" and not VALUE_NEXT.search(text, max(0, begin - 30), begin) and not (tight and re.match(r"[^/\n]{1,200}/[imxounse]{0,5}(?![\w])", text[at:at + 210])):
                out.append("/")
                continue
            end, body = skip_regex(text, at, sign[-1])
            if end < 0:
                out.append("/")
                continue
            out.append(regex_name(body) + "\n" * text.count("\n", begin, end))
            at = end
        elif sign[0] == "%":
            kind, mark = (sign[1], sign[-1]) if len(sign) == 3 else ("Q", sign[-1])
            if len(sign) == 2 and (mark not in "([{|" or not VALUE_NEXT.search(text, max(0, begin - 20), begin) and not re.search(r"\w $", text[max(0, begin - 2):begin])) or mark in "\"'#,;.)]}":
                out.append("%")
                at = begin + 1
                continue
            at, piece = read_string(text, at, mark, CLOSE.get(mark, mark), kind not in "qwi")
            if kind in "wWiI":
                piece = "[" + ", ".join(f'"{word}"' for word in piece.strip('()"').split()) + "]"
            out.append((f"shell__({piece})" if kind == "x" else piece) + "\n" * text.count("\n", begin, at))
        else:
            at, piece = read_string(text, at, sign, sign, sign != "'")
            out.append((f"shell__({piece})" if sign == "`" else piece) + "\n" * text.count("\n", begin, at))
    return "".join([*out, text[at:]])


def regex_name(body):
    if re.match(r"\[\^[^\]\n]{1,100}\][+*]?$", body):
        return "RX_NOT"
    if re.match(r"\\A.*\\[zZ]$", body, re.S) and ".*" not in body:
        return "RX_FULL"
    if re.match(r"\^.*\$$", body, re.S) and ".*" not in body:
        return "RX_LINE"
    return "RX"


def skip_regex(text, at, mark):
    close, depth, begin, stop = CLOSE.get(mark, mark), 0, at, min(len(text), at + 3000)
    group = False
    while at < stop:
        c = text[at]
        if c == "\\":
            at += 1
        elif c == "\n" and mark == "/" and at - begin > 400:
            return -1, ""
        elif c == close and not depth and not (group and mark == "/"):
            end = re.compile(r"[a-z]{0,6}").match(text, at + 1).end()
            return end, text[begin:at]
        elif mark != close and c == mark:
            depth += 1
        elif c == close and depth:
            depth -= 1
        elif c == "[":
            group = True
        elif c == "]":
            group = False
        at += 1
    return -1, ""


def read_string(text, at, mark, close, holes):
    """여는 따옴표 다음부터 읽어 (끝난 곳, 보통 모양으로 바꾼 글)."""
    out, plain, depth, size, filled = [], [], 0, len(text), False

    def flush():
        out.append('"' + "".join(plain).replace("\\", "/").replace('"', "'").replace("\n", " ") + '"')
        plain.clear()

    stop = re.compile("[\\\\#" + re.escape(mark + close) + "]")
    while m := stop.search(text, at):
        plain.append(text[at:m.start()])
        c, at = m[0], m.end()
        if c == "\\":
            plain.append(" " if holes else text[at:at + 1])
            at += 1
        elif c == "#" and c != close:
            if holes and text[at:at + 1] == "{":
                flush()
                end = hole_end(text, at + 1)
                value = text[at + 1:end]
                out.append(f"({normal(value) if len(value) < 1500 else 'x'})".replace("\n", " "))
                at, filled = min(size, end + 1), True
            else:
                plain.append("#")
        elif c == close and not depth:
            flush()
            return at, joined(out, filled)
        else:
            depth += 1 if c == mark else -1
            plain.append(c)
    plain.append(text[at:])
    flush()
    return size, joined(out, filled)


def joined(out, filled):
    return "(" + " + ".join(out) + ")" if filled else out[0]


def hole_end(text, at):
    depth, end = 0, min(len(text), at + 1500)
    quote = ""
    while at < end:
        c = text[at]
        if c == "\\":
            at += 1
        elif quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            if not depth:
                break
            depth -= 1
        at += 1
    return min(at, len(text))


def drop_tests(text):
    """`조건 ? 가 : 나`에서 조건은 값이 아니므로 지운다."""
    out, at = [], 0
    for m in re.finditer(r"[ \t]\?[ \t]", text):
        depth, begin, stop = 0, m.start(), max(at, m.start() - 300)
        while begin > stop:
            c = text[begin - 1]
            depth += (c in ")]}") - (c in "([{")
            if depth < 0 or not depth and c in ",;?":
                break
            begin -= 1
        out += [text[at:begin], " "]
        at = m.end()
    return "".join([*out, text[at:]])


TAG = re.compile(r"<%(%|#|==|=|-)?((?:(?!%>).){0,5000}?)-?%>", re.S)


def page_code(text) -> str:
    """ERB에서 루비 코드만 남긴다. 화면에 내보내는 값은 `out__( )`, 이스케이프를 끈 것은 `raw( )`로 감싼다."""
    out, at = [], 0
    for m in TAG.finditer(text):
        out.append("\n" * text.count("\n", at, m.start()))
        at = m.end()
        lines = "\n" * m[0].count("\n")
        if m[1] in ("%", "#"):
            out.append(lines)
        elif m[1] in ("=", "=="):
            code = normal(m[2])
            opened = re.search(r"(?:\bdo|\{)\s*(?:\|[^|\n]{0,80}\|)?\s*$", code)
            out.append(("raw(" if m[1] == "==" else "out__(") + (code[:opened.start()] if opened else code) + ");")
        else:
            out.append(normal(m[2]) + ";")
    out.append("\n" * text.count("\n", at))
    return "".join(out)


class RubyChecker:
    def __init__(self, text, page=False):
        self.out, self.page, self.source = Problems(text, "ruby"), page, text
        code = page_code(text) if page else normal(text)
        self.text = PARAM.sub(lambda m: "params__" + "_".join(re.findall(r"[:\"](\w+)", m[1])) + "\n" * m[0].count("\n"), code)
        self.far = remote_calls("ruby", self.text)  # 파일 전체에서 찾으므로 한 번만
        self.bare = STRING.sub(lambda m: '"' + "x" * (len(m[0]) - 2) + '"', self.text)
        self.left = 600_000  # 짝이 맞지 않는 글에서 같은 곳을 끝없이 다시 읽지 않게, 모두 합쳐 이만큼만 읽는다
        self.starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        self.sinatra = bool(SINATRA.search(self.text))
        # 라이브러리에서는 params가 흔한 변수 이름이라, 웹 요청을 다루는 파일에서만 요청의 값으로 본다
        self.web = page or bool(WEB.search(self.text)) or not re.search(r"^[ \t]*(?:class|module)\s+[A-Z]", self.text, re.M)
        self.returns, parts = {}, list(self.functions())
        for self.begin, self.end, self.function, self.inputs in parts:
            self.part = self.text[self.begin:self.end]
            if re.fullmatch(r"\w+", self.function) and self.end - self.begin < 2000:
                self.follow()
                rows = [row for row in re.sub(r"\n[ \t]*(?:end|private|protected|public)\b[ \t]*(?=\n|$)", "", self.part.rstrip()).split("\n")[1:] if row.strip()]
                if rows:
                    kinds = {kind for kind in CLEAN if self.level(rows[-1], kind) < 2}
                    if self.level(rows[-1]) == 2:
                        self.returns[self.function] = frozenset(kinds)
        guarded, loaders = rails_guards(self.text) if self.web and not page else (True, set())
        for self.begin, self.end, self.function, self.inputs in parts:
            self.part = self.text[self.begin:self.end]
            self.follow()
            self.calls()
            self.shapes()
            if not guarded and self.function not in loaders:
                for at in find_unowned_ruby(self.part, lambda value: value.startswith("params__") or value in self.hot):
                    self.add("owner", self.begin + at, "중간")
        if page:
            self.places()
        self.whole_file()

    def functions(self):
        """(시작, 끝, 이름, 매개변수)"""
        heads = [(0, "", set())]
        if not self.page:
            for m in HEAD.finditer(self.bare):
                heads.append((m.start(), m[1] or "", set(re.findall(r"(?<![\w:.\"])([a-z_]\w*)", m[2] or ""))))
        for head, after in zip(heads, [*heads[1:], (len(self.text),)]):
            if head[0] < after[0]:
                yield head[0], after[0], *head[1:]

    def add(self, key, position, severity, unsure=False, good=""):
        self.out.add(key, bisect_right(self.starts, position), severity, unsure=unsure, good=good)

    def find(self, pattern):
        """글자 안에 적힌 것은 코드가 아니므로 bare에서 찾는다."""
        return (m for m in pattern.finditer(self.bare, self.begin, self.end) if not re.search(r"\bdef[ \t]+(?:self\.)?$", self.bare[max(0, m.start() - 20):m.start()]))

    # ---- 값 읽기 ----

    def pieces(self, at, whole=False):
        """at부터 문장이 끝나는 곳까지를 쉼표로 나눈다. 괄호로 시작하면 그 괄호 안만 본다."""
        bare, stop = self.bare, min(len(self.bare), at + (MAX_ARGS if self.left > 0 else 200))
        while at < stop and bare[at] in " \t":
            at += 1
        wrapped = not whole and at < stop and bare[at] == "("
        at += wrapped
        depth, begin, found = 0, at, []
        for m in SPLIT.finditer(bare, at, stop):
            c, here = m[0], m.start()
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    stop = here
                    break
            elif c == "," and not depth:
                if not whole:
                    found.append(self.text[begin:here])
                    begin = here + 1
            elif depth or wrapped:
                continue
            elif c == "\n":
                if re.search(r"[,+\\|&=.(\[{][ \t]*$", bare[max(at, here - 80):here]) or re.compile(r"\s*&?\.\w").match(bare, here):
                    continue
                stop = here
                break
            elif c != ",":
                stop = here
                break
        self.left -= stop - at + 20
        found.append(self.text[begin:stop])
        return [piece.strip() for piece in found if piece.strip()]

    def before(self, at):
        """`.html_safe`처럼 뒤에 붙은 함수가 받는 값: 앞으로 거슬러 읽는다."""
        depth, begin, stop = 0, at, max(self.begin, at - (3000 if self.left > 0 else 100))
        while begin > stop:
            c = self.bare[begin - 1]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if not depth:
                    break
                depth -= 1
            elif c == '"':
                begin = max(stop, self.bare.rfind('"', stop, begin - 1)) + 1
            elif not depth and not (c.isalnum() or c in "_.@:&?!"):
                break
            begin -= 1
        self.left -= at - begin
        return self.text[begin:at]

    # ---- 값 따라가기 ----

    @staticmethod
    def live(text):
        """값에 실제로 들어가는 것만 남긴다."""
        live = drop_tests(STRING.sub("''", text))
        if "RX_NOT" in live:
            live = re.sub(r"\b[\w.]+(?:\([^()]{0,200}\))?\.(?:gsub|gsub!|delete)\(\s*RX_NOT\s*,[^()]{0,60}\)", "0", live)
        live = re.sub(r"\([^()]{0,200}\)\.(?:to_i|to_f|size|length|count)\b", "0", NUMBER_METHOD.sub("0", live))
        if ".presence_in" in live:
            live = re.sub(r"(?<![\w.])@{0,2}\w+(?:&?\.\w+){0,3}&?\.presence_in\([^()]{0,300}(?:\([^()]{0,200}\)[^()]{0,100})?\)", "0", live)
        live = re.sub(r"\b[A-Z][\w:]*(?:\.fetch\([^()]{0,300}\)|\[[^\[\]]{0,300}\])", "0", live)  # 적어 둔 표에서 고른 값
        return re.sub(r"(?<![\w.])\w+(?:\.\w+)*\s*(?:==|!=)\s*", "", live)

    def level(self, text, kind="") -> int:
        """2: 사용자가 보낸 값이 섞임, 1: 어디서 왔는지 모르는 값을 이어 붙임, 0: 고정된 값."""
        text = drop_calls(text, re.compile(r"\b(?:Integer|Float|BigDecimal|Date\.parse|Time\.parse|Time\.zone\.parse|Date\.iso8601|I18n\.t|block_given\?|respond_to\?|defined\?)\s*\("))
        if kind in CLEAN:
            text = drop_calls(text, CLEAN[kind])
            if kind == "html":
                text = re.sub(r"(?<![\w.])(?:h|j|sanitize|strip_tags|link_to|content_tag|render|t|image_tag)[ \t]+[^;\n]{1,1000}", "0", text)
            text = re.sub(rf"(?<![\w.])(?:@{{0,2}}[\w:]+|\"[^\"\n]*\")(?:&?\.\w+[?!]?(?:\([^()]{{0,200}}\))?|\[[^\[\]]{{0,100}}\]){{0,8}}?&?\.(?:{CLEAN_TAIL[kind]})\b", "0", text)
        if kind == "sql":  # 표와 열의 이름은 모델이 정한 값이다
            text = re.sub(r"(?<![\w.])(?:[\w:]+\.)*\w*(?:table|table_name|table_alias|column_name|primary_key|to_sql)\b(?!\s*[(\[])", "0", text)
        if kind == "url" and FIXED_URL.match(text):
            return 0
        live = self.live(text)
        if self.web and REQUEST.search(live) or not self.web and re.search(r"\brequest\.params\b", live):
            return 2
        names = NAME.findall(live)
        hot = {n: self.hot[n] if n in self.hot else self.returns[n] if n in self.returns else self.guard.get(n, frozenset()) for n in names if n in self.hot or n in self.returns or self.web and n.startswith("params__")}
        risky = {n for n, done in hot.items() if kind not in done}
        if risky:
            return 2 if risky - self.checked else 1
        moving = [n for n in names if n not in hot and n not in self.fixed and n not in WORDS and n.lstrip("@")[0].islower()]
        return 1 if moving and re.search(r"''\s*\)*\s*\+|\+\s*\(*\s*''", live) else 0

    @staticmethod
    def keep(match):
        name = re.search(r"(\w+[?!]?)\($", match[0])
        return not name or name[1] in KEEPS or match[0].startswith(("request.", "params", "if(", "return(", "raw("))

    def value(self, text):
        return drop_calls(text, CALL, self.keep)

    def follow(self):
        self.checked, self.guard = set(CHECKED.findall(self.part)), {}
        for pattern in GUARDS:
            for name, host in pattern.findall(self.part):
                self.guard[name] = self.guard.get(name, frozenset()) | (frozenset({"url"}) if host else KINDS)
        if re.search(r"\bexpand_path\b|\bcleanpath\b|\brealpath\b", self.part):
            for name in INSIDE.findall(self.part):
                self.guard[name] = self.guard.get(name, frozenset()) | {"path"}
        self.rows = [(m[1] or m[2], self.assigned(m.end())) for m in ASSIGN.finditer(self.bare, self.begin, self.end)]
        for name, right in list(self.rows):  # uri = URI.parse(x)에서 uri.host를 확인했으면 x도 확인한 것이다
            if (m := re.match(r"(?:::)?URI(?:\.parse)?\(\s*(@?\w+)\s*\)", right)) and "url" in self.guard.get(name, ()):
                self.guard[m[1]] = self.guard.get(m[1], frozenset()) | {"url"}
        self.fixed, self.hot = set(), {}
        for name, right in self.rows:
            if not [n for n in NAME.findall(self.live(right)) if n not in WORDS and not n[0].isupper()]:
                self.fixed.add(name)
        self.fixed -= {name for name, right in self.rows if self.level(self.value(right))}
        rows = [(name, self.value(right)) for name, right in self.rows]
        for _ in range(4):
            before = dict(self.hot)
            for name, right in rows:
                if self.level(right) == 2:
                    done = {kind for kind in CLEAN if self.level(right, kind) < 2} | self.guard.get(name, frozenset())
                    if FIXED_URL.match(right):
                        done.add("url")
                    self.hot[name] = self.hot[name] & done if name in self.hot else frozenset(done)
            for value, name in re.findall(r"(\bparams__\w+|@?\b[a-z]\w*)\.(?:each|map|flat_map|each_with_index)\s*(?:do|\{)\s*\|\s*(\w+)", self.part):
                if self.level(value) == 2:
                    self.hot.setdefault(name, frozenset())
            if before == self.hot:
                break

    def assigned(self, at):
        right = " ".join(self.pieces(at, whole=True))
        return "" if re.match(r"(?:case|if|unless|begin)\b", right) else right

    # ---- 위험한 함수 ----

    def report(self, key, position, level, unsure=False, severity="높음", good=""):
        if level == 2:
            self.add(key, position, severity, good=good)
        elif level == 1 and unsure:
            self.add(key, position, "중간", unsure=True, good=good)

    def calls(self):
        self.queries()
        self.commands()
        self.uploads()
        for key, pattern, index, kind in CALLS:
            for m in self.find(pattern):
                args = self.pieces(m.end())
                if index >= len(args):
                    continue
                value, rest = args[index], " ".join(args[index + 1:])
                if key == "traversal" and self.uploaded(value) or key == "redirect" and (re.match(r"\w+:\s|\{|request\.refer", value) or "allow_other_host: false" in rest or re.match(r"[^\"]*\.(?:merge|permit)\b", value)):
                    continue
                level = self.level(self.kept(value, kind), kind)
                known = key == "redirect" and not self.sinatra and "allow_other_host: true" not in rest
                self.report(key, m.start(), level, severity="중간" if known else "높음")
        for m in self.find(re.compile(r"\bYAML\.load(?:_file|_stream)?" + AFTER)):
            args = self.pieces(m.end())
            if "safe" not in " ".join(args[1:]):  # 루비 3.1부터는 YAML.load도 허락한 것만 읽는다
                self.report("deserialize", m.start(), self.level(self.value(args[0]) if args else ""), severity="중간")
        for m in self.find(OPEN):  # `|`로 시작하는 이름은 명령으로 실행된다(루비 4.0에서 없어짐)
            args = self.pieces(m.end())
            self.report("cmdi", m.start(), self.level(self.kept(args[0], "path"), "path") if args and not STRING.match(args[0].lstrip("( ")) else 0, good="File.open(File.join(\"files\", File.basename(name)))  # 주소를 열 때는 URI(ALLOWED[name]).open")
            if args and STRING.match(args[0]) and not re.match(r"[\"']\w{1,10}://", args[0]):  # 앞에 폴더를 붙이면 명령은 되지 않지만 `../`는 통한다
                self.report("traversal", m.start(), self.level(self.kept(args[0], "path"), "path"))
        for m in self.find(SEND):
            args = self.pieces(m.end())
            if args and '"' not in args[0]:  # 앞뒤에 고정된 글이 붙으면 부를 수 있는 함수가 정해져 있다
                self.report("code", m.start(), self.level(self.value(args[0]), "code"), good='ACTIONS = { "open" => :open!, "close" => :close! }.freeze\norder.public_send(ACTIONS.fetch(params[:act]))')
        for m in self.find(CONSTANT):
            value = self.before(m.start()) if m[0][0] == "." else " ".join(self.pieces(m.end() - 1))
            self.report("code", m.start(), self.level(self.value(value), "code"), good='KINDS = { "photo" => Photo, "video" => Video }.freeze\nKINDS.fetch(params[:kind]).find(params[:id])')
        self.markup()
        self.renders()
        self.models()
        self.patterns()

    def kept(self, value, kind):
        clean = CLEAN.get(kind)
        return drop_calls(value, CALL, lambda m: self.keep(m) or bool(clean and clean.fullmatch(m[0])) or kind == "url" and m[0].endswith(("URI(", "parse(")))

    def queries(self):
        for m in self.find(SQL_CALL):
            args = self.pieces(m.end())
            if not args:
                continue
            value, name = args[0], m[1]
            if value.startswith("["):  # where(["name = ?", name])
                value = re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", value[1:].removesuffix("]"), maxsplit=1)[0]
            if re.match(r"(?:\w+|\"\w+\"):\s|:\w+\s*=>|\{|.*[\")]:\s", value) and "Arel" not in value:
                continue
            made = [right for each, right in self.rows if each == value.strip()]
            text = " ".join([value, *made])
            if name in RAW_SQL and not SQL.search(text):
                continue
            levels = [self.level(self.kept(part, "sql"), "sql") for part in [value, *made]]
            level = max(levels)
            sql = SQL.search(text) or re.search(r"\"[^\"]*(?:[=<>]|\b(?:like|in|asc|desc|and|or|is)\b)[^\"]*\"", text, re.I)
            if name in GUARDED_SQL:
                raw = "Arel.sql" in text
                self.report("sqli", m.start(), level, raw or "''" in STRING.sub("''", text), "높음" if raw else "중간", good=ORDER)
            elif name in WHOLE_SQL or name in RAW_SQL or STRING.search(value):
                self.report("sqli", m.start(), level, bool(sql))
        for m in self.find(re.compile(r"\bArel\.sql" + AFTER)):
            self.report("sqli", m.start(), self.level(self.kept(" ".join(self.pieces(m.end())), "sql"), "sql"), good=ORDER)
        for m in self.find(re.compile(r"\b[A-Z]{2,}\w*\[(?=\s*\(?\")")):  # Sequel: DB["SELECT ..."]
            value = (self.pieces(m.end()) or [""])[0]
            if SQL.search(value):
                self.report("sqli", m.start(), self.level(self.kept(value, "sql"), "sql"), True)

    def commands(self):
        for m in self.find(re.compile(r"\bshell__(?=\()")):
            self.report("cmdi", m.start(), self.level(self.kept(" ".join(self.pieces(m.end())), "cmd"), "cmd"), True)
        for m in self.find(SHELL_CALL):
            args = [a for a in self.pieces(m.end()) if not re.match(r"\w+:\s|:\w+\s*=>", a)]
            if args and (args[0][0] == "{" or re.fullmatch(r"env\w*|ENV", args[0])):
                args = args[1:]
            if not args or args[0][0] in "[*":
                args = [args[0].strip("[]")] if args and SHELL.search(args[0]) else []
            if len(args) > 1 and is_ssh(args[0]):
                self.remote(m.start(), remote_words(args[1:]))
            elif len(args) > 1 and not SHELL.fullmatch(args[0]):
                self.report("cmdi", m.start(), self.level(self.kept(args[0], "cmd"), "cmd"))
            elif args:  # 글 하나로 넘기면 셸을 거친다
                self.report("cmdi", m.start(), max(self.level(self.kept(" ".join(p), "cmd"), "cmd") for p in ([args[-1]], *([right] for name, right in self.rows if name == args[-1]))), True)

        for call, at in self.far:
            for m in self.find(call):
                self.remote(m.start(), self.pieces(m.end())[at:at + 1])

    def remote(self, start, words):
        if self.level(self.kept(" ".join(words), "cmd"), "cmd") == 2:
            self.report("sshcmd", start, 2)

    def uploaded(self, value):
        value = drop_calls(value, re.compile(r"\bFile\.extname\s*\("))
        names = {name for name, right in self.rows if UPLOADED.search(drop_calls(right, re.compile(r"\bFile\.extname\s*\(")))}
        for _ in range(2):
            names |= {name for name, right in self.rows if names & set(NAME.findall(drop_calls(right, re.compile(r"\bFile\.extname\s*\("))))}
        return bool(UPLOADED.search(value) or names & set(NAME.findall(value)))

    def uploads(self):
        if not UPLOADED.search(self.part):
            return
        base = "File.basename(" in self.part or re.search(r"\bsanitize_filename\b|\.parameterize\b|RX_NOT", self.part)
        for m in self.find(SAVES):
            args = self.pieces(m.end())
            if any(self.uploaded(a) for a in args[:2]) and (len(args) > 1 or "write" in m[0] or "FileUtils" in m[0]) and not re.fullmatch(r"\"r[bt]?\"", args[1] if len(args) > 1 else ""):
                self.add("upload", m.start(), "중간" if base else "높음")

    def markup(self):
        for m in self.find(re.compile(r"\.html_safe\b")):
            value = self.before(m.start())
            level = self.level(self.html(value), "html")
            if self.page and not level and self.moves(value):
                level = 1
            self.report("xss", m.start(), level, True)
        for m in self.find(re.compile(r"(?<![\w.@$\":])raw" + AFTER)):
            value = " ".join(self.pieces(m.end()))
            level = self.level(self.html(value), "html")
            if not level and self.moves(value):
                level = 1
            self.report("xss", m.start(), level, True)
        if self.sinatra:  # Sinatra는 글을 돌려주면 그대로 화면이 된다
            for m in re.compile(r"\"[^\"\n]{0,300}<\w[^\"\n]{0,300}\"\s*\+\s*\(|\)\s*\+\s*\"[^\"\n]{0,60}</\w").finditer(self.text, self.begin, self.end):
                row = re.sub(r"^[ \t]*\w+[ \t]*(?:\+|<)?=[ \t]*", "", self.row(m.start()))  # 담는 변수는 이 줄의 값이 아니다
                if not re.search(r"\b(?:logger|puts|warn)\b", row):
                    self.report("xss", m.start(), self.level(self.html(row), "html"))

    def html(self, value):
        return drop_calls(value, CALL, lambda m: self.keep(m) or bool(CLEAN["html"].match(m[0])))

    def moves(self, value):
        """화면에 내보내는 값이 고정된 글이나 Rails의 도우미가 만든 것이 아닌지."""
        live = STRING.sub("", drop_calls(drop_calls(value, CLEAN["html"]), CLEAN["url"]))
        return bool(re.search(r"(?<![\w.:])(?:@\w+|[a-z]\w*\.\w+|params__\w+)", live) and not re.search(r"to_json|\bh\s|\b(?:t|sanitize|render|I18n\.t|link_to|image_tag|content_tag|yield|j|capture|tag\.|escape_javascript)\b|svg|icon|_html\b|_tag\b|pagin", live))

    def row(self, at):
        begin = self.text.rfind("\n", 0, at) + 1
        end = self.text.find("\n", at)
        return self.text[begin:len(self.text) if end < 0 else end][:2000]

    def renders(self):
        for m in self.find(RENDER):
            args = self.pieces(m.end())
            if not args:
                continue
            if re.match(r"(?:erb|haml|slim)", m[0]):
                if not args[0].startswith(":"):
                    self.report("ssti", m.start(), self.level(self.value(args[0])))
                continue
            for each in args:
                option = re.match(r"(?:(\w+):|:(\w+)\s*=>)\s+(.+)", each, re.S)
                kind, value = (option[1] or option[2], option[3]) if option else ("", each)
                if kind == "inline":
                    self.report("ssti", m.start(), self.level(self.value(value)), True)
                elif kind in ("file", "template", "action", "partial", "layout") or not kind and each is args[0]:
                    if kind == "file" or not self.page:
                        self.report("traversal", m.start(), self.level(self.kept(value, "path"), "path"), severity="높음" if kind == "file" else "중간", good='PAGES = %w[guide price about].freeze\npage = PAGES.include?(params[:page]) ? params[:page] : "guide"\nrender page')

    def models(self):
        for m in self.find(re.compile(r"(?<![\w@])params(?:__\w+|\.(?:permit|require)\([^()\n]{0,100}\))?\.permit!|\bparams(?:__\w+)?\.(?:to_unsafe_h|to_unsafe_hash)\b")):
            if self.web and ("permit!" in m[0] or not re.match(r"\s*\.\s*slice\b", self.text[m.end():m.end() + 20]) and re.search(r"\b(?:new|create!?|update!?|assign_attributes|insert\w*)[ (]", self.row(m.start())[:200])):
                self.add("mass", m.start(), "높음")
        if self.sinatra:
            for m in self.find(re.compile(r"(?:\b[A-Z]\w*\.(?:new|create!?)|\.(?:update!?|assign_attributes|update_attributes))\s*\(?\s*(params(?:__\w+)?)\s*(?=[)\n])")):
                self.add("mass", m.start(1), "높음")
        for m in self.find(re.compile(r"\.permit" + AFTER)):
            if self.web and (field := ADMIN_FIELD.search(" ".join(self.pieces(m.end())))):
                self.add("mass", m.start(), "중간", unsure=False, good=f"# {field[0]}는 관리자 화면에서만 따로 바꾼다\nparams.require(:user).permit(:name, :email)")

    def patterns(self):
        """남이 쓴 글로 정규식을 만드는 곳. 글자 그대로 찾으려면 Regexp.escape로 감싼다."""
        for m in self.find(re.compile(r"\bRegexp\.(?:new|compile)" + AFTER)):
            args = self.pieces(m.end())
            if args and self.web and not re.search(r"\bRegexp\.(?:escape|quote|union)\b", args[0]) and self.level(self.value(args[0])) == 2:
                self.add("redos", m.start(), "중간", good="word = params[:word].to_s[0, 50]\nRegexp.new(Regexp.escape(word))")

    # ---- 모양만으로 알 수 있는 것 ----

    def shapes(self):
        for m in self.find(HASH):
            row = self.row(m.start())
            if PASSWORD_WORD.search(row.replace("_", " ")) and "HMAC" not in row and "pbkdf2" not in row.lower():
                self.add("storage", m.start(), "중간")
        for m in self.find(WEAK_RANDOM):
            row = self.row(m.start()).split(m[0], 1)[0]
            if "random:" not in self.row(m.start()) and (TOKEN_NAME.search(re.sub(r"\".*?\"", "", row)) or TOKEN_NAME.search(self.function)) and (m[0][0] != "." or re.search(r"\.\.|\[\"|\.to_a|chars|Array", row)):
                self.add("token", m.start(), "중간")
        for m in self.find(re.compile(r"(?<![\w@.])cookies(?:\.(?:permanent|signed|encrypted)){0,2}\[([^\[\]\n]{1,60})\]\s*=(?!=)")):
            value = " ".join(self.pieces(m.end()))
            if SESSION_COOKIE.search(self.text[m.start(1):m.end(1)]) and not re.search(r"httponly:\s*true|:httponly\s*=>\s*true", value) and not re.fullmatch(r"nil|\"\"|\w+", value):
                self.add("cookie", m.start(), "중간")
        for m in LOOSE.finditer(self.part):
            name = m[1] or m[2] or m[3]
            if (name in self.hot or name.startswith("params__") and self.web) and "url" not in self.guard.get(name, ()):
                self.add("anchor", self.begin + m.start(), "중간")
        for m in self.find(re.compile(r"\.extract" + AFTER)):
            value = (self.pieces(m.end()) or [""])[0]
            made = " ".join([value, *(right for name, right in self.rows if name == value)])
            if re.search(r"\b(?:entry|file|f|e|zip_file)\.name\b", made) and "basename" not in made and "start_with?" not in self.part:
                self.add("zipslip", m.start(), "높음")

    def whole_file(self):
        for key, severity, pattern in SHAPES:
            for m in pattern.finditer(self.text):
                if self.bare[m.start():m.start() + 6] == self.text[m.start():m.start() + 6]:
                    self.add(key, m.start(), severity)
        for m in re.finditer(r"\ballow_forgery_protection\s*=\s*false", self.bare):
            if not re.search(r"test environment|test suite|Rails\.env\.test|eager_load = ENV", self.source):
                self.add("csrf", m.start(), "중간")
        if re.search(r"\bforce_ssl\s*=\s*true|\beager_load\s*=\s*true|\bproduction\b", self.source):
            for m in re.finditer(r"\bconsider_all_requests_local\s*=\s*true", self.bare):
                self.add("debug", m.start(), "중간", good="config.consider_all_requests_local = false")
        for m in re.finditer(r"Access-Control-Allow-Origin\"\]?\s*(?:=>?|,)\s*(?:\w+\.)?(?:request|env)\b", self.text):
            if re.search(r"Access-Control-Allow-Credentials", self.text):
                self.add("cors", m.start(), "높음")
        for m in SECRET.finditer(self.text):
            name = re.sub(r"secret_key_base|session_secret", "secret_key", m[1])
            words = re.sub(r"\W|_", "", m[2]).lower()
            same = words in re.sub("_", "", m[1]).lower() or re.sub("_", "", m[1]).lower() in words
            if is_secret(name, m[2]) and not same and re.search(r"[\d!@#$%^&*]", m[2]) and self.text[m.end():m.end() + 4].strip()[:1] != "+" and "(" != self.text[max(0, m.end() - len(m[2]) - 3)]:
                self.out.secrets.add(m[2])
                self.add("secret", m.start(), "높음")

    # ---- ERB 화면 ----

    def places(self):
        """값이 놓이는 자리에 따라 이스케이프로는 막히지 않는 것."""
        text = self.source
        page = TAG.sub(lambda m: re.sub(r"[^\n]", "~", m[0]), text)
        line = lambda at: text.count("\n", 0, at) + 1
        scripts = [(m.end(), (page.lower().find("</script", m.end()) % (len(page) + 1))) for m in re.finditer(r"<script\b[^<>]{0,500}>", page, re.I)]
        begins = [begin for begin, _end in scripts]
        lines = [0, *(m.end() for m in re.finditer("\n", text))]
        for m in TAG.finditer(text):
            if m[1] != "=":
                continue
            value = m[2].strip()
            known = re.search(r"\b(?:to_json|j|json_escape|escape_javascript|raw|html_safe|render|yield|csrf\w*|nonce|t|I18n|Rails\.env|asset\w*|javascript\w*|\w+_(?:path|url|id)|url_for|id|count|size|length|to_i|index|\w+_index|present\?|blank\?|any\?|dom_id|class_names|image_\w+)(?!\w)|^[\"'][^\"'#]*[\"']$|\?\s*[\"'][^\"'#]*[\"']\s*:\s*[\"'][^\"'#]*[\"']$", value)
            at = bisect_right(begins, m.start()) - 1
            if at >= 0 and m.start() < scripts[at][1]:
                direct = re.search(r"['\"`]$|(?:[=(:,]|\breturn)\s*$", page[max(0, m.start() - 40):m.start()])  # 이름의 일부로 넣은 것(`#item_<%= x %>`)은 뺀다
                if not known and (direct or re.search(r"\bparams\b", value)):
                    self.out.add("xss", bisect_right(lines, m.start()), "높음" if re.search(r"\bparams\b", value) else "중간", unsure=True, good=f"const value = <%= raw {value.strip()}.to_json %>;  // 둘레의 따옴표는 지운다")
                continue
            near = page[max(0, m.start() - 400):m.start()]
            tag = re.search(r"<[a-zA-Z][^<>]*$", near)
            bare = tag and re.search(r"[A-Za-z_][\w:-]*=$", re.sub(r"\"[^\"]*\"|'[^']*'", "", tag[0]))
            if bare and not known and "\"" not in bare.string and "'" not in bare.string:
                self.out.add("xss", bisect_right(lines, m.start()), "중간", good=f'{bare[0]}"<%= {value} %>"  <%# 따옴표로 감싼다 %>')
            elif tag and re.search(r"\b(?:href|src|action)=[\"']$", tag[0], re.I) and re.match(r"params\b", value):
                self.out.add("xss", bisect_right(lines, m.start()), "높음", good='<%= link_to "돌아가기", (url_from(params[:back]) || root_path) %>')
        for m in re.finditer(r"<form\b[^<>]{0,1000}method\s*=\s*[\"']?post[^<>]{0,1000}>", page, re.I):
            end = page.lower().find("</form", m.end())
            if not re.search(r"authenticity|csrf|hidden_field_tag|token_tag", text[m.start():end if end > 0 else len(text)]) and not re.search(r"action\s*=\s*[\"']?https?://", m[0], re.I):
                self.out.add("csrf", bisect_right(lines, m.start()), "중간", good='<%= form_with url: "/comments" do |form| %>  <%# 토큰을 알아서 넣는다 %>')


SPLIT = re.compile(r"[()\[\]{},\n;]|[ \t](?:if|unless|do|while|until|rescue|and|or|then|end)\b")
ORDER = 'COLUMNS = { "price" => :price, "name" => :name }.freeze\nItem.order(COLUMNS.fetch(params[:sort], :name))'


LINE = re.compile(r"^[ \t]*(?:class\s+[A-Z][\w:]*(?:\s*<\s*[A-Z][\w:]*(?:\[[\d.]+\])?)?[ \t]*$|module\s+[A-Z][\w:]*[ \t]*$|def\s+(?:self\.)?\w+[?!]?(?:\([^()\n]*\))?[ \t]*(?:#.*)?$|require(?:_relative)?\s+['\"][\w/.-]+['\"][ \t]*$|(?:get|post|put|delete)\s+['\"]/[^'\"\n]*['\"]\s+do\b|(?:before_action|skip_before_action|attr_accessor|has_many|belongs_to|validates|protect_from_forgery|skip_forgery_protection)\b)", re.M)


def is_page(text):
    """ERB 화면인지. 앞에 루비 문장이 있으면, 화면 조각을 글로 품은 루비 파일이다."""
    at = text.find("<%")
    return at >= 0 and "%>" in text[at:] and not LINE.search(text, 0, at)


def looks_like_ruby(text):
    if is_page(text):
        return bool(re.search(r"<%==|<%=?[^%]{0,300}(?:\bdo\b(?:\s*\|[^|]{0,60}\|)?\s*-?%>|html_safe|\bparams\[:|\blink_to\b|\bform_(?:with|for)\b|(?<!\w)@[a-z]\w*)|<%-?\s*end\s*-?%>", text))
    return bool(LINE.search(text)
                or re.search(r"\b(?:params|cookies|session)\[:\w+\]|\.html_safe\b|\bparams\.(?:permit|require)\b|\bRails\.(?:application|root|env)\b", text))


def check(text: str) -> Problems:
    return RubyChecker(text, page=is_page(text)).out
