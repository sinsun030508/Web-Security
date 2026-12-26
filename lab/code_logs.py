"""비밀번호나 카드 번호를 기록(로그)에 남기는 곳을 찾는다. 기록을 남기는 함수에 넘긴 값의 이름만 본다.

기록은 여러 사람이 보고, 다른 서버로 보내지고, 오래 남는다. 비밀번호를 해시로 저장해도 기록에 원래 값이 있으면 소용없다.
"""

import re
from bisect import bisect_right

LOGGER = r"(?:\w{0,30}\.){0,3}(?:logging|_?logger|_?log)"
CALLS = {
    "python": rf"(?<![\w.]){LOGGER}\.(?:debug|info|warn|warning|error|critical|exception|log)\s*\(",
    "js": rf"(?<![\w.])(?:console\.(?:log|info|warn|error|debug|trace)|{LOGGER}\.(?:trace|debug|info|warn|error|fatal|log))\s*\(",
    "php": r"(?<![\w>:$])error_log\s*\(|\bLog::(?:debug|info|notice|warning|error|critical|alert|emergency)\s*\(|(?:->_?log(?:ger)?|\$_?log(?:ger)?|\blogger\(\))->(?:debug|info|notice|warning|error|critical|log)\s*\(",
    "java": r"(?i:\b_?log(?:ger)?)\s*\.\s*(?:trace|debug|info|warn|error|fatal|severe|warning|fine)\s*\(|\bSystem\.(?:out|err)\.print(?:ln|f)?\s*\(",
    "go": r"\b(?:log|slog|_?logger|zap\.L\(\)|logrus|\w{1,20}\.(?:[lL]og|[lL]ogger))\.(?:Print|Fatal|Panic|Debug|Info|Warn|Warning|Error|Trace)(?:f|ln|w|Context)?\(",
    "cs": r"(?i:\b_?log(?:ger)?)\s*\.\s*(?:Log)?(?:Trace|Debug|Information|Info|Warning|Warn|Error|Critical|Fatal)\s*\(",
    "ruby": rf"(?<![\w.]){LOGGER}\.(?:debug|info|warn|error|fatal)\b",
    "rust": r"\b(?:trace|debug|info|warn|error)!\s*\(",
}
CALLS["kotlin"] = CALLS["java"]
LANGS = set(CALLS)
CALL = {lang: re.compile(pattern) for lang, pattern in CALLS.items()}
QUOTED = re.compile(r"([fFrRbB$@]{0,2})(\"(?:\\.|[^\"\\\n]){0,2000}\"|'(?:\\.|[^'\\\n]){0,2000}'|`(?:\\.|[^`\\]){0,2000}`)")
INSIDE = re.compile(r"\$\{([^{}\n]{1,200})\}|#\{([^{}\n]{1,200})\}|\{\$([^{}\n]{1,200})\}|\$(\w{1,60}(?:->\w{1,60})?)|(?<!\{)\{([^{}\n]{1,200})\}")
SECRET = re.compile(r"(?<![\w$])\$?(?:[\w$]{1,40}(?:\.|->|\?\.|::|!\.)){0,6}(\w{0,40}?(?:password|passwd|passwort|(?<![a-z])pwd|secret|secret_?key|access_?token|refresh_?token|api_?key|private_?key|card_?(?:number|no)|cvv|cvc))(?![\w(]|\s{0,3}(?:==|!=|is\b|\())", re.I)
FIELD = re.compile(r"\[\s{0,3}[\"':]{0,2}((?:\w{0,30}_)?(?:password|passwd|pwd|secret|access_?token|refresh_?token|api_?key|card_?(?:number|no)|cvv|cvc))[\"']?\s{0,3}\]|(?:\.get|getParameter|\.input|\.post|FormValue|PostFormValue)\(\s{0,3}[\"']((?:password|passwd|pwd|card_?number|cvv|cvc))[\"']", re.I)
# 값이 아니라 길이나 있는지만 적거나, 가리는 함수를 거친 것
SAFE = re.compile(r"(?:\b\w{0,40}(?:len|length|bool|boolean|mask|masked|redact|redacted|hide|hidden|hash|hashed|sha256|sha1|digest|encrypt|obfuscate|scrub|sanitize|isset|empty|strlen|size|count|type|isblank|isempty|exists|present|check|valid|validate|verify|fingerprint)\w{0,20}|!!|(?<![=!<>])!|\bnot|\btypeof)\s{0,3}\(?\s{0,3}[\"']?$", re.I)
AFTER = re.compile(r"\s{0,3}\)?\s{0,3}(?:\.(?:length|size|len|count|isEmpty|isBlank|present\?|blank\?|nil\?|is_some|is_none|is_empty|IsNullOrEmpty|HasValue)\b|\?(?!\.|\?|->)|[!=]=|\bis\b|\bif\b)")
NOT_VALUE = re.compile(r"(?:reset|forgot|change|update|invalid|wrong|no|missing|has|have|need|needs|require[sd]?|use|using|show|is|bad|empty|encrypted|hashed|masked|redacted|min|max|expired|check|set|with|old_|new_)_?(?:password|passwd|pwd|secret|\w{0,10}token|api_?key|card\w{0,10})$", re.I)
MOST = 400
# 요청에서 바로 꺼낸 값. 줄바꿈을 넣어 하지 않은 일을 한 것처럼 적을 수 있다
ASKED = {lang: re.compile(pattern) for lang, pattern in {
    "python": r"\brequest\.(?:args|form|values|headers|GET|POST|cookies|query_params|META)\b", "js": r"\breq(?:uest)?\.(?:(?:query|body|params|headers|cookies)\b|get\()", "php": r"\$_(?:GET|POST|REQUEST|COOKIE)\b|\$request->(?:input|get|query)\b",
    "java": r"\b(?:request|req)\.get(?:Parameter|Header|QueryString)\b", "go": r"\br(?:eq)?\.(?:FormValue|PostFormValue|Header\.Get|UserAgent|URL\.Query)\b", "cs": r"\bRequest\.(?:Query|Form|Headers)\b", "ruby": r"\bparams\[(?!:(?:controller|action)\b)|\brequest\.(?:user_agent|headers)\b"}.items()}
ESCAPED = re.compile(r"%r|!r\b|%q|%\+q|\brepr\b|\binspect\b|(?i:json|quote|escape|encode|sanitiz|replace|strip|clean|\bint\(|parseint|number\(|to_i\b|atoi|len\(|length)")


def arguments(text, at, ruby=False):
    """여는 괄호 뒤부터 짝이 맞는 닫는 괄호까지. 글 안의 괄호는 세지 않는다."""
    piece = text[at:at + 1500]
    if ruby and not piece.lstrip(" ").startswith("("):
        return piece.split("\n", 1)[0]
    bare = QUOTED.sub(lambda m: "_" * len(m[0]), piece)
    depth, start = 0, bare.find("(") if ruby else -1
    for n, c in enumerate(bare):
        if n <= start:
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if not depth:
                return piece[:n]
            depth -= 1
    return piece.split("\n", 1)[0]


def values_of(code, lang):
    """넘긴 값만 남긴다. 글은 지우고, 글 안에 끼워 넣은 값은 꺼낸다."""
    def keep(m):
        head, body = m[1], m[2]
        mixes = {"python": "f" in head.lower(), "js": body[0] == "`", "cs": "$" in head}.get(lang, lang in ("php", "ruby", "kotlin", "rust") and body[0] == '"')
        if not mixes:
            return '""'
        inside = [next(filter(None, i)) for i in (i.groups() for i in INSIDE.finditer(body)) if any(i)]
        return " , ".join(["", *(i.split(":")[0] if lang in ("python", "cs", "rust") else i for i in inside), ""]) or '""'
    return QUOTED.sub(keep, code)


def leaks(code, lang):
    for m in FIELD.finditer(code):
        if not SAFE.search(code[max(0, m.start() - 80):m.start()].rpartition(",")[2].partition("[")[0]) and not AFTER.match(code, m.end()):
            return m[1] or m[2]
    for m in SECRET.finditer(values_of(code, lang)):
        plain = m.string
        if NOT_VALUE.fullmatch(m[1]) or m[1].isupper() and lang != "python" or SAFE.search(plain[max(0, m.start() - 60):m.start()]) or AFTER.match(plain, m.end()):
            continue
        after = plain[m.end():m.end() + 3].lstrip()
        if after[:1] in ("=", ":") and after[:2] not in ("==", "::") or after[:1] == "." and not after[1:2].isspace() or after[:2] in ("?.", "->"):  # 이름만 적은 칸, 그 안의 다른 것
            continue
        return m[1]
    return ""


def add_logs(text, out):
    lang = out.lang
    if lang not in CALL:
        return
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    for m in list(CALL[lang].finditer(text))[:3000]:
        line = bisect_right(starts, m.start())
        if out.rows[line - 1].lstrip()[:2].startswith(("#", "//", "*", "/*")) or any((key, line) in out.found for key in ("applog", "secret")):
            continue
        code = arguments(text, m.end(), lang == "ruby")[:MOST * 3]
        if leaks(code, lang):
            out.add("seclog", line, "중간")
        elif lang in ASKED and ASKED[lang].search(joined(code, lang, m[0])) and not ESCAPED.search(code):
            out.add("logline", line, "낮음")


def joined(code, lang, call):
    """글에 섞여 들어가는 값만. 값을 이름과 함께 따로 넘기면 기록하는 쪽이 줄바꿈을 바꿔 적는다."""
    if lang == "js":  # 백틱 안이나 +로 이은 것
        mixed = " ".join(i for m in QUOTED.finditer(code) if m[2][0] == "`" for i in re.findall(r"\$\{([^{}\n]{1,200})\}", m[2]))
        return mixed or (values_of(code, lang) if "+" in values_of(code, lang) else "")
    if call.startswith(("slog.", "zap.")) or lang == "go" and not re.search(r"(?:Print|Fatal|Panic)|f\($", call):
        return ""
    return values_of(code, lang)
