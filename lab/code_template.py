"""HTML 템플릿(Jinja, Django)에서 위험한 줄 찾기. 템플릿을 그려 보지 않고 글자로만 읽는다."""

import bisect
import re

from lab.code_base import Problem, Problems, cover
from lab.pcap_base import clean

OPENERS = re.compile(r"(\{#)|(<!--)|(\{%-?\s{0,9}(?:raw|verbatim)\s{0,9}-?%\})")
CLOSERS = (re.compile(r"#\}"), re.compile("-->"), re.compile(r"\{%-?\s{0,9}end(?:raw|verbatim)\s{0,9}-?%\}"))
OUTPUT = re.compile(r"\{\{-?((?:[^{}\"']|\"[^\"]*\"|'[^']*'){1,1000}?)-?\}\}")
OFF = re.compile(r"\{%-?\s*autoescape\s+(false|off)\b[^%]*%\}")
# 화면 틀이나 JSON을 담는 script 묶음은 브라우저가 실행하지 않는다
SCRIPT, SCRIPT_END = re.compile(r"<script\b(?![^<>]{0,300}\btype\s*=\s*[\"']?(?:text/(?:x-|ng-)?(?:template|html|handlebars\w*|x-\w+)|text/x-|x-template|application/(?:\w+\+)?json))[^<>]*>", re.I), re.compile("</script", re.I)
FORM, FORM_END = re.compile(r"<form\b((?:\{\{[^{}]{0,300}\}\}|\{%[^%]{0,300}%\}|(?!\{\{[^{}]{0,300}\}\}|\{%[^%]{0,300}%\})[^<>]){0,3000})>", re.I), re.compile("</form", re.I)
HTML_SINK = re.compile(r"(\.(?:inner|outer)HTML\s*\+?=(?!=)|\bdocument\.write(?:ln)?\(|\.insertAdjacentHTML\([^,\n]{1,60},)\s*('[^'\\n]*'(?=\)?\s*(?:;|$))|\"[^\"\n]*\"(?=\)?\s*(?:;|$))|[^\n;]{1,300})", re.M)
CONSTANT = re.compile(r"\s*(?:(['\"`])(?:(?!\1|\$\{)[^\\])*\1|)\s*\)?\s*")
FIXED = re.compile(r"(['\"])[^'\"]*\1\s*(\|.*)?|[\d.]+")
OURS = re.compile(r"(url_for|static|csrf_token|csrf_field|super|get_flashed_messages)\s*\(|loop\.")
TAG_START = re.compile(r"<[a-zA-Z][^<>]*$")


def blank(text) -> str:
    """주석과 그대로 보여 주는 묶음을 지운다. 줄 번호가 밀리지 않게 줄바꿈은 남긴다."""
    out, pos, missing = [], 0, set()
    while (m := OPENERS.search(text, pos)):
        kind = m.lastindex - 1
        end = None if kind in missing else CLOSERS[kind].search(text, m.end())
        if not end:
            missing.add(kind)
        stop = end.end() if end else m.end()
        out += [text[pos:m.start()], re.sub(r"[^\n]", " ", text[m.start():stop])]
        pos = stop
    return "".join([*out, text[pos:]])


def blocks(text, start, end) -> list[tuple]:
    """(여는 태그, 안쪽이 끝나는 위치). 닫는 태그가 없으면 글 끝까지로 본다."""
    ends, found, last = [m.start() for m in end.finditer(text)], [], 0
    for m in start.finditer(text):
        if m.start() >= last:
            i = bisect.bisect_left(ends, m.end())
            last = ends[i] if i < len(ends) else len(text)
            found.append((m, last))
    return found


THYMELEAF = re.compile(r"\b(?:data-)?th:[a-z]|\[\[[$*#]\{|\[\([$*#]\{")
UTEXT = re.compile(r"\b(?:data-)?th:utext\s*=\s*(\"[^\"]{1,500}\"|'[^']{1,500}')")
INLINE = re.compile(r"\[\(([$*]\{[^{}]{1,300}\})\)\]|\[\[([$*]\{[^{}]{1,300}\})\]\]")
PREPROCESS = re.compile(r"__([$*]\{[^{}]{1,300}\})__")
TH_SOURCE = re.compile(r"\bparam\b|#(?:request|httpServletRequest)\b|\brequest\.")
TH_SAFE = re.compile(r"\s*(?:#\{|~\{|'[^'$]*'\s*$)|.*(?:#strings\.escapeXml|#fields|[iI]d\}|[cC]ount\}|size\(\)\})")


def find_thymeleaf(text, scripts) -> list[tuple]:
    """스프링의 화면(Thymeleaf)에서 이스케이프를 끈 곳과 두 번 풀이하는 곳."""
    found = []
    for m in UTEXT.finditer(text):
        value = m[1][1:-1].strip()
        if not TH_SAFE.match(value) and "{" in value:
            sure = bool(TH_SOURCE.search(value))
            found.append(("높음" if sure else "중간", "자동 이스케이프를 끔", *m.span(), "`th:utext`는 값을 그대로 HTML로 내보냅니다. 값 속의 `<script>`가 실행됩니다." + ("" if sure else " 사용자가 쓸 수 없는 값이라면 괜찮습니다."),
                          f'th:text="{value}"', "xss"))
    for m in INLINE.finditer(text):
        i = bisect.bisect_right([start for start, _, _ in scripts], m.start()) - 1
        inside = scripts[i] if i >= 0 and m.start() < scripts[i][1] else None
        value = m[1] or m[2]
        if inside and "th:inline" not in inside[2]:
            found.append(("높음", "스크립트 안에 값을 그대로 넣음", *m.span(), "`th:inline`이 없으면 자바스크립트에 맞춰 이스케이프하지 않습니다. 값이 따옴표나 줄을 끝내고 코드를 붙일 수 있습니다.",
                          f'<script th:inline="javascript">\n  const value = /*[[{value}]]*/ "";', "xss"))
        elif m[1]:
            sure = bool(TH_SOURCE.search(value))
            found.append(("높음" if sure else "중간", "자동 이스케이프를 끔", *m.span(), "`[( )]`는 값을 이스케이프하지 않고 내보냅니다." + ("" if sure else " 사용자가 쓸 수 없는 값이라면 괜찮습니다."), f"[[{value}]]", "xss"))
    for m in PREPROCESS.finditer(text):
        sure = bool(TH_SOURCE.search(m[1]))
        # *{__${name}__}는 화면 조각에 칸의 이름을 넘길 때 흔히 쓰는 모양이다
        if sure or text[max(0, m.start() - 2):m.start()] != "*{" and not re.search(r"(?:[iI]ndex|[iI]d|[cC]ount|[pP]ages?|[sS]tat\w*\.\w+|\{\w|[+-] ?\d+)\}$", m[0].strip("_")):
            found.append(("높음" if sure else "낮음", "값을 템플릿 식으로 다시 풀이함", *m.span(), "`__${ }__`는 값을 먼저 끼워 넣고, 그 결과를 식으로 한 번 더 실행합니다. 값에 `${T(java.lang.Runtime)...}` 같은 식이 들어가면 서버에서 실행됩니다."
                          + ("" if sure else " 사용자가 정할 수 없는 값이라면 괜찮습니다."), "th:text=\"${labels[key]}\"  <!-- 다시 풀이하지 않고 표에서 고른다 -->", "ssti"))
    return found


def find(text: str) -> list[tuple]:
    """(심각도, 제목, 시작 위치, 끝 위치, 까닭, 고친 코드, 심화 편)"""
    text, found = blank(text), []
    blocks_of_js = [(m.end(), end, m[0]) for m, end in blocks(text, SCRIPT, SCRIPT_END)]
    scripts = [(start, end) for start, end, _ in blocks_of_js]
    if THYMELEAF.search(text):
        found += find_thymeleaf(text, blocks_of_js)
    for m in OFF.finditer(text):
        found.append(("높음", "자동 이스케이프를 끔", *m.span(), "이 묶음 안의 값은 모두 HTML로 읽혀, 값 속의 `<script>`가 실행됩니다.",
                      "{% autoescape true %}", "xss"))
    place = 0
    for m in OUTPUT.finditer(text):
        inside = m.group(1).strip()
        value, *filters = [part.strip() for part in re.split(r"\|(?=(?:[^\"']|\"[^\"]*\"|'[^']*')*$)", inside)]
        if FIXED.fullmatch(inside) or OURS.match(inside):
            continue
        names = [f.partition("(")[0].partition(":")[0].strip() for f in filters]
        while place < len(scripts) and scripts[place][1] < m.start():
            place += 1
        in_script = place < len(scripts) and scripts[place][0] <= m.start()
        ready = "tojson" in names or "json_script" in names
        plain = " | ".join([value, *(f for f, n in zip(filters, names) if n not in ("safe", "tojson"))])
        before = text[max(0, m.start() - 500):m.start()]
        tag = TAG_START.search(before[before.rfind("<"):]) if "<" in before else None
        attr = re.search(r"([\w:@-]+)\s*=\s*([\"']?)((?:(?!\2)[^\s]|(?<=[\"'\w(;, ]) )*)$", tag.group()) if tag else None
        if in_script and not ready:
            found.append(("높음", "스크립트 안에 값을 그대로 넣음", *m.span(), "HTML 이스케이프는 자바스크립트 문법을 막지 못합니다. 값이 따옴표나 줄을 끝내고 코드를 붙일 수 있습니다.",
                          f"{{{{ {plain} | tojson }}}}  {{# 둘레의 따옴표는 지운다 #}}", "xss"))
        elif "safe" in names and not ready:
            found.append(("높음", "자동 이스케이프를 끔", *m.span(), "`|safe`는 값을 그대로 HTML로 내보냅니다. 값 속의 `<script>`가 실행됩니다.",
                          f"{{{{ {plain} }}}}", "xss"))
        elif attr and attr.group(1).lower().startswith("on") and not ready:
            found.append(("높음", "이벤트 속성에 값을 넣음", *m.span(), "브라우저가 이스케이프를 푼 다음 자바스크립트로 실행하기 때문에, 값이 코드가 될 수 있습니다.",
                          f'data-value="{{{{ {plain} }}}}"  {{# 스크립트에서 dataset.value로 읽는다 #}}', "xss"))
        elif attr and not attr.group(2) and not attr.group(3):
            found.append(("높음", "따옴표 없는 속성에 값을 넣음", *m.span(), "값에 빈칸을 넣어 `onmouseover=...` 같은 새 속성을 붙일 수 있습니다. 이스케이프로는 막히지 않습니다.",
                          f'{attr.group(1)}="{{{{ {inside} }}}}"', "xss"))
        elif attr and attr.group(1).lower() in ("href", "src", "action", "formaction") and not attr.group(3):
            found.append(("낮음", "주소 전체를 값으로 정함", *m.span(), "값이 `javascript:`로 시작하면 누를 때 코드가 실행됩니다. 사용자가 정하는 값이 아니라면 괜찮습니다.",
                          f"{{% if {value}.startswith(('https://', 'http://')) %}} … {{% endif %}}", "xss"))
    for m, end in blocks(text, FORM, FORM_END):
        if re.search(r"method\s*=\s*[\"']?post", m.group(1), re.I) and not re.search(r"csrf|hidden_tag|authenticity|\bth:action", text[m.start():end], re.I) and \
                not re.search(r"action\s*=\s*[\"']?https?://", m.group(1), re.I):
            found.append(("중간", "POST 폼에 CSRF 토큰이 없음", *m.span(), "다른 사이트가 로그인한 사용자의 브라우저로 같은 요청을 대신 보낼 수 있습니다.",
                          '<form method="post">\n  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">', "csrf"))
    for start, end in scripts:
        found += find_js(text[start:end], start)
    return found


def find_js_in(text: str) -> list[tuple]:
    """다른 언어의 화면에서 스크립트 묶음만 본다."""
    return [row for m, end in blocks(text, SCRIPT, SCRIPT_END) for row in find_js(text[m.end():end], m.end())]


# 파일에서 가져온 그림이나 코드에 적힌 글자만 담은 이름
FIXED_NAME = re.compile(r"^[ \t]*import\s+(\w{1,60})\s+from\s+[\"'][^\"'\n]{1,200}\.(?:svg|html)(?:\?raw)?[\"']|^[ \t]*const\s+(\w{1,60})\s*=\s*(?:\"[^\"\n]{0,2000}\"|'[^'\n]{0,2000}'|`[^`$]{0,2000}`)\s*;?[ \t]*$", re.M)


def find_js(text: str, offset: int = 0) -> list[tuple]:
    found = []
    fixed = {a or b for a, b in FIXED_NAME.findall(text)} if HTML_SINK.search(text) else set()
    for m in HTML_SINK.finditer(text):
        if CONSTANT.fullmatch(m.group(2).strip()) or m.group(2).strip().rstrip(");") in fixed or re.match(r"(?i)(dompurify|escape\w*|sanitize\w*)\b", m.group(2)):
            continue
        found.append(("중간", "스크립트가 값을 HTML로 넣음", offset + m.start(), offset + m.end(), "값에 사용자가 쓴 글이 들어 있으면 `<img onerror=...>` 같은 태그가 실행됩니다(DOM XSS).",
                      f"element.textContent = {m.group(2).strip().removesuffix(')')};", "xss"))
    return found


FIX = {"xss": "값은 템플릿의 자동 이스케이프에 맡기고, 스크립트에는 `tojson`으로 넘깁니다.", "ssti": "`__ __`로 다시 풀이하지 말고, 고를 수 있는 값을 표로 만들어 그 이름으로 꺼냅니다.", "csrf": "폼마다 토큰을 넣고 서버에서 확인합니다."}


def add_found(out: Problems, rows):
    """찾은 위치를 줄 번호로 바꿔 다른 언어의 검사 결과와 같은 모양으로 담는다."""
    starts = [0]
    for row in out.rows:
        starts.append(starts[-1] + len(row) + 1)
    for severity, title, start, _end, why, good, deep in rows:
        line = bisect.bisect(starts, start)
        out.found[title, line] = Problem(severity, title, line, clean(cover(out.rows[line - 1].strip()[:2000]), 200), why, FIX[deep], good, deep, deep)


def check(text: str) -> Problems:
    out = Problems(text, "html")
    add_found(out, find(text))
    if THYMELEAF.search(text):
        for row in out.found.values():
            row.fix = row.fix.replace("`tojson`으로", '`th:inline="javascript"`로')
    return out
