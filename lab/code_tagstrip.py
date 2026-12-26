"""받은 글에서 태그를 지우는 것으로 스크립트를 막으려 한 곳(tagstrip)을 찾는다.

script나 on 속성만 골라 지우는 줄은 막으려는 뜻이 분명하므로 그 줄만으로 알린다. 모든 태그를 지우는 줄은 글자만 꺼내는 평범한 일에도
쓰므로, 지운 값을 같은 함수에서 이스케이프하지 않고 HTML로 내보낼 때만 알린다.
"""

import re

from lab.code_shared import NOTE
from lab.code_unzip import around

CUTS = {  # 지우거나 바꾸는 함수
    "python": r"\bre\.sub\(|\.sub\(|\.replace\(", "js": r"\.replace(?:All)?\(", "php": r"\b(?:preg_replace|str_i?replace|mb_ereg_replace)\(", "java": r"\.replace(?:All|First)?\(", "kotlin": r"\.replace(?:First)?\(",
    "cs": r"\bRegex\.Replace\(|\.Replace\(", "ruby": r"\.gsub!?[ (]", "go": r"\.ReplaceAll(?:String|Literal\w{0,8})?\(|\bstrings\.Replace(?:All)?\(",
}
SINKS = {  # HTML로 내보내는 곳
    "python": r"\bMarkup\(|\bmark_safe\(|\bHTMLResponse\(|\|\s?safe\b", "js": r"\.(?:inner|outer)HTML\s?\+?=(?!=)|\.insertAdjacentHTML\(|\bdocument\.write(?:ln)?\(|\bdangerouslySetInnerHTML\b|\bv-html\b|\{@html\b|\$\([^)\n]{1,60}\)\.(?:html|append|prepend)\(",
    "php": r"(?<![\w$>])(?:echo|print)\b|<\?=|\{!!", "java": r"\b(?:out|writer|getWriter\(\))\.(?:print|println|write)\(|\.setEscapeModelStrings\(false\)|\bText\.raw\(", "kotlin": r"\bunsafe\s{0,3}\{|\braw\(|\bContentType\.Text\.Html\b|\bHtml\.fromHtml\(",
    "cs": r"\bHtml\.Raw\(|\bnew\s(?:Html|MvcHtml)String\(|\bMarkupString\b|\bInnerHtml\s?=|\.SetHtmlContent\(|\bAppendHtml\(", "ruby": r"\.html_safe\b|(?<![\w.])raw[ (]|<%==", "go": r"\btemplate\.HTML\(",
}
SAFE = re.compile(r"\b(?:htmlspecialchars|htmlentities|html\.escape|html\.EscapeString|HTMLEscapeString|HtmlEncode|htmlEscape|escapeHtml\w{0,2}|escapeHTML|html_escape|forHtml\w{0,20}|esc_html|esc_attr|DOMPurify\.sanitize|sanitizeHtml|nh3\.clean|bleach\.clean|Jsoup\.clean|textContent\s?=)", re.I)
PICKED = re.compile(r"<\(?\??:?(?:\\s\*|\\/\??|/\??)?\(?\??:?script\b|<\\?/?script|[\"'/ (|s]\\?b?on(?:\\w|\[a-z\]|\[\^=\]|click|error|load)[+*]?", re.I)
WHOLE = re.compile(r"</?\??\(?(?:\[\^>\]|\[\^<>\]|\.)\{?[*+]?[\d,}]{0,6}\??\)?>|<\(\.\|\\n\)\*\?>|<\\?/\?\[")
EMPTY = re.compile(r",\s{0,3}(?:\"\"|''|``|\[\]byte\(\"\"\)|string\.Empty|String\.Empty)")
KEPT = re.compile(r"\bstrip_tags\(\s{0,3}[^\n]{1,200}?,\s{0,3}(?:[\"'](?:\s|<)[^\"'\n]{1,300}|\[\s?[\"'][a-zA-Z])")
MADE = re.compile(r"\b([A-Za-z_]\w{0,60})\s{0,3}(?::?=|:\s?\w{1,20}\s?=)(?!=)")
LANGS = set(CUTS)
CUTS, SINKS = ({lang: re.compile(p) for lang, p in table.items()} for table in (CUTS, SINKS))


def add_strips(text, out):
    lang = out.lang
    if not CUTS[lang].search(text) and "strip_tags(" not in text:
        return
    rows = text.split("\n")
    for no, row in enumerate(rows):
        if len(row) > 1000 or NOTE.match(row):
            continue
        if lang == "php" and KEPT.search(row) and not SAFE.search(row):
            out.add("tagstrip", no + 1, "중간", unsure=True)
            continue
        if not CUTS[lang].search(row) or not EMPTY.search(row):
            continue
        picked, whole = PICKED.search(row), WHOLE.search(row)
        if not picked and not whole:
            continue
        body = around(rows, no + 1)
        texts = WHOLE.search(body) or re.search(r"\bstrip_tags\(\s?[^,\n]{1,120}\)", body)  # 글자만 꺼내는 일의 한 부분
        shown = [r for r in body.split("\n") if SINKS[lang].search(r) and not SAFE.search(r)]
        name = MADE.search(row)
        used = SINKS[lang].search(row) and not SAFE.search(row) or name and any(re.search(rf"(?<![\w$]){re.escape(name[1])}\b", r) or f"${name[1]}" in r for r in shown)
        if used or picked and not texts and not SAFE.search(body):
            out.add("tagstrip", no + 1, "중간", unsure=True)
