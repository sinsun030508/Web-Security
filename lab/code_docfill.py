"""워드, 엑셀, 한글 문서의 안쪽 XML에 받은 값을 바꾸지 않고 끼워 넣는 곳을 찾는다.

.docx와 .hwpx는 XML을 묶은 파일이라, 서식의 `{{이름}}`을 값으로 바꿀 때 `<`와 `&`를 바꿔 적지 않으면 문서의 구조가 달라진다.
"""

import re

from lab.code_icsline import TESTS, made_before

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go"}
FILE = re.compile(r"Contents/section|word/(?:document|header|footer)\d{0,2}\.xml|xl/(?:sharedStrings|worksheets/sheet)|ppt/slides/slide")
MARK = r"(?!`\$\{)(?P<q>[\"'`/])\\?(?:\{\{?|\$\\?\{|%|@@?|\[\[?|<<|#\{?|__)[\w .:-]{1,60}\\?(?:\}\}?|%|@@?|\]\]?|>>|#|__)(?P=q)[gimsu]{0,3}"
CALL = {
    "go": re.compile(r"\bstrings\.Replace(?:All)?\([^\"`\n]{1,200},[ \t]*" + MARK + r"[ \t]*,[ \t]*(?P<value>[^\n]{1,300})"),
    "php": re.compile(r"\bstr_i?replace\([ \t\r\n]{0,40}" + MARK + r"[ \t]*,[ \t]*(?P<value>[^\n]{1,300})"),
    "ruby": re.compile(r"\.g?sub!?\([ \t]*" + MARK + r"[ \t]*(?:,[ \t]*|\)[ \t]*\{[ \t]*)(?P<value>[^\n]{1,300})"),
}
OTHER = re.compile(r"\.(?:replace|replaceAll|Replace|replaceFirst)\([ \t]*(?:new RegExp\([ \t]*)?" + MARK + r"\)?(?:\.toRegex\(\))?[ \t]*,[ \t]*(?P<value>[^\n]{1,300})")
MADE_SAFE = re.compile(r"(?i)(?<!d)esc|xml|html|encod|sanit|quote|clean|int\(|\(int\)|intval|\.to_i\b|\bItoa\(|parseInt|Number\(|len\(|count|\.toFixed|format\(|strftime|isoformat|\bnow\b|\bdate")
CONSTANT = re.compile(r"\s*(?:[rb]?\"[^\"{$#\n]*\"|[rb]?'[^'\n]*'|\"\\\\|\d|None\b|null\b|true\b|false\b|[A-Z][A-Z0-9_]*(?![\w.(]))")
NAME = re.compile(r"[A-Za-z_]\w{0,60}")
NOTE = re.compile(r"[ \t]*(?://|#|\*|/\*)")


def argument(text):
    """괄호가 닫히거나 쉼표가 나올 때까지의 값 하나."""
    deep = 0
    for i, c in enumerate(text):
        if c in "([{":
            deep += 1
        elif c in ")]}":
            deep -= 1
            if deep < 0:
                return text[:i]
        elif c == "," and deep == 0:
            return text[:i]
    return text


def add_fills(text, out, lang):
    if not FILE.search(text) or TESTS.search(text):
        return
    for m in list(CALL.get(lang, OTHER).finditer(text))[:200]:
        value, no = argument(m["value"]), text.count("\n", 0, m.start()) + 1
        if NOTE.match(out.rows[no - 1]) or CONSTANT.match(value) or MADE_SAFE.search(value):
            continue
        if any(made_before(text[:m.start()], name) for name in list(dict.fromkeys(NAME.findall(value)))[:6]):
            continue
        out.add("docfill", no, "중간", True)
