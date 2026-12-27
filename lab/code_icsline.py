"""달력 파일(.ics)을 글로 이어 붙이면서, 받은 제목이나 설명을 바꾸지 않고 넣는 곳을 찾는다.

달력 파일은 한 줄이 한 칸이라, 값에 줄바꿈이 있으면 그 뒤가 새 칸이 된다.
"""

import re

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go"}
FILE = re.compile(r"BEGIN:V(?:CALENDAR|EVENT)")
FIELD = re.compile(r"(?<![A-Z-])(?:SUMMARY|DESCRIPTION|LOCATION|COMMENT|CONTACT)(?:;[^:\"'`\n]{0,80})?:|(?<![A-Z-])(?:ORGANIZER|ATTENDEE);(?:[A-Z-]{1,20}=[A-Z-]{1,20};){0,5}CN=\\?\"?")
VALUE = re.compile(r"[$#]?\{([^{}\n]{1,200})\}"  # f"SUMMARY:{x}", `SUMMARY:${x}`, "SUMMARY:#{x}"
                   r"|\{?\$([A-Za-z_][\w>\-\[\]'\"]{0,100})"  # "SUMMARY:$x"
                   r"|[\"'`]\)?[ \t]*(?:\+|\.|<<|,|\.(?:append|Append|write|print)\()[ \t]*([^\n]{1,200})"  # "SUMMARY:" + x
                   r"|(%s[^\n]{1,300})")  # "SUMMARY:%s" % x
MADE_SAFE = re.compile(r"(?i)(?<!d)esc|sanit|clean|fold|replace|encod|gsub|strtr|translate|quote|strip_?(?:lines?|newlines?)|safe|normali[sz]e|to_?ical|format_?text|split\(")
CONSTANT = re.compile(r"[\s\"'`\\rn]*(?:\d|[\"'`]|\\|$|[A-Z][A-Z0-9_]*(?![\w.(]))")
NAME = re.compile(r"[A-Za-z_]\w{0,60}")
TESTS = re.compile(r"(?i)\bassert|\bexpect\(|\bshould\b|@Test\b|\bdescribe\(|\bdef test_|\[Fact\]|\bfunc Test")
NOTE = re.compile(r"[ \t]*(?://|#|\*|/\*)")


def add_lines(text, out, lang):
    if not FILE.search(text) or TESTS.search(text):
        return
    for m in list(FIELD.finditer(text))[:200]:
        value = VALUE.match(text, m.end())
        if not value:
            continue
        what = next(g for g in value.groups() if g)
        no = text.count("\n", 0, m.start()) + 1
        if NOTE.match(out.rows[no - 1]) or CONSTANT.match(what) or MADE_SAFE.search(out.rows[no - 1][:2000]):
            continue
        if any(made_before(text[:m.start()], name) for name in list(dict.fromkeys(NAME.findall(what)))[:6]):
            continue
        out.add("icsline", no, "중간", True)


def made_before(before, name):
    """같은 이름에 앞에서 바꾼 값을 담았는지."""
    return any(MADE_SAFE.search(m[1]) for m in re.finditer(r"(?<![\w.])\$?" + re.escape(name) + r"[ \t]*:?=(?!=)[ \t]*([^\n]{1,300})", before[-20_000:]))
