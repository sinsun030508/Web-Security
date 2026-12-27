"""태그를 지우는 방법들과 브라우저가 HTML 조각을 읽는 규칙. 아무것도 실행하지 않고 글자로만 센다.

브라우저의 규칙은 HTML 표준의 글자 읽기를 옮긴 것이고, 표와 선택 목록 안에서 자리를 옮기는 규칙은 넣지 않았다.
"""

import re
from dataclasses import dataclass, field
from html.entities import html5
from html.parser import HTMLParser

SPACE = "\t\n\f\r "
RAW = {"style", "xmp", "iframe", "noembed", "noframes", "noscript"}
HALF_RAW = {"textarea", "title"}
VOID = {"img", "br", "input", "hr", "embed", "base", "meta", "link", "area", "col", "source", "track", "wbr", "param"}
# svg와 math 안에서 만나면 밖으로 나오는 태그
LEAVE = set("b big blockquote body br center code dd div dl dt em embed h1 h2 h3 h4 h5 h6 head hr i img li listing menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var".split())
MATH_TEXT = {"mi", "mo", "mn", "ms", "mtext"}
SVG_DOOR = {"foreignobject", "desc", "title"}
SPECIAL = set("address applet area article aside base basefont bgsound blockquote body br button caption center col colgroup dd details dir div dl dt embed fieldset figcaption figure footer form frame frameset h1 h2 h3 h4 h5 h6 "
              "head header hgroup hr html iframe img input li link listing main marquee menu meta nav noembed noframes noscript object ol p param plaintext pre script search section select source style summary table tbody td template "
              "textarea tfoot th thead title tr track ul wbr xmp".split())
NUMERIC = {0x80: 0x20AC, 0x82: 0x201A, 0x83: 0x192, 0x84: 0x201E, 0x85: 0x2026, 0x86: 0x2020, 0x87: 0x2021, 0x88: 0x2C6, 0x89: 0x2030, 0x8A: 0x160, 0x8B: 0x2039, 0x8C: 0x152, 0x8E: 0x17D, 0x91: 0x2018, 0x92: 0x2019,
           0x93: 0x201C, 0x94: 0x201D, 0x95: 0x2022, 0x96: 0x2013, 0x97: 0x2014, 0x98: 0x2DC, 0x99: 0x2122, 0x9A: 0x161, 0x9B: 0x203A, 0x9C: 0x153, 0x9E: 0x17E, 0x9F: 0x178}
REFERENCE = re.compile(r"&(?:#([0-9]{1,40});?|#[xX]([0-9A-Fa-f]{1,40});?|([A-Za-z][A-Za-z0-9]{1,40};?))")


def unescape(text, in_value=False):
    """`&lt;` 같은 적기를 글자로. 속성 값 안에서는 세미콜론이 없는 이름을 덜 바꾼다."""
    def one(m):
        if m[3] is None:
            code = int(m[1]) if m[1] else int(m[2], 16)
            if code == 0 or code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                return "\ufffd"
            return chr(NUMERIC.get(code, code))
        for size in range(len(m[3]), 1, -1):
            name = m[3][:size]
            if name in html5:
                after = (m[3] + text[m.end():m.end() + 1])[size:size + 1]
                if in_value and name[-1] != ";" and re.match(r"[=A-Za-z0-9]", after):
                    return m[0]
                return html5[name] + m[3][size:]
        return m[0]
    return REFERENCE.sub(one, text)


@dataclass
class Tag:
    name: str
    attrs: dict
    kind: str = "html"  # html, svg, math
    body: str = ""  # script와 style처럼 글자로만 읽는 태그의 속


@dataclass
class Page:
    tags: list = field(default_factory=list)
    text: str = ""  # 화면의 글자만 꺼낸 것(textContent)
    cut: str = ""  # 닫히지 않아 버린 태그


def read_tag(text, at):
    """이름의 첫 글자부터 읽는다. (이름, 속성, 스스로 닫는지, 다음 자리). 끝까지 닫히지 않으면 None."""
    end = len(text)
    start = at
    while at < end and text[at] not in "\t\n\f />":
        at += 1
    name, attrs = lower(text[start:at]), {}
    while at < end:
        c = text[at]
        if c == ">":
            return name, attrs, False, at + 1
        if c == "/":
            if text[at + 1:at + 2] == ">":
                return name, attrs, True, at + 2
            at += 1
            continue
        if c in SPACE:
            at += 1
            continue
        start = at
        at += 1  # 맨 앞의 =은 이름에 든다
        while at < end and text[at] not in "\t\n\f />=":
            at += 1
        key, value = lower(text[start:at]), ""
        while at < end and text[at] in SPACE:
            at += 1
        if text[at:at + 1] == "=":
            at += 1
            while at < end and text[at] in SPACE:
                at += 1
            quote = text[at:at + 1]
            if quote in ('"', "'") and quote:
                stop = text.find(quote, at + 1)
                if stop < 0:
                    return None
                value, at = text[at + 1:stop], stop + 1
            elif quote != ">":
                start = at
                while at < end and text[at] not in "\t\n\f >":
                    at += 1
                value = text[start:at]
        attrs.setdefault(key, unescape(value, True))
    return None


def lower(text):
    return re.sub(r"[A-Z]+", lambda m: m[0].lower(), text)


def script_end(text, at):
    """</script가 시작하는 자리. `<!--`와 `<script`가 이어지면 그 안의 </script>는 끝이 아니다."""
    mode = 0
    for m in re.finditer(r"<!(?=--)|(?=(-->))|<(/?)script(?=[\t\n\f />])", text[at:], re.I):
        if m[0] == "<!":
            mode = mode or 1
        elif m[1]:
            mode = 0
        elif m[2]:
            if mode < 2:
                return at + m.start()
            mode = 1
        elif m[0] and mode == 1:
            mode = 2
    return -1


def fence(text, at):
    """`<!--` 다음 자리에서 주석이 끝난 다음 자리."""
    if m := re.compile(r"-?>").match(text, at):
        return m.end()
    m = re.compile(r"--!?>").search(text, at)
    return m.end() if m else len(text)


class Browser:
    def __init__(self, text):
        self.text = re.sub(r"\r\n?", "\n", text)
        self.page, self.stack, self.words = Page(), [], []

    def door(self, node):
        return node.kind == "math" and (node.name in MATH_TEXT or node.name == "annotation-xml" and node.attrs.get("encoding", "").lower() in ("text/html", "application/xhtml+xml")) or node.kind == "svg" and node.name in SVG_DOOR

    def foreign(self):
        return bool(self.stack) and self.stack[-1].kind != "html"

    def out(self):
        while self.stack and self.stack[-1].kind != "html" and not self.door(self.stack[-1]):
            self.stack.pop()

    def put(self, name, attrs, kind="html", keep=True):
        tag = Tag(name, attrs, kind)
        self.page.tags.append(tag)
        if keep:
            self.stack.append(tag)
        return tag

    def start(self, name, attrs, closed, at):
        """여는 태그 하나. 다음에 읽을 자리를 돌려준다."""
        top = self.stack[-1] if self.stack else None
        inside = self.foreign() and not (self.door(top) and not (top.name in MATH_TEXT and name in ("mglyph", "malignmark")) or top.kind == "math" and top.name == "annotation-xml" and name == "svg")
        if inside and (name in LEAVE or name == "font" and attrs.keys() & {"color", "face", "size"}):
            self.out()
            inside = False
        if inside:
            self.put(name, attrs, top.kind, not closed)
            return at
        if name in ("svg", "math"):
            self.put(name, attrs, name, not closed)
            return at
        name = "img" if name == "image" else name
        if name == "p" or name in SPECIAL - VOID - {"script", "style", "title", "textarea", "iframe", "noscript", "noembed", "noframes", "template", "object", "marquee", "applet", "button", "select"}:
            self.close_p()
        if name in VOID:
            self.put(name, attrs, keep=False)
            return at
        if name == "plaintext":
            self.words.append(self.text[at:])
            self.put(name, attrs)
            return len(self.text)
        if name not in RAW and name not in HALF_RAW and name != "script":
            self.put(name, attrs)
            return at
        tag = self.put(name, attrs, keep=False)
        if name == "script":
            stop = script_end(self.text, at)
        else:
            m = re.compile(rf"</{name}(?=[\t\n\f />])", re.I).search(self.text, at)
            stop = m.start() if m else -1
        tag.body = self.text[at:stop if stop >= 0 else len(self.text)]
        if name == "textarea":
            tag.body = tag.body.removeprefix("\n")
        if name in HALF_RAW:
            tag.body = unescape(tag.body)
        self.words.append(tag.body)
        if stop < 0:
            return len(self.text)
        after = read_tag(self.text, stop + 2)
        return after[3] if after else self.lose(stop)

    def lose(self, at):
        self.page.cut = self.text[at:]
        return len(self.text)

    def close_p(self):
        for no in range(len(self.stack) - 1, -1, -1):
            node = self.stack[no]
            if node.kind == "html" and node.name == "p":
                del self.stack[no:]
                return True
            if self.door(node) or node.kind == "html" and node.name in ("button", "applet", "marquee", "object", "template", "table", "td", "th", "caption"):
                return False
        return False

    def finish(self, name):
        if self.foreign():
            if name in ("br", "p"):
                self.out()
            else:
                for no in range(len(self.stack) - 1, -1, -1):
                    if self.stack[no].kind == "html":
                        break
                    if self.stack[no].name == name:
                        del self.stack[no:]
                        return
        if name == "br":
            self.put("br", {}, keep=False)
        elif name == "p":
            if not self.close_p():
                self.page.tags.append(Tag("p", {}))
        else:
            for no in range(len(self.stack) - 1, -1, -1):
                node = self.stack[no]
                if node.kind == "html" and node.name == name:
                    del self.stack[no:]
                    return
                if self.door(node) or node.kind == "html" and node.name in SPECIAL and name not in SPECIAL:
                    return

    def read(self):
        text, at, end = self.text, 0, len(self.text)
        while at < end:
            less = text.find("<", at)
            if less < 0:
                less = end
            if less > at:
                self.words.append(unescape(text[at:less]))
                at = less
                continue
            after = text[at + 1:at + 2]
            if re.match(r"[A-Za-z]", after):
                found = read_tag(text, at + 1)
                at = self.start(*found) if found else self.lose(at)
            elif after == "/" and re.match(r"[A-Za-z]", text[at + 2:at + 3]):
                found = read_tag(text, at + 2)
                if found:
                    self.finish(found[0])
                at = found[3] if found else self.lose(at)
            elif text.startswith("<!--", at):
                at = fence(text, at + 4)
            elif text.startswith("<![CDATA[", at) and self.foreign():
                stop = text.find("]]>", at)
                self.words.append(text[at + 9:stop if stop >= 0 else end])
                at = stop + 3 if stop >= 0 else end
            elif after in ("!", "?") and after or after == "/" and at + 2 < end:
                stop = text.find(">", at + 2)
                at = stop + 1 if stop >= 0 else end
            else:
                self.words.append("</" if after == "/" else "<")
                at += 2 if after == "/" else 1
        self.page.text = "".join(self.words)
        return self.page


def browse(text):
    return Browser(text).read()


# ---- 지우는 방법들 ----

def kept(tag, allowed):
    """PHP가 허용 목록과 견줄 때처럼 태그를 이름만 남긴다."""
    name, seen = "", False
    for no, c in enumerate(tag):
        if c == ">":
            break
        if c == "<":
            name += c
        elif c not in " \t\n\r\v\f":
            seen = True
            if c != "/" or tag[no - 1] != "<" and tag[no + 1] != ">":
                name += c.lower() if c.isascii() else c
        elif seen:
            break
    return name + ">" in allowed


def php_strip(text, allowed=""):
    """PHP 8의 strip_tags(). 따옴표와 괄호를 세는 순서까지 옮겼다."""
    out, tag, last = [], [], ""
    state = depth = rounds = 0
    quote, xml = "", False
    for at, c in enumerate(text):
        before, after = text[at - 1] if at else "", text[at + 1:at + 2]
        if state == 0:
            if c == "<":
                if quote:
                    pass
                elif after and after in " \t\n\r\v\f":
                    out.append(c)
                else:
                    last, state = "<", 1
                    tag.append(c)
            elif c == ">":
                if depth:
                    depth -= 1
                elif not quote:
                    out.append(c)
            elif c != "\0":
                out.append(c)
        elif state == 1:
            if c == "\0":
                continue
            if c == "<" and quote:
                continue
            if c == "<" and not (after and after in " \t\n\r\v\f"):
                depth += 1
                continue
            if c == ">":
                if depth:
                    depth -= 1
                elif not quote:
                    last = ">"
                    if xml and before == "-":
                        continue
                    state, xml = 0, False
                    tag.append(c)
                    if allowed and kept("".join(tag), allowed):
                        out += tag
                    tag = []
                continue
            if c in "\"'" and (not quote or c == quote):
                quote = "" if quote else c
            if c == "!" and before == "<":
                state, last = 3, c
            elif c == "?" and before == "<":
                state, rounds = 2, 0
            else:
                tag.append(c)
        elif state == 2:
            if c == "(" and last not in ("'", '"'):
                last, rounds = c, rounds + 1
            elif c == ")" and last not in ("'", '"'):
                last, rounds = c, rounds - 1
            elif c == ">":
                if depth:
                    depth -= 1
                elif not quote and not rounds and last != '"' and before == "?":
                    state, tag = 0, []
            elif c in "\"'" and before != "\\":
                last = "" if last == c else c if last != "\\" else last
                if not quote or c == quote:
                    quote = "" if quote else c
            elif c in "lL" and at > 4 and re.fullmatch(r"<\?[xX][mM]", text[at - 4:at]):
                state, xml = 1, True
        elif state == 3:
            if c == ">":
                if depth:
                    depth -= 1
                elif not quote:
                    state, tag = 0, []
            elif c in "\"'" and before != "\\" and (not quote or c == quote):
                quote = "" if quote else c
            elif c == "-" and text[max(at - 2, 0):at] == "!-":
                state = 4
            elif c in "eE" and at > 6 and re.fullmatch(r"(?i:doctyp)", text[at - 6:at]):
                state = 1
        elif c == ">" and not quote and text[max(at - 2, 0):at] == "--":
            state, tag = 0, []
    return "".join(out)


class Words(HTMLParser):
    """파이썬에서 흔히 쓰는, 글자만 모으는 읽기."""

    def __init__(self):
        super().__init__()
        self.words = []

    def handle_data(self, data):
        self.words.append(data)


def python_text(text):
    parser = Words()
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError, NotImplementedError):  # 옛 판은 이상한 `<![` 앞에서 멈춘다
        pass
    return "".join(parser.words)


ANY_TAG = re.compile(r"<[^>]*>")
SCRIPT_TAG = re.compile(r"<script[^>]*>[\s\S]*?</script>", re.I | re.A)
ON_VALUE = re.compile(r" on[a-z]+=(?:\"[^\"]*\"|'[^']*')", re.I | re.A)
ALLOWED = "<a><b><p>"

WAYS = [  # (이름, 어떻게 적는지, 함수)
    ("모든 태그를 지우는 정규식", "/<[^>]*>/g", lambda t: ANY_TAG.sub("", t)),
    ("script 태그만 지우는 정규식", "/<script[^>]*>[\\s\\S]*?<\\/script>/gi", lambda t: SCRIPT_TAG.sub("", t)),
    ("on으로 시작하는 속성을 지우는 정규식", "/ on[a-z]+=(\"[^\"]*\"|'[^']*')/gi", lambda t: ON_VALUE.sub("", t)),
    ("PHP strip_tags", "strip_tags($글)", php_strip),
    ("PHP strip_tags에 허용 목록을 줌", f"strip_tags($글, '{ALLOWED}')", lambda t: php_strip(t, ALLOWED)),
    ("파이썬 html.parser로 글자만 모음", "HTMLParser.handle_data", python_text),
    ("브라우저에서 글자만 꺼냄", "DOMParser … textContent", lambda t: browse(t).text),
]
