"""메일 주소 글 하나를 프로그램마다 누구에게 보내는 주소로 읽는지. 라이브러리를 부르지 않고 규칙만 옮겼다.

read(이름, 글)은 읽은 주소의 목록을 돌려준다. 빈 목록이면 거절한 것이다. 파이썬만 표준 라이브러리의 읽는 부분을 그대로 쓴다.
"""

import ipaddress
import re
from email._parseaddr import AddressList

PROGRAMS = {
    "py": ("Python", "email.utils.parseaddr"), "nm": ("JavaScript", "Nodemailer 7.0.6"), "go": ("Go", "net/mail"), "php": ("PHP", "filter_var"), "rb": ("Ruby", "URI::MailTo::EMAIL_REGEXP"),
}
CHECKS = {  # 회사 메일인지 보는 흔한 확인. 회사의 도메인은 소문자로 넣는다
    "ends": ('address.endsWith("@회사")', lambda text, home: text.endswith("@" + home)),
    "bare": ('address.endsWith("회사")', lambda text, home: text.endswith(home)),
    "has": ('address.includes("@회사")', lambda text, home: "@" + home in text),
    "second": ('address.split("@")[1] === "회사"', lambda text, home: text.split("@")[1:2] == [home]),
    "last": ('address.split("@").pop() === "회사"', lambda text, home: text.split("@")[-1] == home),
}
JS_SPACE = " \t\n\r\v\f\u00a0\ufeff\u2028\u2029\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"


# ---- 파이썬 ----

def pieces(text):
    """`\\\\`와 다음 글자를 한 조각으로 묶는다."""
    return [(m.start() + len(m[0]) - 1, m[0]) for m in re.finditer(r"\\?[\s\S]|\\\Z", text)]


def unquoted(text):
    """따옴표로 감싼 곳을 뺀다."""
    start, opened, out = 0, None, []
    for at, piece in pieces(text):
        if piece == '"':
            if opened is None:
                opened = at
            else:
                out.append(text[start:opened])
                start, opened = at + 1, None
    return "".join([*out, text[start:]])


def py(text):
    depth = 0
    for _at, piece in pieces(unquoted(text)):
        depth += (piece == "(") - (piece == ")")
        if depth < 0:
            return []
    if depth:
        return []
    found = AddressList(text).addresslist
    if len(found) != 1 or "[" in found[0][1] or not found[0][1]:
        return []
    return [found[0][1]]


# ---- Nodemailer 7.0.6 ----

CLOSES = {'"': '"', "(": ")", "<": ">", ",": "", ":": ";", ";": ""}


def tokens(text):
    out, closing, node, escaped = [], "", None, False
    for i, c in enumerate(text):
        if escaped:
            pass
        elif c == closing:
            follow = text[i + 1:i + 2]
            out.append(["op", c, bool(follow) and follow not in " \t\r\n,;"])
            node, closing = None, ""
            continue
        elif not closing and c in CLOSES:
            out.append(["op", c, False])
            node, closing = None, CLOSES[c]
            continue
        elif closing == '"' and c == "\\":
            escaped = True
            continue
        if node is None:
            node = ["text", "", False]
            out.append(node)
        c = " " if c == "\n" else c
        if c >= "!" or c in " \t":
            node[1] += c
        escaped = False
    for token in out:
        token[1] = token[1].strip(JS_SPACE)
    return [t for t in out if t[1]]


NOT_SPACE = f"[^@{JS_SPACE}]"
WHOLE = re.compile(f"{NOT_SPACE}+@{NOT_SPACE}+")
INSIDE = re.compile(f"[{JS_SPACE}]*\\b{NOT_SPACE}+@[^{JS_SPACE}]+\\b[{JS_SPACE}]*", re.A)


def nm(text):
    out, one = [], []
    for token in [*tokens(text), ["op", ",", False]]:
        if token[0] == "op" and token[1] in ",;":
            if one:
                out += mailbox(one)
            one = []
        else:
            one.append(token)
    return out


def mailbox(parts):
    data, state, group = {"address": [], "comment": [], "group": [], "text": []}, "text", False
    for i, (kind, value, _joined) in enumerate(parts):
        if kind == "op":
            state = {"<": "address", "(": "comment", ":": "group"}.get(value, "text")
            group = group or value == ":"
            continue
        if state == "address":
            value = re.sub(f"^[^<]*<[{JS_SPACE}]*", "", value)
        if i and parts[i - 1][2] and data[state]:
            data[state][-1] += value
        else:
            data[state].append(value)
    if group:
        return nm(",".join(data["group"]))
    words, found = data["text"] or data["comment"], data["address"]
    if not found:
        for i in range(len(words) - 1, -1, -1):
            if WHOLE.fullmatch(words[i]):
                found = [words[i]]
                break
        else:
            for i in range(len(words) - 1, -1, -1):
                if m := INSIDE.search(words[i]):  # 글 속에서 주소처럼 생긴 것을 찾아 쓴다
                    found = [m[0].strip(JS_SPACE)]
                    break
    if found and found[0]:
        rest = " ".join([*words, *found[1:]])
        return [found[0]] if "@" in found[0] or rest and rest != found[0] else []
    whole = " ".join([*words, *found[1:]])
    return [whole] if "@" in whole else []


# ---- Go ----

CODED = re.compile(r"=\?(?i:utf-8|iso-8859-1|us-ascii)\?(?:[qQ]\?(?:=[0-9A-Fa-f]{2}|[!-<>@-~])*|[bB]\?[A-Za-z0-9+/]*={0,2})\?=")
SPECIALS = '()<>[]:;@\\,"'


class Bad(Exception):
    pass


class Go:
    def __init__(self, text):
        self.text, self.at = text, 0

    def peek(self):
        return self.text[self.at:self.at + 1]

    def take(self, c):
        if self.peek() != c:
            return False
        self.at += 1
        return True

    def need(self, ok):
        if not ok:
            raise Bad

    def space(self):
        while self.peek() and self.peek() in " \t":
            self.at += 1

    def comments(self):
        self.space()
        while self.take("("):
            depth = 1
            while self.peek() and depth:
                if self.peek() == "\\" and self.at + 1 < len(self.text):
                    self.at += 1
                elif self.peek() == "(":
                    depth += 1
                elif self.peek() == ")":
                    depth -= 1
                self.at += 1
            self.need(not depth)
            self.space()

    def atom(self, loose=False):
        start = self.at
        while self.peek() and self.peek() not in SPECIALS and self.peek() > " " and self.peek() != "\x7f":
            self.at += 1
        got = self.text[start:self.at]
        self.need(got and (loose or not (got.startswith(".") or got.endswith(".") or ".." in got)))
        return got

    def quoted(self):
        start, out = self.at, []
        self.at += 1
        while (c := self.peek()) != '"':
            if c == "\\":
                self.at += 1
                c = self.peek()
            if not c or c != "\t" and (c < " " or c == "\x7f"):
                self.at = start
                raise Bad
            out.append(c)
            self.at += 1
        self.at += 1
        return "".join(out)

    def spec(self):
        start = self.at
        try:
            self.space()
            local = self.quoted() if self.peek() == '"' else self.atom()
            self.need(local and self.take("@"))
            self.space()
            if not self.take("["):
                return f"{local}@{self.atom()}"
            m = re.compile(r"[^\[\]\\\x00-\x20\x7f]*\]").match(self.text, self.at)
            self.need(m)
            self.at = m.end()
            self.need(literal(m[0][:-1]))
            return f"{local}@[{m[0]}"
        except Bad:
            self.at = start
            raise

    def phrase(self):
        words, coded = 0, False  # 풀어 쓸 이름(`=?utf-8?…?=`)만 이어지면 뒤의 주석을 건너뛰지 않는다
        while True:
            if words:
                self.comments()
            self.space()
            if not self.peek():
                break
            before = self.at
            try:
                got = self.quoted() and "" if self.peek() == '"' else self.atom(True)
            except Bad:
                self.at = before
                break
            if CODED.fullmatch(got):
                coded = True
            else:
                words, coded = words + 1 + coded, False
        # 빈 글이면 이름 없이 끝난다
        self.need(words or coded or not self.peek())

    def address(self, group=True):
        self.space()
        self.need(self.peek())
        try:
            spec = self.spec()
        except Bad:
            pass
        else:
            self.space()
            if self.peek() == "(":
                self.one_comment()
            return [spec]
        if self.peek() != "<":
            self.phrase()
        self.space()
        if group and self.take(":"):
            return self.group()
        self.need(self.take("<"))
        spec = self.spec()
        self.need(self.take(">"))
        return [spec]

    def one_comment(self):
        """주석 하나만 읽는다. 나머지는 부른 곳이 읽는다."""
        self.comments()

    def group(self):
        out = []
        self.space()
        if self.take(";"):
            self.comments()
            return out
        while True:
            self.space()
            out += self.address(False)
            self.comments()
            if self.take(";"):
                self.comments()
                return out
            self.need(self.take(","))


def literal(text):
    try:
        if text.startswith("IPv6:"):
            return bool(ipaddress.IPv6Address(text[5:])) and "%" not in text
        return bool(ipaddress.IPv4Address(text)) or text == "0.0.0.0"
    except ValueError:
        return False


def go(text):
    reader = Go(text)
    try:
        found = reader.address()
        reader.comments()
        reader.need(not reader.peek() and len(found) == 1)
    except Bad:
        return []
    return found


# ---- PHP ----

PHP_WORD = r"(?:[!#-'*+\-/-9=?A-Z^-~]+|\"(?:[\x01-\x08\x0b\x0c\x0e-\x1f!#-\[\]-\x7f]|\\[\x00-\x7f])*\")"
PHP_LOCAL = re.compile(rf"{PHP_WORD}(?:\.{PHP_WORD})*")
PHP_LABEL = r"[a-z0-9]+(?:-+[a-z0-9]+)*"
PHP_DOMAIN = re.compile(rf"(?:{PHP_LABEL}\.)+(?:[a-z][a-z0-9]*|xn--[a-z0-9]+)(?:-+[a-z0-9]+)*", re.I)


def php(text):
    m = PHP_LOCAL.match(text)
    if not m or not text.startswith("@", m.end()) or len(m[0]) > 64 or len(text) > 254:
        return []
    domain = text[m.end() + 1:]
    if domain.startswith("[") and domain.endswith("]"):
        return [text] if literal(domain[1:-1]) else []
    return [text] if PHP_DOMAIN.fullmatch(domain) and all(len(label) < 64 for label in domain.split(".")) else []


# ---- 루비 ----

LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
RUBY = re.compile(rf"[a-zA-Z0-9.!#$%&'*+/=?^_`{{|}}~-]+@{LABEL}(?:\.{LABEL})*")


def rb(text):
    return [text] if RUBY.fullmatch(text) else []


READ = {"py": py, "nm": nm, "go": go, "php": php, "rb": rb}


def read(name, text):
    return READ[name](text)
