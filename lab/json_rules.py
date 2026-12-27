"""JSON 글 하나를 프로그램마다 어떤 값으로 읽는지. 라이브러리를 부르지 않고 규칙만 옮겼다.

read(이름, 글)은 파이썬 값(None, bool, int, float, str, list, dict)을 돌려주고, 그 프로그램이 거절하는 글이면 Refused를 낸다.
"""

import re

PROGRAMS = {
    "py": ("Python", "json.loads"), "js": ("JavaScript", "JSON.parse"), "go": ("Go", "encoding/json"), "php": ("PHP", "json_decode"), "rb": ("Ruby", "json 2.7"), "ja": ("Java", "Jackson 2.18"), "gs": ("Java", "Gson 2.13"),
}
DEEPEST = 100  # 루비가 받는 깊이. 이 화면도 여기까지만 본다
SPACE = " \t\r\n"
NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?", re.A)
WORDS = {"true": True, "false": False, "null": None}
ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "/": "/"}
HEX4 = re.compile(r"[0-9a-fA-F]{4}")
PLAIN = re.compile(r'[^"\\\x00-\x1f]*')


class Refused(ValueError):
    """그 프로그램이 읽지 않는 글. at은 멈춘 자리"""

    def __init__(self, why, at):
        super().__init__(why)
        self.at = at


def pairs(text):
    """짝이 맞는 서로게이트를 한 글자로 합친다."""
    return re.sub("[\ud800-\udbff][\udc00-\udfff]", lambda m: chr(0x10000 + ((ord(m[0][0]) - 0xD800) << 10) + ord(m[0][1]) - 0xDC00), text)


class Reader:
    """표준 그대로 읽는 프로그램. 프로그램마다 봐주는 것만 name으로 가른다."""

    def __init__(self, name, text):
        self.name, self.text, self.at = name, text, 0

    def fail(self, why):
        raise Refused(why, self.at)

    def peek(self):
        return self.text[self.at] if self.at < len(self.text) else ""

    def skip(self):
        while (c := self.peek()):
            if c in SPACE:
                self.at += 1
            elif c == "/" and self.name == "rb":
                self.at = self.comment()
            else:
                return

    def comment(self):
        """`/`에서 시작하는 주석의 끝"""
        two = self.text[self.at:self.at + 2]
        end = self.text.find("*/" if two == "/*" else "\n", self.at + 2)
        if two not in ("/*", "//") or end < 0:
            self.fail("주석이 끝나지 않음" if two in ("/*", "//") else "알 수 없는 글자")
        return end + (2 if two == "/*" else 1)

    def whole(self):
        self.skip()
        value = self.value(0)
        end = self.at
        if self.name == "ja":  # 뒤에 남은 것을 보지 않는다. 수 바로 뒤에는 빈칸이 있어야 한다
            if isinstance(value, (int, float)) and not isinstance(value, bool) and self.peek() not in ("", *SPACE):
                self.fail("수 뒤에 다른 글자가 붙음")
            return value
        self.skip()
        if self.at < len(self.text):
            self.at = max(end, self.at)
            self.fail("끝난 뒤에 남은 글")
        return value

    def value(self, depth):
        c = self.peek()
        if c == '"':
            return self.string()
        if c in ("[", "{") and c:
            if depth >= DEEPEST:
                self.fail("너무 깊음")
            self.at += 1
            return self.array(depth + 1) if c == "[" else self.object(depth + 1)
        for word, value in WORDS.items():
            if self.text.startswith(word, self.at):
                self.at += len(word)
                if self.name == "ja" and self.peek() and (self.peek().isalnum() or self.peek() in "_\ufeff"):
                    self.fail("알 수 없는 낱말")
                return value
        if self.name == "py":
            for word in ("NaN", "Infinity", "-Infinity"):
                if self.text.startswith(word, self.at):
                    self.at += len(word)
                    return float(word)
        return self.number()

    def number(self):
        m = NUMBER.match(self.text, self.at)
        if not m:
            self.fail("값이 있어야 할 자리" if self.at < len(self.text) else "글이 중간에 끝남")
        whole = not (m[1] or m[2])
        if whole and len(m[0].lstrip("-")) > {"py": 4300, "ja": 1000}.get(self.name, len(self.text)):
            self.fail("수가 너무 김")
        value = float(m[0])
        if self.name == "go" and value in (float("inf"), float("-inf")):
            self.fail("소수가 담을 수 있는 수보다 큼")
        self.at = m.end()
        if whole and (self.name in ("py", "rb", "ja") or self.name == "php" and len(m[0]) < 25 and -2 ** 63 <= int(m[0]) < 2 ** 63):
            return int(m[0])
        return value

    def string(self):
        self.at += 1
        out = []
        while True:
            m = PLAIN.match(self.text, self.at)
            out.append(m[0])
            self.at = m.end()
            c = self.peek()
            if c == '"':
                self.at += 1
                return self.done(out)
            if c != "\\":
                self.fail("글 안의 제어 문자" if c else "닫히지 않은 글")
            out.append(self.escape())

    def escape(self):
        c = self.text[self.at + 1:self.at + 2]
        if c == "u":
            m = HEX4.match(self.text, self.at + 2)
            if not m:
                self.fail("잘못된 `\\u`")
            self.at += 6
            return chr(int(m[0], 16))
        if c in ESCAPES and c:
            self.at += 2
            return ESCAPES[c]
        self.fail("모르는 `\\` 글자" if c else "닫히지 않은 글")

    def done(self, out):
        text = pairs("".join(out))
        if re.search("[\ud800-\udfff]", text):
            if self.name == "php":
                self.fail("짝이 없는 서로게이트")
            if self.name == "go":
                text = re.sub("[\ud800-\udfff]", "\ufffd", text)
        return text

    def array(self, depth):
        out = []
        self.skip()
        if self.peek() == "]":
            self.at += 1
            return out
        while True:
            self.skip()
            out.append(self.value(depth))
            self.skip()
            c = self.peek()
            if c not in (",", "]") or not c:
                self.fail("`,`나 `]`가 있어야 할 자리" if c else "글이 중간에 끝남")
            self.at += 1
            if c == "]":
                return out

    def object(self, depth):
        out = {}
        self.skip()
        if self.peek() == "}":
            self.at += 1
            return out
        while True:
            self.skip()
            if self.peek() != '"':
                self.fail("큰따옴표로 감싼 열쇠가 있어야 할 자리" if self.peek() else "글이 중간에 끝남")
            key = self.string()
            if self.name == "php" and key.startswith("\0"):
                self.fail("열쇠가 `\\u0000`으로 시작함")
            self.skip()
            if self.peek() != ":":
                self.fail("`:`가 있어야 할 자리" if self.peek() else "글이 중간에 끝남")
            self.at += 1
            self.skip()
            self.put(out, key, self.value(depth))
            self.skip()
            c = self.peek()
            if c not in (",", "}") or not c:
                self.fail("`,`나 `}`가 있어야 할 자리" if c else "글이 중간에 끝남")
            self.at += 1
            if c == "}":
                return out

    def put(self, out, key, value):
        out[key] = value


STOP = "/\\;#={}[]:, \t\f\r\n"
BARE = re.compile(r"[^/\\;#={}\[\]:, \t\f\r\n]+")


class Gson(Reader):
    """Gson.fromJson(글, Object.class). 따옴표 없는 글, 주석, `;`, `=>`, 빈 칸까지 읽는다."""

    def skip(self):
        while (c := self.peek()):
            two = self.text[self.at:self.at + 2]
            if c in SPACE:
                self.at += 1
            elif two == "/*":
                self.at = self.comment()
            elif two == "//" or c == "#":
                m = re.compile(r"[\r\n]").search(self.text, self.at)
                self.at = m.end() if m else len(self.text)
            else:
                return

    def whole(self):
        if self.peek() == "\ufeff":
            self.at = 1
        self.skip()
        if self.text.startswith(")]}'\n", self.at):
            self.at += 5
            self.skip()
        if self.at >= len(self.text):
            return None
        value = self.value(0)
        if value is None:  # 빈 값이면 뒤를 보지 않는다
            return None
        while self.peek() and self.peek() in SPACE:  # 다 읽은 뒤에는 엄격해진다
            self.at += 1
        if self.at < len(self.text):
            self.fail("끝난 뒤에 남은 글")
        return value

    def value(self, depth):
        c = self.peek()
        if c in ("[", "{") and c:
            if depth >= DEEPEST:
                self.fail("너무 깊음")
            self.at += 1
            return self.array(depth + 1) if c == "[" else self.object(depth + 1)
        if c in ('"', "'") and c:
            return self.string()
        m = BARE.match(self.text, self.at)
        if not m:
            self.fail("값이 있어야 할 자리" if c else "글이 중간에 끝남")
        self.at = m.end()
        if m[0].lower() in WORDS:
            return WORDS[m[0].lower()]
        return float(m[0]) if NUMBER.fullmatch(m[0]) and not self.wraps(m[0]) else m[0]

    def wraps(self, text):
        """앞자리가 2의 64제곱의 배수가 되면 0으로 시작하는 수로 잘못 보고 글로 읽는다."""
        head = re.match(r"-?([0-9]+)", text, re.A)[1]
        return any(int(head[:i]) % 2 ** 64 == 0 for i in range(20, min(len(head), 400)))

    def string(self):
        quote, out = self.peek(), []
        self.at += 1
        while (c := self.peek()) != quote:
            if not c:
                self.fail("닫히지 않은 글")
            if c == "\\":
                following = self.text[self.at + 1:self.at + 2]
                if following and following in "'\n":
                    self.at += 2
                    out.append(following)
                else:
                    out.append(self.escape())
            else:
                self.at += 1
                out.append(c)
        self.at += 1
        return pairs("".join(out))

    def array(self, depth):
        out = []
        self.skip()
        if self.peek() == "]":
            self.at += 1
            return out
        while True:
            self.skip()
            c = self.peek()
            out.append(None if c in ("]", ",", ";") and c else self.value(depth))
            self.skip()
            c = self.peek()
            if c not in (",", ";", "]") or not c:
                self.fail("`,`나 `]`가 있어야 할 자리" if c else "글이 중간에 끝남")
            self.at += 1
            if c == "]":
                return out

    def object(self, depth):
        out = {}
        self.skip()
        if self.peek() == "}":
            self.at += 1
            return out
        while True:
            self.skip()
            m = None if self.peek() in ('"', "'") else BARE.match(self.text, self.at)
            if m:
                self.at, key = m.end(), m[0]
            elif self.peek() in ('"', "'") and self.peek():
                key = self.string()
            else:
                self.fail("열쇠가 있어야 할 자리" if self.peek() else "글이 중간에 끝남")
            self.skip()
            if self.peek() not in (":", "=") or not self.peek():
                self.fail("`:`가 있어야 할 자리" if self.peek() else "글이 중간에 끝남")
            self.at += 2 if self.text.startswith("=>", self.at) else 1
            self.skip()
            self.put(out, key, self.value(depth))
            self.skip()
            c = self.peek()
            if c not in (",", ";", "}") or not c:
                self.fail("`,`나 `}`가 있어야 할 자리" if c else "글이 중간에 끝남")
            self.at += 1
            if c == "}":
                return out


RUBY_BODY = re.compile(r'(?:[^"\\\x00-\x1f]|\\[^\x00-\x1f])*')


class Ruby(Reader):
    """루비의 json 2.7. 글의 끝을 먼저 찾고 나서 `\\`를 푼다."""

    def string(self):
        m = RUBY_BODY.match(self.text, self.at + 1)
        start, self.at = self.at + 1, m.end()
        if self.peek() != '"':
            self.fail("글 안의 제어 문자" if self.peek() else "닫히지 않은 글")
        body, self.at = m[0], self.at + 1
        out, i = [], 0
        while i < len(body):
            c = body[i]
            if c != "\\" or i + 1 == len(body):
                out.append(c)
                i += 1
            elif body[i + 1] != "u":
                out.append(ESCAPES.get(body[i + 1], body[i + 1]))  # 모르는 것은 `\`만 뗀다
                i += 2
            elif not (m := HEX4.match(body, i + 2)):
                self.at = start + i
                self.fail("잘못된 `\\u`")
            else:
                code, i = int(m[0], 16), i + 6
                if not 0xD800 <= code < 0xDC00:
                    out.append(chr(code))
                    continue
                if len(body[i:].encode("utf-8", "replace")) < 6:
                    self.at = start + i
                    self.fail("짝이 없는 서로게이트")
                low = HEX4.match(body, i + 2) if body.startswith("\\u", i) else None
                if body.startswith("\\u", i) and not low:
                    self.at = start + i
                    self.fail("잘못된 `\\u`")
                if low:  # 뒤가 짝인지 보지 않고 합친다
                    out.append(chr(0x10000 + ((code - 0xD800) << 10) + (int(low[0], 16) & 0x3FF)))
                    i += 6
                else:  # `?`를 적고 한 바이트를 버린다
                    out.append("?" if body[i] < "\x80" else "?\ufffd")
                    i += 1
        return "".join(out)


def read(name, text):
    return {"gs": Gson, "rb": Ruby}.get(name, Reader)(name, text).whole()
