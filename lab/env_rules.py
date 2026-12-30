"""`.env` 한 장을 다섯 프로그램이 읽은 값을 셈한다.

`docker run --env-file`(docker/cli의 kvfile), `docker compose`(compose-go의 dotenv), Node의 dotenv, python-dotenv, 그리고 bash의 `. ./.env`.
진짜 프로그램에 같은 글을 넣어 견주며 맞췄다. 바깥의 환경 변수는 하나도 없다고 본다. bash는 실행하지 않고 글로만 읽는다.
"""

import re
from collections import namedtuple

NAMES = ("docker", "compose", "node", "python", "bash")
Read = namedtuple("Read", "values error runs lines")  # 값, 멈춘 줄(0이면 끝까지 읽음), bash가 명령으로 실행하는 줄, 이름이 적힌 줄
GO_SPACE = "\t\v\f\r \x85\xa0"
NODE = re.compile(r"""\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)""", re.M | re.A)
COMPOSE_ESCAPE = re.compile(r'\\(?:[abcfnrtv$"\\]|0\d{0,3})', re.A)
ONE = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
NAME = r"[A-Za-z_][A-Za-z0-9_]*"
COMPOSE_NAME = re.compile(rf"\$(?:(\$)|({NAME})|\{{({NAME})(?:(:?[-+?])([^{{}}$\n]*))?\}})")
BASH_START = re.compile(rf"[ \t]*(?:(export|declare(?: -x)?|readonly)[ \t]+)?({NAME})(\+?)=")
MAX_TEXT = 60_000


class Stop(ValueError):
    def __init__(self, line):
        super().__init__(line)
        self.line = line


def docker_run(text):
    values, spots = {}, {}
    for no, line in enumerate(text.removeprefix("\ufeff").split("\n"), 1):
        line = line.removesuffix("\r").lstrip()
        if not line or line[0] == "#":
            continue
        key, equal, value = line.partition("=")
        if not key or " " in key or "\t" in key:
            return Read({}, no, [], spots)
        if equal:
            values[key], spots[key] = value, no
    return Read(values, 0, [], spots)


def compose_fill(text, values, no):
    """`$이름`과 `${이름}`을 앞에서 읽은 값으로 바꾼다."""
    out, at = [], 0
    while (spot := text.find("$", at)) >= 0:
        out.append(text[at:spot])
        m = COMPOSE_NAME.match(text, spot)
        if not m:
            if text[spot + 1:spot + 2] == "{":
                raise Stop(no)
            out.append("$")
            at = spot + 1
            continue
        if m[1]:
            out.append("$")
        elif m[2] or not m[4]:
            out.append(values.get(m[2] or m[3], ""))
        else:
            value = values.get(m[3])
            have = value is not None and (value != "" or m[4][0] != ":")
            if m[4][-1] == "?" and not have:
                raise Stop(no)
            out.append((m[5] if have else value or "") if m[4][-1] == "+" else value if have else m[5])
        at = m.end()
    return ("".join(out) + text[at:])[:MAX_TEXT]


def compose_escape(m):
    code = m[0][1:]
    if code == "$":
        return "$$"
    if code[0] == "0":
        digits = code[1:]
        return chr(int(digits, 8)) if len(digits) == 3 and re.fullmatch("[0-3][0-7]{2}", digits) else m[0]
    return ONE.get(code, code if code in '"\\' else m[0])


def compose(text):
    values, spots, at, size = {}, {}, 0, len(text)
    text = text.removeprefix("\ufeff")
    size = len(text)
    line_of = lambda spot: text.count("\n", 0, spot) + 1  # noqa: E731
    try:
        while True:
            while at < size and (text[at].isspace() or text[at] in GO_SPACE):
                at += 1
            if at >= size:
                break
            if text[at] == "#":
                at = text.find("\n", at)
                if at < 0:
                    break
                continue
            no = line_of(at)
            if m := re.compile(r"export[\t\n\f\r ]+").match(text, at):
                at += 6
                while at < size and text[at] in GO_SPACE:
                    at += 1
            start = at
            while at < size and text[at] not in "=:\n":
                c = text[at]
                if not (c in GO_SPACE or c in "_.-[]" or c.isalpha() or c.isnumeric()):
                    raise Stop(no)
                at += 1
            key, inherited = text[start:at].rstrip(), at >= size or text[at] == "\n"
            at += 1
            while at < size and text[at] in GO_SPACE:
                at += 1
            if not key or " " in key:
                raise Stop(no)
            if inherited:
                continue
            spots[key] = no
            quote = text[at:at + 1]
            if quote not in ("'", '"') or not quote:
                end = text.find("\n", at)
                end = size if end < 0 else end
                values[key] = compose_fill(text[at:end].partition(" #")[0].rstrip(), values, no)
                at = end + 1
                continue
            got, at, closed = [], at + 1, False
            while at < size:
                c = text[at]
                if c == quote:
                    closed = True
                    at += 1
                    break
                if c == "\\" and at + 1 < size:
                    got.append(text[at + 1] if text[at + 1] == quote else text[at:at + 2])
                    at += 2
                    continue
                got.append(c)
                at += 1
            if not closed:
                raise Stop(no)
            value = "".join(got)
            values[key] = compose_fill(COMPOSE_ESCAPE.sub(compose_escape, value), values, no) if quote == '"' else value
    except Stop as stop:
        return Read({}, stop.line, [], spots)
    return Read(values, 0, [], spots)


def node(text):
    values, spots, at = {}, {}, 0
    text = re.sub("\r\n?", "\n", text)
    while at < len(text):
        first = re.compile(r"\s*").match(text, at).end()
        if first >= len(text):
            break
        begin = max(at, text.rfind("\n", 0, first) + 1)
        m = NODE.match(text, begin)
        if not m:
            at = text.find("\n", first) + 1
            if not at:
                break
            continue
        value = (m[2] or "").strip()
        quote = value[:1]
        value = re.sub(r"""^(['"`])([\s\S]*)\1$""", r"\2", value, count=0, flags=re.M)
        if quote == '"':
            value = value.replace("\\n", "\n").replace("\\r", "\r")
        values[m[1]], spots[m[1]] = value, text.count("\n", 0, m.start(1)) + 1
        at = m.end()
        if at < len(text) and text[at] == "\n":
            at += 1
        elif at == begin:
            break
    return Read(values, 0, [], spots)


PY_BINDING = re.compile(r"""(?:export[^\S\r\n]+)?(?:'([^']+)'|(?!')([^=\#\s]+))[^\S\r\n]*(=[^\S\r\n]*)?""")
PY_VALUES = {"'": re.compile(r"'((?:\\.|[^'\\])*)'", re.S), '"': re.compile(r'"((?:\\.|[^"\\])*)"', re.S)}
PY_END = re.compile(r"(?:[^\S\r\n]*#[^\r\n]*)?[^\S\r\n]*(?:\r\n|\n|\r|$)")


def python_fill(text, values):
    """python-dotenv는 `${이름}`과 `${이름:-기본}`만 바꾼다."""
    out, at, look = [], 0, 0
    while (spot := text.find("${", look)) >= 0:
        m = re.compile("[}:]").search(text, spot + 2)
        if not m:
            break
        default, end = "", m.start()
        if m[0] == ":":
            if not text.startswith(":-", end):
                look = end
                continue
            close = text.find("}", end + 2)
            if close < 0:
                break
            default, end = text[end + 2:close], close
        out += [text[at:spot], values.get(text[spot + 2:m.start()], default) or ""]
        at = look = end + 1
    return ("".join(out) + text[at:])[:MAX_TEXT]


def python(text):
    values, spots, bad = {}, {}, []
    text = text.removeprefix("\ufeff")
    at = 0
    while at < len(text):
        first = re.compile(r"\s*").match(text, at).end()
        if first >= len(text):
            break
        value, m, at = None, None if text[first] == "#" else PY_BINDING.match(text, first), first
        ok = text[first] == "#"
        if m:
            at, key = m.end(), m[1] or m[2]
            if m[3]:
                quote = text[at:at + 1]
                if len(m[3]) > 1 and quote == "#":
                    value, ok = "", True
                elif quote in PY_VALUES and quote:
                    q = PY_VALUES[quote].match(text, at)
                    if q:
                        escapes = r"\\[\\'\"abfnrtv]" if quote == '"' else r"\\[\\']"
                        value, at, ok = re.sub(escapes, lambda e: ONE.get(e[0][1], e[0][1]), q[1]), q.end(), True
                else:
                    end = re.compile(r"[^\r\n]*").match(text, at).end()
                    value, at, ok = re.sub(r"(?<!\s)\s+#.*", "", text[at:end]).rstrip(), end, True
            else:
                ok = True
        end = PY_END.match(text, at) if ok else None
        if end is None:
            bad.append(text.count("\n", 0, first) + 1)
            at = re.compile(r"[^\r\n]*(?:\r\n|\n|\r)?").match(text, at).end()
            continue
        at = max(end.end(), first + 1)
        if m and value is not None:
            values[key], spots[key] = python_fill(value, values) if "${" in value else value, text.count("\n", 0, first) + 1
        elif m:
            values.pop(key, None)
    return Read(values, 0, bad, spots)


def bash(text):
    """bash의 `. ./.env`. 이름=값이 아닌 것은 명령으로 실행하므로 `runs`에 그 줄을 담고 넘어간다."""
    values, spots, runs, at, size = {}, {}, [], 0, len(text)
    line_of = lambda spot: text.count("\n", 0, spot) + 1  # noqa: E731
    while at < size:
        if text[at] in " \t\n;":
            at += 1
            continue
        if text[at] == "#":
            end = text.find("\n", at)
            at = size if end < 0 else end + 1
            continue
        no = line_of(at)
        m = BASH_START.match(text, at)
        if not m:
            if not re.compile(rf"(?:export|readonly)(?:[ \t]+{NAME})*[ \t]*(?:#[^\n]*)?(?:\n|$)").match(text, at):
                runs.append(no)
            end = text.find("\n", at)
            at = size if end < 0 else end + 1
            continue
        value, at, trouble = bash_word(text, m.end(), values)
        if trouble == "open":
            return Read(values, no, runs, spots)
        rest = re.compile(r"[ \t]*(?:$|\n|;|(?<=[ \t])#[^\n]*)").match(text, at)
        if trouble or not rest and (not m[1] or re.compile(r"[^\n]*[`;&|<>(]").match(text, at)):
            runs.append(no)
        if not trouble and rest or m[1] and not trouble:
            values[m[2]], spots[m[2]] = (values.get(m[2], "") if m[3] else "") + value, no
        if rest:
            at = rest.end()
        else:
            end = text.find("\n", at)
            at = size if end < 0 else end + 1
    return Read(values, 0, runs, spots)


def bash_name(text, at, values):
    """`$이름`, `${이름}`, `${이름:-기본}`을 읽는다. `(값, 끝, 명령을 실행하는지)`."""
    m = re.compile(rf"\$(?:({NAME})|\{{({NAME})(?::?-([\w./:@ -]*))?\}})", re.A).match(text, at)
    if m:
        value = values.get(m[1] or m[2], "")
        return value or m[3] or "", m.end(), ""
    after = text[at + 1:at + 2]
    if after in ("(", "{", "["):
        return "", at + 1, "run"
    if after and after in "$!?#*@-0123456789":
        return {"#": "0", "?": "0", "$": "12345", "!": "", "-": "hBc"}.get(after, ""), at + 2, ""
    return "$", at + 1, ""


def bash_word(text, at, values):
    """`=` 뒤의 한 낱말. `(값, 끝, 까닭)`이고 까닭은 "", "run"(명령을 실행함), "open"(따옴표가 닫히지 않음)."""
    out, trouble, size = [], "", len(text)
    while at < size:
        c = text[at]
        if c in " \t\n;":
            break
        if c in "&|<>()`":
            return "".join(out), at, "run"
        if c == "'":
            end = text.find("'", at + 1)
            if end < 0:
                return "", at, "open"
            out.append(text[at + 1:end])
            at = end + 1
        elif c == '"':
            at += 1
            while at < size and text[at] != '"':
                if text[at] == "\\" and at + 1 < size:
                    if text[at + 1] != "\n":
                        out.append(text[at + 1] if text[at + 1] in '$`"\\' else text[at:at + 2])
                    at += 2
                elif text[at] == "$" and text[at + 1:at + 2] != '"':
                    value, at, bad = bash_name(text, at, values)
                    trouble = trouble or bad
                    out.append(value)
                elif text[at] == "`":
                    trouble = "run"
                    at += 1
                else:
                    out.append(text[at])
                    at += 1
            if at >= size:
                return "", at, "open"
            at += 1
        elif c == "\\":
            if text[at + 1:at + 2] != "\n":
                out.append(text[at + 1:at + 2] or "\\")
            at += 2
        elif c == "$" and text[at + 1:at + 2] in ("'", '"'):
            trouble = trouble or ("run" if text[at + 1] == "'" else "")
            at += 1
        elif c == "$":
            value, at, bad = bash_name(text, at, values)
            trouble = trouble or bad
            out.append(value)
        else:
            out.append(c)
            at += 1
    return "".join(out)[:MAX_TEXT], min(at, size), trouble


READERS = {"docker": docker_run, "compose": compose, "node": node, "python": python, "bash": bash}


def read_all(text):
    return {name: READERS[name](text[:MAX_TEXT]) for name in NAMES}
