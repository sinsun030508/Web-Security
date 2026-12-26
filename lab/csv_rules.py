"""CSV 글 하나를 프로그램마다 어떤 칸으로 나누는지. 라이브러리를 부르지 않고 규칙만 옮겼다. 모두 기본 설정이다.

read(이름, 글)은 줄마다 칸의 목록을 돌려준다. 그 프로그램이 거절하는 글이면 Refused를 낸다. None은 빈 값(null, nil)이다.
"""

import re

PROGRAMS = {
    "py": ("Python", "csv.reader"), "pp": ("JavaScript", "Papa Parse 5"), "go": ("Go", "encoding/csv"), "php": ("PHP", "fgetcsv"), "rb": ("Ruby", "CSV 3.2"), "cc": ("Java", "Commons CSV 1.14"),
}
Q = '"'


class Refused(ValueError):
    """그 프로그램이 읽지 않는 글. line은 줄 번호"""

    def __init__(self, why, line=0):
        super().__init__(why)
        self.line = line


def py(text):
    rows, row, cell, state = [], [], [], "record"
    for line in re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+", text):
        for c in line:
            if state == "record":
                if c in "\r\n":
                    state = "eat"
                    continue
                state = "start"
            if state == "eat":
                continue
            if state == "quoted":
                if c == Q:
                    state = "quote"
                else:
                    cell.append(c)
            elif c == Q and state in ("start", "quote"):
                if state == "quote":
                    cell.append(c)
                state = "quoted"
            elif c == "," or c in "\r\n":
                row.append("".join(cell))
                cell, state = [], "start" if c == "," else "eat"
            else:  # 닫는 따옴표 뒤의 글자도 그냥 이어 붙인다
                cell.append(c)
                state = "field"
        if state == "quoted":
            continue
        if state in ("start", "field", "quote"):
            row.append("".join(cell))
        rows.append(row)
        row, cell, state = [], [], "record"
    if state == "quoted":  # 닫지 않은 따옴표
        rows.append([*row, "".join(cell)])
    return rows


def papa_ending(text):
    bare = re.sub('"[^"]*"', "", text)
    parts, first = bare.split("\r"), bare.split("\n")
    if len(parts) == 1 or len(first) > 1 and len(first[0]) < len(parts[0]):
        return "\n"
    return "\r\n" if sum(p.startswith("\n") for p in parts) >= len(parts) / 2 else "\r"


def papa_rows(text, delim, newline, preview=0):
    """(줄들, 오류가 있었는지)"""
    if not text:
        return [], False
    if Q not in text:
        rows = [line.split(delim) for line in text.split(newline)]
        return rows[:preview] if preview else rows, False
    rows, row, at, bad = [], [], 0, False

    def gap(start, end):
        between = text[start:end]
        return len(between) if between and not between.strip(" \t\n\r\v\f\u00a0\ufeff\u2028\u2029\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000") else 0

    while True:
        if text.startswith(Q, at):
            start, seek = at + 1, at
            at += 1
            while True:
                seek = text.find(Q, seek + 1)
                if seek < 0:
                    rows.append([*row, text[start:]])
                    return rows, True
                if seek == len(text) - 1:
                    rows.append([*row, text[start:seek].replace('""', Q)])
                    return rows, bad
                if text[seek + 1] == Q:
                    seek += 1
                    continue
                comma, end = text.find(delim, seek + 1), text.find(newline, seek + 1)
                upto = comma if end < 0 else min(comma, end)
                skip = gap(seek + 1, upto) if upto >= 0 else 0
                if text.startswith(delim, seek + 1 + skip):
                    row.append(text[start:seek].replace('""', Q))
                    at = seek + 1 + skip + 1
                    break
                skip = gap(seek + 1, end) if end >= 0 else 0
                if text.startswith(newline, seek + 1 + skip):
                    rows.append([*row, text[start:seek].replace('""', Q)])
                    row, at = [], seek + 1 + skip + len(newline)
                    if preview and len(rows) >= preview:
                        return rows, bad
                    break
                bad = True
                seek += 1
            continue
        comma, end = text.find(delim, at), text.find(newline, at)
        if comma >= 0 and (comma < end or end < 0):
            row.append(text[at:comma])
            at = comma + 1
        elif end >= 0:
            rows.append([*row, text[at:end]])
            row, at = [], end + len(newline)
            if preview and len(rows) >= preview:
                return rows, bad
        else:
            rows.append([*row, text[at:]])
            return rows, bad


def papa_delimiter(text, newline):
    """앞 열 줄을 다섯 가지 기호로 나눠 보고, 칸 수가 가장 고른 것을 고른다."""
    best = None
    for delim in (",", "\t", "|", ";", "\x1e", "\x1f"):
        counts = [len(r) for r in papa_rows(text, delim, newline, 10)[0]]
        uneven = sum(abs(a - b) for a, b in zip(counts, counts[1:]))
        many = sum(counts) / len(counts) if counts else 0
        if many > 1.99 and (best is None or uneven < best[0] or uneven == best[0] and many > best[1]):
            best = (uneven, many, delim)
    return best[2] if best else ","


def pp(text):
    text = text.removeprefix("\ufeff")
    newline = papa_ending(text)
    return papa_rows(text, papa_delimiter(text, newline), newline)[0]


def go(text):
    lines = [line[:-2] + "\n" if line.endswith("\r\n") else line for line in re.findall(r"[^\n]*\n|[^\n]+", text)]
    if lines and lines[-1].endswith("\r"):
        lines[-1] = lines[-1][:-1]
        if not lines[-1]:
            lines.pop()
    rows, no = [], 0
    while no < len(lines):
        line, no = lines[no], no + 1
        if line == "\n":
            continue
        began, row = no, []
        while True:
            if not line.startswith(Q):
                head, comma, rest = line.partition(",")
                if Q in head:
                    raise Refused("따옴표로 시작하지 않은 칸에 따옴표가 있음", no)
                row.append(head if comma else head.removesuffix("\n"))
                if not comma:
                    break
                line = rest
                continue
            line, cell = line[1:], []
            while True:
                head, quote, rest = line.partition(Q)
                cell.append(head)
                if quote and rest.startswith(Q):
                    cell.append(Q)
                    line = rest[1:]
                elif quote:
                    line = rest
                    break
                elif no < len(lines):
                    line, no = lines[no], no + 1
                else:
                    raise Refused("닫지 않은 따옴표", no)
            row.append("".join(cell))
            if line in ("", "\n"):
                break
            if not line.startswith(","):
                raise Refused("닫는 따옴표 뒤에 다른 글자가 있음", no)
            line = line[1:]
        rows.append(row)
        if len(row) != len(rows[0]):
            raise Refused("칸 수가 첫 줄과 다름", began)
    return rows


def php(text):
    lines = re.findall(r"[^\n]*\n|[^\n]+", text)
    rows, no = [], 0

    def cut(line):
        end = len(line) - (2 if line.endswith("\r\n") else 1 if line.endswith(("\r", "\n")) else 0)
        return line[:end], line[end:]

    while no < len(lines):
        (line, ending), no = cut(lines[no]), no + 1
        at, row = 0, []
        while True:
            m = re.compile(r"[ \t\n\r\v\f]*").match(line, at)
            if line.startswith(Q, m.end()):
                at = m.end()  # 여는 따옴표 앞의 빈칸은 버린다
            if not row and at == len(line):
                row.append(None)
                break
            if not line.startswith(Q, at):
                end = line.find(",", at)
                row.append(cut(line[at:end] if end >= 0 else line[at:])[0])
                if end < 0:
                    break
                at = end + 1
                continue
            at += 1
            cell, state, closed = [], "", True
            while True:
                if at >= len(line):
                    if state == "quote":
                        break
                    cell.append(ending)
                    if no >= len(lines):
                        closed = False
                        break
                    (line, ending), no = cut(lines[no]), no + 1
                    at, state = 0, ""
                    continue
                c = line[at]
                if state == "escape":  # `\\` 다음 글자는 따옴표여도 닫지 않는다
                    cell.append(c)
                    state = ""
                elif state == "quote":
                    if c != Q:
                        break
                    cell.append(c)
                    state = ""
                elif c == Q:
                    state = "quote"
                else:
                    cell.append(c)
                    state = "escape" if c == "\\" else ""
                at += 1
            if not closed:
                row.append("".join(cell))
                break
            end = line.find(",", at)
            row.append("".join(cell) + (line[at:end] if end >= 0 else line[at:]))
            if end < 0:
                break
            at = end + 1
        rows.append(row)
    return rows


def ruby_ending(text):
    m = re.search(r"\r\n|\r|\n", text)
    return m[0] if m else "\n"


RUBY_QUOTES, RUBY_PLAIN = re.compile('"+'), re.compile('[^\r\n,"]+')


def rb(text):
    newline = ruby_ending(text)
    rows, row, at = [], [], 0

    def fail(why):
        raise Refused(why, len(re.findall(r"\r\n|\r|\n", text[:at])) + 1)

    while True:
        value, quoted = None, False
        if m := RUBY_QUOTES.match(text, at):
            quoted, at = True, m.end()
            many = len(m[0])
            if many % 2 == 0:
                value = Q * (many // 2 - 1)
            else:
                cell = [Q * (many // 2)]
                while True:
                    end = text.find(Q, at)
                    if end < 0:
                        fail("닫지 않은 따옴표")
                    cell.append(text[at:end])
                    m = RUBY_QUOTES.match(text, end)
                    at = m.end()
                    cell.append(Q * (len(m[0]) // 2))
                    if len(m[0]) % 2:
                        break
                value = "".join(cell)
        elif m := RUBY_PLAIN.match(text, at):
            value, at = m[0], m.end()
        if text.startswith(",", at):
            row.append(value)
            at += 1
        elif text.startswith(newline, at):
            rows.append([] if not row and value is None else [*row, value])
            row, at = [], at + len(newline)
        elif at >= len(text):
            if row or value is not None:
                rows.append([*row, value])
            return rows
        else:
            fail("닫는 따옴표 뒤에 다른 글자가 있음" if quoted else "줄바꿈이 앞의 줄과 다름" if text[at] in "\r\n" else "따옴표로 시작하지 않은 칸에 따옴표가 있음")


NOT_JAVA_SPACE = "\x85\u00a0\u2007\u202f"


def cc(text):
    rows, row, at = [], [], 0
    ending = re.compile(r"\r\n|\r|\n")

    def fail(why):
        raise Refused(why, len(ending.findall(text[:at])) + 1)

    while True:
        if not row:
            while m := ending.match(text, at):  # 빈 줄은 건너뛴다
                at = m.end()
            if at >= len(text):
                return rows
        if text.startswith(Q, at):
            cell = []
            at += 1
            while True:
                end = text.find(Q, at)
                if end < 0:
                    at = len(text)
                    fail("닫지 않은 따옴표")
                cell.append(text[at:end])
                at = end + 1
                if not text.startswith(Q, at):
                    break
                cell.append(Q)
                at += 1
            while at < len(text) and text[at] not in ",\r\n":
                if not text[at].isspace() or text[at] in NOT_JAVA_SPACE:
                    fail("닫는 따옴표 뒤에 다른 글자가 있음")
                at += 1
            row.append("".join(cell))
        else:
            m = re.compile(r"[^,\r\n]*").match(text, at)
            row.append(m[0])
            at = m.end()
        if text.startswith(",", at):
            at += 1
            continue
        rows.append(row)
        row = []
        if at >= len(text):
            return rows
        at = ending.match(text, at).end()


READ = {"py": py, "pp": pp, "go": go, "php": php, "rb": rb, "cc": cc}


def read(name, text):
    return READ[name](text)
