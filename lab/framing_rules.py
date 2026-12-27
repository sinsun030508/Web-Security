"""이어서 온 바이트를 서버 여섯 개가 어디서 끊어 몇 개의 요청으로 읽는지. 끊는 규칙만 옮겼고 요청을 보내지 않는다.

앞뒤로 놓인 두 서버가 다르게 끊으면, 앞 서버는 하나로 본 글이 뒤 서버에게는 요청 두 개가 된다(요청 밀수).
"""

import re

PROGRAMS = {"nginx": ("nginx", "1.24"), "apache": ("Apache httpd", "2.4.58"), "node": ("Node.js", "22"), "go": ("Go net/http", "1.27"), "gunicorn": ("gunicorn", "27"), "tomcat": ("Tomcat", "11")}
TOKEN = rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
NAME = re.compile(TOKEN)
FIRST = re.compile(rb"(" + TOKEN + rb") (/[!-~]*) HTTP/1\.([01])")
KNOWN = {b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH"}
CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
QUOTED = rb'"(?:[\t !#-\[\]-~\x80-\xff]|\\[\t -~\x80-\xff])*"'
TOMCATS = re.compile(rb"(?:;[ \t]*" + TOKEN + rb"[ \t]*(?:=[ \t]*(?:" + TOKEN + rb"|\"[^\x00-\x08\x0a-\x1f\\\x7f\"]*\")[ \t]*)?)*")
NODES = re.compile(rb"(?:;(?=[^;])(?:" + TOKEN + rb")?(?:=(?:" + TOKEN + rb"|" + QUOTED + rb")?)?)*")
EXTENSION = re.compile(rb"(?:[ \t]*;[ \t]*" + TOKEN + rb"(?:[ \t]*=[ \t]*(?:" + TOKEN + rb"|" + QUOTED + rb"))?)*")
OUTSIDE = {b"host", b"content-length", b"transfer-encoding", b"trailer", b"authorization", b"te"}  # gunicorn이 꼬리글에서 받지 않는 이름
LEFT = 40  # 한 번에 끊어 볼 요청의 수


class Refused(Exception):
    """서버가 오류로 답하고 연결을 닫는다."""


class Waits(Exception):
    """아직 덜 왔다고 보고 더 기다린다."""


def line(data, at, bare):
    """줄 하나와 다음 줄의 자리. `bare`면 LF 하나로도 끝난다."""
    end = data.find(b"\n", at)
    if end < 0:
        raise Waits
    if data[end - 1:end] == b"\r" and end > at:
        return data[at:end - 1], end + 1
    if not bare:
        raise Refused
    return data[at:end], end + 1


def pair(row, spaced=False):
    """머리글 한 줄을 (이름, 값)으로. 이름과 값의 글자를 함께 살핀다."""
    name, colon, value = row.partition(b":")
    if not colon or not NAME.fullmatch(name.replace(b" ", b"") if spaced else name) or CONTROL.search(value):
        raise Refused
    return name.lower(), value.strip(b" \t")


def fields(server, data, at, trailer=False):
    """머리글을 빈 줄까지 읽어 [(이름, 값)]과 다음 자리를 돌려준다."""
    if server == "gunicorn":  # 빈 줄이 올 때까지 모은 뒤에 살핀다
        if data[at:at + 2] == b"\r\n":
            return [], at + 2
        end = data.find(b"\r\n\r\n", at)
        if end < 0:
            if data.count(b"\n", at) != data.count(b"\r\n", at):
                raise Refused
            raise Waits
        out = [pair(row) for row in data[at:end].split(b"\r\n")]
        if trailer and any(name in OUTSIDE for name, _value in out):
            raise Refused
        return [(name, value) for name, value in out if b"_" not in name], end + 4
    if server == "nginx" and trailer:  # 꼬리글은 이름을 보지 않고 넘긴다
        while True:
            row, at = line(data, at, True)
            if b"\r" in row:
                raise Refused
            if not row:
                return [], at
    if server == "apache":  # 다음 줄을 읽은 뒤에야 앞줄을 살핀다
        rows = []
        while True:
            row, at = line(data, at, False)
            row = row[:1] + row[1:].rstrip(b" \t")
            if row[:1] in (b" ", b"\t"):
                if not rows or len(row) < 2:
                    raise Refused
                rows[-1] += b" " + row.lstrip(b" \t")
                continue
            if rows:
                pair(rows[-1])
            if not row:
                return [pair(r) for r in rows], at
            rows.append(row)
    if server == "nginx":
        out = []
        while True:
            row, at = line(data, at, True)
            row = row.rstrip(b"\r") if data[at - 2:at] == b"\r\n" and row.strip(b"\r") else row
            if not row:
                return out, at
            name, _colon, value = row.partition(b":")
            if not name or re.search(rb"[\x00-\x20\x7f]", name) or b"\r" in value or b"\0" in value:
                raise Refused
            if re.fullmatch(rb"[0-9A-Za-z-]+", name):
                out.append((name.lower(), value.strip(b" ")))
    out = []
    if server == "go" and trailer and data[at:at + 2] != b"\r\n" and b"\r\n\r\n" not in data[at:]:
        raise Waits
    while True:
        row, at = line(data, at, server == "go" or server == "tomcat" and not trailer)
        if not row:
            if server == "go" and not trailer and any(b" " in name for name, _value in out):  # 이름의 빈칸은 다 읽은 뒤에 본다
                raise Refused
            return out, at
        if row[:1] in (b" ", b"\t") and (not out or server == "node"):
            raise Refused
        if server == "go":  # 이어 쓴 줄까지 모은 뒤에 살핀다
            while True:
                if at >= len(data):
                    raise Waits
                if data[at:at + 1] not in (b" ", b"\t"):
                    break
                more, at = line(data, at, True)
                row += b" " + more.strip(b" \t")
        if server == "node" and trailer and re.match(rb"(?i)(?:content-length|transfer-encoding):", row):
            raise Refused
        if row[:1] not in (b" ", b"\t"):
            out.append(pair(row, server == "go"))
            continue
        if CONTROL.search(row.strip(b" \t")):
            raise Refused
        out[-1] = out[-1][0], out[-1][1] + b" " + row.strip(b" \t")


def chunks(server, data, at):
    """조각으로 나뉜 본문과 다음 자리."""
    body = b""
    while True:
        if server == "gunicorn":
            end = data.find(b"\r\n", at)
            if end < 0:
                raise Waits
            row, at = data[at:end], end + 2
        else:
            row, at = line(data, at, server == "nginx")
        size, semi, extra = row.partition(b";")
        if server == "nginx":
            m = re.fullmatch(rb"([0-9a-fA-F]+)(?:[ \t;][^\r]*)?", row)
            size = m[1] if m else b""
        elif server == "apache":
            m = re.fullmatch(rb"([0-9a-fA-F]+)[ \t]{0,10}", size)
            size = m[1] if m and not CONTROL.search(extra) else b""
        elif server == "go":
            size = row.rstrip(b" \t").partition(b";")[0] if b"\r" not in row else b""
        elif server == "gunicorn":
            size = size.rstrip(b" \t") if semi else size
            if semi and not EXTENSION.fullmatch(b";" + extra):
                raise Refused
        elif semi and not (TOMCATS if server == "tomcat" else NODES).fullmatch(b";" + extra):
            raise Refused
        if not re.fullmatch(rb"[0-9a-fA-F]+", size) or len(size) > {"tomcat": 8, "go": 16}.get(server, 10 ** 6) or int(size, 16) >= (2 ** 31 if server == "tomcat" else 2 ** 64 if server in ("node", "go") else 2 ** 63) and server != "gunicorn":
            raise Refused
        n = int(size, 16)
        if not n:
            _trailers, at = fields(server, data, at, True)
            return body, at
        if len(data) < at + n:
            raise Waits
        body, at = body + data[at:at + n], at + n
        if server == "nginx" and data[at:at + 1] == b"\n":
            at += 1
            continue
        if data[at:at + 2] != b"\r\n":
            if b"\r\n".startswith(data[at:at + 2]) or len(data) < at + 2 and server in ("apache", "go", "gunicorn"):
                raise Waits
            raise Refused
        at += 2


def codings(server, values):
    """Transfer-Encoding을 읽은 결과. 조각으로 읽으면 True, 못 받으면 거절."""
    whole = b", ".join(values)
    names = [v.strip(b" \t").lower() for v in whole.split(b",")]
    if server in ("nginx", "apache", "go"):
        ok = len(values) == 1 and values[0].lower() == b"chunked"
    elif server == "node":
        ok = names[-1] == b"chunked" and names.count(b"chunked") == 1 and all(v.strip(b" \t") for v in values)
    elif server == "gunicorn":
        ok = names[-1] == b"chunked" and names.count(b"chunked") == 1 and all(n in (b"identity", b"gzip", b"deflate", b"compress", b"chunked") for n in names)
    else:
        ok = [n for n in names if n] == [b"chunked"] and all(v.strip(b" \t") for v in values)
    if not ok:
        raise Refused
    return True


def one(server, data, at, before):
    """요청 하나. (메서드, 경로, 본문, 다음 자리, 연결을 닫는지)."""
    if server in ("nginx", "node", "tomcat"):
        at += len(data[at:]) - len(data[at:].lstrip(b"\r\n"))
    elif server == "go" and before:  # POST 뒤의 빈 줄을 참아 주려고 네 바이트를 먼저 본다
        if len(data) < at + 4:
            raise Waits
        if before == b"POST":
            at += len(data[at:at + 4]) - len(data[at:at + 4].lstrip(b"\r\n"))
    while server == "apache" and (data[at:at + 2] == b"\r\n" or before and data[at:at + 1] == b"\n"):
        at += 2 if data[at:at + 1] == b"\r" else 1
    if server == "gunicorn" and data[at:at + 2] == b"\r\n":
        at += 2
    if at >= len(data) and not (server == "go" and before):
        raise Waits
    row, at = line(data, at, server in ("nginx", "go", "tomcat"))
    m = FIRST.fullmatch(row)
    if not m or server == "nginx" and not re.fullmatch(rb"[A-Z_-]+", m[1]) or server == "node" and m[1] not in KNOWN or server == "gunicorn" and (re.search(rb"[a-z#]", m[1]) or not 3 <= len(m[1]) <= 20):
        raise Refused
    method, path, new = m[1], m[2], m[3] == b"1"
    heads, at = fields(server, data, at)
    length = [v for n, v in heads if n == b"content-length"]
    coding = [v for n, v in heads if n == b"transfer-encoding"]
    hosts = [v for n, v in heads if n == b"host"]
    if new and not hosts and server != "gunicorn" or len(hosts) > 1 and server != "node" or server in ("apache", "go", "tomcat") and any(re.search(rb"[ \t]", host) for host in hosts):
        raise Refused
    close = not new
    if length:
        if len(length) > 1 and (server != "go" or len(set(length)) > 1) or not re.fullmatch(rb"[0-9]+", length[0]) or int(length[0]) >= 2 ** 63 and server != "gunicorn":
            raise Refused
    if coding and server == "go" and not new:
        coding = []
    if coding:
        if not new and server in ("nginx", "gunicorn", "tomcat"):
            raise Refused
        codings(server, coding)
        close = close or server == "gunicorn" and bool(re.search(rb"gzip|deflate|compress", coding[0].lower() + coding[-1].lower()))
        if length and server in ("nginx", "node", "gunicorn"):
            raise Refused
        close = close or bool(length) and server in ("apache", "tomcat")
        body, at = chunks(server, data, at)
    else:
        n = int(length[0]) if length else 0
        if len(data) < at + n:
            raise Waits
        body, at = data[at:at + n], at + n
    return method, path, body, at, close


def split(server, data):
    """([(메서드, 경로, 본문, 끝난 자리)], 끝). 끝은 `거절`, `기다림`, `닫음` 가운데 하나다."""
    out, at, before = [], 0, b""
    while len(out) < LEFT:
        try:
            before, path, body, at, close = one(server, data, at, before)
        except Refused:
            return out, "거절"
        except Waits:
            return out, "기다림"
        out.append((before, path, body, at))
        if close:
            return out, "거절" if server == "node" and data[at:].strip(b"\r\n") else "닫음"
    return out, "기다림"


# ---- 직접 만든 코드에서 흔한 두 가지 읽기. 진짜 프로그램이 아니라 견주어 보려고 둔다 ----

HANDMADE = {"length": ("직접 만든 코드", "Content-Length만 봄"), "chunked": ("직접 만든 코드", "chunked라는 글자가 보이면 조각으로 봄")}


def split_by_hand(way, data):
    """`split`과 같은 모양. 머리글을 정규식으로 찾는 코드처럼 읽는다."""
    out, at = [], 0
    while len(out) < LEFT and data[at:].strip():
        end = data.find(b"\r\n\r\n", at)
        if end < 0:
            return out, "기다림"
        head, at = data[at:end], end + 4
        m = re.match(rb"\s{0,9}([A-Za-z]{1,40}) (\S{1,2000})", head)
        if not m:
            return out, "거절"
        body = b""
        size = re.search(rb"(?i)content-length[ \t]{0,9}:[ \t]{0,9}(\d{1,9})", head)
        if way == "chunked" and re.search(rb"(?i)transfer-encoding[^\r\n]{0,60}chunked", head):
            while True:
                stop = data.find(b"\n", at)
                if stop < 0:
                    return out, "기다림"
                number = re.match(rb"\s{0,9}([0-9A-Fa-f]{1,8})", data[at:stop + 1])
                if not number:
                    return out, "거절"
                n, at = int(number[1], 16), stop + 1
                body += data[at:at + n]
                at += n
                if len(data) < at + 2:
                    return out, "기다림"
                at += 2 if data[at:at + 2] == b"\r\n" else 1 if data[at:at + 1] == b"\n" else 0
                if not n:
                    break
        elif size:
            n = int(size[1])
            if len(data) < at + n:
                return out, "기다림"
            body, at = data[at:at + n], at + n
        out.append((m[1], m[2], body, at))
    return out, "기다림"
