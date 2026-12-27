"""같은 요청을 다르게 읽는 서버들: 요청 글을 넣으면 서버 여섯 개와 직접 만든 코드 두 가지가 어디서 끊어 몇 개로 읽는지 견준다.

줄을 바꾼 곳은 `\\r\\n`으로 보고, `\\n`이나 `\\x0b`처럼 적으면 그 바이트로 바꾼다. 요청을 보내지 않고, 넣은 것은 저장하지 않는다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.framing_rules import HANDMADE, PROGRAMS, split, split_by_hand
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_LENGTH = 20_000
ESCAPES = {"r": b"\r", "n": b"\n", "t": b"\t", "0": b"\0", "\\": b"\\"}
START = re.compile(r"\s{0,20}[A-Z]{3,10} /\S{0,2000} HTTP/1\.[01][ \t]{0,3}(?:\\r|\\n|\r|\n)")
ENDS = {"거절": "오류로 답하고 닫음", "기다림": "다음 글을 기다림", "닫음": "답하고 연결을 닫음"}


@dataclass
class Seen:
    name: str
    version: str
    requests: list  # [(메서드와 경로, 본문 크기)]
    end: str
    cuts: tuple  # 요청이 끝난 자리들
    real: bool = True


@dataclass
class Looked:
    seen: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    size: int = 0
    added: bool = False


def to_bytes(text):
    """화면에 적은 글을 보낼 바이트로."""
    text = re.sub(r"\r\n|\r|\n", "\r\n", text)
    out = b""
    for part in re.split(r"(\\x[0-9A-Fa-f]{2}|\\[rnt0\\])", text):
        if part.startswith("\\") and part[1:2] in ESCAPES:
            out += ESCAPES[part[1]]
        elif re.fullmatch(r"\\x[0-9A-Fa-f]{2}", part):
            out += bytes([int(part[2:], 16)])
        else:
            out += part.encode("utf-8", "replace")
    return out


def show(raw):
    safe = clean(raw.decode("latin-1").replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t").replace("\0", "\\0"), 120)
    return "****" if hide(safe) != safe else safe


def look_framing(text):
    if len(text) > MAX_LENGTH:
        raise ValueError(f"{MAX_LENGTH // 1000}천 글자까지 볼 수 있습니다.")
    text = text.lstrip("\ufeff")
    if not START.match(text):
        raise ValueError("요청 글이 아닙니다. 첫 줄을 `POST /order HTTP/1.1`처럼 적으세요.")
    data, looked = to_bytes(text), Looked()
    while b"\r\n\r\n" not in data and b"\n\n" not in data:  # 빈 줄 없이 붙여 넣은 요청
        data, looked.added = data + b"\r\n", True
    looked.size = len(data)
    for real, table, read in ((True, PROGRAMS, split), (False, HANDMADE, split_by_hand)):
        for name, (title, version) in table.items():
            found, end = read(name, data)
            looked.seen.append(Seen(title, version, [(show(method + b" " + path), len(body)) for method, path, body, _at in found], end, tuple(at for *_rest, at in found), real))
    find(looked, data)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def told(seen):
    """`GET /a, POST /b` 모양."""
    names = [f"{name}(본문 {size}바이트)" if size else name for name, size in seen.requests]
    return " → ".join(names[:6] + ["…"] * (len(names) > 6)) or "하나도 못 읽음"


def rows_of(seen):
    groups = {}
    for one in seen:
        groups.setdefault(told(one), []).append(f"{one.name} {one.version}" if one.real else f"{one.name}({one.version})")
    return [f"{', '.join(names)}\n   {text}" for text, names in groups.items()]


def find(looked, data):
    read = [seen for seen in looked.seen if seen.requests]
    real = [seen for seen in read if seen.real]
    split_real = len({seen.cuts[0] for seen in real}) > 1
    kinds = kinds_of(data)  # 평범한 요청을 직접 만든 코드만 잘못 끊는 것은 표에서 보인다
    if split_real or kinds and real and len({seen.cuts[0] for seen in read}) > 1:
        looked.findings.append(Finding(HIGH, "첫 요청이 끝나는 자리가 다름" if split_real else "직접 만든 코드와 서버가 요청을 다르게 끊음", rows_of(read),
            "앞에 놓인 프록시와 뒤에 놓인 서버가 이렇게 갈리면, 앞에서는 본문이던 글이 뒤에서는 새 요청이 됩니다. 앞에서 막는 주소도 그대로 지나가고, 같은 연결로 이어진 다음 손님의 요청 앞에 남의 글이 붙기도 합니다(요청 밀수).",
            "길이가 두 가지로 읽히는 요청은 앞에서 400으로 거절하고 연결을 닫습니다. 프록시는 받은 글을 그대로 넘기지 말고, 읽어 낸 요청을 새로 적어 넘깁니다. 요청을 읽는 코드는 직접 만들지 않습니다.", ""))
    if kinds:
        looked.findings.append(Finding(MIDDLE, "길이를 헷갈리게 적은 곳", [f"{show(row)}\n   {why}" for row, why in kinds], "평범한 브라우저와 앱은 이렇게 보내지 않습니다. 접속 기록이나 캡처에서 보았다면 누가 서버들의 차이를 찾아보는 중일 수 있습니다.",
            "앞에 놓인 서버의 엄격한 읽기를 끄지 않습니다. Node의 `insecureHTTPParser`, Apache의 `HttpProtocolOptions Unsafe`가 켜져 있지 않은지 봅니다.", ""))
    refused = [seen for seen in looked.seen if seen.real and not seen.requests and seen.end == "거절"]
    if refused and real:
        looked.findings.append(Finding(LOW, "거절하는 서버와 받는 서버가 갈림", [f"거절   {', '.join(s.name for s in refused)}", f"받음   {', '.join(s.name for s in real)}"],
            "거절하는 서버를 앞에 두면 뒤까지 가지 않습니다. 받는 서버를 앞에 두었다면, 뒤의 서버가 같은 자리에서 끊는지는 표에서 견주어 보아야 합니다.", "엄격한 서버를 앞에 두고, 두 서버 모두 새 판으로 올립니다.", ""))


def kinds_of(data):
    """[(그 줄, 까닭)]. 첫 요청의 머리글만 본다."""
    end = min((at for at in (data.find(b"\r\n\r\n"), data.find(b"\n\n")) if at >= 0), default=len(data))
    head, out = data[:end], []
    rows = head.split(b"\n")
    if any(row and not row.endswith(b"\r") for row in rows[:-1]):
        out.append((next(row for row in rows[:-1] if not row.endswith(b"\r")), "줄이 LF 하나로만 끝납니다."))
    rows = [row.rstrip(b"\r") for row in rows]
    sizes, codes = [], []
    for no, row in enumerate(rows[1:], 1):
        name, _colon, value = row.partition(b":")
        plain = re.sub(rb"[^a-z]", b"", name.lower())
        if plain not in (b"contentlength", b"transferencoding"):
            continue
        (sizes if plain == b"contentlength" else codes).append(row)
        if name.lower() not in (b"content-length", b"transfer-encoding"):
            out.append((row, "이름에 빈칸이나 다른 글자가 섞였습니다. 이 머리글을 못 본 체하는 서버와 다듬어 읽는 서버가 갈립니다."))
        elif not value.strip(b" \t") and rows[no + 1:no + 2] and rows[no + 1][:1] in (b" ", b"\t"):
            out.append((row, "값을 다음 줄에 이어 적었습니다. 새 규격은 이 모양을 없앴습니다."))
        elif plain == b"contentlength" and not re.fullmatch(rb"[ \t]*[0-9]+[ \t]*", value):
            out.append((row, "숫자만 있어야 할 자리에 다른 글자가 있습니다."))
        elif plain == b"transferencoding" and value.strip(b" \t").lower() != b"chunked":
            out.append((row, "`chunked`만 있어야 할 자리에 다른 글자가 있습니다."))
    if sizes and codes:
        out.append((b" / ".join([sizes[0], codes[0]]), "길이를 두 가지로 적었습니다. 어느 쪽을 믿는지에 따라 끝나는 자리가 달라집니다."))
    for same in (sizes, codes):
        if len(same) > 1:
            out.append((b" / ".join(same[:2]), "같은 머리글이 두 번 왔습니다."))
    if codes and re.search(rb"HTTP/1\.0\s*\Z", rows[0]):
        out.append((rows[0], "HTTP/1.0에는 조각으로 나누어 보내기가 없습니다. Go는 이때 `Transfer-Encoding`을 못 본 체합니다."))
    return out


def is_framing(text):
    """요청 글 가운데 길이를 헷갈리게 적은 것만."""
    return len(text) <= MAX_LENGTH and bool(START.match(text)) and bool(look_framing(text).findings)


SAMPLE = """\
POST /order HTTP/1.1
Host: books.example
Content-Length: 56
Transfer-Encoding: chunked

0

GET /admin/orders HTTP/1.1
Host: books.example

GET / HTTP/1.1
Host: books.example

"""


def register(app):
    @app.route("/tools/framing", methods=["GET", "POST"])
    def framing_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_framing(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("framing_tool.html", looked=looked, error=error, text=text, ends=ENDS)
