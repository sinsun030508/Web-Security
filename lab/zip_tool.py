"""같은 ZIP을 다르게 읽는 프로그램들: ZIP을 넣으면 여섯 프로그램이 어떤 파일들로 읽는지 보여 준다.

풀어서 저장하지 않고 이름과 내용의 앞부분만 읽는다. 올린 파일은 저장하지 않고, 비밀 값은 가린다.
"""

import base64
import binascii
import re
import zlib
from dataclasses import dataclass, field
from struct import pack

from flask import render_template, request

from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.ssh_tool import Finding
from lab.zip_rules import LOCAL, PICKS, PROGRAMS, Refused, central_at, end_at, ends, local_at, read

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_BYTES, MAX_ENDS, MAX_SHOWN = 2_000_000, 20, 40
SECRET = re.compile(r"(?i:pass(?:word|wd)?|secret|token|api_?key|비밀번호|암호|주민)")
PACKED = re.compile(r"UEsD[A-Za-z0-9+/\s]{20,400000}={0,2}")


@dataclass
class Group:
    who: str
    ok: bool
    why: str = ""
    stopped: bool = False
    files: list = field(default_factory=list)  # (이름, 내용)
    more: int = 0


@dataclass
class Looked:
    size: int
    groups: list = field(default_factory=list)
    findings: list = field(default_factory=list)


def show(text):
    safe = clean(text, 100)
    return "****" if hide(safe) != safe else safe


def peek(body):
    """내용의 앞부분. 글이 아니면 크기만 보여 준다."""
    if body is None:
        return "읽지 못함"
    try:
        text = body[:4000].decode("utf-8")
    except UnicodeDecodeError:
        text = "\0"
    if not body or re.search(r"[\0-\x08\x0e-\x1f]", text):
        return f"{len(body):,}바이트"
    return "****" if SECRET.search(text) else show(re.sub(r"\s+", " ", text[:90]).strip())


def printable(name):
    return show(name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")) or "(빈 이름)"


def names(keys):
    return ", ".join(f"{PROGRAMS[k][0]} {PROGRAMS[k][1]}" for k in keys)


def look_zip(data):
    if len(data) > MAX_BYTES:
        raise ValueError(f"{MAX_BYTES:,}바이트까지 볼 수 있습니다.")
    if b"PK\3\4" not in data and b"PK\5\6" not in data:
        raise ValueError("ZIP이 아닙니다. ZIP 파일을 올리거나, base64로 바꾼 글(`UEsD`로 시작)을 붙여 넣으세요.")
    if b"PK\6\7" in data[-70_000:]:
        raise ValueError("ZIP64로 만든 큰 압축은 볼 수 없습니다.")
    if len(ends(data)) > MAX_ENDS:
        raise ValueError("끝 표시가 너무 많아 보지 않습니다.")
    listed, moved = central(data)
    heads = [head for e in listed if (head := local_at(data, e.offset + moved) or local_at(data, e.offset))]
    if any(0xFFFFFFFF in (e.packed, e.size, e.offset) for e in listed + heads):
        raise ValueError("ZIP64로 만든 큰 압축은 볼 수 없습니다.")
    looked, got, stops = Looked(len(data)), {}, {}
    for name in PROGRAMS:
        try:
            got[name] = read(name, data)
        except Refused as exc:
            stops[name] = str(exc)
    same = {}
    for name, (files, stopped) in got.items():
        same.setdefault((tuple(files), stopped), []).append(name)
    looked.groups = [Group(names(who), True, "", stopped, [(printable(n), peek(b)) for n, b in files[:MAX_SHOWN]], max(0, len(files) - MAX_SHOWN)) for (files, stopped), who in same.items()]
    why = {}
    for name, reason in stops.items():
        why.setdefault(reason, []).append(name)
    looked.groups += [Group(names(who), False, reason) for reason, who in why.items()]
    find(looked, data, got, stops)
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def central(data):
    """마지막 끝 표시가 가리키는 목록과, 앞에 붙은 자료의 길이."""
    at = max(ends(data), default=-1)
    if at < 0:
        return [], 0
    end = end_at(data, at)
    spot, out = at - end.size, []
    while spot < at and len(out) < 400 and (e := central_at(data, spot)):
        out.append(e)
        spot = e.next
    return out, at - end.size - end.offset


def find(looked, data, got, stops):
    def add(severity, title, proof, why, fix):
        if proof:
            looked.findings.append(Finding(severity, title, proof[:12], why, fix, ""))

    listed, moved = central(data)
    lists = {name: files for name, (files, _stopped) in got.items()}
    full = {name: files for name, files in lists.items() if name != "ji"}
    twice = []
    for name in dict.fromkeys(n for files in full.values() for n, _b in files):
        picks = {}
        for key, place in PICKS.items():
            bodies = [body for n, body in lists.get(key, []) if n == name]
            if len(bodies) > 1:
                picks.setdefault(peek(bodies[place]) if len(set(bodies)) > 1 else "", []).append(key)
        if picks:
            twice += [printable(name)] + [f"  {names(who)} → {body}" for body, who in picks.items() if body]
    add(HIGH, "같은 이름의 파일이 둘 이상 있음", twice, "이름으로 파일을 찾으면 PHP와 Go는 앞의 것을, 파이썬과 자바의 `ZipFile`은 뒤의 것을 줍니다. 검사한 프로그램과 쓰는 프로그램이 다르면, 검사하지 않은 파일이 쓰입니다. 폴더에 풀면 뒤의 파일이 앞의 파일을 덮어쓰기도 합니다.",
        "같은 이름이 있으면 그 ZIP을 받지 않습니다. 이름은 대소문자를 맞추고 `\\`를 `/`로 바꾼 뒤 견줍니다. 검사한 내용을 따로 저장해 두고 그것만 씁니다.")
    other, fronts = [], set()
    for e in listed:
        head = local_at(data, e.offset + moved) or local_at(data, e.offset)
        if head and head.raw != e.raw:
            fronts.add(head.raw)
            other.append(f"목록: {printable(e.raw.decode('utf-8', 'replace'))}   앞머리: {printable(head.raw.decode('utf-8', 'replace'))}")
    add(HIGH, "목록과 파일 앞머리의 이름이 다름", other, "ZIP에는 이름이 두 번 적힙니다. 대부분은 끝의 목록을 보지만 `ZipInputStream`은 앞머리만 봅니다. 파이썬은 둘이 다르면 그 파일을 읽지 않습니다.", "두 이름이 다르면 받지 않습니다.")
    known = {n for files in full.values() for n, _b in files}
    hidden = [printable(n) + f"   {peek(b)}" for n, b in lists.get("ji", []) if n not in known and n.encode("utf-8", "surrogateescape") not in fronts] if full else []
    add(HIGH, "목록에 없는 파일이 들어 있음", hidden, "끝의 목록에는 없지만 자료는 남아 있는 파일입니다. 목록을 보는 백신이나 검사기에는 보이지 않는데, 앞에서부터 읽는 `ZipInputStream`은 꺼냅니다.", "올린 파일은 자바의 `ZipFile`처럼 목록을 보는 방법 하나로만 읽습니다. 받은 ZIP을 그대로 넘기지 말고, 읽은 파일들로 새로 묶어 넘깁니다.")
    sets = {name: {n for n, _b in files} for name, files in full.items() if not got[name][1]}
    if len(ends(data)) > 1:
        add(HIGH if len({frozenset(s) for s in sets.values()}) > 1 else MIDDLE, "끝 표시가 둘 이상 있음", [f"{at:,}번째 바이트" for at in ends(data)], "ZIP 두 개를 이어 붙였거나, 설명글 안에 다른 ZIP을 넣은 것입니다. 파이썬과 자바의 `ZipFile`은 뒤의 것을 읽습니다. yauzl, Go, PHP는 적힌 자리에 무엇이 있는지에 따라 앞의 것을 읽기도 하고, `ZipInputStream`은 맨 앞에서부터 읽습니다.", "끝 표시가 하나이고 그 뒤에 남은 자료가 없는지 봅니다. 아니면 받지 않습니다.")
    bodies = {}
    for files in lists.values():
        for n, b in files:
            if b is not None:
                bodies.setdefault(n, set()).add(b)
    if not twice and not other:
        add(HIGH, "같은 이름인데 내용을 다르게 읽음", [printable(n) for n, found in bodies.items() if len(found) > 1], "이름은 같지만 프로그램마다 다른 자리의 내용을 꺼냅니다. 목록에 적힌 자리와 크기를 앞머리와 다르게 고친 ZIP입니다.", "한 프로그램으로 읽어 낸 내용을 저장해 그것만 씁니다.")
    wrong = [printable(e.raw.decode("utf-8", "replace")) for e in listed if (head := local_at(data, e.offset + moved)) and head.raw == e.raw and any(zlib.crc32(b) != e.crc for name in ("php", "jf", "js") for n, b in lists.get(name, []) if n.encode("utf-8", "surrogateescape") == e.raw and b is not None and len(b) == e.size) and not twice]
    add(MIDDLE, "확인값(CRC)이 내용과 다름", wrong, "파이썬과 Go는 읽다가 멈추지만 PHP, 자바의 `ZipFile`, yauzl은 그대로 내줍니다. 검사기가 읽지 못한 파일을 '문제없음'으로 넘기면, 서버는 그 내용을 씁니다.", "읽지 못한 파일이 하나라도 있으면 ZIP을 통째로 거절합니다.")
    folded = {}
    for n in dict.fromkeys(n for files in full.values() for n, _b in files):
        folded.setdefault(re.sub(r"^\./|(?<=/)/+|(?<=/)\./", "", n.replace("\\", "/")).casefold(), {}).setdefault(n.replace("\\", "/"), n)
    add(MIDDLE, "윈도우와 맥에서 한 파일이 되는 이름", [" / ".join(printable(n) for n in found.values()) for found in folded.values() if len(found) > 1], "대소문자나 `./`만 다른 이름입니다. 윈도우와 맥의 폴더에 풀면 나중 것이 앞의 것을 덮어씁니다. 리눅스 서버에서 검사할 때는 두 파일로 보입니다.", "대소문자를 맞춘 이름이 겹치면 받지 않습니다.")
    first = data.find(LOCAL)
    if first > 0 and listed:
        add(MIDDLE, "ZIP 앞에 다른 자료가 붙어 있음", [f"{first:,}바이트   {data[:8].hex(' ')}"], "그림이나 스크립트 뒤에 ZIP을 붙이면 두 가지 종류로 읽힙니다. 앞의 몇 바이트만 보는 확인은 그림이라고 답하고, 끝의 목록을 보는 프로그램은 ZIP으로 엽니다. 스스로 풀리는 실행 파일도 이런 모양입니다.", "올린 파일이 `PK\\x03\\x04`로 시작하는지 보고, 그림은 새로 그려 저장합니다.")
    unmarked = [printable(name) for name in dict.fromkeys(n for e in listed if not e.flag & 0x800 and any(c > 127 for c in e.raw) for n in [e.raw.decode("utf-8", "replace")])]
    add(LOW, "이름의 글자가 프로그램마다 다르게 보임", unmarked, "UTF-8이라는 표시가 없는 한글 이름입니다. 파이썬과 yauzl은 옛 IBM 글자표로 읽어 깨지고, 자바는 UTF-8이 아니면 열지 않습니다. 이름으로 막는 목록이 듣지 않을 수 있습니다.", "저장할 이름은 새로 짓고, 올린 이름은 보여 줄 때만 씁니다.")
    if stops and got:
        why = {}
        for name, reason in stops.items():
            why.setdefault(reason, []).append(name)
        add(MIDDLE if len(stops) > 1 else LOW, "받는 곳과 거절하는 곳이 갈림", [f"받음   {names(got)}"] + [f"거절   {names(who)}: {reason}" for reason, who in why.items()], "검사기가 열지 못한 ZIP을 뒤의 프로그램은 열 수 있습니다.", "검사기가 열지 못하면 거절합니다. '열 수 없으니 위험하지 않다'고 넘기지 않습니다.")


def sent_zip():
    upload = request.files.get("file")
    if upload and upload.filename:
        return upload.read()
    return from_text(request.form.get("text", ""))


def from_text(text):
    text = re.sub(r"\s+", "", text)
    if not text:
        raise ValueError("ZIP 파일을 고르거나, base64로 바꾼 글을 붙여 넣으세요.")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("base64로 읽을 수 없습니다. `UEsD`로 시작하는 글인지 확인하세요.") from None


def is_zip_text(text):
    """base64로 적은 ZIP인지."""
    return bool(PACKED.fullmatch(text.strip()))


def splits(data):
    """프로그램마다 갈리는 ZIP인지. 고르는 화면에서 쓴다."""
    try:
        return any(f.severity == HIGH for f in look_zip(data).findings)
    except ValueError:
        return False


def pack_zip(files, comment=b""):
    """(목록의 이름, 내용, 앞머리의 이름)들로 압축하지 않은 ZIP을 만든다. 목록의 이름이 None이면 목록에서 뺀다."""
    body, table, count = b"", b"", 0
    for name, text, *head in files:
        text, front = text.encode(), (head[0] if head else name).encode()
        sizes = pack("<III", zlib.crc32(text), len(text), len(text))
        if name is not None:
            raw = name.encode()
            table += b"PK\1\2" + pack("<HHHHHH", 20, 20, 0x800, 0, 0, 0x5999) + sizes + pack("<HHHHHII", len(raw), 0, 0, 0, 0, 0, len(body)) + raw
            count += 1
        body += b"PK\3\4" + pack("<HHHHH", 20, 0x800, 0, 0, 0x5999) + sizes + pack("<HH", len(front), 0) + front + text
    return body + table + b"PK\5\6" + pack("<HHHHIIH", 0, 0, count, count, len(table), len(body), len(comment)) + comment


SAMPLE = base64.encodebytes(pack_zip([("plugin.json", '{"allow": ["members"]}'), ("plugin.json", '{"allow": []}'), (None, "document.title = 1", "hidden.js"), ("Readme.txt", "first"), ("README.txt", "second"), ("photo.png", "picture", "run.js")])).decode()


def register(app):
    @app.route("/tools/zip", methods=["GET", "POST"])
    def zip_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_zip(from_text(text) if text else sent_zip())
            except ValueError as exc:
                error = str(exc)
        return render_template("zip_tool.html", looked=looked, error=error, text=text)
