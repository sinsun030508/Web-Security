"""캡처에 담긴 파일 찾기: 내려받거나 올린 파일의 진짜 종류와 지문을 보고 수상한 것을 알린다.

파일 내용은 저장하거나 내려받게 하지 않는다. 악성 파일일 수 있기 때문이다.
"""

import hashlib
import re
import zlib
from dataclasses import dataclass

from lab.pcap_base import VERDICTS, clean

MAX_FILES, MAX_UNPACK = 50, 5_000_000
EXE = "실행 파일"
MAGIC = [(b"MZ", EXE), (b"\x7fELF", EXE), (b"\xcf\xfa\xed\xfe", EXE), (b"\x89PNG", "PNG 그림"),
         (b"\xff\xd8\xff", "JPEG 그림"), (b"GIF8", "GIF 그림"), (b"%PDF", "PDF"), (b"PK\x03\x04", "ZIP(문서 포함)"),
         (b"Rar!", "RAR 압축"), (b"7z\xbc\xaf", "7z 압축"), (b"\x1f\x8b", "GZIP 압축"), (b"#!", "스크립트")]
PAGE_PART = re.compile(r"text/|application/(json|xml|javascript|xhtml|x-javascript|x-www-form)|font|image/svg", re.I)
HARMLESS_NAME = re.compile(r"\.(png|jpe?g|gif|webp|pdf|docx?|xlsx?|pptx?|hwpx?|txt|mp[34])$", re.I)
DOUBLE_NAME = re.compile(r"\.(png|jpe?g|gif|pdf|docx?|xlsx?|pptx?|hwpx?|txt)\s*\.(exe|scr|com|bat|cmd|js|vbs|lnk)$", re.I)
SERVER_NAME = re.compile(r"\.(php\d?|phtml|phar|jspx?|aspx?|ashx|cgi)(\.|$)", re.I)
SERVER_CODE = re.compile(rb"<\?(php|=)|<%[@=!\s]|\$_(GET|POST|REQUEST)\s*\[", re.I)

PAGE_NAME = re.compile(r"\.(html?|xhtml|svg|xml)$", re.I)
ACTIVE = re.compile(rb"<script|\son\w{3,20}\s*=|javascript:", re.I)


@dataclass
class File:
    no: int
    upload: bool
    name: str
    declared: str  # 보낸 쪽이 말한 종류
    kind: str  # 앞부분을 보고 판단한 종류
    size: int
    sha256: str = ""  # 전부 캡처되지 않았으면 비워 둔다


def sniff(data):
    return next((kind for sign, kind in MAGIC if data.startswith(sign)), "")


def uploads(m):
    """(파일 이름, 말한 종류, 내용)"""
    fields = dict(m.headers)
    mark = re.search(r'boundary="?([^";]{1,100})', fields.get("content-type", ""))
    if not mark or "multipart/form-data" not in fields["content-type"].lower():
        return
    for part in (b"\r\n" + m.body).split(b"\r\n--" + mark.group(1).encode())[1:101]:
        head, gap, body = part.partition(b"\r\n\r\n")
        text = head.decode("utf-8", "replace")
        name = re.search(r'filename="([^"]*)"', text)
        if gap and name and name.group(1):
            kind = re.search(r"content-type:\s*(\S+)", text, re.I)
            yield name.group(1), kind.group(1) if kind else "", body


def unpack(m, limit):
    """응답 본문을 limit까지 풀어 (내용, 끝까지 다 있는지)로 돌려준다. 풀 수 없으면 None."""
    fields = dict(m.reply_headers)
    data, whole = m.reply_body, True
    length = fields.get("content-length", "")
    if re.fullmatch(r"[0-9]{1,12}", length) and len(data) < int(length):
        whole = False
    encoding = fields.get("content-encoding", "identity").lower()
    if encoding in ("gzip", "deflate"):
        unzip = zlib.decompressobj(47)
        try:
            data = unzip.decompress(data, limit)
        except zlib.error:
            return None
        whole = whole and unzip.eof
    elif encoding != "identity":
        return None
    return data, whole


def find_files(messages, out) -> list[File]:
    files, opened = [], {}
    for m in messages:  # 마지막으로 열린 때만 알면, 올린 뒤에 열었는지 알 수 있다
        if m.status == 200:
            opened[m.server, m.path.rsplit("/", 1)[-1]] = m
    for m in messages:
        for name, declared, data in uploads(m):
            files.append(File(m.no, True, clean(name), clean(declared, 60), sniff(data), len(data),
                              hashlib.sha256(data).hexdigest()))
            find_web_shell(m, name, data, opened, out)
            if PAGE_NAME.search(name) and ACTIVE.search(data[:200_000]):
                out.add(("active", m.client, m.server, m.path, name), m.no, f"{clean(name)}: 스크립트가 든 {clean(declared) or '파일'}",
                        severity="중간", title="스크립트가 든 페이지 업로드", where=f"{m.client} → {m.host}{clean(m.path)}",
                        why="올린 파일을 사이트가 HTML이나 SVG로 다시 보여 주면, 여는 사람의 브라우저에서 스크립트가 실행됩니다.",
                        fix="HTML과 SVG는 받지 않거나, 내려받기(`Content-Disposition: attachment`)로만 줍니다.",
                        filter=f"frame.number == {m.no}", deep="upload", actor=m.client, verdict=VERDICTS[1])
        head = unpack(m, 16) if m.status == 200 and m.reply_body else None
        if not head:
            continue
        kind, fields = sniff(head[0]), dict(m.reply_headers)
        place, declared = fields.get("content-disposition", ""), fields.get("content-type", "")
        if PAGE_PART.match(declared or "text/") and "attachment" not in place.lower() and kind != EXE:
            continue  # 페이지를 이루는 글과 스크립트는 파일로 세지 않는다
        given = re.search(r'filename="?([^";]+)', place)
        name = given.group(1) if given else m.path.rsplit("/", 1)[-1]
        check_program(m, name, declared, kind, out)
        if len(files) < MAX_FILES:
            data, whole = unpack(m, MAX_UNPACK) or (b"", False)
            files.append(File(m.response_no, False, clean(name) or "(이름 없음)", clean(declared, 60), kind,
                              len(data), hashlib.sha256(data).hexdigest() if whole else ""))
    return files[:MAX_FILES]


def check_program(m, name, declared, kind, out):
    double = DOUBLE_NAME.search(name)
    if kind != EXE and not double:
        return
    fake = double or HARMLESS_NAME.search(name) or re.match(r"image/|text/|audio/|video/|application/pdf", declared, re.I)
    if not fake and m.encrypted:
        return  # HTTPS로 프로그램을 받는 것은 흔한 일이다
    more = dict(
        severity="높음", title="다른 파일로 위장한 실행 파일",
        why="이름이나 종류는 그림이나 문서인데 실제로는 프로그램입니다. 악성 파일을 열게 하려는 흔한 방법입니다.",
        fix="열지 말고 지운 뒤 백신으로 검사합니다. 파일 지문(SHA-256)을 VirusTotal에서 찾아볼 수 있습니다.",
        actor=m.server.rsplit(":", 1)[0]) if fake else dict(
        severity="중간", title="실행 파일을 암호화 없이 내려받음",
        why="HTTP로 받는 파일은 중간에서 악성 파일로 바뀌어도 알아차릴 수 없습니다.",
        fix="HTTPS로 받고, 만든 곳이 알려 준 SHA-256과 같은지 확인합니다.")
    out.add(("program", m.server, name, bool(fake)), m.response_no,
            f"{clean(name)}: 서버가 말한 종류 {clean(declared) or '없음'}, 실제 {kind or '이중 확장자'}",
            where=f"{m.host}{clean(m.path)} → {m.client}", filter=f"frame.number == {m.response_no}", **more)


def find_web_shell(m, name, data, opened, out):
    code = SERVER_CODE.search(data[:200_000])
    if not code and not SERVER_NAME.search(name):
        return
    used = opened.get((m.server, re.split(r"[\\/]", name)[-1]))
    used = used if used and used.no > m.no else None
    reason = "서버에서 실행되는 코드가 들어 있음" if code else "서버에서 실행되는 확장자"
    after = f". 뒤에 {used.client}이 패킷 {used.no}번에서 이 파일을 열어 200 응답을 받음" if used else ""
    out.add(("shell", m.client, m.server, m.path, name), m.no, f"{clean(name)}: {reason}{after}",
            severity="높음", title="웹셸 업로드 의심", where=f"{m.client} → {m.host}{clean(m.path)}",
            why="서버에서 실행되는 파일을 올리면 공격자가 그 주소를 열어 서버에 명령을 내릴 수 있습니다.",
            fix="허용한 확장자와 내용인지 함께 확인하고, 이름을 새로 지어 웹 폴더 밖에 저장합니다.",
            filter=f"frame.number == {m.no}", deep="upload", actor=m.client,
            verdict=VERDICTS[0] if used and code else VERDICTS[1],
            bad='file.save("static/" + file.filename)',
            good='if not is_allowed_image(file.filename, head):\n    abort(400)\n'
                 'file.save(UPLOADS / f"{uuid4().hex}.png")')
