"""받은 파일을 브라우저가 무엇으로 여는지의 규칙. 크로미움이 종류를 정하는 차례를 따라 하고, 진짜 크로미움과 견주어 맞추었다."""

import re
from dataclasses import dataclass, field

HTML, XML, TEXT, IMAGE, MEDIA, PDF, SAVE = "HTML 문서", "XML 문서", "글자", "그림", "소리나 영상", "PDF", "내려받기"
SCRIPTS = {"text/javascript", "application/javascript", "application/x-javascript", "text/x-javascript", "text/ecmascript", "application/ecmascript", "text/x-ecmascript", "application/x-ecmascript", "text/jscript", "text/livescript",
           *(f"text/javascript1.{n}" for n in range(6))}
IMAGES = {"image/png", "image/jpeg", "image/jpg", "image/pjpeg", "image/gif", "image/webp", "image/bmp", "image/x-xbitmap", "image/avif", "image/apng", "image/x-icon", "image/vnd.microsoft.icon", "image/x-png"}
XMLS = {"application/xml", "text/xml", "application/xhtml+xml", "image/svg+xml", "text/xsl"}
SAVED_TEXT = {"text/calendar", "text/x-calendar", "text/x-vcalendar", "text/vcalendar", "text/vcard", "text/x-vcard", "text/directory", "text/ldif", "text/qif", "text/x-qif", "text/x-csv", "text/x-vcf", "text/rtf",
              "text/comma-separated-values", "text/csv", "text/tab-separated-values", "text/tsv", "text/ofx"}
MEDIAS = {"audio/mpeg", "audio/mp3", "audio/ogg", "audio/wav", "audio/webm", "audio/mp4", "audio/flac", "audio/aac", "video/mp4", "video/webm", "video/ogg"}
UNKNOWN = {"unknown/unknown", "application/unknown", "*/*"}
TAGS = re.compile(rb"[ \t\r\n\x0b\x0c]*(?:<!--|<(?:!doctype html|script|html|head|iframe|h1|div|font|table|a|style|title|b|body|br|p)|((?-i:<\?xml)))", re.I)
MAGIC = [(b"%PDF-", "application/pdf"), (b"%!PS-Adobe-", "application/postscript"), (b"GIF87a", "image/gif"), (b"GIF89a", "image/gif"), (b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"BM", "image/bmp"),
         (b"PK\x03\x04", "application/zip"), (b"Rar!\x1a\x07\x00", "application/x-rar-compressed"), (b"\x1f\x8b\x08", "application/x-gzip"), (b"OggS\x00", "application/ogg"), (b"\x1a\x45\xdf\xa3", "video/webm"), (b"ID3", "audio/mpeg"), (b"MZ", "application/x-msdownload")]
BINARY = re.compile(rb"[\x00-\x08\x0b\x0e-\x1a\x1c-\x1f]")
KIND = re.compile(r"[ \t]*([\w!#$&^.+*-]{0,120}/[\w!#$&^.+*-]{0,120})(?:[ \t;(].*)?", re.A)
SCRIPT_IN = re.compile(rb"<script\b|\bon[a-z]{3,20}\s{0,5}=|javascript:", re.I)
LOOK = 512  # HTML인지 볼 때 살피는 바이트


@dataclass
class Opened:
    how: str
    kind: str  # 마지막에 정한 종류
    steps: list = field(default_factory=list)
    guessed: bool = False  # 적힌 종류를 쓰지 않고 내용을 보고 정함

    @property
    def active(self):
        return self.how in (HTML, XML)


def kind_of(value):
    """Content-Type에서 읽은 종류. 여러 개면 마지막 것, 읽을 수 없으면 빈 글."""
    found = ""
    for piece in (value or "")[:2000].split(","):
        if m := KIND.fullmatch(piece):
            found = m[1].lower() if m[1] != "*/*" or not found else found
    return found


def fixed(value):
    """nosniff가 듣는지. 쉼표로 나눈 첫 값만 본다."""
    return (value or "").partition(",")[0].strip(" \t").lower() == "nosniff"


def saved(value):
    """Content-Disposition이 내려받게 하는지."""
    first = (value or "").partition(";")[0].strip(" \t")
    return bool(re.fullmatch(r"[\w!#$%&'*+.^`|~-]+", first, re.A)) and first.lower() != "inline"


def magic(body):
    if body[:4] == b"RIFF" and body[8:14] == b"WEBPVP":
        return "image/webp"
    return next((kind for sign, kind in MAGIC if body.startswith(sign)), "")


def binary(body):
    return bool(BINARY.search(body[:1024])) and not body.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"))


def guess(body):
    """종류가 적히지 않았을 때 내용을 보고 정한 종류."""
    if m := TAGS.match(body[:LOOK]):
        return "text/xml" if m[1] else "text/html"
    return magic(body) or ("application/octet-stream" if binary(body) else "text/plain")


def shown(kind):
    if kind == "text/html":
        return HTML
    if kind in XMLS:
        return XML
    if kind in ("application/rss+xml", "application/atom+xml", "application/json") or kind in SCRIPTS or re.fullmatch(r"application/.+\+json", kind) or kind.startswith("text/") and kind not in SAVED_TEXT:
        return TEXT
    return IMAGE if kind in IMAGES else MEDIA if kind in MEDIAS else PDF if kind == "application/pdf" else SAVE


def opened(given, sniff, place, body):
    """주소로 바로 열거나 창으로 품을 때. given, sniff, place는 세 헤더의 값(없으면 None)."""
    steps, kind, keep = [], kind_of(given), fixed(sniff)
    steps.append(f"`Content-Type`은 `{kind}`입니다." if kind else "`Content-Type`이 없습니다." if given is None or not given.strip() else "`Content-Type`을 읽을 수 없어 없는 것으로 봅니다.")
    guessed = False
    if kind in UNKNOWN or not kind:
        if keep:
            kind = "application/octet-stream" if kind in UNKNOWN - {"*/*"} else "text/plain"
            steps.append(f"`nosniff`가 있어 내용을 보고 짐작하지 않습니다. `{kind}`로 여깁니다.")
        else:
            kind, guessed = guess(body), True
            steps.append(f"내용의 앞부분을 보고 짐작해 `{kind}`로 정합니다.")
    elif kind == "text/plain" and not keep:
        if binary(body):
            kind, guessed = magic(body) or "application/octet-stream", True
            steps.append(f"글자가 아닌 바이트가 있어 `{kind}`로 고쳐 봅니다. 글자로 준 것을 HTML로 고쳐 보는 일은 없습니다.")
        else:
            steps.append("글자가 맞는지만 확인하고 그대로 씁니다. HTML처럼 생겼어도 글자로 봅니다.")
    else:
        steps.append("이 종류는 내용을 보고 고치지 않습니다.")
    if saved(place):
        steps.append("`Content-Disposition` 때문에 화면에 열지 않고 내려받습니다.")
        return Opened(SAVE, kind, steps, guessed)
    how = shown(kind)
    steps.append({HTML: "HTML로 열고, 안에 든 스크립트를 돌립니다.", XML: "XML 문서로 엽니다. 안의 SVG와 XHTML 스크립트도 돕니다.", TEXT: "글자 그대로 보여 줍니다.", IMAGE: "그림으로 보여 줍니다. 안에 글이 섞여 있어도 돌지 않습니다.",
                  MEDIA: "재생기로 엽니다.", PDF: "PDF 보기로 엽니다. 그 안의 스크립트는 우리 사이트의 쿠키나 화면에 닿지 못합니다.", SAVE: "브라우저가 열 줄 모르는 종류라 내려받습니다."}[how])
    return Opened(how, kind, steps, guessed)


def called(given, sniff, module=False):
    """`<script src>`로 불렀을 때 도는지와 까닭."""
    kind = kind_of(given)
    if kind in SCRIPTS:
        return True, "자바스크립트라고 적혀 있습니다."
    if module:
        return False, "`type=\"module\"`은 자바스크립트라고 적힌 것만 받습니다."
    if fixed(sniff):
        return False, "`nosniff`가 있어 자바스크립트라고 적힌 것만 돕니다."
    if kind.startswith(("image/", "audio/", "video/")) or kind == "text/csv":
        return False, f"`{kind}` 종류는 스크립트로 쓰지 않습니다."
    return True, f"종류가 `{kind or '없음'}`이어도 `nosniff`가 없으면 돌려 봅니다."


def pictured(given, body):
    """`<img>`로 불렀을 때 그림으로 보이는지. 그림의 종류는 헤더가 아니라 내용으로 정한다."""
    if kind_of(given) == "image/svg+xml":
        return (True, "SVG 그림입니다. `<img>` 안에서는 스크립트가 돌지 않습니다.") if b"<svg" in body[:200_000] else (False, "SVG라고 적혀 있는데 SVG가 아닙니다.")
    if magic(body).startswith("image/"):
        return True, "그림의 표시로 시작합니다. 나머지도 그림이면 보입니다. 적힌 종류와 `nosniff`는 보지 않습니다."
    return False, "그림의 바이트가 아닙니다."


def halted(policies):
    """이 응답의 CSP가 안에 바로 적은 스크립트를 막는지. 막으면 까닭을."""
    for line in policies:
        for policy in line.split(","):
            rules = {}
            for part in policy.split(";"):
                name, *rest = part.split() or [""]
                rules.setdefault(name.lower(), [w.lower() for w in rest])
            if "sandbox" in rules and "allow-scripts" not in rules["sandbox"]:
                return "`sandbox`가 스크립트를 모두 막습니다."
            name = next((n for n in ("script-src-elem", "script-src", "default-src") if n in rules), "")
            if name and ("'unsafe-inline'" not in rules[name] or any(w.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'")) for w in rules[name])):
                return f"`{name}`가 안에 바로 적은 스크립트를 막습니다."
    return ""
