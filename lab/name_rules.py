"""같은 파일 이름을 웹 서버, 윈도우, 브라우저가 저마다 어떻게 읽는지.

Apache와 nginx, 크로미움의 내려받기 이름은 진짜 프로그램에서 본 것이고, 윈도우의 규칙은 Microsoft 문서를 따른다.
"""

import re
import unicodedata

PHP = {"php", "phar", "phtml"}
# 웹 서버가 종류를 아는 확장자(흔한 것만). 진짜 목록은 서버의 mime.types에 있다
TYPES = {"html": "text/html", "htm": "text/html", "shtml": "text/html", "xhtml": "application/xhtml+xml", "svg": "image/svg+xml", "xml": "application/xml", "js": "text/javascript", "css": "text/css", "txt": "text/plain", "jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png",
         "gif": "image/gif", "webp": "image/webp", "pdf": "application/pdf", "zip": "application/zip", "json": "application/json", "csv": "text/csv", "mp4": "video/mp4", "ico": "image/vnd.microsoft.icon"}
APACHE = TYPES | {"gz": "application/gzip", "bak": "application/x-trash"}  # 데비안의 mime.types
RESERVED = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])(?:[ ]*\..*)?[ ]*", re.I | re.S)
FORBIDDEN = re.compile(r'[<>"|?*\x00-\x1f]')
TURN = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
HIDDEN = re.compile("[\u200b-\u200d\u2060-\u2064\ufeff\u00ad\u3164\u115f\u1160\u180e]")


def base(name):
    return name.rsplit("/", 1)[-1]


def endings(name):
    """Apache가 보는 확장자 모두. 첫 점 앞은 이름이고 맨 앞의 점들은 건너뛴다."""
    return [e.lower() for e in base(name).lstrip(".").split(".")[1:] if e]


def apache_type(name):
    """mod_mime이 정하는 종류: 아는 확장자 가운데 가장 뒤의 것"""
    known = [APACHE[e] for e in endings(name) if e in APACHE]
    return known[-1] if known else ""


def apache_runs_any(name):
    """`AddHandler ... .php`일 때: 확장자 가운데 하나라도 php이면"""
    return "php" in endings(name)


def apache_runs_last(name):
    """데비안 꾸러미의 `<FilesMatch ".+\\.ph(?:ar|p|tml)$">`일 때"""
    return bool(re.search(r".\.ph(?:ar|p|tml)\Z", base(name), re.S))


def nginx_ending(name):
    """nginx가 보는 확장자: 마지막 점 뒤. 맨 앞의 점은 치지 않는다."""
    last = base(name).lstrip(".")
    return last.rpartition(".")[2].lower() if "." in last else ""


def nginx_type(name):
    end = nginx_ending(name)
    return "" if end == "csv" else TYPES.get(end, "")  # 함께 주는 목록에 csv가 없다


def nginx_runs(name):
    """`location ~ \\.php$`일 때. 정규식의 `$`는 끝의 줄바꿈 앞에서도 맞는다."""
    return bool(re.search(r"\.php\n?\Z", name))


def windows_name(name):
    """윈도우가 이 이름으로 만들라고 하면 실제로 생기는 파일 → (이름, 까닭들). 만들 수 없으면 이름은 None"""
    notes = []
    last = re.split(r"[/\\]", name)[-1]
    if last != name:
        notes.append("`\\`와 `/`를 모두 폴더의 구분으로 읽습니다.")
    main, colon, stream = last.partition(":")
    if colon:
        notes.append("`:` 뒤는 파일에 딸린 숨은 자료의 이름입니다. 앞의 이름으로 파일이 생깁니다.")
        if FORBIDDEN.search(stream):
            return None, [*notes, "이름에 쓸 수 없는 문자가 있습니다."]
    trimmed = main.rstrip(". ")
    if trimmed != main and not colon:
        notes.append("끝의 점과 빈칸을 떼어 냅니다.")
        main = trimmed
    if RESERVED.fullmatch(main):
        return None, [*notes, "장치의 이름으로 정해져 있어 파일로 쓸 수 없습니다."]
    if not main or FORBIDDEN.search(main):
        return None, [*notes, "이름에 쓸 수 없는 문자가 있습니다." if main else "남는 이름이 없습니다."]
    return main, notes


def download_name(name):
    """크로미움이 내려받은 파일에 붙이는 이름(리눅스). 윈도우에서는 장치 이름과 바로가기도 따로 고친다."""
    out = "".join("_" if c in '"*/:<>?\\|~' or unicodedata.category(c) in ("Cc", "Cf") else c for c in name).strip(".")
    if out[:1].isspace():
        out = "_" + out[1:]
    if out[-1:].isspace():
        out = out[:-1] + "_"
    return out or "download"


def seen(name):
    """글자 방향을 바꾸는 문자를 넣은 이름이 눈에 보이는 모양(U+202E만 어림한다)"""
    out, rest = "", name
    while "\u202e" in rest:
        before, _, rest = rest.partition("\u202e")
        turned, _, rest = rest.partition("\u202c")
        out += before + turned[::-1]
    return TURN.sub("", out + rest)
