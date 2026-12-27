"""리눅스가 프로그램을 받아 오는 곳의 설정을 읽는다: apt의 sources.list와 .sources, apt.conf, dnf·yum의 .repo, pacman.conf, 알파인의 repositories.

apt는 진짜 `apt-get update --print-uris`와 `apt-config dump`, dnf는 진짜 dnf, pacman은 진짜 `pacman-conf`의 답과 견주며 맞췄다.
"""

import re
from dataclasses import dataclass, field

MAX_TEXT, MAX_REPOS = 1_000_000, 2_000
ON, OFF = {"yes", "true", "with", "on", "enable", "1"}, {"no", "false", "without", "off", "disable", "0"}
DEB = re.compile(r"[ \t]{0,40}deb(?:-src)?[ \t]{1,40}(?=\[|[\w+.\"-]{1,40}:|\$)")
FIELD = re.compile(r"([A-Za-z][\w-]{0,60}):[ \t]{0,40}(.*)")
SPLIT = re.compile(r"^==> {0,3}(.{1,300}?) {0,3}<==[ \t]*$|^::::::::::::::\n(.{1,300})\n::::::::::::::$", re.M)
SECTION = re.compile(r"\[([^\]\n]{1,200})\][ \t]*\Z")
APK = re.compile(r"[ \t]{0,20}(?:@([\w-]{1,40})[ \t]{1,20})?((?:https?|ftp)://\S{1,300}/(?:main|community|testing|releases)|/\S{1,300}/(?:main|community|testing|packages))/?[ \t]*\Z")
CONF = re.compile(r"(?i)\b(?:Acquire|APT|Dpkg|Unattended-Upgrade|Dir|Binary)(?:::[\w.*/-]{1,60}){1,8}[ \t]{1,20}\"|^[ \t]*(?:Acquire|APT|Unattended-Upgrade)[ \t]{0,20}(?:\{|\n[ \t]{0,20}\{)", re.M)


@dataclass
class Repo:
    kind: str  # apt, dnf, pacman, apk
    urls: list
    suite: str = ""
    parts: list = field(default_factory=list)
    options: dict = field(default_factory=dict)  # 이름은 소문자
    name: str = ""
    file: str = ""
    line: int = 0
    source: bool = False  # deb-src


@dataclass
class Sources:
    repos: list = field(default_factory=list)
    conf: dict = field(default_factory=dict)  # apt.conf: 소문자 이름 → 값
    main: dict = field(default_factory=dict)  # dnf의 [main], pacman의 [options]
    kinds: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def switch(value):
    """apt가 읽는 예와 아니요. 모르는 글이면 None"""
    word = (value or "").strip().lower()
    return True if word in ON else False if word in OFF else None


# ---- apt ----


def cut_note(row):
    at = 0
    while at < len(row) and row[at] != "#":
        if row[at] == "[":
            end = row.find("]", at + 1)
            at = end if end > 0 else at
        at += 1
    return row[:at]


def words_of(text):
    """빈칸으로 나누되 따옴표와 [ ] 안은 한 낱말로 본다."""
    return re.findall(r"(?:\"[^\"\n]*\"|\[[^\]\n]*\]|[^\s\"\[]|[\"\[])+", text)


def read_deb(row):
    row = cut_note(row).strip()
    found = re.match(r"(deb(?:-src)?)[ \t]+(?:\[([^\]]*)\](?:[ \t]+|(?<=[ \t]\])))?(.*)", row)
    if not found or found[3].lstrip().startswith("["):
        return None
    rest = words_of(found[3])
    if len(rest) < 2:
        return None
    options = {}
    for pair in (found[2] or "").split():
        name, mark, value = pair.partition("=")
        if mark:
            name = name.rstrip("+-").lower()
            options[name] = options[name] + "," + value if name in options and name in ("arch", "lang", "target") else value
    suite, parts = rest[1], rest[2:]
    if suite.endswith("/") and parts or not suite.endswith("/") and not parts:
        return None  # apt가 잘못된 줄이라고 멈춘다
    return Repo("apt", [rest[0].strip('"')], suite, parts, options, source=found[1] == "deb-src")


def stanzas(rows, start=1):
    now, first, last = {}, 0, ""
    for no, row in enumerate([*rows, ""], start):
        if row.startswith("#"):
            continue
        if not row:  # 빈칸만 든 줄은 apt가 앞 칸의 이어진 줄로 읽는다
            if now:
                yield first, now
            now, last = {}, ""
        elif row[0] in " \t" and last:
            now[last] += "\n" + row.strip()
        elif m := FIELD.match(row):
            first = first if now else no
            last = m[1].lower()
            now[last] = m[2].strip()


def read_deb822(rows):
    for line, got in stanzas(rows):
        if "types" not in got or "uris" not in got or switch(got.get("enabled", "yes")) is False:
            continue
        options = {k: v for k, v in got.items() if k not in ("types", "uris", "suites", "components", "enabled")}
        for suite in got.get("suites", "").split():
            for kind in got["types"].split():
                yield Repo("apt", got["uris"].split(), suite, got.get("components", "").split(), options, line=line, source=kind == "deb-src")


TOKEN = re.compile(r"//[^\n]*|/\*(?:[^*]|\*(?!/)){0,20000}\*/|#[^\n]*|\"([^\"\n]*)\"|([{};])|([^\s\"{};]+)")


def read_conf(text) -> dict:
    """apt.conf: `A::B "x";`와 `A { B "x"; };`를 같은 이름으로"""
    out, path, words = {}, [], []
    for m in TOKEN.finditer(text):
        if m[1] is None and not m[2] and not m[3]:
            continue
        if m[2] == "{":
            path.append("::".join(words))
            words = []
        elif m[2]:
            if words:
                name = "::".join([p for p in path if p] + [words[0]]).lower()
                value = " ".join(words[1:])
                if len(words) == 1:  # 목록에 더한 값
                    name, value = "::".join(p for p in path if p).lower() + "::", words[0]
                out[name] = out[name] + "\n" + value if name.endswith("::") and name in out else value
            words = []
            if m[2] == "}" and path:
                path.pop()
        else:
            words.append(m[1] if m[1] is not None else m[3])
    return out


# ---- dnf, pacman ----


def sections(rows):
    now, last, at = {}, "", None
    for no, row in enumerate(rows, 1):
        if not row.strip() or row[0] in "#;":
            continue
        if m := SECTION.match(row.strip()) if row[0] == "[" else None:
            if at:
                yield at, now
            at, now, last = (m[1], no), {}, ""
        elif row[0] in " \t" and last:
            now[last] += "\n" + row.strip()
        elif at and "=" in row:
            name, _mark, value = row.partition("=")
            last = name.strip().lower()
            now[last] = value.strip()
    if at:
        yield at, now


def read_ini(rows, out, file):
    for (name, line), got in sections(rows):
        if name == "main":
            out.main.update(got)
            continue
        if switch(got.get("enabled", "1")) is False:
            continue
        urls = [u for key in ("baseurl", "metalink", "mirrorlist") for u in re.split(r"[\s,]+", got.get(key, "")) if u]
        out.repos.append(Repo("dnf", urls, "", [], got, name, file, line))


def read_pacman(rows, out, file):
    now = None
    for no, row in enumerate(rows, 1):
        row = row.partition("#")[0].strip()
        if not row:
            continue
        if m := SECTION.match(row):
            now = out.main if m[1] == "options" else {}
            if m[1] != "options":
                out.repos.append(Repo("pacman", [], "", [], now, m[1], file, no))
        elif now is not None:
            name, _mark, value = row.partition("=")
            name, value = name.strip().lower(), value.strip()
            if name == "server" and out.repos and now is out.repos[-1].options:
                out.repos[-1].urls.append(value)
            now[name] = now[name] + " " + value if name in now and name == "siglevel" else value


# ---- 어떤 파일인지 ----


def kind_of(text, name="") -> str:
    rows = [r for r in text.split("\n") if r.strip() and not r.lstrip().startswith(("#", ";"))]
    if any(DEB.match(r) for r in rows):
        return "deb"
    if re.search(r"(?im)^types:[ \t]{0,20}deb", text) and re.search(r"(?im)^uris:", text):
        return "deb822"
    if any(re.match(r"[ \t]*(?:baseurl|metalink|mirrorlist|gpgcheck|repo_gpgcheck)[ \t]*=", r) for r in rows) and any(SECTION.match(r.strip()) for r in rows):
        return "dnf"
    if any(re.match(r"[ \t]*(?:SigLevel|HoldPkg|LocalFileSigLevel)[ \t]*=", r) for r in rows) and any(SECTION.match(r.strip()) for r in rows):
        return "pacman"
    if CONF.search(text[:200_000]):
        return "conf"
    if rows and sum(bool(APK.match(r)) for r in rows) * 2 > len(rows):
        return "apk"
    return ""


def pieces(text):
    """`tail -n +1 폴더/*`나 `more 폴더/*`로 이어 붙인 것을 파일마다 나눈다."""
    marks = list(SPLIT.finditer(text))
    if not marks:
        return [("", text)]
    out = [("", text[:marks[0].start()])] if text[:marks[0].start()].strip() else []
    return out + [((m[1] or m[2]).strip(), text[m.end():marks[n + 1].start() if n + 1 < len(marks) else len(text)].lstrip("\n")) for n, m in enumerate(marks)]


def read_sources(text) -> Sources:
    text = text.replace("\r\n", "\n").lstrip("\ufeff")[:MAX_TEXT]
    out = Sources()
    for file, piece in pieces(text):
        kind = kind_of(piece, file)
        rows = piece.split("\n")
        if kind == "deb":
            for no, row in enumerate(rows, 1):
                if DEB.match(row):
                    repo = read_deb(row)
                    if repo is None:
                        out.notes.append(f"{file + ' ' if file else ''}{no}째 줄은 모양이 맞지 않아 apt도 읽지 못합니다.")
                        continue
                    repo.file, repo.line = file, no
                    out.repos.append(repo)
            if CONF.search(piece):
                out.conf.update(read_conf("\n".join(r for r in rows if not DEB.match(r))))
        elif kind == "deb822":
            for repo in read_deb822(rows):
                repo.file = file
                out.repos.append(repo)
        elif kind == "dnf":
            read_ini(rows, out, file)
        elif kind == "pacman":
            read_pacman(rows, out, file)
        elif kind == "conf":
            out.conf.update(read_conf(piece))
        elif kind == "apk":
            for no, row in enumerate(rows, 1):
                if m := APK.match(row):
                    url, _mark, part = m[2].rpartition("/")
                    out.repos.append(Repo("apk", [url], url.rpartition("/")[2], [part], {"tag": m[1] or ""}, file=file, line=no))
        if kind:
            out.kinds.append(kind)
    if not out.kinds:
        raise ValueError("설치 저장소의 설정을 찾지 못했습니다. `tail -n +1 /etc/apt/sources.list /etc/apt/sources.list.d/*`의 결과나 .repo 파일을 넣어 주세요.")
    out.repos = out.repos[:MAX_REPOS]
    return out


def is_sources(text) -> bool:
    if not isinstance(text, str):
        return False
    text = text[:100_000]
    if re.search(r"(?m)^[ \t]*(?:RUN|FROM|echo|sudo|apt-get|if|then|for|- )[ \t]", text):  # 도커 파일이나 스크립트
        return False
    return any(kind_of(piece) for _file, piece in pieces(text)[:20])
