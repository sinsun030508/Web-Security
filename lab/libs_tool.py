"""설치된 라이브러리 살펴보기: 남이 만든 코드에서 설치할 때 실행되는 것, 바뀐 파일, 숨긴 코드, 잠금 파일의 수상한 주소를 찾는다.

라이브러리를 부르거나 실행하지 않고 글로만 읽는다. 올린 것은 저장하지 않는다.
"""

import base64
import csv
import hashlib
import io
import json
import os
import posixpath
import re
import sys
import tarfile
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

from flask import render_template, request

from lab.code_deps import STOLEN
from lab.deep import TOPICS
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.repo_tool import BIDI, GHOST, Found, find_key, judge, line_at, loose_json, read_other, signals, table, told

MOST_ONE, MOST_FILES, MOST_ALL = 6_000_000, 30_000, 120_000_000
CODE = re.compile(r"\.(?:[cm]?js|py|pyw|pth|sh|ps1|bat|cmd)\Z", re.I)
AUTO = ("preinstall", "install", "postinstall")
OFFICIAL = {"registry.npmjs.org", "registry.yarnpkg.com", "npm.jsr.io", "registry.npmmirror.com"}
GIT_HOSTS = {"github.com", "codeload.github.com", "gitlab.com", "bitbucket.org"}
HOOKS = re.compile(r"(?:^|/)(?:sitecustomize|usercustomize)\.py\Z")
REINSTALL = "그 라이브러리를 지우고 공식 저장소에서 다시 설치합니다. 이미 실행했다면 그 컴퓨터에 있던 토큰과 비밀번호를 다른 컴퓨터에서 새로 발급받습니다."


@dataclass
class Row:
    """잠금 파일의 라이브러리 하나."""
    name: str
    version: str
    url: str = ""
    seal: str = ""  # integrity
    line: int = 1
    script: bool = False
    real: str = ""  # 별명으로 설치한 것의 진짜 이름
    place: str = ""


@dataclass
class Library:
    name: str
    version: str
    place: str
    command: str = ""
    verdict: str = ""


@dataclass
class Looked:
    kind: str
    count: int = 0
    findings: list = field(default_factory=list)
    scripts: list = field(default_factory=list)  # 설치할 때 실행되는 라이브러리
    notes: list = field(default_factory=list)
    runs: list = field(default_factory=list)

    def add(self, *args):
        found = Found(*args)
        if not any((f.path, f.line, f.title) == (found.path, found.line, found.title) for f in self.findings):
            self.findings.append(found)

    def done(self):
        self.findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), f.path, f.line))
        self.scripts.sort(key=lambda s: (SEVERITY_ORDER.index(s.verdict) if s.verdict else 9, s.name))
        return self


# ---- 잠금 파일 ----

def lock_kind(text):
    head = text[:4000]
    if '"lockfileVersion"' in head and head.lstrip().startswith("{"):
        return "package-lock.json"
    if re.search(r"^# yarn lockfile v1|^__metadata:", head, re.M):
        return "yarn.lock"
    if re.search(r"^lockfileVersion:", head, re.M):
        return "pnpm-lock.yaml"
    return ""


def bare(value):
    return value.strip().strip("\"'")


def read_npm(text):
    try:
        data = table(json.loads(text.lstrip("\ufeff"), strict=False))
    except (ValueError, RecursionError):
        raise ValueError("package-lock.json을 읽을 수 없습니다. 잘리지 않은 전체를 넣어 주세요.") from None
    where = {}
    for no, row in enumerate(text.split("\n"), 1):
        if m := re.match(r'\s*"([^"\n]{1,400})":\s*\{', row):
            where.setdefault(m[1], no)
    rows = []

    def add(key, name, item):
        if item.get("link") or item.get("bundled") or item.get("inBundle") or item.get("extraneous") and not item.get("resolved"):
            return
        said = item.get("resolved") if isinstance(item.get("resolved"), str) else ""
        rows.append(Row(name, str(item.get("version", "")), said, str(item.get("integrity") or ""), where.get(key, 1), item.get("hasInstallScript") is True, str(item.get("name") or ""), key))

    if isinstance(data.get("packages"), dict):
        for key, item in data["packages"].items():
            if "node_modules/" in key and isinstance(item, dict):
                add(key, key.rsplit("node_modules/", 1)[1], item)
        return rows
    todo = [data.get("dependencies")]
    while todo:
        for name, item in table(todo.pop()).items():
            if isinstance(item, dict):
                version = str(item.get("version", ""))
                if re.match(r"npm:|git|https?:|file:", version):
                    real = re.fullmatch(r"npm:(.+)@([^@]+)", version)
                    item = {**item, "version": real[2] if real else "", "name": real[1] if real else "", "resolved": item.get("resolved") or version}
                add(name, name, item)
                todo.append(item.get("dependencies"))
    return rows


def read_yarn(text):
    rows, now = [], None
    for no, row in enumerate(text.split("\n"), 1):
        if row[:1] not in (" ", "#", "\t", ""):
            first = bare(row.rstrip(":").split(",")[0])
            m = re.match(r"(@?[^@\s]{1,200})@(?:npm:(@?[^@\s]{1,200})@)?", first)
            now = Row(m[1], "", line=no, real=m[2] or "") if m and not first.startswith("__") else None
            if now:
                rows.append(now)
        elif now and (m := re.match(r"  (version|resolved|integrity|resolution|checksum):?[ \t]+(\S.{0,2000})", row)):
            key, value = m[1], bare(m[2])
            if key == "version":
                now.version = value
            elif key == "resolved":
                now.url = value.split("#")[0] if "registry" in value else value
                now.seal = now.seal or ("sha1-" + value.rsplit("#", 1)[1] if re.search(r"#[0-9a-f]{40}\Z", value) and ".git#" not in value else "")
            elif key in ("integrity", "checksum"):
                now.seal = value
            elif not re.search(r"@(?:npm|workspace|patch|virtual|portal|link):", value):
                now.url = re.sub(r"\A@?[^@]{1,200}@", "", value)
            elif "@workspace:" in value:
                rows.remove(now)
                now = None
    return rows


def read_pnpm(text):
    rows, now, inside = [], None, False
    for no, row in enumerate(text.split("\n"), 1):
        if re.match(r"\S", row):
            inside, now = row.startswith("packages:"), None
        elif inside and (m := re.match(r"  (\S.{0,500}):[ \t]*\Z", row)):
            key = bare(m[1]).lstrip("/")
            m = re.match(r"(@?[^@(\s]{1,200})@([^(\s]{1,400})", key) or re.match(r"(@[^/]+/[^/]+|[^/@]+)/(\d[^_(\s]{0,100})", key)
            now = Row(m[1], "" if ":" in m[2] else m[2], m[2] if ":" in m[2] else "", line=no) if m else None
            if now:
                rows.append(now)
        elif now:
            if m := re.search(r"\bintegrity: ?([^\s,}]{1,300})", row):
                now.seal = m[1]
            if m := re.search(r"\b(?:tarball|repo): ?([^\s,}]{1,1000})", row):
                now.url = m[1]
            if re.match(r"\s+requiresBuild: true", row):
                now.script = True
    return rows


READERS = {"package-lock.json": read_npm, "yarn.lock": read_yarn, "pnpm-lock.yaml": read_pnpm}


def in_address(url):
    """공식 저장소 주소에서 (이름, 버전). 모르면 빈 글."""
    m = re.search(r"/((?:@[^/]{1,100}/)?[^/@]{1,200})/-/(?:@[^/]{1,100}/)?([^/]{1,250})\.tgz", unquote(url))
    if not m:
        return "", ""
    short = m[1].split("/")[-1]
    return m[1], m[2][len(short) + 1:] if m[2].startswith(short + "-") else ""


def few(rows, most=6):
    return ", ".join(clean(f"{r.name}@{r.version}" if r.version else r.name, 80) for r in rows[:most]) + (f" 외 {len(rows) - most}개" if len(rows) > most else "")


def stolen(name, version, kind="npm"):
    return version in STOLEN.get("pip:" + re.sub(r"[-_.]+", "-", name.lower()) if kind == "pip" else name, ())


def tell_stolen(looked, name, version, path, line, kind="npm"):
    if stolen(name, version, kind):
        looked.add("높음", "악성 코드가 들어 있던 버전", path, line, f"{name} {version}", "누군가 만든 사람의 계정이나 배포 과정을 빼앗아 악성 코드를 넣어 올린 버전입니다.", REINSTALL)


def look_lock(text):
    path = lock_kind(text)
    if not path:
        raise ValueError("잠금 파일이 아닌 것 같습니다. `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`을 넣어 주세요.")
    rows = READERS[path](text)
    looked = Looked(path, len(rows))
    hosts = Counter(urlsplit(r.url).hostname or "" for r in rows if r.url.startswith("http"))
    company = {h for h, n in hosts.items() if h and h not in OFFICIAL | GIT_HOSTS and n >= 3 and n * 5 >= sum(hosts.values())}
    unsealed, weak = [], []
    for r in rows:
        tell_stolen(looked, r.real or r.name, r.version, path, r.line)
        if r.script:
            looked.scripts.append(Library(r.name, r.version, r.place or r.name))
        host = (urlsplit(re.sub(r"^git\+", "", r.url)).hostname or "").lower() if "://" in r.url else ""
        shown = told(r.url, 200)
        if re.match(r"(?:git\+)?(?:http|git)://", r.url) and host not in ("localhost", "127.0.0.1"):
            looked.add("높음", "암호화 없이 받는 라이브러리", path, r.line, shown, f"`{clean(r.name, 80)}`을(를) 받는 길에 누가 바꿔치기할 수 있습니다." + ("" if r.seal else " 지문(integrity)도 없어 바뀌어도 모릅니다."), "`https` 주소로 바꾸고 잠금 파일을 다시 만듭니다.")
        elif re.match(r"git|ssh:", r.url) or host in GIT_HOSTS or r.url.startswith("github:"):
            looked.add("낮음", "저장소에서 바로 받는 라이브러리", path, r.line, shown, f"`{clean(r.name, 80)}`은(는) npm이 아니라 저장소에서 받습니다. 우리 팀이 일부러 정한 것인지 확인하세요.", "공식 저장소에 올라온 판이 있으면 그것을 씁니다.")
        elif host and host not in OFFICIAL and host not in company:
            looked.add("높음", "낯선 주소에서 받는 라이브러리", path, r.line, shown, f"다른 라이브러리는 공식 저장소에서 받는데 `{clean(r.name, 80)}`만 `{clean(host, 100)}`에서 받습니다. 잠금 파일은 길어서 변경 요청을 볼 때 넘기기 쉽고, 거기에 이런 줄을 끼워 넣는 공격이 있습니다. 지문(integrity)도 그 파일의 것으로 적으면 설치할 때 걸리지 않습니다.",
                       "이 줄을 누가 언제 넣었는지 `git log -p`나 `git blame`으로 보고, 공식 저장소에서 받도록 잠금 파일을 다시 만듭니다. `npx lockfile-lint --type npm --path package-lock.json --allowed-hosts npm`을 자동 검사에 넣으면 다음에 막힙니다.")
        if host in OFFICIAL | company:
            name, version = in_address(r.url)
            if name and name.lower() not in (r.name.lower(), r.real.lower()):
                looked.add("높음", "이름과 다른 라이브러리를 받게 되어 있음", path, r.line, shown, f"이름은 `{clean(r.name, 80)}`인데 실제로 받는 것은 `{clean(name, 80)}`입니다. 화면의 목록과 `npm ls`에는 이름만 보입니다.", "잠금 파일의 이 줄이 바뀐 때를 찾고, 다시 만듭니다.")
            elif version and r.version and version != r.version.split("+")[0]:
                looked.add("높음", "적힌 버전과 다른 버전을 받게 되어 있음", path, r.line, shown, f"`{clean(r.name, 80)}` {clean(r.version, 40)}이라고 적혀 있지만 {clean(version, 40)}을(를) 받습니다.", "잠금 파일의 이 줄이 바뀐 때를 찾고, 다시 만듭니다.")
            if not r.seal:
                unsealed.append(r)
        if r.seal.startswith("sha1-"):
            weak.append(r)
    if unsealed:
        looked.add("중간", "지문이 없는 라이브러리", path, unsealed[0].line, few(unsealed), f"{len(unsealed):,}개는 받은 파일이 처음과 같은지 확인할 값(integrity)이 없습니다. 저장소의 파일이 바뀌어도 그대로 설치합니다.", "`node_modules`와 잠금 파일을 지우고 다시 설치하면 지문이 채워집니다.")
    if weak:
        looked.add("낮음", "약한 지문(SHA-1)을 쓰는 라이브러리", path, weak[0].line, few(weak), f"{len(weak):,}개의 지문이 오래된 방식입니다. 같은 지문의 다른 파일을 만들 수 있습니다.", "잠금 파일을 새로 만들면 SHA-512로 바뀝니다.")
    if company:
        looked.notes.append(f"`{clean(', '.join(sorted(company)), 200)}`은(는) 여러 라이브러리를 받는 곳이라 회사나 지역의 저장소로 보았습니다. 모르는 곳이면 확인하세요.")
    looked.notes.append("잠금 파일에 적힌 것만 보았습니다. 라이브러리의 내용은 `.tgz`나 `.whl`을 올리거나, 설치된 폴더를 명령으로 살펴보세요.")
    return looked.done()


# ---- 라이브러리의 파일 ----

class Files:
    """폴더나 압축에 든 파일. 이름은 모두 알고, 내용은 필요할 때 읽는다."""

    def __init__(self, names, read):
        self.names, self.read = names, read

    def text(self, name):
        data = self.read(name)
        return "" if data is None or b"\0" in data[:2000] else data.decode("utf-8", "replace").replace("\r\n", "\n")


def owner(path):
    """node_modules 안의 파일이면 그 라이브러리의 폴더."""
    m = re.match(r"(?:.*/)?node_modules/(?:@[^/]+/)?[^/.][^/]*(?=/)", path)
    return m[0] if m else ""


def look_code(looked, files, name, text):
    for severity, title, at, why in signals(text):
        if severity == "중간" or title.startswith("화면 밖") and name.endswith(".min.js"):
            continue
        row = text[at:at + 200].split("\n")[0]
        looked.add(severity, title, clean(name, 300), line_at(text, at), told(re.sub(GHOST, "□", BIDI.sub("□", row)), 160), why.replace("저장소에는", "라이브러리에는"), REINSTALL)


def look_npm(looked, files, groups, lock):
    for home, names in groups.items():
        path = f"{home}/package.json".lstrip("/")
        text = files.text(path) if path in names else ""
        data = table(loose_json(text))
        said, version = str(data.get("name") or home.rsplit("node_modules/", 1)[-1]), str(data.get("version") or "")
        if not data:
            continue
        looked.count += 1
        tell_stolen(looked, said, version, path, find_key(text, "version"))
        scripts = table(data.get("scripts"))
        for step in AUTO:
            if isinstance(scripts.get(step), str) and scripts[step].strip():
                around = {n: files.text(n) for n in names if CODE.search(n) and n.count("/") <= path.count("/") + 2} if len(names) < 3000 else {}
                severity, why, _paths = judge(scripts[step], home, around, scripts)
                looked.scripts.append(Library(said, version, home or ".", f"{step}: {told(scripts[step], 160)}", severity))
                if severity == "높음":
                    looked.add("높음", "설치할 때 위험한 일을 하는 라이브러리", path, find_key(text, "scripts", step), told(scripts[step]), why, REINSTALL)
        if lock is not None:
            known = lock.get(home[home.index("node_modules/"):])
            if known is None:
                looked.add("중간", "잠금 파일에 없는 라이브러리", path, 1, f"{said} {version}", "설치된 폴더에는 있지만 `package-lock.json`에는 없습니다. 손으로 넣었거나, 다른 것이 넣었거나, 잠금 파일 없이 설치한 것입니다.", "`npm ci --ignore-scripts`로 다시 설치하면 잠금 파일과 같아집니다.")
            elif known.version and version and known.version != version:
                looked.add("중간", "잠금 파일과 버전이 다른 라이브러리", path, find_key(text, "version"), f"{said} {version}", f"잠금 파일에는 {clean(known.version, 40)}으로 적혀 있습니다.", "`npm ci --ignore-scripts`로 다시 설치하면 잠금 파일과 같아집니다.")


def look_record(looked, files, names):
    """파이썬 라이브러리의 RECORD(설치할 때 적은 파일마다의 지문)와 지금 파일을 견준다."""
    listed, tops, all_names = set(), set(), set(names)
    for record in [n for n in names if n.endswith(".dist-info/RECORD")]:
        root = posixpath.dirname(posixpath.dirname(record))
        m = re.match(r"(.+)-([^-]+)\.dist-info\Z", posixpath.basename(posixpath.dirname(record)))
        if m:
            looked.count += 1
            tell_stolen(looked, m[1], m[2], record, 1, "pip")
        try:
            rows = list(csv.reader(io.StringIO(files.text(record))))
        except csv.Error:
            continue
        for row in rows:
            if len(row) < 2:
                continue
            name = posixpath.normpath(posixpath.join(root, row[0].replace("\\", "/")))
            listed.add(name)
            tops.add(name.split("/")[0] if not root else name[len(root) + 1:].split("/")[0])
            if name not in all_names or not row[1].startswith("sha256=") or not CODE.search(name):
                continue
            data = files.read(name)
            if data is not None and base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=") != row[1][7:]:
                looked.add("높음", "설치한 뒤에 바뀐 파일", name, 1, f"RECORD의 지문: {clean(row[1][:23], 40)}…", f"`{clean(m[1] if m else '', 60)}`을(를) 설치할 때 적어 둔 지문과 지금 파일이 다릅니다. 직접 고친 적이 없다면 누가 바꾼 것입니다.", REINSTALL)
    if not listed:
        return
    strange = {}
    for name in names:
        if name in listed or "__pycache__/" in name or "node_modules/" in name or not CODE.search(name) or re.search(r"(?:^|/)(?:bin|Scripts|pip|_distutils_hack)/|(?:^|/)(?:_virtualenv|distutils-precedence)\.\w+\Z", name):
            continue
        inside = re.sub(r"\A.*site-packages/", "", name)
        if "site-packages/" in name or files.wheel:
            strange.setdefault(inside.split("/")[0], []).append(name)
    for top, found in sorted(strange.items()):
        if any(n.endswith(".pth") or HOOKS.search(n) for n in found):
            looked.add("높음", "주인을 알 수 없는 시작 파일", found[0], 1, clean(top, 100), "파이썬이 켜질 때마다 실행되는 파일인데, 어느 라이브러리도 자기 것이라고 적지 않았습니다(RECORD에 없음).", REINSTALL)
        elif top in tops:
            looked.add("중간", "라이브러리 폴더에 끼어든 파일", found[0], 1, ", ".join(clean(n, 100) for n in found[:4]) + (f" 외 {len(found) - 4}개" if len(found) > 4 else ""), "그 라이브러리가 설치한 파일 목록(RECORD)에 없습니다. 쓰면서 만들어진 파일일 수도 있으니 열어서 확인하세요.", REINSTALL)


def look_files(names, read, wheel=False):
    files = Files(names, read)
    files.wheel = wheel
    looked = Looked("파일")
    groups = {}
    for name in names:
        home = owner(name)
        if home or not any("node_modules/" in n for n in names[:1]):
            groups.setdefault(home, []).append(name)
    if "" in groups and "package.json" not in groups[""]:
        groups.pop("")
    lock = None
    for name in ("package-lock.json", "node_modules/.package-lock.json"):
        if name in names and lock is None and lock_kind(text := files.text(name)) == "package-lock.json":
            try:
                lock = {r.place: r for r in read_npm(text)}
            except ValueError:
                pass
    whole = any("node_modules/" in g for g in groups)
    look_npm(looked, files, {g: n for g, n in groups.items() if g or not whole}, lock)
    look_record(looked, files, names)
    unread = 0
    libs = whole or any("site-packages/" in n for n in names)
    for name in names:
        if not CODE.search(name) or "__pycache__/" in name or libs and not re.search(r"(?:^|/)(?:node_modules|site-packages)/", name):
            continue
        text = files.text(name)
        unread += not text and (files.read(name) is None)
        if name.endswith(".pth"):
            read_other(looked, name, text, {})
        elif name == "setup.py" and not wheel or HOOKS.search(name):
            smell = signals(text)
            looked.scripts.append(Library(name, "", name, "pip install" if name == "setup.py" else "파이썬을 켤 때", smell[0][0] if smell else ""))
        look_code(looked, files, name, text)
    if meta := next((n for n in names if n == "PKG-INFO"), ""):
        text = files.text(meta)
        name, version = (m[1].strip() if (m := re.search(rf"^{k}: (.{{1,200}})$", text, re.M)) else "" for k in ("Name", "Version"))
        looked.count += 1
        tell_stolen(looked, name, version, meta, 1, "pip")
    if not looked.count:
        raise ValueError("라이브러리를 찾지 못했습니다. `node_modules`나 `site-packages`가 든 폴더, 또는 `npm pack`이나 `pip download`로 받은 파일을 넣어 주세요.")
    if unread:
        looked.notes.append(f"너무 커서 읽지 않은 코드 파일이 {unread:,}개 있습니다.")
    looked.notes.append("이미 아는 모양만 찾습니다. 아무것도 나오지 않아도 안전하다는 보증은 아니고, 알려진 취약점은 `npm audit`와 `pip-audit`가 봅니다.")
    return looked.done()


def look_folder(root):
    root = Path(root)
    prefix = f"{root.resolve().name}/" if root.resolve().name in ("node_modules", "site-packages") else ""
    spots = {}
    for folder, folders, inside in os.walk(root):
        folders[:] = sorted(f for f in folders if f not in (".git", "__pycache__", ".cache"))
        for name in inside:
            spot = Path(folder, name)
            if not spot.is_symlink():
                spots[prefix + spot.relative_to(root).as_posix()] = spot

    def read(name):
        try:
            return spots[name].read_bytes() if spots[name].stat().st_size <= MOST_ONE else None
        except OSError:
            return None
    return look_files(sorted(spots), read)


def look_archive(data):
    """npm pack의 .tgz, pip download의 .whl과 .tar.gz. 디스크에 풀지 않는다."""
    bodies, total, wheel = {}, 0, False
    try:
        if data[:4] == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(data)) as box:
                for info in box.infolist()[:MOST_FILES]:
                    if not info.is_dir():
                        body = None
                        if info.file_size <= MOST_ONE and total < MOST_ALL:
                            with box.open(info) as member:
                                body = member.read(MOST_ONE + 1)
                            total += len(body)
                        bodies[info.filename.replace("\\", "/").lstrip("/")] = body
            wheel = any(n.endswith(".dist-info/RECORD") for n in bodies) and not any("site-packages/" in n for n in bodies)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r|*") as box:
                for info in box:
                    if len(bodies) >= MOST_FILES or total >= MOST_ALL:
                        break
                    if info.isfile():
                        body = box.extractfile(info).read() if info.size <= MOST_ONE else None
                        total += min(info.size, MOST_ALL)
                        bodies[posixpath.normpath(info.name).lstrip("/")] = body
    except (zipfile.BadZipFile, tarfile.TarError, zlib.error, EOFError, OSError, NotImplementedError, RuntimeError, ValueError):
        raise ValueError("파일을 읽을 수 없습니다. `npm pack`이나 `pip download`로 받은 `.tgz`, `.whl`, `.tar.gz`가 맞는지 확인해 주세요.") from None
    tops = {n.split("/")[0] for n in bodies}
    if len(tops) == 1 and not wheel and all("/" in n for n in bodies) and not tops & {"node_modules", "site-packages"}:
        bodies = {n.split("/", 1)[1]: b for n, b in bodies.items()}
    return look_files(sorted(bodies), bodies.get, wheel)


SAMPLE = """\
{
  "name": "shop-web",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/date-tiny": {
      "version": "2.4.1",
      "resolved": "https://registry.npmjs.org/date-tiny/-/date-tiny-2.4.1.tgz",
      "integrity": "sha512-3v1Yq0mGmWlS0gq0n5rJmS1c0v0m2h8uGk0hZ0o3m0m9m5b7v0k1fQe8cW2nqz0Xv7u1o6K3dE5sT9yR4pLw=="
    },
    "node_modules/form-kit-lite": {
      "version": "1.8.0",
      "resolved": "https://npm-mirror.example/form-kit-lite/-/form-kit-lite-1.8.0.tgz",
      "integrity": "sha512-9b7Qd1o2x3K4e5R6t7Y8u9I0p1A2s3D4f5G6h7J8k9L0z1X2c3V4b5N6m7Q8w9E0r1T2y3U4i5O6p7A8s9D0fg==",
      "hasInstallScript": true
    },
    "node_modules/chalk": {
      "version": "5.6.1",
      "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.6.1.tgz",
      "integrity": "sha512-1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V3w4X5y6Z7a8B9c0D1e2F3g4H5i6J7k8L9m0N1o2P3q=="
    },
    "node_modules/left-trim": {
      "version": "1.0.3",
      "resolved": "https://registry.npmjs.org/left-trim-core/-/left-trim-core-9.9.1.tgz"
    }
  }
}
"""


def register(app):
    @app.route("/tools/libs", methods=["GET", "POST"])
    def libs_tool():
        looked = error = None
        if request.method == "POST":
            sent = request.files.get("file")
            data = sent.read() if sent and sent.filename else b""
            try:
                if request.form.get("sample"):
                    looked = look_lock(SAMPLE)
                elif data[:4] == b"PK\x03\x04" or data[:2] == b"\x1f\x8b":
                    looked = look_archive(data)
                else:
                    looked = look_lock(data.decode("utf-8", "replace") if data else request.form.get("text", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("libs_tool.html", looked=looked, error=error, sample=SAMPLE, topics=TOPICS)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    spot = Path(args[0]) if len(args) == 1 else None
    if not spot or not spot.exists():
        print("쓰는 법: python -m lab.libs_tool 폴더나_파일\n폴더: node_modules, site-packages, 또는 그것이 든 프로젝트\n파일: 잠금 파일, .tgz, .whl, .tar.gz")
        return 2
    try:
        if spot.is_dir():
            looked = look_folder(spot)
        else:
            data = spot.read_bytes()
            looked = look_archive(data) if data[:2] in (b"PK", b"\x1f\x8b") else look_lock(data.decode("utf-8", "replace"))
    except ValueError as exc:
        print(exc)
        return 2
    print(f"라이브러리 {looked.count:,}개를 보았습니다. 확인할 것 {len(looked.findings)}가지\n")
    for f in looked.findings:
        print(f"[{f.severity}] {f.title}\n  {f.path}:{f.line}  {f.source}\n  {f.why}\n  할 일: {f.fix}\n")
    if looked.scripts:
        print(f"설치할 때 실행되는 라이브러리 {len(looked.scripts)}개")
        for s in looked.scripts:
            print(f"  {s.name} {s.version}  {s.command}")
    print("\n" + "\n".join(looked.notes))
    return 1 if any(f.severity == "높음" for f in looked.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
