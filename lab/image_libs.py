"""이미지의 층에 든 라이브러리를 읽어, 코드 검사가 가진 알려진 취약점 표와 견준다.

설치된 파일에 적힌 이름과 버전만 본다. 데비안의 dist-packages처럼 배포판이 고친 것은 버전만으로 알 수 없어 보지 않는다.
"""

import io
import json
import re
import zipfile

from lab.code_deps import KNOWN, Deps
from lab.code_deps_java import number

NAMES = {"pip": "파이썬", "npm": "Node.js", "composer": "PHP", "gem": "루비", "maven": "자바"}
MAX_LIBS, MAX_LIST, MAX_JAR = 20_000, 8_000_000, 100_000_000
PIP = re.compile(r"/([\w.]{1,100})-(\d[\w.!+]{0,60})\.(?:dist-info/METADATA|egg-info(?:/PKG-INFO)?)$")
NPM = re.compile(r"/node_modules/((?:@[\w.~-]{1,100}/)?[\w.~-]{1,120})/package\.json$")
GEM = re.compile(r"/specifications/([\w.-]{1,100}?)-(\d[\w.]{0,60})\.gemspec$")
JAR = re.compile(r"(?:^|/)([A-Za-z][\w.-]{0,100}?)-(\d[\w.]{0,60}?)(?:[.-](?:RELEASE|Final|GA|jre\d{0,2}))?\.jar$")
PACKED = re.compile(r"\.(?:jar|war)$")
LISTED = "/vendor/composer/installed.json"
TOOLS = re.compile(r"/node_modules/(?:npm|corepack|yarn|pnpm)/")  # 실행하는 앱이 아니라 설치 도구에 든 것
MAVEN = {key.partition(":")[2]: key for key in KNOWN["maven"]}


def limit_of(path):
    """이 파일을 얼마나 읽을지. 라이브러리의 목록이 아니면 0."""
    if path.endswith(LISTED):
        return MAX_LIST
    if "/dist-packages/" not in path and PIP.search(path) or GEM.search(path):
        return 1
    if NPM.search(path):
        return 1_000_000
    return MAX_JAR if PACKED.search(path) else 0


def libraries(path, data):
    """[(종류, 이름, 버전)]"""
    if m := PIP.search(path):
        return [("pip", m[1].lower().replace("_", "-"), m[2])]
    if m := GEM.search(path):
        return [("gem", m[1], m[2])]
    if m := NPM.search(path):
        box = load(data)
        version = box.get("version") if isinstance(box, dict) else None
        return [("npm", m[1], version[:60])] if isinstance(version, str) and version[:1].isdigit() else []
    if path.endswith(LISTED):
        box = load(data)
        rows = box.get("packages") if isinstance(box, dict) else box
        return [("composer", r["name"][:120], r["version"][:60].removeprefix("v")) for r in (rows if isinstance(rows, list) else [])[:3000] if isinstance(r, dict) and isinstance(r.get("name"), str) and isinstance(r.get("version"), str) and r["version"].removeprefix("v")[:1].isdigit()]
    if m := JAR.search(path):
        if m[1] in MAVEN:
            return [("maven", MAVEN[m[1]], m[2])]
    try:  # 스프링 부트처럼 라이브러리를 안에 넣은 것
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            inside = [name for name in box.namelist()[:20_000] if name.endswith(".jar")]
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return []
    found = [m for name in inside if (m := JAR.search(name))]
    return [("maven", MAVEN.get(m[1], m[1]), m[2]) for m in found]


def load(data):
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        return None


class Notes:
    """라이브러리 목록 검사가 찾은 것을 모은다."""

    def __init__(self):
        self.found = []

    def add(self, severity, title, line, why, how, good, deep):
        self.found.append((severity, title, why, how, good))


def check(look, place, libs):
    """libs: {길: (층, [(종류, 이름, 버전)])}. 이미지에 끝까지 남아 있는 것만 넘긴다."""
    seen = {}
    for path, (layer, found) in libs.items():
        for lib in found:
            seen.setdefault(lib, []).append((bool(TOOLS.search(path)), layer, path))
    for (kind, name, version), spots in seen.items():
        notes = Notes()
        Deps(notes, kind).version(name, version, 0, number(version), None)
        if not notes.found:
            continue
        spots.sort()
        tool, layer, path = spots[0]
        order = ["높음", "중간", "낮음"]
        severity, title, _why, how, good = min(notes.found, key=lambda row: order.index(row[0]))
        whys = " ".join(dict.fromkeys(why for _s, _t, why, _h, _g in notes.found))
        if tool:
            severity, whys = "낮음", whys + " 다만 `npm` 같은 설치 도구 안에 든 것이라, 켜 둔 앱이 부르지 않으면 닿지 않습니다. 새 바탕 이미지로 바꾸면 함께 올라갑니다."
        more = f" 외 {len(spots) - 1}곳" if len(spots) > 1 else ""
        look.add(severity, title.replace("버전:", "라이브러리:", 1) if title.startswith("알려진") else title, f"{place}, {layer}번째 층(아래부터)", f"{path}{more}", f"{whys} {how}", good)
    return len(seen)


def note(count):
    size = sum(len(KNOWN[kind]) for kind in NAMES)
    return (f"라이브러리 {count:,}개를 이 사이트가 가진 표(많이 쓰는 {size}가지)와 견주었습니다. 표에 없는 것과 운영체제의 꾸러미, Go와 러스트로 만든 실행 파일은 보지 못합니다. "
            "전부 보려면 `docker scout cves 이미지_이름`이나 `trivy image 이미지_이름`을 쓰세요.") if count else ""
