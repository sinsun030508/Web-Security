"""부품 목록(SBOM) 살펴보기: CycloneDX와 SPDX의 JSON을 읽어, 악성 버전과 비어 있는 칸과 두 목록의 다른 점을 짚는다.

취약점은 저장소에 든 짧은 표(code_deps)로 아는 것만 말한다. 바깥에 물어보지 않으며, 넣은 목록은 저장하지 않는다.
"""

import json
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

from flask import render_template, request

from lab.code_deps import KNOWN, Deps, number
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.process_tool import hidden
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_PARTS, OLD_DAYS = 8_000_000, 30_000, 180
KINDS = {"pypi": "pip", "npm": "npm", "golang": "go", "composer": "composer", "maven": "maven", "gem": "gem"}
FROM = {"pypi": ("pypi.org", "pythonhosted.org", "files.pythonhosted.org"), "npm": ("registry.npmjs.org", "registry.yarnpkg.com", "www.npmjs.com"), "gem": ("rubygems.org",)}
OTHER = ("file", "cryptographic-asset", "data", "machine-learning-model")
STATES = {"exploitable": "우리에게도 위험함", "in_triage": "살펴보는 중", "resolved": "고침", "resolved_with_pedigree": "고침", "false_positive": "잘못 찾음", "not_affected": "우리는 괜찮음"}
WEAK = {"MD5", "SHA-1", "SHA1", "MD2", "MD4"}
MAKE = """\
# npm (따로 설치할 것이 없다)
npm sbom --sbom-format cyclonedx > sbom.json

# 파이썬: 가상 환경에 실제로 깔린 것을 적는다
pip install cyclonedx-bom
cyclonedx-py environment .venv > sbom.json"""


@dataclass
class Part:
    ref: str
    name: str  # 묶음 이름까지
    version: str
    purl: str
    kind: str = ""  # npm, pypi 같은 purl의 종류
    hashes: list = field(default_factory=list)
    places: list = field(default_factory=list)  # 내려받은 곳
    what: str = ""  # library, application, file, ...


@dataclass
class Book:
    form: str
    name: str = ""
    made: str = ""
    maker: str = ""
    parts: list = field(default_factory=list)
    links: dict = field(default_factory=lambda: defaultdict(set))  # 누가 무엇을 쓰는지
    root: str = ""
    other: bool = False  # 부품 말고 서비스나 파일이 적혀 있는지
    warned: list = field(default_factory=list)  # (번호, 심각도, 상태, 까닭, 부품)


@dataclass
class Looked:
    books: list
    facts: list
    findings: list
    changes: list  # (무엇, 이름, 앞, 뒤)
    kinds: list
    notes: list


def word(value):
    return value.strip()[:2000] if isinstance(value, str) else ""


def dicts(value):
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def cover(text, size=160):
    return clean(covered(hidden(str(text)[:2000])), size)


def bare(text):
    """이름과 버전은 그대로 두고, 주소에 든 비밀번호만 가린다."""
    return re.sub(r"(://[^/@\s:]{0,200}:)[^@\s]{1,500}@", r"\1****@", text[:2000])


def split_purl(purl):
    """pkg:npm/%40a/b@1.0?x=y → (종류, 이름, 판, 뒤에 붙은 것)"""
    m = re.fullmatch(r"pkg:/{0,2}([A-Za-z][A-Za-z0-9.+-]{0,40})/([^?#]{1,1000})(?:\?([^#]{0,1500}))?(?:#.{0,500})?", purl)
    if not m:
        return "", "", "", ""
    path, _at, version = m[2].rpartition("@")
    if not path or path.endswith("/"):  # `@묶음/이름`의 @
        path, version = m[2], ""
    return m[1].lower(), unquote(path).strip("/"), unquote(version), unquote(m[3] or "")


def shown_name(part):
    """취약점 표에서 쓰는 이름."""
    return part.name.replace("/", ":") if part.kind == "maven" else part.name


def make_part(ref, name, version, purl, **more):
    kind, named, _version, _rest = split_purl(purl)
    return Part(ref, named or name, version, purl, kind, **more)


# ---- 읽기 ----

def read_cyclone(data):
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    top = meta.get("component") if isinstance(meta.get("component"), dict) else {}
    tools = meta.get("tools")
    tools = dicts(tools) or dicts(tools.get("components")) if isinstance(tools, (list, dict)) and not isinstance(tools, list) else dicts(tools)
    book = Book(f"CycloneDX {word(data.get('specVersion')) or '?'}", word(top.get("name")), word(meta.get("timestamp")), ", ".join(f"{word(t.get('name'))} {word(t.get('version'))}".strip() for t in tools[:4]), root=word(top.get("bom-ref")))
    queue = deque(dicts(data.get("components")) + dicts(top.get("components")))
    while queue and len(book.parts) < MAX_PARTS:
        c = queue.popleft()
        queue.extend(dicts(c.get("components")))
        group, name = word(c.get("group")), word(c.get("name"))
        book.parts.append(make_part(word(c.get("bom-ref")) or word(c.get("purl")), f"{group}/{name}" if group else name, word(c.get("version")), word(c.get("purl")), what=word(c.get("type")),
                                    hashes=[(word(h.get("alg")), word(h.get("content"))) for h in dicts(c.get("hashes"))[:12]],
                                    places=[word(e.get("url")) for e in dicts(c.get("externalReferences"))[:40] if e.get("type") == "distribution"]))
    book.other = bool(dicts(data.get("services")) or any(p.what in OTHER for p in book.parts))
    for d in dicts(data.get("dependencies")):
        if isinstance(d.get("dependsOn"), list):
            book.links[word(d.get("ref"))].update(word(x) for x in d["dependsOn"] if isinstance(x, str))
    for v in dicts(data.get("vulnerabilities"))[:2000]:
        rates = {word(r.get("severity")).lower() for r in dicts(v.get("ratings"))}
        said = v.get("analysis") if isinstance(v.get("analysis"), dict) else {}
        book.warned.append((word(v.get("id")), next((r for r in ("critical", "high", "medium", "low") if r in rates), ""), word(said.get("state")), word(said.get("justification")) or word(said.get("detail")), [word(a.get("ref")) for a in dicts(v.get("affects"))[:20]]))
    return book


def read_spdx(data):
    info = data.get("creationInfo") if isinstance(data.get("creationInfo"), dict) else {}
    makers = [word(c) for c in info.get("creators", []) if isinstance(c, str)] if isinstance(info.get("creators"), list) else []
    book = Book(word(data.get("spdxVersion")).replace("-", " "), word(data.get("name")), word(info.get("created")), ", ".join(m.partition(":")[2].strip() for m in makers if m.startswith("Tool:")))
    tops = {word(x) for x in data["documentDescribes"] if isinstance(x, str)} if isinstance(data.get("documentDescribes"), list) else set()
    for r in dicts(data.get("relationships"))[:200_000]:
        a, b, how = word(r.get("spdxElementId")), word(r.get("relatedSpdxElement")), word(r.get("relationshipType")).upper()
        if how in ("DEPENDS_ON", "CONTAINS"):
            book.links[a].add(b)
        elif how in ("DEPENDENCY_OF", "CONTAINED_BY", "RUNTIME_DEPENDENCY_OF", "PREREQUISITE_FOR"):
            book.links[b].add(a)
        elif how == "DESCRIBES":
            tops.add(b)
        elif how == "DESCRIBED_BY":
            tops.add(a)
    book.other = bool(dicts(data.get("files")))
    for p in dicts(data.get("packages"))[:MAX_PARTS]:
        purl = next((word(e.get("referenceLocator")) for e in dicts(p.get("externalRefs")) if e.get("referenceType") == "purl"), "")
        place = word(p.get("downloadLocation"))
        part = make_part(word(p.get("SPDXID")), word(p.get("name")), word(p.get("versionInfo")), purl, what=word(p.get("primaryPackagePurpose")).lower(),
                         hashes=[(word(h.get("algorithm")), word(h.get("checksumValue"))) for h in dicts(p.get("checksums"))[:12]], places=[place] if place not in ("", "NOASSERTION", "NONE") else [])
        if part.ref in tops and len(tops) == 1:
            book.root = part.ref
        else:
            book.parts.append(part)
    if not book.parts and len(tops) == 1:  # 자기 자신만 적은 목록
        book.parts = [make_part(word(p.get("SPDXID")), word(p.get("name")), word(p.get("versionInfo")), "") for p in dicts(data.get("packages"))[:1]]
    return book


def read_spdx3(data):
    graph = dicts(data["@graph"])
    book = Book("SPDX 3")
    for x in graph:
        if x.get("type") == "CreationInfo":
            book.form, book.made = f"SPDX {word(x.get('specVersion')) or '3'}", word(x.get("created"))
        elif x.get("type") == "software_Package" and len(book.parts) < MAX_PARTS:
            purl = word(x.get("software_packageUrl")) or next((word(e.get("identifier")) for e in dicts(x.get("externalIdentifier")) if word(e.get("identifier")).startswith("pkg:")), "")
            place = word(x.get("software_downloadLocation"))
            book.parts.append(make_part(word(x.get("spdxId")), word(x.get("name")), word(x.get("software_packageVersion")), purl, hashes=[(word(h.get("algorithm")).upper(), word(h.get("hashValue"))) for h in dicts(x.get("verifiedUsing"))[:12]], places=[place] if place else []))
        elif x.get("type") == "Relationship" and x.get("relationshipType") in ("dependsOn", "contains") and isinstance(x.get("to"), list):
            book.links[word(x.get("from"))].update(word(t) for t in x["to"] if isinstance(t, str))
        elif word(x.get("type")).startswith(("software_File", "ai_", "dataset_")):
            book.other = True
        elif x.get("type") == "software_Sbom" or x.get("type") == "SpdxDocument":
            book.name = book.name or word(x.get("name"))
    return book


def read_books(text):
    """글에 든 목록을 차례로. 앞이 옛것, 뒤가 새것이다."""
    decoder, out, at, tries = json.JSONDecoder(), [], 0, 0
    start = re.compile(r"\{")
    while (m := start.search(text, at)) and tries < 50 and len(out) < 2:
        tries += 1
        try:
            data, at = decoder.raw_decode(text, m.start())
        except (ValueError, RecursionError):
            at = m.start() + 1
            continue
        if not isinstance(data, dict):
            continue
        if str(data.get("bomFormat")).lower() == "cyclonedx" or "bomFormat" not in data and "specVersion" in data and "components" in data:
            out.append(read_cyclone(data))
        elif str(data.get("spdxVersion")).startswith("SPDX-"):
            out.append(read_spdx(data))
        elif isinstance(data.get("@graph"), list) and "spdx" in str(data.get("@context")):
            out.append(read_spdx3(data))
    return out


def is_sbom(text):
    head = text[:3_000_000]
    return bool(re.search(r'"bomFormat"\s{0,20}:\s{0,20}"CycloneDX"|"spdxVersion"\s{0,20}:\s{0,20}"SPDX-|"@context"\s{0,20}:\s{0,20}"https://spdx\.org/rdf/3', head))


# ---- 살펴보기 ----

class Catch:
    """code_deps의 판정을 받아 이 화면의 모양으로 바꾼다."""

    def __init__(self, look):
        self.look, self.part = look, None

    def add(self, severity, title, _line, why, fix, _good="", _deep=""):
        kind, _, _rest = title.partition(":")
        if kind.startswith("알려진 취약점"):
            self.look.tell(severity, "알려진 취약점이 있는 버전", self.look.said(self.part) + "  " + clean(re.sub(r" ?적어 둔 범위.*", "", why).replace("`", ""), 200), "우리 표에 있는 유명한 취약점의 범위에 듭니다. 표는 짧으니, 여기에 없다고 괜찮은 것은 아닙니다.", "고친 버전으로 올립니다. 전체는 `npm audit`, `pip-audit`, `osv-scanner`처럼 자료를 계속 받아 오는 도구로 확인합니다.")
        elif kind.startswith("악성"):
            self.look.tell(HIGH, "악성 코드가 들어 있던 버전", self.look.said(self.part) + self.look.way(self.part), why, "그 버전을 설치한 컴퓨터와 서버를 찾아, 그곳에 있던 비밀번호와 토큰을 모두 새로 발급받습니다. 부품을 빼는 것만으로는 이미 나간 것을 되돌릴 수 없습니다.")
        elif kind.startswith("이름이 비슷한"):
            self.look.tell(MIDDLE, "이름이 비슷한 다른 부품일 수 있음", self.look.said(self.part) + self.look.way(self.part), "많이 쓰는 부품과 한 글자쯤 다릅니다. 잘못 적기를 기다리는 악성 부품일 수 있습니다." , "그 부품을 누가 왜 넣었는지 확인하고, 공식 문서의 이름과 견줍니다.")


class Look:
    def __init__(self, book, now):
        self.book, self.now, self.found, self.notes, self.came = book, now, {}, [], None

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.setdefault((severity, title), Finding(severity, title, [], why, fix, good))
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    def said(self, part):
        return clean(bare(f"{part.name} {part.version}".strip() or part.ref or "이름 없음"), 140)

    def few(self, parts):
        return ", ".join(self.said(p) for p in parts[:6]) + (f" 밖에 {len(parts) - 6:,}개" if len(parts) > 6 else "")

    def way(self, part):
        """맨 위에서 이 부품까지 이어지는 길."""
        links = self.book.links
        if not self.book.root or not links:
            return ""
        if self.came is None:
            self.came, queue = {self.book.root: ""}, deque([self.book.root])
            while queue:
                here = queue.popleft()
                for there in sorted(links.get(here, ())):
                    if there not in self.came:
                        self.came[there] = here
                        queue.append(there)
        names, at = {p.ref: p.name for p in self.book.parts}, part.ref
        path = []
        while at in self.came and at != self.book.root and len(path) < 12:
            path.append(clean(names.get(at, at), 60))
            at = self.came[at]
        return "  들어온 길: " + " → ".join([clean(self.book.name or "우리 앱", 60), *reversed(path)]) if path else ""

    def look(self):
        parts = [p for p in self.book.parts if p.what not in OTHER]
        total = len(parts)
        self.whole(parts)
        catch = Catch(self)
        for part in parts:
            catch.part = part
            kind = KINDS.get(part.kind)
            if kind:
                deps, name = Deps(catch, kind), shown_name(part)
                deps.name(name, 1)
                if part.version:
                    deps.version(name, part.version, 1, number(part.version.lstrip("v")), None)
            self.one(part)
        bare = [p for p in parts if not p.version]
        if bare:
            self.tell(MIDDLE, "버전이 없는 부품", f"{len(bare):,}개: {self.few(bare)}", "몇 판인지 모르면 새 취약점이 나왔을 때 우리가 해당하는지 답할 수 없습니다. 목록을 만드는 까닭이 바로 그것입니다.", "소스 폴더가 아니라 설치가 끝난 환경이나 잠금 파일에서 목록을 만듭니다.")
        lost = [p for p in parts if not p.purl]
        if lost:
            self.tell(LOW, "어디의 부품인지 모르는 것", f"{len(lost):,}개: {self.few(lost)}", "`purl`이 없으면 이름만 남습니다. 같은 이름이 npm에도 파이썬에도 있어, 취약점 자료와 저절로 견줄 수 없습니다.", "부품마다 `pkg:npm/이름@버전` 같은 purl을 적는 도구를 씁니다.")
        naked = [p for p in parts if not p.hashes]
        if naked:
            self.tell(LOW, "지문이 없는 부품", f"{total:,}개 가운데 {len(naked):,}개", "버전 번호가 같아도 내용이 바뀌었는지는 지문이 있어야 압니다.", "잠금 파일의 지문까지 적는 도구를 씁니다. 파이썬은 설치한 뒤에는 원래 파일의 지문이 남지 않아, 잠금 파일에서 만들어야 합니다.")
        self.warnings()
        return [f for _k, f in sorted(self.found.items(), key=lambda kv: SEVERITY_ORDER.index(kv[0][0]))]

    def whole(self, parts):
        book = self.book
        if not parts and (book.warned or book.other):
            self.notes.append("부품이 아니라 취약점의 판단(VEX)이나 서비스, 파일만 적은 문서입니다.")
        elif not parts:
            self.tell(HIGH, "부품이 하나도 없는 목록", f"{book.form}, 부품 0개", "빈 목록도 형식은 맞아서 검사를 통과합니다. 만드는 도구가 엉뚱한 폴더를 보았거나, 설치하기 전에 돌았을 수 있습니다.", "설치가 끝난 뒤에 만들고, 부품이 0개면 배포를 멈추게 합니다.")
        elif not any(book.links.values()):
            self.tell(LOW, "무엇이 무엇을 쓰는지 없음", f"부품 {len(parts):,}개, 관계 0개", "직접 넣은 것만 적은 목록인지, 그것이 다시 쓰는 것까지 적은 목록인지 알 수 없습니다. 사고는 대개 직접 넣지 않은 부품에서 납니다.", "관계까지 적는 도구를 쓰고, 부품 수를 잠금 파일의 수와 견줍니다.")
        try:
            made = datetime.fromisoformat(re.sub(r"(\.\d{1,6})\d*", r"\1", book.made).replace("Z", "+00:00"))
            made = made if made.tzinfo else made.replace(tzinfo=timezone.utc)
            days = (self.now - made).days
        except ValueError:
            days = None
        if not book.made:
            self.tell(LOW, "언제 만들었는지 없음", book.form, "지금 돌고 있는 것의 목록인지 알 수 없습니다.", "만든 때를 적는 도구를 씁니다.")
        elif days is not None and days > OLD_DAYS:
            self.tell(LOW, "오래된 목록", f"만든 때 {clean(book.made, 40)}, {days:,}일 전", "그 뒤로 배포했다면 이 목록에 없는 부품이 돌고 있습니다.", "배포할 때마다 새로 만들고, 배포한 것과 함께 둡니다.")

    def one(self, part):
        kind, name, version, rest = split_purl(part.purl)
        if part.purl and not kind:
            self.tell(LOW, "읽을 수 없는 purl", cover(part.purl), "모양이 틀려 취약점 자료와 견줄 수 없습니다.", "`pkg:종류/이름@버전`으로 적습니다.")
        elif version and part.version and version.lstrip("v") != part.version.lstrip("v") and kind not in ("deb", "rpm", "apk"):
            self.tell(MIDDLE, "적은 버전과 purl의 버전이 다름", f"{cover(part.name, 80)}: 버전 칸은 {cover(part.version, 40)}, purl은 {cover(version, 40)}", "검사 도구는 대개 purl만 봅니다. 손으로 고친 목록이면 위험한 버전이 안전한 버전으로 보일 수 있습니다.", "목록을 손으로 고치지 말고 다시 만듭니다.")
        for place in [*part.places, *re.findall(r"(?:download_url|repository_url|vcs_url)=([^&]{1,800})", rest)]:
            try:
                host, scheme = (urlsplit(place).hostname or "").lower(), urlsplit(place).scheme.lower()
            except ValueError:
                continue
            if scheme in ("http", "git", "git+http", "ftp") and part.kind != "maven":
                self.tell(MIDDLE, "암호화하지 않은 곳에서 받은 부품", f"{self.said(part)}  {cover(place)}", "받는 도중에 다른 파일로 바뀌어도 알 수 없습니다.", "`https://` 주소에서 받고 지문을 확인합니다.")
            elif part.kind in FROM and scheme in ("https", "git+https", "git+ssh", "ssh") and host and host not in FROM[part.kind] and place in part.places and re.search(r"\.(?:tgz|whl|gem|zip|tar\.gz)(?:$|[?#])|^git\+", place):
                self.tell(LOW, "공식 저장소가 아닌 곳에서 받은 부품", f"{self.said(part)}  {cover(place)}", "회사 안의 저장소면 정상입니다. 모르는 곳이면 이름만 같고 내용은 다른 부품일 수 있습니다.", "그 주소가 우리가 쓰는 저장소인지 확인합니다.")
        for alg, value in part.hashes:
            if not value.strip("0"):
                self.tell(MIDDLE, "비어 있는 지문", f"{self.said(part)}  {clean(alg, 20)}", "칸만 있고 값이 없거나 0뿐입니다. 확인한 것처럼 보이지만 아무것도 확인하지 못합니다.", "목록을 다시 만듭니다.")
        if part.hashes and all(alg.upper() in WEAK for alg, _v in part.hashes):
            self.tell(LOW, "약한 지문만 있는 부품", f"{self.said(part)}  {', '.join(clean(a, 20) for a, _v in part.hashes[:4])}", "MD5와 SHA-1은 지문이 같은 다른 파일을 만들 수 있습니다.", "SHA-256 이상을 함께 적습니다.")

    def warnings(self):
        names = {p.ref: self.said(p) for p in self.book.parts}
        for ident, rate, state, why, refs in self.book.warned:
            where = f"{clean(ident, 40) or '번호 없음'}  {', '.join(names.get(r, clean(r, 80)) for r in refs[:3])}"
            if state == "exploitable":
                self.tell(HIGH, "우리에게도 위험하다고 적은 취약점", where, "목록을 만든 쪽이 스스로 위험하다고 적었습니다.", "고친 버전으로 올리거나, 적어 둔 대응이 되어 있는지 확인합니다.")
            elif state in ("not_affected", "false_positive") and not why:
                self.tell(MIDDLE, "까닭 없이 괜찮다고 적은 취약점", f"{where}  {STATES[state]}", "검사 결과를 조용하게 만들려고 적은 것인지, 살펴보고 적은 것인지 알 수 없습니다.", "부르지 않는 함수라서, 닿을 수 없어서처럼 까닭(`justification`)을 함께 적습니다.")
            elif state in ("", "in_triage") and rate in ("critical", "high"):
                self.tell(MIDDLE, "아직 판단하지 않은 큰 취약점", f"{where}  {rate}", "심각하다고 알려졌는데 우리에게 해당하는지 적혀 있지 않습니다.", "해당하는지 살펴보고 `analysis`에 적습니다.")


def compare(old, new):
    """[(더함|뺌|바뀜, 이름, 앞, 뒤)]"""
    def table(book):
        out = defaultdict(set)
        for p in book.parts:
            out[p.kind, p.name].add(p.version or "모름")
        return out
    a, b = table(old), table(new)
    rows = [("더함", n, "", b[k]) for k in b if k not in a for n in [k[1]]] + [("뺌", k[1], a[k], "") for k in a if k not in b] + [("바뀜", k[1], a[k], b[k]) for k in b if k in a and a[k] != b[k]]
    return [(what, clean(bare(name), 100), cover(", ".join(sorted(x)), 80), cover(", ".join(sorted(y)), 80)) for what, name, x, y in sorted(rows, key=lambda r: (r[0], r[1]))]


def look_sbom(text, now=None):
    if len(text) > MAX_TEXT:
        raise ValueError("목록이 너무 큽니다. 8MB까지 봅니다.")
    books = read_books(text.replace("\ufeff", ""))
    if not books:
        raise ValueError("부품 목록을 찾지 못했습니다. CycloneDX나 SPDX 형식의 JSON을 넣어 주세요. XML과 표 형식은 읽지 못합니다.")
    now, book = now or datetime.now(timezone.utc), books[-1]
    look = Look(book, now)
    findings, changes = look.look(), compare(*books) if len(books) == 2 else []
    if len(books) == 2:
        names = {(p.kind, p.name) for p in books[0].parts}
        before = {(p.kind, p.name): p for p in books[0].parts}
        fresh = [p for p in book.parts if (p.kind, p.name) not in names]
        same = [p for p in book.parts if (q := before.get((p.kind, p.name))) and q.version == p.version and p.version and dict(q.hashes).keys() & dict(p.hashes).keys() and any(dict(q.hashes).get(a, v) != v for a, v in p.hashes)]
        if same:
            findings.insert(0, Finding(HIGH, "버전은 같은데 지문이 달라진 부품", [look.said(p) for p in same[:12]], "공개된 부품은 한 번 올리면 같은 번호로 내용을 바꿀 수 없습니다. 받는 곳이 바뀌었거나, 파일이 도중에 바뀌었습니다. 운영체제에 따라 다른 파일을 받는 부품이면 이렇게 보일 수도 있습니다.", "두 파일을 모두 남겨 내용을 견주고, 확인할 때까지 배포를 멈춥니다."))
        if fresh:
            look.notes.append(f"새로 들어온 부품 {len(fresh):,}개: {look.few(fresh)}. 올린 버전의 바뀐 점에 없던 부품이면 왜 들어왔는지 확인합니다.")
    facts = [("형식", book.form), ("무엇의 목록", cover(book.name, 80) or "적지 않음"), ("만든 때", clean(book.made, 40) or "적지 않음"), ("만든 도구", cover(book.maker, 100) or "적지 않음"), ("부품", f"{len(book.parts):,}개")]
    if len(book.parts) >= MAX_PARTS:
        look.notes.append(f"부품이 많아 앞의 {MAX_PARTS:,}개만 보았습니다.")
    look.notes.append(f"취약점은 유명한 것 {sum(len(v) for k in ('pip', 'npm', 'go', 'composer', 'maven', 'gem') for v in KNOWN[k].values())}가지만 압니다. 나머지는 이 화면으로는 알 수 없습니다.")
    return Looked(books, facts, findings, changes[:300], Counter(p.kind or "모름" for p in book.parts).most_common(12), look.notes)


# ---- 예제 ----

def component(name, version, kind="npm", hashed=True, **more):
    ref = f"{name}@{version}"
    return {"type": "library", "bom-ref": ref, "name": name, "version": version, "purl": f"pkg:{kind}/{name}@{version}", **({"hashes": [{"alg": "SHA-512", "content": format(sum(map(ord, ref)) * 7919 ** 9, "0128x")[:128]}]} if hashed else {}), **more}


def cyclone(name, version, made, parts, links):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"timestamp": made, "tools": [{"vendor": "npm", "name": "cli", "version": "10.9.9"}], "component": {"type": "application", "bom-ref": "app", "name": name, "version": version}},
            "components": parts, "dependencies": [{"ref": a, "dependsOn": b} for a, b in links.items()]}


def sample():
    made = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    old = cyclone("shop", "1.8.0", made, [component("express", "4.21.0"), component("debug", "4.4.1"), component("ms", "2.1.3")], {"app": ["express@4.21.0"], "express@4.21.0": ["debug@4.4.1"], "debug@4.4.1": ["ms@2.1.3"]})
    parts = [component("express", "4.21.0"), component("debug", "4.4.2"), component("ms", "2.1.3"), component("lodahs", "1.0.0", hashed=False), component("jsonwebtoken", "8.5.1")]
    new = cyclone("shop", "1.9.0", made, parts, {"app": ["express@4.21.0", "lodahs@1.0.0", "jsonwebtoken@8.5.1"], "express@4.21.0": ["debug@4.4.2"], "debug@4.4.2": ["ms@2.1.3"]})
    return "\n".join(json.dumps(b, ensure_ascii=False, indent=1) for b in (old, new)) + "\n"


def register(app):
    @app.route("/tools/sbom", methods=["GET", "POST"])
    def sbom_tool():
        looked = error = None
        text = sample() if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_sbom(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("sbom_tool.html", looked=looked, error=error, text=text, command=MAKE)
