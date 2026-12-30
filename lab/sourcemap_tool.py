"""소스맵 살펴보기: 줄인 스크립트의 .map 파일에서 되살아나는 원래 소스와, 그 안에 남은 비밀 값과 내부 주소를 찾는다.

스크립트를 실행하거나 적힌 주소에 접속하지 않는다. 넣은 파일은 저장하지 않는다.
"""

import base64
import binascii
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import unquote

from flask import render_template, request

from lab.command_tool import covered
from lab.har_clean import random_like
from lab.key_tool import look_keys
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_SOURCES, MAX_LOOKED, MAX_ROWS, MAX_LISTED = 40_000_000, 60_000, 400, 120, 12
LINKED = re.compile(r"(?:^|[\n;}*/])[ \t]*(?://|/\*)[#@][ \t]*sourceMappingURL=([^\s*'\"]{1,30000000})")
LIBRARY = re.compile(r"(?:^|/)(?:node_modules|bower_components|jspm_packages|vendor|\.pnpm|\.yarn)/|^(?:webpack|rollup|vite|turbopack|rspack)(?:-internal)?:/{0,3}(?:webpack|\(webpack\)|external|\[turbopack\])|(?:^|/)\(?webpack\)?/(?:bootstrap|runtime|universalModuleDefinition|buildin|container|sharing)|^\0|\\0|(?:^|/)(?:commonjsHelpers|preload-helper|_commonjsHelpers)|^(?:external|ignored|multi) ")
PACKAGE = re.compile(r"(?:^|/)node_modules/(?!\.pnpm/|\.yarn/)(@[\w.-]{1,60}/[\w.-]{1,80}|[\w.-]{1,80})/")
PERSON = re.compile(r"(?i)(?:/Users/|/home/|[a-z]:[\\/]{1,2}Users[\\/]{1,2})([^/\\\s:\"']{2,40})[\\/]")
NOBODY = {"runner", "ubuntu", "user", "node", "circleci", "vsts", "root", "app", "build", "builder", "jenkins", "travis", "runneradmin", "vercel", "public", "gitlab-runner", "worker", "deploy", "docker", "administrator", "codebuild-user", "ec2-user", "semaphore"}
INNER = re.compile(r"(?i)\b(?:https?|wss?|postgres(?:ql)?|mysql|mongodb|redis|amqp)://(?:[^\s/@\"'`<>]{0,80}@)?((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}|[\w.-]{1,100}\.(?:internal|local|lan|corp|intra|svc|intranet)|(?:[\w-]{1,40}\.){0,3}(?:[a-z0-9]{1,20}-){0,2}(?:staging|stg|stage|dev|qa|test|internal|admin|intra)(?:-[\w-]{1,30})?(?:\.[\w-]{1,40}){1,4})(?::\d{1,5})?(?=[/\"'`\s?#]|$)")
OPEN_HOSTS = re.compile(r"(?i)(?:^|\.)(?:example(?:\.\w{2,3})?|w3\.org|github\.io|google(?:apis)?\.com|reactjs\.org|web\.dev|developers?\.[\w.-]+|firebase\w*\.\w+|kakao\.com|naver\.com|android\.com|mozilla\.org)$|^(?:dev\.to|web\.dev|svelte\.dev|react\.dev|vite\.dev|angular\.dev|pub\.dev|zod\.dev|vuejs\.dev|go\.dev|bun\.dev)$")
SERVER = re.compile(r"(?m)^[ \t]*(?:import\b[^\n;]{0,200}from[ \t]*|(?:const|let|var)\b[^\n=]{0,200}=[ \t]*require\([ \t]*)[\"'](?:node:)?(fs|fs/promises|child_process|pg|mysql2?(?:/promise)?|mongodb|mongoose|ioredis|redis|nodemailer|jsonwebtoken|bcrypt(?:js)?|@prisma/client|express|knex|sequelize|typeorm|server-only|firebase-admin(?:/\w+)?)[\"']")
CONFIG = re.compile(r"(?:^|/)\.env(?:\.[\w.-]{1,30})?$|(?:^|/)(?:secrets?|credentials?)\.(?:json|ya?ml)$")
REMARK = re.compile(r"(?://|/\*|\*|#|<!--)[ \t]{0,10}([^\n]{0,60}(?:비밀 ?번호|패스워드|임시로|우회|하드 ?코딩|지워야|지울 ?것|나중에 (?:막|확인)|검증 ?안|확인 ?안|취약|\b(?:FIXME|HACK|XXX|TODO)\b[^\n]{0,80}(?:\b(?:auth\w{0,12}|permission|validat\w{1,5}|saniti[sz]\w{1,5}|escap\w{1,5}|secur\w{1,5}|csrf|xss|injection|admin|password)\b|확인|검증|권한|막)|\b(?:not validated|no auth\b|bypass(?:es|ing)? (?:the )?(?:auth|login|check|permission|validation)|backdoor|insecure|hard-?coded? (?:password|secret|token|key|credential)|do not ship|remove (?:this )?before (?:release|prod|deploy|launch|ship)|(?:default|test|admin) password))[^\n]{0,160})", re.I)
HIDDEN_PAGE = re.compile(r"(?i)(?:^|[/\\.-])(?:admin|administrator|backoffice|back-office|staff|superuser|superadmin|unreleased)(?=[/\\.-]|$)")
QUOTED = re.compile(r"[\"'`]([^\s\"'`]{8,500})[\"'`]")
AFTER_WORD = re.compile(r"(?i)((?:비밀 ?번호|패스워드|비번|password|passwd|pwd|pw|token|secret|key)\w{0,10}[ \t]{0,3}(?:은|는|이|가|is|[:=])?[ \t]{0,3})([\"'`]?[^\s\"'`,.()가-힣]{4,200})")


@dataclass
class Source:
    path: str
    text: str | None
    library: bool

    @property
    def lines(self):
        return self.text.count("\n") + 1 if self.text else 0


@dataclass
class Looked:
    facts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    files: list = field(default_factory=list)  # (경로, 줄 수)
    packages: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    linked: str = ""  # 스크립트만 넣었을 때, 적혀 있는 .map의 이름

    def add(self, severity, title, proof, why, fix):
        proof = list(dict.fromkeys(proof))
        self.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}가지"] if len(proof) > MAX_LISTED else []), why, fix))


def tidy(path):
    """번들러가 붙인 앞머리를 뗀 경로."""
    path = re.sub(r"^(?:webpack|rollup|vite|turbopack|rspack|ng|parcel|webpack-internal)://(?:/|[^/]{0,80}/)?", "", str(path)[:2000])
    path = re.sub(r"^(?:\[project\]|\(?app-pages-browser\)?|\(?rsc\)?|\(?ssr\)?)/", "", path)
    return re.sub(r"^(?:\./)+", "", re.sub(r"\?[\w=&.!-]{0,200}$", "", path))


def as_map(text):
    """소스맵의 사전. 첫 줄에 `)]}'`를 붙인 것도 받는다."""
    text = text.lstrip("\ufeff \r\n\t")
    if text.startswith(")]}"):
        text = text.partition("\n")[2]
    if not text.startswith("{"):
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) and (isinstance(data.get("sources"), list) or isinstance(data.get("sections"), list)) else None


def parts_of(data, depth=0):
    """이어 붙인 소스맵(sections)이면 하나씩."""
    if isinstance(data.get("sections"), list) and depth < 3:
        for section in data["sections"][:5000]:
            inner = section.get("map") if isinstance(section, dict) else None
            if isinstance(inner, dict):
                yield from parts_of(inner, depth + 1)
    elif isinstance(data.get("sources"), list):
        yield data


def read_sources(data):
    found, seen = [], set()
    for one in parts_of(data):
        texts = one.get("sourcesContent") if isinstance(one.get("sourcesContent"), list) else []
        ignored = one.get("ignoreList") or one.get("x_google_ignoreList")
        ignored = {n for n in ignored if isinstance(n, int)} if isinstance(ignored, list) else set()
        root = one.get("sourceRoot") if isinstance(one.get("sourceRoot"), str) else ""
        for no, raw in enumerate(one["sources"][:MAX_SOURCES]):
            if not isinstance(raw, str) or len(found) >= MAX_SOURCES:
                continue
            text = texts[no] if no < len(texts) and isinstance(texts[no], str) else None
            path = tidy(raw if re.match(r"[\w-]{2,20}:|/", raw) or not root else root.rstrip("/") + "/" + raw)
            if (path, text) in seen:
                continue
            seen.add((path, text))
            found.append(Source(path, text, bool(LIBRARY.search(raw)) or no in ignored))
    return found


def masked(row):
    """주석에 적힌 비밀번호와 긴 무작위 글자를 가린다."""
    row = AFTER_WORD.sub(lambda m: m[1] + ("****" if re.search(r"\d|[^\w\s]", m[2]) or len(m[2]) > 12 else m[2]), covered(row))
    return clean(re.sub(r"[A-Za-z0-9_+/=-]{20,}", lambda m: "****" if re.search(r"\d", m[0]) else m[0], row), 170)


def look_sourcemap(text):
    if not text.strip():
        raise ValueError("`.map` 파일을 올리거나, 줄인 스크립트(`.js`)를 붙여 넣으세요.")
    if len(text) > MAX_TEXT:
        raise ValueError(f"너무 큽니다. {MAX_TEXT // 1_000_000}MB까지 읽습니다.")
    data, inline = as_map(text), False
    if data is None:
        links = LINKED.findall(text)
        if not links:
            raise ValueError("소스맵이 아닌 것 같습니다. `\"version\": 3`과 `\"sources\"`가 있는 `.map` 파일이나, 끝에 `//# sourceMappingURL=`이 적힌 스크립트를 넣어 주세요. 아무것도 적혀 있지 않은 스크립트라면 그것이 좋은 상태입니다.")
        if not links[-1].startswith("data:"):
            return only_link(links[-1])
        data, inline = as_map(unpacked(links[-1])), True
        if data is None:
            raise ValueError("스크립트 안에 든 소스맵을 읽지 못했습니다. 파일을 통째로 올려 주세요.")
    out, sources = Looked(), read_sources(data)
    if not sources:
        raise ValueError("소스맵이지만 원래 파일이 하나도 적혀 있지 않습니다.")
    own = [s for s in sources if not s.library]
    full = [s for s in own if s.text]
    lines = sum(s.lines for s in full)
    out.facts = [("내 파일", f"{len(own)}개" + (f", {lines:,}줄" if full else "")), ("라이브러리 파일", f"{len(sources) - len(own)}개"), ("원래 소스", "그대로 들어 있음" if full else "들어 있지 않음(이름만)" if own else "내 파일이 없음")]
    if full:
        out.add(MIDDLE, f"줄이기 전의 소스 {len(full)}개가 그대로 보임", [f"{clean(s.path, 140)} ({s.lines:,}줄)" for s in sorted(full, key=lambda s: -s.lines)], "브라우저의 개발자 도구만 열어도 **주석과 변수 이름까지 그대로** 나옵니다. 소스맵이 없어도 스크립트는 읽을 수 있으니 이것만으로 뚫리지는 않습니다. 하지만 빈틈을 찾는 시간이 며칠에서 몇 분으로 줄어듭니다. 공개된 프로젝트의 소스라면 괜찮습니다.",
                "빌드 설정에서 소스맵을 끄거나, 만들어서 오류 수집 도구에만 올리고 **배포하는 폴더에서는 지웁니다.** 이미 올라간 `.map`은 서버와 CDN 캐시에서도 지웁니다.")
    look_values(full, out)
    look_places(own, out)
    if inline:
        out.notes.append("소스맵이 스크립트 **안에** 들어 있습니다(`data:`). `.map` 파일을 막아도 보이고, 모든 방문자가 몇 배 큰 파일을 받습니다.")
    if len(full) > MAX_LOOKED:
        out.notes.append(f"내 파일이 {len(full)}개라 처음 {MAX_LOOKED}개의 내용만 살펴보았습니다.")
    out.files = [(clean(s.path, 200), f"{s.lines:,}줄" if s.text else "이름만") for s in own[:MAX_ROWS]]
    if len(own) > MAX_ROWS:
        out.notes.append(f"표에는 {MAX_ROWS}개만 보여 줍니다. 모두 {len(own)}개입니다.")
    names = [PACKAGE.findall(s.path.replace("\\", "/")) for s in sources]
    out.packages = [name for name, _n in Counter(n[-1] for n in names if n).most_common(60)]
    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return out


def unpacked(link):
    head, _, body = link.partition(",")
    if "base64" not in head:
        return unquote(body)
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


def only_link(link):
    out = Looked(linked=clean(link, 200))
    out.facts = [("적힌 소스맵", clean(link, 200))]
    out.add(LOW, "스크립트에 소스맵의 이름이 적혀 있음", [f"sourceMappingURL={clean(link, 200)}"], "이 이름의 파일이 서버에 **정말 있는지**는 스크립트만으로는 알 수 없습니다. 있으면 원래 소스가 모두 보입니다.", "내 사이트라면 스크립트의 주소 뒤에 `.map`을 붙여 열어 봅니다. 404가 아니면 그 파일을 받아 여기에 넣어 보세요.")
    return out


def look_values(full, out):
    """원래 소스에 적힌 비밀 값, 내부 주소, 주석."""
    keys, named, inner, remarks, server = [], [], {}, [], []
    soft = []
    for s in full[:MAX_LOOKED]:
        path = clean(s.path, 90)
        found = look_keys(s.text) if s.text.strip() else None
        for key in found.keys if found else []:
            if key.severity:
                (keys if key.severity == HIGH else soft).append(f"{path}:{key.lines[0]}  {key.shape.name} {key.shown}")
        if found and found.named:
            rows = s.text.split("\n")
            named += [f"{path}:{no}  {name} = (가림)" for name, no in found.named if any(random_like(v) and not v.startswith(("/", "http", "./")) for v in QUOTED.findall(rows[no - 1][:5000]))]
        for m in list(INNER.finditer(s.text))[:50]:
            if not OPEN_HOSTS.search(m[1]):
                inner.setdefault(m[1].lower(), f"{path}:{s.text.count(chr(10), 0, m.start()) + 1}  {clean(m[1], 100)}")
        for no, row in enumerate(s.text.split("\n")[:20_000], 1):
            if len(row) <= 1000 and (m := REMARK.search(row)):
                remarks.append(f"{path}:{no}  {masked(m[1])}")
        if m := SERVER.search(s.text):
            server.append(f"{path}  ({m[1]})")
        elif CONFIG.search(s.path):
            server.append(path)
    if keys or named:
        out.add(HIGH, "소스에 비밀 값이 적혀 있음", keys + named, "소스맵을 지워도 **줄인 스크립트에 같은 값이 남아 있습니다.** 누군가 이미 가져갔다고 보아야 합니다.", "먼저 그 값을 끊고 새로 만듭니다. 어느 서비스의 것인지, 어떻게 끊는지는 `/tools/keys`에서 봅니다. 새 값은 서버에만 두고 브라우저는 서버를 거쳐 부릅니다.")
    if soft:
        out.add(LOW, "브라우저에 보여도 되지만 확인할 값", soft, "시험용이거나 권한이 좁은 값입니다. 쓸 수 있는 사이트와 하루 한도를 정해 두지 않으면 남이 내 요금으로 씁니다.", "발급한 곳에서 허용할 사이트 주소와 한도를 정합니다.")
    if server:
        out.add(HIGH, "서버에서만 돌아야 할 코드가 브라우저로 나감", server, "데이터베이스나 파일을 다루는 코드가 화면용 꾸러미에 섞였습니다. 표와 칸의 이름, 확인하는 순서가 그대로 보입니다. 서버용 꾸러미에서 나온 소스맵이면 정상이지만, 그 파일은 공개된 폴더에 있으면 안 됩니다.", "그 파일을 화면 코드에서 불러오는 곳을 찾아 끊습니다. Next.js라면 파일 첫 줄에 `import \"server-only\"`를 넣으면 섞일 때 빌드가 멈춥니다.")
    if inner:
        out.add(MIDDLE, "안에서만 쓰는 주소가 보임", inner.values(), "시험 서버와 관리 서버의 이름을 알려 줍니다. 시험 서버는 비밀번호가 쉽고 고치는 것이 늦어 먼저 노리는 곳입니다.", "빌드할 때 환경마다 주소를 하나만 넣게 합니다. 시험 서버는 이름을 숨기지 말고 **로그인과 VPN으로 막습니다.**")
    if remarks:
        out.add(MIDDLE, "빈틈을 알려 주는 주석", remarks, "줄인 스크립트에서는 지워지는 주석이 소스맵에는 모두 남습니다. '나중에 확인'이라고 적은 곳은 공격하는 사람에게 차례표가 됩니다.", "주석을 지우는 것보다 적힌 일을 먼저 고칩니다. 화면의 확인을 뺀 자리에는 서버의 확인이 있는지 봅니다.")


def look_places(own, out):
    """파일의 이름만으로 알 수 있는 것."""
    people = {m[1]: clean(s.path, 140) for s in own if (m := PERSON.search(s.path)) and m[1].lower() not in NOBODY}
    if people:
        out.add(LOW, "만든 사람의 컴퓨터 경로가 남음", [f"{path}" for path in people.values()], "폴더의 이름은 대개 계정의 이름입니다. 그 사람인 척하는 메일이나 로그인 시도에 쓰입니다.", "내 컴퓨터가 아니라 자동 빌드에서 만들어 올립니다.")
    hidden = [clean(s.path, 140) for s in own if HIDDEN_PAGE.search(s.path)]
    if hidden:
        out.add(LOW, "아직 알리지 않은 화면이나 관리 화면의 이름이 보임", hidden, "이름이 알려지는 것 자체는 문제가 아닙니다. 주소를 모를 것이라 믿고 확인을 빼 두었다면 문제입니다.", "그 화면이 부르는 서버의 주소마다 관리자인지 확인하는지 봅니다.")


def is_sourcemap(text):
    """소스맵이거나, 소스맵을 품었거나 가리키는 스크립트인가."""
    if not isinstance(text, str):
        return False
    head = text[:3000].lstrip("\ufeff \r\n\t")
    if re.match(r"(?:\)\]\}'?[^\n]{0,20}\n\s{0,20})?\{", head):
        ends = text[:3000] + text[-3000:]
        return bool(re.search(r"\"version\"\s{0,5}:\s{0,5}3\b", ends)) and ('"mappings"' in text or '"sections"' in text) and ('"sources"' in text or '"sections"' in text)
    return False


SECRET_FILE = """\
// FIXME: 할인율을 서버에서 확인 안 함. 화면에서만 막음
const API = "https://api-staging.shop.example-corp.com/v2";

export async function applyCoupon(code, rate) {
  // 임시로 관리자 확인을 우회. 배포 전에 지울 것
  if (rate > 50) return askManager(code);
  return fetch(`${API}/coupon`, { method: "POST", body: JSON.stringify({ code, rate }) });
}
"""


def made_map(files, **more):
    """번들러가 적는 모양의 소스맵. files는 {경로: 소스 또는 None}."""
    return json.dumps({"version": 3, "file": "app.js", "sources": list(files), "sourcesContent": list(files.values()), "names": ["fetch"], "mappings": "AAAA,SAASA", **more}, ensure_ascii=False)


SAMPLES = {
    "shop": ("쇼핑몰의 app.js.map", made_map({
        "webpack://shop/webpack/bootstrap": "var x = {};", "webpack://shop/./node_modules/react/index.js": "module.exports = 1;", "webpack://shop/./node_modules/axios/lib/axios.js": "export default 1;",
        "webpack://shop/./src/cart/coupon.js": SECRET_FILE, "webpack://shop/./src/admin/RefundPage.jsx": "export const RefundPage = () => null;\n", "webpack://shop/./src/main.js": "import './cart/coupon.js';\n"})),
    "server": ("서버 코드가 섞인 것", made_map({
        "turbopack:///[project]/app/orders/page.tsx": "import { db } from '@/lib/db';\nexport default function Page() { return null; }\n",
        "turbopack:///[project]/lib/db.ts": "import { Pool } from 'pg';\nexport const db = new Pool({ host: 'db.shop.internal' });\nexport const own = (id) => db.query('SELECT * FROM orders WHERE id = $1', [id]);\n",
        "file:///Users/minseo.kim/work/shop/src/util.ts": "export const won = (n: number) => n.toLocaleString();\n"})),
    "names": ("이름만 든 것", made_map({"../src/index.ts": None, "../src/format.ts": None})),
}


def register(app):
    @app.route("/tools/sourcemap", methods=["GET", "POST"])
    def sourcemap_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_sourcemap(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("sourcemap_tool.html", looked=looked, error=error, samples=SAMPLES)
