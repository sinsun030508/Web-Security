"""앱 연결 파일 살펴보기: assetlinks.json(안드로이드)과 apple-app-site-association(아이폰)이 어느 앱에 링크와 비밀번호를 맡기는지 읽는다.

적힌 주소나 스토어에 접속하지 않는다. 넣은 글은 저장하지 않는다.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import parse_qsl, urlsplit

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_ROWS, MAX_LISTED, MAX_RULES = 2_000_000, 200, 12, 2000
LINKS, LOGIN, ORIGIN = "delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds", "delegate_permission/common.use_as_origin"
ALLOWS = {LINKS: "링크를 앱으로 엶", LOGIN: "저장한 비밀번호와 패스키를 함께 씀", ORIGIN: "앱 안에서 이 사이트로 행세함"}
# 비밀 열쇠까지 공개되어 있어 누구나 서명할 수 있는 인증서의 SHA-256. 안드로이드 소스와 리액트 네이티브의 기본 틀에 든 파일로 확인했다.
PUBLIC_KEYS = {
    "FAC61745DC0903786FB9EDE62A962B399F7348F0BB6F899B8332667591033B9C": "리액트 네이티브 기본 틀의 debug.keystore",
    "A40DA80A59D170CAA950CF15C18C454D47A39B26989D8B640ECD745BA71BF5DC": "안드로이드 소스의 testkey",
    "C8A2E9BCCF597C2FB6DC66BEE293FC13F2FC47EC77BC6B2B0D52C11F51192AB8": "안드로이드 소스의 platform",
    "28BBFE4A7B97E74681DC55C2FBB6CCB8D6C74963733F6AF6AE74D8C3A6E879FD": "안드로이드 소스의 shared",
    "465983F7791F2ABEB43EA2CBDC7F21A8260B72BC08A55C839FC1A43BC741A81E": "안드로이드 소스의 media",
}
TEST_APP = re.compile(r"(?i)(?:^|[._-])(?:debug|dev|develop(?:er|ment)?|staging|stage|stg|qa|test|testing|testharness|alpha|sandbox|dogfood|nightly|canary|internal)(?=[._-]|$)")
PLACEHOLDER = re.compile(r"(?i)^(?:com\.example(?:\.|$)|com\.(?:yourcompany|mycompany|yourapp)\b|(?:ABCDE12345|TEAM_?ID|XXXXXXXXXX|9JA89QQLNQ|D3KQX62K1A)\.)|^<|your[._-]?(?:app|team|package)")
TEAM_APP = re.compile(r"^[A-Z0-9]{10}\.[A-Za-z0-9.*-]{1,200}$")
INSIDE = re.compile(r"(?i)/(?:[\w-]{0,30}[-_])?(?:admin|backoffice|back-office|staff|internal|debug|staging|impersonate|superuser)(?=[/_*?.-]|$)")
APPLE = ("applinks", "webcredentials", "appclips", "activitycontinuation")
APPLE_ALLOWS = {"applinks": "링크를 앱으로 엶", "webcredentials": "저장한 비밀번호와 패스키를 함께 씀", "appclips": "설치 없이 작은 앱을 엶", "activitycontinuation": "다른 기기에서 이어 봄(Handoff)"}


@dataclass
class Rule:
    """주소의 규칙 한 줄. 위에서부터 보고, 처음 맞는 줄이 정한다."""

    path: str | None = None
    query: object = None
    part: str | None = None
    exclude: bool = False
    fold: bool = False

    @property
    def shown(self):
        query = "" if self.query is None else "?" + (self.query if isinstance(self.query, str) else "&".join(f"{k}={v}" for k, v in self.query.items()))
        return clean(("빼기 " if self.exclude else "") + (self.path if self.path is not None else "(모든 경로)" if query or self.part is not None else "*") + query + ("" if self.part is None else "#" + self.part), 160)

    @property
    def everything(self):
        return self.path in (None, "*", "/*", "/**") and self.query is None and self.part is None

    @property
    def unsure(self):
        """$(이름) 같은 바꿔 넣기는 여기서 풀지 않는다."""
        return "$(" in f"{self.path}{self.query}{self.part}"


@dataclass
class App:
    name: str
    system: str
    allows: list = field(default_factory=list)
    prints: list = field(default_factory=list)
    rules: list = field(default_factory=list)
    kinds: list = field(default_factory=list)  # 살펴볼 때만 쓰는 권한의 이름

    @property
    def login(self):
        return LOGIN in self.kinds or "webcredentials" in self.kinds

    @property
    def links(self):
        return LINKS in self.kinds or "applinks" in self.kinds


@dataclass
class Looked:
    kind: str = ""
    apps: list = field(default_factory=list)
    sites: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    tried: str = ""
    answers: list = field(default_factory=list)  # (앱, 답, 정한 규칙)

    def add(self, severity, title, proof, why, fix):
        proof = list(dict.fromkeys(clean(str(p), 300) for p in proof))
        self.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}가지"] if len(proof) > MAX_LISTED else []), why, fix))


def words(value):
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else [value] if isinstance(value, str) else []


def objects(value):
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def bare(mark):
    return re.sub(r"[\s:]", "", mark).upper()


def fits(pattern, value, fold=False):
    """`*`는 몇 글자든, `?`는 한 글자. 되돌아가며 찾지 않도록 한 칸씩 옮긴다."""
    if fold:
        pattern, value = pattern.lower(), value.lower()
    p = v = 0
    star, kept = -1, 0
    while v < len(value):
        if p < len(pattern) and pattern[p] == "*":
            star, kept = p, v
            p += 1
        elif p < len(pattern) and pattern[p] in ("?", value[v]):
            p, v = p + 1, v + 1
        elif star >= 0:
            kept += 1
            p, v = star + 1, kept
        else:
            return False
    return not pattern[p:].strip("*")


def read_rules(rows, fold=False):
    """애플의 components와 안드로이드의 dynamic_app_link_components는 같은 모양이다."""
    rules = []
    for row in objects(rows)[:MAX_RULES]:
        query = row.get("?")
        query = {str(k): v for k, v in query.items() if isinstance(v, str)} if isinstance(query, dict) else query if isinstance(query, str) else None
        rules.append(Rule(row["/"] if isinstance(row.get("/"), str) else None, query, row["#"] if isinstance(row.get("#"), str) else None, row.get("exclude") is True, fold or row.get("caseSensitive") is False))
    return rules


def old_rules(paths):
    """예전 모양의 paths. 빼는 주소는 앞에 NOT을 붙인다."""
    return [Rule(re.sub(r"^NOT\s{1,5}", "", p), exclude=bool(re.match(r"NOT\s", p))) for p in words(paths)[:MAX_RULES]]


def read_json(text):
    text = text.lstrip("\ufeff \r\n\t")
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def look_applink(text, address=""):
    if not text.strip():
        raise ValueError("`assetlinks.json`이나 `apple-app-site-association`의 내용을 붙여 넣으세요.")
    if len(text) > MAX_TEXT:
        raise ValueError("너무 큽니다. 2MB까지 읽습니다.")
    data = read_json(text)
    if data is None:
        raise ValueError("JSON으로 읽지 못했습니다. 쉼표나 괄호가 하나만 틀려도 휴대전화는 이 파일을 **통째로 무시**하고 링크를 브라우저로 엽니다. HTML이 받아졌다면 그 주소에 파일이 없는 것입니다.")
    out = Looked()
    if isinstance(data, dict) and any(k in data for k in APPLE):
        out.kind = "apple-app-site-association (아이폰)"
        read_apple(data, out)
    elif isinstance(data, list) and any("relation" in row or "include" in row for row in objects(data)):
        out.kind = "assetlinks.json (안드로이드)"
        read_android(data, out)
    else:
        raise ValueError("앱 연결 파일이 아닌 것 같습니다. 안드로이드의 파일은 `[`로 시작하고 `relation`이 있습니다. 아이폰의 파일에는 `applinks`나 `webcredentials`가 있습니다.")
    if not out.apps and not out.sites and not out.notes:
        raise ValueError("파일은 맞지만 연결한 앱이 하나도 적혀 있지 않습니다.")
    judge(out)
    if address.strip():
        try_address(address.strip()[:2000], out)
    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    if len(out.apps) > MAX_ROWS:
        out.notes.append(f"표에는 앱 {MAX_ROWS}개만 보여 줍니다. 모두 {len(out.apps)}개입니다.")
    return out


def read_android(data, out):
    found, twice = {}, []
    for row in objects(data)[:5000]:
        if isinstance(row.get("include"), str):
            out.notes.append(f"다른 파일을 이어 읽습니다: `{clean(row['include'], 200).replace('`', '')}`. 그 파일도 받아서 따로 넣어 보세요. 거기 적힌 앱도 같은 권한을 받습니다.")
            continue
        target = row.get("target") if isinstance(row.get("target"), dict) else {}
        relations = words(row.get("relation"))
        if target.get("namespace") == "web" and isinstance(target.get("site"), str):
            out.sites.append((target["site"], relations))
            continue
        name = target.get("package_name")
        if not isinstance(name, str):
            continue
        app = found.setdefault(name, App(name, "안드로이드"))
        app.kinds += [r for r in relations if r not in app.kinds]
        app.prints += [p for p in words(target.get("sha256_cert_fingerprints")) if p not in app.prints]
        more = row.get("relation_extensions")
        more = more.get(LINKS) if isinstance(more, dict) else None
        rules = read_rules(more.get("dynamic_app_link_components")) if isinstance(more, dict) else []
        if rules and app.rules:
            twice.append(name)
        app.rules = app.rules or rules
    out.apps = list(found.values())
    for app in out.apps:
        app.allows = [ALLOWS.get(k, clean(k, 100)) for k in app.kinds]
    if twice:
        out.add(LOW, "한 앱의 주소 규칙을 두 번 적음", twice, "구글의 설명서는 한 번만 적으라고 합니다. 두 번 적으면 어느 쪽을 따를지 정해져 있지 않습니다.", "한 덩어리로 모읍니다.")


def read_apple(data, out):
    found = {}

    def app_of(name, kind):
        app = found.setdefault(name, App(name, "아이폰"))
        if kind not in app.kinds:
            app.kinds.append(kind)
        return app

    links = data.get("applinks") if isinstance(data.get("applinks"), dict) else {}
    base = links.get("defaults") if isinstance(links.get("defaults"), dict) else {}
    details = links.get("details")
    # 아주 예전에는 details가 {앱: {paths}} 사전이었다
    details = [{"appID": k, **v} for k, v in details.items() if isinstance(v, dict)] if isinstance(details, dict) else objects(details)
    for row in details[:2000]:
        own = row.get("defaults") if isinstance(row.get("defaults"), dict) else {}
        fold = {**base, **own}.get("caseSensitive") is False
        rules = read_rules(row["components"], fold) if isinstance(row.get("components"), list) else old_rules(row.get("paths"))
        for name in words(row.get("appIDs")) + words(row.get("appID")):
            app = app_of(name, "applinks")
            app.rules = app.rules + rules
    for kind in APPLE[1:]:
        part = data.get(kind)
        for name in words(part.get("apps")) if isinstance(part, dict) else []:
            app_of(name, kind)
    out.apps = list(found.values())
    for app in out.apps:
        app.allows = [APPLE_ALLOWS[k] for k in app.kinds]


def judge(out):
    opened, tests, blanks, broken = {True: [], False: []}, [], [], []
    for app in out.apps:
        known = [(p, PUBLIC_KEYS[bare(p)]) for p in app.prints if bare(p) in PUBLIC_KEYS]
        opened[app.login] += [f"{app.name}  {p[:23]}…  ({whose})" for p, whose in known]
        if PLACEHOLDER.search(app.name) or any(bare(p).startswith("DEADBEEF") for p in app.prints):
            blanks.append(app.name)
        elif TEST_APP.search(app.name.partition(".")[2]) and not known:
            tests.append(app.name + ("  (비밀번호도 함께 씀)" if app.login else ""))
        if app.system == "안드로이드":
            bad = [p for p in app.prints if not re.fullmatch(r"[0-9A-F]{64}", bare(p))]
            broken += [f"{app.name}  {p[:60]}" + ("  (SHA-1의 길이)" if len(bare(p)) == 40 else "") for p in bad if app.name not in blanks]
            if not app.prints:
                broken.append(f"{app.name}  (지문 없음)")
        elif app.name not in blanks and not TEAM_APP.match(app.name):
            broken.append(f"{app.name}  (팀 ID 10자.앱 이름이어야 함)")
    for login, rows in opened.items():
        if rows:
            out.add(HIGH if login else MIDDLE, "누구나 서명할 수 있는 열쇠를 믿음", rows,
                    "이 지문은 **비밀 열쇠까지 공개된** 시험용 열쇠의 것입니다. 누구든 같은 이름의 앱을 만들어 이 열쇠로 서명하면, 휴대전화는 그 앱을 이 사이트의 앱으로 믿습니다. " + ("비밀번호 관리자가 그 앱에 이 사이트의 비밀번호를 채워 주겠다고 나섭니다. " if login else "") + "주소에 담긴 로그인 코드나 재설정 링크도 그 앱이 받습니다. 다만 속은 사람이 그 앱을 직접 설치해야 합니다.",
                    "이 지문을 파일에서 뺍니다. 시험용 앱은 내가 만든 열쇠로 서명하고, 시험 서버의 주소에만 연결합니다. 휴대전화는 확인한 결과를 얼마 동안 기억하므로 바로 듣지 않을 수 있습니다.")
    if tests:
        out.add(LOW, "시험용으로 보이는 앱에도 맡김", tests, "큰 회사의 파일에도 흔히 있습니다. 시험용 앱은 열쇠를 여럿이 나누어 쓰고 서명 확인도 느슨해서, 그 열쇠가 새면 진짜 사이트의 링크와 비밀번호까지 넘어갑니다. 이름만 보고 고른 것입니다.", "시험용 앱은 시험 서버의 주소에만 연결합니다. 꼭 필요하면 열쇠를 누가 갖고 있는지 적어 두고, 비밀번호를 함께 쓰는 권한은 뺍니다.")
    if blanks:
        out.add(LOW, "예제의 이름이 그대로 남음", blanks, "설명서에서 베낀 이름이라 내 앱에는 듣지 않습니다.", "내 앱의 이름과 지문(아이폰은 팀 ID)으로 바꿉니다.")
    if broken:
        out.add(LOW, "모양이 맞지 않아 듣지 않을 앱", broken, "안드로이드는 서명 인증서의 **SHA-256 지문(64자)**으로, 아이폰은 `팀 ID.앱 이름`으로 확인합니다. 맞지 않으면 링크가 브라우저로 열립니다. 앱이 `https` 대신 `exampleshop://` 같은 주소로 되돌아가면 다른 앱이 끼어들 수 있습니다.", "Play Console의 앱 서명 화면에 있는 지문을 그대로 옮깁니다. 내 컴퓨터의 열쇠와 스토어가 쓰는 열쇠는 대개 다릅니다.")
    plain = [site for site, _r in out.sites if site.lower().startswith("http://")]
    if plain:
        out.add(MIDDLE, "암호화하지 않은 사이트와 비밀번호를 나눔", plain, "`http` 사이트는 같은 와이파이의 누군가가 바꿔 치울 수 있습니다. 그 화면에도 이 사이트의 비밀번호가 채워집니다.", "`https` 주소로 바꿉니다.")
    judge_rules(out)
    login = [a.name for a in out.apps if a.login]
    teams = sorted({n.partition(".")[0] for n in login if TEAM_APP.match(n)})
    if len(teams) > 1:
        out.notes.append(f"비밀번호를 함께 쓰는 앱을 만든 팀이 {len(teams)}곳입니다({', '.join(f'`{t}`' for t in teams[:8])}). 모두 우리 회사인지, 함께 일하던 곳이라면 아직 필요한지 확인하세요.")
    many = [a for a in out.apps if len({bare(p) for p in a.prints}) > 2]
    if many:
        out.notes.append(f"지문이 셋 이상인 앱이 있습니다({', '.join(f'`{clean(a.name, 80)}`' for a in many[:5])}). 스토어의 열쇠와 올릴 때 쓰는 열쇠, 이렇게 둘이 보통입니다. 나머지가 누구의 열쇠인지 적어 두세요.")


def judge_rules(out):
    late, dead, wide, inside = [], [], [], []
    for app in out.apps:
        inside += [r.shown for r in app.rules if r.path and INSIDE.search(r.path)]
        for at, rule in enumerate(app.rules):
            if rule.everything and at + 1 < len(app.rules):
                rest = [r.shown for r in app.rules[at + 1:] if r.exclude is not rule.exclude]
                (dead if rule.exclude else late).extend(f"{app.name}  {at + 1}번째 '{rule.shown}' 뒤의 '{r}'" for r in rest)
                break
        if app.rules and app.rules[0].everything and not app.rules[0].exclude and len(app.rules) == 1:
            wide.append(app.name)
    if late:
        out.add(MIDDLE, "빼려던 주소가 빠지지 않음", late, "규칙은 **위에서부터 보고 처음 맞는 것**을 따릅니다. 모두 받는 줄이 먼저 있어서 뒤의 빼기는 한 번도 쓰이지 않습니다. 앱에서 열리면 안 되는 주소(비밀번호 재설정, 로그아웃, 관리 화면)가 앱으로 넘어갑니다.", "빼는 줄을 모두 받는 줄보다 **위로** 올립니다.")
    if dead:
        out.add(LOW, "뒤에 적은 주소가 앱으로 열리지 않음", dead, "모두 빼는 줄이 먼저 있어서 뒤의 줄은 쓰이지 않습니다. 안전 문제는 아니지만 앱의 링크가 듣지 않습니다.", "모두 빼는 줄을 맨 아래로 내립니다.")
    if inside:
        out.add(LOW, "안에서 쓰는 화면의 주소가 보임", inside, "이 파일은 누구나 받아 볼 수 있어야 합니다. 여기에 적은 주소는 알린 것과 같습니다. 이름이 알려지는 것 자체는 문제가 아닙니다.", "그 주소마다 서버가 권한을 확인하는지 봅니다.")
    if wide:
        out.notes.append("모든 주소를 앱으로 엽니다(" + ", ".join(f"`{clean(n, 80)}`" for n in wide[:5]) + "). 흔한 설정이지만, 앱은 모르는 주소를 받았을 때 **브라우저로 되돌려야** 하고 주소에 적힌 일을 묻지 않고 하면 안 됩니다.")


def decide(app, path, query, part):
    """이 주소를 앱으로 여는가와, 그것을 정한 규칙."""
    if not app.links:
        return "앱으로 열지 않음", "링크를 맡기지 않은 앱"
    if app.system == "안드로이드" and not app.rules:
        return "이 파일만으로는 알 수 없음", "앱의 매니페스트에 적힌 주소를 따름"
    asked = dict(reversed(parse_qsl(query, keep_blank_values=True)))
    for no, rule in enumerate(app.rules, 1):
        if rule.unsure:
            return "이 파일만으로는 알 수 없음", f"{no}번째 '{rule.shown}'에 바꿔 넣는 이름이 있음"
        if rule.path is not None and not fits(rule.path, path, rule.fold):
            continue
        if rule.part is not None and not fits(rule.part, part, rule.fold):
            continue
        if isinstance(rule.query, str) and not fits(rule.query, query, rule.fold):
            continue
        if isinstance(rule.query, dict) and not all(k in asked and fits(v, asked[k], rule.fold) for k, v in rule.query.items()):
            continue
        return ("앱으로 열지 않음" if rule.exclude else "앱으로 엶"), f"{no}번째 '{rule.shown}'"
    return "앱으로 열지 않음", "맞는 규칙이 없음"


def try_address(address, out):
    try:
        url = urlsplit(address if re.match(r"(?i)https?://", address) else "https://site.example/" + address.lstrip("/"))
    except ValueError:
        out.notes.append("시험할 주소를 읽지 못했습니다.")
        return
    # 재설정 링크를 붙여 넣는 사람이 있다. 주소의 값은 다시 보여 주지 않는다
    out.tried = clean(re.sub(r"[A-Za-z0-9_%.~-]{20,}", "****", url.path or "/"), 200) + ("?" + "&".join(clean(k, 40) + "=…" for k, _v in parse_qsl(url.query, keep_blank_values=True)[:20]) if url.query else "") + ("#…" if url.fragment else "")
    out.answers = [(clean(app.name, 120), *decide(app, url.path or "/", url.query, url.fragment)) for app in out.apps[:60] if app.links]


def is_applink(text):
    """앱 연결 파일인가."""
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        return False
    head = text.lstrip("\ufeff \r\n\t")[:1]
    if head == "[":
        return '"relation"' in text and '"target"' in text and ("delegate_permission/" in text or '"android_app"' in text)
    return head == "{" and bool(re.search(r"\"(?:applinks|webcredentials|appclips|activitycontinuation)\"\s{0,10}:\s{0,10}\{", text)) and bool(re.search(r"\"(?:apps|details)\"", text))


@lru_cache(64)
def made_print(name):
    """연습용 지문. 어느 인증서의 것도 아니다."""
    return hashlib.sha256(name.encode()).hexdigest().upper()


def colons(mark):
    return ":".join(re.findall("..", mark))


def made_statement(package, prints, *relations, rules=None):
    row = {"relation": list(relations), "target": {"namespace": "android_app", "package_name": package, "sha256_cert_fingerprints": [colons(p) for p in prints]}}
    if rules:
        row["relation_extensions"] = {LINKS: {"dynamic_app_link_components": rules}}
    return row


SAMPLES = {
    "android": ("시험용 앱이 섞인 assetlinks.json", json.dumps([
        made_statement("kr.shop.app", [made_print("shop store"), made_print("shop upload")], LINKS, LOGIN),
        made_statement("kr.shop.app.staging", [next(iter(PUBLIC_KEYS))], LINKS, LOGIN),
        made_statement("kr.shop.partner.dev", [made_print("partner")], LINKS)], indent=2)),
    "apple": ("빼기가 듣지 않는 아이폰 파일", json.dumps({"applinks": {"details": [{"appIDs": ["K7Q2M9X4TB.kr.shop.app"], "components": [
        {"/": "/*", "comment": "모든 화면"}, {"/": "/account/reset/*", "exclude": True, "comment": "재설정은 브라우저에서"}, {"/": "/admin/*", "exclude": True}]}]},
        "webcredentials": {"apps": ["K7Q2M9X4TB.kr.shop.app", "P3H8V6R2ND.kr.agency.preview"]}}, indent=2, ensure_ascii=False)),
    "good": ("잘 나눈 것", json.dumps([made_statement("kr.shop.app", [made_print("shop store"), made_print("shop upload")], LINKS, LOGIN, rules=[
        {"/": "/account/reset/*", "exclude": True}, {"/": "/products/*"}, {"/": "/orders/*"}, {"/": "*", "exclude": True}])], indent=2)),
}


def register(app):
    @app.route("/tools/applink", methods=["GET", "POST"])
    def applink_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_applink(sample[1] if sample else sent_text(), "/account/reset/abc" if sample else request.form.get("address", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("applink_tool.html", looked=looked, error=error, samples=SAMPLES, max_rows=MAX_ROWS)
