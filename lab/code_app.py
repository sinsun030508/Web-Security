"""모바일 앱 설정 검사: 안드로이드의 AndroidManifest.xml과 network_security_config.xml, FileProvider의 경로, iOS의 Info.plist.

expat으로 읽어 태그의 줄 번호를 얻는다. 개체(ENTITY)를 만드는 파일은 읽지 않으므로 외부 파일을 부르거나 불어나지 않는다.
"""

import re
from dataclasses import dataclass, field
from xml.parsers import expat

from lab.code_base import Problems, is_secret

LOCAL = re.compile(r"localhost|127\.0\.0\.1|10\.0\.[23]\.2|::1|.*\.(?:local|test|localhost)|192\.168\.[\d.]+|10\.[\d.]+", re.I)
START = re.compile(r"\s*(?:<\?xml[^>]*\?>\s*)?(?:<!--(?:(?!-->)[\s\S])*-->\s*)*(?:<!DOCTYPE\s+plist[^>]*>\s*)?<(manifest|network-security-config|paths|plist)\b")
SYSTEM = re.compile(r"(?:android|com\.android|com\.google\.android|com\.google\.firebase|androidx)\.")
LOGIN = re.compile(r"oauth|callback|redirect|login|signin|auth|sso", re.I)
GOOD = {
    "appdebug": "<application ...>  <!-- android:debuggable을 지운다. 빌드 종류에 맞춰 도구가 정한다 -->",
    "cleartext": '<application android:usesCleartextTraffic="false" ...>',
    "config": '<base-config cleartextTrafficPermitted="false" />',
    "ats": "<!-- NSAppTransportSecurity를 지우면 HTTPS만 쓴다. 꼭 필요한 곳만 NSExceptionDomains에 적는다 -->",
    "usercert": '<debug-overrides>\n  <trust-anchors>\n    <certificates src="user" />  <!-- 개발용 빌드에서만 믿는다 -->\n  </trust-anchors>\n</debug-overrides>',
    "exported": 'android:exported="false"\n<!-- 다른 앱이 꼭 불러야 하면 -->\nandroid:exported="true" android:permission="com.example.shop.permission.SYNC"  <!-- protectionLevel="signature" -->',
    "backup": 'android:allowBackup="false"\n<!-- 백업이 필요하면 토큰을 담은 파일을 뺀다 -->\nandroid:dataExtractionRules="@xml/data_extraction_rules"',
    "deeplink": '<intent-filter android:autoVerify="true">\n  <data android:scheme="https" android:host="shop.example" android:path="/login/callback" />\n</intent-filter>',
    "apppath": '<files-path name="shared" path="shared/" />  <!-- 나눠 줄 폴더만 -->',
}


@dataclass
class Tag:
    name: str
    line: int
    given: dict
    parent: object = None
    inside: list = field(default_factory=list)
    text: str = ""

    def get(self, name, default=""):
        return self.given.get("android:" + name, default)

    def all(self, name):
        return [t for t in self.walk() if t.name == name]

    def walk(self):
        rows = [self]
        while rows:
            tag = rows.pop()
            yield tag
            rows += reversed(tag.inside)


def looks_like_app(text: str) -> bool:
    found = START.match(text[:20_000])
    return bool(found) and (found[1] != "paths" or "-path" in text)


def read(text: str) -> Tag:
    if "<!ENTITY" in text:
        raise ValueError("ENTITY")
    root = now = Tag("", 0, {})
    parser = expat.ParserCreate()
    depth = 0

    def start(name, given):
        nonlocal now, depth
        depth += 1
        if depth > 200:
            raise ValueError("too deep")
        tag = Tag(name, parser.CurrentLineNumber, given, now)
        now.inside.append(tag)
        now = tag

    def end(_name):
        nonlocal now, depth
        depth -= 1
        now = now.parent

    def words(data):
        if len(now.text) < 2000:
            now.text += data

    parser.StartElementHandler, parser.EndElementHandler, parser.CharacterDataHandler = start, end, words
    try:
        parser.Parse(re.sub(r"^(\s*<\?xml[^>]*?)\s+encoding\s*=\s*(?:\"[^\"]*\"|'[^']*')", r"\1", text.lstrip()).encode(), True)
    except expat.ExpatError as exc:
        raise ValueError(str(exc)) from exc
    return root


class App:
    def __init__(self, text):
        self.out, self.skip = Problems(text, "app"), len(text[:len(text) - len(text.lstrip())].split("\n")) - 1
        root = read(text)
        for tag in root.inside:
            {"manifest": self.manifest, "network-security-config": self.network, "paths": self.paths, "plist": self.plist}.get(tag.name, lambda _t: None)(tag)

    def add(self, key, tag, severity, word="", unsure=False, good=""):
        """word가 적힌 줄. 속성은 태그를 여는 줄보다 아래에 있을 수 있다."""
        line = tag.line + self.skip
        for number in range(line, min(line + 40, len(self.out.rows) + 1)):
            row = self.out.rows[number - 1]
            if word and word in row:
                line = number
                break
            if ">" in row and "->" not in row:
                break
        self.out.add(key, line, severity, unsure, GOOD[good or key])

    def manifest(self, tag):
        for app in tag.all("application"):
            if app.get("debuggable") == "true":
                self.add("appdebug", app, "높음", "android:debuggable")
            if app.get("usesCleartextTraffic") == "true" and not app.get("networkSecurityConfig"):  # 7.0부터는 설정 파일이 우선한다
                self.add("cleartext", app, "중간", "android:usesCleartextTraffic")
            if app.get("allowBackup") == "true" and not app.get("dataExtractionRules") and not app.get("fullBackupContent"):
                self.add("backup", app, "낮음", "android:allowBackup")
            for part in app.inside:
                if part.name in ("activity", "activity-alias", "service", "receiver", "provider"):
                    self.part(part, app)

    def part(self, part, app):
        filters = part.all("intent-filter")
        actions = [a.get("name") for f in filters for a in f.all("action")]
        kinds = {c.get("name").rsplit(".", 1)[-1] for f in filters for c in f.all("category")}
        for each in filters:
            schemes = {d.get("scheme") for d in each.all("data") if d.get("scheme")}
            where = " ".join(d.get("scheme") + " " + d.get("host") + " " + d.get("path") + d.get("pathPrefix") for d in each.all("data"))
            if "BROWSABLE" in {c.get("name").rsplit(".", 1)[-1] for c in each.all("category")} and schemes and not schemes & {"http", "https"} and LOGIN.search(where + " " + part.get("name")):
                self.add("deeplink", next(d for d in each.all("data") if d.get("scheme")), "낮음", "android:scheme", True)
        guard = part.get("permission") or app.get("permission") or part.name == "provider" and part.get("readPermission") and part.get("writePermission")
        if part.get("exported") != "true" or guard or part.get("name").startswith(("androidx.", "com.google.", "com.facebook.", "com.squareup.", "org.unifiedpush.")):
            return
        if part.name == "provider":
            self.add("exported", part, "중간", "android:exported")
        elif part.name in ("service", "receiver"):
            if not actions or not all(SYSTEM.match(a) for a in actions):
                self.add("exported", part, "낮음", "android:exported", True)
        elif not filters and not kinds:
            self.add("exported", part, "낮음", "android:exported", True)

    def network(self, tag):
        for each in tag.walk():
            if each.name in ("base-config", "domain-config") and each.given.get("cleartextTrafficPermitted") == "true":
                hosts = [d.text.strip() for d in each.inside if d.name == "domain"]
                if each.name == "base-config":
                    self.add("cleartext", each, "중간", "cleartextTrafficPermitted", good="config")
                elif not hosts or not all(LOCAL.fullmatch(h) for h in hosts):
                    self.add("cleartext", each, "낮음", "cleartextTrafficPermitted", good="config")
            if each.name == "certificates" and each.given.get("src") == "user":
                above, up = set(), each.parent
                while up:
                    above.add(up.name)
                    up = up.parent
                if "debug-overrides" not in above:
                    self.add("usercert", each, "중간", 'src="user"')

    def paths(self, tag):
        for each in tag.inside:
            if each.name == "root-path":
                self.add("apppath", each, "중간", "path=")

    def plist(self, tag):
        for table in tag.all("dict"):
            pairs = [(k, v) for k, v in zip(table.inside, table.inside[1:]) if k.name == "key"]
            for key, value in pairs:
                name = key.text.strip()
                if name == "NSAllowsArbitraryLoads" and value.name == "true":
                    # iOS 10부터는 아래 값이 함께 있으면 앱 전체의 허락을 무시한다
                    others = {k.text.strip() for k, _v in pairs}
                    if not others & {"NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking"}:
                        self.add("cleartext", key, "중간", good="ats")
                elif name in ("NSExceptionAllowsInsecureHTTPLoads", "NSTemporaryExceptionAllowsInsecureHTTPLoads") and value.name == "true":
                    above = table.parent.inside if table.parent else []
                    host = above[above.index(table) - 1].text.strip() if table in above[1:] else ""
                    if not LOCAL.fullmatch(host):
                        self.add("cleartext", key, "낮음", good="ats")
                elif value.name == "string" and "$(" not in value.text and is_secret(name, value.text.strip()):
                    self.out.add("secret", value.line + self.skip, "높음", good="let token = try await api.issueToken()  // 앱에 넣지 말고 로그인한 뒤 서버에서 받는다")


def check(text: str, name: str = "") -> Problems:
    out = App(text).out
    if re.search(r"(?:^|[/\\])src[/\\](?:debug|test|androidTest)[/\\]", name):  # 배포하는 앱에 들어가지 않는 설정
        out.found = {k: v for k, v in out.found.items() if v.key == "secret"}
    return out
