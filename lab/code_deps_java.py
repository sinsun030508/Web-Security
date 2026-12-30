"""자바 라이브러리 목록(pom.xml, settings.xml, build.gradle, libs.versions.toml)을 글자로만 읽는다. XML 파서를 쓰지 않아 외부 엔티티를 풀지 않는다.

취약한 버전은 2026-12-26에 OSV가 모은 GitHub 권고에서 확인했다.
"""

import re

from lab.code_base import PLACEHOLDER

BOOT, WEB = "org.springframework.boot", "org.springframework.boot:spring-boot-starter-web"
RUN, REVIVE = "deserialize", "바깥에서 받은 값을 객체로 되살리면 서버에서 코드가 실행될 수 있습니다."


def ranges(rows, *rest):
    return [(low, fixed, *rest) for low, fixed in rows]


KNOWN = {
    "org.apache.logging.log4j:log4j-core": ranges((("2.0", "2.3.1"), ("2.4.0", "2.12.2"), ("2.13.0", "2.16.0")), "높음", "입력값을 로그에 남기기만 해도 서버에서 코드가 실행됩니다(Log4Shell). 2.15.0에서 고친 것은 충분하지 않았습니다.", "CVE-2021-45046", "logforge"),
    "log4j:log4j": [("1.2", "1.2.18", "높음", "`SocketServer`로 로그를 받는 서버에서 코드가 실행될 수 있습니다. 1.x는 2015년에 지원이 끝났습니다.", "CVE-2019-17571", RUN)],
    WEB: [*ranges((("0", "2.5.12"), ("2.6.0", "2.6.6")), "높음", "Java 9 이상에서 WAR로 Tomcat에 올렸다면 요청 하나로 서버에서 코드가 실행됩니다(Spring4Shell).", "CVE-2022-22965", "mass"),
          ("4.0.0", "4.0.6", "높음", "보안 설정을 따로 적지 않고 Actuator만 넣으면 로그인 없이 주소를 열 수 있는 경우가 있습니다.", "CVE-2026-40976", "access")],
    "org.springframework:spring-beans": ranges((("0", "5.2.20"), ("5.3.0", "5.3.18")), "높음", "Java 9 이상에서 WAR로 Tomcat에 올렸다면 요청 하나로 서버에서 코드가 실행됩니다(Spring4Shell).", "CVE-2022-22965", "mass"),
    "org.springframework:spring-webmvc": ranges((("0", "5.2.20"), ("5.3.0", "5.3.18")), "높음", "Java 9 이상에서 WAR로 Tomcat에 올렸다면 요청 하나로 서버에서 코드가 실행됩니다(Spring4Shell).", "CVE-2022-22965", "mass"),
    "org.springframework.security:spring-security-web": ranges((("0", "5.4.11"), ("5.5.0", "5.5.7"), ("5.6.0", "5.6.4")), "높음", "`regexMatchers`의 정규식에 마침표가 있으면 줄바꿈을 넣은 주소로 권한 확인을 지나칠 수 있습니다.", "CVE-2022-22978", "pathbypass"),
    "org.springframework.cloud:spring-cloud-gateway": ranges((("0", "3.0.7"), ("3.1.0", "3.1.1")), "높음", "Actuator의 gateway 주소가 열려 있으면 서버에서 코드가 실행됩니다.", "CVE-2022-22947", "ssti"),
    "org.springframework.cloud:spring-cloud-function-context": ranges((("0", "3.1.7"), ("3.2.0", "3.2.3")), "높음", "라우팅 머리글에 넣은 식이 서버에서 실행됩니다.", "CVE-2022-22963", "ssti"),
    "org.apache.struts:struts2-core": [("0", "6.4.0", "높음", "파일을 올릴 때 폴더를 바꿔 서버에서 코드를 실행할 수 있습니다.", "CVE-2024-53677", "upload")],
    "com.alibaba:fastjson": [("1.2.68", "1.2.84", "높음", "요청의 JSON으로 서버에서 코드를 실행할 수 있습니다.", "CVE-2026-16723", RUN),
                             ("0", "1.2.83", "높음", "요청의 JSON에 `@type`을 넣어 서버에서 코드를 실행할 수 있습니다.", "CVE-2022-25845", RUN)],
    "com.fasterxml.jackson.core:jackson-databind": ranges((("2.0.0", "2.6.7.5"), ("2.7.0", "2.9.10.8")), "높음", "받을 종류를 JSON이 정하게(`enableDefaultTyping`) 하면 서버에서 코드가 실행될 수 있습니다.", "CVE-2020-36179", RUN),
    "org.yaml:snakeyaml": [("0", "2.0", "중간", f"기본 `Constructor`로 {REVIVE}", "CVE-2022-1471", RUN)],
    "com.thoughtworks.xstream:xstream": [("0", "1.4.18", "높음", f"허용할 종류를 정하지 않고 {REVIVE}", "CVE-2021-39144", RUN)],
    "commons-collections:commons-collections": [("0", "3.2.2", "높음", f"이 라이브러리가 있는 서버에서 {REVIVE}", "CVE-2015-7501", RUN)],
    "org.apache.commons:commons-collections4": [("0", "4.1", "높음", f"이 라이브러리가 있는 서버에서 {REVIVE}", "CVE-2015-7501", RUN)],
    "org.apache.commons:commons-text": [("1.5", "1.10.0", "높음", "입력값을 `StringSubstitutor`로 채우면 `${script:...}`가 서버에서 실행됩니다(Text4Shell).", "CVE-2022-42889", "ssti")],
    "commons-fileupload:commons-fileupload": [("0", "1.3.3", "높음", f"이 라이브러리가 있는 서버에서 {REVIVE}", "CVE-2016-1000031", RUN)],
    "org.apache.shiro:shiro-core": [("0", "1.10.0", "높음", "다른 주소로 넘긴(forward) 요청에서 로그인 확인을 지나칠 수 있습니다.", "CVE-2022-40664", "pathbypass")],
    "org.apache.shiro:shiro-web": [("0", "1.12.0", "높음", "`..`를 넣은 주소로 로그인 확인을 지나칠 수 있습니다.", "CVE-2023-34478", "pathbypass")],
    "org.apache.tomcat.embed:tomcat-embed-core": ranges((("9.0.0", "9.0.99"), ("10.1.0", "10.1.35"), ("11.0.0", "11.0.3")), "중간", "기본 서블릿의 쓰기를 켰다면 파일을 올려 코드를 실행할 수 있습니다.", "CVE-2025-24813", "upload"),
    "org.thymeleaf:thymeleaf": [("0", "3.1.5", "중간", "입력값이 템플릿의 식에 들어가면 막아 둔 문법을 지나쳐 코드가 실행됩니다.", "CVE-2026-41901", "ssti")],
    "org.postgresql:postgresql": ranges((("0", "42.2.28"), ("42.3.0", "42.3.9"), ("42.4.0", "42.4.4"), ("42.5.0", "42.5.5"), ("42.6.0", "42.6.1"), ("42.7.0", "42.7.2")), "중간", "`preferQueryMode=simple`을 쓰면 값을 따로 넘겨도 SQL 인젝션이 됩니다.", "CVE-2024-1597", "sqli"),
    "com.h2database:h2": [("0", "2.1.210", "중간", "H2 콘솔이 열려 있으면 로그인 없이 코드가 실행됩니다.", "CVE-2022-23221", "errors")],
    "org.apache.activemq:activemq-client": ranges((("0", "5.15.16"), ("5.16.0", "5.16.7"), ("5.17.0", "5.17.6"), ("5.18.0", "5.18.3")), "높음", "메시지 하나로 연결된 컴퓨터에서 코드가 실행됩니다.", "CVE-2023-46604", RUN),
}
# 스프링 부트는 어느 이름으로 적어도 같은 버전으로 움직인다
SAME = {f"{BOOT}:{name}": WEB for name in ("spring-boot-starter-parent", "spring-boot-dependencies")}
POPULAR = [*KNOWN, "org.projectlombok:lombok", "com.google.code.gson:gson", "com.google.guava:guava", "org.apache.commons:commons-lang3", "junit:junit", "com.mysql:mysql-connector-j",
           "org.mybatis:mybatis", "com.squareup.okhttp3:okhttp", "io.jsonwebtoken:jjwt-api", "com.auth0:java-jwt", "ch.qos.logback:logback-classic", "org.slf4j:slf4j-api"]
STOLEN = {"io.github.leetcrunch:scribejava-core": "com.github.scribejava:scribejava-core"}

TAG = re.compile(r"<(/?)([\w.:-]{1,100})([^<>]{0,1000})>([^<]*)")
SECRET = re.compile(r"(?:.*[._-])?(?:password|passwd|passphrase|secret|token)|\w*(?:Password|Passphrase|Secret|Token)")
STRING = r"""["']([^"'\n]{1,300})["']"""
VALUE = re.compile(rf"([\w.-]{{1,100}})[\"')\]]{{0,3}}\s*[=:,]\s*{STRING}|\bval\s+(\w{{1,100}})\s+by\s+extra\(\s*{STRING}")
PART = r"[\w.-]{1,100}"
ROW = re.compile(rf"""["']({PART}):({PART}):([^"':@\s]{{1,100}})(?:[:@][^"'\n]{{0,100}})?["']""")
PLUGIN = re.compile(rf"""\bid\s*\(?\s*["']({PART})["']\s*\)?\s*version\s*\(?\s*{STRING}""")
FIELD = re.compile(rf"""\b(group|name|module|id|version(?:\.ref)?)\s*[:=]\s*{STRING}""")
GRADLE = re.compile(r"^[ \t]*(?:plugins|dependencies|repositories|buildscript|allprojects|subprojects)[ \t]*\{", re.M)
CATALOG = re.compile(r"^[ \t]*\[(?:versions|libraries|plugins)\][ \t]*$", re.M)
HTTP = re.compile(r"""\burl\b[^"'\n]{0,40}["'](http://[^"'\s]{1,300})["']""")
GRADLE_SECRET = re.compile(rf"""\b(\w*[pP]assword|\w*[tT]oken|\w*[sS]ecret(?:Key)?)\s*(?:=|\()?\s*{STRING}""")


def is_maven(text):
    return bool(re.match(r"\s*(?:<\?xml|<!--|<(?:project|settings)\b)", text) and re.search(r"<(?:project|settings)\b[^<>]{0,1000}>", text)
                and re.search(r"<(?:modelVersion|artifactId|servers|mirrors|localRepository)>", text))


def is_gradle(text):
    if CATALOG.search(text):
        return bool(ROW.search(text) or re.search(r"\b(?:module|group|id)\s*=\s*\"", text))
    return bool(GRADLE.search(text) and (ROW.search(text) or re.search(r"\bid\s*\(?\s*[\"']|\b(?:mavenCentral|google|jcenter|implementation|classpath|libs\.)\b", text)))


def blank(text, start, end):
    """설명을 지우되 줄 번호는 그대로 둔다."""
    out, at = [], 0
    while (begin := text.find(start, at)) >= 0:
        stop = text.find(end, begin + len(start))
        stop = len(text) if stop < 0 else stop + len(end)
        out += [text[at:begin], "\n" * text.count("\n", begin, stop)]
        at = stop
    return "".join(out) + text[at:]


def read_xml(text):
    """닫힌 요소마다 (바깥 요소들의 이름, 이름, {안의 이름: (글자, 줄)}). 짝이 맞지 않아도 읽을 수 있는 데까지 읽는다."""
    open_, line, seen = [], 1, 0
    for m in TAG.finditer(text):
        line, seen = line + text.count("\n", seen, m.start()), m.start()
        name = m[2].rpartition(":")[2]
        if not m[1]:
            if not m[3].endswith("/") and len(open_) < 60:
                open_.append((name, m[4].strip()[:500], line, {}))
            continue
        at = next((i for i in range(len(open_) - 1, -1, -1) if open_[i][0] == name), None)
        if at is None:
            continue
        _name, value, began, inside = open_[at]
        del open_[at:]
        if inside:
            yield tuple(row[0] for row in open_), name, inside
        elif open_:
            open_[-1][3].setdefault(name, (value, began))


class Java:
    def __init__(self, deps, out, problems):
        self.deps, self.out, self.problems = deps, out, problems
        self.values, self.own = {}, ""

    def resolve(self, value, line):
        """속성 이름으로 적은 버전을 따라간다. 알 수 없으면 None."""
        for _ in range(5):
            m = re.fullmatch(r"\$\{?([\w.-]{1,100})\}?", value)
            if not m:
                return None if "$" in value else (value, line)
            name = m[1]
            if name not in self.values:
                name = name.rpartition(".")[2]
            if name not in self.values:
                return None
            value, line = self.values[name]
        return None

    def row(self, group, artifact, version, line):
        name = f"{group}:{artifact}"
        key = name.lower()
        if key in STOLEN:
            self.out.add("높음", f"악성 코드가 들어 있던 패키지: {name}", line, "유명한 라이브러리의 이름을 흉내 내어 올린 가짜로, 저장소에서 내려졌습니다.",
                         "진짜 라이브러리로 바꾸고, 설치한 적이 있다면 그 컴퓨터에 있던 비밀번호와 토큰을 모두 새로 발급받습니다.", STOLEN[key], "")
            return
        # 그룹 이름은 주소의 주인만 쓸 수 있으므로, 그룹이 같으면 같은 곳에서 만든 것이다
        if not any(p.startswith(group.lower() + ":") for p in POPULAR):
            self.deps.name(name, line)
        found = self.resolve(version, line) if version else None
        if not found:
            return
        spec, line = found
        if spec.upper() in ("LATEST", "RELEASE", "+") or spec.startswith("latest.") or spec.endswith("-SNAPSHOT") and "$" not in version and not (self.own and group.startswith(self.own)) or re.fullmatch(r"\[[\d.]{1,40},\s*[)\]]", spec):
            self.deps.loose.append((name, line))
        elif m := re.fullmatch(r"[\[(]\s*([\d.]{1,40})[^,\[\]()]{0,60},\s*([\d.]{1,40})[^,\[\]()]{0,60}[)\]]", spec):
            self.newest(name, spec, line, number(m[2]))
        elif m := re.fullmatch(r"(\d+(?:\.\d+)*)\.\+", spec):
            low = number(m[1])[:m[1].count(".") + 1]
            self.newest(name, spec, line, (*low[:-1], low[-1] + 1))
        elif spec[:1].isdigit():
            self.deps.version(name, spec, line, number(spec), None, SAME.get(key))

    def newest(self, name, spec, line, ceiling):
        """범위로 적으면 그 안의 가장 높은 버전이 설치된다. 고친 버전이 범위 밖에 있을 때만 취약하다."""
        same = SAME.get(name.lower())
        for start, fixed, *_ in KNOWN.get(same or name.lower(), ()):
            if number(start) < ceiling <= number(fixed):
                self.deps.version(name, spec, line, number(start), None, same)
                return
        self.deps.loose.append((name, line))

    def secret(self, name, value, line):
        value = value.strip()
        if len(value) < 4 or PLACEHOLDER.match(value) or value[0] in "$@{" or value in ("android", "changeit", "password"):
            return
        self.problems.secrets.add(value)
        self.out.add("높음", f"비밀번호나 토큰을 파일에 적음: {name[:60]}", line, "이 파일은 저장소에 함께 올라갑니다. 볼 수 있는 사람은 누구나 이 값을 쓸 수 있습니다.",
                     "환경 변수에서 읽게 바꾸고, 이미 올린 값은 새로 바꿉니다.", "<password>${env.REPO_PASSWORD}</password>" if self.deps.kind == "maven" else 'password = System.getenv("REPO_PASSWORD")', "")


def number(text):
    m = re.match(r"\d{1,9}(?:\.\d{1,9}){0,5}", text)
    parts = [int(n) for n in m[0].split(".")] if m else []
    return tuple((parts + [0, 0, 0])[:max(3, len(parts))])


def check_maven(text, java):
    rows = list(read_xml(blank(text, "<!--", "-->")))
    for path, name, inside in rows:
        if name == "properties":
            java.values.update(inside)
        elif name == "project" and "version" in inside:
            java.values["project.version"] = inside["version"]
        if name in ("project", "parent") and "groupId" in inside and (name == "project" or not java.own):
            java.own = inside["groupId"][0]
    for path, name, inside in rows:
        if name in ("dependency", "parent", "extension") and "groupId" in inside and "artifactId" in inside:
            (group, _), (artifact, at) = inside["groupId"], inside["artifactId"]
            if "$" not in group + artifact and re.fullmatch(PART, group) and re.fullmatch(PART, artifact):
                java.row(group, artifact, *inside.get("version", ("", at)))
        elif name in ("repository", "pluginRepository", "mirror") and "distributionManagement" not in path and "url" in inside:
            url, line = inside["url"]
            if url.startswith("http://"):
                java.deps.link(url, line)
        for key, (value, line) in inside.items():
            if SECRET.fullmatch(key):
                java.secret(key, value, line)
    java.deps.finish()


def check_gradle(text, java):
    text = blank(text, "/*", "*/") if not CATALOG.search(text) else text
    rows = [re.sub(r"(?<![:\w\"'])//.*", "", row[:2000]) for row in text.split("\n")]
    for line, row in enumerate(rows, 1):
        for m in VALUE.finditer(row):
            java.values.setdefault(m[1] or m[3], (m[2] or m[4], line))
        if m := re.match(rf"\s*group\s*=?\s*{STRING}", row):
            java.own = m[1]
    for line, row in enumerate(rows, 1):
        for m in ROW.finditer(row):
            java.row(m[1], m[2], m[3], line)
        if m := PLUGIN.search(row):
            if m[1] == BOOT:
                java.row(BOOT, "spring-boot-dependencies", m[2], line)
        fields = {m[1]: m[2] for m in FIELD.finditer(row)}
        version = fields.get("version") or "$" + fields.get("version.ref", "")
        if len(version) > 1:
            if "module" in fields and fields["module"].count(":") == 1:
                java.row(*fields["module"].split(":"), version, line)
            elif "group" in fields and "name" in fields:
                java.row(fields["group"], fields["name"], version, line)
            elif fields.get("id") == BOOT and "=" in row:
                java.row(BOOT, "spring-boot-dependencies", version, line)
        if m := HTTP.search(row):
            java.deps.link(m[1], line)
        if m := GRADLE_SECRET.search(row):
            java.secret(m[1], m[2], line)
    java.deps.finish()
