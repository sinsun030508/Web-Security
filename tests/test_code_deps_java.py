"""자바 라이브러리 목록(pom.xml, build.gradle) 검사."""

import random
import time

import pytest

from lab.code_check import check_code, guess_lang, suffix
from lab.code_deps_java import POPULAR, SAME, KNOWN, read_xml

POM = """<?xml version="1.0"?>
<!-- <dependency><groupId>log4j</groupId><artifactId>log4j</artifactId><version>1.2.17</version></dependency> -->
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <url>http://shop.example</url>
  <groupId>shop.example</groupId>
  <artifactId>web</artifactId>
  <version>1.0-SNAPSHOT</version>
  <properties>
    <log.version>{prop}</log.version>
  </properties>
  <dependencies>
    <dependency><groupId>shop.example</groupId><artifactId>core</artifactId><version>1.0-SNAPSHOT</version></dependency>
    {more}
  </dependencies>
</project>
"""


def dep(name, version):
    group, artifact = name.split(":")
    return f"<dependency>\n<groupId>{group}</groupId>\n<artifactId>{artifact}</artifactId>\n<version>{version}</version>\n</dependency>"


def pom(more="", prop="2.20.0"):
    return POM.replace("{prop}", prop).replace("{more}", more)


def found(text, name="pom.xml"):
    result = check_code(text, name)
    assert result.lang == "deps" and not result.error
    return [(i.severity, i.title) for i in result.issues]


CORE = "org.apache.logging.log4j:log4j-core"


def test_maven_versions_and_properties():
    assert not found(pom(dep(CORE, "${log.version}")))
    result = check_code(pom(dep(CORE, "${log.version}"), "2.14.1"), "pom.xml")
    issue, = result.issues
    assert issue.severity == "높음" and issue.title == f"알려진 취약점이 있는 버전: {CORE} 2.14.1"
    assert issue.line == 10 and "2.16.0" in issue.good  # 고칠 곳은 속성을 적은 줄이다
    assert not found(pom(dep(CORE, "${other.version}")))
    assert not found(pom("<dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId></dependency>"))


@pytest.mark.parametrize("name, version, expected", [
    ("org.apache.commons:commons-text", "1.9", ("높음", "알려진 취약점이 있는 버전")),
    ("org.apache.commons:commons-text", "[1.5,2.0)", ("낮음", "버전을 정하지 않음")),
    ("org.apache.commons:commons-text", "[1.5,1.9)", ("높음", "알려진 취약점이 있는 버전")),
    ("com.google.code.gson:gson", "LATEST", ("낮음", "버전을 정하지 않음")),
    ("com.google.code.gson:gson", "2.12.0-SNAPSHOT", ("낮음", "버전을 정하지 않음")),
    ("org.projectlombok:lombock", "1.18.30", None),
    ("org.projectlombk:lombok", "1.18.30", ("중간", "이름이 비슷한 다른 패키지일 수 있음")),
    ("io.github.leetcrunch:scribejava-core", "8.3.5", ("높음", "악성 코드가 들어 있던 패키지")),
    ("com.fasterxml.jackson.core:jackson-databind", "2.18.2", None),
    ("com.fasterxml.jackson.core:jackson-core", "2.9.8", None),
    ("com.alibaba:fastjson", "1.2.83", ("높음", "알려진 취약점이 있는 버전")),
])
def test_maven_rows(name, version, expected):
    rows = [(severity, title.split(":")[0]) for severity, title in found(pom(dep(name, version)))]
    assert rows == ([expected] if expected else [])


def test_log4j1_has_a_replacement():
    issue, = check_code(pom(dep("log4j:log4j", "1.2.17")), "pom.xml").issues
    assert "ch.qos.reload4j:reload4j" in issue.good and "바꿉니다" in issue.fix


def test_maven_parent_repository_and_secrets():
    parent = "<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>2.5.0</version></parent>"
    assert found(pom().replace("<properties>", parent + "<properties>")) == [("높음", "알려진 취약점이 있는 버전: org.springframework.boot:spring-boot-starter-parent 2.5.0")]
    repo = "<repositories><repository><id>a</id><url>{}</url></repository></repositories>"
    for url, count in (("http://repo.shop.example/m2", 1), ("https://repo.shop.example/m2", 0), ("http://localhost:8081/m2", 0)):
        assert len(found(pom().replace("<properties>", repo.format(url) + "<properties>"))) == count
    settings = "<settings><servers><server><id>repo</id><username>ci</username><password>{}</password></server></servers></settings>"
    result = check_code(settings.format("Zq7CanaryX9k2"), "settings.xml")
    assert [i.severity for i in result.issues] == ["높음"] and "Zq7CanaryX9k2" not in str(result)
    for safe in ("${env.REPO_PASSWORD}", "{COQLCE6DU6GtcS5P=}", ""):
        assert not found(settings.format(safe), "settings.xml")


GRADLE = """plugins {
    id 'java'
    id 'org.springframework.boot' version '3.5.14'
}
ext { logVersion = '2.20.0' }
repositories { mavenCentral() }
dependencies {
    // implementation 'log4j:log4j:1.2.17'
    /* implementation 'log4j:log4j:1.2.17' */
    %s
}
"""


@pytest.mark.parametrize("row, expected", [
    ("implementation 'org.springframework.boot:spring-boot-starter-web'", None),
    ("implementation \"org.apache.logging.log4j:log4j-core:$logVersion\"", None),
    ("implementation 'org.apache.logging.log4j:log4j-core:2.14.1'", ("높음", 10)),
    ("implementation(\"org.apache.commons:commons-text:1.9\")", ("높음", 10)),
    ("implementation group: 'org.apache.commons', name: 'commons-text', version: '1.9'", ("높음", 10)),
    ("implementation(group = \"org.apache.commons\", name = \"commons-text\", version = \"1.9\")", ("높음", 10)),
    ("implementation 'com.google.code.gson:gson:+'", ("낮음", 10)),
    ("implementation 'org.apache.commons:commons-text:1.+'", ("낮음", 10)),
    ("maven { url 'http://repo.shop.example/m2' }", ("높음", 10)),
    ("maven { url = uri(\"http://repo.shop.example/m2\") }", ("높음", 10)),
    ("credentials { password = 'Zq7CanaryX9k2' }", ("높음", 10)),
    ("credentials { password = System.getenv('REPO_PASSWORD') }", None),
    ("storePassword 'android'", None),
])
def test_gradle(row, expected):
    for name in ("build.gradle", "app/build.gradle.kts"):
        result = check_code(GRADLE % row, name)
        assert result.lang == "deps" and [(i.severity, i.line) for i in result.issues] == ([expected] if expected else [])
        assert "Zq7CanaryX9k2" not in str(result)


def test_gradle_variables_plugin_and_catalog():
    issue, = check_code((GRADLE % "implementation \"org.apache.logging.log4j:log4j-core:${logVersion}\"").replace("2.20.0", "2.14.1"), "build.gradle").issues
    assert issue.line == 5
    issue, = check_code((GRADLE % "").replace("3.5.14", "2.6.1"), "build.gradle").issues
    assert issue.line == 3 and "Spring4Shell" in issue.why
    catalog = '[versions]\nlog4j = "2.14.1"\nboot = "2.6.1"\n[libraries]\na = { module = "org.apache.logging.log4j:log4j-core", version.ref = "log4j" }\nb = { group = "org.yaml", name = "snakeyaml", version = "2.3" }\n[plugins]\nboot = { id = "org.springframework.boot", version.ref = "boot" }\n'
    assert sorted(i.line for i in check_code(catalog, "gradle/libs.versions.toml").issues) == [2, 3] and guess_lang(catalog) == "deps"


def test_kinds():
    assert suffix("a/build.gradle.kts") == ".gradle" and suffix("a/pom.xml") == "pom.xml" and suffix("gradle/libs.versions.toml") == ".versions.toml"
    assert guess_lang(pom()) == guess_lang(GRADLE % "") == "deps"
    assert guess_lang("<!-- a --><html><body>{{ a|safe }}</body></html>") == "html" and guess_lang("import java.util.List;\npublic class A { }") == "java"
    assert all(name.count(":") == 1 and name == name.lower() for name in POPULAR) and set(SAME.values()) <= set(KNOWN)


def test_xml_is_not_parsed_for_real():
    # 외부 엔티티와 스스로 불어나는 엔티티는 글자로만 남는다
    bomb = '<!DOCTYPE p [<!ENTITY a SYSTEM "file:///etc/passwd"><!ENTITY b "&a;&a;">]>'
    result = check_code(pom(dep("a.b:c", "&b;")).replace("<project ", bomb + "<project "), "pom.xml")
    assert not result.issues and "root:" not in str(result)


def test_broken_and_large_files():
    dice, gradle = random.Random(7), GRADLE % "implementation 'org.apache.commons:commons-text:1.9'"
    for _ in range(200):
        for text, name in ((pom(dep(CORE, "2.14.1")), "pom.xml"), (gradle, "build.gradle")):
            rows = list(text)
            for _ in range(dice.randint(1, 30)):
                rows[dice.randrange(len(rows))] = dice.choice("<>/{}\"':$!-\n ")
            check_code("".join(rows), name)
    began = time.perf_counter()
    head, plugins = "<project><modelVersion>", "plugins {\n"
    for part in ("<a>", "<a><b></a>", "<!--", "<!-- -->", "</a>", "<", "<a ", "<dependency><groupId>a", "${a}", "<password>a</password>", " "):
        text = head + part * (300_000 // len(part))
        check_code(text, "pom.xml")
        guess_lang(text)
    for part in ("'a:", "a:b:", "id 'a' ", "a = 'b' ", "/*", "//", "version ", "group: 'a', ", "url ", "password ", "a.", "$a", "\"", "val a by "):
        for text in (plugins + part * (300_000 // len(part)), plugins + (part * 50 + "\n") * (300_000 // len(part) // 50)):
            check_code(text, "build.gradle")
            guess_lang(text)
    assert time.perf_counter() - began < 20
    assert len(list(read_xml("<a>" * 1000 + "<b>1</b>" + "</a>" * 1000))) < 60
