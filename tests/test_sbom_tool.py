"""부품 목록(SBOM) 살펴보기와, 화면 조각이 든 루비 파일."""

import json
from datetime import datetime, timezone

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study76 import LISTS
from lab.code_check import check_code
from lab.sbom_tool import component, cyclone, look_sbom, sample, split_purl

NOW, MADE = datetime(2026, 12, 26, tzinfo=timezone.utc), "2026-12-25T00:00:00Z"


def look(*books):
    return look_sbom("\n".join(json.dumps(b) for b in books), NOW)


def book(*parts, links=None, made=MADE, **more):
    return cyclone("shop", "1", made, list(parts), {"app": ["ms@2.1.3"]} if links is None else links) | more


def titles(*books):
    return {f.title for f in look(*books).findings}


def spdx(*packages, **more):
    return {"spdxVersion": "SPDX-2.3", "name": "shop", "creationInfo": {"created": MADE, "creators": ["Tool: x-1"]}, "packages": [{"name": "shop", "SPDXID": "SPDXRef-app"}, *packages], "documentDescribes": ["SPDXRef-app"], **more}


def package(name, version, **more):
    return {"name": name, "SPDXID": f"SPDXRef-{name}", "versionInfo": version, "downloadLocation": "NOASSERTION", "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": f"pkg:npm/{name}@{version}"}], "checksums": [{"algorithm": "SHA512", "checksumValue": "ab" * 64}], **more}


def test_a_good_list_has_nothing_to_point_out():
    assert titles(book(component("ms", "2.1.3"))) == set()
    good = look(spdx(package("ms", "2.1.3"), relationships=[{"spdxElementId": "SPDXRef-app", "relatedSpdxElement": "SPDXRef-ms", "relationshipType": "DEPENDS_ON"}]))
    assert not good.findings and [p.name for p in good.books[0].parts] == ["ms"]


@pytest.mark.parametrize("made, title", [
    (lambda: book(component("debug", "4.4.2")), "악성 코드가 들어 있던 버전"),
    (lambda: spdx(package("debug", "4.4.2")), "악성 코드가 들어 있던 버전"),
    (lambda: book(component("jsonwebtoken", "8.5.1")), "알려진 취약점이 있는 버전"),
    (lambda: book(component("org.yaml/snakeyaml", "1.23", "maven")), "알려진 취약점이 있는 버전"),
    (lambda: book(component("lodahs", "1.0.0")), "이름이 비슷한 다른 부품일 수 있음"),
    (lambda: book(component("ms", "2.1.3") | {"version": ""}), "버전이 없는 부품"),
    (lambda: book(component("ms", "2.1.3") | {"purl": ""}), "어디의 부품인지 모르는 것"),
    (lambda: book(component("ms", "2.1.3") | {"purl": "npm/ms"}), "읽을 수 없는 purl"),
    (lambda: book(component("ms", "2.1.3") | {"version": "2.2.0"}), "적은 버전과 purl의 버전이 다름"),
    (lambda: book(component("ms", "2.1.3", hashed=False)), "지문이 없는 부품"),
    (lambda: book(component("ms", "2.1.3") | {"hashes": [{"alg": "SHA-256", "content": "0" * 64}]}), "비어 있는 지문"),
    (lambda: book(component("ms", "2.1.3") | {"hashes": [{"alg": "SHA-1", "content": "ab" * 20}]}), "약한 지문만 있는 부품"),
    (lambda: book(component("ms", "2.1.3", externalReferences=[{"type": "distribution", "url": "http://a.example/ms.tgz"}])), "암호화하지 않은 곳에서 받은 부품"),
    (lambda: book(component("ms", "2.1.3", externalReferences=[{"type": "distribution", "url": "https://a.example/ms.tgz"}])), "공식 저장소가 아닌 곳에서 받은 부품"),
    (lambda: book(), "부품이 하나도 없는 목록"),
    (lambda: book(component("ms", "2.1.3"), links={}), "무엇이 무엇을 쓰는지 없음"),
    (lambda: book(component("ms", "2.1.3"), made="2025-01-01T00:00:00.123456789Z"), "오래된 목록"),
    (lambda: book(component("ms", "2.1.3"), made=""), "언제 만들었는지 없음"),
    (lambda: book(component("ms", "2.1.3"), vulnerabilities=[{"id": "CVE-1", "analysis": {"state": "exploitable"}}]), "우리에게도 위험하다고 적은 취약점"),
    (lambda: book(component("ms", "2.1.3"), vulnerabilities=[{"id": "CVE-1", "analysis": {"state": "not_affected"}}]), "까닭 없이 괜찮다고 적은 취약점"),
    (lambda: book(component("ms", "2.1.3"), vulnerabilities=[{"id": "CVE-1", "ratings": [{"severity": "critical"}]}]), "아직 판단하지 않은 큰 취약점"),
])
def test_what_is_wrong_is_pointed_out(made, title):
    assert title in titles(made())


def test_a_reason_or_a_fix_quiets_a_vulnerability():
    for said in ({"state": "not_affected", "justification": "code_not_reachable"}, {"state": "resolved"}):
        assert titles(book(component("ms", "2.1.3"), vulnerabilities=[{"id": "CVE-1", "ratings": [{"severity": "critical"}], "analysis": said}])) == set()


def test_only_judgements_is_not_an_empty_list():
    vex = look(book(vulnerabilities=[{"id": "CVE-1", "analysis": {"state": "resolved"}}]))
    assert not vex.findings and "VEX" in vex.notes[0]


def test_nested_parts_and_spdx_3_are_read():
    assert "악성 코드가 들어 있던 버전" in titles(book(component("a-lib", "1.0.0", components=[component("debug", "4.4.2")])))
    three = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [{"type": "CreationInfo", "specVersion": "3.0.1", "created": MADE},
             {"type": "software_Package", "spdxId": "u:1", "name": "debug", "software_packageVersion": "4.4.2", "software_packageUrl": "pkg:npm/debug@4.4.2"}]}
    looked = look(three)
    assert looked.books[0].form == "SPDX 3.0.1" and looked.findings[0].title == "악성 코드가 들어 있던 버전"


def test_two_lists_are_compared():
    looked = look(book(component("ms", "2.1.2"), component("old", "1.0.0")), book(component("ms", "2.1.3"), component("new", "1.0.0")))
    assert looked.changes == [("더함", "new", "", "1.0.0"), ("바뀜", "ms", "2.1.2", "2.1.3"), ("뺌", "old", "1.0.0", "")]


def test_same_version_with_another_hash_even_when_nothing_else_changed():
    other = component("ms", "2.1.3") | {"hashes": [{"alg": "SHA-512", "content": "cd" * 64}]}
    looked = look(book(component("ms", "2.1.3")), book(other))
    assert looked.changes == [] and looked.findings[0].title == "버전은 같은데 지문이 달라진 부품"
    assert titles(book(component("ms", "2.1.3")), book(component("ms", "2.1.3"))) == set()


def test_the_way_in_is_shown():
    assert look_sbom(sample()).findings[0].proof == ["debug 4.4.2  들어온 길: shop → express → debug"]
    assert look_sbom(LISTS).findings[0].proof == ["debug 4.4.2  들어온 길: saejip-web → @saejip/live → debug"]


def test_purl_is_split():
    assert split_purl("pkg:npm/%40a/b@1.0?x=y") == ("npm", "@a/b", "1.0", "x=y")
    assert split_purl("pkg:npm/@a/b") == ("npm", "@a/b", "", "") and split_purl("pkg:npm/x/@a/b@2")[2] == "2"
    assert split_purl("아무 글") == ("", "", "", "")


@pytest.mark.parametrize("text", ["", "{}", "[1]", "{" * 3000, '{"bomFormat": "CycloneDX"', '{"components": 3}'])
def test_what_is_not_a_list_is_refused(text):
    with pytest.raises(ValueError):
        look_sbom(text)


@pytest.mark.parametrize("odd", [
    {"bomFormat": "CycloneDX", "components": [None, 3, {"name": 3, "version": [], "purl": {}, "hashes": 3}], "metadata": {"tools": {"components": 1}, "component": []}, "dependencies": [{"ref": [], "dependsOn": [1]}]},
    {"spdxVersion": "SPDX-2.3", "packages": [{"name": None, "externalRefs": [{"referenceType": "purl"}]}], "creationInfo": [], "documentDescribes": [[], 1]},
    {"@context": "https://spdx.org/rdf/3.0.0/", "@graph": [{"type": []}, {"type": "software_Package", "name": 1}]},
])
def test_odd_values_do_not_break_it(odd):
    assert look(odd).books


def test_the_page_and_the_guess():
    client = create_app(progress_path=None).test_client()
    client.get("/tools/sbom")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    page = client.post("/tools/sbom", data={"csrf_token": token, "sample": "1"}).get_data(as_text=True)
    assert "악성 코드가 들어 있던 버전" in page and "달라진 부품" in page
    assert tool_for_text(sample()) == "sbom_tool" == tool_for_file("bom.cdx.json", sample().encode())


RUBY = '''require "sinatra"

get "/" do
  ERB.new("<h1>#{params[:title]}</h1><%= h(name) %>").result(binding)
end
'''


def test_a_ruby_file_with_a_piece_of_erb_is_still_ruby():
    assert "ssti" in {i.deep for i in check_code(RUBY, lang="ruby").issues}
    assert "xss" in {i.deep for i in check_code("<h1><%= raw params[:title] %></h1>\n", lang="ruby").issues}
