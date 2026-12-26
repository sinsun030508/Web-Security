"""안에 품은 창의 규칙과 살펴보기, 남의 HTML을 제한 없는 창에 띄우는 코드. 규칙의 기대값은 진짜 크로미움 159에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study83 import PAGE
from lab.code_base import HELP
from lab.code_check import check_code
from lab.frame_rules import csp_list, feature, flags, framed, loads, moves_alone, moves_clicked, permissions, source_fits
from lab.frame_tool import SAMPLE, look_frame, pages
from lab.referrer_rules import origin

HOME, EVIL = "https://www.shop.example/p", "https://evil.example/c/1"
OWN, THEM = origin(HOME), origin(EVIL)


@pytest.mark.parametrize("source, fits", [
    ("*", True), ("'self'", False), ("https:", True), ("http:", True), ("evil.example", True), ("EVIL.example", True), ("http://evil.example", True), ("https://evil.example:8443", False), ("*:8443", False), ("*.evil.example", False),
    ("https://evil.example/c/", True), ("https://evil.example/x", False), ("https://evil.example/", True), ("'none'", False), ("data:", False),
])
def test_csp_sources(source, fits):
    assert source_fits(source, EVIL, OWN) is fits


def test_who_may_frame():
    assert loads(csp_list(["default-src *; frame-src 'self'"]), EVIL, OWN) == (False, "frame-src 'self'") and loads(csp_list(["frame-src *; frame-src 'none'"]), EVIL, OWN)[0]
    assert not loads(csp_list(["frame-src *, child-src 'self'"]), EVIL, OWN)[0] and not loads(csp_list(["frame-src *"]), "data:text/html,x", OWN)[0] and loads(csp_list(["frame-src data:"]), "data:text/html,x", OWN)[0]
    ways = [(["DENY"], [], False), (["SAMEORIGIN"], [], False), (["ALLOW-FROM https://www.shop.example"], [], True), (["DENY, SAMEORIGIN"], [], False), (["foo, bar"], [], True), (["foo, DENY"], [], False), (["DENY"], ["frame-ancestors *"], True), ([], ["frame-ancestors 'self'"], False), ([], ["frame-ancestors"], False)]
    for options, csp, fine in ways:
        assert framed(options, csp_list(csp), HOME, EVIL)[0] is fine, (options, csp)
    assert framed(["sameorigin"], [], HOME, "https://www.shop.example/c")[0]


def test_sandbox():
    assert flags(None, []) is None and flags("", []) == set() and flags("ALLOW-SCRIPTS allow-foo", []) == {"allow-scripts"} and flags("allow-scripts,allow-forms", []) == set()
    assert flags("allow-scripts allow-forms", csp_list(["sandbox allow-scripts"])) == {"allow-scripts"}
    # 다른 출처의 창: 태그에 직접 적었을 때만 누르지 않고 옮긴다
    top = {"allow-top-navigation"}
    assert [moves_alone(a, left, THEM, OWN) for a, left in ((None, None), ("allow-top-navigation", top), (None, top), ("", set()))] == [False, True, False, False] and moves_alone(None, None, OWN, OWN)
    assert moves_clicked(None) and moves_clicked(top) and not moves_clicked(set())


def test_permissions_header():
    assert permissions(['camera=(self "https://a.example"), usb=()', "geolocation=*"]) == {"camera": ["self", '"https://a.example"'], "usb": [], "geolocation": ["*"]}
    assert [permissions([v]) for v in ("camera 'self'", "camera='self'", "camera=(), ", "Camera=*", "camera=(),,usb=()")] == [None] * 5 and permissions(["camera=1"]) == {"camera": []} and permissions([]) == {}


@pytest.mark.parametrize("there, header, allow, child, fine", [
    (THEM, [], None, [], False), (THEM, [], "camera", [], True), (THEM, [], "camera *", [], True), (THEM, [], "camera 'self'", [], False), (THEM, [], "camera https://evil.example", [], True), (THEM, ["camera=self"], "camera", [], False),
    (THEM, ['camera=(self "https://evil.example")'], "camera", [], True), (THEM, ['camera=("https://evil.example")'], "camera", [], False), (THEM, [], "camera", ["camera=()"], False), (OWN, [], None, [], True), (OWN, ["camera=()"], None, [], False),
    (OWN, [], "camera self", [], False), (None, [], "camera", [], True), (None, ["camera=(self)"], "camera", [], False), (None, ["camera=*"], "camera", ["camera=(self)"], True), (THEM, ["camera=(self https://evil.example)"], "camera", [], False),
])
def test_features(there, header, allow, child, fine):
    assert feature("camera", OWN, there, there or THEM, permissions(header), allow, False, permissions(child))[0] is fine


def test_fullscreen_and_response_sandbox():
    assert feature("fullscreen", OWN, THEM, THEM, {}, None, True, {})[0] and not feature("fullscreen", OWN, THEM, THEM, {}, "fullscreen 'none'", True, {})[0]
    assert not feature("camera", OWN, None, THEM, {}, "camera", False, {}, boxed=False)[0] and feature("camera", OWN, None, THEM, {}, "camera *", False, {}, boxed=False)[0]


def found(tag, headers="", child=""):
    return {f.title: f.severity for f in look_frame(f"HTTP/1.1 200 OK\n{headers}Content-Type: text/html\n\n{tag}\n{child}", HOME).findings}


@pytest.mark.parametrize("args, title, severity", [
    (('<iframe srcdoc="x" sandbox="allow-scripts allow-same-origin">',), "스스로 풀 수 있는 `sandbox`", "높음"), (('<iframe src="/a" sandbox="allow-same-origin allow-scripts">',), "스스로 풀 수 있는 `sandbox`", "중간"), (('<iframe srcdoc="x">',), "이 사이트의 힘으로 도는 HTML", "중간"),
    (('<iframe src="//evil.example" sandbox="allow-scripts allow-top-navigation">',), "창이 바깥 페이지를 마음대로 옮길 수 있음", "중간"), (('<iframe src="//evil.example">',), "남의 사이트 창에 제한이 없음", "낮음"), (('<iframe src="//evil.example" sandbox="allow-scripts, allow-forms">',), "모르는 `sandbox` 값", "낮음"),
    (('<iframe src="//evil.example" sandbox allow="camera *">',), "어디로 옮겨 가도 따라가는 권한", "중간"), (('<iframe src="//evil.example" sandbox allow="camera self">',), "따옴표가 빠진 `allow`", "낮음"), (('<iframe src="//evil.example" sandbox>', "Permissions-Policy: camera 'none'\n"), "헤더 전체를 버린 `Permissions-Policy`", "낮음"),
    (('<iframe src="http://evil.example">',), "뜨지 않는 창", "낮음"), (('<iframe src="//evil.example/">', "", "HTTP/1.1 200 OK\nX-Frame-Options: DENY\n\nx"), "뜨지 않는 창", "낮음"),
    (('<iframe src="//evil.example/">', "", "HTTP/1.1 200 OK\nX-Frame-Options: DENY\nContent-Security-Policy: frame-ancestors *\n\nx"), "`X-Frame-Options`를 덮어 버린 `frame-ancestors *`", "중간"),
])
def test_findings(args, title, severity):
    assert found(*args).get(title) == severity


@pytest.mark.parametrize("args", [
    ('<iframe srcdoc="x" sandbox>',), ('<iframe src="//evil.example" sandbox="allow-scripts allow-same-origin">',), ('<iframe src="/a">',), ('<iframe src="//evil.example" sandbox="allow-scripts allow-top-navigation-by-user-activation" allow="camera">',),
    ('<iframe src="//evil.example" sandbox="allow-scripts" allow="camera *">', 'Permissions-Policy: camera=(self "https://evil.example")\n'), ("<iframe>",), ('<iframe src="//evil.example" sandbox="allow-same-origin allow-top-navigation">',),
])
def test_quiet_ones(args):
    assert not found(*args)


def test_reading_several_answers():
    found = pages(SAMPLE)
    assert [p.url for p in found] == ["https://www.library.example/events", "https://call.example/room/3"] and found[1].all("content-security-policy")
    looked = look_frame(SAMPLE)
    assert [(f.runs, f.who) for f in looked.frames] == [(True, "이름 없는 출처"), (True, "다른 출처"), (True, "같은 출처"), (False, "")] and looked.frames[1].given[:2] == ["카메라", "마이크"]
    assert look_frame('<iframe src="/a"></iframe>').guessed
    for text, page in (("HTTP/1.1 200 OK\n\nx", ""), ("", ""), ("<iframe>", "ftp://a")):
        with pytest.raises(ValueError):
            look_frame(text, page)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/frame").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/frame", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "뜨지 않음" in page and "sev-중간" in page
    assert tool_for_text(SAMPLE) == tool_for_text(PAGE) == tool_for_file("a.txt", SAMPLE.encode()) == "frame_tool"
    assert tool_for_text("HTTP/1.1 200 OK\nX-Frame-Options: DENY\n") != "frame_tool"


@pytest.mark.parametrize("lang, code", [
    ("js", "const A = ({ m }) => <iframe srcDoc={m.html} onLoad={() => grow()} title=\"a\" />;\n"), ("js", '<template>\n  <iframe :srcdoc="mail.html"></iframe>\n</template>\n<script setup>\nconst a = 1;\n</script>\n'), ("js", "const f = document.createElement('iframe');\nf.srcdoc = mail.html;\n"),
    ("html", '<iframe srcdoc="{{ mail.html }}"></iframe>\n'), ("php", "<?php $a = 1; ?>\n<iframe srcdoc=\"<?= htmlspecialchars($m['html']) ?>\" sandbox=\"allow-scripts allow-same-origin\"></iframe>\n"),
])
def test_code_with_an_open_box(lang, code):
    assert "openframe" in [i.key for i in check_code(code, lang=lang).issues]


@pytest.mark.parametrize("lang", HELP["openframe"][4])
def test_good_code(lang):
    assert "openframe" not in [i.key for i in check_code(HELP["openframe"][4][lang], lang=lang).issues]


@pytest.mark.parametrize("lang, code", [
    ("js", 'const A = () => <iframe srcDoc={"<p>hi</p>"} />;\n'), ("js", "const A = ({ m }) => <iframe srcDoc={DOMPurify.sanitize(m)} />;\n"), ("html", '<iframe srcdoc="<p>안녕</p>"></iframe>\n'), ("js", "const A = ({ m }) => <iframe sandbox={flags} srcDoc={m} />;\n"),
    ("js", "f.sandbox = '';\nf.srcdoc = mail.html;\n"), ("js", "f.srcdoc = '';\n"),
])
def test_code_that_is_fine(lang, code):
    assert "openframe" not in [i.key for i in check_code(code, lang=lang).issues]
