"""태그를 지우는 방법과 브라우저의 읽기. 기대값은 진짜 크로미움과 PHP 8.3에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study99 import CODE, STORED
from lab.code_base import HELP
from lab.code_check import check_code
from lab.html_rules import WAYS, browse, php_strip
from lab.html_tool import SAMPLE, look_html, runs


@pytest.mark.parametrize("text, tags, words", [
    ("<b title='a>b' TITLE=2 x=1>hi", "b", "hi"), ("<svg/onload=q>", "svg:svg", ""), ("a < b <3 </ >x</>", "", "a < b <3 x"), ("<!--><i>--><u>", "i u", "-->"), ("<!--a--!><i>", "i", ""),
    ("<title><b></title><b>", "title b", "<b>"), ("<svg><title><b></title><i>", "svg:svg svg:title b i", ""), ("<svg><style><img src=x>", "svg:svg svg:style img", ""), ("<style><img src=x></style >x", "style", "<img src=x>x"),
    ("<script><!--<script></script>--></script>x", "script", "<!--<script></script>-->x"), ("<script><!--></script>x", "script", "<!-->x"), ("<img src=x onerror=q", "", ""), ("<image src=x>", "img", ""), ("&lt;b&gt &#60;i&#x3e; &amp;lt;", "", "<b> <i> &lt;"),
    ("<svg><![CDATA[<b>]]></svg><![CDATA[<b>]]>", "svg:svg", "<b>]]>"), ("<math><mi><b></b></mi><g>", "math:math math:mi b math:g", ""), ("</p></br></b>", "p br", ""), ("<textarea>\n<b>&lt;</textarea>", "textarea", "<b><"),
])
def test_browser(text, tags, words):
    page = browse(text)
    assert " ".join(t.name if t.kind == "html" else f"{t.kind}:{t.name}" for t in page.tags) == tags
    assert page.text == words


def test_attributes():
    assert browse("<a href='&lt;&copy=1&copy;' =x B/c \"d>").tags[0].attrs == {"href": "<&copy=1©", "=x": "", "b": "", "c": "", '"d': ""}
    assert runs(browse("<a href=' java\tscript:q'><b onclick=''><b on=1><b onclick=q><iframe srcdoc='&lt;img onerror=q&gt;'></iframe><script>")) == ["<a href=javascript:>", "<b onclick>", "<iframe srcdoc> 속의 <img onerror>", "<script>"]


@pytest.mark.parametrize("text, plain, some", [
    ("<b onclick=q>a</b>", "a", "<b onclick=q>a</b>"), ("1 < 2 <3 a", "1 < 2 ", "1 < 2 "), ("<i title='>'>x", "x", "x"), ("a<!-- '> --> b", "a b", "a b"), ("a<? '?>' ?>b", "ab", "ab"), ("<<b>i>x", "x", "x"), ("<?xml ?>a<!DOCTYPE x>b", "ab", "ab"), ("< b>x", "< b>x", "< b>x"), ("</b/>x<bb>", "x", "</b/>x"),
])
def test_php_strip_tags(text, plain, some):
    assert (php_strip(text), php_strip(text, "<a><b><p>")) == (plain, some)


def titles(text):
    return {f.title: f.severity for f in look_html(text).findings}


def left(text):
    return [row.name for row in look_html(text).rows[1:] if row.runs]


def test_findings():
    assert titles("<b>안녕</b>") == {} == titles("그냥 글")
    assert titles("<b onclick=q()>x</b>") == {"지운 뒤에도 브라우저가 실행하는 것이 남음": "높음"} and "PHP strip_tags에 허용 목록을 줌" in left("<b onclick=q()>x</b>")
    assert WAYS[0][0] in left("<img src=x onerror=q ") and look_html('<b title="a>b">x').rows[1].left == 'b">x'
    assert WAYS[1][0] in left("<scr<script></script>ipt>q</script>") and WAYS[2][0] in left("<svg/onload=q>") and WAYS[2][0] not in left('<svg onload="q">')
    assert titles("a &lt;img src=x onerror=q&gt;") == {"글자로 적은 태그가 되살아남": "높음"} and WAYS[6][0] in left(STORED)
    assert titles('" onmouseover="q') == {"속성 값 안에 넣으면 빠져나옴": "중간"} and titles("나는 <3 너") == {"태그가 아닌 글까지 지움": "낮음"}
    for text in ("", " ", "a" * 20_001):
        with pytest.raises(ValueError):
            look_html(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/html").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/html", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "&lt;svg onload&gt;" in page and "<svg onload" not in page and "<img src=x" not in page
    assert tool_for_text(SAMPLE) == tool_for_text(STORED) == tool_for_text("<svg/onload=q()>") == "html_tool"
    assert tool_for_text("<!doctype html><title>a</title><img src=x onerror=q()>") == tool_for_text("<div><a href=/>집</a></div>") == "page_analyzer"


def found(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "tagstrip"]


@pytest.mark.parametrize("lang, code, line", [
    ("python", 'x = re.sub(r"<script.*?>.*?</script>", "", text)\n', 1), ("python", 'def show(text):\n    plain = re.sub(r"<[^>]+>", "", text)\n    return Markup(f"<p>{plain}</p>")\n', 2), ("js", 'const t = text.replace(/ on\\w+="[^"]*"/gi, "");\n', 1), ("js", 'box.innerHTML = text.replace(/<[^>]*>/g, "");\n', 1),
    ("php", '<?php\n$name = str_replace("<script>", "", $_GET["name"]);\n', 2), ("php", "<?php\necho strip_tags($text, '<b><a>');\n", 2), ("php", "<?php\n$t = strip_tags($text, ['b', 'a']);\n", 2), ("java", 'String t = text.replaceAll("(?i)<script.*?>.*?</script>", "");\n', 1),
    ("kotlin", 'val t = text.replace(Regex("<script[^>]*>"), "")\n', 1), ("cs", 'var t = Regex.Replace(text, "<script.*?</script>", string.Empty);\n', 1), ("ruby", 't = text.gsub(/<[^>]*>/, "")\nrender html: t.html_safe\n', 1), ("go", 't := tag.ReplaceAllString(text, "")\nok := regexp.MustCompile(`<script[^>]*>`).ReplaceAllString(text, "")\n', 2),
])
def test_cut_tags(lang, code, line):
    assert found(code, lang) == [line]


@pytest.mark.parametrize("lang, code", [
    *HELP["tagstrip"][4].items(), ("python", 'words = re.sub(r"<[^>]+>", "", page).split()\n'), ("python", 'def words(page):\n    page = re.sub(r"<script.*?</script>", "", page)\n    return re.sub(r"<[^>]+>", " ", page).split()\n'), ("php", "<?php\necho htmlspecialchars(strip_tags($text));\n$a = strip_tags($text);\n"),
    ("js", 'const t = text.replace(/<[^>]*>/g, "");\nbox.textContent = t;\n'), ("js", 'page = page.replace("</head>", "<script src=a.js></script></head>");\n'), ("java", 'String name = option.replaceAll("description", "");\n'),
])
def test_not_a_guard(lang, code):
    assert found(code, lang) == []


def test_case_code():
    assert [(i.key, i.line) for i in check_code(CODE, lang="js").issues] == [("xss", 14)]
