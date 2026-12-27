"""같은 정규식을 언어마다 다르게 맞춰 보는 규칙과 살펴보기. 기대값은 진짜 Node.js, PHP 8.3, Java, Go 1.27, Ruby 3.3에서 본 것이다."""

import pytest

from lab.anchor_rules import LANGS, NotHere, Unknown, matcher
from lab.anchor_tool import SAMPLE, look_anchor
from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study88 import KEYS, RULE
from lab.code_base import HELP
from lab.code_check import check_code


def passed(pattern, value, flags=""):
    """이 값을 받는 언어. 여러 방법이 있으면 하나라도 맞으면 넣는다."""
    out = set()
    for lang in LANGS:
        try:
            if any(matcher(pattern, flags, lang)(value)[0].values()):
                out.add(lang)
        except NotHere:
            out.add("!" + lang)
    return out


ALL = set(LANGS)


@pytest.mark.parametrize("pattern, flags, value, who", [
    ("^a$", "", "a\n", {"python", "php", "phpu", "java", "ruby"}), ("^a$", "D", "a\n", {"python", "java", "ruby"}), ("^a$", "", "a\nb", {"ruby"}), ("^a$", "m", "a\nb", ALL), ("^a$", "", "a\n\n", {"ruby"}), ("^a$", "", "a\r\n", {"java"}), ("^a$", "", "a\u2028", {"java"}),
    ("^a$", "m", "a\u2028b", {"js", "java"}), (r"\Aa\z", "", "a", ALL - {"js", "python"} | {"!python"}), (r"\Aa\z", "", "Aaz", {"js", "!python"}), (r"^a\Z", "", "a\n", {"php", "phpu", "java", "ruby", "!go"}),
    (r"^\d$", "", "\u0663", {"python", "phpu"}), (r"^\w$", "", "é", {"python", "phpu"}), (r"^\s$", "", "\u3000", {"python", "js", "phpu"}), (r"^\s$", "", "\v", ALL - {"go"}), ("^s$", "i", "\u017f", {"python", "phpu", "go", "ruby"}), ("^[a-z]$", "i", "\u212a", {"python", "phpu", "go", "ruby"}),
    ("^.$", "", "\r", {"python", "php", "phpu", "go", "ruby"}), ("^a.b$", "s", "a\nb", ALL - {"ruby"}), ("^a.b$", "m", "a\nb", {"ruby"}), ("^.$", "", "é", ALL - {"php"}), (r"^(?!b)a$", "", "a", ALL - {"go"} | {"!go"}), ("^(?P<n>a)$", "", "a", {"python", "php", "phpu", "go", "!js", "!java", "!ruby"}),
])
def test_who_accepts(pattern, flags, value, who):
    assert passed(pattern, value, flags) == who


def test_python_and_java_calls():
    assert matcher("a", "", "python")("ab")[0] == {"re.search": True, "re.match": True, "re.fullmatch": False} and matcher("b", "", "java")("ab")[0] == {"find()": True, "matches()": False}


def test_unknown_shapes():
    for pattern in ("(a", "a)", "a**", "[[:alpha:]]", r"(a)\1", "*a", "a{", r"\p{L}", "[a", r"[\w-z]", "(?i)a", r"\k<a>"):
        with pytest.raises(Unknown):
            matcher(pattern, "", "js")


def titles(text):
    return {f.title: f.severity for f in look_anchor(text).findings}


def test_findings():
    assert set(titles(SAMPLE)) == {"줄 하나만 맞아도 통과", "맨 끝의 줄바꿈을 놓침", "생김새가 다른 글자가 통과"}
    assert titles("[a-z]+\nabc") == {"뒤에 무엇이 붙어도 통과": "높음", "앞에 무엇이 붙어도 통과": "높음"} and "앞에 무엇이 붙어도 통과" not in titles("^[a-z]+\nabc")
    assert titles("/^a+|b+$/\naa")["`|` 때문에 `^`와 `$`가 갈라짐"] == "높음" and "`|` 때문에 `^`와 `$`가 갈라짐" not in titles("/^(?:a+|b+)$/\naa")
    assert titles(r"/^\d+$/" + "\n12")["다른 나라의 숫자도 통과"] == "낮음" and titles("/\\Aa\\z/\na") == {"언어를 옮기면 뜻이 달라짐": "낮음"}
    assert "뒤에 무엇이 붙어도 통과" not in titles("/^.+$/\na")  # 무엇이든 받기로 한 것이다
    assert look_anchor("^a$\nb").notes
    fixed = dict(look_anchor("/^a+|b+$/i\naa").fixed)
    assert fixed["JavaScript"] == "/^(?:a+|b+)$/i.test(v)" and fixed["Python"] == 're.fullmatch(r"(?:a+|b+)", v, re.I)' and fixed["Ruby"].startswith("v.match?(/\\A(?:")


def test_what_cannot_be_read():
    for text in ("", "^a$", "a" * 301 + "\nb", "/a/q\na", "^a$\n" + "a" * 201, r"^(\w+\s?)*$" + "\na", r"\A(a+)+\z" + "\na", "(\na"):
        with pytest.raises(ValueError):
            look_anchor(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/anchor").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/anchor", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "matches()" in page and "&lt;script&gt;" in page and "<script>" not in page
    assert tool_for_text(SAMPLE) == tool_for_text(RULE) == tool_for_file("a.txt", SAMPLE.encode()) == "anchor_tool"
    assert tool_for_text("^[a-z]+$") == "regex_tool" and tool_for_text(KEYS) == "ssh_tool" and tool_for_text("^a$\nhello") != "anchor_tool"


BAD = {
    "python": 'if not re.match(r"[a-z0-9-]+", name):\n    abort(400)\n', "js": "if (!/^[a-z0-9-]+/.test(name)) return res.sendStatus(400);\n", "php": "<?php\nif (!preg_match('/^[a-z0-9-]+/', $name)) {\n    exit;\n}\n", "go": 'var name = regexp.MustCompile(`^[a-z]+|[0-9]+$`)\n\nfunc a() {\n\tif !name.MatchString(v) {\n\t\treturn\n\t}\n}\n',
    "java": 'static final Pattern NAME = Pattern.compile("^[a-z0-9-]+");\nvoid a() {\n    if (!NAME.matcher(name).find()) {\n        throw new BadRequest();\n    }\n}\n', "cs": 'if (!Regex.IsMatch(name, @"^[a-z0-9-]+")) return BadRequest();\n', "ruby": "return head :bad_request unless name.match?(/\\A[a-z0-9-]+/)\n",
}


@pytest.mark.parametrize("lang", BAD)
def test_half_tied(lang):
    assert [i.key for i in check_code(BAD[lang], lang=lang).issues].count("halfmatch") == 1
    assert "halfmatch" not in [i.key for i in check_code(HELP["halfmatch"][4][lang], lang=lang).issues]


@pytest.mark.parametrize("code", [
    'if not re.match(r"https?://", url):\n    abort(400)\n', 'if not re.search(r"[0-9]", password):\n    abort(400)\n', 'if not re.match(r"[a-z]+$", name):\n    abort(400)\n', 'if re.match(r"[a-z]+", name):\n    abort(400)\n', 'if not re.fullmatch(r"[a-z]+", name):\n    abort(400)\n', '# if not re.match(r"[a-z]+", name): abort(400)\n',
    'if not re.match(r"[a-z]+/", name):\n    abort(400)\n',
])
def test_code_that_is_fine(code):
    assert "halfmatch" not in [i.key for i in check_code(code, lang="python").issues]
