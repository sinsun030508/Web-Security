"""따옴표 없는 YAML 값을 라이브러리마다 읽는 규칙과 살펴보기. 기대값은 진짜 PyYAML 6, Psych 5, yaml.v2, yaml.v3, js-yaml 4, yaml 2, symfony/yaml 7에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study92 import CODE, SETTINGS
from lab.code_base import HELP
from lab.code_check import check_code
from lab.yaml_rules import read
from lab.yaml_tool import SAMPLE, look_yaml, parse

ORDER = ("py", "rb", "go2", "go3", "jsy", "yjs", "php")


@pytest.mark.parametrize("value, told", [
    ("no", "false false false = = = ="), ("y", "= = true = = = ="), ("tRue", "= true = = = = true"), ("~", "null null null null null null null"), ("010", "8 8 8 8 10 10 ="), ("0o17", "= = 15 15 15 15 15"), ("08", "= = 8.0 8.0 8 8 ="), ("0x1F", "31 31 31 31 31 31 31"),
    ("0b101", "5 5 5 5 5 = ="), ("1_000", "1000 1000 1000 1000 = = 1000"), ("1,000", "= 1000 = = = = ="), ("1:30", "90 5400 = = = = ="), ("22:22", "1342 80520 = = = = ="), ("12:30:45", "45045 45045 = = = = ="), ("1e3", "= = 1000.0 1000.0 1000 1000 1000.0"), ("+1", "1 1 1 1 1 1 1.0"),
    ("3.10", "3.1 3.1 3.1 3.1 3.1 3.1 3.1"), ("1.2.3", "= = = = = = ="), (".nan", "NaN NaN NaN NaN NaN NaN 무한"), ("2028-12-05", "2028-12-05 2028-12-05 = 2028-12-05 2028-12-05 = 1859587200"), ("2028-02-30", "error = = = 2028-03-01 = 1835481600"), (":a", "= a = = = = ="), ("<<", "error = = = = = ="),
    ("9223372036854775808", " ".join(["9223372036854775808"] * 4 + ["9223372036854775808", "9223372036854775808", "="])),
])
def test_how_each_reads(value, told):
    got = read(value)
    assert " ".join("=" if got[k] == ("str", value) else got[k][1] or got[k][0] for k in ORDER) == told


def test_lines_and_double_keys():
    rows, skipped = parse("a:\n  - x: 1 # hi\n    y: no\n  - x: 2\n    y: 'no'\nb: |\n  hi: no\nc: [no]\n- off\nz: a#b\nz: 1\n---\nz: 2\n")
    assert [(r[0], r[1], r[2]) for r in rows if r[2]] == [(2, "x", "1"), (3, "y", "no"), (4, "x", "2"), (5, "y", "'"), (9, "- ", "off"), (10, "z", "a#b"), (11, "z", "1"), (13, "z", "2")]
    assert [r[0] for r in rows if r[3]] == [11] and skipped == [6, 8]


def titles(text):
    return {f.title: f.severity for f in look_yaml(text).findings}


def test_findings():
    assert set(titles(SAMPLE)) == {"끈 설정이 켜진 것으로 보일 수 있음", "같은 열쇠가 두 번 있음", "파일 권한이 다르게 읽힘", "0으로 시작하는 값이 다른 수가 됨", "`:`가 든 값이 60진법의 수가 됨", "버전의 끝 0이 사라짐"}
    assert titles("a: true\nb: hello\nc: 20\nd: 'no'\n") == {} and titles("id: 12e5\n") == {"수나 빈 값으로 읽는 곳과 글로 읽는 곳이 갈림": "중간"} and titles("day: 2028-12-05\n") == {"날짜의 종류가 다름": "낮음"}
    looked = look_yaml("password: 0e12345\n")
    assert "0e12345" not in str(looked) and looked.rows[0].value == "****"
    for text in ("", "hello world", "a: b\n" * 1001):
        with pytest.raises(ValueError):
            look_yaml(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/yaml").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/yaml", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "80520" in page and "js-yaml 4" in page
    assert tool_for_text(SAMPLE) == tool_for_text(SETTINGS) == tool_for_file("site.yml", SETTINGS.encode()) == "yaml_tool"
    assert tool_for_text("Host: a\nAccept: no\n") != "yaml_tool" and tool_for_file("docker-compose.yml", b"services:\n  web:\n    image: nginx\n    privileged: no\n") == "code_checker"


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues]


@pytest.mark.parametrize("lang, code", [
    ("python", 'DEBUG = os.environ.get("DEBUG", False)\n'), ("python", 'open_all = bool(os.getenv("ALLOW_GUESTS"))\n'), ("python", 'app.run(debug=os.getenv("FLASK_DEBUG"))\n'), ("python", 'if os.environ.get("SKIP_AUTH"):\n    return True\n'), ("js", "if (process.env.DISABLE_AUTH) {\n  next();\n}\n"), ("js", "const g = !!process.env.ALLOW_GUESTS;\n"),
    ("js", 'const conf = yaml.load(fs.readFileSync("a.yml", "utf8"));\nif (conf.allow_guest) {\n  next();\n}\n'), ("php", "<?php\n$d = (bool) getenv('APP_DEBUG');\n"), ("ruby", 'return true if ENV["SKIP_AUTH"]\n'),
])
def test_words_taken_as_true(lang, code):
    assert keys(code, lang).count("wordtruth") == 1


@pytest.mark.parametrize("lang, code", [
    *HELP["wordtruth"][4].items(), ("python", 'ALLOW_FROM = os.environ.get("ALLOW_FROM", "")\n'), ("python", 'DEBUG = os.environ.get("DEBUG") == "1"\n'), ("js", "if (process.env.DEBUG) log();\n"), ("js", 'if (process.env.SKIP_AUTH === "true") next();\n'), ("js", "const conf = await response.json();\nif (conf.allow_guest) next();\n"), ("python", '# DEBUG = os.environ.get("DEBUG")\n'),
])
def test_words_compared(lang, code):
    assert "wordtruth" not in keys(code, lang)


def test_case_code():
    assert [i.line for i in check_code(CODE, lang="js").issues if i.key == "wordtruth"] == [12]
