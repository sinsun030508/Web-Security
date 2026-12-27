"""CSV를 라이브러리마다 나누는 규칙과 살펴보기. 기대값은 진짜 파이썬 3.13, Papa Parse 5.7, Go 1.27, PHP 8.3, 루비 csv 3.2.8, Commons CSV 1.14에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study94 import CODE, FILE
from lab.code_base import HELP
from lab.code_check import check_code
from lab.csv_rules import PROGRAMS, Refused, read
from lab.csv_tool import SAMPLE, look_csv

X = "거절"


def everyone(text):
    out = []
    for name in PROGRAMS:
        try:
            out.append(read(name, text))
        except Refused:
            out.append(X)
    return out


TWO = [["a", "b"], ["c", "d"]]


@pytest.mark.parametrize("text, told", [
    ("a,b\r\nc,d", [TWO] * 6), ("a,b\rc,d", [TWO, TWO, [["a", "b\rc", "d"]], [["a", "b\rc", "d"]], TWO, TWO]), ("a;b\nc;d", [[["a;b"], ["c;d"]], TWO, *[[["a;b"], ["c;d"]]] * 4]), ("a,b\nc", [[["a", "b"], ["c"]]] * 2 + [X] + [[["a", "b"], ["c"]]] * 3),
    ('"a\\",b"', [[["a\\", 'b"']], [["a\\", 'b"']], X, [['a\\",b']], X, [["a\\", 'b"']]]), ('"a"b,c', [[["ab", "c"]], [['a"b,c']], X, [["ab", "c"]], X, X]), ('a, "b"', [[["a", ' "b"']], [["a", ' "b"']], X, [["a", "b"]], X, [["a", ' "b"']]]), ('"a" ,b', [[["a ", "b"]], [["a", "b"]], X, [["a ", "b"]], X, [["a", "b"]]]),
    ("\ufeffa,b", [[["\ufeffa", "b"]], [["a", "b"]], *[[["\ufeffa", "b"]]] * 4]), ('"a,b\nc', [[["a,b\nc"]], [["a,b\nc"]], X, [["a,b\nc"]], X, X]), ("a\n\nb", [[["a"], [], ["b"]], [["a"], [""], ["b"]], [["a"], ["b"]], [["a"], [None], ["b"]], [["a"], [], ["b"]], [["a"], ["b"]]]),
    ("a,,", [[["a", "", ""]]] * 4 + [[["a", None, None]], [["a", "", ""]]]), ('"a""b",c', [[['a"b', "c"]]] * 6), ("", [[]] * 6), ('"a\r\nb",c', [[["a\r\nb", "c"]], [["a\r\nb", "c"]], [["a\nb", "c"]], [["a\r\nb", "c"]], [["a\r\nb", "c"]], [["a\r\nb", "c"]]]),
])
def test_how_each_splits(text, told):
    assert everyone(text) == told


def titles(text):
    return {f.title: f.severity for f in look_csv(text).findings}


def test_findings():
    assert set(titles(SAMPLE)) == {'`\\"`에서 칸이 갈림', "칸 수가 다른 줄이 있음", "받는 곳과 거절하는 곳이 갈림"}
    assert titles("a,b\nc,d\n") == {} and titles('a,b\n"c,d",-3\n') == {}
    assert titles("a;b\nc;d") == {"나누는 기호를 다르게 고름": "중간"} and "머리글이 겹침" in titles("a,a\n1,2") and "엑셀이 수식으로 읽는 칸" in titles("a,b\n1,=1+1")
    assert "첫 칸의 이름에 BOM이 붙음" in titles("\ufeffa,b\nc,d") and "`\\r`에서 줄이 갈림" in titles("a,b\rc,d\ne,f")
    looked = look_csv('name,password\na"b,hunter2\n"c\\",x,",hunter3,y"\n')
    assert "hunter2" not in str(looked.rows)
    for text in ("", "hello", "a," * 11_000, "a,b\n" * 501):
        with pytest.raises(ValueError):
            look_csv(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/csv").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/csv", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "fgetcsv" in page
    assert tool_for_text(SAMPLE) == tool_for_text(FILE) == tool_for_file("settle.csv", FILE.encode()) == "csv_tool"
    assert tool_for_text("a,b\nc,d\n") != "csv_tool"


def found(code, lang, key):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == key]


@pytest.mark.parametrize("key, lang, code", [
    ("csvglue", "python", 'out = open("a.csv", "w")\nout.write(f"{name},{memo}\\n")\n'), ("csvglue", "js", 'res.type("text/csv");\nres.send(rows.map((r) => `${r.name},${r.memo}`).join("\\n"));\n'), ("csvglue", "java", 'res.setContentType("text/csv");\nout.println(String.join(",", cells));\n'), ("csvglue", "go", 'w.Header().Set("Content-Type", "text/csv")\nfmt.Fprintln(w, strings.Join(cells, ","))\n'),
    ("csvglue", "php", "<?php header('Content-Type: text/csv');\necho \"{$r['name']},{$r['memo']}\\n\";\n"), ("csvglue", "ruby", 'content_type "text/csv"\nbody rows.map { |r| "#{r.name},#{r.memo}" }.join("\\n")\n'),
    ("csvsplit", "python", 'for line in open("a.csv"):\n    name, grade = line.split(",")\n'), ("csvsplit", "php", "<?php $f = file('a.csv');\nforeach ($f as $line) { $c = explode(',', $line); }\n"),
    ("csvslash", "php", "<?php\nwhile ($r = fgetcsv($file, 0, ',')) {}\n"), ("csvslash", "php", "<?php\nfputcsv($out, [$a, f($b, $c)]);\n"), ("csvslash", "php", "<?php\n$r = str_getcsv($line);\n"),
])
def test_csv_made_by_hand(key, lang, code):
    assert found(code, lang, key) == [2]


@pytest.mark.parametrize("key, lang, code", [
    *[(key, lang, code) for key in ("csvglue", "csvsplit", "csvslash") for lang, code in HELP[key][4].items()], ("csvglue", "python", 'tags = ",".join(tags)\n'), ("csvsplit", "python", 'tags = line.split(",")\n'),
    ("csvslash", "php", "<?php $r = fgetcsv($file, 1000, ',', '\"', '');\n"), ("csvslash", "php", "<?php $r = $this->fgetcsv($file);\n"), ("csvglue", "php", "<?php header('Content-Type: text/csv');\nsend('csv', $a, $b);\n"), ("traversal", "php", "<?php $p = $_FILES['a']['tmp_name'];\n$f = fopen($p, 'r');\n"),
])
def test_csv_made_well(key, lang, code):
    assert found(code, lang, key) == []


def test_case_code():
    assert found(CODE, "php", "csvslash") == [14]
