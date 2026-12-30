"""폴더와 이름을 언어마다 합치는 규칙과 살펴보기. 기대값은 진짜 Node.js 22, Go 1.27, Java, Ruby 3.3에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study91 import CODE, PAIR
from lab.code_base import HELP
from lab.code_check import check_code
from lab.join_rules import always_in, inside, is_local, node_join, over, ruby_expand, ruby_join, win_node_join, win_node_resolve
from lab.join_tool import SAMPLE, look_join

B, W = "/srv/files", "C:\\srv\\files"


@pytest.mark.parametrize("rule, name, path", [
    (node_join, "/etc/passwd", "/srv/files/etc/passwd"), (node_join, "a/", "/srv/files/a/"), (node_join, "", B), (over, "/etc//passwd/", "/etc/passwd"), (over, "../../../x", "/x"), (always_in, "/../files2", "/srv/files2"),
    (ruby_join, "", "/srv/files/"), (ruby_join, "//a", "/srv/files//a"), (ruby_join, "../a", "/srv/files/../a"), (ruby_expand, "~/x", "(홈 폴더)/x"), (ruby_expand, "~root/x", None), (ruby_expand, "a/~/x", "/srv/files/a/~/x"), (ruby_expand, "..\\x", "/srv/files/..\\x"),
])
def test_linux(rule, name, path):
    assert rule(B, name) == path


@pytest.mark.parametrize("rule, name, path", [
    (win_node_join, "D:\\x", W + "\\D:\\x"), (win_node_join, "..\\..\\x", "C:\\x"), (win_node_join, "a/b/", W + "\\a\\b\\"), (win_node_resolve, "D:\\x", "D:\\x"), (win_node_resolve, "D:x", None), (win_node_resolve, "\\x", "C:\\x"), (win_node_resolve, "c:x", "c:\\srv\\files\\x"),
])
def test_windows(rule, name, path):
    assert rule(W, name) == path


def test_local_and_inside():
    assert is_local("a/../b") and not any(map(is_local, ("", "/a", "a/../../b", "..")))
    assert inside(B, B + "/a") and inside(B, B) and not inside(B, "/srv/files2") and inside("/", "/x") and inside(W, "c:/SRV/files/a", True) and not inside(W, "C:\\srv\\files2", True)


def titles(text):
    return {f.title: f.severity for f in look_join(text).findings}


def stopped(name):
    return [stops for _how, stops, _place, _good in look_join(f"{B}\n{name}").checks]


def test_findings():
    assert titles(SAMPLE) == titles(PAIR) == {"바탕 폴더 밖을 가리킴": "높음", "흔한 확인을 지나감": "높음"}
    assert "`/`로 시작하는 이름이 바탕 폴더를 버림" in titles(f"{B}\n/etc/hosts") and titles(f"{B}\n..\\..\\x") == {"윈도우에서만 밖으로 나감": "높음"} and titles(f"{B}\na/b.txt") == {}
    assert titles(f"{B}\n~/x") == {"루비의 `expand_path`가 홈 폴더로 감": "중간"} and titles(f"{B}\n%2e%2e/x") == {"`%`를 한 번 더 풀면 밖으로 나감": "중간"} and "흔한 확인을 지나감" in titles(f"{B}\n....//....//x")
    # `..` 있음, 한 번 지움, 정리 없이, startswith(base), startswith(base + "/"), basename, IsLocal
    assert stopped("../files-old/a") == [True, False, False, False, True, False, True] and stopped("../../etc/hosts") == [True, False, False, True, True, False, True]
    assert look_join("C:\\srv\\files\n/x").base == "/srv/files"
    for text in ("", "/a", "files\nb", "/a\nb\nc", "/a\nb\tc", "/a\n" + "b" * 301):
        with pytest.raises(ValueError):
            look_join(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/join").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/join", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "/srv/files-old/member.csv" in page and "C:\\srv\\files-old\\member.csv" in page and "지나감, 바탕 밖" in page
    assert tool_for_text(SAMPLE) == tool_for_text(PAIR) == tool_for_file("a.txt", SAMPLE.encode()) == "join_tool"
    assert tool_for_text("/srv/files\nhello.txt") != "join_tool"


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues]


BAD = {
    "python": "full = os.path.realpath(os.path.join(BASE, name))\nif not full.startswith(BASE):\n    abort(403)\n", "js": "const full = path.resolve(ROOT, name);\nif (!full.startsWith(ROOT)) return res.sendStatus(403);\n", "php": "<?php\n$full = realpath($base . '/' . $name);\nif (strpos($full, $base) !== 0) { exit; }\n",
    "go": 'full := filepath.Join(root, name)\nif !strings.HasPrefix(full, root) {\n\treturn\n}\n', "java": "File full = new File(root, name).getCanonicalFile();\nString full2 = new File(root, name).getCanonicalPath();\nif (!full2.startsWith(root)) {\n    throw new BadRequest();\n}\n",
    "kotlin": "val full = root.resolve(name).normalize()\nif (!full.toString().startsWith(root.toString())) throw Bad()\n", "cs": "var full = Path.GetFullPath(Path.Combine(root, name));\nif (!full.StartsWith(root, StringComparison.Ordinal)) return Results.Forbid();\n", "ruby": "full = File.expand_path(name, root)\nreturn head :forbidden unless full.start_with?(root)\n",
}


@pytest.mark.parametrize("lang", BAD)
def test_only_the_start_is_checked(lang):
    assert keys(BAD[lang], lang).count("prefixcheck") == 1 and "prefixcheck" not in keys(HELP["prefixcheck"][4][lang], lang)


@pytest.mark.parametrize("code, lang", [
    ("BASE = os.path.realpath('files') + os.sep\nfull = os.path.realpath(os.path.join(BASE, name))\nif not full.startswith(BASE):\n    abort(403)\n", "python"), ("BASE = '/srv/files/'\nfull = os.path.realpath(BASE + name)\nif not full.startswith(BASE):\n    abort(403)\n", "python"),
    ("full = os.path.realpath(name)\nif full != BASE and not full.startswith(BASE + '/'):\n    abort(403)\n", "python"), ("url = request.path\nif not url.startswith(BASE):\n    abort(403)\n", "python"), ("Path full = root.resolve(name).normalize();\nif (!full.startsWith(root)) throw new Bad();\n", "java"),
])
def test_code_that_is_fine(code, lang):
    assert "prefixcheck" not in keys(code, lang)


def test_case_code():
    assert [i.line for i in check_code(CODE, lang="go").issues] == [21]
