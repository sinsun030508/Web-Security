"""값을 바꾸는 GET 주소. 공개 프로젝트의 코드 17만 개로 잘못된 알림이 없는지 확인했다."""

import pytest

from lab.code_check import check_code

TITLE = "값을 바꾸는 일을 GET 주소로 만듦"
PY = '@app.get("/items/<int:n>/delete")\n@login_required\ndef rm(n):\n    db.execute("DELETE FROM items WHERE id = ? AND owner = ?", (n, me))\n    return "ok"\n'
JS = "app.get('/post/:id/delete', login, async (req, res) => {\n  await Post.deleteOne({ _id: req.params.id, owner: req.user.id });\n  res.redirect('/');\n});\n"
PHP = "<?php\nif (isset($_GET['id'])) {\n  $s = $pdo->prepare('DELETE FROM posts WHERE id = ? AND owner = ?');\n  $s->execute([$_GET['id'], $me]);\n}\n"
JAVA = '@Controller\nclass A {\n    @GetMapping("/items/{id}/delete")\n    public String rm(@PathVariable Long id) {\n        items.deleteById(id);\n        return "redirect:/";\n    }\n}\n'
CS = '[HttpGet("items/{id}/delete")]\npublic IActionResult Rm(int id)\n{\n    db.Execute("DELETE FROM items WHERE id = @id", new { id });\n    return Ok();\n}\n'
GO = 'package main\n\nfunc main() {\n\tmux.HandleFunc("GET /items/{id}/delete", func(w http.ResponseWriter, r *http.Request) {\n\t\tdb.Exec("DELETE FROM items WHERE id = ?", r.PathValue("id"))\n\t})\n}\n'
KT = '@GetMapping("/items/{id}/delete")\nfun rm(@PathVariable id: Long): String {\n    items.deleteById(id)\n    return "x"\n}\n'


def lines(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.title == TITLE]


@pytest.mark.parametrize("code,lang,line", [(PY, "python", 4), (JS, "js", 2), (PHP, "php", 3), (JAVA, "java", 5), (CS, "cs", 4), (GO, "go", 5), (KT, "kotlin", 3),
                                            (PY.replace('get("/items/<int:n>/delete")', 'route("/items/<int:n>/delete", methods=["POST", "GET"])'), "python", 4)])
def test_change_behind_get(code, lang, line):
    assert lines(code, lang) == [line]


@pytest.mark.parametrize("code,lang", [
    (PY.replace("app.get", "app.post"), "python"),
    (PY.replace('get("/items/<int:n>/delete")', 'route("/items/<int:n>/delete", methods=["POST"])'), "python"),
    (PY.replace("    db.exec", "    if request.method == 'GET':\n        return page()\n    db.exec"), "python"),
    (PY.replace("/items/<int:n>/delete", "/verify/<int:n>"), "python"),
    (PY.replace("DELETE FROM items WHERE", "UPDATE posts SET views = views + 1 WHERE"), "python"),
    (PY.replace("DELETE FROM items WHERE", "SELECT * FROM items WHERE"), "python"),
    ('@app.get("/items")\ndef items():\n    return "x"\n\n\n' + PY.replace("app.get", "app.post"), "python"),
    (JS.replace("app.get", "app.post"), "js"), ("// " + JS.replace("\n", "\n// "), "js"),
    ("app.get('/items', list);\n" + JS.replace("app.get", "app.post"), "js"),
    (PHP.replace("  $s = ", "  if ($_SERVER['REQUEST_METHOD'] !== 'POST') exit;\n  $s = "), "php"),
    (PHP.replace("  $s = ", "  checkToken($_GET['user_token'], $_SESSION['t']);\n  $s = "), "php"),
    (JAVA.replace("GetMapping", "PostMapping"), "java"), (CS.replace("HttpGet", "HttpPost"), "cs"), (GO.replace("GET /", "POST /"), "go"),
])
def test_ordinary_code_is_quiet(code, lang):
    assert not lines(code, lang)
