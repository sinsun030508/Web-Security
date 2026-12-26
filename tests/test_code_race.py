"""확인과 바꾸기 사이의 틈, 고치기 전과 뒤 견주기, 명령의 JSON과 끝나는 값."""

import json
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import code_check
from lab.code_check import check_code
from lab.code_compare import EXAMPLES, compare
from lab.code_practice import TASKS
from lab.log_check import analyze_log

READ = 'row = db.execute("SELECT used FROM coupons WHERE id = ?", (n,)).fetchone()\n    if row["used"]:\n        abort(409)\n    '
WRITE = 'db.execute("UPDATE coupons SET used = 1 WHERE id = ?", (n,))'


@pytest.mark.parametrize("body, found", [
    (READ + WRITE, True), (READ + WRITE.replace("id = ?", "id = ? AND used = 0"), False), (WRITE, False), (READ + WRITE.replace("coupons", "orders"), False), (READ.replace("id = ?", "id = ? FOR UPDATE") + WRITE, False),
    (READ + WRITE.replace("used = 1", "seen = 1"), False), ('db.execute("BEGIN IMMEDIATE")\n    ' + READ + WRITE, False), (READ + "# " + WRITE, False), (READ.replace("if row", "x = row").replace(":\n", "\n") + WRITE, False),
    (READ + 'db.execute("""UPDATE coupons SET used = 1\n        WHERE id = ? AND used = 0""", (n,))', False), (READ + "return 1\n\ndef other(n):\n    " + WRITE, False),
    (READ.replace("used", "stock").replace("coupons", "items") + 'db.execute("UPDATE items SET stock = stock - 1 WHERE id = ?", (n,))', True),
])
def test_read_then_write(body, found):
    issues = [i.key for i in check_code(f"def use(n):\n    {body}\n", lang="python").issues]
    assert ("race" in issues) is found


def test_race_in_other_languages_and_large_input():
    js = 'app.post("/use", async (req, res) => {\n  const row = await db.query("SELECT stock FROM items WHERE id = $1", [id]);\n  if (row.stock < 1) return res.sendStatus(409);\n  await db.query("UPDATE items SET stock = stock - 1 WHERE id = $1", [id]);\n});\n'
    issue = next(i for i in check_code(js, lang="js").issues if i.key == "race")
    assert issue.line == 4 and issue.deep == "race" and "rowCount" in issue.good
    for piece in ('"UPDATE a SET used = 1"\n', "UPDATE a SET ", "UPDATE a ", '"SELECT a FROM a" if\n"UPDATE a SET used = 1 "\n', "UPDATE a SET " + "a " * 200):
        start = time.time()
        check_code(piece * (200_000 // len(piece)), lang="js")
        assert time.time() - start < 6, piece


def test_same_second_in_the_log():
    row = '203.0.113.9 - - [20/Mar/2027:22:51:15 +0900] "POST {} HTTP/1.1" {} 1 "-" "a"\n'
    titles = lambda text: [f.title for f in analyze_log(text).findings]  # noqa: E731
    assert any("같은 순간" in t for t in titles(row.format("/coupons/redeem", 302) * 5))
    for quiet in (row.format("/coupons/redeem", 302) * 4, row.format("/collect", 200) * 9, row.format("/coupons/redeem", 409) * 9):
        assert not any("같은 순간" in t for t in titles(quiet))


def test_compare_pairs_moved_and_changed_lines():
    bad = 'def a(n):\n    return db.execute(f"SELECT * FROM a WHERE b = {request.args[\'x\']}")\n'
    look = lambda old, now: compare(check_code(old, lang="python").issues, check_code(now, lang="python").issues)  # noqa: E731
    moved = look(bad, "# 설명\n\n" + bad)
    assert [(o.line, n.line) for o, n in moved.left] == [(2, 4)] and not moved.gone and not moved.new
    changed = look(bad, bad.replace("FROM a", "FROM c"))
    assert len(changed.left) == 1 and not changed.new
    more = look(bad, bad + "def b():\n    return eval(request.args['y'])\n")
    assert [i.key for i in more.new] == ["code"] and len(more.left) == 1
    assert [i.key for i in look(bad, "x = 1\n").gone] == ["sqli"]
    two = look(bad + bad.replace("FROM a", "FROM b"), bad.replace("FROM a", "FROM b"))
    assert [o.source == n.source for o, n in two.left] == [True] and len(two.gone) == 1


def test_compare_page(client):  # noqa: F811
    assert set(EXAMPLES) <= {t.title for t in TASKS} and "/code/compare" in client.get("/code").text
    for name in EXAMPLES:
        assert "찾은 문제를 모두 고쳤습니다" in send(client, "/code/compare", sample=name).text
    page = send(client, "/code/compare", before="x = 1\n", now='eval(request.args["a"])\nDB_PASSWORD = "pX93kd02ks"\n', lang="python").text
    assert "새 문제가 2가지 생겼습니다" in page and "모두 넣어 주세요" in send(client, "/code/compare", before="x").text
    assert "읽지 못했습니다" in send(client, "/code/compare", before="def (", now="x = 1", lang="python").text
    assert "<script>alert" not in send(client, "/code/compare", before="</textarea><script>alert(1)</script>", now="x").text


def test_command_json_baseline_and_exit_code(tmp_path, capsys):
    code, kept = tmp_path / "app.py", tmp_path / "old.json"
    code.write_text('DB_PASSWORD = "pX93kd02ks"\n', "utf-8")
    run = lambda *args: code_check.main([str(a) for a in args])  # noqa: E731
    assert run(tmp_path, "--fail-on", "high") == run(tmp_path, "--fail-on", "낮음") == 2 and run(tmp_path, "--json", kept) == 0
    rows = json.loads(kept.read_text("utf-8"))
    assert [(r["file"], r["line"], r["key"]) for r in rows] == [("app.py", 1, "secret")] and "pX93" not in kept.read_text("utf-8")
    code.write_text('import os\n\nDB_PASSWORD = "pX93kd02ks"\n', "utf-8")
    assert run(tmp_path, "--fail-on", "high", "--baseline", kept) == 0
    code.write_text(code.read_text("utf-8") + 'os.system("ls " + request.args["a"])\n', "utf-8")
    capsys.readouterr()
    assert run(tmp_path, "--fail-on", "high", "--baseline", kept, "--json", "-") == 2
    assert [r["key"] for r in json.loads(capsys.readouterr().out)] == ["cmdi"]
    note = tmp_path / "a.md"
    note.write_text("eval(input())", "utf-8")
    assert run(note, code, "--fail-on", "high") == 2 and run(note, note, "--fail-on", "low") == 0
    kept.write_text("{", "utf-8")
    assert run(tmp_path, "--baseline", kept) == run(tmp_path, "--baseline", tmp_path / "none") == 1


def test_only_adding_is_fine():
    text = "<?php\nfunction gift($pdo) {\n  $b = $pdo->query('SELECT balance FROM wallets WHERE id = 1');\n  if ($b < 5) { return; }\n  $pdo->exec('UPDATE wallets SET %s WHERE id = 2');\n}\n"
    assert not [i for i in check_code(text % "balance = balance + 5", lang="php").issues if i.key == "race"]
    assert [i for i in check_code(text % "balance = 5", lang="php").issues if i.key == "race"]
