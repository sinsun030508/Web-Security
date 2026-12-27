"""보낼 노트북과 Postman 모음, 환경 변수를 통째로 내보내는 코드 검사."""

import io
import json

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study128 import BOOK, WORD
from lab.code_base import HELP
from lab.code_check import check_code
from lab.key_tool import letters
from lab.note_clean import clean_note
from lab.note_tool import book_text, cell, failed, look_note, printed, sample_book, sample_postman, table

KEY, WORD2, LONG = letters(32, 1), letters(14, 2), letters(44, 3)


def titles(text):
    return {f.title: f.severity for f in look_note(text).findings}


@pytest.mark.parametrize("one", [
    cell(f'api_key = "{KEY}"'), cell(f'os.environ["SLACK_TOKEN"]="{KEY}"'), cell(f"headers = {{'Authorization': 'Bearer {KEY}'}}"), cell(f"%env OPENAI_TOKEN={KEY}"), cell(f"!run --password={KEY} --user a"), cell(f'client_secret: str = "{KEY}"'),
    cell("1", printed(f"{{'x-api-key': '{KEY}'}}\n")), cell("1", printed(f"env: API_TOKEN={KEY}\n")), cell("1", failed("E", f"postgresql://a:{KEY}@db.example/x")),
    cell("1", failed("E", "x", f"\x1b[31mpassword\x1b[39m=\x1b[32m\"\x1b[39m\x1b[32m{KEY[:9]}\x1b[39m{KEY[9:]}\"")), cell("1", table([("이름", "token"), ("a", KEY)])), {"cell_type": "markdown", "metadata": {}, "source": f"export API_KEY={KEY}"},
])
def test_values_are_hidden(one):
    done, work, kind, _node = clean_note(book_text([one]))
    assert KEY not in done and KEY not in str(look_note(book_text([one]))) and "REDACTED-" in done and kind == "notebook"
    assert len(json.loads(done)["cells"]) == 1 and clean_note(done)[1].hits == []


def test_same_value_elsewhere():
    done = clean_note(book_text([cell(f'token = "{KEY}"'), cell("show()", printed(f"sent {KEY} to the server\n"))]))[0]
    assert KEY not in done and done.count("REDACTED-TOKEN-1") == 2


@pytest.mark.parametrize("code", ['password = "password"', 'token = "<YOUR_TOKEN>"', 'api_key = "your-api-key-1234"', 'api_key="sk-..."', 'password = os.environ["DB_PASSWORD"]', 'tokenizer = "bert-base-uncased"', 'auth="basic"', 'sort_key = "2029-01-01"', 'token = "{{token}}"', 'API_KEY = "MY_API_KEY_1"'])
def test_placeholders_are_quiet(code):
    look = look_note(book_text([cell(code)]))
    assert look.findings == [] and look.rows == []


def test_places():
    assert titles(BOOK)["코드에는 없는데 출력에 남은 비밀 값"] == "높음" and WORD not in str(look_note(BOOK)) and WORD in BOOK
    assert titles(book_text([cell(f'token = "{KEY}"', printed(KEY))])) == {"셀에 그대로 적은 비밀 값": "높음"}
    book = titles(sample_book())
    assert {"환경 변수를 통째로 찍은 출력", "사람의 정보로 보이는 표가 출력에 있음", "내 컴퓨터의 폴더 이름이 들어 있음"} <= set(book)
    assert set(titles(sample_postman())) == {"변수와 스크립트에 든 비밀 값", "저장해 둔 예제 응답에 남은 비밀 값", "요청에 그대로 적은 비밀 값"}


def test_without_outputs():
    book = json.loads(clean_note(sample_book(), outputs=False)[0])
    assert all(c["outputs"] == [] and c["execution_count"] is None for c in book["cells"]) and "가온" not in str(book)
    old = json.dumps({"nbformat": 3, "worksheets": [{"cells": [{"cell_type": "code", "input": [f'token = "{KEY}"'], "prompt_number": 3, "outputs": [{"output_type": "pyout", "text": ["1"], "png": "aaaa"}]}]}], "metadata": {"signature": "sha256:" + "a1" * 32}})
    done = clean_note(old, outputs=False)[0]
    assert KEY not in done and "sha256" not in done and look_note(old).facts[1] == ("셀", "1개")


def test_hidden_cells_of_colab():
    one = {**cell("1"), "metadata": {"executionInfo": {"user": {"displayName": "박나래", "userId": "0123456789"}}}}
    text = book_text([one])
    assert "코랩이 적어 둔, 실행한 사람의 이름" in titles(text) and "박나래" not in clean_note(text)[0]


def test_folder_names():
    done = clean_note(book_text([cell("1", printed("/Users/narae.kim/work/a.py C:\\\\Users\\\\narae\\\\b /home/jovyan/c /home/user/d\n"))]))[0]
    assert "narae" not in done and "/Users/user/work/a.py" in done and "/home/jovyan/c" in done


@pytest.mark.parametrize("item", [
    {"request": {"header": [{"key": "X-Api-Key", "value": KEY}]}}, {"request": {"url": {"raw": f"https://a.example/x?access_token={KEY}", "query": [{"key": "access_token", "value": KEY}]}}}, {"request": f"https://a.example/x?token={KEY}"},
    {"request": {"auth": {"type": "apikey", "apikey": [{"key": "value", "value": KEY}, {"key": "key", "value": "X-Key"}]}}}, {"request": {"auth": {"type": "awsv4", "awsv4": [{"key": "secretKey", "value": KEY}]}}}, {"request": {"auth": {"type": "bearer", "bearer": {"token": KEY}}}},
    {"request": {"body": {"mode": "raw", "raw": json.dumps({"password": KEY})}}}, {"request": {"body": {"mode": "urlencoded", "urlencoded": [{"key": "password", "value": KEY}]}}}, {"event": [{"listen": "test", "script": {"exec": ["const a = 1;", f'pm.environment.set("x"); var token = "{KEY}";']}}], "request": {}},
    {"request": {}, "response": [{"body": json.dumps({"access_token": KEY}), "cookie": [{"name": "sid", "value": LONG}], "header": [{"key": "Set-Cookie", "value": f"sid={LONG}; Path=/"}]}]},
])
def test_postman(item):
    text = json.dumps({"info": {"_postman_id": "1", "name": "a"}, "item": [{"name": "폴더", "item": [{"name": "하나", **item}]}]})
    done, work, kind, _node = clean_note(text)
    assert KEY not in done and LONG not in done and kind == "collection" and {h.entry for h in work.hits} == {1}
    assert clean_note(json.dumps({"collection": json.loads(text)}))[2] == "collection" and tool_for_text(text) == "note_tool"


def test_environment():
    text = json.dumps({"name": "운영", "values": [{"key": "base", "value": "https://a.example", "type": "default"}, {"key": "plain", "value": "word word", "type": "secret"}, {"key": "token", "value": "{{other}}"}], "_postman_variable_scope": "environment"})
    look = look_note(text)
    assert [r[1] for r in look.rows] == ["plain"] and "word word" not in clean_note(text)[0] and look.facts[1] == ("변수", "3개")


@pytest.mark.parametrize("text", ["", "안녕", "{}", "[]", '{"cells": 1, "nbformat": 4}', '{"log": {"entries": []}}', '{"info": {}, "item": 1}'])
def test_refused(text):
    with pytest.raises(ValueError):
        look_note(text)


def test_guessing():
    assert tool_for_text(BOOK) == tool_for_text(sample_postman()) == "note_tool"
    assert tool_for_file("a.ipynb", BOOK.encode()) == tool_for_file("a.json", sample_postman().encode()) == "note_tool"
    assert tool_for_text('{"cells": [1, 2]}') != "note_tool" and tool_for_file("a.json", b'{"item": 1}') != "note_tool"


def test_page():
    client = create_app(progress_path=None).test_client()
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/notebook", data={"csrf_token": "t", "sample": "book"}).text
    assert "코드에는 없는데 출력에 남은 비밀 값" in page
    back = client.post("/tools/notebook", data={"csrf_token": "t", "make": "bare", "file": (io.BytesIO(BOOK.encode()), "a.ipynb")})
    assert back.headers["Content-Disposition"].endswith("cleaned.ipynb") and WORD not in back.text and json.loads(back.text)["cells"][1]["outputs"] == []
    assert "아닙니다" in client.post("/tools/notebook", data={"csrf_token": "t", "text": "안녕"}).text


def lines(code, lang):
    return [(i.line, i.severity) for i in check_code(code, lang=lang).issues if i.key == "envdump"]


@pytest.mark.parametrize("lang,code,want", [
    ("python", "print(os.environ)", "중간"), ("python", "logger.info('env: %s', dict(os.environ))", "중간"), ("python", "x = jsonify(env=dict(os.environ))", "높음"), ("python", "x = JsonResponse(dict(os.environ))", "높음"), ("python", "print(json.dumps(dict(os.environ)))", "중간"),
    ("js", "console.log(process.env);", "중간"), ("js", "console.log('env', process.env);", "중간"), ("js", "res.json(process.env);", "높음"), ("js", "res.json({ env: process.env });", "높음"), ("js", "res.send(JSON.stringify(process.env));", "높음"), ("js", "new DefinePlugin({ 'process.env': JSON.stringify(process.env) });", "높음"), ("js", "const x = { define: { 'process.env': process.env } };", "높음"),
    ("php", "<?php var_dump($_ENV);", "높음"), ("php", "<?php echo json_encode(getenv());", "높음"), ("php", "<?php error_log(print_r(getenv(), true));", "높음"), ("java", "return ResponseEntity.ok(System.getenv());", "높음"), ("java", "log.info(\"env {}\", System.getenv());", "중간"), ("kotlin", "println(System.getenv())", "중간"),
    ("cs", "return Ok(Environment.GetEnvironmentVariables());", "높음"), ("ruby", "render json: ENV.to_h", "높음"), ("ruby", "puts ENV.inspect", "중간"), ("go", "json.NewEncoder(w).Encode(os.Environ())", "높음"), ("go", "log.Println(os.Environ())", "중간"),
])
def test_envdump(lang, code, want):
    assert lines(code, lang) == [(1, want)]


@pytest.mark.parametrize("lang,code", [
    ("python", "print(os.environ['HOME'])"), ("python", "print(os.environ.get('HOME'))"), ("python", "subprocess.run(cmd, env=dict(os.environ))"), ("python", "# print(os.environ)"), ("js", "spawn(cmd, { env: process.env });"), ("js", "console.log(process.env.NODE_ENV);"), ("js", "'process.env': {},"), ("js", "'process.env': JSON.stringify(env),"),
    ("js", "const env = loadEnv(mode, root, 'VITE_');\nexport default { define: { 'process.env': env } };"), ("php", "<?php var_dump($_ENV['A']);"), ("java", "log.info(System.getenv(\"HOME\"));"), ("ruby", "puts ENV['HOME']"), ("go", "cmd.Env = append(os.Environ(), \"A=1\")"), ("go", "fmt.Println(len(os.Environ()))"),
])
def test_envdump_quiet(lang, code):
    assert lines(code, lang) == []


def test_loadenv_of_everything():
    assert lines("const env = loadEnv(mode, process.cwd(), '');\nexport default { define: {\n  'process.env': env,\n} };", "js") == [(3, "높음")]


def test_help_examples_are_quiet():
    for lang, good in HELP["envdump"][4].items():
        assert lines(good, lang) == []
