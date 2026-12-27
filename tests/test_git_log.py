"""git 커밋 기록 살펴보기와 개수를 요청이 정하는 코드 검사를 확인한다. 기록의 모양은 진짜 git 2.43의 출력에서 옮긴 것이다."""

import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study112 import tool_log
from lab.code_base import HELP
from lab.code_check import check_code
from lab.git_log import as_text, covered, is_git_log, look_git, near, numbered, read_commits, sample_git, written

SPOKEN = """\
commit 95e3f41679686afd0aa9a901d216f4cf573d1ef4 (tag: v2, tag: v1)
Good "git" signature with ED25519 key SHA256:i2uUZ/iYTqNlkG7ICtWl4WYNCh/BnHo2JTZ0MxtHUoY
No principal matched.
Author: 소담 <sodam@tools.example>
Date:   Thu Jan 4 10:00:00 2029 +0900

    otherkey

M\ta.txt

commit d8178dc68a3abcd089ca43af78bfd907a21004d5
Author: 소담 <sodam@tools.example>
Date:   Wed Jan 3 10:00:00 2029 +0900

    unsigned

M\ta.txt

commit c23060fab7f30cf09fad2f186e9b3eabd211fba9 (bad)
Could not verify signature.
Signature verification failed: incorrect signature
Author: 소담 <sodam@tools.example>
Date:   Tue Jan 2 10:00:00 2029 +0900

    secnod

M\ta.txt

commit 0722a7612a9a5099c4d23486f0bbde760fa5c415
Good "git" signature for sodam@tools.example with ED25519 key SHA256:pQEaFzVfCZ8sd4datMR4MEeA5XjPZZiMllUV9jK7Hj0
Author:     소담 <sodam@tools.example>
AuthorDate: Tue Jan 2 10:00:00 2029 +0900
Commit:     소담 <sodam@tools.example>
CommitDate: Tue Jan 2 11:00:00 2029 +0900

    second

    M\t본문에 적힌 글
A\t.github/workflows/ci.yml
"""
FETCH = """\
From /tmp/up
 + 95e3f41...f1a5971 main       -> origin/main  (forced update)
 * [new branch]      bad        -> origin/bad
 ! [rejected]        v1         -> v1  (would clobber existing tag)
 t [tag update]      v2         -> v2
 * [new tag]         v3         -> v3
   dc10268..a0449f4  docs       -> origin/docs
 + 1111111...2222222 my/work    -> origin/my/work  (forced update)
"""


def titles(text):
    return {f.title: f.severity for f in look_git(text).findings}


def people(n=14, sign="G k", mail="sodam@tools.example", **more):
    return [(numbered(i), "한소담", mail, f"2029-01-{i + 2:02}T10:00:00+09:00", sign, f"화면 {i}", ["M\tsrc/a.py"]) for i in range(n)]


def test_real_shapes():
    commits, _ = read_commits(SPOKEN)
    assert [c.sign for c in commits] == ["U", "N", "B", "G"]
    assert commits[0].refs == "tag: v2, tag: v1" and commits[3].done - commits[3].at == 3600
    assert commits[3].subject == "second" and commits[3].files == [("A", ".github/workflows/ci.yml")]
    assert titles(SPOKEN) == {"서명이 커밋의 내용과 맞지 않음": "높음", "확인된 열쇠를 쓰던 사람이 모르는 열쇠로 서명함": "중간"}


def test_moved_refs():
    looked = look_git(FETCH)
    assert [(f.severity, len(f.frames)) for f in looked.findings] == [("높음", 2), ("중간", 1), ("낮음", 1)]
    assert len(looked.moved) == 4 and looked.commits == 0


def test_sample_finds_every_kind():
    found = titles(sample_git())
    assert len(found) == 6 and "늘 쓰던 메일과 한 글자만 다른 메일로 쓴 커밋" in found


@pytest.mark.parametrize("row, title", [
    (("한소담", "sodam@tools.example", "N ", "화면", ["M\ta.py"]), "늘 서명하던 사람의 서명 없는 커밋"), (("한소담", "sodam@tools.example", "B ", "화면", []), "서명이 커밋의 내용과 맞지 않음"),
    (("한소담", "sodam@tools.example", "R k", "화면", []), "취소한 열쇠로 서명한 커밋"), (("한소담", "sodam@too1s.example", "G k", "화면", []), "늘 쓰던 메일과 한 글자만 다른 메일로 쓴 커밋"),
    (("새사람", "new@b.example", "G k", "화면", ["M\t.npmrc"]), "처음 보는 메일의 첫 커밋이 저절로 도는 파일을 바꿈"), (("한소담", "sodam@tools.example", "G k", "오타 고침", ["M\t.husky/pre-commit"]), "글만 고쳤다는 커밋이 저절로 도는 파일을 바꿈"),
    (("한소담", "sodam@tools.example", "G k", "docs: typo", ["M\tMakefile"]), "글만 고쳤다는 커밋이 짓는 파일을 바꿈"), (("한소담", "sodam@tools.example", "G k", "시험", ["A\ttests/a.xz", "M\tm4/x.m4"]), "읽을 수 없는 시험 파일과 짓는 파일을 함께 바꿈"),
])
def test_one_odd_commit(row, title):
    rows = people()
    assert titles(written(rows)) == {}
    name, mail, sign, subject, files = row
    assert list(titles(written([*rows, (numbered(99), name, mail, "2029-01-20T10:00:00+09:00", sign, subject, files)]))) == [title]


def test_ordinary_work_is_quiet():
    rows = people(sign="N ")
    rows += [(numbered(50), "한소담", "sodam@home.example", "2029-01-20T10:00:00+09:00", "N ", "docs: 설명", ["M\tREADME.md"]), (numbered(51), "dependabot[bot]", "bot@x.example", "2029-01-21T10:00:00+09:00", "N ", "bump", ["M\t.github/workflows/a.yml"]),
             (numbered(52), "한소담", "sodam@tools.example", "2029-01-22T10:00:00+09:00", "N ", "배포를 나눔", ["M\t.github/workflows/a.yml"])]
    assert titles(written(rows)) == {}


@pytest.mark.parametrize("a, b, place", [("a@tools.example", "a@too1s.example", "도메인"), ("a@tools.example", "a@home.example", ""), ("sodamhan@a.example", "sodamham@a.example", "@ 앞의 이름"), ("kim@a.example", "kin@a.example", ""), ("12345678+a@users.noreply.github.com", "12345678+b@users.noreply.github.com", ""), ("a@tools.example", "a@tools.examples", "도메인")])
def test_near_mail(a, b, place):
    assert near(a, b) == place


def test_mail_is_covered():
    assert covered("sodam@tools.example") == "s****@tools.example" and covered("엉뚱한 글") == "****"
    assert "sodam@" not in as_text(look_git(sample_git()))


def test_notes_tell_what_is_missing():
    plain = "commit " + "a" * 40 + "\nAuthor: 소담 <a@b.example>\nDate:   Thu Jan 4 10:00:00 2029 +0900\n\n    글\n"
    notes = " ".join(look_git(plain).notes)
    assert "서명을 확인한 결과가 없어" in notes and "--name-status" in notes and "git fetch" in notes


def test_known_by_any_tool():
    for text in (SPOKEN, FETCH, sample_git(), tool_log()):
        assert tool_for_text(text) == "git_log" and tool_for_file("commits.txt", text.encode()) == "git_log"
    assert not is_git_log("commit 하고 push 했어요\nauthor 소담") and not is_git_log("a -> b")


def test_long_input_is_quick():
    for text in ("commit " + "a" * 40 + "\n" + "author " + "x " * 200_000, ("commit " + "a" * 40 + "\nsubject x\n" + "M\ttests/" + "a/" * 200 + "\n") * 5000, (" + aaaaaaa...bbbbbbb " + " " * 300 + "->\n") * 20_000, "docs" * 100_000):
        start = time.perf_counter()
        try:
            look_git(text)
        except ValueError:
            pass
        assert time.perf_counter() - start < 4


def test_screen():
    client = create_app(progress_path=None).test_client()
    assert client.get("/logs/git").status_code == 200
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/logs/git", data={"csrf_token": "t", "sample": "1"}).text
    assert "sev-높음" in page and "움직인 태그와 가지" in page and "s****@too1s.example" in page
    assert "커밋이나" in client.post("/logs/git", data={"csrf_token": "t", "text": "안녕"}).text
    assert client.post("/logs/git", data={"csrf_token": "t", "text": sample_git(), "format": "txt"}).content_type.startswith("text/plain")


def limits(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.title == HELP["nolimit"][0]]


@pytest.mark.parametrize("lang, code, lines", [
    ("js", "const limit = req.query.limit;\nconst r = await Post.find().limit(Number(limit));", [2]), ("js", "app.get('/', (req) => Post.find().limit(+req.query.limit))", [1]), ("js", "const n = parseInt(req.query.limit) || 20\nprisma.x.findMany({ take: n })", [2]),
    ("js", "const size = req.query.size\nconst r = await db.query('SELECT a FROM b LIMIT $1', [size])", [2]), ("python", "n = request.args.get('limit', 20, type=int)\nrows = db.execute('SELECT * FROM a LIMIT ?', (n,))", [2]),
    ("python", "p = q.paginate(page=page, per_page=request.args.get('per_page', 20, type=int))", [1]), ("php", "<?php\nreturn Post::paginate($request->input('per_page', 20));", [2]), ("php", "<?php\n$n = $request->integer('per_page');\nreturn Post::query()->paginate($n);", [3]),
    ("ruby", "Post.limit(params[:limit])", [1]), ("ruby", "n = params[:per_page].to_i\nPost.page(1).per(n)", [2]), ("go", "\tlimit, _ := strconv.Atoi(r.URL.Query().Get(\"limit\"))\n\tdb.Limit(limit).Find(&x)", [2]),
])
def test_limit_from_request(lang, code, lines):
    assert limits(code, lang) == lines


@pytest.mark.parametrize("lang, code", [
    *HELP["nolimit"][4].items(), ("js", "let limit = parseInt(req.query.limit)\nif (limit > 50) limit = 50\ndb.x.findMany({ take: limit })"), ("python", "p = q.paginate(page=page, per_page=request.args.get('per_page', 20, type=int), max_per_page=100)"),
    ("php", "<?php\n$request->validate(['size' => 'integer|max:50']);\nreturn Post::limit($request->size)->get();"), ("php", "<?php\n$n = min((int)$_GET['limit'], 50);\n$q = \"SELECT * FROM a LIMIT $n\";"), ("ruby", "n = [params[:limit].to_i, 50].min\nPost.limit(n)"), ("go", "\tlimit, _ := strconv.Atoi(c.Query(\"limit\"))\n\tif limit > 100 {\n\t\tlimit = 100\n\t}\n\tdb.Limit(limit).Find(&x)"), ("js", "const limit = 20;\nPost.find().limit(limit)"),
])
def test_limit_with_a_ceiling(lang, code):
    assert limits(code, lang) == []


@pytest.mark.parametrize("right, bad", [("max(1, (int) ($_GET['n'] ?? 1))", False), ("min(max((int) $_GET['n'], 1), 9)", False), ("max($_GET['n'], 1)", True), ("max((int) $_GET['m'], $_GET['n'])", True)])
def test_numbers_in_sql(right, bad):
    found = check_code(f"<?php\n$n = {right};\n$from = ($n - 1) * $n;\n$pdo->query(\"SELECT a FROM b WHERE c = $n OFFSET $from\");\n", "php").issues
    assert any("SQL" in i.title for i in found) == bad
