"""러스트 서버 코드 검사."""

import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code

HEAD = "#[derive(Deserialize)]\nstruct Ask { name: String, page: i64 }\n"


def found(text, name="a.rs"):
    result = check_code(text, name)
    assert not result.error and result.lang == "rust"
    return [(i.key, i.severity) for i in sorted(result.issues, key=lambda i: i.line)]


def handler(body, given="Query(q): Query<Ask>"):
    return f"{HEAD}async fn show(State(db): State<PgPool>, {given}) -> Answer {{\n    {body}\n}}\n"


@pytest.mark.parametrize("body, key", [
    ('sqlx::query(&format!("SELECT * FROM a WHERE b = \'{}\'", q.name)).fetch_all(&db).await', "sqli"), ('sqlx::query(&format!("SELECT * FROM a LIMIT {}", q.page)).fetch_all(&db).await', ""), ('sqlx::query("SELECT * FROM a WHERE b = $1").bind(&q.name).fetch_all(&db).await', ""),
    ('let mut sql = String::from("SELECT * FROM a WHERE b = ");\n    sql.push_str(&q.name);\n    sqlx::raw_sql(&sql).execute(&db).await', "sqli"), ('sqlx::query!("SELECT * FROM a WHERE b = $1", q.name).fetch_all(&db).await', ""),
    ('let name = q.name;\n    let sql = format!("DELETE FROM a WHERE b = {name}");\n    db.execute(&sql, &[]).await', "sqli"), ('let order = match q.name.as_str() { "a" => "a", _ => "b" };\n    sqlx::query(&format!("SELECT * FROM a ORDER BY {order}")).fetch_all(&db).await', ""),
    ('Command::new("sh").arg("-c").arg(format!("ping {}", q.name)).output()', "cmdi"), ('Command::new("ping").arg(&q.name).output()', ""), ("Command::new(&q.name).output()", "cmdi"),
    ('std::fs::read_to_string(Path::new("files").join(&q.name))', "traversal"), ('let name = Path::new(&q.name).file_name().unwrap();\n    std::fs::read_to_string(Path::new("files").join(name))', ""), ('std::fs::read_to_string("files/a.txt")', ""),
    ('Html(format!("<b>{}</b>", q.name))', "xss"), ('Html(format!("<b>{}</b>", html_escape::encode_text(&q.name)))', ""), ('Html(format!("<b>{}</b>", q.name.len()))', ""), ('HttpResponse::Ok().content_type("text/html").body(format!("<b>{}</b>", q.name))', "xss"),
    ("Redirect::to(&q.name)", "redirect"), ('Redirect::to(&format!("/user/{}", q.name))', ""), ('if !q.name.starts_with("/a") { return no(); }\n    Redirect::to(&q.name)', ""), ("reqwest::get(&q.name).await", "ssrf"), ('reqwest::get(format!("https://a.example/{}", q.name)).await', ""),
    ('reqwest::get(*ALLOWED.get(q.name.as_str()).unwrap()).await', ""), ('// Html(format!("<b>{}</b>", q.name))', ""), ('let text = "Html(format!(q.name))";', ""),
])
def test_handler(body, key):
    assert found(handler(body)) == ([(key, "높음")] if key else [])


@pytest.mark.parametrize("given, bad", [
    ("Path(name): Path<String>", True), ("Path(name): Path<Uuid>", False), ("Path((id, name)): Path<(i64, String)>", True), ("Path((name, id)): Path<(i64, String)>", False), ("name: web::Path<String>", True), ("name: &Path", False), ("name: &str", False),
])
def test_what_comes_from_the_request(given, bad):
    assert found(handler('fs::read_to_string(format!("files/{name}"))', given)) == ([("traversal", "높음")] if bad else [])


def test_rocket_multipart_and_calls_between_functions():
    assert found('#[get("/a/<name>")]\nfn a(name: &str) -> RawHtml<String> {\n    RawHtml(format!("{}", name))\n}\n') == [("xss", "높음")]
    assert found('#[get("/a/<file..>")]\nasync fn a(file: PathBuf) -> Option<NamedFile> {\n    NamedFile::open(Path::new("static").join(file)).await.ok()\n}\n') == []
    assert found('async fn up(mut form: Multipart) {\n    let field = form.next_field().await.unwrap().unwrap();\n    let name = field.file_name().unwrap().to_string();\n    fs::write(format!("up/{name}"), b"").unwrap();\n}\n') == [("upload", "높음")]
    assert found(handler("load(&q.name).await") + "async fn load(url: &str) -> String {\n    reqwest::get(url).await.unwrap().text().await.unwrap()\n}\n") == [("ssrf", "높음")]


@pytest.mark.parametrize("row, issue", [
    ('const JWT_SECRET: &str = "pX93kd02ks";', ("secret", "높음")), ('const JWT_SECRET: &str = "JWT_SECRET";', None), ('fn a() { let k = EncodingKey::from_secret(b"pX93kd02ks"); }', ("secret", "높음")),
    ("fn a() { let c = Client::builder().danger_accept_invalid_certs(true); }", ("tls", "높음")), ("fn a() { let c = Client::builder().danger_accept_invalid_certs(false); }", None), ("fn a() { let c = CorsLayer::very_permissive(); }", ("cors", "중간")),
    ("fn a() { let h = md5::compute(password); }", ("storage", "중간")), ("fn a() { let h = md5::compute(bytes); }", None), ("fn a() { let token = fastrand::u64(..); }", ("token", "중간")), ("fn a() { let token = rand::rng().random::<u64>(); }", None),
    ("fn a() { let s = Schema::build(Query, Mutation, EmptySubscription).finish(); }", ("gqldepth", "낮음")), ("fn a() { let s = Schema::build(Query, Mutation, EmptySubscription).limit_depth(5).finish(); }", None),
    ("fn a() { let d = dangerous::insecure_decode::<Claims>(&token); }", ("jwt", "중간")), ('#[cfg(test)]\nmod tests {\n    fn a() { let password = "pX93kd02ks"; }\n}', None),
])
def test_settings(row, issue):
    assert found(row + "\n") == ([issue] if issue else [])


def test_sample_broken_and_large_files():
    assert tool_for_text(SAMPLES["rust"]) == "code_checker" and check_code(SAMPLES["rust"]).lang == "rust"
    issues = check_code(SAMPLES["rust"]).issues
    assert [i.key for i in sorted(issues, key=lambda i: i.line)] == ["secret", "sqli", "xss", "traversal", "cmdi", "tls", "ssrf"] and all(i.good and i.why for i in issues) and "3f9c1e77" not in " ".join(i.source for i in issues)
    dice, text = random.Random(12), SAMPLES["rust"] + handler('Html(format!("{}", q.name))')
    for _ in range(150):
        a, b = sorted(dice.randrange(len(text)) for _ in range(2))
        check_code(text[:a] + text[b:], "a.rs")
    for piece in ('"', "'", "/*", "(", "{", "r#\"", "fn a(", "fn a() {}\n", "let a = ", "let a = q.name;\n", 'format!("{', 'Html(format!("{}", q.name));\n', "Html(", "a.b(", "a::", "&", "[", "Query<", "#[get(", "match q ", "sqlx::query(&s);\n", "struct A {", "q.name.len() "):
        start = time.time()
        check_code(handler("a();") + piece * (200_000 // len(piece)), "a.rs")
        check_code(handler(piece * (200_000 // len(piece))), "a.rs")
        assert time.time() - start < 10, piece
