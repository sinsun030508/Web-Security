"""코틀린(스프링, Ktor)과 안드로이드 앱 코드 검사."""
import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code, suffix

SPRING = '''@RestController
class A(val jdbc: JdbcTemplate, val orders: OrderRepository) {
    @GetMapping("/a")
    fun find(@RequestParam name: String): List<User> =
        jdbc.query("SELECT * FROM users WHERE name = '$name'", mapper)

    @GetMapping("/b")
    fun hi(@RequestParam name: String) = "<b>${name}</b>"

    @GetMapping("/c")
    fun go(@RequestParam next: String): String {
        return "redirect:$next"
    }

    @GetMapping("/orders/{id}")
    fun order(@PathVariable id: Long): Order = orders.findById(id).orElseThrow()

    @PostMapping("/user")
    fun save(@RequestBody user: User) = users.save(user)

    @GetMapping("/f")
    fun file(@RequestParam name: String): Resource {
        val file = File("uploads", name)
        return FileSystemResource(file)
    }

    @GetMapping("/ok")
    fun ok(@RequestParam n: Int, @RequestParam sort: String): Any {
        val col = if (sort in COLUMNS) sort else "id"
        return jdbc.query("SELECT * FROM a ORDER BY $col LIMIT $n", mapper)
    }
    @GetMapping("/fetch")
    fun fetch(@RequestParam url: String) = restTemplate.getForObject(url, String::class.java)
}
'''
KTOR = '''import io.ktor.server.application.*
fun Application.module() {
    routing {
        get("/hi") {
            val name = call.parameters["name"] ?: "x"
            call.respondText("<h1>Hi $name</h1>", ContentType.Text.Html)
        }
        get("/go") { call.respondRedirect(call.request.queryParameters["next"]!!) }
        get("/ok") { call.respondText("Hi ${call.parameters["n"]}") }
        get("/f") {
            val f = call.parameters["f"]!!
            call.respondFile(File("uploads/$f"))
        }
        get("/p") {
            val h = call.receiveParameters()["host"]
            ProcessBuilder("sh", "-c", "ping $h").start()
            transaction { exec("SELECT * FROM t WHERE a = '$h'") }
            client.get("http://$h/a")
        }
        get("/id") { val id = call.parameters["id"]?.toInt(); transaction { exec("SELECT * FROM t WHERE a = $id") } }
    }
}
'''
APP = '''import android.os.Bundle
class LinkActivity : AppCompatActivity() {
    override fun onCreate(state: Bundle?) {
        val url = intent.getStringExtra("url")
        webView.settings.javaScriptEnabled = true
        webView.addJavascriptInterface(Bridge(this), "App")
        webView.loadUrl(url!!)
        intent.data?.getQueryParameter("next")?.let { webView.loadUrl(it) }
        Log.d(TAG, "token=$accessToken")
        prefs.edit().putString("access_token", token).apply()
        val c = db.rawQuery("SELECT * FROM memo WHERE title = '$title'", null)
        val next = intent.getParcelableExtra<Intent>("next")
        startActivity(next)
        openFileOutput("a", MODE_WORLD_READABLE)
    }
    override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) { h.proceed() }
    override fun checkServerTrusted(chain: Array<X509Certificate>, a: String) {}
    val b = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }
}
'''
SAFE_APP = '''import android.os.Bundle
class LinkActivity : AppCompatActivity() {
    override fun onCreate(state: Bundle?) {
        val uri = intent.data
        if (uri?.host == "shop.example") webView.loadUrl(uri.toString())
        Log.d(TAG, "token length ${accessToken.length}")
        val c = db.rawQuery("SELECT * FROM memo WHERE title = ?", arrayOf(title))
        startActivity(Intent(this, B::class.java))
    }
}
'''
JAVA_APP = '''import android.os.Bundle;
public class LinkActivity extends Activity {
    protected void onCreate(Bundle state) {
        String url = getIntent().getStringExtra("url");
        webView.addJavascriptInterface(new Bridge(this), "App");
        webView.loadUrl(url);
        Log.d(TAG, "pw " + password);
        Cursor c = db.rawQuery("SELECT * FROM memo WHERE title = '" + title + "'", null);
        prefs.edit().putString("password", pw).apply();
    }
    public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.proceed(); }
    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {}
    conn.setHostnameVerifier((h, s) -> true);
}
'''


def found(text, name=""):
    result = check_code(text, name or "붙여 넣은 코드")
    assert not result.error
    return sorted((i.line, i.key, i.severity) for i in result.issues)


def test_spring():
    assert check_code(SPRING).lang == "kotlin"
    assert found(SPRING) == [(5, "sqli", "높음"), (8, "xss", "높음"), (12, "redirect", "높음"), (16, "owner", "중간"), (19, "mass", "중간"), (23, "traversal", "높음"), (33, "ssrf", "높음")]


def test_ktor():
    assert found(KTOR) == [(6, "xss", "높음"), (8, "redirect", "높음"), (12, "traversal", "높음"), (16, "cmdi", "높음"), (17, "sqli", "높음"), (18, "ssrf", "높음")]


def test_android():
    assert [(line, key) for line, key, _ in found(APP)] == [(6, "webbridge"), (7, "webview"), (8, "webview"), (9, "applog"), (10, "prefs"), (11, "sqli"), (13, "relay"), (14, "worldread"), (16, "tls"), (17, "tls"), (18, "tls")]
    assert found(SAFE_APP) == []
    assert check_code(JAVA_APP).lang == "java"
    assert [(line, key) for line, key, _ in found(JAVA_APP)] == [(5, "webbridge"), (6, "webview"), (7, "applog"), (8, "sqli"), (9, "prefs"), (11, "tls"), (12, "tls"), (13, "tls")]


def route(body):
    return "import io.ktor.server.application.*\nfun Application.m() {\n routing { get(\"/a\") {\n val x = call.parameters[\"x\"].orEmpty()\n" + body + "\n } }\n}\n"


@pytest.mark.parametrize("body, key", [
    ('db.query("SELECT a FROM b WHERE c = \'" + x + "\'")', "sqli"), ('db.query("""\nSELECT a FROM b\nWHERE c = \'$x\'\n""")', "sqli"), ('val q = "SELECT a FROM b WHERE c = \'${x.trim()}\'"\ndb.query(q)', "sqli"),
    ('x?.let { y -> client.get(y) }', "ssrf"), ('call.respondFile(File(root, "a/${x}"))', "traversal"), ('call.respondHtml { body { unsafe { +x } } }', "xss"),
    ('db.query("SELECT a FROM b WHERE c = ?", x)', ""), ('db.query("SELECT a FROM b WHERE c = ${x.toInt()}")', ""), ('// client.get(x)', ""), ('log("client.get($x)")', ""), ('call.respondRedirect("/item/$x")', ""), ('call.respondRedirect(PAGES[x] ?: "/")', ""),
    ('if (x !in ALLOWED) return@get\nclient.get(x)', ""), ('call.respondText("<b>${x.escapeHTML()}</b>", ContentType.Text.Html)', ""), ('call.respondText("<b>$x</b>")', ""), ('val f = File(root, x).canonicalFile\nif (!f.startsWith(root)) return@get\ncall.respondFile(f)', ""),
    ('call.respondFile(File(root, File(x).name))', ""), ('val q = "SELECT a FROM b ORDER BY " + when (x) { "n" -> "name" else -> "id" }\ndb.query(q)', ""),
])
def test_flow(body, key):
    assert [k for _, k, _ in found(route(body))] == ([key] if key else [])


@pytest.mark.parametrize("line, key", [
    ('val dbPassword = "pX93kd02ks!"', "secret"), ('const val EXTRA_PASSWORD = "com.example.PW1"', ""), ('const val ACCESS_TOKEN = "accessToken"', ""), ('val resetToken = Random.nextInt(100000).toString()', "token"),
    ('val hash = MessageDigest.getInstance("MD5").digest(password.toByteArray())', "storage"), ('http { csrf { disable() } }', "csrf"),
])
def test_shapes(line, key):
    assert [k for _, k, _ in found("fun a() {\n    " + line + "\n}\n", "A.kt")] == ([key] if key else [])


def test_names_and_samples():
    assert suffix("app/src/A.kt") == ".kt" and check_code("val a = 1", "A.kts").lang == "kotlin"
    assert tool_for_text(APP) == tool_for_text(KTOR) == "code_checker"
    assert {i.key for i in check_code(SAMPLES["kotlin"]).issues} == {"webview", "webbridge", "tls", "applog", "prefs", "sqli"}
    for issue in check_code(SAMPLES["kotlin"]).issues:
        assert issue.good and issue.why and issue.fix
    imap = "// imap://auth:somevalue@server:port\nval a = 1\n"
    assert found(imap, "A.kt") == []


def test_broken_and_large_files():
    dice, text = random.Random(4), SAMPLES["kotlin"] + KTOR
    for _ in range(150):
        a, b = sorted(dice.randrange(len(text)) for _ in range(2))
        check_code(text[:a] + text[b:], "A.kt")
    for piece in ('"${', '"""', "fun a(", "fun a(x: String) { b(x) }\n", 'val a = "$b" + c\n', "/*", "{", "a.b(", 'x?.let { y(it) }\n', "val a = b\n", "Log.d(", '"$a', "call.parameters[", "a = b +\n", "(a, "):
        for head in ("import io.ktor.server.application.*\nfun a(x: String) {\n", "import android.os.Bundle\nclass A {\nfun a() { val b = intent.data\n"):
            start = time.time()
            check_code(head + piece * (200_000 // len(piece)), "A.kt")
            assert time.time() - start < 6, piece


def test_xml_reader_is_judged_one_by_one():
    from lab.code_check import check_code
    shut = 'val a = DocumentBuilderFactory.newInstance()\na.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)\na.newDocumentBuilder().parse(x)\n'
    code = "@RestController\nclass A {\nfun one(x: InputStream) {\n" + shut + "}\nfun two(x: InputStream) {\nval b = DocumentBuilderFactory.newInstance()\nb.newDocumentBuilder().parse(x)\n}\n}\n"
    assert [p.line for p in check_code(code, "A.kt").issues if p.key == "xxe"] == [9]
    helped = "@RestController\nclass A {\nfun one(x: InputStream) {\nval b = DocumentBuilderFactory.newInstance()\nharden(b)\nb.newDocumentBuilder().parse(x)\n}\nfun harden(f: DocumentBuilderFactory) {\nf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true)\n}\n}\n"
    assert not [p for p in check_code(helped, "A.kt").issues if p.key == "xxe"]
