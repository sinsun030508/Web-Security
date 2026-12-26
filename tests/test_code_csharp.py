"""C#(ASP.NET Core) 코드 검사."""

import random
import time

import pytest

from lab.code_check import SAMPLES, check_code, guess_lang
from lab.code_csharp import normal


def found(body, name="a.cs"):
    result = check_code(body, name)
    assert result.lang == "cs" and not result.error
    return [(i.key, i.severity) for i in result.issues]


def action(body, inputs="string name"):
    return f"public class ShopController : Controller\n{{\n    public IActionResult Act({inputs})\n    {{\n        {body}\n    }}\n}}\n"


HIGH, MID = "높음", "중간"


@pytest.mark.parametrize("body, expected", [
    # SQL
    ('var c = new SqlCommand("SELECT * FROM Users WHERE Name = \'" + name + "\'", db);', ("sqli", HIGH)),
    ('var c = new SqlCommand($"SELECT * FROM Users WHERE Name = \'{name}\'", db);', ("sqli", HIGH)),
    ('var sql = string.Format("SELECT * FROM Users WHERE Name = \'{0}\'", name);\n        var u = db.Query<User>(sql);', ("sqli", HIGH)),
    ('command.CommandText = @"SELECT * FROM Users WHERE Name = \'" + name.Trim() + "\'";', ("sqli", HIGH)),
    ('return Ok(db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = \'{name}\'"));', ("sqli", HIGH)),
    ('return Ok(db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}"));', None),
    ('return Ok(db.Users.FromSql($"SELECT * FROM Users WHERE Name = {name}"));', None),
    ('return Ok(db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = {0}", name));', None),
    ('var u = db.Query<User>("SELECT * FROM Users WHERE Name = @name", new { name });', None),
    ('var order = name switch { "price" => "Price", _ => "Name" };\n        var u = db.Query<User>($"SELECT * FROM Users ORDER BY {order}");', None),
    ('if (!Columns.Contains(name)) return BadRequest();\n        var u = db.Query<User>($"SELECT * FROM Users ORDER BY {name}");', None),
    ('var id = int.Parse(name);\n        var u = db.Query<User>($"SELECT * FROM Users WHERE Id = {id}");', None),
    # 명령
    ('Process.Start("cmd.exe", "/c ping " + name);', ("cmdi", HIGH)),
    ('Process.Start(new ProcessStartInfo { FileName = "/bin/bash", Arguments = $"-c \\"ping {name}\\"" });', ("cmdi", HIGH)),
    ('Process.Start(name);', ("cmdi", HIGH)),
    ('Process.Start("ping", "-n 1 shop.example");', None),
    # 화면
    ('return Content($"<h1>{name}</h1>", "text/html");', ("xss", HIGH)),
    ('return Content($"<h1>{HtmlEncoder.Default.Encode(name)}</h1>", "text/html");', None),
    ('return Content(name);', None),
    ('return View(new Page { Name = name });', None),
    # 파일
    ('return PhysicalFile(Path.Combine(root, name), "image/png");', ("traversal", HIGH)),
    ('var text = System.IO.File.ReadAllText("files/" + name);', ("traversal", HIGH)),
    ('var text = System.IO.File.ReadAllText(Path.Combine(root, Path.GetFileName(name)));', None),
    ('var full = Path.GetFullPath(Path.Combine(root, name));\n        if (!full.StartsWith(root + Path.DirectorySeparatorChar)) return NotFound();\n        var text = System.IO.File.ReadAllText(full);', None),
    ('using var reader = new StreamReader(Request.Body);', None),
    # 이동과 접속
    ('return Redirect(name);', ("redirect", HIGH)),
    ('return Redirect("/orders/" + name);', None),
    ('return LocalRedirect(name);', None),
    ('return Url.IsLocalUrl(name) ? Redirect(name) : RedirectToAction("Index");', None),
    ('var body = client.GetStringAsync(name).Result;', ("ssrf", HIGH)),
    ('var body = client.GetStringAsync($"https://api.shop.example/items/{Uri.EscapeDataString(name)}").Result;', None),
    ('var uri = new Uri(name);\n        if (!Hosts.Contains(uri.Host)) return BadRequest();\n        var body = client.GetStringAsync(uri).Result;', None),
])
def test_actions(body, expected):
    assert found(action(body)) == ([expected] if expected else [])


def test_inputs_come_in_many_ways():
    body = 'return Redirect(next);'
    assert found(action(body, "[FromQuery] string next = \"/\"")) == [("redirect", HIGH)]
    assert not found(action(body, "[FromServices] string next"))
    assert found(action("return Redirect(model.Next);", "LoginModel model")) == [("redirect", HIGH)]
    assert not found(action("return Redirect(links.Next);", "ILinks links"))
    assert not found(action(body, "string next").replace(" : Controller", "").replace("public IActionResult", "private string"))
    assert found('var next = Request.Query["next"].ToString();\nResponse.Redirect(next);') == [("redirect", HIGH)]
    assert found('app.MapGet("/go", (string next) => Results.Redirect(next));\napp.MapGet("/ok", (int id) => Results.Redirect("/o/" + id));') == [("redirect", HIGH)]
    # 앞 함수의 값은 다음 함수로 이어지지 않는다
    two = action("return Ok(name);").replace("}\n}\n", "}\n    private IActionResult Go(string where)\n    {\n        var name = Pages.Home;\n        return Redirect(name);\n    }\n}\n")
    assert not found(two)


@pytest.mark.parametrize("body, expected", [
    ('using var s = System.IO.File.Create("wwwroot/" + photo.FileName);', HIGH),
    ('var path = Path.Combine(root, Path.GetFileName(photo.FileName));\n        using var s = new FileStream(path, FileMode.Create);', MID),
    ('var path = Path.Combine(root, Guid.NewGuid() + Path.GetExtension(photo.FileName));\n        using var s = new FileStream(path, FileMode.Create);', None),
])
def test_upload(body, expected):
    assert found(action(body, "IFormFile photo")) == ([("upload", expected)] if expected else [])


@pytest.mark.parametrize("line, expected", [
    ("var o = new BinaryFormatter().Deserialize(stream);", ("deserialize", HIGH)),
    ("settings.TypeNameHandling = TypeNameHandling.All;", ("deserialize", MID)),
    ("settings.TypeNameHandling = TypeNameHandling.None;", None),
    ("var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };", ("xxe", MID)),
    ("var p = new TokenValidationParameters { RequireSignedTokens = false };", ("jwt", HIGH)),
    ("var p = new TokenValidationParameters { ValidateLifetime = true };", None),
    ('var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("shop-key"));', ("weakkey", HIGH)),
    ("handler.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;", ("tls", MID)),
    ("policy.SetIsOriginAllowed(_ => true).AllowCredentials();", ("cors", HIGH)),
    ('policy.WithOrigins("https://shop.example").AllowCredentials();', None),
    ("app.UseDeveloperExceptionPage();", ("debug", MID)),
    ("if (app.Environment.IsDevelopment()) app.UseDeveloperExceptionPage();", None),
    ("var hash = MD5.HashData(Encoding.UTF8.GetBytes(password));", ("storage", MID)),
    ("var hash = MD5.HashData(fileBytes);", None),
    ("var token = new Random().Next();", ("token", MID)),
    ("var dice = new Random().Next(6);", None),
    ("var token = RandomNumberGenerator.GetHexString(32);", None),
    ('Response.Cookies.Append("session", id);', ("cookie", MID)),
    ('Response.Cookies.Append("session", id, new CookieOptions { HttpOnly = true, Secure = true });', None),
    ('Response.Cookies.Append("session", id, new CookieOptions { HttpOnly = false, Secure = true });', ("cookie", MID)),
    ('Response.Cookies.Append("theme", id);', None),
    ("return StatusCode(500, ex.ToString());", ("errors", "낮음")),
])
def test_shapes(line, expected):
    assert found("using System;\n" + line) == ([expected] if expected else [])


def test_secrets_are_hidden():
    for line in ('var password = "Zq7CanaryX9k2";', 'var db = "Server=db;User Id=shop;Password=Zq7CanaryX9k2;";', 'var db = @"Host=db;Username=a;Pwd=Zq7CanaryX9k2";'):
        result = check_code("using System;\n" + line, "a.cs")
        assert [(i.key, i.line) for i in result.issues] == [("secret", 2)] and "Zq7CanaryX9k2" not in str(result)
    for line in ('const string UserSecret = "user_secret";', 'emailAccount.Password = encryption.Encrypt("a", b);', 'var password = Environment.GetEnvironmentVariable("SHOP_PASSWORD_1");'):
        assert not found("using System;\n" + line)


def test_razor_page():
    page = '@model Shop.Item\n<h1>@Model.Name</h1>\n<p>it\'s</p>\n@Html.Raw(Model.Text)\n@Html.Raw("<br>")\n@Html.Raw(Json.Serialize(Model))\n'
    result = check_code(page, "Item.cshtml")
    assert [(i.key, i.line, i.severity) for i in result.issues] == [("xss", 4, MID)]


def test_strings_become_plain():
    assert normal('var a = $"x {b} y {c:N2} {{z}}"; // "e"') == 'var a = "x " + (b) + " y " + 0 + " (z)"; '
    assert normal('a = @"c:\\d ""q""";') == "a = \"c:/d 'q'\";"
    assert normal('a = """\n "b"\n """;\nc').count("\n") == 3
    assert normal('a = $$"""x {b} {{c}}""";') == 'a = "x (b) " + (c) + "";'


def test_comments_and_sample():
    assert not found(action('// return Redirect(name);\n        /* return Redirect(name); */\n        return Ok("Redirect(name)");'))
    result = check_code(SAMPLES["cs"])
    assert guess_lang(SAMPLES["cs"]) == result.lang == "cs"
    assert {i.key for i in result.issues} == {"sqli", "xss", "traversal", "upload", "redirect", "csrf", "token"} and all(i.good for i in result.issues)
    assert not any("안전" in i.source for i in result.issues)
    assert guess_lang("import java.util.List;\npublic class A { public String b(String c) { return c; } }") == "java" and guess_lang(SAMPLES["go"]) == "go"


def test_broken_and_large_files():
    dice, base = random.Random(3), SAMPLES["cs"]
    for _ in range(150):
        rows = list(base)
        for _ in range(dice.randint(1, 30)):
            rows[dice.randrange(len(rows))] = dice.choice("{}[]()<>\"'$@\\;=/*\n ")
        check_code("".join(rows), "a.cs")
    began = time.perf_counter()
    for part in ('"', '$"', '$"{', '$"{a}" + ', '"""', '@"', "'", "/*", "//", "{", "(", "public string a(", "public a b(string c) {\n", "a = b;\n", "a = b + ", "a.", "a<", "a(", "[", "Html.Raw(",
                 "new SqlCommand(", "File.Open(a, ", "x switch {", " ", "\n", "CommandText = a + ", '"Password=a;', "foreach (var a in b) ", "ServerCertificateValidationCallback = "):
        for text in ("using System;\n" + part * (60_000 // len(part)), "using System;\n" + (part * 30 + "\n") * (60_000 // len(part) // 30)):
            start = time.perf_counter()
            check_code(text, "a.cs")
            guess_lang(text)
            took = time.perf_counter() - start
            assert took < 4, (part, took)
    assert time.perf_counter() - began < 30
