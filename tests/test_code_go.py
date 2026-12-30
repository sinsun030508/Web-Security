import random
import time

import pytest

from lab.code_check import SAMPLES, check_code, guess_lang

HEAD = "func show(w http.ResponseWriter, r *http.Request) {\n"


def found(code, wrap=True):
    result = check_code(HEAD + code + "\n}\n" if wrap else code, lang="go")
    assert not result.error
    return {i.key for i in result.issues}


BAD = [
    ("sqli", 'db.Query("SELECT * FROM t WHERE a = \'" + r.FormValue("a") + "\'")'),
    ("sqli", 'name := strings.TrimSpace(r.URL.Query().Get("name"))\nq := "SELECT * FROM t WHERE a = \'" + name + "\'"\ndb.QueryRowContext(r.Context(), q)'),
    ("sqli", 'var in struct{ Sort string }\njson.NewDecoder(r.Body).Decode(&in)\ndb.Query(fmt.Sprintf("SELECT * FROM t ORDER BY %s", in.Sort))'),
    ("sqli", 'conn.Query(ctx, `SELECT * FROM t\nWHERE a = \'` + mux.Vars(r)["a"] + `\'`)'),
    ("sqli", 'q := "SELECT * FROM t"\nq += " WHERE a = \'" + c.Query("a") + "\'"\ndb.Raw(q).Scan(&rows)'),
    ("sqli", 'db.Order(c.Query("sort")).Find(&rows)'),
    ("sqli", 'db.Where(fmt.Sprintf("name = \'%s\'", c.Param("n"))).Find(&rows)'),
    ("cmdi", 'exec.Command("sh", "-c", "ping "+r.FormValue("h")).Run()'),
    ("cmdi", 'exec.CommandContext(ctx, "/bin/bash", "-c", fmt.Sprintf("ping %s", r.FormValue("h"))).Run()'),
    ("cmdi", 'exec.Command(r.FormValue("tool"), "-v").Run()'),
    ("xss", 'fmt.Fprintf(w, "<h1>%s</h1>", r.FormValue("q"))'),
    ("xss", 'w.Header().Set("Content-Type", "text/html")\nw.Write([]byte("<p>" + r.FormValue("q")))'),
    ("xss", 'page.Execute(w, template.HTML(r.FormValue("q")))'),
    ("redirect", 'http.Redirect(w, r, r.FormValue("next"), 302)'),
    ("redirect", 'next := r.FormValue("next")\nif !strings.HasPrefix(next, "/") {\n\treturn\n}\nhttp.Redirect(w, r, next, 302)'),
    ("redirect", 'c.Redirect(302, c.Query("next"))'),
    ("redirect", 'http.Redirect(w, r, "/"+r.FormValue("next"), 302)'),
    ("ssrf", 'http.Get(fmt.Sprintf("https://%s/a/%s", r.FormValue("host"), id))'),
    ("traversal", 'http.ServeFile(w, r, "files/"+r.FormValue("f"))'),
    ("traversal", 'p := filepath.Join("files", filepath.Clean(r.PathValue("f")))\ndata, err := os.ReadFile(p)'),
    ("ssrf", 'resp, err := http.Get(r.FormValue("url"))'),
    ("ssrf", 'req, err := http.NewRequest("GET", "https://"+r.FormValue("host")+"/a", nil)'),
    ("ssrf", 'u, err := url.Parse(r.FormValue("u"))\nif u.Scheme != "https" {\n\treturn\n}\nhttp.Get(u.String())'),
    ("ssti", 'template.Must(template.New("a").Parse("hi " + r.FormValue("n"))).Execute(w, nil)'),
    ("upload", 'file, header, err := r.FormFile("f")\nout, err := os.Create("uploads/" + header.Filename)'),
    ("upload", 'name := header.Filename\nout, err := os.Create(filepath.Join("uploads", name))'),
    ("upload", 'c.SaveUploadedFile(file, "uploads/"+file.Filename)'),
    ("storage", 'sum := sha256.Sum256([]byte(password))'),
    ("storage", 'h := md5.New()\nh.Write([]byte(in.Password))'),
    ("tls", 'cfg := &tls.Config{InsecureSkipVerify: true}'),
    ("weakkey", 'return token.SignedString([]byte("shop2026"))'),
    ("jwt", 'return jwt.UnsafeAllowNoneSignatureType, nil'),
    ("cookie", 'http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/"})'),
    ("cookie", 'c.SetCookie("session", id, 3600, "/", "", true, false)'),
    ("cors", 'w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))\nw.Header().Set("Access-Control-Allow-Credentials", "true")'),
    ("errors", 'http.Error(w, err.Error(), http.StatusInternalServerError)'),
    ("secret", 'dbPassword := "hunter2hunter2"'),
    ("secret", 'var jwtSecret = []byte("hunter2hunter2")'),
    ("token", 'token := rand.Intn(1000000)'),
    ("zipslip", 'z, err := zip.OpenReader("a.zip")\nfor _, f := range z.File {\n\ttarget := filepath.Join(dest, f.Name)\n}'),
]
SAFE = [
    'db.Query("SELECT * FROM t WHERE a = $1", r.FormValue("a"))',
    'id, err := strconv.Atoi(r.FormValue("id"))\ndb.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %d", id))',
    'id, err := strconv.Atoi(r.FormValue("id"))\ndb.Query("SELECT * FROM t LIMIT " + strconv.Itoa(id))',
    'db.Query(fmt.Sprintf("SELECT * FROM t LIMIT %d", in.Size), r.FormValue("a"))',
    'sort := r.FormValue("sort")\nif sort != "name" && sort != "price" {\n\tsort = "name"\n}\ndb.Query("SELECT * FROM t ORDER BY " + sort)',
    'sort := r.FormValue("sort")\nif !allowed[sort] {\n\treturn\n}\ndb.Query("SELECT * FROM t ORDER BY " + sort)',
    'sort := r.FormValue("sort")\nif !slices.Contains(columns, sort) {\n\treturn\n}\ndb.Query("SELECT * FROM t ORDER BY " + sort)',
    'column := columns[r.FormValue("sort")]\nhttp.Redirect(w, r, column, 302)',
    'db.Where("name = ?", c.Query("n")).Find(&rows)\ndb.Where(&User{Name: c.Query("n")}).Find(&rows)',
    'exec.Command("ping", "-c", "1", r.FormValue("h")).Run()',
    'exec.Command("sh", "-c", "uptime | head -1").Run()',
    'fmt.Fprintf(w, "<h1>%s</h1>", html.EscapeString(r.FormValue("q")))',
    'fmt.Fprintf(w, "%d", r.FormValue("q"))',
    'w.Header().Set("Content-Type", "application/json")\nw.Write([]byte(r.FormValue("q")))',
    'page.Execute(w, map[string]string{"Name": r.FormValue("q")})',
    'http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), 301)',
    'http.Redirect(w, r, "/orders/"+r.FormValue("id"), 302)',
    'http.Redirect(w, r, prefix+"/orders/"+r.FormValue("id"), 302)',
    'http.Redirect(w, r, fmt.Sprintf("%s/orders/%s", base, r.FormValue("id")), 302)',
    'next := r.FormValue("next")\nif !isLocalPath(next) {\n\treturn\n}\nhttp.Redirect(w, r, next, 302)',
    'next := r.FormValue("next")\nif !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {\n\treturn\n}\nhttp.Redirect(w, r, next, 302)',
    'http.ServeFile(w, r, filepath.Join("files", filepath.Base(r.FormValue("f"))))',
    'name := r.FormValue("f")\nif !filepath.IsLocal(name) {\n\treturn\n}\ndata, err := os.ReadFile(filepath.Join("files", name))',
    'p := filepath.Join(base, r.FormValue("f"))\nif !strings.HasPrefix(p, base+string(os.PathSeparator)) {\n\treturn\n}\nos.Open(p)',
    'http.Get("https://api.example/users/" + url.PathEscape(r.FormValue("id")))',
    'http.Get(fmt.Sprintf("https://api.example/users/%s", r.FormValue("id")))',
    'raw := r.FormValue("u")\nu, err := url.Parse(raw)\nif err != nil || u.Scheme != "https" || u.Host != "img.shop.example" {\n\treturn\n}\nhttp.Get(raw)',
    'u, err := url.Parse(r.FormValue("u"))\nif !allowed[u.Hostname()] {\n\treturn\n}\nhttp.Get(u.String())',
    'out, err := os.Create("uploads/" + uuid.NewString() + strings.ToLower(filepath.Ext(header.Filename)))',
    'sum := sha256.Sum256(fileBytes)',
    'http.SetCookie(w, &http.Cookie{Name: "session", MaxAge: -1})',
    'http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})',
    'password := os.Getenv("DB_PASSWORD")',
    'user, err := findUser(r.FormValue("id"))\nfmt.Fprintf(w, "%s", user.Name)',
    '// db.Query("SELECT * FROM t WHERE a = " + r.FormValue("a"))',
    'w.Header().Set("Access-Control-Allow-Origin", "https://a.example")',
]


@pytest.mark.parametrize("key, code", BAD)
def test_dangerous(key, code):
    assert found(code) == {key}


@pytest.mark.parametrize("code", SAFE)
def test_safe_is_quiet(code):
    assert found(code) == set()


def test_functions_do_not_share_variables():
    two = 'func a(w http.ResponseWriter, r *http.Request) {\n\tname := r.FormValue("n")\n\tuse(name)\n}\n\nfunc b(w http.ResponseWriter) {\n\tname := "fixed"\n\tfmt.Fprint(w, "<b>"+name)\n}\n'
    assert found(two, wrap=False) == set()


def test_unknown_value_is_only_a_warning():
    issue, = check_code('func find(name string) {\n\tdb.Query("SELECT * FROM t WHERE a = \'" + name + "\'")\n}', lang="go").issues
    assert issue.severity == "중간" and "알 수 없으니" in issue.why and "$1" in issue.good


def test_random_and_imports():
    body = "func newToken() string {\n\tb := make([]byte, 16)\n\trand.Read(b)\n\treturn hex.EncodeToString(b)\n}\n"
    assert found('package a\nimport "crypto/rand"\n' + body, wrap=False) == set()
    assert found('package a\nimport "math/rand"\n' + body, wrap=False) == {"token"}
    assert found('package a\nimport "math/rand"\nfunc roll() int { return rand.Intn(6) }', wrap=False) == set()
    page = 'package a\nimport (\n\t"net/http"\n\t"text/template"\n)\nfunc a(w http.ResponseWriter, r *http.Request) {}\n'
    assert found(page, wrap=False) == {"xss"} and found(page.replace("text/", "html/"), wrap=False) == set()


def test_guess():
    assert guess_lang("package main\n\nfunc main() {}") == guess_lang('name := r.FormValue("n")') == guess_lang("func (s *Server) a(w int) {\n}") == "go"
    assert guess_lang("if (n := len(a)) > 1:\n    pass") == "python" and guess_lang("const a = 1;\nfunction b() {}") == "js"
    assert guess_lang("package com.shop;\npublic class A {}") == "java"


def test_broken_code_is_fast():
    dice, text = random.Random(3), SAMPLES["go"]
    started = time.process_time()
    for _ in range(150):
        at = dice.randrange(len(text))
        check_code(text[:at] + dice.choice(['"', "`", "(", ")", "{", "}", ":=", "\\", "\n", "'"]) * dice.randint(1, 30) + text[at + dice.randint(0, 40):], lang="go")
    for part in ("a := ", "a := (\\n", "a := r.Body + b\\n", "db.Query(\\n", "a,", "(", "fmt.Sprintf(", "if !a[", "x := fmt.Sprintf(\"%s\", r.Body)\n", "strconv.Itoa(", "func a() {\n", "_, a := b[", "`"):
        check_code(part * (60_000 // len(part)), lang="go")
    assert time.process_time() - started < 20
