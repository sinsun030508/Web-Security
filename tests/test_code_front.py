import time

import pytest

from lab.code_check import SAMPLES, check_code, guess_lang


def keys(text, name="a.tsx"):
    return [(i.key, i.line) for i in check_code(text, name, "js").issues]


def only(text, name="a.tsx"):
    return {k for k, _line in keys(text, name)}


@pytest.mark.parametrize("text, key", [
    ('<div dangerouslySetInnerHTML={{ __html: post.body }} />', "xss"),
    ('<script dangerouslySetInnerHTML={{ __html: JSON.stringify(data) }} />', "xss"),
    ('const q = searchParams.get("q");\nreturn <p dangerouslySetInnerHTML={{ __html: q }} />;', "xss"),
    ('this.html = this.sanitizer.bypassSecurityTrustHtml(comment.text);', "xss"),
    ('const next = searchParams.get("next");\nreturn <a href={next}>go</a>;', "link"),
    ('const next = new URLSearchParams(location.search).get("next");\nwindow.location.href = next;', "redirect"),
    ('window.parent.postMessage({ height }, "*");', "postmessage"),
    ('window.addEventListener("message", (event) => {\n  frame.src = event.data.url;\n});', "listener"),
    ('function onMessage(e) {\n  setUser(e.data.user);\n}\nwindow.addEventListener("message", onMessage);', "listener"),
    ('localStorage.setItem("accessToken", token);', "webstorage"),
    ('localStorage.token = res.data.token;', "webstorage"),
    ('const key = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;', "publickey"),
    ('const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;', "publickey"),
    ('const ai = new OpenAI({ apiKey, dangerouslyAllowBrowser: true });', "publickey"),
])
def test_browser_code(text, key):
    assert key in only(text)


@pytest.mark.parametrize("text", [
    '<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(post.body) }} />',
    '<style dangerouslySetInnerHTML={{ __html: "body { margin: 0 }" }} />',
    'const clean = sanitizeHtml(post.body);\nreturn <p dangerouslySetInnerHTML={{ __html: clean }} />;',
    '<script dangerouslySetInnerHTML={{ __html: JSON.stringify(data).replace(/</g, "\\\\u003c") }} />',
    'const q = searchParams.get("q");\nreturn <p>{q}</p>;',
    'const page = Number(searchParams.get("page"));\nreturn <a href={page}>go</a>;',
    'const id = searchParams.get("id");\nreturn <a href={`/orders/${id}`}>go</a>;',
    'window.parent.postMessage({ height }, "https://my.site");',
    'window.addEventListener("message", (event) => {\n  if (event.origin !== HOME) return;\n  resize(event.data.height);\n});',
    'worker.addEventListener("message", (event) => {\n  done(event.data);\n});',
    'localStorage.setItem("theme", theme);\nlocalStorage.setItem("maxTokens", "10");\nlocalStorage.setItem("token", "");',
    'const key = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;\nconst off = env("NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP");',
    'if (element.innerHTML === value) done();\nbutton.innerHTML = "<div>&times;</div>";',
    '// <div dangerouslySetInnerHTML={{ __html: post.body }} />',
])
def test_safe_browser_code(text):
    assert not only(text)


def test_vue_and_svelte():
    vue = '<template>\n  <p v-html="comment.text"></p>\n  <a :href="$route.query.next">go</a>\n  <p>{{ comment.text }}</p>\n  <p v-html="DOMPurify.sanitize(text)"></p>\n</template>\n<script setup>\nlocalStorage.setItem("token", token);\n</script>\n'
    assert sorted(keys(vue, "a.vue"), key=lambda k: k[1]) == [("xss", 2), ("link", 3), ("webstorage", 8)]
    assert guess_lang(vue) == "js" and {i.line for i in check_code(vue).issues} == {2, 3, 8}
    assert keys('<script>\n  export let html;\n</script>\n<p>{html}</p>\n{@html html}\n', "a.svelte") == [("xss", 5)]


ROUTE = 'import { NextResponse } from "next/server";\n'


@pytest.mark.parametrize("body, key, line", [
    ('  const next = request.nextUrl.searchParams.get("next");\n  return NextResponse.redirect(next);', "redirect", 4),
    ('  const { searchParams } = new URL(request.url);\n  const url = searchParams.get("url");\n  const r = await fetch(url);', "ssrf", 5),
    ('  const { name } = await request.json();\n  await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = \'${name}\'`);', "sqli", 4),
    ('  const word = request.nextUrl.searchParams.get("word");\n  return new Response(`<p>${word}</p>`, { headers: { "content-type": "text/html" } });', "xss", 4),
    ('  const data = await request.json();\n  await prisma.user.update({ where: { id: 1 }, data });', "mass", 4),
    ('  const { host } = await request.json();\n  exec(`ping ${host}`);', "cmdi", 4),
    ('  const order = await prisma.order.findUnique({ where: { id: params.id } });\n  return NextResponse.json(order);', "owner", 3),
])
def test_route_handlers(body, key, line):
    text = f"{ROUTE}export async function POST(request, {{ params }}) {{\n{body}\n}}\n"
    assert (key, line) in keys(text)
    arrow = f"{ROUTE}export const POST = async (request, {{ params }}) => {{\n{body}\n}};\n"
    assert (key, line) in keys(arrow)


@pytest.mark.parametrize("body", [
    '  const next = request.nextUrl.searchParams.get("next");\n  if (!ALLOWED.includes(next)) return NextResponse.json({}, { status: 400 });\n  return NextResponse.redirect(next);',
    '  return NextResponse.redirect(new URL("/login", request.url));',
    '  const { name } = schema.parse(await request.json());\n  await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;',
    '  const id = Number(request.nextUrl.searchParams.get("id"));\n  const r = await fetch(`https://api.my.site/items/${id}`);',
    '  const session = await auth();\n  const order = await prisma.order.findFirst({ where: { id: params.id, userId: session.user.id } });',
    '  const session = await auth();\n  const order = await prisma.order.findUnique({ where: { id: params.id } });\n  if (order.userId !== session.user.id) return NextResponse.json({}, { status: 404 });',
    '  const { name } = await request.json();\n  return NextResponse.json({ name });',
])
def test_safe_route_handlers(body):
    assert not only(f"{ROUTE}export async function POST(request, {{ params }}) {{\n{body}\n}}\n")


def test_server_actions():
    text = '"use server";\nimport { redirect } from "next/navigation";\n\nexport async function done(formData) {\n  redirect(formData.get("next"));\n}\n\nexport async function run(id, name) {\n  await db.execute(sql.raw(`DELETE FROM notes WHERE name = \'${name}\'`));\n}\n'
    assert {("redirect", 5), ("sqli", 9)} <= set(keys(text))
    assert not only(text.replace('formData.get("next")', '"/orders"').replace("sql.raw(`", "sql`").replace("'${name}'`)", "${name}`"))


def test_nest():
    text = '''import { Controller, Get, Query, Param } from "@nestjs/common";

@Controller("orders")
export class OrderController {
  @Get("search")
  search(@Query("name") name: string) {
    return this.db.query(`SELECT * FROM orders WHERE name = '${name}'`);
  }

  @Get("page")
  page(@Query("page", ParseIntPipe) page: number) {
    return this.db.query(`SELECT * FROM orders LIMIT 10 OFFSET ${page}`);
  }

  @Get("go")
  go(@Query("next") next: string, @Res() res) {
    return res.redirect(next);
  }
}
'''
    assert sorted(keys(text, "a.ts"), key=lambda k: k[1]) == [("sqli", 7), ("redirect", 17)]


def test_sql_models_are_not_nosql():
    assert "nosql" in only('User.findOne({ id: req.body.id });', "a.js")
    assert "nosql" not in only('User.findOne({ where: { id: req.body.id } });\nservice.deleteMany(req.body.keys);\nUser.findOne({ slug: req.params.slug });', "a.js")


def test_escaped_part_does_not_hide_the_rest():
    text = "db.query(`SELECT * FROM a WHERE b = '${escapeSql(req.query.b)}' AND c = '${req.query.c}'`);"
    assert "sqli" in only(text, "a.js") and "sqli" not in only(text.replace(" AND c = '${req.query.c}'", ""), "a.js")


def test_sample():
    assert {"xss", "webstorage"} <= {i.key for i in check_code(SAMPLES["js"]).issues}


@pytest.mark.parametrize("piece", ["{@html ", "dangerouslySetInnerHTML={{ __html: ", "window.addEventListener('message', a);\n", "function a(", "a => {", "<script>", "<!--", 'href={', "export async function GET(", "localStorage.setItem(", "`${", "const {a", "a.", "(", "searchParams.get(", "x = searchParams.get('a')\n", "[", "a<", "location.href = "])
def test_large_files_are_fast(piece):
    text = "import x from 'next/server';\n'use server'\n@Controller('a')\n" + piece * (200_000 // len(piece))
    for name in ("a.tsx", "a.vue"):
        start = time.time()
        check_code(text, name, "js")
        assert time.time() - start < 5, name


def test_picking_from_a_table_is_safe():
    text = f'{ROUTE}export async function GET(request) {{\n  const next = request.nextUrl.searchParams.get("next");\n  const page = PAGES[next] ?? "/";\n  return NextResponse.redirect(new URL(page, request.url));\n}}\n'
    assert not only(text) and "redirect" in only(text.replace("PAGES[next]", "next"))
    assert not only('app.get("/go", (req, res) => res.redirect(PAGES[req.query.next] || "/"));', "a.js")
    assert "redirect" in only('app.get("/go", (req, res) => res.redirect(req.query["next"]));', "a.js")


def test_vue_link_gets_a_vue_answer():
    issue, = check_code('<template>\n<a :href="$route.query.next">go</a>\n</template>\n', "a.vue").issues
    assert ':href="next"' in issue.good and "{safe}" not in issue.good


def test_unfinished_url_is_not_an_error():
    assert not check_code(f"{ROUTE}export async function GET(request) {{\n  redirect(new URL());\n  redirect(new URL(\n}}\n", "a.ts").error
