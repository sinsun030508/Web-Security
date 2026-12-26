import time

import pytest

from lab.code_check import check_code

ASK = "    r = client.chat.completions.create(model='m', messages=[])\n"
JS_ASK = "  const { text } = await generateText({ model, prompt });\n"


def found(text, lang):
    result = check_code(text, "a.ts" if lang == "js" else "a.py", lang)
    assert not result.error
    return [(i.key, i.line) for i in result.issues]


@pytest.mark.parametrize("text, key, line", [
    ("@app.post('/a')\ndef a(q: str):\n    return client.chat.completions.create(model='m', messages=[{'role': 'system', 'content': f'Help {q}'}])", "prompt", 3),
    ("def a():\n    q = request.form['q']\n    return client.responses.create(model='m', instructions='x' + q, input='')", "prompt", 3),
    ("def a():\n    return client.messages.create(system=request.json['s'], messages=[])", "prompt", 2),
    ("def a():\n    return llm.invoke([SystemMessage(content=request.args['q'])])", "prompt", 2),
    (f"def a(q):\n{ASK}    exec(r.choices[0].message.content.strip())", "aioutput", 3),
    (f"def a(q):\n{ASK}    subprocess.run(r.choices[0].message.content, shell=True)", "aioutput", 3),
    ("async def a(q):\n    r = await client.responses.create(model='m', input=q)\n    sql = r.output_text\n    return db.execute(sql)", "aioutput", 4),
    ("def a(q):\n    r = llm.invoke(q)\n    return Markup(f'<p>{r.content}</p>')", "aihtml", 3),
    ("agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)", "aitool", 1),
    ("o = ClaudeAgentOptions(permission_mode='bypassPermissions')", "aitool", 1),
])
def test_python(text, key, line):
    assert found(text, "python") == [(key, line)]


@pytest.mark.parametrize("text", [
    "def a():\n    q = request.form['q']\n    r = client.messages.create(system='x', messages=[{'role': 'user', 'content': q}])\n    return {'answer': r.content[0].text}",
    "def a(q):\n    r = llm.invoke(q)\n    kind = r.content\n    if kind not in KINDS:\n        return None\n    return db.execute(kind)",
    f"def a(q):\n{ASK}    return db.execute('SELECT * FROM a WHERE b = ?', (r.choices[0].message.content,))",
    f"def a(q):\n{ASK}    return ACTIONS[r.choices[0].message.content]()",
    "o = ClaudeAgentOptions(permission_mode='default')",
])
def test_safe_python(text):
    assert not found(text, "python")


@pytest.mark.parametrize("text, key, line", [
    ("export async function POST(req) {\n  const { question, tone } = await req.json();\n  const { text } = await generateText({ model, system: `Answer in ${tone}`, prompt: question });\n}", "prompt", 3),
    ("export async function POST(req) {\n  const { messages, system } = await req.json();\n  const r = streamText({ model, system, messages });\n}", "prompt", 3),
    ("app.post('/a', async (req, res) => {\n  await openai.chat.completions.create({ model, messages: [{ role: 'system', content: 'x ' + req.body.q }] });\n});", "prompt", 2),
    (f"async function a(prompt) {{\n{JS_ASK}  eval(text);\n}}", "aioutput", 3),
    (f"async function a(prompt) {{\n{JS_ASK}  return db.query(text);\n}}", "aioutput", 3),
    ("async function a(q) {\n  const r = await client.responses.create({ model, input: q });\n  const html = r.output_text;\n  box.innerHTML = html;\n}", "aihtml", 4),
    ("const r = query({ prompt, options: { permissionMode: 'bypassPermissions' } });", "aitool", 1),
])
def test_script(text, key, line):
    assert found(text, "js") == [(key, line)]


@pytest.mark.parametrize("text", [
    f"async function a(prompt) {{\n{JS_ASK}  box.innerHTML = DOMPurify.sanitize(text);\n  await db.query('SELECT 1 FROM a WHERE b = $1', [text]);\n}}",
    f"async function a(prompt) {{\n{JS_ASK}  return Response.json({{ text }});\n}}\nfunction b(text) {{\n  return db.query(text);\n}}",
    f"async function a(prompt) {{\n{JS_ASK}  const {{ state }} = schema.parse(JSON.parse(text));\n  return db.query(state);\n}}",
    "export async function POST(req) {\n  const { question } = await req.json();\n  return generateText({ model, system: 'Help', prompt: question });\n}",
])
def test_safe_script(text):
    assert not found(text, "js")


@pytest.mark.parametrize("piece", ["const a = await generateText({", "const {text} = await generateText({ prompt });\n", "{ role: 'system', content: ", "eval(text);\n", "a = llm.invoke(a)\n"])
def test_large_files_are_fast(piece):
    for lang in ("js", "python"):
        start = time.time()
        check_code("const { text } = await generateText({ prompt });\n" * (lang == "js") + piece * (200_000 // len(piece)), "a", lang)
        assert time.time() - start < 6, lang
