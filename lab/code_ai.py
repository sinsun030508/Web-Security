"""AI 기능을 부르는 코드 검사: 지시문에 사용자의 글을 섞음, 모델의 답을 그대로 실행함, 도구를 확인 없이 쓰게 함.

파이썬은 code_python.py가 값을 따라가면서 여기의 이름표를 쓰고, 자바스크립트는 이 파일이 블록 안의 이름만 따라간다.
"""

import re
from bisect import bisect_right
from itertools import islice

GOOD = {
    "prompt": {"python": 'messages=[\n    {"role": "system", "content": "손님의 질문에 답한다. 주문 정보만 말한다."},\n    {"role": "user", "content": question},\n]',
               "js": 'const { text } = await generateText({\n  model,\n  system: "손님의 질문에 답한다. 주문 정보만 말한다.",\n  prompt: question,\n});'},
    "code": {"python": 'choice = json.loads(answer)["action"]\nACTIONS = {"refund": show_refund, "status": show_status}\nif choice in ACTIONS:\n    ACTIONS[choice]()',
             "js": 'const { action } = schema.parse(JSON.parse(answer));  // z.enum(["refund", "status"])\nawait ACTIONS[action]();'},
    "sql": {"python": '# 모델은 고를 값만 정하고, SQL은 코드에 적는다\nask = Filter.model_validate_json(answer)  # kind: Literal["paid", "sent"]\ndb.execute("SELECT * FROM orders WHERE user_id = ? AND state = ?", (user_id, ask.kind))',
            "js": '// 모델은 고를 값만 정하고, SQL은 코드에 적는다\nconst { state } = schema.parse(JSON.parse(answer));  // z.enum(["paid", "sent"])\nawait db.query("SELECT * FROM orders WHERE user_id = $1 AND state = $2", [userId, state]);'},
    "html": {"python": 'return render_template("answer.html", answer=answer)  # {{ answer }}가 이스케이프한다',
             "js": "element.textContent = answer;\n// 마크다운을 그려야 하면\nelement.innerHTML = DOMPurify.sanitize(marked.parse(answer));"},
}
# 공식 라이브러리에서 모델을 부르는 모양: openai, anthropic, google-genai, litellm, ollama, ai(Vercel), LangChain
CALL = re.compile(r"(?:^|\.)(?:chat\.completions|responses|messages|completions)\.(?:create|parse)$|^(?:litellm\.)?a?completion$|^ollama\.(?:chat|generate)$|\.generate_content(?:_async)?$"
                  r"|(?:^|[._])(?:llm|chain|agent|chat_model|chat)\.(?:a?invoke|a?predict|a?complete)$")
SYSTEM_WORDS = {"system", "instructions", "system_instruction", "system_prompt", "system_message"}
MODEL = r"(?:\.(?:chat\.completions|responses|messages)\.(?:create|parse)|(?<![\w.$])(?:generateText|generateObject)|\.generateContent|\b(?:\w*(?:[lL]lm|[cC]hain|[aA]gent|[cC]hatModel))\.invoke)\s*(?:<[^<>()]{0,80}>)?\("
JS_MODEL = re.compile(MODEL)
JS_STREAM = re.compile(r"(?<![\w.$])(?:streamText|streamObject)\s*\(")
MADE = re.compile(r"\b(?:const|let|var)\s+([\w$]{1,60}|\{[^{}]{1,300}\})\s*(?::[^=\n]{1,100})?=\s*([^;\n]{1,300})")
INPUT = re.compile(r"\b(?:req|request|ctx\.request)\.(?:body|query|params|json\s*\(|formData\s*\()|\bsearchParams\.get\s*\(")
SINKS = [
    ("code", re.compile(r"(?<![\w.$])(?:eval|exec|execSync|execAsync)\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn\w{1,30}\s*\(|\bchild_process\.exec(?:Sync)?\s*\(")),
    ("sql", re.compile(r"\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(")),
    ("html", re.compile(r"\.(?:inner|outer)HTML\s*=(?!=)\s*|\b__html\s*:\s*")),
]
OPEN_TOOLS = re.compile(r"\bpermissionMode\s*:\s*['\"]bypassPermissions['\"]|\ballowDangerouslySkipPermissions\s*:\s*true\b|\brequire_approval\s*:\s*['\"]never['\"]")
ROLE = re.compile(r"\brole\s*:\s*['\"](?:system|developer)['\"]\s*,\s*content\s*:\s*")
SYSTEM = re.compile(r"(?<![\w$.'\"])(?:system|instructions|systemInstruction)\s*(?::\s*|(?=[,}\n]))")
CLEANED = re.compile(r"(?i)\w{0,30}(?:sanitiz|purif|escape|encode|allow|valid|schema)\w{0,30}\s*[.(\[]")
WORD = re.compile(r"(?<![\w$.'\"])[A-Za-z_$][\w$]*(?!\s*[\w$]*\s*:(?!:))")
PLAIN = {"strip", "trim", "replace", "replaceAll", "match", "slice", "split", "join", "parse", "text", "json", "toString", "marked", "map", "at", "String", "concat", "trimEnd", "trimStart"}


def looks_like_ai(text: str) -> bool:
    return bool(re.search(r"generateText|streamText|generateObject|\.completions\.|\.responses\.|\.messages\.|generateContent|\.invoke\s*\(|bypassPermissions|require_approval|allowDangerously", text))


class Script:
    """자바스크립트. text는 주석을 지운 코드이고 길이와 줄이 본래와 같다."""

    def __init__(self, text, out, split_args, live):
        self.text, self.out, self.split_args, self.live = text, out, split_args, live
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.braces = [(m.start(), m[0]) for m in re.finditer(r"[{}]", re.sub(r"\"(?<!\\\")(?:\\.|[^\"\\\n])*\"|'(?<!\\')(?:\\.|[^'\\\n])*'", lambda m: " " * len(m[0]), text))]
        self.known = []  # (이름, 시작, 끝, "ai"나 "input")
        self.names()
        self.sinks()

    def add(self, key, place, severity, good):
        line = bisect_right(self.starts, place)
        if key in ("aioutput", "aihtml"):  # 같은 줄을 두 번 알리지 않는다
            for old in [k for k, row in self.out.found.items() if row.line == line and row.deep in ("code", "cmdi", "sqli", "xss", "ssti")]:
                del self.out.found[old]
        self.out.add(key, line, severity, good=good)

    def end(self, place):
        """이 위치를 감싼 블록의 끝."""
        depth = 0
        for at, mark in self.braces[bisect_right(self.braces, (place, "~")):][:400]:
            depth += 1 if mark == "{" else -1
            if depth < 0:
                return at
        return min(len(self.text), place + 8000)

    def kind(self, value, place, wanted) -> bool:
        """value에 그 종류의 값이 섞였는지."""
        value = self.live(value)
        if CLEANED.search(value):
            return False
        found = {n for n, start, end, kind in self.known[-400:] if kind == wanted and start <= place < end} & set(WORD.findall(value))
        if wanted == "input" and INPUT.search(value):
            return True
        if not found:
            return False
        for call in re.findall(r"([\w$]+)\s*\(", value):  # 모르는 함수를 거쳤으면 무엇이 되었는지 알 수 없다
            if call not in PLAIN:
                return False
        return True

    def names(self):
        for m in MADE.finditer(self.text):
            inside = [re.split(r"[:=]", part.replace("...", "")) for part in m[1].strip("{}").split(",")]
            names = [(p[1] if len(p) > 1 and ":" in part else p[0]).strip() for p, part in zip(inside, m[1].strip("{}").split(","))]
            right = m[2]
            called = JS_MODEL.search(right)
            kind = "ai" if called and re.match(r"\s*(?:\(\s*)?(?:await\s+)?[\w$.]*$", right[:called.start()]) else "input" if INPUT.search(self.live(right)) and not CLEANED.search(right) else ""
            if not kind:
                bare = re.sub(r"\?\.", ".", right)
                kind = next((k for k in ("ai", "input") if self.known and self.kind(bare, m.start(), k) and not re.search(r"===|!==|\bnew\b|=>", bare)), "")
            if kind:
                stop = self.end(m.start())
                self.known += [(n, m.end(1), stop, kind) for n in names if n and n not in ("usage", "error", "finishReason", "id")]

    def sinks(self):
        for m in OPEN_TOOLS.finditer(self.text):
            self.add("aitool", m.start(), "낮음" if "require" in m[0] else "중간", "")
        for m in islice(ROLE.finditer(self.text), 500):
            self.system(m, (self.split_args(self.text, m.end()) or [""])[0])
        for pattern in (JS_MODEL, JS_STREAM):
            for m in pattern.finditer(self.text):
                inside = ",".join(self.split_args(self.text, m.end()))
                for s in SYSTEM.finditer(inside[:6000]):
                    value = "system" if not s[0].rstrip().endswith(":") else (self.split_args(inside, s.end()) or [""])[0]
                    self.system(m, value, m.end() + s.start())
        for key, pattern in SINKS:
            for m in pattern.finditer(self.text):
                value = (self.split_args(self.text, m.end()) or [""])[0].split(";")[0]
                if self.known and self.kind(value, m.start(), "ai"):
                    self.add("aihtml" if key == "html" else "aioutput", m.start(), "중간" if key == "html" else "높음", GOOD[key]["js"])

    def system(self, m, value, place=None):
        place = m.start() if place is None else place
        if self.kind(value, place, "input"):
            self.add("prompt", place, "중간", GOOD["prompt"]["js"])
