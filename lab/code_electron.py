"""데스크톱 앱(Electron)에서 화면의 글이 컴퓨터를 만지게 되는 곳을 찾는다.

앱의 창은 브라우저지만, 설정에 따라 화면의 스크립트가 파일을 읽고 프로그램을 실행한다. 그러면 XSS 하나가 컴퓨터 전체를 넘긴다.
(처음 값: nodeIntegration은 5부터 꺼짐, contextIsolation은 12부터, sandbox는 20부터 켜짐. 공개된 앱 네 개로 헛짚는 곳을 줄였다.)
"""

import re

LANGS = {"js"}
USES = re.compile(r"[\"']electron(?:/\w{1,20})?[\"']|\bnew\s+BrowserWindow\s*\(")
NOTES = re.compile(r"\"(?<!\\\")(?:\\.|[^\"\\\n])*\"|'(?<!\\')(?:\\.|[^'\\\n])*'|(?<![:\\])//[^\n]*|/\*.*?\*/", re.S)
WINDOW = [("높음", re.compile(r"\bnodeIntegration(?:InWorker|InSubFrames)?\s*:\s*true\b")), ("높음", re.compile(r"\bcontextIsolation\s*:\s*false\b")), ("높음", re.compile(r"\bwebSecurity\s*:\s*false\b")),
          ("중간", re.compile(r"\ballowRunningInsecureContent\s*:\s*true\b")), ("낮음", re.compile(r"\bsandbox\s*:\s*false\b"))]
OPEN = re.compile(r"\bshell\s*\.\s*openExternal\s*\(\s*(?![\"'`]https?://[^\"'`/$]{1,200}(?:[\"'`]|/))(?![\"'`]mailto:)([^\s,;]{1,200})")
SCHEME = re.compile(r"=\s*[\"'`]https?://[^\"'`/$]|\bprotocol\b|startsWith\s*\(\s*[\"'`]https?:|\^https\??:|(?i:(?:safe|valid|allow|trust)\w{0,30}(?:url|uri|link|scheme|protocol)|(?:url|uri|link|scheme|protocol)s?\w{0,20}(?:safe|valid|allow|trust))")
TAKEN = re.compile(r"\bimport\s*(?:type\s*)?\{[^{}]{0,2000}\}|\b(?:const|let|var)\s*\{[^{}]{0,2000}\}\s*=")
EXPOSE = re.compile(r"\bexposeInMainWorld\s*\(")
WHOLE = [re.compile(r"\bexposeInMainWorld\s*\(\s*[^,()]{1,80},\s*(?:\w{1,40}\.)?(ipcRenderer)\s*\)"), re.compile(r"[{,]\s*(?:\w{1,40}\s*:\s*)?(ipcRenderer)\s*[,}](?!\s*(?:=|from\b))"),
         re.compile(r":\s*(ipcRenderer)\s*\.\s*(?:send|invoke|sendSync|on)\s*(?=[,}\n])"),
         re.compile(r"\(\s*(\w{1,40})\b[^()]{0,200}\)\s*(?::\s*[\w<>\[\]. ]{1,60})?=>\s*\{?\s*(?:return\s+|void\s+|await\s+)?ipcRenderer\s*\.\s*(?:send|invoke|sendSync)\s*\(\s*\1\b"),
         re.compile(r"\b\w{1,40}\s*\(\s*(\w{1,40})\b[^()]{0,200}\)\s*\{\s*(?:return\s+|void\s+|await\s+)?ipcRenderer\s*\.\s*(?:send|invoke|sendSync)\s*\(\s*\1\b")]
HANDLE = re.compile(r"\bipcMain\s*\.\s*(?:handle|on|handleOnce|once)\s*\(\s*[^,(){}]{1,80},\s*(?:async\s*)?(?:function\s*\w{0,40}\s*)?\(\s*\w{1,40}(?:\s*:\s*[\w.]{1,60})?\s*,\s*([^()]{1,300})\)\s*(?:=>)?")
RUN = r"(?:(?<![\w.])(?:exec|execSync|eval)|\bchild_process\s*\.\s*exec(?:Sync)?|\bexecuteJavaScript)\s*\([^;\n]{0,200}?(?<![\w.\"'])(?:%s)\b"
FILE = r"\b(?:fs|fsp|fsPromises|fs\.promises)\s*\.\s*(?:readFile|writeFile|appendFile|unlink|rm|rmdir|readdir|copyFile|rename|createReadStream|createWriteStream)(?:Sync)?\s*\(\s*(?:path\s*\.\s*(?:join|resolve)\s*\([^()]{0,200}?)?(?<![\w.\"'])(?:%s)\b|\bshell\s*\.\s*openPath\s*\(\s*(?:%s)\b"
CHECKED = re.compile(r"\.(?:includes|has|startsWith|test|match)\s*\(|\bbasename\s*\(|\bsenderFrame\b|(?i:\b(?:validate|check|assert|isSafe|isAllowed|sanitize)\w{0,30}\s*\()")


def add_windows(text, out):
    if "lectron" not in text and "BrowserWindow" not in text or not USES.search(text):
        return
    bare = NOTES.sub(lambda m: m[0] if m[0][0] in "\"'" else re.sub(r"[^\n]", " ", m[0]), text)
    def line(at):
        return text.count("\n", 0, at) + 1
    for severity, rule in WINDOW:
        for m in rule.finditer(bare):
            out.add("electronwin", line(m.start()), severity)
    for m in OPEN.finditer(bare):
        if not SCHEME.search(bare, max(0, m.start() - 1500), m.end() + 200) and not re.match(r"[A-Z][A-Z_\d]+\W|process\.env", m[1] + ")"):
            out.add("electronopen", line(m.start()), "중간", unsure=True)
    if EXPOSE.search(bare):
        used = TAKEN.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), bare)
        for rule in WHOLE:
            for m in rule.finditer(used):
                out.add("electronipc", line(m.start(1)), "높음")
    starts = [m.start() for m in HANDLE.finditer(bare)] + [len(bare)]
    for m, after in zip(HANDLE.finditer(bare), starts[1:]):
        names = [n for n in re.findall(r"(?:^|[,{])\s*(?:\.\.\.)?(\w{1,40})", m[1])][:12]
        body = bare[m.end():min(after, m.end() + 2500)]
        if (end := re.search(r"\n\}\s*\)|\n(?=\S)", body)):
            body = body[:end.start()]
        if not names or CHECKED.search(body):
            continue
        given = "|".join(names)
        for shape, severity in ((RUN % given, "높음"), (FILE % (given, given), "중간")):
            for found in re.finditer(shape, body):
                out.add("electroncall", line(m.end() + found.start()), severity)
