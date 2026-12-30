"""서버의 답이나 받은 글에 든 주소를 확인하지 않고 컴퓨터의 기본 프로그램으로 여는 곳을 찾는다.

`webbrowser.open`이나 `Process.Start`는 웹 주소만 여는 것이 아니라 파일과 다른 앱도 연다. Electron의 `openExternal`은 code_electron.py가 본다.
"""

import re

LANGS = {"python", "js", "java", "kotlin", "go", "cs"}
OPEN = {
    "python": re.compile(r"\b(?:webbrowser\.open(?:_new(?:_tab)?)?|os\.startfile)[ \t]*\(([^\n]{1,400})"),
    "js": re.compile(r"(?<![\w.$])(?:await[ \t]+)?(?:open|openBrowser|opn)[ \t]*\(([^\n]{1,400})"),
    "java": re.compile(r"\bgetDesktop\(\)\s{0,40}\.(?:browse|open)[ \t]*\(([^\n]{1,400})"),
    "go": re.compile(r"\b(?:browser\.OpenURL|open\.(?:Run|Start)|exec\.Command[ \t]*\([ \t]*\"(?:xdg-open|open|rundll32|explorer)\"[ \t]*,)[ \t]*\(?([^\n]{1,400})"),
    "cs": re.compile(r"\b(?:Process\.Start[ \t]*\([ \t]*(?:new[ \t]+(?:System\.Diagnostics\.)?ProcessStartInfo[ \t]*(?:\([ \t]*)?)?|Launcher\.LaunchUriAsync[ \t]*\([ \t]*)([^\n]{1,400})"),
}
OPEN["kotlin"] = OPEN["java"]
# 바깥에서 온 글을 풀어 담는 줄
READ = re.compile(r"\.json\(|\bjson\.loads?\(|\bJSON\.parse\(|\bReadFromJson\w*|\bGetFromJson\w*|\bJsonSerializer\.Deserialize|\bJsonDocument\.Parse|\bJsonConvert\.Deserialize|\bJObject\.Parse|\bnew[ \t]+JSONObject\(|\.readValue\(|\.readTree\(|\.fromJson\(|\bdecodeFromString|\bJSONObject\(")
INTO = re.compile(r"(?:\bjson\.Unmarshal\([^\n]{1,200}?,[ \t]*&|\.Decode\(&)(\w+)")
PUT = re.compile(r"(?m)^[ \t]*(?:(?:const|let|var|val|final|string|String|Uri|URI|dynamic)[ \t]+)?(?:\{[ \t]*([\w, \t:]{1,200}?)[ \t]*\}|([A-Za-z_]\w*)(?:[ \t]*,[ \t]*\w+)?)(?:[ \t]*:[ \t]*[\w<>\[\]., |?]{1,80})?[ \t]*(?<![=!<>:])(?::=|=)(?![=>])([^\n]{1,600})")
TYPED = re.compile(r"(?m)^[ \t]*(?:final[ \t]+)?[A-Z][\w<>?.\[\]]{1,80}[ \t]+([a-z]\w*)[ \t]*=(?!=)([^\n]{1,600})")
CHECKED = re.compile(r"(?i)\bscheme\b|\bprotocol\b|getscheme|urischemehttp|(?:starts_?with|hasprefix)[ \t]*\([ \t]*(?:\w+[ \t]*,[ \t]*)?[(\[]?[ \t]*[\"']https?:|\^https\??:|\^https\?:")
FIXED = re.compile(r"[ \t]*(?:new[ \t]+URI?[ \t]*\([ \t]*|URI\.create\([ \t]*|new[ \t]+Uri\([ \t]*)?\$?[fF]?[\"'`]https?://[^\"'`/{$]{1,200}/")
HEAD = re.compile(r"[ \t]*(?:(?:export|default|async|public|private|protected|internal|static|override|suspend|final)[ \t]+){0,5}(?:func|def|function|fun|void|Task)\b")
NOTE = re.compile(r"[ \t]*(?://|#|\*|/\*)")
WORD = re.compile(r"(?<![\w.\"'])[A-Za-z_]\w*")
QUOTED = re.compile(r"\"[^\"\n]{0,300}\"|'[^'\n]{0,300}'")


def add_opens(text, out, lang):
    found = [m for m in OPEN[lang].finditer(text) if not FIXED.match(m[1])][:200]
    if not found or CHECKED.search(text) or not (READ.search(text) or INTO.search(text)):
        return
    if lang == "js" and not re.search(r"(?:from|require\()[ \t]*['\"](?:open|opn|better-opn|react-dev-utils/openBrowser)['\"]", text):
        return
    for m in found:
        no = text.count("\n", 0, m.start()) + 1
        row = out.rows[no - 1]
        if set(WORD.findall(QUOTED.sub(" ", m[1]))) & read_here(before(out.rows, no)) and not NOTE.match(row):
            out.add("electronopen", no, "중간", True)


def before(rows, no):
    """같은 함수 안에서 그 줄까지의 글."""
    start = max(0, no - 80)
    for i in range(no - 2, start, -1):
        if HEAD.match(rows[i][:300]):
            start = i
            break
    return "\n".join(r[:1000] for r in rows[start:no])


def read_here(text):
    """바깥에서 온 글을 담은 변수들."""
    hot = set(INTO.findall(text))
    rows = [([w.split(":")[-1].strip() for w in (m[1] or m[2]).split(",")], m[3]) for m in PUT.finditer(text)] + [([m[1]], m[2]) for m in TYPED.finditer(text)]
    for _ in range(3):
        for names, value in rows:
            if READ.search(value) or set(WORD.findall(QUOTED.sub(" ", value))) & hot:
                hot.update(names)
    return hot
