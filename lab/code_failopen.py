"""확인하다가 오류가 나면 통과시키는 코드를 찾는다.

이름이 확인하는 함수(`verify…`, `can…`, `isAdmin`)의 오류를 받는 곳이 참을 돌려주거나 다음 단계로 넘기는지를 본다.
참이 거절을 뜻하는 이름(`isExpired`, `isBlocked`)과, 일부러 그랬다고 적어 둔 곳은 보지 않는다.
"""

import re

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby"}
CHECKS = re.compile(r"^(?:_{0,2}(?:async_?)?)(?:(?:[iI]s|[hH]as|[cC]an|[mM]ay|[cC]heck|[vV]erify|[vV]alidate|[aA]uthorize|[aA]uthenticate|[eE]nsure|[rR]equire|[aA]llow)(?=[A-Z_])\w{0,40}|(?:verify|authorize|authenticate|authorized|authenticated|validate_token|permitted))$")
ABOUT = re.compile(r"auth(?!or)|admin|permi|access|allow|captcha|token|signature|signed|sig(?![a-z])|session|login|passw|role|owner|secret|credential|webhook|csrf|otp|mfa|licen[sc]e|trust|origin|ticket|identity|jwt|can(?=[A-Z_])", re.I)
REVERSED = re.compile(r"expir|invalid|block|revok|deni|lock|ban(?:ned)?|error|fail|empty|missing|needs?|unauth|disabl|not(?=[A-Z_])|stale|optional|soft|availab|support|exist|install|enabled|required", re.I)
MEANT = re.compile(r"fail.?(?:open|soft)|on purpose|intentional|best.?effort|일부러", re.I)
NAMES = {
    "python": r"^(?P<pad>[ \t]*)(?:async[ \t]+)?def[ \t]+(?P<name>\w{1,60})", "ruby": r"^(?P<pad>[ \t]*)def[ \t]+(?:self\.)?(?P<name>\w{1,60})",
    "js": r"(?:\bfunction\s{1,3}(?P<name>\w{1,60})\s{0,3}\(|\b(?:const|let)\s{1,3}(?P<name2>\w{1,60})\s{0,3}(?::[^=\n]{1,80})?=\s{0,3}(?:async\s{0,3})?(?:\([^)\n]{0,200}\)|\w{1,40})(?:\s{0,3}:[^=\n]{1,80})?\s{0,3}=>|^[ \t]*(?:(?:public|private|protected|static|async)[ \t]+){0,3}(?P<name3>(?!if|for|while|switch|catch|return)\w{1,60})[ \t]{0,3}\([^()\n]{0,200}\)(?:[ \t]{0,3}:[^{\n]{1,80})?[ \t]{0,3}\{)",
    "php": r"\bfunction\s{1,3}&?(?P<name>\w{1,60})\s{0,3}\(", "kotlin": r"\bfun\s{1,3}(?:\w{1,40}\.)?(?P<name>\w{1,60})\s{0,3}\(",
    "java": r"\b(?:boolean|Boolean)\s{1,3}(?P<name>\w{1,60})\s{0,3}\(", "cs": r"\b(?:bool|Task<bool>|ValueTask<bool>)\s{1,3}(?P<name>\w{1,60})\s{0,3}\(",
}
NAMES = {lang: re.compile(p, re.M) for lang, p in NAMES.items()}
LINE = r"[ \t]*(?![ \t])(?:(?!return\b|raise\b|throw\b|\}|if\b|else\b|abort\b|next\b)[^\n]{0,200})?\n"
CAUGHT = {
    "python": re.compile(rf"^(?P<pad>[ \t]*)except\b[^\n:]{{0,120}}:[^\n]{{0,80}}\n(?:{LINE}){{0,4}}?(?P=pad)[ \t]+(?P<pass>return True)\b", re.M),
    "ruby": re.compile(rf"^[ \t]*rescue\b[^\n]{{0,120}}\n(?:{LINE}){{0,4}}?[ \t]*(?P<pass>(?:return )?true)[ \t]*\n", re.M),
}
BRACES = re.compile(rf"\bcatch\b[ \t]*(?:\([^)\n]{{0,120}}\))?\s{{0,40}}\{{[ \t]*(?:\n(?:{LINE}){{0,4}}?[ \t]*)?(?P<pass>return true\b|(?:return )?next\(\)|true[ \t]*\n[ \t]*\}})", re.M)
NEW_CLASS = re.compile(r"^(?:class|module|(?:export\s)?(?:abstract\s|final\s|public\s)*class)\b", re.M)


def add_fails(text, out):
    lang = out.lang
    pattern = CAUGHT.get(lang, BRACES)
    if not pattern.search(text):
        return
    defs = [(m.start(), next(v for k, v in m.groupdict().items() if k.startswith("name") and v)) for m in NAMES[lang].finditer(text)]
    rows = text.split("\n")
    for m in pattern.finditer(text):
        name, start = next(((n, at) for at, n in reversed(defs) if at < m.start()), ("", 0))
        if not name or not CHECKS.match(name) or REVERSED.search(name):
            continue
        body = text[start:m.end()]
        no = text.count("\n", 0, m.start("pass")) + 1
        if len(body) > 4000 or not (ABOUT.search(name) or name in ("verify",) and ABOUT.search(body)) or MEANT.search("\n".join(rows[max(0, no - 6):no + 1])):
            continue
        if "next" in m["pass"] and not re.match(r"require|ensure|verify|check|authorize|authenticate|is", name):
            continue
        out.add("failopen", no, "높음")
