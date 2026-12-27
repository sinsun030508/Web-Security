"""bcrypt에 비밀번호 말고 다른 값까지 이어 붙여 넣는 곳(bcryptjoin).

bcrypt는 72바이트까지만 읽는다. 앞에 붙은 값이 길면 비밀번호가 그 뒤로 밀려나 아무 비밀번호나 맞게 된다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "ruby", "go", "java", "kotlin", "cs", "rust"}
ENCODER = r"\b\w{0,30}(?:[Pp]asswordEncoder|[Bb][Cc]rypt\w{0,20})\.(?:encode|matches)\("
CALLS = {
    "python": r"\bbcrypt\.(?:hashpw|checkpw|hash|verify)\(", "js": r"\b[bB]crypt(?:js)?\.(?:hash|hashSync|compare|compareSync)\(", "php": r"\bpassword_(?:hash|verify)\(", "ruby": r"\bBCrypt::Password\.create\(|\bBCrypt::Password\.new\([^)\n]{1,80}\)(?:\s?==\s?|\.is_password\?\()",
    "go": r"\bbcrypt\.GenerateFromPassword\(|\bbcrypt\.CompareHashAndPassword\((?=[^\n]{1,300}\))", "java": r"\bBCrypt\.(?:hashpw|checkpw)\(|" + ENCODER, "kotlin": r"\bBCrypt\.(?:hashpw|checkpw)\(|" + ENCODER, "cs": r"\bBCrypt\.(?:HashPassword|Verify)\(", "rust": r"\bbcrypt::(?:hash|verify)\(",
}
CALLS = {lang: re.compile(pattern) for lang, pattern in CALLS.items()}
QUOTE = re.compile(r"\"(?<!\\\")(?:\\.|[^\"\\\n])*\"|'(?<!\\')(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\\n])*`")
HOLES = {"python": r"\{([^{}\n]{1,80})\}", "js": r"\$\{([^{}\n]{1,80})\}", "php": r"\{?(\$\w[\w>()-]{0,60}(?:\[[^\]\n]{0,30}\])?)\}?", "ruby": r"#\{([^{}\n]{1,80})\}", "kotlin": r"\$\{?([\w.]{1,80})\}?", "cs": r"\{([^{}\n]{1,80})\}"}
FIXED = re.compile(r"\A\s{0,9}(?:[\"'`]|[A-Z][A-Z0-9_]*\s{0,9}\Z|(?:self::|static::|[A-Z]\w{0,40}::)[A-Z_]+\s{0,9}\Z)|(?i:pepper|salt|secret|config|environ|getenv|process\.env|\bENV\b|_env\b)")
SAFE = re.compile(r"(?<!\d)72(?!\d)|enhancedEntropy|\b(?:PASSWORD_ARGON2|Argon2|SCrypt|Pbkdf2)", re.I)


def first(text, skip=0):
    """괄호 바로 뒤의 인자 하나. `skip`이면 그만큼 건너뛴다. 끝을 못 찾으면 빈 글."""
    depth, start, at = 0, 0, 0
    while at < len(text):
        if m := QUOTE.match(text, at):
            at = m.end()
            continue
        c = text[at]
        if c in "([{":
            depth += 1
        elif c in ")]}" and depth:
            depth -= 1
        elif not depth and (c == ")" or c == ","):
            if not skip or c == ")":
                return text[start:at].strip() if not skip else ""
            skip, start = skip - 1, at + 1
        at += 1
    return ""


def bare(text):
    """글을 바이트로 바꾸는 껍데기를 벗긴 인자."""
    text = text.strip()
    for _ in range(3):
        now = re.sub(r"\.(?:encode|getBytes|toByteArray|toString|trim|as_bytes)\([^()]{0,40}\)\Z", "", text)
        if m := re.fullmatch(r"\[\]byte\((.{1,400})\)", now, re.S):
            now = m[1]
        elif now.startswith("(") and first(now[1:]) == now[1:-1].strip():
            now = now[1:-1].strip()
        if now == text:
            break
        text = now
    return text


def split(text, mark):
    """가장 바깥에 있는 `+`나 `.`에서 자른 조각들."""
    out, depth, start, at = [], 0, 0, 0
    while at < len(text):
        if m := QUOTE.match(text, at):
            at = m.end()
            continue
        c = text[at]
        depth += (c in "([{") - (c in ")]}")
        if not depth and c == mark:
            out.append(text[start:at])
            start = at + 1
        at += 1
    return [*out, text[start:]]


def joined(text, lang):
    """서로 다른 값 두 개 이상을 이어 붙였는지. 정해 둔 상수와 소금은 세지 않는다."""
    text = bare(text)
    parts = split(text, "." if lang == "php" else "+")
    if len(parts) == 1:
        if lang in HOLES and (m := re.fullmatch(r"(?:[fF]|\$)?(?:" + QUOTE.pattern + ")", text)):
            if lang == "python" and text[0] not in "fF" or lang == "js" and text[0] != "`" or lang == "cs" and text[0] != "$" or lang in ("php", "ruby", "kotlin") and text[0] == "'":
                return False
            parts = re.findall(HOLES[lang], m[0])
        elif lang == "go" and (m := re.match(r"fmt\.Sprintf\(", text)) or lang == "rust" and (m := re.match(r"&?format!\(", text)) or lang in ("java", "kotlin") and (m := re.match(r"String\.format\(", text)):
            parts = split(text[m.end():-1], ",")[1:]
    return len({p.strip() for p in parts if p.strip() and not FIXED.search(p)}) > 1


def add_joins(text, out):
    if not CALLS[out.lang].search(text):
        return
    rows = ["" if len(row) > 1000 or NOTE.match(row) else row for row in text.split("\n")]
    for no, row in enumerate(rows):
        for m in CALLS[out.lang].finditer(row):
            given = "\n".join([row[m.end():], *rows[no + 1:no + 4]])
            near = "\n".join(rows[max(0, no - 12):no + 3])
            if SAFE.search(near):
                continue
            arg = first(given if m[0].endswith("(") else given + ")", 1 if m[0].startswith("bcrypt.Compare") else 0)
            if m[0].endswith("== ") or m[0].endswith("=="):
                arg = re.split(r"\n| (?:&&|\|\||\?|then|and)(?: |\Z)", arg)[0]
            name = re.fullmatch(r"\$?\w{1,40}", bare(arg))
            if name:  # 바로 위에서 만든 값이면 그 줄을 본다
                made = re.compile(r"(?:^|[\s(])" + re.escape(name[0]) + r"(?:\s?:\s?\w{1,20})?\s{0,3}:?=\s{0,3}(?![=~>])([^\n]{1,400})")
                before = next((x for old in reversed(rows[max(0, no - 8):no]) if (x := made.search(old))), None)
                arg = re.sub(r"\s{0,3}(?:;.*|//.*|(?<=\s)#.*)?\Z", "", before[1]) if before else ""
            if arg and joined(arg, out.lang):
                out.add("bcryptjoin", no + 1, "중간", unsure=True)
                break
