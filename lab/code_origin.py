"""다른 사이트에 답을 읽게 하는 코드(CORS)에서, 출처를 그대로 되돌려 주거나 글자의 일부만 견주는 곳을 찾는다.

쿠키를 함께 보내게 한 곳(Allow-Credentials)만 본다. 함수를 불러 확인하면 그 안을 알 수 없으므로 알리지 않는다.
"""

import re

LANGS = {"python", "js", "php", "java", "go", "conf"}
HEADER = re.compile(r"[\"'`]access-control-allow-origin(?:[\"'`]\s{0,5}\]?\s{0,5}(?:,|=>|=|:)\s{0,5}([^;\n]{1,200})|:\s{0,3}([^;\n]{1,200}))", re.I)
CREDS = re.compile(r"access-control-allow-credentials[\"'`]?\]?\s{0,5}(?:,|=>|=|:|\s)\s{0,5}[\"'`]?true\b|\bcredentials\s{0,3}:\s{0,3}true\b|\b(?:supports|allow)_credentials\s{0,3}=\s{0,3}True\b|\.(?:setA|a)llowCredentials\(\s{0,3}true", re.I)
SENT = re.compile(r"headers?\s{0,3}(?:\?\.|\.)\s{0,3}origin\b|[\[(]\s{0,3}[\"'`]origin[\"'`]|\bHTTP_ORIGIN\b", re.I)
KEEP = re.compile(r"[ \t]{0,60}(?:(?:const|let|var|String|final)\s{1,3}){0,3}\$?(\w{1,40})\s{0,3}(?::?=)(?!=)\s{0,3}(\S.{0,300})")
CHOICE = re.compile(r"(?<!\?)\?(?![?.])|\bif\b|&&|\bin\b")
CALLBACK = re.compile(r"\borigin\s{0,3}(?::\s{0,3}(?:async\s{1,3})?(?:function\s{0,3}\w{0,40}\s{0,3})?)?\(\s{0,3}(\w{1,40})\s{0,3},\s{0,3}\w{1,40}\s{0,3}\)\s{0,3}(?:=>\s{0,3})?\{?")
NOTE = re.compile(r"\s{0,60}(?:#|//|\*|/\*)")
QUOTED = r"[\"'`]((?:\\.|[^\"'`\\\n]){1,200})[\"'`]"
SETTING = [  # 라이브러리에 정규식으로 적는 곳
    ("js", re.compile(r"\borigin\s{0,3}:\s{0,3}(?:\[[^\]\n]{0,300}?)?/((?:\\.|[^/\\\n]){1,300})/[a-z]{0,4}(?=\s{0,3}[,}\]\n])"), "search"),
    ("python", re.compile(rf"\b(?:allow_origin_regex\s{{0,3}}=)\s{{0,3}}(?:re\.compile\(\s{{0,3}})?r?{QUOTED}"), "full"),
    ("java", re.compile(r"\b(?:allowedOriginPatterns|addAllowedOriginPattern|setAllowedOriginPatterns)\([^\"\n]{0,60}\"([^\"\n]{1,200})\""), "glob"),
    ("conf", re.compile(r"^[ \t]{0,40}[\"']?~\*?((?:\\.|[^\"'\s\\]){1,300})[\"']?[ \t]+\$http_origin\b", re.M), "search"),
]


def loose(pattern, how):
    """이 정규식(또는 별표 모양)이 남이 살 수 있는 이름까지 통과시키는지."""
    if how == "glob":
        return bool(re.search(r"\*[a-z0-9]", pattern, re.I))
    if pattern in (".*", ".+", "^.*$", "^.+$", "^(.*)$", ".*?"):
        return True
    if not re.search(r"\\?\.[a-z]{2,}|localhost|127", pattern, re.I):
        return False
    body = pattern.removeprefix("^").removeprefix("(").removesuffix(")").removesuffix("$")
    if how == "search":
        if not pattern.rstrip(")").endswith("$"):
            return "localhost" not in pattern and "127" not in pattern
        if not pattern.startswith(("^", "(^")) and not body.startswith((r"\.", "://", r":\/\/", r"\/\/")):
            return True
    # 별표 바로 뒤에 이름이 오면 `evilshop.example`이 통과한다
    if re.search(r"(?:\.|\]|\\w|\\S)[*+]\??\)?[a-z0-9]", pattern, re.I):
        return True
    # 앞쪽의 점을 그대로 두면 `wwwXshop.example`이 통과한다
    return bool(re.search(r"(?<![\\\w\]])[a-z0-9-]{1,63}(?<!\\)\.(?![*+?{])[a-z0-9-]{1,63}\\?\.[a-z]{2,}", re.sub(r"\\/", "/", body), re.I))


def weak(name, row):
    """이 줄이 출처의 일부만 견주는지."""
    who = rf"\$?\b{re.escape(name)}\b"
    for m in re.finditer(rf"{who}(?:\?)?\.(endsWith|startsWith|includes|endswith|startswith|contains|indexOf|find)\(\s{{0,3}}{QUOTED}", row):
        if m[1].lower() == "endswith" and m[2].startswith((".", "://")) or m[1].lower() == "startswith" and m[2].endswith(":"):
            continue
        return True
    for m in re.finditer(rf"\b(str_ends_with|str_starts_with|str_contains|strpos|stripos|strstr|strings\.HasSuffix|strings\.HasPrefix|strings\.Contains)\(\s{{0,3}}{who}\s{{0,3}},\s{{0,3}}{QUOTED}", row):
        if m[1] in ("str_ends_with", "strings.HasSuffix") and m[2].startswith((".", "://")):
            continue
        return True
    if re.search(rf"{QUOTED}\s{{1,3}}in\s{{1,3}}{who}", row):
        return True
    found = re.search(rf"/((?:\\.|[^/\\\n]){{1,300}})/[a-z]{{0,4}}\.test\(\s{{0,3}}{who}|{who}(?:\?)?\.match\(\s{{0,3}}/((?:\\.|[^/\\\n]){{1,300}})/", row)
    if found:
        return loose(found[1] or found[2], "search")
    found = re.search(rf"\bre\.(search|match|fullmatch)\(\s{{0,3}}r?{QUOTED}\s{{0,3}},\s{{0,3}}{who}", row) or re.search(rf"\b(preg_match)\(\s{{0,3}}[\"'][/#~]([^\"'\n]{{1,200}})[/#~][a-z]{{0,4}}[\"']\s{{0,3}},\s{{0,3}}{who}", row)
    return bool(found) and loose(found[2] if found[1] != "match" else "^" + found[2].removeprefix("^"), "full" if found[1] == "fullmatch" else "search")


def add_origins(text, out):
    if out.lang not in LANGS or "origin" not in text.lower() or not CREDS.search(text):
        return
    line = lambda at: text.count("\n", 0, at) + 1  # noqa: E731
    rows = [("" if NOTE.match(row) else row[:1000]) for row in text.split("\n")]
    for lang, rule, how in SETTING:
        if lang == out.lang:
            for m in rule.finditer(text):
                if rows[line(m.start(1)) - 1].strip() and loose(m[1], how):
                    out.add("weakorigin", line(m.start(1)), "높음")
    if out.lang == "conf":
        return
    for no, row in enumerate(rows):
        if out.lang == "js" and (m := CALLBACK.search(row)):  # cors 꾸러미에 함수로 적은 것
            for k, inside in enumerate(rows[no:no + 12]):
                if weak(m[1], inside):
                    out.add("weakorigin", no + k + 1, "높음")
        for m in HEADER.finditer(row):
            value = (m[1] or m[2]).strip()
            read = SENT.search(value)
            if CHOICE.search(value):  # 그 자리에서 골라 적은 것
                continue
            names = [n for n in re.findall(r"[A-Za-z_]\w{0,40}", re.sub(r"[\"'`][^\"'`$]{0,200}[\"'`]", "", value)) if n.lower() not in ("headers", "request", "req", "r")]
            name, start = next((n for n in names if re.search("origin", n, re.I) or len(names) == 1), ""), no
            if not read:
                if not name:
                    continue
                for back in range(no, max(-1, no - 30), -1):  # 이 값을 어디서 읽었는지
                    kept = KEEP.match(rows[back])
                    if kept and kept[1] == name:
                        if SENT.search(kept[2]):
                            read, start = True, back
                        break
                if not read and out.lang == "go":
                    start = max(0, no - 6)
                elif not read:
                    continue
            between = rows[start:no + 1] if name else rows[max(0, no - 6):no + 1]
            who = name or "origin"
            hit = next((start + k if name else max(0, no - 6) + k for k, r in enumerate(between) if weak(who, r)), None)
            if hit is not None:
                out.add("weakorigin", hit + 1, "높음")
                out.found.pop(("cors", no + 1), None)
            elif any(checked(r, who, k) for k, r in enumerate(between)):
                out.found.pop(("cors", no + 1), None)
            elif out.lang != "go":
                out.add("cors", no + 1, "높음")


def checked(row, name, at):
    """출처를 무엇과든 견주거나 다른 함수에 넘긴 줄인지. 비어 있는지만 본 것은 치지 않는다."""
    if HEADER.search(row):
        row = HEADER.sub("", row)
    if at == 0 and (kept := KEEP.match(row)) and kept[1] == name and not CHOICE.search(kept[2]):
        return False
    who = rf"(?:\$?\b{re.escape(name)}\b|headers?\s{{0,3}}\.\s{{0,3}}origin\b|HTTP_ORIGIN\b|[\"']origin[\"']\s{{0,2}}[\])])"
    return bool(re.search(who, row, re.I) and re.search(r"[!=]==?|\bin\b|" + who + r"\??\.\w{1,40}\(|\w\(.*" + who + r"|\[.*" + who + r"|\bcase\b", re.sub(r"\b(?:if|isset|empty|while)\s{0,3}\(", "", row), re.I))
