"""로그인 토큰을 주소에 실어 이동시키는 곳을 찾는다.

이동시키는 줄 안에 `?token=`이나 `#access_token=` 같은 이름과, 바로 뒤에 변수가 있을 때만 알린다.
메일에 넣는 재설정 링크는 이동이 아니므로 보지 않는다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "java", "go", "ruby", "cs"}
NAME = r"[?&#](?:access_?token|refresh_?token|id_?token|auth_?token|session_?token|session_?id|session|token|jwt|api_?key|password)="
FILL = {
    "python": r"(?:\{(?!\})|[\"']\s{0,3}\+|%s|\{\})", "js": r"(?:\$\{|[\"'`]\s{0,3}\+)", "php": r"(?:\{?\$|[\"']\s{0,3}\.)", "java": r"\"\s{0,3}\+", "go": r"(?:%[sv]|[\"`]\s{0,3}\+)", "ruby": r"(?:#\{|[\"']\s{0,3}\+)", "cs": r"(?:\{|\"\s{0,3}\+)",
}
MOVE = {
    "python": r"(?<!def )\b(?:redirect|RedirectResponse|HttpResponseRedirect)\(", "js": r"\.redirect\(|\bredirect\(|\blocation(?:\.href)?\s{0,3}=(?!=)|\blocation\.(?:assign|replace)\(|\bwriteHead\(\s{0,3}30\d", "php": r"\bheader\(\s{0,3}[\"']location:|\bredirect\(|->redirect\(|RedirectResponse\(",
    "java": r"\bsendRedirect\(|\"redirect:|\bURI\.create\(|\bRedirectView\(|\.location\(", "go": r"\bhttp\.Redirect\(|\.Redirect\(", "ruby": r"\bredirect_to\b|\bredirect\b", "cs": r"\bRedirect(?:Permanent)?\(",
}
SPOT = {lang: re.compile(f"(?:{MOVE[lang]})[^\\n]{{0,300}}?{NAME}{FILL[lang]}", re.I) for lang in LANGS}
HINT = re.compile(NAME, re.I)
MADE = re.compile(r"(?:unsubscribe|verify|invite|confirm)", re.I)


def add_tokens(text, out):
    if not HINT.search(text):
        return
    spot = SPOT[out.lang]
    for no, row in enumerate(text.split("\n"), 1):
        row = row[:1000]
        if HINT.search(row) and not NOTE.match(row) and spot.search(row) and not MADE.search(row):
            out.add("urltoken", no, "중간")
