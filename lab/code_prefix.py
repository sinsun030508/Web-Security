"""정리한 경로가 바탕 폴더로 시작하는지 글로만 견주면서 끝의 `/`를 빠뜨린 곳을 찾는다.

바탕이 `/srv/files`면 `/srv/files-old/a`도 지나간다. 자바의 `Path.startsWith(Path)`는 폴더 이름 단위로 보므로 뺀다.
"""

import re

from lab.code_shared import NOTE

THING = r"[$@]?[A-Za-z_][\w.$]{0,60}?(?:->\w{1,40})?"
TIDY = r"\b(?:realpath|abspath|normpath|resolve|normalize|Join|Clean|Abs|EvalSymlinks|GetFullPath|expand_path|cleanpath|getCanonicalPath|canonicalPath|canonicalize|toRealPath|join)\b"
MADE = {
    "python": rf"^\s{{0,40}}(?P<name>\w{{1,40}})\s{{0,2}}=\s{{0,2}}(?P<how>[^\n]{{0,160}}{TIDY}\([^\n]{{0,160}})", "ruby": rf"^\s{{0,40}}(?P<name>@?\w{{1,40}})\s{{0,2}}=\s{{0,2}}(?P<how>[^\n]{{0,160}}{TIDY}[^\n]{{0,160}})",
    "js": rf"^\s{{0,40}}(?:const|let|var)\s{{1,3}}(?P<name>[\w$]{{1,40}})\s{{0,2}}=\s{{0,2}}(?P<how>[^\n]{{0,160}}{TIDY}\([^\n]{{0,160}})", "php": r"^\s{0,40}(?P<name>\$\w{1,40})\s{0,2}=\s{0,2}(?P<how>[^\n]{0,60}\brealpath\([^\n]{0,160})",
    "go": rf"^\s{{0,40}}(?P<name>\w{{1,40}})(?:,\s{{0,2}}\w{{1,10}})?\s{{0,2}}:?=\s{{0,2}}(?P<how>filepath\.{TIDY}\([^\n]{{0,160}})",
    "java": rf"^\s{{0,40}}(?:final\s{{1,3}})?(?:String|Path|File|var)\s{{1,3}}(?P<name>\w{{1,40}})\s{{0,2}}=\s{{0,2}}(?P<how>[^\n]{{0,160}}{TIDY}\([^\n]{{0,160}})",
    "kotlin": rf"^\s{{0,40}}va[lr]\s{{1,3}}(?P<name>\w{{1,40}})(?:\s{{0,2}}:\s{{0,2}}\w{{1,20}})?\s{{0,2}}=\s{{0,2}}(?P<how>[^\n]{{0,160}}{TIDY}[^\n]{{0,160}})", "cs": r"^\s{0,40}(?:var|string)\s{1,3}(?P<name>\w{1,40})\s{0,2}=\s{0,2}(?P<how>[^\n]{0,60}\bGetFullPath\([^\n]{0,160})",
}
MADE = {lang: re.compile(p) for lang, p in MADE.items()}
TEXT = r"(?:\.toString\(\)|\.getPath\(\)|\.getCanonicalPath\(\)|\.getAbsolutePath\(\)|\.path|\.canonicalPath|\.absolutePath)"
ASKS = {
    "python": rf"(?<![\w.])NAME\.startswith\(\s{{0,2}}(?:str\(\s{{0,2}})?(?P<base>{THING})\s{{0,2}}\)", "js": rf"(?<![\w.$])NAME\.startsWith\(\s{{0,2}}(?P<base>{THING})\s{{0,2}}\)",
    "php": rf"\b(?:str_starts_with|strpos)\(\s{{0,2}}NAME,\s{{0,2}}(?P<base>{THING})\s{{0,2}}\)", "go": rf"\bstrings\.HasPrefix\(\s{{0,2}}NAME,\s{{0,2}}(?P<base>{THING})\s{{0,2}}\)",
    "java": rf"(?<![\w.])NAME(?P<text>{TEXT})?\.startsWith\(\s{{0,2}}(?P<base>{THING}?)(?P<text2>{TEXT})?\s{{0,2}}\)", "cs": rf"(?<![\w.])NAME\.StartsWith\(\s{{0,2}}(?P<base>{THING})\s{{0,2}}(?:,\s{{0,2}}StringComparison\.\w{{1,30}}\s{{0,2}})?\)",
    "ruby": rf"(?<![\w.@])NAME(?:\.to_s)?\.start_with\?\(\s{{0,2}}(?P<base>{THING})(?:\.to_s)?\s{{0,2}}\)",
}
ASKS["kotlin"] = ASKS["java"]
LANGS = set(MADE)
FOLDER = re.compile(r"(?i:root|base|dir|folder|upload|public|static|storage|files?\b|dest|target|workspace|media|home)")
ENDS = re.compile(r"(?i:\bsep\b|separator|SEP\b)|[\"'`][/\\]{1,2}[\"'`]|[/\\][\"'`]\)?;?\s*$|\bcommonpath|relative")


def add_prefixes(text, out):
    lang = out.lang
    if not re.search(r"startswith|startsWith|StartsWith|HasPrefix|start_with|strpos|str_starts", text):
        return
    rows = ["" if NOTE.match(row) else row[:400] for row in text.split("\n")]
    made, defined = {}, {}
    for no, row in enumerate(rows):
        if "=" in row and (m := re.match(r"\s{0,40}(?:[\w<>\[\]]{1,30}\s{1,3}){0,5}([$@]?[\w.]{1,60}(?:->\w{1,40})?)(?:,\s{0,2}\w{1,10})?(?:\s{0,2}:\s{0,2}\w{1,20})?\s{0,2}:?=(?!=)\s{0,2}(.{0,300})", row)):
            defined.setdefault(m[1].split(".")[-1], []).append(m[2])
        if m := MADE[lang].match(row):
            made[m["name"]] = (no, m["how"])
        elif made and re.search(r"if\b|return\b|unless\b|&&|\|\||require\(", row):
            for name, (at, how) in list(made.items()):
                if name not in row or no - at > 12:
                    continue
                m = re.search(ASKS[lang].replace("NAME", re.escape(name)), row)
                if not m or not FOLDER.search(m["base"]):
                    continue
                if lang in ("java", "kotlin") and not (m["text"] or m["text2"] or re.search(r"[gG]etCanonicalPath|canonicalPath|getAbsolutePath|absolutePath|\bString\s", rows[at])):
                    continue  # Path끼리는 폴더 이름 단위로 견준다
                near = "\n".join(rows[max(0, at - 3):no + 3])
                if ENDS.search(re.sub(re.escape(how), "", near)) or any(ENDS.search(h.strip()) for h in defined.get(m["base"].split(".")[-1], [])):
                    continue
                out.add("prefixcheck", no + 1, "중간", unsure=m["base"].split(".")[-1] not in defined)
                break
