"""파일을 올린 사람이 적은 종류(Content-Type)를 그대로 돌려주는 곳을 찾는다.

저장해 둔 `mimetype`이나 `content_type`을 응답의 종류로 쓰고, 같은 함수에 내려받게 하거나 목록과 견주는 코드가 없을 때만 알린다.
"""

import re

from lab.code_shared import NOTE, part

LANGS = {"python", "js", "php", "java", "go", "ruby", "cs"}
KIND = r"(?:mime_?type|content_?type|media_?type|mime)"
GIVEN = {
    "python": rf"\b(?:mimetype|content_type|media_type)\s{{0,3}}=\s{{0,3}}(?!self\.)\w{{1,40}}(?:\.{KIND}\b|\[[\"']{KIND}[\"']\])|[\"']content-type[\"']\]?\s{{0,3}}[:=]\s{{0,3}}(?!self\.|re[sq]|resp)\w{{1,40}}(?:\.{KIND}\b|\[[\"']{KIND}[\"']\])",
    "js": rf"\bres(?:ponse)?\.(?:type|contentType)\(\s{{0,3}}\w{{1,40}}\.{KIND}\b|\bres(?:ponse)?\.(?:set|setHeader|header)\(\s{{0,3}}[\"'`]content-type[\"'`]\s{{0,3}},\s{{0,3}}(?!res|upstream|proxy)\w{{1,40}}\.{KIND}\b",
    "php": rf"\bheader\(\s{{0,3}}[\"']content-type:\s{{0,3}}[\"']?\s{{0,3}}\.?\s{{0,3}}\{{?\$\w{{1,40}}(?:\[[\"']?(?:{KIND}|type)[\"']?\]|->(?:{KIND}|type)\b)|[\"']content-type[\"']\s{{0,3}}=>\s{{0,3}}\$(?!res)\w{{1,40}}(?:\[[\"']{KIND}[\"']\]|->{KIND}\b)",
    "java": r"\.contentType\(\s{0,3}MediaType\.(?:parseMediaType|valueOf)\(\s{0,3}\w{1,40}\.get(?:ContentType|MimeType|MediaType|FileType)\(\)|\bresponse\.setContentType\(\s{0,3}\w{1,40}\.get(?:ContentType|MimeType|MediaType|FileType)\(\)|\"content-type\"\s{0,3},\s{0,3}(?!res)\w{1,40}\.get(?:ContentType|MimeType|MediaType|FileType)\(\)",
    "go": r"\bw\.Header\(\)\.Set\(\s{0,3}\"content-type\"\s{0,3},\s{0,3}(?!res|resp)\w{1,40}\.(?:ContentType|MimeType|MIMEType|Mime|MediaType)\b|\bc\.Data\([^,\n]{1,60},\s{0,3}\w{1,40}\.(?:ContentType|MimeType|MIMEType)\b",
    "ruby": rf"\bsend_(?:data|file)\b[^\n]{{0,200}}\btype:\s{{0,3}}(?!response)@?\w{{1,40}}(?:\.\w{{1,40}})?\.{KIND}\b",
    "cs": r"\breturn\s{1,3}(?:File|PhysicalFile|Results\.File)\([^\n]{1,120},\s{0,3}\w{1,40}\.(?:ContentType|MimeType|MediaType)\s{0,3}\)",
}
GIVEN = {lang: re.compile(p, re.I) for lang, p in GIVEN.items()}
ANSWER = re.compile(r"\b(?:\w{0,20}Response|send_file|send_from_directory|make_response)\(|\bresp(?:onse)?\.headers\[|\bself\.set_header\(")
FILE = re.compile(r"\b(?:upload|attachment|avatar|photo|document|file|image|picture|media|blob)", re.I)
SAFE = re.compile(r"\battachment\s{0,3}[;\"'(:,]|as_attachment\s{0,3}=\s{0,3}(?!False)|\bres(?:ponse)?\.(?:attachment|download)\(|(?-i:\b(?:ALLOWED|SAFE|INLINE|KINDS|WHITE\w{0,10}|ACCEPTED)\w{0,20})|\ballowed\w{0,20}|\bin_array\(|content-security-policy[^\n]{0,20}\bsandbox", re.I)


def add_kinds(text, out):
    lang = out.lang
    if not GIVEN[lang].search(text):
        return
    rows = ["" if NOTE.match(row) else row[:1000] for row in text.split("\n")]
    for no, row in enumerate(rows):
        if GIVEN[lang].search(row) and (lang != "python" or ANSWER.search("\n".join(rows[max(0, no - 8):no + 1]))):
            near = "\n".join(part(rows, no, lang))
            if FILE.search(near) and not SAFE.search(near):
                out.add("usermime", no + 1, "중간", unsure=True)
