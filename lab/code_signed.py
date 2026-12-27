"""서명한 주소를 너무 오래 열어 두는 곳(longlink)과, 올릴 파일의 크기를 정하지 않은 올리기 허락(openupload)을 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go"}
SIGN = re.compile(r"(?i)\b(?:generate_?presigned_?url|get_?signed_?url(?:promise)?|generate_?signed_?url|presigned_url|createPresignedRequest|temporary_?url|temporaryUploadUrl|Presign(?:Get|Put)Object|Get(?:Pre)SignedUrl(?:Request|Async)?|GeneratePresignedUrlRequest|(?:Get|Put)ObjectPresignRequest|generate_(?:blob|container|account|file|share)_sas|generateBlobSASQueryParameters|generateAccountSASQueryParameters|(?:Blob|Account|Share|DataLake)SasBuilder|BlobServiceSasSignatureValues|AccountSasSignatureValues|generateSas(?:Url|Uri)?|createSignedUrls?|SignedURL|presignedGetObject|presignedPutObject|presigned_get_object|presigned_put_object|signUrl)(?:\.builder)?\s{0,3}[({]")
NAMED = re.compile(r"(?i)\b(?:X-Amz-)?(?:expires(?:_?in|_?on|_?at|_?seconds)?|expiry(?:_?time|_?date)?|expiration(?:_?time|_?date)?|signatureDuration|signature_duration|WithPresignExpires|maxAge|se)\b[\"']?\)?\s{0,3}(?::|=>|=|\()\s{0,3}([^\n]{1,200})")
PLACED = re.compile(r"\b(?:createSignedUrls?|presigned(?:Get|Put)Object|temporaryUrl|temporary_url|createPresignedRequest)\((.{1,400})")
DAY = 86400
UNIT = {"second": 1, "minute": 60, "hour": 3600, "day": DAY, "week": 7 * DAY, "month": 30 * DAY, "year": 365 * DAY}
N = r"(\d{1,6}(?:\s{0,2}\*\s{0,2}\d{1,6}){0,3})"
WORDS = [
    re.compile(rf"(?i)\b(?:timedelta|relativedelta|Duration\.from\w{{0,8}})\([^()\n]{{0,60}}?\b(day|week|hour|month|year|minute)s?\s{{0,3}}[=:]\s{{0,3}}{N}"),
    re.compile(rf"(?i)\b(?:add|from|of|plus)_?(Day|Week|Hour|Month|Year|Minute)s?\(\s{{0,3}}{N}"),
    re.compile(rf"(?i)(?<![\w.]){N}\.(day|week|hour|month|year|minute)s?\b"),
    re.compile(r"(?i)[\"']\+?\s?(\d{1,5})\s?(day|week|hour|month|year|minute)s?[\"']"),
]
GO = re.compile(r"(?<![\w.])(\d{1,6}(?:\s{0,2}\*\s{0,2}\d{1,6}){0,3})\s{0,2}\*\s{0,2}time\.(Hour|Minute|Second)|time\.(Hour|Minute|Second)\s{0,2}\*\s{0,2}(\d{1,6}(?:\s{0,2}\*\s{0,2}\d{1,6}){0,3})")
YEAR = re.compile(r"[\"'](?:\d{1,2}[-/]\d{1,2}[-/](\d{4})|(\d{4})-\d{1,2}(?:-\d{1,2})?[^\"'\n]{0,30})[\"']")
PURE = re.compile(r"\s{0,3}(?:Date\.now\(\)\s{0,3}\+\s{0,3}|(?:Math\.floor\()?Date\.now\(\)\s{0,3}/\s{0,3}1000\)?\s{0,3}\+\s{0,3}|time\.time\(\)\s{0,3}\+\s{0,3}|time\(\)\s{0,3}\+\s{0,3}|int\(|new Date\(Date\.now\(\)\s{0,3}\+\s{0,3})?([\d_]{1,16}(?:\s{0,2}\*\s{0,2}[\d_]{1,12}){0,5})(?![\w.\"'])")
POST = re.compile(r"\b(?:createPresignedPost|generate_presigned_post|presigned_post|generate_signed_post_policy_v4|generateSignedPostPolicyV4|GenerateSignedPostPolicyV4|PresignPostObject|newPostPolicy|PostObjectV4)\s{0,3}\(")
DECLARED = re.compile(r"\bcreatePresignedPost\((?:\w{1,40}\??\s{0,3}:|\s{0,3}$)[^\n]{0,300}\)?\s{0,3}:|\bcreatePresignedPost\(\s{0,3}$")
SIZE = re.compile(r"(?i)content[-_]?length(?:[-_]?range)?\b")
MADE = re.compile(r"^\s{0,40}(?:export\s|async\s|public\s|private\s|static\s|final\s){0,5}(?:def|func|function|fun|class|interface|import|from|using|use|require)\b")
TESTS = re.compile(r"\bdescribe\(|\bdef test_|\bfunc Test|@Test\b|\[Fact\]|class \w{0,60}Test(?:Case)?\b")


def times(text) -> int:
    out = 1
    for part in text.replace("_", "").split("*"):
        out *= int(part)
    return out


def seconds(expr) -> float:
    """기한을 적은 글이 몇 초인지. 모르면 0."""
    best = 0
    for no, rule in enumerate(WORDS):
        for m in rule.finditer(expr):
            unit, count = (m[1], m[2]) if no < 2 else (m[2], m[1])
            best = max(best, UNIT[unit.lower()] * times(count))
    for m in GO.finditer(expr):
        best = max(best, UNIT[(m[2] or m[3]).lower()] * times(m[1] or m[4]))
    for m in YEAR.finditer(expr):
        if int(m[1] or m[2]) >= 2035:
            best = max(best, 10 * 365 * DAY)
    if not best and (m := PURE.match(expr)):
        best = times(m[1])
        if "Date.now()" in m[0] and "1000)" not in m[0].split("+")[0].replace(" ", ""):
            best /= 1000
    return best


def add_signed(text, out):
    if TESTS.search(text):
        return
    rows = text.split("\n")
    longs = {}
    for no, row in enumerate(rows):
        if len(row) > 2000 or NOTE.match(row) or MADE.match(row):
            continue
        if SIGN.search(row):
            for at in range(max(0, no - 6), min(len(rows), no + 14)):
                near = rows[at]
                if at > no and not near.strip():
                    break
                if len(near) > 2000 or NOTE.match(near) or MADE.match(near):
                    continue
                found = [seconds(m[1]) for m in NAMED.finditer(near)]
                if m := PLACED.search(near):
                    head = m[1].split(",")
                    found += [seconds(" " + part) for part in head[1:4]]
                if (length := max(found, default=0)) >= 7 * DAY:
                    longs[at + 1] = max(longs.get(at + 1, 0), length)
        if POST.search(row) and not DECLARED.search(row) and not SIZE.search(text):
            out.add("openupload", no + 1, "중간", True)
    for no, length in sorted(longs.items()):
        out.add("longlink", no, "중간" if length > 31 * DAY else "낮음", True)
