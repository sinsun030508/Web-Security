"""문자나 메일로 보낸 인증번호를 응답에도 실어 보내는 서버 코드(codeback)를 찾는다."""

import re

from lab.code_shared import NOTE
from lab.code_unzip import around

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go"}
# 인증번호로 보이는 이름. 무작위 값을 담았고 같은 함수에서 문자나 메일을 보낼 때만 본다
MADE = re.compile(
    r"^[ \t]*(?:(?:const|let|var|val|final|string|String|int|Integer|long|def|auto)\s{1,3}){0,2}(\$?\w{1,40})(?::\s?\w{1,20})?(?:,\s?\w{1,20})?\s{0,5}(?::=|\+?=)\s{0,5}([^\n]{1,300})", re.M)
RANDOM = re.compile(r"(?i)rand|secrets?\.|nextInt|crypto|otp|(?:make|create|generate|gen|new)_?\w{0,20}(?:code|num|number|key|pin)\b")
NAME = re.compile(r"(?i)(?:code|otp|num|number|numstr|pin|key|no|cert|auth|random|rand|token)\w{0,4}\Z|(?:code|otp|cert|verif|auth)")
SENDS = re.compile(r"(?i)\b\w{0,40}send_?(?:\w{0,20}_?)?(?:sms|message|msg|mms|lms|mail|email|otp|code|one|text|kakao|alimtalk)\w{0,20}\s{0,3}\(|\b(?:sms|mail|mailer|mailSender|javaMailSender|transporter|twilio|solapi|coolsms|messageService|smsService|mailService|client\.messages|sns|sens|aligo)\w{0,20}(?:\.|->|::)\w{0,20}(?:\.|->|::)?(?:send|create|publish|deliver|notify)\w{0,20}\s{0,3}\(|\bmail\(|\bMail::")
ANSWER = {
    "python": re.compile(r"\breturn\b[^\n]{0,20}(?:jsonify|JsonResponse|Response|JSONResponse|HttpResponse|make_response)\s{0,3}\(|\breturn\s{1,3}(?:\{|dict\()"),
    "js": re.compile(r"\b(?:res|response|reply|ctx|c)\.(?:status\(\w{1,20}\)\.)?(?:json|send|jsonp|render)\s{0,3}\(|\b(?:NextResponse|Response)\.json\s{0,3}\(|\bctx\.body\s{0,3}="),
    "php": re.compile(r"\becho\b|\bresponse\(\)->json\s{0,3}\(|\breturn\s{1,3}\[|\bprint\(|->(?:json|setJSON|respond|withJson)\s{0,3}\("),
    "java": re.compile(r"(?:\breturn\b|=)[^\n]{0,20}\bResponseEntity\b[^\n]{0,60}\(|\breturn\s{1,3}Map\.of\(|\breturn\s{1,3}new\s\w{0,40}(?:Response|Dto|DTO|Result)\w{0,10}\s{0,3}\("),
    "cs": re.compile(r"\breturn\s{1,3}(?:\w{1,20}\.)?(?:Ok|Json|Content|JsonResult)\s{0,3}\("),
    "ruby": re.compile(r"\brender\s{0,3}\(?\s{0,3}(?:json|plain|status)\b|\bjson\s{0,3}\(?\s{0,3}\{"),
    "go": re.compile(r"\b\w{1,10}\.(?:JSON|IndentedJSON|String)\s{0,3}\(|json\.NewEncoder\(\w{1,10}\)\.Encode\("),
}
ANSWER["kotlin"] = ANSWER["java"]
BARE = re.compile(r"\breturn\s{1,3}(\w{1,40})\s{0,3};?\s{0,3}(?://[^\n]{0,200})?\Z")
MAPPED = re.compile(r"@(?:Post|Get|Request|Put)Mapping\b|@ResponseBody\b|\[Http(?:Post|Get)")
DEV = re.compile(r"(?i)NODE_ENV|\bdebug\b|\bis_?dev\w{0,10}\b|\bdevelopment\b|environment\(|IsDevelopment|\blocal\b|\btesting\b")
TESTS = re.compile(r"\bdescribe\(|\bdef test_|\bfunc Test|@Test\b|\[Fact\]")


def statement(rows, at) -> str:
    """그 줄에서 시작해 괄호가 닫힐 때까지. 길어도 열두 줄."""
    taken, deep = [], 0
    for row in rows[at:at + 12]:
        taken.append(row[:400])
        deep += sum(row[:400].count(c) for c in "([{") - sum(row[:400].count(c) for c in ")]}")
        if deep <= 0:
            break
    return "\n".join(taken)


def add_codeback(text, out):
    if TESTS.search(text) or not SENDS.search(text):
        return
    rows, answer = out.rows, ANSWER[out.lang]
    names = {m[1] for m in list(MADE.finditer(text))[:3000] if RANDOM.search(m[2]) and NAME.search(m[1])}
    if not names:
        return
    seen = 0
    for no, row in enumerate(rows, 1):
        head = answer.search(row[:600]) if len(row) < 5000 else None
        bare = BARE.search(row[:600]) if out.lang in ("java", "kotlin", "cs") else None
        if not (head or bare and bare[1] in names) or NOTE.match(row):
            continue
        seen += 1
        if seen > 300:
            return
        if bare and not head and not MAPPED.search("\n".join(rows[max(0, no - 40):no])):
            continue
        body = around(rows, no)
        if not SENDS.search(body):
            continue
        near = {m[1] for m in MADE.finditer(body) if RANDOM.search(m[2]) and NAME.search(m[1])}
        said = statement(rows, no - 1)
        for name in near:
            use = re.compile(rf"(?<![\w.\"'$>]){re.escape(name)}(?!\w)(?!\s{{0,3}}(?::(?!:)|=(?!=)|=>|\())(?![\"'])(?!\.(?:length|size|status))")
            line = next((no + n for n, part in enumerate(said.split("\n")) if use.search(part)), 0)
            if line:
                dev = DEV.search("\n".join(rows[max(0, no - 4):line]))
                out.add("codeback", line, "낮음" if dev else "높음")
                break
