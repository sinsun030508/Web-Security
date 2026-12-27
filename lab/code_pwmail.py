"""비밀번호를 메일이나 문자로 보내는 코드(pwmail)를 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "java", "kotlin", "ruby", "cs", "go"}
SENDS = re.compile(r"\bsend_?mail\w{0,10}\(|\bsendMail\w{0,20}\(|\bsend_message\(|\bMail::(?:raw|send|to|html)\(|\bwp_mail\(|\bmail\(\s{0,3}(?:\$|to:|[\"'])|\bMimeMessage(?:Helper)?\b|\bSimpleMailMessage\b|\bMailMessage\b|\bSmtpClient\b|\bsmtp\.SendMail\(|\bsmtplib\b|\bEmailM(?:essage|ultiAlternatives)\(|\bdeliver_(?:now|later)\b|\bsend_?[Ss]ms\w{0,10}\(|\bmessages\.create\(|\bsendgrid\b|\bnodemailer\b|\bPHPMailer\b|\bMail\.deliver\b|\bsendEmail\w{0,20}\(", re.I)
# 글 안에 끼운 비밀번호. 해시, 재설정 주소, 메일 서버의 비밀번호는 아니다
WORD = r"(?:(?:new|temp|tmp|temporary|initial|random|raw|plain|generated|user|default)_?)?(?:password|passwd|pwd)(?:_?(?:plain|raw|text))?"
VALUE = rf"(?:[\w$]{{1,30}}(?:\.|->|\?\.)){{0,2}}(?:get)?{WORD}(?:\(\))?"
LABEL = r"(?:비밀 ?번호|암호|패스워드|비번|pass(?:word|wd)|\bpw\b|log ?in|sign ?in|credentials?)"
FILLED = {
    "python": rf"\bf[\"']{{1,3}}[^\n]{{0,300}}{LABEL}[^\n{{]{{0,40}}\{{\s?{VALUE}\s?\}}|{LABEL}[^\n]{{0,40}}[\"']{{1,3}}(?:\s?\+\s?|\.format\(\s?|\s?%\s?\(?){VALUE}\b",
    "js": rf"{LABEL}[^\n$]{{0,40}}\$\{{\s?{VALUE}\s?\}}|{LABEL}[^\n]{{0,30}}[\"']\s?\+\s?{VALUE}\b",
    "php": rf"{LABEL}[^\n$]{{0,40}}\{{?\$(?:[\w]{{1,30}}->){{0,2}}{WORD}\b|{LABEL}[^\n]{{0,30}}[\"']\s?\.\s?\$(?:[\w]{{1,30}}->){{0,2}}{WORD}\b",
    "java": rf"{LABEL}[^\n]{{0,30}}\"\s?\+\s?{VALUE}|{LABEL}[^\n]{{0,30}}%s[^\n]{{0,60}}\"(?:\.formatted\(|\s?,)[^\n]{{0,60}}\b{VALUE}\s?\)",
    "ruby": rf"{LABEL}[^\n#]{{0,40}}#\{{\s?@?{VALUE}\s?\}}",
    "cs": rf"\$@?\"[^\n]{{0,300}}{LABEL}[^\n{{]{{0,40}}\{{\s?{VALUE}\s?\}}|{LABEL}[^\n]{{0,30}}\"\s?\+\s?{VALUE}\b",
    "go": rf"{LABEL}[^\n]{{0,30}}\"\s?\+\s?{VALUE}\b|\bSprintf\(\s?[\"`][^\n]{{0,200}}{LABEL}[^\n]{{0,30}}%[sv][^\n]{{0,60}}[\"`]\s?,[^\n]{{0,60}}\b{VALUE}\s?\)",
}
FILLED["kotlin"] = rf"{LABEL}[^\n$]{{0,40}}\$\{{?{VALUE}\b|" + FILLED["java"]
FILLED = {lang: re.compile(rule, re.I) for lang, rule in FILLED.items()}
OTHER = re.compile(r"(?i)hash|smtp|reset_?(?:url|link|token)|://[^\s\"']{0,80}:[^\s\"']{0,40}@|\blog(?:ger|ging)?\.\w|console\.|\bprint(?:ln|f)?\(|\becho\b|\bputs\b|throw |raise |assert|expect\(|\bfmt\.Print|placeholder|<input|['\"]\s?=>\s?\$|\bdsn\b|user=")
AROUND = 25


def add_pwmail(text, out):
    if len(text) > 400_000 or not SENDS.search(text):
        return
    rule = FILLED[out.lang]
    sends = None
    for no, row in enumerate(out.rows, 1):
        if len(row) > 2000 or NOTE.match(row) or not rule.search(row) or OTHER.search(row):
            continue
        if sends is None:
            sends = [n for n, r in enumerate(out.rows, 1) if len(r) <= 2000 and not NOTE.match(r) and SENDS.search(r) and not re.match(r"\s*(?:import|from|use|using|require)\b", r)]
        if any(abs(no - n) <= AROUND for n in sends):
            out.add("pwmail", no, "중간")
