"""로그인이나 비밀번호 재설정의 답이 가입한 사람인지 알려 주는 곳(tellwho)을 찾는다.

'없는 회원'이라는 답과, 있는 회원에게만 나오는 답('비밀번호가 다름', '메일을 보냄')이 같은 함수에 따로 있을 때만 알린다.
"""

import re

from lab.code_shared import NOTE
from lab.code_unzip import around

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go", "rust", "swift"}
WHO = r"(?:아이디|이메일|메일(?:\s?주소)?|계정|회원|사용자|유저|username|user|account|e-?mail(?: address)?|member)"
NOBODY = re.compile(rf"(?i)[\"'`][^\"'`\n]{{0,60}}(?:{WHO}[^\"'`\n]{{0,12}}(?:없|존재하지|찾을 수 없|등록되(?:지|어 있지) 않|가입되(?:지|어 있지) 않|not found|does ?n[o']?t exist|not registered|is not registered|not recogni[sz]ed)"
                    rf"|(?:없는|등록되지 않은|가입하지 않은|가입되지 않은|존재하지 않는|unknown|no such|incorrect|wrong) {WHO}(?![a-z]| or| and| &|\s?/|이나|나 |과 |와 | id)|no {WHO} (?:was )?(?:found|with|exists|registered))")
WRONG = re.compile(r"(?i)[\"'`](?![^\"'`\n]{0,60}(?:아이디|이메일|email|username|user name)(?:나|이나|과|와|\s(?:or|and|/)))[^\"'`\n]{0,60}(?:비밀번호[^\"'`\n]{0,14}(?:틀|다릅|다르|맞지|일치하지|올바르지|잘못)|(?:틀린|잘못된) 비밀번호|(?:wrong|incorrect|invalid|bad) password|password (?:is |was )?(?:incorrect|wrong|invalid|does ?n[o']?t match|mismatch))")
SENT = re.compile(r"(?i)[\"'`][^\"'`\n]{0,60}(?:메일을 보냈|메일로 보냈|메일을 발송|재설정 (?:링크|메일)[^\"'`\n]{0,10}(?:보냈|발송)|(?:reset|recovery)[^\"'`\n]{0,40}(?:sent|emailed)|(?:email|mail|link|instructions) (?:has been |have been |was |were )?sent|check your (?:e-?mail|inbox))")
LOGIN = re.compile(r"(?i)password|passwd|비밀번호|reset|forgot")
ANSWER = re.compile(r"(?i)\b(?:return|render|flash|abort|json|send|throw|raise|new \w{0,40}(?:Exception|Error)|Error|error|message|msg|Text|render_template|redirect|echo|exit|die|puts|respond\w{0,20}|add_error|errors?|notice|alert|call\.\w+|BadRequest|Unauthorized|NotFound|Problem|status)\b")
QUIET = re.compile(r"(?i)\b(?:log(?:ger|ging)?|console|Log|slog|Rails\.logger|_logger|print|println|fmt\.Print\w{0,3}|System\.out|debug|warn)\b\s?[.(]|\.(?:includes|contains|indexOf|Contains|match)\(|^(?:var|const)\b|\$_\['|={2,3}\s?[\"']")
BY_ID = re.compile(r"[iI][dD]\}|(?i:by id)")  # 로그인한 뒤에 번호로 찾는 곳
TESTS = re.compile(r"\bdescribe\(|\bdef test_|\bfunc Test|^[ \t]*(?:it|test)(?:\(|[ \t]\")|@Test\b|\[Fact\]", re.M)


def add_tells(text, out, lang):
    if not LOGIN.search(text) or not NOBODY.search(text) or TESTS.search(text):
        return
    rows = text.split("\n")
    for no, row in enumerate(rows):
        if len(row) > 1000 or NOTE.match(row) or not NOBODY.search(row) or WRONG.search(row) or QUIET.search(row) or BY_ID.search(row):
            continue
        near = "\n".join(rows[max(0, no - 2):no + 1])
        if not ANSWER.search(near):
            continue
        body = around(rows, no + 1).split("\n")
        others = [other for other in body if other != row and not NOTE.match(other) and not QUIET.search(other)]
        if any(WRONG.search(other) for other in others) or re.search(r"(?i)reset|forgot|재설정|찾기", "\n".join(body)) and any(SENT.search(other) for other in others):
            out.add("tellwho", no + 1, "낮음", True)
