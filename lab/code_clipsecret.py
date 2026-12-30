"""비밀번호나 인증번호를 아무 표시 없이 클립보드에 복사하는 앱 코드(clipsecret)를 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"kotlin", "java", "swift"}
SECRET = (r"(?:pass_?(?:word|wd|code|phrase)|\bpwd\b|\botp(?:_?code)?\b|one_?time_?(?:code|password)|(?:verification|auth|totp|two_?factor|backup|recovery)_?codes?|(?:access|refresh|auth|bearer)_?token"
          r"|private_?key|secret_?key|api_?key|mnemonic|seed_?(?:phrase|words)|recovery_?(?:phrase|key)|card_?number|cvc\b|cvv\b)")
ANDROID = re.compile(rf"(?i)\b(?:newPlainText|AnnotatedString)\((?:[^()\n]|\([^()\n]{{0,60}}\)){{0,200}}?{SECRET}\w{{0,20}}")
APPLE = re.compile(rf"(?i)\bUIPasteboard\.general\.(?:string\s{{0,3}}=(?!=)[^\n]{{0,120}}?{SECRET}\w{{0,20}}|setValue\([^\n]{{0,80}}?{SECRET}\w{{0,20}})")
# 미리 보기에서 가리거나, 시간이 지나면 지우거나, 다른 기기로 넘기지 않는 코드
CARED = re.compile(r"EXTRA_IS_SENSITIVE|extra\.IS_SENSITIVE|\.expirationDate|\.localOnly|clearPrimaryClip")
COPIES = re.compile(r"setPrimaryClip|\bprimaryClip\s{0,3}=|lipboard\w{0,20}\.set(?:Text|ClipEntry|Clip)\(")
QUOTED = re.compile(r'"(?:\\.|[^"\\\n]){0,300}"')
NO_VALUE = re.compile(rf"(?i)(?:hint|label|title|message|error|url|link|help|policy|length|count|is|has|forgot|public)\w{{0,12}}{SECRET}|{SECRET}\w{{0,12}}(?:hint|label|title|message|error|url|link|help|policy|length|count|id\b|name\b)")


def bare(row):
    """글자 상수를 지운 줄. 이름표에 적힌 '비밀번호'라는 말은 값이 아니다. 코틀린이 글에 끼워 넣은 값은 남긴다."""
    return QUOTED.sub(lambda m: '"' + " ".join(re.findall(r"\$\{[^{}\n]{1,80}\}|\$\w{1,60}|\\\([\w.]{1,60}\)", m[0])) + '"', row)


def add_clipsecret(text, out):
    if len(text) > 400_000 or CARED.search(text):
        return
    if out.lang == "swift":
        rule = APPLE
    elif COPIES.search(text):
        rule = ANDROID
    else:
        return
    for no, row in enumerate(out.rows, 1):
        if len(row) > 2000 or NOTE.match(row) or not ("asteboard" in row or "newPlainText" in row or "AnnotatedString" in row):
            continue
        # 값이 다음 줄에 적힌 경우까지 두 줄을 이어 본다
        code = bare(row)
        if code.rstrip().endswith(("(", ",", "=")):
            code = code.rstrip() + " " + " ".join(bare(r).strip() for r in out.rows[no:no + 2])
        m = rule.search(code)
        if m and not NO_VALUE.search(m[0]):
            out.add("clipsecret", no, "중간")
