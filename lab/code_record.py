"""화면 녹화나 오류 수집 도구에 사람이 적은 글과 개인정보까지 보내게 켜 둔 곳(recordall)을 찾는다.

도구마다 처음 값은 입력한 글을 가린다. 그것을 끈 줄만 알린다. 비밀번호 칸은 많은 도구가 따로 가리지만 카드 번호나 상담 글은 가리지 않는다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"js", "html", "python", "ruby", "php", "java", "kotlin", "cs", "go", "swift"}
TYPED = [
    re.compile(r"(?i)\bmask_?all_?inputs\b[\"']?\s{0,3}[:=]\s{0,3}\{?\s{0,3}false\b"),  # rrweb, Sentry, PostHog
    re.compile(r"(?i)\bdefaultPrivacyLevel\b[\"']?\s{0,3}[:=]\s{0,3}[\"']allow[\"']"),  # Datadog
    re.compile(r"(?i)\bmaskInputOptions\b[\"']?\s{0,3}:\s{0,3}\{[^{}]{0,300}\bpassword[\"']?\s{0,3}:\s{0,3}false\b"),
    re.compile(r"(?i)<(?:input|textarea|form|body|select)\b[^<>]{0,500}\s(?:data-hj-allow|data-clarity-unmask\s{0,3}=\s{0,3}[\"']?true|data-sentry-unmask)\b"),
]
SHOWN = [re.compile(r"(?i)\bmask_?all_?text\b[\"']?\s{0,3}[:=]\s{0,3}\{?\s{0,3}false\b")]
PERSON = [
    re.compile(r"\bsendDefaultPii\b[\"']?\s{0,3}[:=]\s{0,3}\{?\s{0,3}true\b"),
    re.compile(r"[\"']?\bsend_default_pii\b[\"']?\s{0,3}(?:=>|[:=])\s{0,3}[Tt]rue\b"),
    re.compile(r"\bSendDefaultP(?:ii|II)\s{0,3}[:=]\s{0,3}true\b"),
    re.compile(r"\bset(?:Is)?SendDefaultPii\(\s{0,3}true\b|\bisSendDefaultPii\s{0,3}=\s{0,3}true\b|io\.sentry\.send-default-pii\"\s{1,5}android:value=\"true"),
]
ANY = re.compile(r"(?i)mask_?all|defaultPrivacyLevel|maskInputOptions|hj-allow|unmask|send_?default_?pii")
TESTS = re.compile(r"\bdescribe\(|\bdef test_|\bfunc Test|@Test\b|\[Fact\]|\bdefineConfig\(")


def add_records(text, out):
    if not ANY.search(text) or TESTS.search(text):
        return
    found = {}
    for level, rules in (("중간", TYPED), ("낮음", SHOWN), ("낮음", PERSON)):
        for rule in rules:
            for m in rule.finditer(text):
                no = text.count("\n", 0, m.end()) + 1
                start = text.rfind("\n", 0, m.end()) + 1
                row = text[start:m.end()][-1000:]
                if not NOTE.match(row) and not re.search(r"(?:^|\s)(?://|#)\s", row):
                    found.setdefault(no, level)
    for no, level in sorted(found.items()):
        out.add("recordall", no, level, True)
