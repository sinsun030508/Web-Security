"""확인하고 나서 바꾸는 사이의 틈(경쟁 상태)을 SQL 글에서 찾는다. 어느 언어에서나 SQL의 모양은 같다.

`SELECT`로 읽어 확인한 표의 같은 칸을, 조건을 다시 보지 않는 `UPDATE`로 바꾸는 곳을 알린다.
"""

import re
from bisect import bisect_right

LANGS = {"python", "js", "php", "java", "kotlin", "go", "cs", "ruby", "rust"}
SPENT = r"(?:is_)?(?:used|redeemed|claimed)(?:_at|_count)?|stock|balance|points?|credits?|coins?|cash|quantity|remain(?:ing|s)?|seats?|coupons?_left"
UPDATE = re.compile(rf"\bUPDATE[ \t]+[`\"]?(\w{{1,60}})[`\"]?\s+SET\s+(?:(?:(?!\bWHERE\b)[^;\n]){{0,200}}?[ \t,])??({SPENT})[ \t]*=([^;\n]{{0,400}})", re.I)
LOCKED = re.compile(r"\bFOR[ \t]+UPDATE\b|\bBEGIN[ \t]+(?:IMMEDIATE|EXCLUSIVE)\b|\bSERIALIZABLE\b|\b\w*lock\w*\b|\bUPDLOCK\b", re.I)
ASKS = re.compile(r"\b(?:if|unless|guard|when|match)\b")
NEAR = 40  # 이만큼 위의 줄까지 본다


def add_races(text, out):
    if not UPDATE.search(text):
        return
    rows = out.rows
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    for m in list(UPDATE.finditer(text))[:200]:
        line = bisect_right(starts, m.start())
        if rows[line - 1].lstrip().startswith(("#", "//", "*", "--")):
            continue
        table, column = re.escape(m[1]), re.escape(m[2])
        # 더하기만 하는 것(받는 사람의 잔액 등)은 앞에서 읽은 값과 상관없다. 쓴 횟수를 더하는 것은 다르다.
        if re.match(rf"[ \t]*[`\"]?{column}[`\"]?[ \t]*\+", m[3], re.I) and not re.match(r"(?:is_)?(?:used|redeemed|claimed)", m[2], re.I):
            continue
        where = re.search(r"\bWHERE\b(.*)", m[3], re.I)
        # 조건이 다음 줄에 있을 수도 있다.
        where = where[1] if where else " ".join(row[:300] for row in rows[line:line + 3])
        if re.search(rf"\b{column}\b", where, re.I):
            continue
        above = [row[:500] for row in rows[max(0, line - 1 - NEAR):line - 1]]
        # 함수의 머리부터만 본다.
        for n in range(len(above) - 1, -1, -1):
            if re.match(r"[ \t]*(?:async[ \t]+)?(?:def|func|function|fun|(?:pub[ \t]+)?(?:async[ \t]+)?fn|public|private|protected)\b", above[n]):
                above = above[n:]
                break
        read = next((n for n, row in enumerate(above) if re.search(rf"\bSELECT\b.*\bFROM[ \t]+[`\"]?{table}\b", row, re.I)), None)
        if read is None or LOCKED.search("\n".join(above)) or not any(ASKS.search(row) for row in above[read:]):
            continue
        out.add("race", line, "중간")
