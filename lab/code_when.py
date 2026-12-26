"""만료 시각을 확인하는 코드에서 단위와 시간대, 읽지 못한 값을 놓친 곳을 찾는다.

expmillis: 토큰의 `exp`에 밀리초를 넣는다. nodatecheck: 요청에서 온 날짜를 읽고 날짜인지 보지 않은 채 비교한다. utcstamp: 시간대를 떼어 낸 UTC 시각을 이 서버의 시각으로 다시 읽는다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"js", "python", "php", "java", "kotlin", "go", "ruby"}
# 토큰에 넣는 만료 시각이 밀리초(또는 나노초)인 것. 1000으로 나누면 뺀다
MILLIS = {
    "js": re.compile(r"(?<![\w$.])[\"']?exp[\"']?\s{0,3}:\s{0,3}(?P<how>[^\n]{0,60}\b(?:Date\.now\(\)|\.getTime\(\)|\.valueOf\(\))[^\n]{0,80})"),
    "python": re.compile(r"[\"']exp[\"']\]?\s{0,3}[:=]\s{0,3}(?P<how>[^\n]{0,60}\btime\.time\(\)[^\n]{0,60}\*\s{0,2}1_?000\b[^\n]{0,40})"),
    "php": re.compile(r"[\"']exp[\"']\]?\s{0,3}=>?\s{0,3}(?P<how>[^\n]{0,60}\bmicrotime\(true\)[^\n]{0,60}\*\s{0,2}1000\b[^\n]{0,40})"),
    "java": re.compile(r"\.(?:claim|put|withClaim)\(\s{0,3}\"exp\"\s{0,3},\s{0,3}(?P<how>[^\n]{0,60}(?:currentTimeMillis\(\)|toEpochMilli\(\)|\.getTime\(\))[^\n]{0,80})"),
    "go": re.compile(r"(?:\"exp\"\]?|\bExpiresAt)\s{0,3}[:=]\s{0,3}(?P<how>[^\n]{0,120}\.Unix(?:Milli|Micro|Nano)\(\)[^\n]{0,40})"),
    "ruby": re.compile(r"(?:(?<![\w:])exp:|:exp\s{0,3}=>|[\"']exp[\"']\s{0,3}=>|\[[:\"']exp[\"']?\]\s{0,3}=)\s{0,3}(?P<how>[^\n]{0,60}\bTime\.(?:now|current)[^\n]{0,60}\*\s{0,2}1_?000\b[^\n]{0,40})"),
}
MILLIS["kotlin"] = MILLIS["java"]
TOKEN = re.compile(r"(?i:jwt|jose|jsonwebtoken|claims|\bpayload\b|access_?token|id_?token|\.sign\()")
CLAIMS = re.compile(r"\b(?:Standard|Registered)?Claims\b")
SECOND = re.compile(r"/\s{0,2}(?:1_?000|1e3|1000L)\b|\*\s{0,2}0?\.001\b|toSeconds")

ASKED = r"(?:req|request|ctx|c)\.(?:body|query|params|cookies|headers)\b"
DATE = rf"(?:new\s+Date|Date\.parse)\(\s{{0,2}}(?P<what>{ASKED}[^()\n]{{0,60}})\)"
SAVED = re.compile(rf"^[ \t]{{0,40}}(?:const|let|var)\s{{1,3}}(?P<name>[\w$]{{1,60}})\s{{0,3}}=\s{{0,3}}{DATE}(?:\.getTime\(\))?\s{{0,2}};?\s{{0,3}}$")
STRAIGHT = re.compile(rf"\bif\s{{0,2}}\([^\n]{{0,80}}?{DATE}(?:\.getTime\(\))?\s{{0,2}}<=?\s")
SAFE = re.compile(r"(?i:isNaN|isFinite|isValid|Invalid Date|toISOString|validat|schema|\.parse\((?!req)|assert)")
STOPS = re.compile(r"\b(?:return|throw|abort|reject|sendStatus|status)\b")

STAMP = re.compile(r"\b(?:datetime|dt)\.utcnow\(\)(?:\s{0,2}[+-]\s{0,2}(?:datetime\.)?timedelta\([^()\n]{0,60}\)\s{0,2}\))?\.timestamp\(\)|\bmktime\([^\n]{0,60}\b(?:gmtime\(|utcnow\(\))")


def add_whens(text, out):
    lang = out.lang
    rows = ["" if NOTE.match(row) else row[:400] for row in text.split("\n")]
    if re.search("[eE]xp", text) and lang in MILLIS and TOKEN.search(text):
        for no, row in enumerate(rows):
            if "exp" in row.lower() and (m := MILLIS[lang].search(row)) and not SECOND.search(m["how"]) and (lang != "go" or "ExpiresAt" not in m[0] or CLAIMS.search("\n".join(rows[max(0, no - 4):no + 1]))) and TOKEN.search("\n".join(rows[max(0, no - 8):no + 9])):
                out.add("expmillis", no + 1, "높음")
    if lang == "js" and "Date" in text:
        for no, row in enumerate(rows):
            if "Date" not in row:
                continue
            around = "\n".join(rows[max(0, no - 6):no + 15])
            if SAFE.search(around):
                continue
            if STRAIGHT.search(row) and STOPS.search("\n".join(rows[no:no + 3])):
                out.add("nodatecheck", no + 1, "중간")
            elif m := SAVED.match(row):
                name = re.escape(m["name"])
                use = re.compile(rf"\bif\s{{0,2}}\([^\n]{{0,80}}?(?:(?<![\w$.]){name}(?:\.getTime\(\))?\s{{0,2}}<=?\s|\s>=?\s{{0,2}}{name}(?![\w$]))")
                if any(use.search(rows[i]) and STOPS.search("\n".join(rows[i:i + 3])) for i in range(no + 1, min(no + 15, len(rows)))):
                    out.add("nodatecheck", no + 1, "중간")
    if lang == "python":
        for no, row in enumerate(rows):
            if STAMP.search(row):
                out.add("utcstamp", no + 1, "중간")
