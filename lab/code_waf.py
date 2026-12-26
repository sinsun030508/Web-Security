"""웹 방화벽 설정 점검: ModSecurity와 OWASP CRS에서 꺼 두었거나, 너무 넓게 뺀 규칙을 찾는다."""

import re

WAF = re.compile(r"^[ \t]*Sec(?:Rule|Action|RuleEngine|RuleRemoveBy(?:Id|Tag|Msg)|RuleUpdateTargetBy\w{1,5}|RequestBody\w{1,30}|ResponseBody\w{1,30}|AuditEngine|AuditLog\w{0,30}|DefaultAction)[ \t]", re.M)
RULE = re.compile(r'SecRule[ \t]+("(?:[^"\\]|\\.)*"|\S+)[ \t]+("(?:[^"\\]|\\.)*"|\S+)(?:[ \t]+"((?:[^"\\]|\\.)*)")?', re.S)
OFF = re.compile(r"ctl:ruleEngine=(Off|DetectionOnly)", re.I)
WIDE_TAG = re.compile(r"(?:ruleRemoveByTag=|SecRuleRemoveByTag[ \t]+)[\"']?(OWASP_CRS\b(?!/)|attack-[a-z-]{2,30}|OWASP_CRS/ATTACK\S{0,30})", re.I)
WIDE_IDS = re.compile(r"(?:ruleRemoveById=|SecRuleRemoveById[ \t][^\n]{0,300}?)[\"']?(\d{6,7})-(\d{6,7})")
THRESHOLD = re.compile(r"setvar:'?tx\.(?:inbound|outbound)_anomaly_score_threshold=(\d{1,6})")
NARROW = "`{id}`번 규칙이 멀쩡한 글을 막는다면, 그 규칙을 그 주소의 그 칸에서만 뺍니다."
GOOD = 'SecRule REQUEST_URI "@beginsWith /reviews" \\\n    "id:10001,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:body"'


def statements(text):
    """[(줄 번호, 이어진 줄까지 붙인 문장)]. 주석은 뺀다."""
    out, waiting, start = [], [], 0
    for no, row in enumerate(text.split("\n"), 1):
        if not waiting:
            if row.lstrip().startswith("#") or not row.strip():
                continue
            start = no
        more = row.rstrip().endswith("\\")
        waiting.append(row.strip().rstrip("\\"))
        if not more:
            out.append((start, " ".join(waiting)[:8000]))
            waiting = []
    return [*out, *([(start, " ".join(waiting)[:8000])] if waiting else [])]


def chained(rows, n):
    """`chain`으로 이어져 함께 맞아야 하는 앞뒤의 조건들."""
    said, first = "", n
    while first and n - first < 20 and re.search(r"[\s\",]chain\b", rows[first - 1][1]):
        first -= 1
        said += rows[first][1]
    while n + 1 < len(rows) and len(said) < 20_000 and re.search(r"[\s\",]chain\b", rows[n][1]):
        n += 1
        said += rows[n][1]
    return said


def check(text, out):
    rows = statements(text)
    for n, (line, said) in enumerate(rows):
        name, _, rest = said.partition(" ")
        value = rest.strip().strip("\"'").lower()
        if name == "SecRuleEngine" and value == "off":
            out.add("높음", "웹 방화벽을 꺼 둠", line, "설치되어 있어도 아무 요청도 보지 않습니다. 켜져 있다고 믿는 것이 더 위험합니다.", "처음에는 `DetectionOnly`로 켜서 무엇이 걸리는지 보고, 멀쩡한 요청이 걸리지 않게 고친 뒤 `On`으로 바꿉니다.", "SecRuleEngine On", "")
        elif name == "SecRuleEngine" and value == "detectiononly":
            out.add("중간", "웹 방화벽이 보기만 함", line, "공격으로 보이는 요청을 기록에 적기만 하고 그대로 넘깁니다. 처음 켤 때는 맞는 설정이지만, 그대로 잊기 쉽습니다.", "기록에서 멀쩡한 요청이 걸리지 않는 것을 확인하고 `On`으로 바꿉니다.", "SecRuleEngine On", "")
        elif name == "SecRequestBodyAccess" and value == "off":
            out.add("높음", "보낸 내용을 보지 않음", line, "`POST`로 보낸 글은 검사하지 않고 넘깁니다. 로그인과 글쓰기처럼 공격이 가장 많이 들어오는 곳이 빠집니다.", "내용도 읽게 합니다.", "SecRequestBodyAccess On", "")
        elif name == "SecRequestBodyLimitAction" and value == "processpartial":
            out.add("중간", "긴 내용의 뒷부분을 보지 않음", line, "정한 크기까지만 검사하고 나머지는 그대로 넘깁니다. 앞을 쓸모없는 글로 채우고 뒤에 공격을 붙이면 지나갑니다.", "크기를 넘으면 거절합니다.", "SecRequestBodyLimitAction Reject", "")
        elif re.match(r'SecRule[ \t]+"?[&!]?(?:REMOTE_ADDR|TX:)', said) or "REMOTE_ADDR" in chained(rows, n):
            continue  # 감시 서버나 사내 주소를 빼 주는 것과, 규칙 모음이 스스로 정한 값을 보는 것
        elif name in ("SecRule", "SecAction"):
            check_rule(line, said, out)
        if name in ("SecRuleRemoveById", "SecRuleRemoveByTag") or "ruleRemoveBy" in said:
            check_removed(line, said, out)


def check_rule(line, said, out):
    if (m := THRESHOLD.search(said)) and int(m[1]) > 10:
        out.add("중간", "막는 기준이 너무 높음", line, f"규칙에 걸린 점수가 {int(m[1])}점이 되어야 막습니다. 공격 규칙 하나가 5점이라, {-(-int(m[1]) // 5)}개가 한꺼번에 걸려야 막힙니다.", "기준은 5로 두고, 멀쩡한 글이 걸리는 규칙만 그 자리에서 뺍니다.", "setvar:tx.inbound_anomaly_score_threshold=5", "")
    rule = RULE.match(said)
    off = OFF.search(said)
    if not rule or not off:
        return
    where, how = rule[1].strip('"').upper(), rule[2].strip('"')
    sent = re.search(r"\b(?:REQUEST_HEADERS|REQUEST_COOKIES|ARGS)", where)
    loose = re.search(r"REQUEST_URI|REQUEST_LINE|QUERY_STRING", where) and not re.match(r"!?@(?:beginsWith|streq)\b|@rx[ \t]+\^|\^", how)
    way = ("이 값은 보내는 사람이 정합니다. 헤더나 칸 하나만 맞춰 보내면 누구나 검사를 건너뜁니다." if sent else "주소의 어디에 있어도 맞으므로, `?x=` 뒤에 그 글을 붙이기만 하면 어느 주소에서든 검사를 건너뜁니다." if loose else "이 주소로 온 요청은 어떤 공격이 들어 있어도 지나갑니다.")
    out.add("높음", "조건에 맞으면 검사를 모두 끔", line, "`ctl:ruleEngine=Off`는 규칙 하나가 아니라 웹 방화벽 전체를 끕니다. " + way, NARROW.format(id="942100"), GOOD, "pathbypass" if loose else "")


def check_removed(line, said, out):
    everywhere = said.startswith("SecRuleRemove")
    if m := WIDE_TAG.search(said):
        what = f"`{m[1]}`가 붙은 규칙을"
    elif (m := WIDE_IDS.search(said)) and int(m[2]) - int(m[1]) >= 50:
        what = f"{m[1]}번부터 {m[2]}번까지의 규칙을"
    else:
        return
    out.add("높음" if everywhere else "중간", "규칙을 한꺼번에 뺌", line, f"{what} {'모든 주소에서' if everywhere else '이 조건의 요청에서'} 빼, 그 종류의 공격을 하나도 보지 않습니다. 대개는 규칙 하나가 멀쩡한 글을 막아서 이렇게 합니다.", NARROW.format(id="942100"), GOOD, "")
