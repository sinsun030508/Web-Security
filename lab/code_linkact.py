"""링크로 받은 값으로, 묻지 않고 바로 송금하거나 지우는 앱 코드(linkact)를 찾는다. 코틀린, 자바, 스위프트."""

import re

from lab.code_shared import NOTE

LANGS = {"kotlin", "java", "swift"}
# 앱이 바깥의 링크를 받는 곳
OPENED = {"swift": re.compile(r"\bonOpenURL\b|\bopen url: URL\b|\bopenURLContexts\b|\bNSUserActivityTypeBrowsingWeb\b"),
          "": re.compile(r"\bintent\??\.data\b|\bgetIntent\(\)\.getData\(\)|\bintent\.getData\(\)|\bintent\?\.data\b|\bonNewIntent\b|\bnavDeepLink\b")}
READS = {"swift": re.compile(r"\bqueryItems\b|\bqueryParameters?\[|\bqueryValue\("), "": re.compile(r"\bgetQueryParameter\(")}
SET = re.compile(r"(?:\b(?:val|var|let|final|String|guard let|if let)[ \t]{1,4}){1,3}(\w{1,40})(?:[ \t]{0,3}:[^=\n]{1,40})?[ \t]{0,3}=(?!=)([^\n]{1,400})")
ACT = re.compile(r"(?<![\w.])(?:self\.|this\.)?\w{1,40}[?!]?\.((?:transfer|withdraw|donate|purchase|checkout|redeem|sendMoney|sendPayment|sendCoins?|sendGift|makePayment|deleteAccount|deleteUser|deletePost|deleteAll|closeAccount|removeMember|removeDevice|changeEmail|updateEmail|changePassword|updatePassword|changePhone|disableTwoFactor|disable2fa|grantAccess|addAdmin|inviteAdmin|approve(?:Login|Device|Payment|Request)|follow(?:User)?|unfollow|blockUser|joinGroup|joinTeam|linkAccount)\w{0,20})\(([^\n]{0,300})")
# 사람에게 묻거나, 확인하는 화면으로 넘기는 코드
ASKED = re.compile(r"AlertDialog|DialogFragment|\bDialog\(|BottomSheet|BiometricPrompt|LAContext|UIAlertController|\.alert\(|confirmationDialog|[cC]onfirm|startActivity\(|\.navigate\(|\.present\(|pushViewController|navigationPath|setPositiveButton")
STARTS = re.compile(r"^[ \t]*(?:(?:@\w+(?:\([^)\n]{0,80}\))?|public|private|protected|internal|override|open|suspend|static|final|fileprivate|async|inline)[ \t]{1,4}){0,6}(?:fun|func|void|boolean|String|int|Unit)[ \t]{1,4}[\w<>. ]{1,80}\(|^[ \t]*\.onOpenURL\b")
MAX_LINES = 60


def pieces(rows):
    """함수 하나씩 (첫 줄 번호, 줄들)."""
    begins = [no for no, row in enumerate(rows) if len(row) <= 1000 and STARTS.match(row)]
    for no, begin in enumerate(begins):
        end = begins[no + 1] if no + 1 < len(begins) else len(rows)
        yield begin, rows[begin:min(end, begin + MAX_LINES)]


def add_linkact(text, out):
    side = "swift" if out.lang == "swift" else ""
    if len(text) > 400_000 or not READS[side].search(text) or not OPENED[side].search(text):
        return
    for begin, rows in pieces(out.rows):
        body = "\n".join(rows)
        if not READS[side].search(body) or ASKED.search(body):
            continue
        carried, open_list = set(), set()
        for no, row in enumerate(rows, begin + 1):
            if len(row) > 1000 or NOTE.match(row):
                continue
            for name, value in SET.findall(row):
                if READS[side].search(value) and not re.search(r"\.first|\[", value) and side:
                    open_list.add(name)  # 스위프트는 목록을 먼저 꺼내고 이름으로 고른다
                if READS[side].search(value) or any(re.search(rf"\b{re.escape(n)}\b", value) for n in carried | open_list):
                    carried.add(name)
            m = ACT.search(row)
            if m and (READS[side].search(m[2]) or any(re.search(rf"\b{re.escape(n)}\b", m[2]) for n in carried)):
                out.add("linkact", no, "높음" if re.match(r"(?i)transfer|withdraw|send|make|delete|close|change|update|disable|grant|add|approve|link", m[1]) else "중간")
                break
