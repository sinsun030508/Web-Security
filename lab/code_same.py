"""같은지 비교하는 법이 어긋나서 생기는 틈을 찾는다.

jsonloose: PHP에서 JSON으로 받은 값을 `==`로 비밀 값과 견준다. mailback: 적어 낸 메일 주소로 사람을 찾고, 찾은 사람의 주소가 아니라 적어 낸 주소로 재설정 링크를 보낸다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"php", "python", "js", "ruby"}

# $body = json_decode(file_get_contents('php://input')...), $request->json()
BODY = re.compile(r"\$(?P<name>\w{1,40})\s{0,3}=\s{0,3}(?:\([a-z]{1,8}\)\s{0,2})?json_decode\(\s{0,3}(?:file_get_contents\(\s{0,3}['\"]php://input['\"]|\$request->getContent\(\)|\$HTTP_RAW_POST_DATA)")
SECRET = r"(?i:token|secret|api_?key|passw(?:or)?d|\bpin\b|otp|passcode|signature|auth_?key|hash)"

MAIL = r"(?:user_?|to_?|reset_?)?(?:e_?)?mail(?:_?addr(?:ess)?)?"
ABOUT = re.compile(r"(?i:reset|forgot|magic_?link|find_?password|lost_?password|recover)|비밀번호(?:를|\s)?\s?(?:재설정|다시|찾기|바꾸기)")
NEW = re.compile(r"(?i:sign_?up|register|invite|insert\s{1,3}into\s{1,3}users|change_?email|new_?email|create_?user|verify_?email|subscribe)")
FIND = {
    "python": [rf"(?i:where\b[^\n]{{0,40}}\be?mail\b[^\n]{{0,60}}[,\[(:]\s{{0,2}}(?P<name>{MAIL})\s{{0,2}}[,)\]}}])", rf"\.(?:filter_by|get|filter|get_or_404|first)\([^\n]{{0,40}}\be?mail(?:__iexact)?\s{{0,2}}=\s{{0,2}}(?P<name>{MAIL})\b(?!\.)", rf"\.email\s{{0,2}}==\s{{0,2}}(?P<name>{MAIL})\b(?!\.)"],
    "js": [rf"\bfind(?:One|Unique|First)\w{{0,10}}\([^\n]{{0,40}}\be?mail:\s{{0,2}}(?P<name>{MAIL})\b(?!\.)", r"\bfind(?:One|Unique|First)\w{0,10}\([^\n]{0,40}\{\s{0,2}(?P<name>email)\s{0,2}\}", rf"(?i:where\b[^\n]{{0,20}}\be?mail\b[^\n]{{0,60}}\[\s{{0,2}}(?P<name>{MAIL})\s{{0,2}}\])"],
    "php": [rf"\bwhere\(\s{{0,2}}['\"]e?mail['\"]\s{{0,2}},\s{{0,2}}(?:['\"]=['\"],\s{{0,2}})?(?P<name>\${MAIL})\s{{0,2}}\)", rf"->execute\(\s{{0,2}}\[\s{{0,2}}(?:['\"]:?e?mail['\"]\s{{0,2}}=>\s{{0,2}})?(?P<name>\${MAIL})\s{{0,2}}\]"],
    "ruby": [rf"\bfind_by!?\(?\s{{0,2}}e?mail:\s{{0,2}}(?P<name>{MAIL}|params\[:e?mail\])(?![\w.])"],
}
FIND = {lang: [re.compile(p) for p in patterns] for lang, patterns in FIND.items()}
# 받는 사람 자리에 적어 낸 주소가 그대로 들어가는 모양
SEND = {
    "python": r"\bsend\w{{0,30}}\([^\n]{{0,60}}(?<![\w.\"'=]){name}(?![\w.\"'(=])|\b(?:recipients?|to|to_emails?|to_addr\w{{0,3}})\s{{0,2}}=\s{{0,2}}\[?\s{{0,2}}{name}(?![\w.(])|\[\s{{0,2}}[\"']To[\"']\s{{0,2}}\]\s{{0,2}}=\s{{0,2}}{name}(?![\w.(])",
    "js": r"\bto:\s{{0,2}}\[?\s{{0,2}}{name}(?![\w.$(])|\b[sS]end\w{{0,30}}\(\s{{0,2}}{name}(?![\w.$(:])",
    "php": r"(?<![\w>:])mail\(\s{{0,2}}{name}(?!\w|->)|\bMail::to\(\s{{0,2}}{name}(?!\w|->)|->(?:addAddress|setTo|to)\(\s{{0,2}}{name}(?!\w|->)|\bsend\w{{0,30}}\(\s{{0,2}}{name}(?!\w|->)",
    "ruby": r"\bmail\(?\s{{0,2}}to:\s{{0,2}}{name}(?![\w.])|\bwith\([^\n]{{0,40}}\be?mail:\s{{0,2}}{name}(?![\w.])|\b\w{{0,20}}[mM]ailer\.\w{{1,40}}\([^\n]{{0,40}}(?<![\w.:]){name}(?![\w.])",
}


def add_sames(text, out):
    lang = out.lang
    if lang == "php" and (names := {m["name"] for m in BODY.finditer(text)}):
        got = rf"\$(?:{'|'.join(sorted(re.escape(n) for n in names)[:20])})(?:->|\[['\"])(?P<key>\w{{1,40}})(?:['\"]\])?"
        rule = re.compile(rf"(?<![\w$]){got}(?:\s{{0,2}}\?\?\s{{0,2}}[^\s)]{{1,20}})?\)?\s{{0,3}}[!=]=(?!=)\s{{0,3}}(?P<other>[^\n&|]{{1,80}})|(?P<before>[$\w>\-\[\]'\"()]{{1,60}})\s{{0,3}}(?<![=!])[!=]=(?!=)\s{{0,3}}{got.replace('key', 'key2')}")
        for no, row in enumerate(text.split("\n")):
            if "==" not in row and "!=" not in row or NOTE.match(row) or not (m := rule.search(row[:400])):
                continue
            other = (m["other"] or m["before"] or "").strip()
            if re.search(SECRET, m["key"] or m["key2"]) and not re.match(r"['\"]{2}|null\b|false\b|true\b|NULL\b", other):
                out.add("jsonloose", no + 1, "높음")
    if "mail" not in text or not ABOUT.search(text):
        return
    rows = ["" if NOTE.match(row) else row[:400] for row in text.split("\n")]
    used = set()
    for no, row in enumerate(rows):
        if "mail" not in row or not (m := next((m for p in FIND[lang] if (m := p.search(row))), None)):
            continue
        name, near = m["name"], "\n".join(rows[max(0, no - 8):no + 16])
        if not ABOUT.search(near) or NEW.search(near):
            continue
        send = re.compile(SEND[lang].format(name=re.escape(name)))
        fresh = re.compile(rf"(?<![\w.$]){re.escape(name)}\]?\s{{0,2}}=(?!=)\s{{0,2}}\S")
        for i in range(no, min(no + 16, len(rows))):
            if i > no and fresh.search(rows[i]):
                break
            if i not in used and send.search(rows[i]) and not (i == no and "find" in rows[i] and lang == "js"):
                used.add(i)
                out.add("mailback", i + 1, "중간", unsure=True)
                break
