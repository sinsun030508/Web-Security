"""브라우저가 보낸 웹 푸시 주소(endpoint)를 확인하지 않고 서버가 그곳에 접속하는 코드(pushssrf)를 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "ruby", "go", "java"}
# 웹 푸시를 보내는 라이브러리를 쓰는 파일인가
USES = {
    "python": re.compile(r"\bpywebpush\b|\bwebpush\("),
    "js": re.compile(r"[\"']web-push[\"']|\bweb_?push\.sendNotification\("),
    "php": re.compile(r"Minishlink\\WebPush"),
    "ruby": re.compile(r"\bWeb_?[Pp]ush\.payload_send\b"),
    "go": re.compile(r"webpush-go\"|\bwebpush\.SendNotification(?:WithContext)?\("),
    "java": re.compile(r"\bnl\.martijndwars\.webpush\b"),
}
WHAT = r"(?:push_?)?(?:subscription(?:_?info)?|endpoint|sub)"
FROM = {
    "python": rf"\brequest\.(?:json|form|data|POST|args|get_json\([^)\n]{{0,30}}\))(?:\.get\(|\[)\s{{0,3}}[\"']{WHAT}[\"']|\b(?:info|data|body|payload)(?:\.get\(|\[)\s{{0,3}}[\"'](?:push_?)?(?:subscription(?:_?info)?|endpoint)[\"']|\bwebpush\([^\n]{{0,60}}\brequest\.(?:json\b|get_json\()|\bsubscription\w{{0,10}}\s{{0,3}}=\s{{0,3}}(?:await\s)?(?:request\.(?:json\b|get_json\()|json\.loads\(request\.)",
    "js": rf"\breq(?:uest)?\.body\??\.{WHAT}\b|\{{[^{{}}\n]{{0,80}}\b{WHAT}\b[^{{}}\n]{{0,80}}\}}\s{{0,3}}=\s{{0,3}}(?:req(?:uest)?\.body\b|await\s(?:req|request)\.json\(\))|\bsub(?:scription)?\w{{0,10}}\s{{0,3}}=\s{{0,3}}(?:req(?:uest)?\.body\b(?!\.)|await\s(?:req|request)\.json\(\))|\bsendNotification\(\s{{0,3}}req(?:uest)?\.body\b|\bsubs\w{{0,20}}\.(?:push|add|insert\w{{0,4}}|create|save)\(\s{{0,3}}req(?:uest)?\.body\b",
    "php": rf"\bSubscription::create\([^\n]{{0,60}}(?:php://input|\$_POST|\$request->)|\$_POST\[\s{{0,3}}[\"']{WHAT}[\"']|\$request->(?:input|get|json|post)\(\s{{0,3}}[\"']{WHAT}[\"']|\$sub\w{{0,20}}\s{{0,3}}=\s{{0,3}}json_decode\(\s{{0,3}}file_get_contents\(\s{{0,3}}[\"']php://input",
    "ruby": rf"\bparams(?:\[:\w{{1,30}}\])?\[:{WHAT}\]|\bparams\.dig\([^)\n]{{0,60}}:endpoint",
    "go": r"\bjson\.NewDecoder\(\s{0,3}r(?:eq)?\.Body\s{0,3}\)\.Decode\(\s{0,3}&?\w{0,20}(?i:sub)\w{0,20}\)|\bc\.(?:Should)?Bind(?:JSON)?\(\s{0,3}&?\w{0,20}(?i:sub)\w{0,20}\)",
    "java": r"@RequestBody\s{1,3}(?:final\s)?(?:\w{0,30}Subscription\w{0,20})\s{1,3}\w{1,40}|\b(?:request|req|dto|body)\.(?:getEndpoint|endpoint)\(\)",
}
FROM = {lang: re.compile(rule, re.I if lang not in ("go", "java") else 0) for lang, rule in FROM.items()}
# 푸시 서비스의 이름과 견주거나, 주소의 호스트를 꺼내 보는 코드
CHECKED = re.compile(r"(?i)fcm\.googleapis|push\.services\.mozilla|push\.apple\.com|notify\.windows|allowed_?(?:push_?)?(?:hosts|services|endpoints)|push_?(?:hosts|services)\b|new URL\([^)\n]{0,60}endpoint|urlsplit\(|urlparse\(|parse_url\(|URI\.parse\(|url\.Parse\(|URI\.create\([^)\n]{0,60}ndpoint|is_?valid_?(?:push_?)?endpoint|validate_?(?:push_?)?(?:endpoint|subscription)")
LEAVES = re.compile(r"(?i)unsubscribe|\.delete\w{0,10}\(|destroy|remove")


def add_pushssrf(text, out):
    if len(text) > 400_000 or not USES[out.lang].search(text) or CHECKED.search(text):
        return
    if out.lang == "python" and "request" not in text:
        return
    rule = FROM[out.lang]
    for no, row in enumerate(out.rows, 1):
        if len(row) > 2000 or NOTE.match(row) or not rule.search(row):
            continue
        # 받은 주소를 지우기만 하는 처리는 그곳에 접속하지 않는다
        around = "\n".join(out.rows[max(0, no - 4):no + 3])
        if not LEAVES.search(around):
            out.add("pushssrf", no, "중간")
            return
