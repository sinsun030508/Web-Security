"""지갑으로 로그인할 때, 한 번 쓴 서명을 다시 받아 주는 서버 코드(walletnonce)를 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "java", "kotlin", "go"}
# 서명에서 지갑 주소를 되찾거나 맞는지 보는 자리
RECOVER = {
    "python": r"\bAccount\.recover_message\s{0,3}\(|\brecover_message\s{0,3}\(|\bpersonal\.ec_?recover\s{0,3}\(|\bSiweMessage\b[^\n]{0,80}\)\.verify\s{0,3}\(",
    "js": r"\b(?:ethers\.(?:utils\.)?)?verifyMessage\s{0,3}\(|\brecoverMessageAddress\s{0,3}\(|\brecoverPersonalSignature\s{0,3}\(|\baccounts\.recover\s{0,3}\(|\bnew SiweMessage\([^\n]{0,80}\)\.(?:verify|validate)\s{0,3}\(",
    "php": r"(?:->|::)(?:personal_?ecRecover|ecRecover|recoverAddress|verifySignature)\s{0,3}\(",
    "java": r"\bSign\.(?:signedMessageToKey|signedPrefixedMessageToKey|recoverFromSignature)\s{0,3}\(|\bECDSARecover\w{0,20}\.\w{1,40}\(",
    "go": r"\bcrypto\.(?:SigToPub|Ecrecover)\s{0,3}\(",
}
RECOVER["kotlin"] = RECOVER["java"]
RECOVER = {lang: re.compile(rule) for lang, rule in RECOVER.items()}
# 요청에서 서명을 받는 서버
ASKED = re.compile(r"(?i)\breq(?:uest)?\.(?:body|json|form|get_json|query)\b|\bctx\.request\.body|\b(?:request|req)\.json\(\)|\$_POST\b|\$request->|@RequestBody\b|@RequestParam\b|@PostMapping\b|\br\.(?:FormValue|PostFormValue|Body)\b|\bc\.(?:PostForm|ShouldBind\w{0,10}|BodyParser|Bind)\b|\brequest\.POST\b|\bBaseModel\b")
SIGNS_IN = re.compile(r"(?i)\bsession\b|\$_SESSION\b|\bjwt\b|\blogin\b|\bsign_?in\b|set_?cookie|(?:issue|create|make|generate|sign)_?\w{0,12}token|authenticate")
# 서버가 만든 한 번짜리 값이나, 이미 쓴 서명인지 보는 코드
ONCE = re.compile(r"(?i)nonce|challenge|\bone_?time|\bused_?sig|already_?used|consume|login_?(?:token|message)|session(?:\.get\(|\[|\.)[\"']{0,1}\w{0,20}(?:message|msg|text)")
TESTS = re.compile(r"\bdescribe\(|\bdef test_|\bfunc Test|@Test\b")


def add_walletnonce(text, out):
    rule = RECOVER[out.lang]
    if len(text) > 400_000 or not rule.search(text) or ONCE.search(text) or TESTS.search(text) or not ASKED.search(text) or not SIGNS_IN.search(text):
        return
    for no, row in enumerate(out.rows, 1):
        if len(row) <= 2000 and rule.search(row) and not NOTE.match(row) and not re.match(r"\s*(?:import|from|const \{|func |def |function )\b[^()]*$", row):
            out.add("walletnonce", no, "높음")
