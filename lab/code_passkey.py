"""패스키(WebAuthn)의 답을 확인할 때, 견줄 값을 보낸 쪽에서 가져오는 코드를 찾는다.

출처와 challenge는 서버가 정해 둔 값이어야 한다. 요청에서 읽은 값과 견주면 언제나 같다.
"""

import re

from lab.code_sshhost import NOTES, OTHER_NOTES

JS_REQUEST = r"(?:await\s+)?(?:req|request|ctx|c|event|context)\.(?:headers?\b|body\b|query\b|params\b|get\s*\(|req\b|request\b|json\s*\(|protocol\b|hostname\b|host\b)"
PY_REQUEST = r"(?:(?:flask|self)\.)?request\.(?:headers|json|form|args|values|data|host|url_root|host_url|origin|META|POST|GET|get_json|get_host|build_absolute_uri|base_url)\b"
RULES = {
    "js": [("높음", rf"\bexpected(?:Origin|RPID|Challenge)\s*:\s*(?:\[\s*)?(?:`[^`\n]{{0,60}}\$\{{\s*)?{JS_REQUEST}"), ("높음", r"\bexpectedChallenge\s*:\s*(?:async\s*)?(?:\(\s*\w{0,40}(?:\s*:\s*\w{1,40})?\s*\)|\w{1,40})\s*(?::\s*\w{1,40}\s*)?=>\s*(?:true\b|\{\s*return\s+true\b)"),
           ("낮음", r"\brequireUserVerification\s*:\s*false\b")],
    "python": [("높음", rf"\bexpected_(?:origin|rp_id|challenge)\s*=\s*(?:\[\s*)?(?:base64url_to_bytes\s*\(\s*)?(?:f[\"'][^\"'\n]{{0,60}}\{{\s*)?{PY_REQUEST}")],
    "go": [("높음", r"\bRP(?:Origins|ID)\s*:\s*(?:\[\]string\s*\{\s*)?(?:\"https?://\"\s*\+\s*)?\w{1,20}\.(?:Header\.Get\s*\(|Host\b|GetHeader\s*\(|Request\b)")],
    "ruby": [("높음", r"\b(?:allowed_origins|origin|rp_id)\s*=\s*\[?\s*request\.(?:origin|headers|host|base_url|referer)\b")],
    "java": [("높음", r"\.origins\s*\(\s*(?:Set\.of|Collections\.singleton)?\s*\(?\s*\w{1,30}\.(?:getHeader|getServerName|getRequestURL)\s*\("), ("중간", r"\.allowOriginSubdomain\s*\(\s*true\s*\)")],
    "cs": [("높음", r"\bOrigins\s*=\s*new\s+HashSet<string>\s*(?:\(\s*\))?\s*\{\s*(?:\$\"[^\"\n]{0,40}\{)?(?:HttpContext\.)?Request\.(?:Headers|Host)\b")],
}
RULES = {lang: [(level, re.compile(rule)) for level, rule in rows] for lang, rows in RULES.items()}
GOOD = {
    "js": 'await verifyAuthenticationResponse({\n  response: req.body,\n  expectedChallenge: savedChallenge,        // 세션에서 꺼내면서 지운 값\n  expectedOrigin: "https://shop.example",\n  expectedRPID: "shop.example",\n  requireUserVerification: true,\n  credential,\n});',
    "python": 'verify_authentication_response(\n    credential=request.get_json(),\n    expected_challenge=session.pop("challenge"),\n    expected_origin="https://shop.example",\n    expected_rp_id="shop.example",\n    require_user_verification=True,\n    credential_public_key=saved.public_key,\n    credential_current_sign_count=saved.sign_count,\n)',
    "go": 'webauthn.New(&webauthn.Config{\n\tRPID:      "shop.example",\n\tRPOrigins: []string{"https://shop.example"},\n})', "ruby": 'WebAuthn.configure do |config|\n  config.allowed_origins = ["https://shop.example"]\nend',
    "java": '.origins(Set.of("https://shop.example"))', "cs": 'Origins = new HashSet<string> { "https://shop.example" }',
}


def add_passkeys(text, out):
    if out.lang not in RULES or not re.search(r"webauthn|fido2|passkey|expectedRPID|expected_rp_id|RelyingParty", text, re.I):
        return
    bare = NOTES["ruby"].sub(lambda m: " " * len(m[0]), text) if out.lang in ("python", "ruby") else OTHER_NOTES.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), text)
    for level, rule in RULES[out.lang]:
        for m in rule.finditer(bare):
            out.add("passkey", bare.count("\n", 0, m.start()) + 1, level, False, GOOD[out.lang])
