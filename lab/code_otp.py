"""2단계 인증 앱의 여섯 자리 코드(TOTP)를 너무 오래 받아 주는 설정을 찾는다.

코드는 30초마다 바뀐다. RFC 6238은 늦게 도착하는 것을 헤아려 앞으로 한 칸만 더 받으라고 권한다. 두 칸까지는 알리지 않는다.
"""

import re

N = r"(\d{1,5})\b(?!\s{0,3}\*)"
STEPS = {  # 앞뒤로 더 받는 칸의 수
    "python": r"\bvalid_window\s{0,3}=\s{0,3}" + N, "js": r"\bwindow\s{0,3}:\s{0,3}" + N + r"|\bwindow\s{0,3}:\s{0,3}\[\s{0,3}" + N, "php": r"\bverify(?:Key|Code)\((?:[^(),\n]{1,80}(?:\([^()\n]{0,60}\))?,\s{0,3}){2}" + N + r"|\bverifyKeyNewer\((?:[^(),\n]{1,80}(?:\([^()\n]{0,60}\))?,\s{0,3}){3}" + N + r"|->setWindow\(\s{0,3}" + N,
    "java": r"\.setWindowSize\(\s{0,3}" + N + r"|\.setAllowedTimePeriodDiscrepancy\(\s{0,3}" + N, "go": r"\bSkew:\s{0,3}" + N, "cs": r"\bVerificationWindow\(\s{0,3}(?:previous:\s{0,3})?" + N, "rust": r"\bTOTP::new\(\s{0,20}[\w:]{1,40},\s{0,20}\d{1,2},\s{0,20}" + N,
}
STEPS["kotlin"] = STEPS["java"]
SECONDS = {"ruby": r"\b(?:drift_behind|drift|allowed_drift|otp_allowed_drift)\s{0,3}(?::|=)\s{0,3}(\d{1,6})\b(?!\.minutes)"}
STEPS, SECONDS = ({lang: re.compile(p) for lang, p in t.items()} for t in (STEPS, SECONDS))
LANGS = STEPS.keys() | SECONDS.keys()
NEAR = re.compile(r"totp|otp|authenticator\.|two.?factor|2fa|mfa|speakeasy|google_?authenticator|google2fa|GoogleAuth", re.I)
LIMIT = re.compile(r"\bmax\s{0,3}:|limit", re.I)  # 요청 횟수 제한의 window는 다른 것이다
NOTE = re.compile(r"\s{0,60}(?:#(?!\[)|//|\*|/\*)")


def add_otps(text, out):
    table, seconds = (SECONDS, True) if out.lang in SECONDS else (STEPS, False)
    if not table[out.lang].search(text) or not NEAR.search(text):
        return
    rows = text.split("\n")
    for m in table[out.lang].finditer(text):
        no = text.count("\n", 0, m.end()) + 1
        if NOTE.match(rows[no - 1]) or out.lang == "js" and (not NEAR.search(near := text[max(0, m.start() - 300):m.end() + 100]) or LIMIT.search(near)):
            continue
        count = int(next(g for g in m.groups() if g))
        steps = count / 30 if seconds else (count - 1) / 2 if ".setWindowSize" in m[0] else count
        if steps > 2:
            out.add("otpwindow", no, "중간" if steps >= 5 else "낮음")
