"""비밀번호 전용 해시를 쓰지만 되풀이하는 횟수를 너무 적게 적은 코드를 찾는다. 빠른 해시(storage)는 언어마다 있는 검사가 본다.

기준은 OWASP 비밀번호 저장 안내이다(2026-12-27 확인): bcrypt 비용 10, PBKDF2는 SHA-256 60만 번, SHA-512 22만 번, SHA-1 140만 번.
PBKDF2는 무작위 열쇠에서 다른 열쇠를 만들 때도 쓰므로, 비밀번호라는 이름이 함께 있을 때만 알린다.
"""

import re

N = r"(\d[\d_']{0,11})\b(?!\s{0,3}(?:\*|<<|\.))"
ARG = r"[^,()\n]{1,80}(?:\([^()\n]{0,60}\)[^,()\n]{0,20})?,\s{0,20}"  # 함수에 넘기는 값 하나
COST = {
    "python": r"\bgensalt\(\s{0,3}(?:rounds\s{0,3}=\s{0,3})?" + N, "js": r"\bbcrypt(?:js)?\.(?:hash|hashSync)\(\s{0,3}" + ARG + N + r"|\bbcrypt(?:js)?\.genSalt(?:Sync)?\(\s{0,3}" + N, "php": r"\bPASSWORD_BCRYPT\s{0,3},\s{0,3}(?:\[|array\()\s{0,3}['\"]cost['\"]\s{0,3}=>\s{0,3}" + N,
    "java": r"\bnew\s{1,3}BCryptPasswordEncoder\(\s{0,3}" + N + r"|\bBCrypt\.gensalt\(\s{0,3}" + N, "kotlin": r"\bBCryptPasswordEncoder\(\s{0,3}" + N + r"|\bBCrypt\.gensalt\(\s{0,3}" + N,
    "go": r"\bbcrypt\.GenerateFromPassword\(\s{0,3}(?:\[\]byte\([^()\n]{1,80}\)|" + r"[\w.]{1,60})\s{0,3},\s{0,3}(?:" + N + r"|(bcrypt\.MinCost))", "ruby": r"\bBCrypt::Password\.create\(\s{0,3}" + ARG + r"cost:\s{0,3}" + N + r"|\bconfig\.stretches\s{0,3}=\s{0,3}" + N,
    "cs": r"\bBCrypt\.(?:HashPassword|EnhancedHashPassword)\(\s{0,3}" + ARG + r"(?:workFactor:\s{0,3})?" + N + r"|\bBCrypt\.GenerateSalt\(\s{0,3}" + N, "rust": r"\b(?:bcrypt::)?hash\(\s{0,3}&?pass\w{0,10}(?:\.as_bytes\(\))?\s{0,3},\s{0,3}" + N,
}
TURNS = {
    "python": r"\bpbkdf2_hmac\(\s{0,20}" + ARG * 3 + r"(?:iterations\s{0,3}=\s{0,3})?" + N + r"|\bgenerate_password_hash\([^\n]{0,80}[\"']pbkdf2:sha\d{1,3}:" + N, "js": r"\bpbkdf2(?:Sync)?\(\s{0,20}" + ARG * 2 + N, "php": r"\bhash_pbkdf2\(\s{0,20}" + ARG * 3 + N,
    "java": r"\bnew\s{1,3}PBEKeySpec\(\s{0,20}" + ARG * 2 + N, "kotlin": r"\bPBEKeySpec\(\s{0,20}" + ARG * 2 + N, "go": r"\bpbkdf2\.Key\(\s{0,20}(?:sha\d{1,3}\.New,\s{0,3})?" + ARG * 2 + N, "ruby": r"\bpbkdf2_hmac(?:_sha1)?\(\s{0,20}" + ARG * 2 + N,
    "cs": r"\b(?:Rfc2898DeriveBytes|Pbkdf2)\(\s{0,20}" + ARG * 2 + N + r"|\bKeyDerivation\.Pbkdf2\(\s{0,20}" + ARG * 3 + r"(?:iterationCount:\s{0,3})?" + N, "rust": r"\bpbkdf2_hmac(?:_array)?::<[^>\n]{1,60}>\(\s{0,20}" + ARG * 2 + N,
}
COST, TURNS = ({lang: re.compile(p) for lang, p in table.items()} for table in (COST, TURNS))
LANGS = set(COST)
NEED = {"1": 1_400_000, "256": 600_000, "512": 220_000}
PERSON = re.compile(r"pass(?:word|wd|phrase|code)?s?(?![a-z])|\bpwd?\b|비밀번호", re.I)
NOTE = re.compile(r"\s{0,60}(?:#(?!\[)|//|\*|/\*)")


def add_slowhashes(text, out):
    lang = out.lang
    if not COST[lang].search(text) and not TURNS[lang].search(text):
        return
    rows = text.split("\n")
    starts, at = [], 0
    for row in rows:
        starts.append(at)
        at += len(row) + 1
    for table in (COST, TURNS):
        for m in table[lang].finditer(text):
            no = text.count("\n", 0, m.start()) + 1
            if NOTE.match(rows[no - 1]) or re.search(r"\btest\?", rows[no - 1]):  # Devise의 `Rails.env.test? ? 1 : 12`
                continue
            digits = next(g for g in m.groups() if g)
            count = 4 if digits == "bcrypt.MinCost" else int(re.sub(r"\D", "", digits))
            if table is COST:
                if count < 10:
                    out.add("slowhash", no, "중간")
            else:
                near = text[m.start():m.end() + 160].split(";")[0]
                name = re.search(r"sha[-_]?(1|256|512)\b", near, re.I)
                if PERSON.search(near) and count < NEED[name[1] if name else "256"]:
                    out.add("slowhash", no, "중간" if count < 100_000 else "낮음")
