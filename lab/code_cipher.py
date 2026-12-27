"""암호화를 약하게 만드는 코드를 찾는다: 같은 글이 같은 암호문이 되는 방식(ECB)과 풀린 지 오래된 암호, 언제나 같은 시작값(IV, 논스).

풀기만 하는 곳은 옛 자료를 읽으려는 것일 때가 많아 보지 않는다. 시작값은 그 자리에 적은 고정된 값과, 파일 안에서 고정된 값으로 한 번만 정한 변수만 본다.
"""

import re

from lab.code_other import split_args

OLD = r"(?:DES(?:-?ede)?3?|3DES|TripleDES|RC[24]|ARC4|ARCFOUR|Blowfish|IDEA|CAST5)"
NAMED = r"(?:aes-?\d{3}-ecb|(?:des|bf|rc2|cast5?|idea|seed)(?:-(?:ecb|cbc|cfb|ofb|ede|ede3)){0,2}(?:-cbc)?|des3|rc4(?:-40)?)"
JAVA = rf"\bCipher\.getInstance\(\s{{0,3}}\"(?:AES(?:/ECB/\w{{1,30}})?|{OLD}(?:/\w{{1,20}}/\w{{1,30}})?)\""
WEAK = {
    "js": rf"\bcreateCipheriv\(\s{{0,20}}['\"]{NAMED}['\"]|\bcreateCipher\(\s{{0,3}}['\"]|\bCryptoJS\.mode\.ECB\b|\bCryptoJS\.(?:DES|TripleDES|RC4|Rabbit)\.encrypt\(",
    "python": r"\b(?:AES|DES3?|Blowfish|ARC2|CAST)\.MODE_ECB\b|\bmodes\.ECB\(|\b(?:DES3?|ARC4|ARC2|Blowfish|CAST)\.new\(|\balgorithms\.(?:TripleDES|ARC4|Blowfish|IDEA|CAST5|SEED)\(",
    "php": rf"\bopenssl_encrypt\([^;\n]{{1,200}}?,\s{{0,3}}['\"]{NAMED}['\"]|\bmcrypt_encrypt\(",
    "java": JAVA, "kotlin": JAVA,
    "cs": r"\bCipherMode\.ECB\b|\.EncryptEcb\(|\b(?:DES|TripleDES|RC2)\.Create\(|\bnew\s{1,3}(?:DES|TripleDES|RC2)CryptoServiceProvider\(",
    "go": r"\bdes\.New(?:TripleDES)?Cipher\(|\brc4\.NewCipher\(|\bNewECBEncrypter\(",
    "ruby": rf"\bCipher(?:::Cipher)?\.new\(?\s{{0,3}}['\"]{NAMED}['\"]|\bCipher::AES\d{{0,3}}\.new\([^)\n]{{0,30}}:ECB\b",
    "swift": r"\bkCCOptionECBMode\b|\bkCCAlgorithm(?:3?DES|RC4|RC2|Blowfish|CAST)\b", "c": r"\bEVP_(?:aes_\d{3}_ecb|des_\w{2,12}|rc4|rc2_\w{3,8}|bf_\w{3,8})\(\s?\)|\bAES_ecb_encrypt\(",
    "rust": r"\becb::Encryptor\b|\bEcb<\s{0,2}(?:Aes|Des)",
}
WEAK = {lang: re.compile(p, re.I if lang in ("php", "ruby", "js") else 0) for lang, p in WEAK.items()}
# 시작값을 받는 자리: (부르는 곳, 몇 번째 인자). -1이면 `=` 뒤의 값 전체
TAKES = {
    "js": ((r"\bcreateCipheriv\(", 2),), "php": ((r"\bopenssl_encrypt\(", 4),), "python": ((r"\bmodes\.(?:CBC|CTR|GCM|OFB|CFB)\(", 0), (r"\b(?:AES|ChaCha20|ChaCha20_Poly1305)\.new\(", "iv|nonce"), (r"\b(?:aesgcm|chacha|aead)\.encrypt\(", 0)),
    "java": ((r"\bnew\s{1,3}IvParameterSpec\(", 0), (r"\bnew\s{1,3}GCMParameterSpec\(", 1)), "kotlin": ((r"\bIvParameterSpec\(", 0), (r"\bGCMParameterSpec\(", 1)),
    "cs": ((r"\bCreateEncryptor\(", 1), (r"\.(?:EncryptCbc)\(", 1)), "go": ((r"\bcipher\.New(?:CBCEncrypter|CTR|CFBEncrypter|OFB)\(", 1), (r"\b(?:gcm|aead|aesgcm|aesGCM)\.Seal\(", 1)), "ruby": (),
}
TAKES = {lang: [(re.compile(p), at) for p, at in rows] for lang, rows in TAKES.items()}
SETS = {"cs": re.compile(r"(?m)\b\w{1,30}\.IV\s{0,3}=\s{0,3}([^;\n]{1,200});"), "ruby": re.compile(r"(?m)\b\w{0,20}(?:cipher|aes|crypt|enc)\w{0,10}\.iv\s{0,3}=\s{0,3}([^;\n#]{1,200})")}
TEXT = r"(?:'[^'\\\n]{8,64}'|\"[^\"\\\n${}#]{8,64}\")"
FIXED = {
    "js": rf"Buffer\.alloc\(\s*\d{{1,3}}(?:\s*,\s*0)?\s*\)|Buffer\.from\(\s*{TEXT}[^()]{{0,20}}\)|new\s+Uint8Array\(\s*(?:\d{{1,3}}|\[[\s\d,xa-f]{{1,400}}\])\s*\)|{TEXT}|\w{{0,20}}[kK]ey\w{{0,10}}\.(?:slice|substring|subarray|substr)\(\s*0\s*,\s*16\s*\)",
    "python": rf"b?{TEXT}(?:\.encode\([^()]{{0,20}}\))?|b['\"](?:\\x[0-9a-f]{{2}}){{1,32}}['\"](?:\s*\*\s*[\w.]{{1,20}})?|b['\"](?:\\0|0)['\"]\s*\*\s*[\w.]{{1,20}}|bytes\(\s*\d{{1,3}}\s*\)|(?:\w{{1,20}}\.)?\w{{0,20}}key\w{{0,10}}\[\s*:\s*(?:16|AES\.block_size)\s*\]",
    "php": rf"{TEXT}|str_repeat\(\s*(?:\"\\0\"|\"\\x00\"|chr\(0\)|'0')\s*,\s*[\w()$ ]{{1,40}}\)|substr\(\s*\$\w{{0,20}}key\w{{0,10}}\s*,\s*0\s*,\s*16\s*\)",
    "java": rf"new\s+byte\[\s*\w{{1,30}}\s*\]|{TEXT}\.getBytes\([^()]{{0,40}}\)|new\s+byte\[\s*\]\s*\{{[\s\da-fx,()bytes-]{{1,400}}\}}", "kotlin": rf"ByteArray\(\s*\w{{1,30}}\s*\)|{TEXT}\.toByteArray\([^()]{{0,40}}\)|byteArrayOf\([\s\da-fx,()toByte.-]{{1,400}}\)",
    "cs": rf"new\s+byte\[\s*\w{{1,30}}\s*\]|Encoding\.\w{{1,10}}\.GetBytes\(\s*{TEXT}\s*\)|new\s+byte\[\s*\]\s*\{{[\s\da-fx,]{{1,400}}\}}",
    "go": rf"\[\]byte\(\s*{TEXT}\s*\)|make\(\[\]byte,\s*[\w.()]{{1,30}}\)|\[\]byte\{{[\s\da-fx,]{{1,400}}\}}|\w{{0,20}}[kK]ey\w{{0,10}}\[\s*:\s*(?:\w{{1,20}}\.BlockSize(?:\(\))?|16)\s*\]",
    "ruby": rf"{TEXT}|\"\\(?:0|x00)\"\s*\*\s*\w{{1,20}}|\w{{0,20}}key\w{{0,10}}\[\s*0\s*(?:,\s*16|\.\.\.?\s*1[56])\s*\]",
}
FIXED = {lang: re.compile(p, re.I if lang in ("js", "php") else 0) for lang, p in FIXED.items()}
LANGS = WEAK.keys() | FIXED.keys()
HOLDER = re.compile(r"\$?[A-Za-z_]\w{0,40}")
NOTE = re.compile(r"\s{0,60}(?:#(?!\[)|//|\*|/\*)")
# 정해진 규격이 그렇게 하라고 한 곳. 바꾸면 상대와 말이 통하지 않는다
RULED = re.compile(r"\b(?:firebase|scrypt|ntlm|lanman|kerberos|krb5|pkcs-?12|smb|rfb|vnc|wep|quic|header.?protection|cmac|ff1|ff3|kwp?|key.?wrap|legacy|openssh|unlock.?pdf|pdf.?encrypt)\b", re.I)


def plain(value, text, lang):
    """이 값이 언제나 같은지. 변수면 파일 안에서 정한 곳을 하나만 찾아가 본다."""
    value = value.strip()
    if FIXED[lang].fullmatch(value):
        return value
    name = value.removeprefix("this.").removeprefix("self.").removesuffix("[:]")
    if not HOLDER.fullmatch(name):
        return ""
    word = re.escape(name)
    made = re.findall(rf"(?<![\w.$]){word}(?:\s{{0,3}}:\s{{0,3}}\w{{1,20}})?\s{{0,3}}(?::=|=(?!=))\s{{0,3}}([^;\n]{{1,500}})", text)
    if len(made) != 1 or not FIXED[lang].fullmatch(made[0].strip().rstrip(",")):
        return ""
    blank = re.search(r"alloc|new\s+(?:byte|Uint8Array)\[?\(?\s*\w|make|ByteArray|bytes\(", made[0])
    if blank and re.search(rf"(?:[rR]andom|nextBytes|[fF]ill|Read(?:Full)?|copy|[cC]opyTo|arraycopy|BlockCopy|Put\w{{0,8}}|write\w{{0,12}}|set|get|decode|read|append|incr)\w{{0,14}}\s{{0,2}}\([^;\n]{{0,120}}(?<![\w.]){word}\b|(?<![\w.]){word}(?:\[[^\]\n]{{1,60}}\]\s{{0,3}}[-+^|&]?=|\.(?:write|set|fill|copy|random)\w{{0,12}}\()", text):
        return ""  # 빈 자리를 만든 뒤에 채운다
    return made[0].strip()


def add_ciphers(text, out):
    lang, rows, seen = out.lang, text.split("\n"), set()

    def skipped(no):
        return not 0 < no <= len(rows) or len(rows[no - 1]) > 1000 or NOTE.match(rows[no - 1])

    for m in WEAK[lang].finditer(text) if lang in WEAK else ():
        no = text.count("\n", 0, m.end()) + 1
        near = "\n".join(rows[max(0, no - 6):no + 2])
        if no in seen or skipped(no) or re.search(r"decrypt|unwrap|DECRYPT", rows[no - 1]) or RULED.search(near):
            continue
        seen.add(no)
        out.add("weakcipher", no, "중간")
    places = []
    for pattern, at in TAKES.get(lang, ()):
        for m in pattern.finditer(text):
            args = split_args(text, m.end())
            if isinstance(at, str):
                places += [(m.start(), a.partition("=")[2]) for a in args if re.match(rf"\s*(?:{at})\s*=", a)]
                places += [(m.start(), args[2])] if len(args) == 3 and "=" not in args[2] else []
            elif len(args) > at:
                places.append((m.start(), args[at].partition("=")[2] if lang == "python" and re.match(r"\s*\w{1,30}\s*=(?!=)", args[at]) else args[at]))
    if lang in SETS:
        places += [(m.start(), m[1]) for m in SETS[lang].finditer(text)]
    for start, value in places:
        no = text.count("\n", 0, start) + 1
        if no in seen or skipped(no) or len(value) > 600:
            continue
        near = "\n".join(rows[max(0, no - 6):no + 2])
        if RULED.search(near) or re.search(r"DECRYPT|Decrypt|decryptor", near) and not re.search(r"ENCRYPT|Encrypt|encrypt", near):
            continue
        if plain(value, text, lang):
            seen.add(no)
            out.add("fixediv", no, "중간")
