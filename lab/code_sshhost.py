"""SSH로 접속하면서 서버의 지문을 확인하지 않는 코드를 찾는다."""

import re

JVM = r"\bPromiscuousVerifier\s*\(|\bAcceptAllServerKeyVerifier\b(?!\s*;)|\bNullHostKeyVerifier\b(?!\s*;)|(?i:\"StrictHostKeyChecking\"\s*(?:,|to|\]\s*=)\s*\"no\")"
RULES = {
    "python": r"\bset_missing_host_key_policy\s*\(\s*(?:\w{1,30}\.){0,3}(?:AutoAddPolicy|WarningPolicy)\b|\basyncssh\.connect\s*\([^()]{0,500}\bknown_hosts\s*=\s*None\b|\bcnopts\.hostkeys\s*=\s*None\b",
    "go": r"\bssh\.InsecureIgnoreHostKey\s*\(\s*\)", "java": JVM, "kotlin": JVM, "cs": r"\bHostKeyReceived\s*\+=[^;{]{0,120}\{?\s*\w{1,20}\.CanTrust\s*=\s*true\b",
    "ruby": r"\bverify_host_key:\s*(?::never|false)\b|\bparanoid:\s*false\b", "js": r"\bhostVerifier\s*:\s*(?:\(?[^()=]{0,40}\)?\s*=>\s*(?:true\b|\{\s*return\s+true\b)|function\s*\([^()]{0,40}\)\s*\{\s*return\s+true\b)",
}
RULES = {lang: re.compile(rule) for lang, rule in RULES.items()}
GOOD = {
    "python": 'client = paramiko.SSHClient()\nclient.load_host_keys("/etc/shop/known_hosts")  # 지문을 미리 적어 둔다\nclient.set_missing_host_key_policy(paramiko.RejectPolicy())',
    "go": 'check, err := knownhosts.New("/etc/shop/known_hosts")  // golang.org/x/crypto/ssh/knownhosts\nconfig := &ssh.ClientConfig{User: "deploy", Auth: auth, HostKeyCallback: check}',
    "java": 'jsch.setKnownHosts("/etc/shop/known_hosts");\nsession.setConfig("StrictHostKeyChecking", "yes");', "kotlin": 'jsch.setKnownHosts("/etc/shop/known_hosts")\nsession.setConfig("StrictHostKeyChecking", "yes")',
    "cs": 'client.HostKeyReceived += (s, e) => e.CanTrust = e.FingerPrintSHA256 == expected;', "ruby": 'Net::SSH.start(host, user, verify_host_key: :always)', "js": "hostVerifier: (key) => key.equals(expectedKey)",
}
NOTES = {"python": re.compile(r'\"\"\".*?(?:\"\"\"|\Z)|#[^\n]*', re.S), "ruby": re.compile(r"#[^\n]*")}
OTHER_NOTES = re.compile(r"(?<!:)//[^\n]*|/\*.*?(?:\*/|\Z)", re.S)


def add_hosts(text, out):
    rule = RULES.get(out.lang)
    if not rule or not rule.search(text):
        return
    bare = NOTES.get(out.lang, OTHER_NOTES).sub(lambda m: re.sub(r"[^\n]", " ", m[0]), text)
    for m in rule.finditer(bare):
        out.add("sshhost", text.count("\n", 0, m.start()) + 1, "중간", False, GOOD[out.lang])
