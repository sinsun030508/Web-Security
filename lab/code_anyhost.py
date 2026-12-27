"""개발 서버와 내 컴퓨터에서만 쓰는 서버가 어떤 이름으로 불러도 답하게 푼 곳을 찾는다(DNS 리바인딩).

막는 것과 푸는 설정은 Vite 8.4와 webpack-dev-server 6.4를 켜서 확인했고, 나머지는 그 프로그램의 소스에서 읽었다.
Django의 ALLOWED_HOSTS는 code_django가 본다.
"""

import re

NODE = r"--disable-host-check\b|--allowed-hosts[= ]{1,3}[\"']?all\b|\bDANGEROUSLY_DISABLE_HOST_CHECK[\"']?\s{0,3}[=:]\s{0,3}[\"']?true\b"
CHECKS = {
    "js": r"\ballowedHosts[\"']?\s{0,3}:\s{0,3}(?:true\b|\[?\s{0,3}[\"'`]all[\"'`])|\bdisableHostCheck[\"']?\s{0,3}:\s{0,3}true\b|\benableDnsRebindingProtection[\"']?\s{0,3}:\s{0,3}false\b",
    "python": r"\benable_dns_rebinding_protection\s{0,3}=\s{0,3}False\b|\b(?:ServerApp|NotebookApp)\.allow_remote_access\s{0,3}=\s{0,3}True\b|\bTrustedHostMiddleware\b[^\n]{0,60}\ballowed_hosts\s{0,3}=\s{0,3}\[\s{0,3}[\"']\*[\"']",
    "ruby": r"\bconfig\.hosts(?:\.clear\b|\s{0,3}=\s{0,3}(?:nil\b|\[\s{0,3}\])|\s{0,3}<<\s{0,3}/(?:\\A)?\.[*+](?:\\z)?/)",
    "go": r"\bDisableLocalhostProtection:\s{0,3}true\b",
    "deps": NODE, "shell": NODE, "deploy": NODE,
}
CHECKS = {lang: re.compile(p) for lang, p in CHECKS.items()}
LANGS = set(CHECKS)
NOTE = re.compile(r"\s{0,60}(?:#|//|\*|/\*)")


def add_anyhosts(text, out):
    pattern = CHECKS[out.lang]
    if not pattern.search(text):
        return
    for no, row in enumerate(text.split("\n"), 1):
        if not NOTE.match(row) and (m := pattern.search(row[:3000])) and not re.search(r"(?:^|\s)(?://|#)", row[:m.start()]):
            out.add("anyhost", no, "낮음" if out.lang == "ruby" else "중간", unsure=True)
