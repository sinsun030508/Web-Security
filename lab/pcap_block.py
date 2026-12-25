"""찾은 공격을 막거나 알리는 규칙 만들기: Windows 방화벽, 리눅스 nftables, Suricata.

규칙을 보여 주기만 하고 이 컴퓨터에 적용하지 않는다.
"""

import ipaddress

# 공격자의 주소를 막으면 도움이 되는 공격. 감염된 내 컴퓨터가 '행동한 주소'인 항목은 넣지 않는다.
BLOCKABLE = ("시도 의심", "포트 스캔 의심", "대입 공격 의심", "숨은 페이지 찾기", "숨은 파일을 찾는", "숨겨야 할 파일이", "훑기 의심", "SYN 플러드",
             "Slowloris", "웹셸 업로드", "공격 도구")

SPACE = r"(\s|\+|%20)"
WEB = "http any any -> any any"
TO_SERVER = "flow:established,to_server; "


def _both(name, pattern):
    """주소와 본문에서 각각 찾는 규칙 두 개."""
    return [(WEB, name + where, f'{TO_SERVER}{buffer}; pcre:"/{pattern}/i"; classtype:web-application-attack;')
            for where, buffer in ((" in URL", "http.uri"), (" in body", "http.request_body"))]


# 찾은 문제의 제목에 들어 있는 말 → [(대상, 영어 이름, 조건)]
RULES = [
    ("SQL 인젝션 시도", _both("SQL injection attempt",
                        rf"union{SPACE}+select|(\x27|%27){SPACE}*(--|or{SPACE})")),
    ("XSS 시도", _both("XSS attempt", r"(<|%3c)(script|svg|img[^>]+on\w+)")),
    ("템플릿 인젝션 시도", _both("Template injection attempt", r"(\{|%7b){2}.{0,200}(\}|%7d){2}")),
    ("경로 조작 시도", [(WEB, "Path traversal attempt",
                  f'{TO_SERVER}http.uri.raw; pcre:"/(\\.|%2e){{2}}(\\/|%2f|%5c)/i"; classtype:web-application-attack;')]),
    ("명령어 주입 시도", _both("Command injection attempt",
                       rf"(\x3b|%3b|\||%7c|%26%26){SPACE}*(cat|id|ls|whoami|dir|type|curl|wget|nc|bash|sh|ping)\b")),
    ("Log4Shell", [(WEB, "Log4Shell attempt " + where,
                    f'{TO_SERVER}{buffer}; pcre:"/(\\$|%24)(\\{{|%7b)(jndi|(\\$|%24)(\\{{|%7b))/i"; classtype:attempted-admin;')
                   for where, buffer in (("in header", "http.header"), ("in URL", "http.uri"))]),
    ("SSRF", _both("SSRF to cloud metadata", r"169\.254\.169\.254|metadata\.google\.internal")),
    ("XXE", [(WEB, "XXE attempt", f'{TO_SERVER}http.request_body; content:"<!ENTITY"; nocase; pcre:"/SYSTEM|PUBLIC/i"; '
                                  "classtype:web-application-attack;")]),
    ("웹셸 업로드", [(WEB, "PHP code in upload", f'{TO_SERVER}http.method; content:"POST"; http.request_body; content:"<?php"; nocase; '
                                      "classtype:web-application-attack;")]),
    ("공격 도구", [(WEB, "Known scanner user agent",
                f'{TO_SERVER}http.user_agent; pcre:"/sqlmap|nikto|nmap|gobuster|ffuf|wfuzz|hydra|nuclei/i"; '
                "classtype:web-application-activity;")]),
    ("비밀번호 대입 공격", [(WEB, "Password guessing",
                    f'{TO_SERVER}http.method; content:"POST"; http.uri; content:"login"; nocase; '
                    "threshold:type both, track by_src, count 5, seconds 60; classtype:attempted-user;")]),
    ("숨은 페이지 찾기", [(WEB, "Many 404 responses",
                   'flow:established,to_client; http.stat_code; content:"404"; '
                   "threshold:type both, track by_dst, count 20, seconds 60; classtype:web-application-activity;")]),
    ("포트 스캔", [("tcp any any -> any any", "Port scan",
                "flags:S,12; flow:to_server; threshold:type both, track by_src, count 15, seconds 60; classtype:network-scan;")]),
    ("SYN 플러드", [("tcp any any -> any any", "SYN flood",
                  "flags:S,12; threshold:type both, track by_dst, count 100, seconds 10; classtype:attempted-dos;")]),
    ("핑에 데이터를 숨긴", [("icmp any any -> any any", "Large ping payload",
                    "itype:8; dsize:>200; threshold:type both, track by_src, count 10, seconds 60; classtype:bad-unknown;")]),
    ("비밀번호가 암호화 없이 전송됨", [(WEB, "Password sent over HTTP",
                            f'{TO_SERVER}http.request_body; pcre:"/(^|[&\\x22])(password|passwd|pwd|pw)[=\\x22]/i"; '
                            "classtype:policy-violation;")]),
]


def attackers(report) -> list[str]:
    """막아도 되는 공격자 주소. 내 컴퓨터 자신은 뺀다."""
    found = {}
    for f in report.findings:
        if f.actor and any(word in f.title for word in BLOCKABLE):
            try:
                address = ipaddress.ip_address(f.actor)
            except ValueError:
                continue
            if not address.is_loopback and not address.is_unspecified:
                found.setdefault(str(address))
    return list(found)


def suricata(report) -> list[str]:
    titles = [f.title for f in report.findings]
    picked = [rule for word, rules in RULES if any(word in title for title in titles) for rule in rules]
    return [f'alert {target} (msg:"LAB {name}"; {options} sid:{1000001 + n}; rev:1;)'
            for n, (target, name, options) in enumerate(picked)]


def windows(addresses) -> list[str]:
    return [f'New-NetFirewallRule -DisplayName "Block {a}" -Direction Inbound -RemoteAddress {a} -Action Block'
            for a in addresses]


def nftables(addresses) -> list[str]:
    if not addresses:
        return []
    return ["nft add table inet lab", "nft 'add chain inet lab input { type filter hook input priority 0; }'"] + [
        f"nft add rule inet lab input {'ip6' if ':' in a else 'ip'} saddr {a} drop" for a in addresses]
