"""요청의 값(주소, 메일, 사용자 입력)을 숫자의 이름표(label)로 쓰는 코드(metriclabel)를 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "go"}
COUNTER = re.compile(r"\.labels\(|\.labels\s{0,3}\(|WithLabelValues\(|\.with_label_values\(|\.tag\(\s{0,5}[\"']uri[\"']|\.Labels\(|\bLabels\.of\(")
WILD = re.compile(r"\b(?:request|req|ctx\.request|c\.request|r\.URL|r\.url|self\.path|flask\.request|ctx\.path|event\.request|request\.url|request\.path|request\.args|request\.form|req\.params|req\.query|req\.body|req\.url|req\.path|params|body)\b[\.\[\(]|\b(?:email|user_?email|username|user_?name|user_?input|user_?agent|ip|remote_?addr|client_?ip)\b(?!\w)")
SAFE = re.compile(r"\burl_rule\b|\bmatched_?route\b|\broute_?name\b|\bendpoint\.name\b|\bcase_?name\b|\bitem\.route\b|\bpattern\b|\bnormalize\w{0,20}\(|\bother\b")


def add_metriclabel(text, out):
    if len(text) > 300_000 or not COUNTER.search(text):
        return
    for no, row in enumerate(out.rows, 1):
        if len(row) > 1000 or NOTE.match(row) or not COUNTER.search(row):
            continue
        at = COUNTER.search(row).end()
        inside = row[at:at + 300]
        if WILD.search(inside) and not SAFE.search(inside):
            out.add("metriclabel", no, "중간")
