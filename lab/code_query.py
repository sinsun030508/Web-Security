"""LDAP 검색식과 XPath에 값을 이어 붙이는 곳을 찾는다. 식의 모양이 언어마다 같아, 글을 만드는 줄만 보면 된다."""

import re

LANGS = {"python", "js", "php", "java", "cs", "go", "ruby", "kotlin"}
# 따옴표를 닫고 이어 붙이거나(' + x, ' . $x), 글 안에서 값을 넣는(${x}, {x}, #{x}, $x, %s) 자리
JOINED = r"(?:[\"'`]\s{0,5}(?:\+|\.(?=\s*[$\w]))\s{0,5}(?![\"'`])|\$\{|#\{|\{\$|\$[A-Za-z_]|(?<=[=*'\"(])\{\w|%s|%v)"
LDAP = re.compile(r"[\"'`(]\((?:[&|!]\s?\()?(?:uid|cn|sn|mail|ou|sAMAccountName|userPrincipalName|memberOf|objectClass|givenName|employeeNumber)=[^\"'`\n]{0,120}?" + JOINED, re.I)
XPATH = re.compile(r"[\"'`]\.?/{1,2}[\w/*:.-]{1,120}\[[^\]\n]{0,120}?(?:text\(\)|@?[\w/.-]{1,60})\s{0,3}=\s{0,3}\\?[\"']" + JOINED)
ESCAPED = re.compile(r"escape|encode|sanitiz|quote|preg_match|fullmatch|\.test\(|\.matches\(", re.I)
QUERY_CALL = re.compile(r"xpath|selectNodes?|SelectSingleNode|evaluate|find(?:all|text)?\b|compile", re.I)


def add_queries(text, out):
    rows = text.split("\n")
    for number, row in enumerate(rows, 1):
        if len(row) > 2000 or row.lstrip().startswith(("#", "//", "*")):
            continue
        near = " ".join(rows[max(0, number - 4):number + 1])[:4000]  # 바로 위에서 이스케이프했을 수 있다
        hit = LDAP.search(row)
        if hit and hit.group()[-2] == "{" and hit.group()[-3] not in "$#" and out.lang not in ("python", "cs"):
            hit = None  # 설정 파일에 적은 '(uid={user})' 같은 틀
        if hit and not ESCAPED.search(near):
            out.add("ldap", number, "중간", unsure=True)
        if XPATH.search(row) and not ESCAPED.search(near) and QUERY_CALL.search(" ".join(rows[number - 1:number + 6])[:4000]):
            out.add("xpath", number, "중간", unsure=True)
