"""직접 만든 깊은 합치기 함수(자바스크립트): 받는 쪽의 `target[key]`로 다시 들어가면서 `__proto__`를 거르지 않으면, 모든 객체의 공통 원형을 바꾼다.

라이브러리(lodash 등)에 요청을 바로 넘기는 것은 code_other가 본다. 새 객체에 베끼기만 하는 함수는 원형으로 들어가지 않으므로 알리지 않는다.
"""

import re

HEAD = re.compile(r"(?:\bfunction\s{1,3}(?P<a>[\w$]{1,60})\s{0,3}(?:<[^>\n]{1,80}>)?\(|\b(?:const|let|var)\s{1,3}(?P<b>[\w$]{1,60})\s{0,3}=\s{0,3}(?:function\s{0,3}(?:[\w$]{1,60}\s{0,3})?)?\()\s{0,20}(?P<target>[\w$]{1,60})(?P<rest>[^()\n]{0,200})\)")
LOOP = re.compile(r"\bfor\s{0,3}\(\s{0,3}(?:const|let|var)\s{1,3}(?:\[\s{0,3})?(?P<a>[\w$]{1,60})(?:\s{0,3},[^\]\n]{1,60}\])?\s{1,3}(?:in|of)\s|\bObject\.(?:keys|entries)\([^()\n]{1,60}\)\.forEach\(\s{0,3}(?:function\s{0,3})?\(?\[?\s{0,3}(?P<b>[\w$]{1,60})")
GUARD = re.compile(r"__proto__|['\"]prototype['\"]|['\"]constructor['\"]|(?:unsafe|safe|forbidden|blocked|dangerous|pollut|allowed)\w{0,20}|Object\.create\(null\)|\bnew\s{1,3}Map\b", re.I)
SENT = re.compile(r"\breq(?:uest)?\.(?:body|query)\b|\bJSON\.parse\(|\b(?:req|request)\.json\(|\bctx\.request\.body\b")
MAX_BODY = 3000


def body_of(text, at):
    """함수의 몸. 끝을 찾지 못하면 빈 글자."""
    start = text.find("{", at, at + 200)
    if start < 0:
        return ""
    depth = 0
    for m in re.finditer(r"[{}]", text[start:start + MAX_BODY]):
        depth += 1 if m[0] == "{" else -1
        if not depth:
            return text[start:start + m.end()]
    return ""


def add_merges(text, out):
    if out.lang != "js" or "for" not in text:
        return
    for m in HEAD.finditer(text):
        name, target = re.escape(m["a"] or m["b"]), re.escape(m["target"])
        body = body_of(text, m.end())
        loop = LOOP.search(body)
        if not loop or GUARD.search(body):
            continue
        key = re.escape(loop["a"] or loop["b"])
        if re.search(rf"hasOwn(?:Property\.call)?\(\s{{0,3}}{target}\b|\b{target}\.hasOwnProperty\(", body):
            continue
        again = re.search(rf"(?<![\w$]){name}\(\s{{0,20}}\(?{target}\[{key}\][^,;\n]{{0,40}},\s{{0,20}}[\w$]", body)
        if again and re.search(rf"\b{target}\[{key}\]\s{{0,3}}=(?!=)", body):  # 비교하거나 새 객체에 베끼는 함수는 아니다
            spot = text.index(body, m.end()) + again.start()
            if text.find("\n", spot) - text.rfind("\n", 0, spot) > 1000:  # 줄여 놓은 남의 라이브러리
                continue
            line = text.count("\n", 0, spot) + 1
            out.add("proto", line, "중간" if SENT.search(text) else "낮음")
