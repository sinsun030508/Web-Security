"""회원의 줄을 칸을 고르지 않고 그대로 응답에 담는 코드를 찾는다.

회원을 뜻하는 이름의 모델이나 표만 본다. 고른 칸이 적혀 있거나(select, only, fields) 응답으로 바꾸는 함수를 지나면 보지 않는다.
칸을 감추는 설정이 모델에 따로 있을 수 있어(Mongoose의 `select: false`, 레일스의 `serializable_hash`) 같은 파일에 그런 것이 보이면 넘어간다.
"""

import re

LANGS = {"js", "python", "ruby", "php"}
WHO = r"(?:[uU]sers?|[mM]embers?|[aA]ccounts?|[cC]ustomers?|[aA]dmins?|[pP]atients?|[eE]mployees?|[sS]taffs?)"
TABLE = r"[`\"\[]?(?:\w{1,20}\.)?(?:users?|members?|accounts?|customers?|admins?|patients?|employees?|staff)\b"
STAR = rf"SELECT\s{{1,3}}(?:u\.|users\.)?\*\s{{1,3}}FROM\s{{1,3}}{TABLE}"
HIDES = re.compile(r"select:\s?false|toJSON|serializable_hash|as_json|\bto_dict\b|\$hidden\b|__json__|passwordless|transform:|omit:", re.I)
GOT = {
    "js": re.compile(rf"\b(?:const|let|var)\s{{1,3}}(?:\{{\s{{0,2}}rows\s{{0,2}}\}}|\[?\s{{0,2}}(?P<name>[a-zA-Z_$]\w{{0,40}})[^=\n]{{0,30}})\s{{0,2}}=\s{{0,3}}await\s{{1,3}}(?P<call>(?:(?:\w{{1,20}}\.){{0,2}}{WHO}\.(?:find(?:One|All|ById|Unique|Many|First|ByPk)?(?:OrThrow)?)|[\w.]{{1,40}}\.(?:query|execute|one|oneOrNone|any|many|get|all|raw)|sql)[(`][^;]{{0,400}};)", re.S),
    "php": re.compile(rf"(?P<call>(?:prepare|query)\(\s{{0,20}}['\"]{STAR}[^;]{{0,300}};)", re.I),
}
SELECTS = re.compile(r"\.select\(|\bselect:|attributes:|\.lean\(\)\.select|projection|,\s{0,3}['\"][\w\s-]{3,200}['\"]\s{0,3}\)|\.map\(|\.count|include:\s{0,3}\{\s{0,20}select", re.I)
SENDS = {
    "js": r"\b(?:res(?:ponse)?|reply)(?:\.status\([^()\n]{{1,30}}\))?\.(?:json|send)\(\s{{0,3}}(?:\{{\s{{0,20}}(?:\w{{1,30}}:\s{{0,3}})?)?{name}(?:\[0\]|\.rows(?:\[0\])?)?\s{{0,3}}(?:\}}\s{{0,3}})?\)|\b(?:NextResponse|Response|c)\.json\(\s{{0,3}}{name}(?:\[0\])?\s{{0,3}}[,)]|\bctx\.body\s{{0,3}}=\s{{0,3}}{name}\s{{0,3}};",
}
DIRECT = {
    "js": re.compile(rf"\b(?:res|reply)\.(?:json|send)\(\s{{0,3}}await\s{{1,3}}(?:\w{{1,20}}\.){{0,2}}{WHO}\.find(?:One|All|ById|Unique|Many|First|ByPk)?\([^;\n]{{0,200}}\);"),
    "python": re.compile(rf"\b(?:jsonify|JsonResponse|JSONResponse|json\.dumps)\(\s{{0,20}}(?:vars\(\s{{0,2}}{WHO}\s{{0,2}}\)|{WHO}\.__dict__|dict\({WHO}\)|model_to_dict\(\s{{0,2}}{WHO}\s{{0,2}}\)|(?:list\()?{WHO}\.objects\.(?:all\(\)\.)?(?:filter\([^()\n]{{0,80}}\)\.)?values\(\s{{0,2}}\))"),
    "ruby": re.compile(rf"^[ \t]*render[ \t(]{{1,3}}json:[ \t]{{0,3}}(?:@?(?:current_)?{WHO.lower()}|{WHO}\.(?:all|find\([^()\n]{{1,60}}\)|find_by\([^()\n]{{1,60}}\)))[ \t]{{0,3}}(?:,[ \t]{{0,3}}status:[ \t]{{0,3}}[:\w]{{1,30}})?\)?[ \t]*$", re.M | re.I),
}
NOTE = re.compile(r"\s{0,60}(?:#(?!\[)|//|\*|/\*)")
SERIALIZED = re.compile(r"serializer|blueprint|jbuilder|ActiveModel::", re.I)


def add_rows(text, out):
    lang, rows = out.lang, text.split("\n")
    if HIDES.search(text) or lang == "ruby" and SERIALIZED.search(text):
        return
    seen = set()

    def tell(at):
        no = text.count("\n", 0, at) + 1
        if no not in seen and not NOTE.match(rows[no - 1]) and len(rows[no - 1]) < 1000:
            seen.add(no)
            out.add("wholerow", no, "중간")

    for m in DIRECT[lang].finditer(text) if lang in DIRECT else ():
        if lang != "js" or not SELECTS.search(m[0]):
            tell(m.start())
    for m in GOT[lang].finditer(text) if lang in GOT else ():
        after = text[m.end():m.end() + 1500]
        if lang == "php":
            after = after.partition("\n}")[0]
            if sent := re.search(r"\bjson_encode\(\s{0,3}(?:\$(?P<name>\w{1,40})|\$\w{1,40}->fetch(?:All)?\([^()\n]{0,60}\))\s{0,3}[,)]", after):
                name = sent["name"]
                if not name or re.search(rf"\${name}\s{{0,3}}=\s{{0,3}}\$\w{{1,40}}->fetch", after) and not re.search(rf"unset\(\s?\${name}\b|\${name}\s?=\s?array_", after):
                    tell(m.end() + sent.start())
            continue
        call = m["call"]
        table = re.search(STAR, call, re.I)
        model = re.match(rf"(?:\w{{1,20}}\.){{0,2}}{WHO}\.find", call)
        if not (table or model) or model and SELECTS.search(call):
            continue
        name = re.escape(m["name"] or "rows")
        ends = re.search(r"\n(?:\}|  \}\)|\}\))", after)
        after = after[:ends.start()] if ends else after
        sent = re.search(SENDS["js"].format(name=name), after)
        if sent and not re.search(rf"\bdelete\s{{1,3}}{name}\b|{name}\.\w{{0,20}}[pP]assword\w{{0,20}}\s{{0,3}}=\s{{0,3}}(?:undefined|null|\"\"|'')", after[:sent.start()]):
            tell(m.end() + sent.start())
