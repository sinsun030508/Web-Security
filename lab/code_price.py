"""결제할 금액이나 주문의 가격을 요청에서 그대로 받는 곳을 찾는다.

값을 정하는 것은 서버의 상품 표여야 한다. 후원처럼 내는 사람이 금액을 정하는 곳은 이름을 보고 넘어간다.
"""

import re

FIELD = r"(?i:price|amount|total|total_?price|total_?amount|unit_?price|sub_?total|grand_?total|discount|cost|fee)"
FROM = {
    "js": rf"\breq(?:uest)?\.(?:body|query)(?:\.{FIELD}\b|\[\s?['\"]{FIELD}['\"]\s?\])",
    "python": rf"\brequest\.(?:json|form|args|values|POST|GET|data|get_json\(\))(?:\.get\(\s?['\"]{FIELD}['\"][^()\n]{{0,40}}\)|\[\s?['\"]{FIELD}['\"]\s?\])",
    "php": rf"\$_(?:POST|GET|REQUEST)\[\s?['\"]{FIELD}['\"]\s?\]|(?:\$request|\brequest\(\))->(?:input|post|get|integer)\(\s?['\"]{FIELD}['\"][^()\n]{{0,30}}\)|\$request->{FIELD}\b(?!\()",
    "ruby": rf"\bparams(?:\[\s?:\w{{1,30}}\s?\])?\[\s?:{FIELD}\s?\]",
}
MAKE = {
    "js": r"(?:const|let|var)\s{1,3}(?P<var>[\w$]{1,40})\s?=\s?", "python": r"^[ \t]*(?P<var>\w{1,40})\s?=\s?", "php": r"(?P<var>\$\w{1,40})\s?=\s?", "ruby": r"^[ \t]*(?P<var>\w{1,40})\s?=\s?",
}
# 돈을 받거나 주문을 적는 부름. 여는 괄호까지
PAY = {
    "js": r"\b(?:paymentIntents|charges|paymentLinks|checkout\.sessions|prices|invoiceItems)\.create\(|\b(?:razorpay|rzp|instance)\.orders\.create\(|\b(?:Order|Payment|Purchase|Booking|order|payment|purchase|booking)(?:Model|s)?\.create\(|\bnew\s(?:Order|Payment|Purchase|Booking)\(",
    "python": r"\b(?:PaymentIntent|Charge|InvoiceItem|checkout\.Session|payment_intents|charges)\.create\(|\border\.create\(|\b(?:Order|Payment|Purchase|Booking)(?:\.objects\.create)?\(",
    "php": r"\b(?:PaymentIntent|Charge|Session|InvoiceItem)::create\(|->(?:paymentIntents|charges)->create\(|\b(?:Order|Payment|Purchase|Booking)::create\(|->(?:charge|orders\(\)->create)\(",
    "ruby": r"\b(?:PaymentIntent|Charge|InvoiceItem|Session)\.create[!(]?\(?|\b(?:Order|Payment|Purchase|Booking)\.(?:create!?|new)\(|\borders\.(?:create!?|build)\(",
}
NAMED = r"['\"]?(?i:price|amount|total|total_?price|total_?amount|unit_?amount|unit_?price|sub_?total|grand_?total)['\"]?\s?(?::|=>|=(?!=))\s?"
WRAP = r"(?:(?:Math\.round|Number|parseInt|parseFloat|int|float|round|Decimal|intval|\(int\)|\(float\)|\+)\s?\(?\s?){0,3}"
GIVEN = re.compile(r"donat|\btip\b|gift|\bfund|topup|top_up|deposit|recharge|wallet|wager|\bbid\b|후원|기부|충전", re.I)
NOTE = re.compile(r"\s{0,60}(?://|#(?!\[)|\*|/\*)")
MADE = {lang: re.compile(rf"{MAKE[lang]}{WRAP}(?:{FROM[lang]})", re.M) for lang in FROM}
LOOSE = re.compile(rf"(?:const|let|var)\s{{1,3}}\{{(?P<names>[^{{}}]{{1,300}})\}}\s?=\s?(?:await\s)?req(?:uest)?\.(?:body|query)\b")
CALL = {lang: re.compile(p) for lang, p in PAY.items()}
FIELDS = re.compile(rf"{FIELD}", re.I)
LANGS = set(FROM)


def inside(text, start):
    """부름의 괄호 안. 1,500자까지만 본다."""
    deep = 1
    for at in range(start, min(len(text), start + 1500)):
        deep += (text[at] in "([{") - (text[at] in ")]}")
        if not deep:
            return text[start:at]
    return text[start:start + 1500]


def add_prices(text, out):
    if GIVEN.search(text) or not (calls := list(CALL[out.lang].finditer(text))[:100]):
        return
    rows = text.split("\n")
    names = [(m.start(), m["var"]) for m in MADE[out.lang].finditer(text)]
    if out.lang == "js":
        names += [(m.start(), n) for m in LOOSE.finditer(text) for part in m["names"].split(",") if FIELDS.fullmatch(n := part.split("=")[0].split(":")[-1].strip())]
    for call in calls:
        body = inside(text, call.end())
        near = [re.escape(var) + r"(?![\w$])" for at, var in names if 0 < call.start() - at < 3000 and not remade(text, at, call.start(), var)]
        worth = "|".join([FROM[out.lang], *near])
        m = re.search(rf"(?<![\w$]){NAMED}{WRAP}(?:{worth})", body)
        if not m and out.lang == "js" and near:  # {{ amount }}처럼 줄여 적은 것
            m = re.search(rf"(?:^|[{{,])\s{{0,40}}(?:{'|'.join(v for v in near if FIELDS.match(v))})\s{{0,10}}(?=[,}}])", body) if any(FIELDS.match(v) for v in near) else None
        if not m:
            continue
        no = text.count("\n", 0, call.end() + m.end()) + 1
        if not NOTE.match(rows[no - 1]):
            out.add("clientprice", no, "중간")


def remade(text, start, end, var):
    """받은 뒤에 서버의 값으로 다시 정하거나 견주었는지."""
    part = text[start:end].split("\n", 1)[-1]
    return bool(re.search(rf"(?<![\w$.]){re.escape(var)}\s?(?:=(?!=)|[!=]==?)|[!=]==?\s?{re.escape(var)}(?![\w$])", part))
