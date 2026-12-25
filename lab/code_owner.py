"""주인을 확인하지 않는 조회 찾기: 주소의 번호만으로 주문, 쪽지처럼 주인이 있는 자료를 찾아 주는 함수.

코드의 뜻까지는 알 수 없으므로, 함수 안에 사용자를 가리키는 이름이 전혀 쓰이지 않을 때만 '확인 필요'로 알린다.
"""

import ast
import re

ROUTES = {"route", "get", "post", "put", "patch", "delete"}
OWNED = r"(?:orders?|invoices?|payments?|receipts?|messages?|address(?:es)?|cards?|accounts?|users?|members?|customers?|profiles?|" \
        r"reservations?|bookings?|tickets?|documents?|carts?|coupons?|refunds?|deliver(?:y|ies)|subscriptions?|patients?|records?)"
MODEL = re.compile(rf"(?:[A-Z][A-Za-z]{{0,30}})?{OWNED}", re.I)
BY_NUMBER = re.compile(rf"\s*(?:select\b.{{1,300}}?\bfrom|delete\s+from|update)\s+[\"`]?(?:\w{{1,40}}[._])?{OWNED}\b[^;]{{0,400}}?"
                       r"\bwhere\s+(?:\w{1,40}\.)?\w{0,40}(?:id|no|num|number)\s*=\s*(?:\?|%s|:\w{1,40}|\$1)\s*(?:limit\s+1\s*)?;?\s*", re.I | re.S)
CHECKS = re.compile(r"user|owner|member|session|role|admin|perm|current|claims|identity|^g$|auth|account|customer|login|"
                    r"can_|allow|check|verify|belong|mine|staff", re.I)
GUARD = re.compile(r"admin|role|perm|staff|owner|scope", re.I)


def dotted(node) -> str:
    return ast.unparse(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""


def lookups(function, given):
    """주소에서 받은 값(given)만으로 자료 하나를 찾는 호출. (호출, 사용자 이름으로 세지 않을 마디)"""
    for call in ast.walk(function):
        if not isinstance(call, ast.Call) or not isinstance(call.func, (ast.Attribute, ast.Name)) or not call.args:
            continue
        name, first = dotted(call.func), call.args[0]
        values = [*call.args[1:], *(k.value for k in call.keywords)]
        last = name.rsplit(".", 1)[-1]
        if last == "execute" and isinstance(first, ast.Constant) and isinstance(first.value, str) and BY_NUMBER.fullmatch(first.value[:2000]):
            model = first
        elif re.fullmatch(r"\w+\.query\.(?:get|get_or_404)", name) and MODEL.fullmatch(name.split(".")[0]):
            model, values = call.func.value.value, call.args
        elif (last in ("get", "get_or_404") and re.search(r"(?:^|\.)(?:db|session)\.\w+$", name) or last == "get_object_or_404") and (
                isinstance(first, ast.Name) and MODEL.fullmatch(first.id)):
            model = first
        else:
            continue
        if len(values) == 1 and {n.id for n in ast.walk(values[0]) if isinstance(n, ast.Name)} & given:
            yield call, {model, *ast.walk(call.func)}


def asks_who(function, given, skip) -> bool:
    for node in ast.walk(function):
        if node in skip:
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id not in given and CHECKS.search(node.id):
            return True
        if isinstance(node, ast.Attribute) and CHECKS.search(node.attr) and dotted(node) != "db.session":
            return True
        if isinstance(node, ast.Compare) and any(isinstance(n, ast.Constant) and isinstance(n.value, str) and CHECKS.search(n.value)
                                                 for n in ast.walk(node)):
            return True
    return False


def find_unowned(tree, out):
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        marks = function.decorator_list
        if not any(isinstance(m, ast.Call) and isinstance(m.func, ast.Attribute) and m.func.attr in ROUTES for m in marks):
            continue
        spec = function.args
        guards = [d for d in [*marks, *spec.defaults, *spec.kw_defaults] if d is not None]
        if any(GUARD.search(n.id if isinstance(n, ast.Name) else n.attr) for d in guards for n in ast.walk(d) if isinstance(n, (ast.Name, ast.Attribute))):
            continue
        # 기본값이 있는 인자는 Depends(로그인한 사용자)일 수 있어 주소의 값으로 보지 않는다.
        plain = [*spec.posonlyargs, *spec.args]
        given = {a.arg for a in plain[:len(plain) - len(spec.defaults)]}
        body = ast.Module(function.body, [])
        for call, skip in lookups(body, given):
            if not asks_who(body, given, skip):
                out.add("owner", call.lineno, "중간")


JS_ROUTE = re.compile(r"\b(?:app|api|server|\w{0,30}[rR]outer)\.(?:get|post|put|patch|delete)\s*\(")
JS_LOOKUP = re.compile(r"\b(\w{1,40})\.(?:findById\w{0,20}|findByPk|findOne\w{0,20}|findUnique\w{0,20}|findFirst\w{0,20}|deleteOne|updateOne|destroy)\s*\(|"
                       r"\.(?:query|execute|get|run|prepare)\s*\((?=\s*[\"'`]\s*(?:select|delete|update)\b)", re.I)
JS_INPUT = r"req\.(?:params|query|body)\b"
JS_GIVEN = re.compile(rf"\b(?:const|let|var)\s+(?:([\w$]+)|\{{([^{{}}]{{0,300}})\}})\s*=[^;\n]{{0,200}}?\b{JS_INPUT}")
ONE_KEY = re.compile(r"\s*\{\s*(?:where\s*:\s*\{\s*)?\w{0,40}id\s*(?::[^,{}]{1,200})?,?\s*\}\s*,?\s*\}?\s*", re.I)


def find_unowned_js(text, split_args, live):
    """Express 주소 함수에서 같은 모양을 찾아 그 위치를 돌려준다. 글자의 짝을 맞추는 일은 부르는 쪽의 함수를 쓴다."""
    for route in JS_ROUTE.finditer(text):
        args = split_args(text, route.end())
        if len(args) < 2 or any(GUARD.search(a) for a in args[1:-1]):
            continue
        handler = args[-1]
        start = route.end() + sum(len(a) + 1 for a in args[:-1])
        given = {name.split(":")[-1].split("=")[0].strip() for one, many in JS_GIVEN.findall(handler) for name in (one or many).split(",")} - {""}
        from_url = re.compile("|".join([JS_INPUT, *(rf"(?<![\w$.]){re.escape(name)}(?![\w$])" for name in sorted(given))]))
        for call in JS_LOOKUP.finditer(handler):
            inside = split_args(handler, call.end())
            if not inside:
                continue
            if call.group(1):
                by_one = "findBy" in call.group() or ONE_KEY.fullmatch(inside[0])
                if not MODEL.fullmatch(call.group(1)) or not by_one or not from_url.search(live(inside[0])):
                    continue
            else:
                rest = handler[call.end():call.end() + 500]
                if not BY_NUMBER.fullmatch(inside[0].strip()[1:-1][:2000]) or not from_url.search(live(rest.split(";", 1)[0])):
                    continue
            # 찾는 호출의 이름과 주소에서 받은 값은 사용자를 확인한 것으로 세지 않는다.
            others = from_url.sub(" ", live(handler[:call.start()] + " (" + handler[call.end():]))
            others = re.sub(rf"\bjwt\.verify\b|{JS_INPUT}(?:\.\w+)?", " ", others)
            if not any(CHECKS.search(word) or re.match(r"can[A-Z]", word) for word in re.findall(r"[\w$]+", others)):
                yield start + call.start()
