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
DJANGO_GOOD = "order = get_object_or_404(Order, pk=order_id, user=request.user)  # 남의 번호이면 404가 된다"
CHECKS = re.compile(r"user|owner|member|session|role|admin|perm|current|claims|identity|^g$|auth|account|customer|login|"
                    r"can_|allow|check|verify|belong|mine|staff", re.I)
GUARD = re.compile(r"admin|role|perm|staff|owner|scope", re.I)


def dotted(node) -> str:
    return ast.unparse(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""


def lookups(function, given):
    """주소에서 받은 값(given)만으로 자료 하나를 찾는 호출. (호출, 사용자 이름으로 세지 않을 마디)"""
    for call in ast.walk(function):
        if not isinstance(call, ast.Call) or not isinstance(call.func, (ast.Attribute, ast.Name)) or not call.args and not isinstance(call.func, ast.Attribute):
            continue
        name, first = dotted(call.func), call.args[0] if call.args else None
        values = [*call.args[1:], *(k.value for k in call.keywords)]
        last = name.rsplit(".", 1)[-1]
        found = django_lookup(call) or orm_lookup(call)
        if found:
            model, values = found
        elif last == "execute" and isinstance(first, ast.Constant) and isinstance(first.value, str) and BY_NUMBER.fullmatch(first.value[:2000]):
            model = first
        elif re.fullmatch(r"\w+\.query\.(?:get|get_or_404)", name) and MODEL.fullmatch(name.split(".")[0]):
            model, values = call.func.value.value, call.args
            if not values:
                continue
        elif (last in ("get", "get_or_404") and re.search(r"(?:^|\.)(?:db|session)\.\w+$", name) or last == "get_object_or_404") and (
                isinstance(first, ast.Name) and MODEL.fullmatch(first.id)):
            model = first
        else:
            continue
        if len(values) == 1 and {n.id for n in ast.walk(values[0]) if isinstance(n, ast.Name)} & given:
            yield call, {model, *ast.walk(call.func), *(n for n in ast.walk(call) if isinstance(n, ast.Name) and n.id == getattr(model, "id", ""))}


def django_lookup(call):
    """`Order.objects.get(id=번호)`나 `Order.objects.filter(pk=번호).first()`."""
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr in ("first", "get", "delete", "update") and not call.args and isinstance(func.value, ast.Call) and (
            isinstance(func.value.func, ast.Attribute) and func.value.func.attr == "filter"):
        call = func.value
    elif not (isinstance(func, ast.Attribute) and func.attr == "get"):
        return None
    manager = call.func.value
    if not (isinstance(manager, ast.Attribute) and manager.attr == "objects" and isinstance(manager.value, ast.Name) and MODEL.fullmatch(manager.value.id)):
        return None
    if len(call.keywords) == 1 and not call.args and call.keywords[0].arg in ("id", "pk"):
        return manager.value, [call.keywords[0].value]
    return None


def orm_lookup(call):
    """SQLAlchemy의 `query(Order).filter(Order.id == 번호)`와 `select(Order).where(Order.id == 번호)`."""
    func = call.func
    if not isinstance(func, ast.Attribute) or func.attr not in ("filter", "where", "filter_by") or not isinstance(func.value, ast.Call):
        return None
    start = func.value
    if dotted(start.func).rsplit(".", 1)[-1] not in ("query", "select") or len(start.args) != 1 or not isinstance(start.args[0], ast.Name) or not MODEL.fullmatch(start.args[0].id):
        return None
    if func.attr == "filter_by":
        return (start.args[0], [call.keywords[0].value]) if len(call.keywords) == 1 and call.keywords[0].arg == "id" else None
    test = call.args[0] if len(call.args) == 1 else None
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq) and dotted(test.left) == f"{start.args[0].id}.id":
        return start.args[0], test.comparators
    return None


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


def guarded(node) -> bool:
    """Django 화면 클래스에 권한을 보는 곳이 있는지. 로그인만 보는 것은 세지 않는다."""
    words = [n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else n.name for part in [*node.bases, *node.body, *node.decorator_list] for n in ast.walk(part)
             if isinstance(n, (ast.Name, ast.Attribute, ast.FunctionDef))]
    known = {"LoginRequiredMixin", "IsAuthenticated", "permission_classes", "AllowAny", "login_required", "method_decorator"}
    return bool(re.search(r"Admin|Staff|Backoffice", node.name)) or any(re.search(r"(?i)permission|admin|staff|test_func|user|owner|role|dispatch|mixin", w) for w in words if w not in known)


def find_unowned(tree, out):
    views = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            seen = guarded(node)
            views.update({f: seen for f in node.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))})
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        marks = function.decorator_list
        django = [a.arg for a in function.args.args if a.arg != "self"][:1] == ["request"] and not function.name.startswith("_")
        if django and views.get(function):
            continue
        if not django and not any(isinstance(m, ast.Call) and isinstance(m.func, ast.Attribute) and m.func.attr in ROUTES for m in marks):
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
                out.add("owner", call.lineno, "중간", good=DJANGO_GOOD if django else "")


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


# 관리자만 들어오는 곳이거나, 함수에 들어오기 전에 주인을 확인하는 표시. 로그인했는지만 보는 것은 넣지 않는다.
RAILS_GUARD = re.compile(r"\b(?:class|module)\s+[\w:]*(?:Admin|Staff|Backoffice)|<\s*[\w:]*(?:Admin|Staff|Backoffice)|\bload_and_authorize_resource\b|\bauthorize_resource\b|\bverify_authorized\b"
                         r"|\bbefore_(?:action|filter)[^\n]*(?:admin|role|perm|staff|owner|scope|authoriz|correct|belong|mine|can_|access)", re.I)
RAILS_LOOKUP = re.compile(r"(?<![\w.:@])(?:::)?(?:[A-Z]\w*::)*([A-Z]\w*)((?:\.(?:includes|preload|eager_load|unscoped|with_deleted)(?:\([^()\n]{0,200}\))?)*)"
                          r"\.(?:find(?!\w)|find_by_id!?|find_by!?\(\s*(?:id|number|uuid):|where\(\s*(?:id|number):)[ (]*\s*(params__\w*(?:id|number)|\w+)\s*\)?(?!\s*[,.\w])")
RAILS_LATER = re.compile(r"\bauthorize!?[ (]|\bcan\?|\bpolicy\b|\ballowed_to\?|\.(?:user|owner|member|account|customer)(?:_id)?\s*[!=]=|[!=]=\s*@?\w+\.(?:user|owner|member|account|customer)(?:_id)?\b", re.I)


def rails_guards(whole):
    """(파일 전체를 보지 않아도 되는지, 보지 않을 함수의 이름). before_action으로 부르는 함수의 확인은 다른 함수에서 할 수 있다."""
    first = {name for row in re.findall(r"\bbefore_(?:action|filter)([^\n]*)", whole) for name in re.findall(r":(\w+)", row)}
    return bool(RAILS_GUARD.search(whole)), first if RAILS_LATER.search(whole) else set()


def find_unowned_ruby(part, from_url):
    """Rails의 함수 하나에서 찾아 그 위치를 돌려준다. from_url은 값이 주소에서 왔는지 보는 함수."""
    for call in RAILS_LOOKUP.finditer(part):
        if not MODEL.fullmatch(call[1]) or not from_url(call[3]):
            continue
        made = re.search(r"(@?\w+)\s*(?:\|\|)?=\s*$", part[:call.start()])
        others = re.sub(r"^[^\n]*\n?", "", part[:call.start()] + " " + part[call.end():], count=1)  # 함수의 이름이 적힌 첫 줄
        others = re.sub(r"\bparams__\w+|\"[^\"\n]*\"|:\w+|\b\w+(?:_path|_url|_params)\b|\b\w+:(?!:)", " ", others)
        if not says_who(others, {made[1].lstrip("@")} if made else set()):
            yield call.start(1)


def says_who(text, skip) -> bool:
    return any(CHECKS.search(word) and word.lstrip("_") not in skip for word in re.findall(r"\w+", text))


SHARP_GUARD = re.compile(r"\bAuthorize\([^)\n]*(?:Roles|Policy|\")|\bclass\s+\w*(?:Admin|Staff|Backoffice)\w*|\[Area\(\s*\"Admin", re.I)
SHARP_LOOKUP = re.compile(r"\.(\w+)((?:\.(?:Include|ThenInclude|AsNoTracking|AsSplitQuery|AsTracking)\((?:[^()\n]|\([^()\n]*\)){0,200}\))*)"
                          r"\.(?:(?:Find|FindAsync)\(\s*(?:new\s+object\[\]\s*\{\s*|\[\s*)?(\w+)\s*[\]}]?\s*(?:,\s*\w+\s*)?\)"
                          r"|(?:First|Single)(?:OrDefault)?(?:Async)?\(\s*(\w+)\s*=>\s*\4\.\w*(?:Id|Number)\s*==\s*(\w+)\s*(?:,\s*\w+\s*)?\)"
                          r"|Where\(\s*(\w+)\s*=>\s*\6\.\w*(?:Id|Number)\s*==\s*(\w+)\s*\)\.(?:First|Single)\w*\()")


def find_unowned_sharp(part, before, given):
    """ASP.NET Core의 함수 하나에서 찾아 그 위치를 돌려준다. before는 함수 위에 붙은 표시와 클래스의 머리."""
    if SHARP_GUARD.search(before) or re.search(r"\bRequireAuthorization\(\s*[^)\s]", part[part.rfind("}") + 1:]):
        return
    head = re.search(r"=>|\{", part)
    body = part[head.end():part.rfind("}")] if head and "}" in part else ""
    shift = head.end() if head else 0
    for call in SHARP_LOOKUP.finditer(body):
        if not MODEL.fullmatch(call[1]) or (call[3] or call[5] or call[7]) not in given:
            continue
        made = re.search(r"(\w+)\s*=\s*(?:await\s+)?[\w.]*$", body[:call.start()])
        others = re.sub(r"\"[^\"\n]*\"|\bRequireAuthorization\(\s*\)|\bApplicationUser\b", " ", body[:call.start()] + " " + body[call.end():])
        if not says_who(others, {made[1]} if made else set()):
            yield shift + call.start(1)


LARAVEL_GUARD = re.compile(r"\bnamespace\s+[\w\\]*(?:Admin|Staff|Backoffice)|\bclass\s+\w*(?:Admin|Staff|Backoffice)|\bextends\s+\w*(?:Admin|Staff|Backoffice)|\bauthorizeResource\b", re.I)
LARAVEL_MIDDLEWARE = re.compile(r"(?:\bmiddleware\s*\(|\bnew\s+Middleware\s*\(|#\[(?:Middleware|Authorize|Can)\b)[^;]{0,200}?(?:admin|role|can:|perm|staff|owner|scope|Authorize)|->can\s*\(", re.I)
LARAVEL_LOOKUP = re.compile(r"(?<![\w$>])\\?([A-Z]\w*)::(?:(?:with|query|withTrashed|withCount)\((?:[^()]|\([^()]*\)){0,200}\)\s*->\s*){0,3}"
                            r"(?:(?:find|findOrFail|destroy)\(\s*([^,()\n]{1,80}(?:\([^()\n]{0,60}\))?)\s*\)|where\(\s*[\"'](?:id|number|uuid)[\"']\s*,\s*([^,()\n]{1,80}(?:\([^()\n]{0,60}\))?)\s*\)\s*->\s*(?:first|firstOrFail|get|delete|update|sole)\()")


def find_unowned_laravel(before, whole, inputs, body, from_url):
    """라라벨 컨트롤러의 함수 하나에서 찾아 그 위치를 돌려준다. 주소의 번호로 모델을 바로 받는 함수는 -1. whole은 글자를 지운 파일 전체."""
    if any(kind.rsplit("\\", 1)[-1] not in ("Request",) and kind.endswith("Request") for kind, _ in inputs):
        return  # FormRequest의 authorize()에서 확인할 수 있다
    if LARAVEL_GUARD.search(whole) or LARAVEL_MIDDLEWARE.search(before):
        return
    given = {name for kind, name in inputs if kind.lstrip("?") in ("", "int", "string")}
    text = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", " ", body)
    for kind, name in inputs:
        model = kind.lstrip("?").rsplit("\\", 1)[-1]
        if model and MODEL.fullmatch(model) and re.search(rf"\b{name[1:]}\b", body) and not asks_laravel(text, {name[1:], model}):
            yield -1
            return
    for call in LARAVEL_LOOKUP.finditer(body):
        value = (call[2] or call[3]).strip()
        if not MODEL.fullmatch(call[1]) or value not in given and not from_url(value):
            continue
        made = re.search(r"\$(\w+)\s*=\s*$", body[:call.start()])
        others = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", " ", body[:call.start()] + " " + body[call.end():])
        if not asks_laravel(others, {made[1]} if made else set()):
            yield call.start(1)


def asks_laravel(text, skip) -> bool:
    return bool(re.search(r"\b(?:Gate|Policy|abort_unless|abort_if)\b", text)) or says_who(re.sub(r"\bnew\s+\w+|\b[A-Z]\w*Resource\b|\b(?:validate|validated)\b", " ", text), skip)


SPRING_GUARD = re.compile(r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|RequiresPermissions|RequiresRoles|SaCheck\w+|DenyAll)\b|\bclass\s+\w*(?:Admin|Staff|Backoffice)|Mapping\s*\([^)]*/(?:admin|staff|manage)", re.I)
SPRING_WHO = re.compile(r"\b(?:Principal|Authentication|HttpSession|UserDetails|Jwt|OidcUser|OAuth2User)\b|@(?:AuthenticationPrincipal|CurrentUser|Login\w*|SessionAttribute|RequestAttribute|CurrentSecurityContext)\b")
SPRING_LOOKUP = re.compile(r"\b(\w+?)(?:Repository|Repo|Dao|Mapper|JpaRepository|s)?\s*\.\s*(?:findById|getById|getReferenceById|getOne|deleteById|selectById|selectByPrimaryKey|deleteByPrimaryKey|removeById)\s*\(\s*(\w+)\s*\)")


def find_unowned_spring(marks, head, inputs, body):
    """스프링 컨트롤러의 함수 하나에서 찾아 그 위치를 돌려준다. marks와 head는 함수와 클래스에 붙은 표시."""
    if SPRING_GUARD.search(marks) or SPRING_GUARD.search(head) or any(SPRING_WHO.search(f"{sign} {kind}") for sign, kind, _ in inputs):
        return
    given = {name for sign, kind, name in inputs if re.search(r"@(?:PathVariable|RequestParam)\b", sign)}
    for call in SPRING_LOOKUP.finditer(body):
        if not MODEL.fullmatch(call[1]) and not MODEL.fullmatch(call[1] + "s") or call[2] not in given:
            continue
        made = re.search(r"(\w+)\s*=\s*$", body[:call.start()])
        others = re.sub(r"\"[^\"\n]*\"|\b(?:[A-Z]\w*|\w*(?:Repository|Repo|Dao|Mapper))\b|\bcheckNotNull\b", " ", body[:call.start()] + " " + body[call.end():])
        if not says_who(others, {made[1], call[1]} if made else {call[1]}):
            yield call.start(1)


FRONT_GUARD = re.compile(r"(?i)with\w*(?:auth|session|admin|user|workspace|team|permission|owner|partner)|@(?:Roles|Permissions?|Policy|Policies|Acl|Admin\w*|CheckPolicies|RequirePermission\w*|Auth)\s*\(|\bAdmin\w*Controller|\b\w*(?:Admin|Role|Owner|Perm|Acl|Api_?Key)\w*Guard\b|@Controller\(\s*['\"][^'\"]*admin")


def find_unowned_front(before, inputs, body, given, split_args):
    """Next.js와 NestJS의 서버 함수 하나에서 찾아 그 위치를 돌려준다. given은 주소에서 받은 번호를 담은 이름."""
    if FRONT_GUARD.search(before) or re.search(r"@(?:Req|Request|User|CurrentUser|Session|AuthUser|GetUser)\w*\(|\b(?:session|user|auth\w*)\b", inputs):
        return
    names = "|".join(re.escape(name) for name in sorted(given)) or r"(?!)"
    from_url = re.compile(rf"\bparams\.\w*id\b|\breq\.(?:query|params)\b|(?<![\w$.])(?:{names})(?![\w$])", re.I)
    for call in JS_LOOKUP.finditer(body):
        inside = split_args(body, call.end())
        if not inside or not call.group(1) or not MODEL.fullmatch(call.group(1)):
            continue
        only = re.match(r"\s*\{\s*where\s*:\s*\{([^{}]{1,200})\}", inside[0])
        if not (only and re.fullmatch(r"\s*id\s*(?::[^,]{1,100})?,?\s*", only[1]) and from_url.search(only[1]) or "findBy" in call.group() and from_url.search(inside[0])):
            continue
        others = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'|\b\w+(?=\s*:)", " ", body[:call.start()] + " " + body[call.end():])
        made = re.search(r"([\w$]+)\s*=\s*(?:await\s+)?[\w$.]*$", body[:call.start()])
        if not says_who(others, ({made[1]} if made else set()) | {call[1]}):
            yield call.start(1)
