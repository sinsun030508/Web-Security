"""값을 바꾸는 일을 GET 주소로 만든 곳을 찾는다.

브라우저는 GET을 '보기만 하는 요청'으로 믿는다. 그래서 그림 주소로도, 링크 미리 읽기로도, 0-RTT로도 보낸다.
SameSite=Lax 쿠키도 링크를 눌러 온 GET에는 따라간다. 지우기와 돈, 그리고 표를 바꾸는 SQL만 본다.
"""

import re
from bisect import bisect_right

from lab.code_laravel import pairs
from lab.code_other import blank, drop_comments

# 메일의 링크로 여는 것이 자연스럽거나, 기록과 정리만 하는 주소
FINE_PATH = re.compile(r"verif|confirm|activat|unsubscribe|callback|log-?out|sign-?out|oauth|cron|health|click|track|pixel|redirect|seed|setup|install|migrat|reset|test|debug|init|sync|webhook|invit|accept|join|token|auth|login", re.I)
FINE_TABLE = re.compile(r"log|visit|view|hit|count|sess|token|history|audit|stat|cache|click|analytic|event|read|seen|online|temp|tmp|recent|search|download|attempt|limit|job|queue|metric", re.I)
FINE_COLUMN = re.compile(r"\bSET\s+[`\"\[]?\w*(?:view|hit|count|visit|click|read|seen|last|access|online|token|updated|expire|download)", re.I)
SQL = re.compile(r"\b(?:DELETE\s+FROM|INSERT\s+(?:IGNORE\s+)?INTO|UPDATE(?=\s+\S{1,62}\s+SET\b))\s+[`\"\[]?([A-Za-z_]\w{0,60})[`\"\]]?(?=\s*(?:\(|SET\b|WHERE\b|VALUES\b|[\"'`;]))", re.I)
CALLS = re.compile(r"\bdb\.session\.delete\(|\.(?:deleteById|deleteOne|deleteMany|findByIdAndDelete|findByIdAndRemove|findOneAndDelete|deleteByPrimaryKey)\(|\b(?:charge|refund|transfer|withdraw)(?:_?(?i:money|funds?|points?|payment|order|balance|card)s?)?\(|\$\w+->(?:forceDelete|delete)\(\)|\b[A-Z]\w+\.(?:destroy|remove)\("
                   r"|(?i:\b\w{0,40}(?:service|mapper|repository|repo|dao|model))\.(?:delete|remove|destroy|cancel|refund)\w{0,60}\(")
CHANGING = re.compile(r"delete|remove|destroy|erase|purge|cancel|refund|charge|transfer|withdraw|(?<![a-z])(?:del|pay)(?![a-z])", re.I)
CHECKED = re.compile(r"REQUEST_METHOD|request\.method|req\.method|r\.Method|\$_POST|request\.form|validate_on_submit|is_valid\(|get_json|csrf|nonce|check_?token|hash_equals", re.I)
HEADS = {
    "python": re.compile(r"^@\w[\w.]{0,40}\.(?:get\([ \t]*[rf]?[\"']([^\"'\n]{0,200})[\"'][^\n]{0,300}|route\([ \t]*[rf]?[\"']([^\"'\n]{0,200})[\"'](?![^\n]{0,300}methods[ \t]*=(?![^\n]{0,300}[\"']GET))[^\n]{0,300})$", re.M),
    "js": re.compile(r"\b(?:app|\w*[rR]outer|fastify|server)\.get\(\s*[\"'`]([^\"'`\n]{0,200})[\"'`]\s*,"),
    "php": re.compile(r"\bRoute::get\(\s*[\"']([^\"'\n]{0,200})[\"']\s*,|\bif\s*\(\s*(?:isset|!\s*empty)\s*\(\s*\$_GET\s*\[\s*[\"'](\w{1,40})[\"']\s*\]\s*\)[^{\n]{0,200}(?=\{)", re.I),
    "java": re.compile(r"@(?:GetMapping|RequestMapping(?!\s*\([^)]{0,300}\bmethod\s*=(?!\s*\{?\s*(?:RequestMethod\.)?GET)))\s*(?:\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"\n]{0,200})\"[^)\n]{0,200}\))?"),
    "cs": re.compile(r"\[HttpGet(?:\(\s*\"([^\"\n]{0,200})\"[^)\n]{0,100}\))?\]|\.MapGet\(\s*\"([^\"\n]{0,200})\"\s*,"),
    "go": re.compile(r"\b\w+\.(?:GET|Get)\(\s*\"([^\"\n]{0,200})\"\s*,\s*func\b|\bHandleFunc\(\s*\"GET ([^\"\n]{0,200})\"\s*,\s*func\b"),
}
HEADS["kotlin"] = HEADS["java"]
GOOD = {
    "python": '@app.post("/items/<int:number>/delete")  # GET은 보기만 한다. CSRF 토큰도 함께 확인한다',
    "js": "app.post('/items/:id/delete', requireLogin, checkCsrf, async (req, res) => {  // GET은 보기만 한다",
    "php": "Route::delete('/items/{item}', [ItemController::class, 'destroy']);  // 그냥 PHP라면 $_SERVER['REQUEST_METHOD'] === 'POST'와 토큰을 확인한다",
    "java": '@PostMapping("/items/{id}/delete")  // 스프링 시큐리티는 GET이 아닌 요청의 CSRF 토큰을 확인한다',
    "kotlin": '@PostMapping("/items/{id}/delete")  // 스프링 시큐리티는 GET이 아닌 요청의 CSRF 토큰을 확인한다',
    "cs": '[HttpPost("items/{id}/delete")]\n[ValidateAntiForgeryToken]',
    "go": 'mux.HandleFunc("POST /items/{id}/delete", removeItem)  // CSRF 토큰도 함께 확인한다',
}


def body_of(lang, text, bare, ends, m):
    """주소를 맡은 함수의 글이 끝나는 위치."""
    if lang == "python":
        start = text.find("\n", m.end()) + 1 or len(text)
        stop = re.compile(r"^(?:@|def |async def |class |[A-Za-z_\"'(\[])", re.M)
        first = re.compile(r"^(?:async )?def ", re.M).search(text, m.end())
        if not first or first.start() - m.end() > 2000:
            return start
        after = stop.search(text, text.find(":", first.end()) + 1 or len(text))
        return after.start() if after else len(text)
    if lang in ("js", "go") or lang == "cs" and m[0].startswith(".") or m[0].startswith("Route"):
        opened = bare.find("(", m.start())
        return ends.get(opened, m.end())
    opened = bare.find("{", m.end())
    if opened < 0 or opened - m.end() > 1500:
        return m.end()
    return ends.get(opened, m.end())


def change_in(area, title=""):
    """함수의 글에서 값을 바꾸는 곳. title은 주소와 함수의 이름이다. 방법이나 토큰을 확인하면 없는 것으로 본다."""
    if CHECKED.search(area):
        return None
    # 장바구니를 보면서 낡은 것을 치우는 일도 있어, 이름까지 지우는 일일 때만 함수 부르기를 센다
    named = CHANGING.search(title)
    for found in sorted([*SQL.finditer(area), *(CALLS.finditer(area) if named else ())], key=lambda f: f.start()):
        row = area[area.rfind("\n", 0, found.start()) + 1:].lstrip()
        small = found.re is SQL and (FINE_TABLE.search(found[1]) or FINE_COLUMN.search(area[found.start():found.start() + 300]))
        if not small and not row.startswith(("#", "//", "*", "--")):
            return found
    return None


def add_changes(text, lang, out):
    head = HEADS.get(lang)
    if not head or not head.search(text):
        return
    if lang != "python":
        text = drop_comments(text, "java" if lang == "kotlin" else lang)
    bare = text if lang == "python" else re.sub(r"\"(?<!\\\")(?:\\.|[^\"\\\n])*\"|'(?<!\\')(?:\\.|[^'\\\n])*'", lambda m: blank(m[0]), text)
    ends = {} if lang == "python" else pairs(bare)
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    for m in list(head.finditer(text))[:500]:
        path = next((part for part in m.groups() if part), "")
        if FINE_PATH.search(path) or lang in ("java", "kotlin") and re.match(r"[^{;]{0,1000}\bclass\s", bare[m.end():m.end() + 1100]):  # 클래스에 붙인 주소의 앞부분
            continue
        area = text[m.end():min(body_of(lang, text, bare, ends, m), m.end() + 20_000)]
        if found := change_in(area, path + area[:300]):
            out.add("getchange", bisect_right(starts, m.end() + found.start()), "중간", True, GOOD[lang])
