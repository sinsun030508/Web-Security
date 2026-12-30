"""한 줄 정리: 서버 코드 검사가 아는 문제마다 까닭, 막는 법, 언어별 고친 코드를 찾아본다."""

from flask import render_template, request

from lab import code_passkey, code_ai, code_api, code_app, code_c, code_graphql, code_getchange, code_kotlin, code_ps, code_rules, code_rust, code_shell, code_sql, code_swift, code_vba
from lab.code_base import HELP
from lab.code_check import LANGS
from lab.code_tests import NODE_SETUP, NODE_TESTS, SETUP, TESTS
from lab.deep import TOPICS

GROUPS = [
    ("값이 명령이 되는 곳", ["sqli", "nosql", "ldap", "xpath", "cmdi", "code", "ssti", "xss", "tagstrip", "deserialize", "xxe", "mailhead", "typedcmd", "sshcmd", "electronwin", "electronipc", "electroncall", "electronopen", "format", "prompt", "aioutput", "aihtml", "aitool"]),
    ("파일과 주소", ["traversal", "prefixcheck", "upload", "zipslip", "unpackall", "redirect", "ssrf", "pdfhtml", "hostlink", "longlink", "openupload", "hosts", "anyhost", "link"]),
    ("로그인과 권한", ["owner", "noguard", "failopen", "wholerow", "hidesheet", "icsline", "docfill", "fetchrun", "sessfix", "fallback", "nolimit", "mass", "csrf", "getchange", "cookie", "cookietext", "cors", "weakorigin", "sharedcache", "usermime", "urltoken", "openframe", "extcheck", "pathgate", "manyvals", "nancheck", "rawnumber", "halfmatch", "expmillis", "nodatecheck", "utcstamp", "jsonloose", "mailback", "wordtruth", "jsonglue", "csvglue", "csvsplit", "csvslash", "maildomain", "wsorigin", "jwt", "passkey", "webhook", "sigcompare", "weakkey", "token", "clocktoken", "storage", "tellwho", "pwlimit", "slowhash", "weakcipher", "fixediv", "samefirst", "otpwindow", "tokenaud", "walletnonce", "clipsecret", "pushssrf", "roomjoin", "pwmail", "srcmap", "swcache", "metriclabel", "linkact", "codeback", "qrservice", "bcryptjoin", "postmessage", "listener", "webstorage"]),
    ("설정, 비밀 값, 그 밖의 코드", ["secret", "seclog", "logline", "recordall", "envdump", "publickey", "tls", "rawhttp", "loosehttp", "wsplain", "debug", "errors", "actuator", "h2", "race", "clientprice", "redos", "anchor", "proto", "overflow"]),
    ("데이터베이스와 API", ["norls", "rlsopen", "rlsmeta", "rlsview", "definer", "dbgrant", "dbshell", "rulesopen", "ruleslogin", "rulestime", "rulesrole", "rulesfile", "apinologin", "apiscope", "apihttp", "apiquery", "apiparam", "apifield", "apiflow", "gqlintro", "gqldepth"]),
    ("모바일 앱", ["appdebug", "cleartext", "usercert", "exported", "backup", "deeplink", "apppath", "webview", "relay", "applog", "prefs", "worldread", "keychain", "webfile", "webbridge"]),
    ("스크립트와 서버 관리", ["pipeshell", "plainget", "unsignedpkg", "keyall", "openmode", "pubcopy", "sshhost", "sudoall", "tmpname", "argpass", "execpolicy", "defense", "looser", "remoting"]),
]
MORE = [("kotlin", code_kotlin.GOOD), ("swift", code_swift.GOOD), ("rust", code_rust.GOOD), ("c", code_c.GOOD), ("shell", code_shell.GOOD), ("ps", code_ps.GOOD), ("vba", code_vba.GOOD), ("sql", code_sql.GOOD), ("rules", code_rules.GOOD),
        ("api", code_api.GOOD), ("graphql", code_graphql.GOOD), ("app", code_app.GOOD)]
AI = {"prompt": "prompt", "aioutput": "code", "aihtml": "html"}


def examples(key) -> list[tuple[str, str]]:
    """[(언어, 고친 코드)]. 검사기마다 가진 고친 예를 한데 모은다."""
    good = dict(HELP[key][4])
    if key in code_kotlin.APP_GOOD:
        good["kotlin"], good["java"] = code_kotlin.APP_GOOD[key]
    if key == "getchange":
        good |= code_getchange.GOOD
    if key == "passkey":
        good |= code_passkey.GOOD
    good |= code_ai.GOOD.get(AI.get(key), {})
    for lang, codes in MORE:
        if isinstance(codes.get(key), str):
            good.setdefault(lang, codes[key])
    return [(lang, good[lang]) for lang in LANGS if lang in good]


def find(word="", lang="") -> list[tuple[str, list]]:
    """[(묶음, [(이름표, 제목, 까닭, 막는 법, 심화 편, 고친 예)])]"""
    word, groups = word.strip().lower(), []
    for title, keys in GROUPS:
        cards = []
        for key in keys:
            name, why, fix, deep, _good = HELP[key]
            good = [(k, code) for k, code in examples(key) if not lang or k == lang]
            if word in f"{key} {name} {why} {fix}".lower() and (good or not lang):
                cards.append((key, name, why, fix, deep, good))
        if cards:
            groups.append((title, cards))
    return groups


def register(app):
    @app.get("/code/cards")
    def code_cards():
        word, lang = request.args.get("q", "")[:60], request.args.get("lang", "")
        lang = lang if lang in LANGS else ""
        used = {k for key in HELP for k, _code in examples(key)}
        return render_template("code_cards.html", groups=find(word, lang), word=word, lang=lang, langs={k: v for k, v in LANGS.items() if k in used}, topics=TOPICS, tests=TESTS, setup=SETUP, node_tests=NODE_TESTS, node_setup=NODE_SETUP, total=len(HELP))
