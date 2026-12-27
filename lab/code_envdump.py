"""환경 변수를 통째로 찍거나, 응답과 브라우저용 묶음에 담는 코드(envdump)를 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go"}
PY = r"(?:dict\(|str\(|repr\(|sorted\(|(?:json\.)?dumps\(\s{0,3}(?:dict\()?|\w{1,20}=(?:dict\()?|\{\s{0,3}[\"']\w{1,30}[\"']:\s{0,3}(?:dict\()?|\{\s{0,3}\*\*|\*\*)?\s{0,3}os\.environ(?:\.copy\(\)|\.items\(\))?\s{0,3}(?=[)},])"
JS = r"(?:JSON\.stringify\(\s{0,3}|\{\s{0,3}(?:\.\.\.|\w{1,30}:\s{0,3}))?process\.env\s{0,3}(?=[)},])"
ANY = r"\((?:[^\n]{0,200}?[,(]\s{0,3})?"
FIRST = r"\(\s{0,3}(?:[\"'`][^\"'`\n]{0,100}[\"'`]\s{0,3},\s{0,3})?"
# (바깥으로 나가는 곳인지, 모양)
RULES = {
    "python": [(True, rf"\b(?:jsonify|JsonResponse|JSONResponse|HttpResponse|Response|PlainTextResponse|make_response){ANY}{PY}"), (True, r"\breturn\s{1,3}(?:\{[^{}\n]{0,100}:\s{0,3})?dict\(os\.environ\)\s{0,3}\}?\s{0,3}$"), (False, rf"(?<![\w.])(?:print|pprint|pprint\.pprint|\w{{0,20}}log(?:ger|ging)?\.\w{{1,12}}){FIRST}{PY}")],
    "js": [(True, rf"\b(?:res|response|reply|ctx|c)\.(?:status\(\w{{1,10}}\)\.)?(?:json|send|end|write|jsonp){FIRST}{JS}"), (True, rf"\b(?:NextResponse|Response)\.json{FIRST}{JS}"), (True, r"[\"']?process\.env[\"']?\s{0,3}:\s{0,3}(?:JSON\.stringify\(\s{0,3})?(?:\{\s{0,3}\.\.\.)?process\.env\s{0,3}(?=[)},\n]|$)"),
           (False, rf"\b(?:console\.(?:log|info|error|debug|dir|table|warn)|\w{{0,20}}log(?:ger)?\.(?:info|debug|error|warn)){FIRST}{JS}")],
    "php": [(True, r"\b(?:print_r|var_dump|var_export|dd|dump)\(\s{0,3}(?:\$_ENV\b(?!\s{0,3}\[)|getenv\(\s{0,3}\))"), (True, r"\bjson_encode\(\s{0,3}(?:\[\s{0,3}[\"']\w{1,30}[\"']\s{0,3}=>\s{0,3})?(?:\$_ENV|getenv\(\s{0,3}\))\s{0,3}(?=[\]),])"), (False, r"\b(?:error_log|Log::\w{1,10})\([^\n]{0,80}(?:\$_ENV\b(?!\s{0,3}\[)|getenv\(\s{0,3}\))")],
    "java": [(True, r"\bResponseEntity\.ok\((?:Map\.of\([^\n]{0,60})?\s{0,3}System\.getenv\(\s{0,3}\)\s{0,3}(?=[),])"), (True, r"^\s{0,40}return\s{1,3}System\.getenv\(\s{0,3}\)\s{0,3};"), (False, r"\b(?:System\.out\.print(?:ln|f)?|\w{0,20}(?:log|LOG|logger|LOGGER)\.\w{1,10})\([^\n;]{0,100}System\.getenv\(\s{0,3}\)\s{0,3}(?=[)+])")],
    "cs": [(True, r"\b(?:Ok|Json|Content|Results\.\w{1,10})\([^\n;]{0,80}Environment\.GetEnvironmentVariables\("), (False, r"\b(?:Console\.Write(?:Line)?|\w{0,20}[lL]og(?:ger)?\.\w{1,20})\([^\n;]{0,80}Environment\.GetEnvironmentVariables\(")],
    "ruby": [(True, r"\brender\s{0,3}\(?\s{0,3}(?:json|plain):\s{0,3}(?:\{\s{0,3}\w{1,30}:\s{0,3})?ENV(?:\.(?:to_h|to_a|inspect|to_json))?\s{0,3}(?=[)},\n]|$)"), (False, r"(?:^|[\s;])(?:puts|pp?|print|\w{0,20}logger\.\w{1,10})\s{0,3}\(?\s{0,3}(?:[\"'][^\"'\n]{0,60}#\{)?ENV(?:\.(?:to_h|to_a|inspect|to_json))?\s{0,3}(?=[)}\n]|$)")],
    "go": [(True, r"\bjson\.NewEncoder\(\w{1,10}\)\.Encode\([^\n]{0,60}(?<!len\()os\.Environ\(\)"), (True, r"\b\w{1,10}\.(?:JSON|IndentedJSON|String)\([^\n]{0,80}(?<!len\()os\.Environ\(\)"), (True, r"\bfmt\.Fprint(?:ln|f)?\(\s{0,3}w\w{0,10}\s{0,3},[^\n]{0,80}(?<!len\()os\.Environ\(\)"), (False, r"\b(?:fmt\.Print(?:ln|f)?|\w{0,10}log(?:ger)?\.\w{1,10})\([^\n]{0,80}(?<!len\()os\.Environ\(\)")],
}
RULES["kotlin"] = [(True, RULES["java"][0][1].replace("Map\\.of", "mapOf")), (False, r"\b(?:println|\w{0,20}(?:log|logger)\.\w{1,10})\s{0,3}[({][^\n]{0,60}System\.getenv\(\s{0,3}\)\s{0,3}(?=[)}])")]
RULES = {lang: [(outside, re.compile(rule, re.M)) for outside, rule in rules] for lang, rules in RULES.items()}
TESTS = re.compile(r"\bdescribe\(|\bdef test_|\bfunc Test|@Test\b|\[Fact\]")
# vite의 loadEnv(mode, 폴더, '')는 앞머리와 관계없이 모든 변수를 읽는다
LOADED = re.compile(r"\b(?:const|let|var)\s{1,3}(\w{1,30})\s{0,3}=\s{0,3}loadEnv\([^\n]{1,200},\s{0,3}(?:\"\"|'')\s{0,3}\)")


def add_envdump(text, out):
    if not re.search(r"[eE]nviron|process\.env|\$_ENV|getenv|\bENV\b|loadEnv", text) or TESTS.search(text):
        return
    seen = set()
    rules = list(RULES[out.lang])
    if out.lang == "js" and (m := LOADED.search(text)):
        rules.append((True, re.compile(rf"[\"']?process\.env[\"']?\s{{0,3}}:\s{{0,3}}(?:JSON\.stringify\(\s{{0,3}})?{m[1]}\s{{0,3}}(?=[)}},\n]|$)")))
    for no, row in enumerate(out.rows, 1):
        if len(row) > 2000 or NOTE.match(row):
            continue
        for outside, rule in rules:
            if no not in seen and rule.search(row):
                seen.add(no)
                out.add("envdump", no, "높음" if outside else "중간")
