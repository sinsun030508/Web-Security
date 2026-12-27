"""GraphQL 검사: 스키마 파일(.graphql)과, 자바스크립트로 띄우는 서버(Apollo Server, GraphQL Yoga)의 설정."""

import re

from lab.code_api import BEFORE_LOGIN, SECRET_FIELD
from lab.code_base import Problems
from lab.code_other import blank

NOTE = re.compile(r'"""(?:(?!""").)*(?:"""|\Z)|"(?:\\.|[^"\\\n])*"?|\#[^\n]*', re.S)
BLOCK = re.compile(r"^[ \t]*(?:extend[ \t]+)?(type|interface)[ \t]+(\w+)([^{}\n]{0,500})\{([^{}]{0,200000})\}", re.M)
FIELD = re.compile(r"^[ \t]*(\w+)[ \t]*(\((?:[^()]|\([^()]{0,300}\)){0,3000}\))?[ \t]*:[ \t]*([\[\]\w!]+)([^\n]{0,500})", re.M)
GUARD = re.compile(r"@(?:\w*(?:auth|permission|role|login|private|scope|policy|guard|admin|internal|inaccessible)\w*)", re.I)
SERVER = re.compile(r"\bnew\s+ApolloServer\s*(?:<[^()]{0,100}>\s*)?\(|\bcreateYoga\s*(?:<[^()]{0,100}>\s*)?\(")
LIMITED = re.compile(r"depth-?limit|maxDepth|validationRules|complexity|cost-?(?:limit|analysis)|armor|persisted|allowList", re.I)
GOOD = {
    "apifield": "type User {\n  id: ID!\n  name: String!\n  # password는 스키마에서 뺀다. 받을 때는 input에만 둔다\n}",
    "apiscope": "type Mutation {\n  deletePost(id: ID!): Boolean @auth(requires: ADMIN)\n}",
    "gqlintro": "new ApolloServer({ schema, introspection: process.env.NODE_ENV !== 'production' })",
    "gqldepth": "import depthLimit from 'graphql-depth-limit';\nnew ApolloServer({ schema, validationRules: [depthLimit(8)] })",
    "csrf": "new ApolloServer({ schema })  // csrfPrevention은 기본으로 켜져 있다",
    "errors": "new ApolloServer({ schema, includeStacktraceInErrorResponses: false })",
}


def looks_like_graphql(text) -> bool:
    text = NOTE.sub(lambda m: blank(m[0]), text[:50_000])
    return bool(re.search(r"^[ \t]*(?:extend[ \t]+)?(?:type|input|interface)[ \t]+\w+[^{}=;()\n]{0,300}\{[ \t]*(?:\#[^\n]*)?\n(?:[ \t]*(?:\#[^\n]*|\"[^\n]*)?\n){0,20}[ \t]*\w+[ \t]*(?:\([^{}=;]{0,1000}\))?[ \t]*:[ \t]*[\[\w!\]]+[ \t]*(?:[@#=][^\n;]*)?\n", text, re.M)) and not re.search(
        r";[ \t]*$|\b(?:import|export|const|func|package|class)\b[ \t]+[\w{*]", text, re.M)


def check(text) -> Problems:
    out = Problems(text, "graphql")
    plain = NOTE.sub(lambda m: blank(m[0]), text)

    def line(position):
        return plain.count("\n", 0, position) + 1
    changes = []
    for block in BLOCK.finditer(plain):
        for m in FIELD.finditer(block[4]):
            place = block.start(4) + m.start(1)
            if SECRET_FIELD.fullmatch(m[1]) and not re.match(r"\[?Boolean", m[3]) and block[2] not in ("Mutation", "Query", "Subscription") and not GUARD.search(m[4]):
                out.add("apifield", line(place), "중간", False, GOOD["apifield"])
            if block[2] == "Mutation" and not GUARD.search(block[3]):
                changes.append((place, bool(GUARD.search(m[4])), m[1]))
    missing = [place for place, guarded, name in changes if not guarded and not BEFORE_LOGIN.search(name)]
    if any(guarded for _p, guarded, _n in changes) and len(missing) * 2 <= len(changes):
        for place in missing:
            out.add("apiscope", line(place), "낮음", False, GOOD["apiscope"])
    return out


def add_js(text, out):
    """Apollo Server와 GraphQL Yoga를 띄우는 코드."""
    first = SERVER.search(text)
    if not first:
        return
    plain = re.sub(r"(?<![:\"'`])//[^\n]*|/\*(?:(?!\*/).)*\*/", lambda m: blank(m[0]), text, flags=re.S)
    first = SERVER.search(plain)
    if not first:
        return

    def line(position):
        return plain.count("\n", 0, position) + 1
    for key, severity, pattern in (("gqlintro", "낮음", r"\b(?:introspection|playground|graphiql)\s*:\s*true\b"), ("csrf", "중간", r"\bcsrfPrevention\s*:\s*false\b"), ("errors", "중간", r"\bincludeStacktraceInErrorResponses\s*:\s*true\b|\bmaskedErrors\s*:\s*false\b")):
        for m in re.finditer(pattern, plain):
            out.add(key, line(m.start()), severity, False, GOOD[key])
    if not LIMITED.search(plain):
        out.add("gqldepth", line(first.start()), "낮음", False, GOOD["gqldepth"])
