"""Firebase 규칙 검사: firestore.rules, storage.rules, Realtime Database의 database.rules.json.

앱과 웹 페이지가 데이터베이스를 바로 부르므로, 이 파일이 곧 서버의 권한 확인이다. 공개해도 되는 자료인지는 파일만으로 알 수 없으므로,
읽기만 연 곳은 이름이 개인 자료처럼 보일 때만 알린다.
"""

import re
from bisect import bisect_right

from lab.code_base import Problems
from lab.code_laravel import pairs
from lab.code_other import blank

NOTE = re.compile(r"\"(?<!\\\")(?:\\.|[^\"\\\n])*\"|'(?<!\\')(?:\\.|[^'\\\n])*'|//[^\n]*|/\*(?:(?!\*/).)*(?:\*/|\Z)", re.S)
MATCH = re.compile(r"\bmatch\s+(/(?:[^\s{]|\{[^{}\n]{0,200}\}){0,500})\s*\{")
ALLOW = re.compile(r"\ballow\s+([a-z, ]{3,80}?)\s*(?:;|:\s*if\b([^;]{1,5000});)")
FUNCTION = re.compile(r"\bfunction\s+(\w+)\s*\([^()]{0,300}\)\s*\{")
LAST = re.compile(r"\breturn\b([^;]{1,3000})")
PRIVATE = re.compile(r"(?i)users?|members?|accounts?|customers?|profiles?|orders?|payments?|invoices?|messages?|chats?|dms?|tokens?|secrets?|admins?|private\w*|carts?|address(?:es)?|contacts?|inquir\w+|reports?|logs?|settings?|config|fcm\w*|notifications?")
LOGGED_IN = re.compile(r"\(*(?:request\.)?auth(?:\.uid)?!==?null\)*(?:&&\(*(?:request\.)?auth\.uid!==?null\)*)?")
EVERYONE = re.compile(r"\(*(?:true|1==1)\)*")
UNTIL = re.compile(r"\(*(?:request\.time<timestamp\.date\([\d,]+\)|now<\d+)\)*")
WRITES = {"write", "create", "update", "delete"}
ROLE_FROM = re.compile(r"\bget\s*\(\s*/databases/[^/]{1,40}/documents/(\w+)/\$\(\s*request\.auth\.uid\s*\)\s*\)\s*\.data(?:\.get\(\s*['\"])?\.?(\w*(?:role|admin|level|perm|staff)\w*)", re.I)
GOOD = {
    "rulesopen": "allow read, write: if request.auth != null && request.auth.uid == userId;  // match /users/{userId}",
    "ruleslogin": "allow update, delete: if request.auth.uid == resource.data.ownerId\n  && request.resource.data.ownerId == resource.data.ownerId;  // 주인을 바꾸지 못하게 한다",
    "rulestime": "allow read, write: if request.auth.uid == userId;",
    "rulesrole": "allow update: if request.auth.uid == userId\n  && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name', 'photo']);\n// 권한은 서버에서 setCustomUserClaims로 넣고 request.auth.token.admin으로 본다",
    "rulesfile": "allow write: if request.auth.uid == userId\n  && request.resource.size < 5 * 1024 * 1024\n  && request.resource.contentType.matches('image/(png|jpeg|webp)');",
    "json": '"users": { "$uid": { ".read": "auth.uid === $uid", ".write": "auth.uid === $uid" } }',
}


def looks_like_rules(text) -> bool:
    return bool(re.search(r"^[ \t]*service[ \t]+(?:cloud\.firestore|firebase\.storage)\b", text, re.M)) or is_json(text)


def is_json(text) -> bool:
    if not re.match(r"\s*(?:\{|//|/\*)", text) or '"rules"' not in text:
        return False
    text = NOTE.sub(lambda m: m[0] if m[0][0] in "\"'" else "", text)
    return bool(re.match(r"\s*\{\s*\"rules\"\s*:\s*\{", text)) and bool(re.search(r"\"\.(?:read|write|validate|indexOn)\"", text))


class Rules:
    def __init__(self, text, out):
        self.out = out
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.whole = NOTE.sub(lambda m: m[0] if m[0][0] in "\"'" else blank(m[0]), text)
        if is_json(text):
            self.check_json()
            return
        ends = pairs(re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", lambda m: " " * len(m[0]), self.whole))
        self.helpers = {}
        for m in FUNCTION.finditer(self.whole):
            body = self.whole[m.end():ends.get(m.end() - 1, m.end())]
            if found := LAST.search(body):
                self.helpers[m[1]] = "let " in body, found[1]
        places = [(m.end(), ends.get(m.end() - 1, len(text)), m[1], m.start()) for m in MATCH.finditer(self.whole)]
        self.storage = "firebase.storage" in self.whole
        roles, writable = {m[1] for m in ROLE_FROM.finditer(self.whole)}, []
        stack, i = [], 0
        for m in ALLOW.finditer(self.whole):
            while i < len(places) and places[i][0] <= m.start():
                stack.append(places[i])
                i += 1
            stack = [p for p in stack if p[1] > m.start()]
            path = "/".join(p[2].strip("/") for p in stack)
            does = {w.strip() for w in m[1].split(",")}
            rule = "true" if m[2] is None else m[2]
            self.judge(path, does, self.spread(rule), m.start())
            name = re.search(r"(?:documents/)?(\w+)/\{(\w+)\}$", path)
            if name and name[1] in roles and does & {"write", "create", "update"} and re.search(rf"\b{name[2]}\b", rule + self.spread(rule)):
                writable.append((m.start(), self.spread(rule)))
        for at, rule in writable:
            if not re.search(r"request\.resource\.data|\bhasOnly|\baffectedKeys", rule):
                self.add("rulesrole", at, "높음")

    def add(self, key, position, severity, good="", unsure=False):
        self.out.add(key, bisect_right(self.starts, position), severity, unsure, good or GOOD[key])

    def spread(self, rule):
        """만들어 둔 함수를 부르면 그 안의 식으로 바꾼다."""
        for _ in range(4):
            before = rule
            for name in dict.fromkeys(re.findall(r"\b(\w+)\s*\(", rule)):
                if name in self.helpers and len(rule) < 5000:
                    mixed, inside = self.helpers[name]
                    rule = re.sub(rf"\b{name}\s*\([^()]{{0,300}}(?:\([^()]{{0,300}}\)[^()]{{0,300}}){{0,5}}\)", lambda _m: f"({inside}{' && more' if mixed else ''})", rule)
            if rule == before:
                break
        return rule

    def judge(self, path, does, rule, at):
        rule = re.sub(r"\s+", "", rule)
        all_below = "=**" in path.rsplit("documents/", 1)[-1].split("/")[0] if "documents" in path else "=**" in re.sub(r"^b/\{\w+\}/o/?", "", path).split("/")[0]
        names = [n for n in re.split(r"/", path) if re.fullmatch(r"[\w-]+", n)]
        private = all_below or any(PRIVATE.fullmatch(n) for n in names if n not in ("databases", "documents", "b", "o"))
        writes, changes = bool(does & WRITES), bool(does & (WRITES - {"create"}))
        if EVERYONE.fullmatch(rule):
            if writes:
                self.add("rulesopen", at, "높음" if changes else "낮음")  # 문의처럼 넣기만 여는 곳도 있다
            elif private:
                self.add("rulesopen", at, "높음" if all_below else "중간")
        elif UNTIL.fullmatch(rule):
            self.add("rulestime", at, "높음" if writes else "중간")
        elif LOGGED_IN.fullmatch(rule):
            if changes or private and does & {"read", "get", "list"}:
                self.add("ruleslogin", at, "중간")
        elif self.storage and does & {"write", "create"} and rule not in ("false", "(false)") and not re.search(r"\.size\b|contentType|resource==null", rule):
            self.add("rulesfile", at, "낮음")

    def check_json(self):
        """이름의 길을 따라가며 `.read`와 `.write`를 본다. 위에서 허락하면 아래에서 막을 수 없다."""
        path, waiting = [], ""
        for m in re.finditer(r"\"((?:\\.|[^\"\\\n])*)\"\s*:\s*(\"(?:\\.|[^\"\\\n])*\"|true|false|(?=\{))|[{}]", self.whole):
            if m[0] == "{":
                path.append(waiting)
                waiting = ""
            elif m[0] == "}":
                path = path[:-1]
            elif not m[2]:
                waiting = m[1]
            elif m[1] in (".read", ".write"):
                rule = re.sub(r"\s+", "", m[2].strip('"'))
                names = [n for n in path if n and n != "rules"]
                write, private = m[1] == ".write", not names or any(PRIVATE.fullmatch(n) for n in names)
                if EVERYONE.fullmatch(rule):
                    if write or private:
                        self.add("rulesopen", m.start(), "높음" if write or not names else "중간", GOOD["json"])
                elif UNTIL.fullmatch(rule):
                    self.add("rulestime", m.start(), "높음" if write else "중간", GOOD["json"])
                elif LOGGED_IN.fullmatch(rule) and (write or private):
                    self.add("ruleslogin", m.start(), "중간", GOOD["json"])


def check(text) -> Problems:
    out = Problems(text, "rules")
    Rules(text, out)
    return out
