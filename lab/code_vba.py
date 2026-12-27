"""VBA(엑셀, 액세스의 매크로)와 VBScript, 옛 ASP 페이지 검사. 실행하지 않고 글자로만 읽는다.

받은 문서의 매크로가 나쁜 일을 하는지는 macro_tool.py가 보고, 여기서는 직접 만든 코드의 빈틈을 찾는다.
"""

import re

from lab.code_base import PLACEHOLDER, Problems, is_secret
from lab.vba_read import STRING, is_macro_text, split_lines

HEAD = re.compile(r"(?i)^[ \t]*(?:(?:public|private|friend|static)[ \t]+)*(?:sub|function|property[ \t]+(?:get|let|set))[ \t]+\w+\$?[ \t]*\(([^\n]{0,2000})")
NUMBER = r"(?:long|longlong|longptr|integer|byte|double|single|currency|boolean|date|object|collection|range|worksheet|workbook|recordset|connection|\w+\.\w+)"
PARAM = re.compile(rf"(?i)\b(?:(?:optional|byval|byref)[ \t]+){{0,3}}([a-z]\w*)\$?(?![ \t]*\([ \t]*\)[ \t]*as)(?:[ \t]+as[ \t]+(?:({NUMBER})\b|\w+))?[ \t]*(?=[,)=]|$)")
PUT = re.compile(r"(?i)^[ \t]*(?:(?:if\b[^\n]{0,300}?\bthen[ \t]+)|(?:let|const|(?:public|private)[ \t]+const)[ \t]+)?([a-z]\w*)\$?(?:[ \t]+as[ \t]+string)?[ \t]*=[ \t]*(.+)$")
OUTSIDE = re.compile(r"(?i)(?<![\w.])request(?:\.(?:querystring|form|cookies|servervariables|item|params))?[ \t]*\(")
TYPED = re.compile(r"(?i)(?<![\w.])(?:inputbox[ \t]*\(|(?:active(?:cell|sheet)|cells|range|sheets|worksheets)\b(?=[^&\n]{0,200})|application\.inputbox\b|me[.!]\[?\w+|(?:txt|cbo|cmb|lst|textbox|combobox|listbox)\w*(?:\.(?:value|text))?\b|forms![^&\n]{1,60})")
# 숫자나 날짜로 바꾸거나 따옴표를 두 번 적은 값은 문장을 바꾸지 못한다
CLEAN = re.compile(r"(?i)(?<![\w.])(?:clng|cint|cdbl|csng|ccur|cdate|cbool|cbyte|val|abs|int|fix|round|format|len|asc|year|month|day|date|dateserial|datevalue|timer|now|count|ubound|lbound|sqlsafe|escapesql|sqlescape|quotesql|sqlquote|sqlstr(?:ing)?|fixquotes?|server\.(?:html|url)encode)\w?\$?[ \t]*\((?:[^()\n]|\((?:[^()\n]|\([^()\n]*\)){0,300}\)){0,600}\)|(?<![\w.])replace\$?[ \t]*\((?:[^()\n]|\([^()\n]{0,300}\)){1,600}?,[ \t]*(?:\"'\"|chr\$?\(39\))[ \t]*,[ \t]*(?:\"''\"|chr\$?\(39\)[ \t]*&[ \t]*chr\$?\(39\))[ \t]*\)")
# 요청을 보낸 사람이 바꾸지 못하는 값
SERVER_OWN = re.compile(r"(?i)(?<![\w.])request(?:\.servervariables)?[ \t]*\([ \t]*\"(?:server_(?:name|port|software|protocol)|remote_addr|remote_port|local_addr|script_name|url|path_info|path_translated|appl_\w+|instance_\w+|request_method|https|logon_user|auth_user)\"[ \t]*\)")
SQL = re.compile(r"(?i)\"[^\"\n]{0,2000}\b(?:select\b[^\"\n]{0,2000}\bfrom|insert[ \t]+into|update\b[^\"\n]{1,300}\bset|delete[ \t]+(?:\*[ \t]+)?from|where\b|exec(?:ute)?[ \t]+\w)")
RUNS = re.compile(r"(?i)\.(?:execute|openrecordset|runsql|commandtext|open|source|recordsource|rowsource|sql|openquery|refresh|createquerydef)\b|\bdocmd\b")
VALUE_PLACE = re.compile(r"(?i)(?:(?:[=<>(,]|\blike\b|\bvalues\b[^\"]{0,300}|\bbetween\b|\band\b)[ \t]*N?['#]?%?\*?|'%?\*?|#)$")
SHELL = re.compile(r"(?i)(?<![\w.])shell\$?[ \t]*(?:\([ \t]*)?(?=[\"\w])(.{1,3000})|\.(?:run|exec)\b[ \t]*(?:\([ \t]*)?(?=[\"\w])(.{1,3000})")
INTERPRETER = re.compile(r"(?i)\b(?:cmd(?:\.exe)?[ \t]+/[ck]|powershell|%comspec%|command\.com)|environ\$?\([ \t]*\"comspec\"")
EVAL = re.compile(r"(?i)(?<![\w.])(?:eval|execute|executeglobal)[ \t]*\(?[ \t]*(?=[\"\w])(.{1,2000})")
WRITE = re.compile(r"(?i)(?<![\w.])response\.write[ \t]*\(?(.{1,3000})")
NO_TLS = re.compile(r"(?i)\.setoption[ \t]*\(?[ \t]*(?:2|sxh_option_ignore_server_ssl_cert_error_flags)[ \t]*,[ \t]*(13056|&h3300)\b|\.option\([ \t]*(?:4|winhttprequestoption_sslerrorignoreflags)[ \t]*\)[ \t]*=[ \t]*(?!0\b)\S")
PLAIN = re.compile(r"(?i)\"http://(?!localhost|127\.|10\.|192\.168\.)[^\s\"]{3,300}\.(?:exe|msi|zip|dll|xlam|xlsm|bat|cmd|ps1|vbs)\b[^\"\n]{0,50}\"")
CONNECT = re.compile(r"(?i)(?:^|[;\"])[ \t]*(?:password|pwd)[ \t]*=[ \t]*([^;\"&\n]{3,100})(?=[;\"]|$)")
RANDOM = re.compile(r"(?i)^[ \t]*\w*(?:password|passwd|pwd|token|secret|session_?id)\w*[ \t]*=[^\n]{0,500}\brnd\b")
ASP = re.compile(r"<%(?:=|@)?(.*?)(?:%>|\Z)", re.S)
GOOD = {
    "sqli": "Dim q As New ADODB.Command\nSet q.ActiveConnection = db\nq.CommandText = \"SELECT * FROM members WHERE name = ?\"\nq.Parameters.Append q.CreateParameter(, adVarWChar, adParamInput, 100, name)\nSet rows = q.Execute  ' 값은 따로 보내므로 문장이 바뀌지 않는다",
    "cmdi": "Select Case kind  ' 받은 글을 명령에 잇지 않고, 정해 둔 것 가운데서 고른다\n  Case \"오늘\": Shell \"C:\\shop\\report.exe /today\"\n  Case \"지난달\": Shell \"C:\\shop\\report.exe /month\"\nEnd Select",
    "code": "Select Case Request.QueryString(\"act\")  ' 받은 글을 코드로 실행하지 않는다\n  Case \"list\": ShowList\n  Case Else: Response.Status = \"404 Not Found\"\nEnd Select",
    "xss": "Response.Write Server.HTMLEncode(Request.QueryString(\"name\"))",
    "tls": "Dim web As New WinHttp.WinHttpRequest\nweb.Open \"GET\", \"https://api.example/rates\"\nweb.Send  ' 인증서 확인을 끄지 않는다. 사설 인증서는 윈도우에 등록한다",
    "secret": "db.Open \"Provider=MSOLEDBSQL;Server=db1;Database=shop;Trusted_Connection=yes;\"  ' 윈도우에 로그인한 계정으로 들어간다",
    "plainget": "URLDownloadToFile 0, \"https://files.example/tool.zip\", target, 0, 0  ' https로 받고 SHA-256을 확인한다",
    "token": "' Rnd 대신 윈도우의 암호용 무작위 값을 쓴다\nBCryptGenRandom 0, bytes(0), 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG",
}


def script_only(text: str) -> str:
    """옛 ASP 페이지에서 `<% %>` 안만 남긴다. 줄 번호는 그대로다."""
    out, at = [], 0
    for m in ASP.finditer(text):
        out.append("\n" * text.count("\n", at, m.start()))
        out.append("" if text.startswith("<%@", m.start()) else (": Response.Write " if text.startswith("<%=", m.start()) else ": ") + m[1])
        at = m.end()
        if text.startswith("<%@", m.start()):
            out.append("\n" * m[1].count("\n"))
    return "".join(out)


def is_asp(text: str) -> bool:
    return bool(re.search(r"(?i)<%@[^%]{0,200}\blanguage[ \t]*=[ \t]*\"?vbscript|<%[^%]{0,3000}\b(?:server\.createobject[ \t]*\(|response\.write\b|end if\b)", text[:100_000])) and not re.search(r"(?i)<%@[^%]{0,200}language[ \t]*=[ \t]*\"?(?:c#|vb\"|java)", text[:100_000])


def looks_like_vba(text: str) -> bool:
    return is_macro_text(text) or is_asp(text)


def slots(line):
    """[(글, 바로 뒤에 `&`로 이은 값)]. 괄호와 따옴표 안의 `&`에서는 끊지 않는다."""
    out = []
    for m in list(re.finditer(STRING, line))[:300]:
        joined = re.match(r"[ \t]*&[ \t]*", line[m.end():m.end() + 100])
        if not joined:
            continue
        start = at = m.end() + joined.end()
        deep, quoted = 0, False
        for at in range(start, min(len(line), start + 400)):
            sign = line[at]
            quoted ^= sign == '"'
            if not quoted:
                deep += (sign == "(") - (sign == ")")
                if deep < 0 or not deep and sign in "&,":
                    break
        else:
            at += 1
        out.append((m[0][1:-1].replace('""', "'").rstrip(" "), line[start:at]))
    return out


class Vba:
    def __init__(self, text, out):
        self.out, self.asp = out, is_asp(text)
        self.given, self.hot, self.warm, self.queries, self.always = set(), set(), set(), set(), set()
        runs = bool(RUNS.search(text))
        for number, line in split_lines(script_only(text) if self.asp else text):
            for part in self.parts(line):
                self.look(number, part, runs)

    @staticmethod
    def parts(line):
        """`:`로 나눈 문장들. 따옴표 안은 나누지 않는다."""
        if ":" not in line:
            return [line]
        cuts = [m.start() for m in re.finditer(rf"{STRING}|:(?!=)", line) if m[0] == ":"]
        return [line[a:b] for a, b in zip([0] + [c + 1 for c in cuts], cuts + [len(line)])][:200]

    def level(self, text):
        """2: 웹 요청에서 온 값, 1: 칸이나 창에 적은 값, 부른 쪽이 준 값."""
        bare = re.sub(STRING, '""', CLEAN.sub(" ", SERVER_OWN.sub(" ", text)))
        if OUTSIDE.search(bare):
            return 2
        names = {n.lower() for n in re.findall(r"(?<![\w.!])[A-Za-z]\w*(?![\w(])", bare)}
        return 2 if names & self.hot else int(bool(names & (self.given | self.warm) or TYPED.search(bare)))

    def found(self, key, number, level):
        if level:
            self.out.add(key, number, "높음" if level == 2 else "중간", level == 1, GOOD[key])

    def look(self, number, line, runs):
        if head := HEAD.match(line):
            self.given = {name.lower() for name, kind in PARAM.findall(head[1]) if not kind} - {"as", "string", "optional", "byval", "byref", "variant"}
            self.hot, self.warm, self.queries = set(), set(), set()
            return
        if re.match(r"(?i)[ \t]*(?:(?:public|private)[ \t]+)?declare\b", line):
            return
        put = PUT.match(line)
        self.query(number, line, put, runs)
        if (m := SHELL.search(line)) and '"' in line:
            value = m[1] or m[2]
            level = self.level(value)
            if level == 2 or level and INTERPRETER.search(value):
                self.found("cmdi", number, level)
        if (m := EVAL.search(line)) and (level := self.level(m[1])) == 2:
            self.found("code", number, level)
        if (m := WRITE.search(line)) and self.level(m[1]) == 2:
            self.found("xss", number, 2)
        for pattern, key, severity in ((NO_TLS, "tls", "중간"), (PLAIN, "plainget", "중간"), (RANDOM, "token", "중간")):
            if pattern.search(line) and (key != "plainget" or re.search(r"(?i)download|\.open\b|url", line)):
                self.out.add(key, number, severity, False, GOOD[key])
        self.secret(number, line)
        if put:
            name, value = put[1].lower(), put[2]
            level = self.level(value)
            keep = re.search(rf"(?i)(?<![\w.]){re.escape(name)}(?!\w)", value)
            if level or not keep:
                self.hot.discard(name)
                self.warm.discard(name)
                self.given.discard(name)
            if level:
                (self.hot if level == 2 else self.warm).add(name)

    def query(self, number, line, put, runs):
        name = put[1].lower() if put else ""
        known = {n.lower() for n in re.findall(r"(?<![\w.!])[A-Za-z]\w*", re.sub(STRING, '""', line))} & self.queries
        asks = SQL.search(line)
        if put and (asks or known):
            self.queries.add(name)
        elif name in self.queries:
            self.queries.discard(name)
        if not runs or not (asks or known):
            return
        spot = max((self.level(value) for text, value in slots(line) if VALUE_PLACE.search(text)), default=0)
        self.found("sqli", number, spot)

    def secret(self, number, line):
        values = [m[1].strip() for word in re.findall(STRING, line) for m in CONNECT.finditer(word[1:-1])] if re.search(r"(?i)(?:data source|server|provider|driver|dsn|uid|user id|odbc)[ \t]*[=;]", line) else []
        if m := re.match(rf"(?i)[ \t]*(?:(?:public|private|global)[ \t]+)?(?:const[ \t]+)?(?:\w+\.){{0,3}}(\w+)\$?(?:[ \t]+as[ \t]+string)?[ \t]*=[ \t]*({STRING})[ \t]*$", line):
            if is_secret(m[1], m[2][1:-1]):
                values.append(m[2][1:-1])
        for value in values:
            if len(value) >= 4 and not PLACEHOLDER.match(value) and not re.fullmatch(r"(?i)pass(?:word)?|changeme|test\w*|foo\w*|\*+|[<{\[%].*|your\w*|my\w*", value):
                self.out.secrets.add(value)
                self.out.add("secret", number, "높음", False, GOOD["secret"])


def check(text) -> Problems:
    out = Problems(text, "vba")
    Vba(text, out)
    return out
