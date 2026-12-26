"""셸 스크립트(sh, bash) 검사. 실행하지 않고 글자로만 읽는다.

따옴표 안에 적힌 글, 주석, 히어독(`<<EOF`)은 명령이 아니므로 비밀 값과 sudo 설정 말고는 보지 않는다.
"""

import re
from bisect import bisect_right

from lab.code_base import PASSWORD_WORD, Problems, is_secret
from lab.code_deploy import NO_CHECK, PIPE_TO_SHELL
from lab.code_laravel import pairs
from lab.code_other import NAME_OF, blank

TOKEN = re.compile(r"\\.|'|\"|\$\(\(|\$\(|\$\{|\(|\)|#|<<-?[ \t]*([\"'\\]?)([A-Za-z_]\w*)\1|\n", re.S)
IN_DOUBLE = re.compile(r"\\.|\"|\$\(", re.S)
BRACED = re.compile(r"\$\{[^{}\n]{0,300}\}")


def read(text):
    """(주석과 히어독을 지운 글, 따옴표 안까지 지운 글). 길이와 줄은 그대로다. 큰따옴표 안의 `$( )`는 명령으로 본다."""
    whole, bare, at, stack, waiting = list(text), list(text), 0, [], []

    def hide(rows, a, b):
        rows[a:b] = blank(text[a:b])

    while at < len(text) and len(stack) < 200:
        double = bool(stack) and stack[-1] == '"'
        m = (IN_DOUBLE if double else TOKEN).search(text, at)
        end = m.start() if m else len(text)
        if double:
            hide(bare, at, end)
        if not m:
            break
        word, at = m[0], m.end()
        if word[0] == "\\":
            if double:
                hide(bare, m.start(), m.end())
        elif word == '"':
            if double:
                stack.pop()
            else:
                stack.append('"')
        elif word == "'":
            end = text.find("'", at)
            end = len(text) if end < 0 else end
            hide(bare, at, end)
            at = end + 1
        elif word == "${":
            inside = BRACED.match(text, m.start())
            at = inside.end() if inside else at
        elif word[0] in "$(":
            stack += [")"] * word.count("(")
        elif word == ")":
            if stack:
                stack.pop()
        elif word == "#":
            if m.start() == 0 or text[m.start() - 1] in " \t\n;(&|":
                end = text.find("\n", at)
                at = len(text) if end < 0 else end
                hide(whole, m.start(), at)
                hide(bare, m.start(), at)
        elif word.startswith("<<"):
            if text[max(0, m.start() - 1)] != "<":
                waiting.append(m[2])
        elif waiting:
            for name in waiting:
                close = re.compile(rf"^[ \t]*{re.escape(name)}[ \t]*$", re.M).search(text, at)
                end = close.start() if close else len(text)
                hide(whole, at, end)
                hide(bare, at, end)
                at = close.end() if close else end
            waiting = []
    return "".join(whole).replace("\\\n", "  "), "".join(bare).replace("\\\n", "  ")


NAMED = re.compile(r"(?<!\\)\$\{?(\w+|[@*])")
FUNCTION = re.compile(r"(?:^|(?<=[;\s]))(?:function[ \t]+[\w:.-]+[ \t]*(?:\([ \t]*\))?|[\w:.-]+[ \t]*\([ \t]*\))\s*\{", re.M)
ASSIGN = re.compile(r"(?:^|(?<=[\s;&|(]))(?:(?:local|export|readonly|declare|typeset)[ \t]+(?:-\w+[ \t]+){0,3})?(\w+)=", re.M)
VALUE = re.compile(r"\"(?:\\.|[^\"\\]){0,2000}\"|'[^']{0,2000}'|\$\([^()\n]{0,500}(?:\([^()\n]{0,200}\)[^()\n]{0,300}){0,3}\)|[^\s;&|]{0,500}", re.S)
READ = re.compile(r"(?:^|(?<=[\s;&|]))read[ \t]+((?:-\w+[ \t]+(?:\"[^\"\n]{0,300}\"[ \t]*|'[^'\n]{0,300}'[ \t]*|\d+[ \t]+)?){0,5})([\w \t]{1,200})", re.M)
OUTSIDE = re.compile(r"\$\{?(?:QUERY_STRING|REQUEST_URI|PATH_INFO|HTTP_(?!PROXY|PORT|HOST_|CODE|STATUS)\w+|GITHUB_HEAD_REF|CI_COMMIT_(?:MESSAGE|TITLE|REF_NAME|BRANCH)|CI_MERGE_REQUEST_(?:TITLE|DESCRIPTION|SOURCE_BRANCH_NAME))\b|\$\([ \t]*(?:curl|wget)\b")
EVAL = re.compile(r"(?:^|(?<=[;&|({`!]))[ \t]*(?:then[ \t]+|do[ \t]+|else[ \t]+|sudo[ \t]+)?eval[ \t]+([^\n]{1,1000})", re.M)
RUN_TEXT = re.compile(r"\b(?:ba|z|da)?sh[ \t]+-l?c[ \t]+(\"(?:\\.|[^\"\\\n]){0,1000}\")")
QUERY = re.compile(r"\b(?:mysql|mariadb|psql|sqlite3|sqlcmd)\b[^\n;|&]{0,300}?(\"(?:\\.|[^\"\\]){0,2000}\")", re.S)
QUOTED_VAR = re.compile(r"'%?\$\{?(\w+)\}?%?'")
FROM_NET = re.compile(r"\b(?:ba|z|da)?sh[ \t]+(?:-\w+[ \t]+)?<\([ \t]*(?:curl|wget)\b|\b(?:ba|z|da)?sh[ \t]+-l?c[ \t]+\"?(?:\$\(|`)[ \t]*(?:curl|wget)\b|(?:\bsource|\beval|(?<=[ \t\n])\.)[ \t]+\"?(?:<\(|\$\(|`)[ \t]*(?:curl|wget)\b")
OPEN_MODE = re.compile(r"\bchmod[ \t]+(?:-\w+[ \t]+){0,3}(?:0?[0-7]?[0-7][0-7][2367]|[ugo]*[oa][ugo]*\+[rx]*w[rwx]*)(?=[ \t])[^\n;&|]*|\bumask[ \t]+0{1,4}(?!\w)")
NOT_OPEN = re.compile(r"/dev/(?:null|std|tty|pts)|\b0?1777\b")
SSH_HOST = re.compile(r"\bStrictHostKeyChecking[= ](?:no|off)\b|\bUserKnownHostsFile[= ]/dev/null")
SUDO_ALL = re.compile(r"NOPASSWD[ \t]*:[ \t]*ALL\b")
TMP = re.compile(r"(?:(?<![<&\d])>>?|(?<=\s)-(?:o|O)|(?<=\s)--output(?:=|(?=\s))|\btee(?:[ \t]+-a)?)[ \t]*\"?(/tmp/[\w./-]{1,100})\"?(?=[\s;&|)]|$)")
ON_LINE = [re.compile(pattern) for pattern in (
    r"\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n;|]{0,300}?[ \t](?:-p|--password=)(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}'|[^\s\"'-][^\s;|&]{0,200})",
    r"\bsshpass[ \t]+-p[ \t]*(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}'|[^\s;|&]{1,200})",
    r"\bcurl\b[^\n;|]{0,300}?[ \t](?:-u|--user)[ \t=]*\"?'?[\w${}.@-]{1,100}:([^\s\"';|&]{1,200})",
    r"\bdocker[ \t]+login\b[^\n;|]{0,200}?[ \t](?:-p|--password)[ \t=]+(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}'|[^\s;|&]{1,200})",
    r"\bredis-cli\b[^\n;|]{0,200}?[ \t]-a[ \t]+(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}'|[^\s;|&]{1,200})",
)]
MADE_UP = re.compile(r"(?i)pass(?:word)?|x+|\*+|<.*>|test\w*|foobar|example")
HASHED = re.compile(r"\b(?:echo|printf)\b[^\n|]{0,200}\$\{?(\w+)[^\n|]{0,100}\|[ \t]*(?:md5sum|sha1sum|sha256sum|sha512sum|openssl[ \t]+(?:md5|sha1|sha256))\b")
# 디스크, 서버 이미지, DB의 사본을 모든 AWS 계정에 공개하는 명령. 줄 끝의 역슬래시로 이어 적기도 한다
PUBLIC_COPY = re.compile(r"\baws[ \t]+(?:--\w[\w-]{0,30}[ \t]+\S{1,60}[ \t]+){0,4}(?:ec2[ \t]+modify-(?:snapshot|image)-attribute|rds[ \t]+modify-db-(?:cluster-)?snapshot-attribute)\b"
                         r"(?=(?:[^\n;|&\\]|\\\n|\\.){0,600}?(?:--(?:group-names|user-groups|values-to-add)[ \t=]+[\[\"'\\ ]{0,5}all\b|(?i:Add)[^\n;|&]{0,40}Group[\"']?[=:][ \t]*[\"']?all\b))(?!(?:[^\n;|&\\]|\\\n|\\.){0,600}?--operation-type[ \t=]+remove)")
RANDOM = re.compile(r"(?i)\b\w*(?:token|secret|password|passwd|session|otp)\w*=[^\n;]{0,100}(?:\$\{?RANDOM\b|\$\([ \t]*date\b)")
GOOD = {
    "cmdi": 'case "$action" in\n  start|stop) systemctl "$action" shop ;;  # 정해 둔 것만 받는다\n  *) echo "모르는 명령" >&2; exit 1 ;;\nesac',
    "sqli": "psql shop -v name=\"$name\" <<'SQL'\nSELECT * FROM users WHERE name = :'name';\nSQL",
    "pipeshell": 'curl -fsSLo install.sh https://example.com/install.sh\necho "<확인한 SHA-256>  install.sh" | sha256sum -c -\nsh install.sh',
    "tls": "curl -fsSLO https://example.com/file.tar.gz\ncurl --cacert company-ca.pem https://intra.example/  # 사설 인증서", "openmode": "chown shop:www-data /srv/shop/uploads\nchmod 770 /srv/shop/uploads",
    "sshhost": "# 서버의 지문을 확인해 known_hosts에 적어 둔 뒤\nssh -o StrictHostKeyChecking=yes deploy@server.example", "sudoall": "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop",
    "pubcopy": 'aws ec2 modify-snapshot-attribute --snapshot-id "$copy" --attribute createVolumePermission \\\n  --operation-type add --user-ids 111122223333  # 받을 계정의 번호만 적는다',
    "tmpname": 'work=$(mktemp -d)\ncurl -fsSLo "$work/data.json" https://example.com/data.json',
    "argpass": "mysql --defaults-extra-file=/etc/shop/my.cnf shop  # 권한이 600인 파일에 적는다\ncurl --netrc-file /etc/shop/netrc https://api.example/", "secret": 'DB_PASSWORD=$(cat /run/secrets/db_password)',
    "storage": 'htpasswd -nB user  # bcrypt. 비밀번호는 물을 때 넣는다', "token": "token=$(openssl rand -hex 32)",
}


class Shell:
    def __init__(self, text, out):
        self.out, self.raw = out, text
        self.whole, self.bare = read(text)
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        ends = pairs(self.bare)
        self.functions = [(m.start(), ends[m.end() - 1]) for m in FUNCTION.finditer(self.bare) if m.end() - 1 in ends]
        self.begins = [a for a, _ in self.functions]
        self.values = {}
        for m in ASSIGN.finditer(self.bare):
            self.values.setdefault(m[1], []).append(VALUE.match(self.whole, m.end())[0])
        self.asked = {name for m in READ.finditer(self.whole) if not re.search(r"<|\bwhile\b", self.row(m.start())) for name in m[2].split()}
        self.passed = {name for name, rows in self.values.items() if any(re.fullmatch(r"\"?\$(?:[1-9]|\{[1-9](?::-[^}\n]{0,80})?\})\"?", v.strip()) for v in rows)}
        self.checked = set(re.findall(r"\bcase[ \t]+\"?\$\{?(\w+)", self.whole)) | set(re.findall(r"\$\{?(\w+)\}?\"?[ \t]*=~", self.whole))
        self.hot = set()
        for _ in range(3):
            self.hot |= {name for name, rows in self.values.items() if name not in self.checked and any(self.level(v) == 2 for v in rows)}
        self.commands()
        self.secrets()

    def row(self, position):
        end = self.whole.find("\n", position)
        return self.whole[self.whole.rfind("\n", 0, position) + 1:end if end >= 0 else len(self.whole)][:3000]

    def line(self, position):
        return bisect_right(self.starts, position)

    def add(self, key, position, severity, unsure=False):
        self.out.add(key, self.line(position), severity, unsure, GOOD.get(key, ""))

    def in_function(self, position):
        i = bisect_right(self.begins, position)
        return any(a <= position < b for a, b in self.functions[max(0, i - 3):i])

    def level(self, text, position=None):
        """2: 바깥에서 온 값이 섞임, 1: 이 스크립트를 부른 쪽이 준 값, 0: 그 밖."""
        if OUTSIDE.search(text):
            return 2
        names = set(NAMED.findall(text)) - self.checked
        if names & self.hot:
            return 2
        return int(bool(names & (self.asked | self.passed if position is not None and not self.in_function(position) else self.asked)) or position is not None and not self.in_function(position) and bool(names & {"1", "2", "3", "4", "5", "@", "*"}))

    def is_command(self, position):
        """따옴표 안에 적힌 글이 아닌지."""
        at = position
        while at < len(self.whole) and self.whole[at] in " \t":
            at += 1
        return at < len(self.bare) and self.bare[at] == self.whole[at] and not self.bare[at].isspace()

    def hits(self, pattern):
        return (m for m in pattern.finditer(self.whole) if self.is_command(m.start()))

    def found(self, key, position, level):
        if level == 2:
            self.add(key, position, "높음")
        elif level == 1:
            self.add(key, position, "중간", True)

    def commands(self):
        nets = {self.line(m.start()) for pattern in (PIPE_TO_SHELL, FROM_NET) for m in self.hits(pattern)}
        for number in nets:
            self.out.add("pipeshell", number, "중간", False, GOOD["pipeshell"])
        for pattern in (EVAL, RUN_TEXT):
            for m in self.hits(pattern):
                if self.line(m.start(1)) not in nets:
                    self.found("cmdi", m.start(1), self.level(m[1], m.start()))
        for m in self.hits(QUERY):
            if names := " ".join("$" + n for n in QUOTED_VAR.findall(m[1])):
                self.found("sqli", m.start(1), self.level(names, m.start()))
        for pattern, key, severity in ((NO_CHECK, "tls", "중간"), (OPEN_MODE, "openmode", "중간"), (SSH_HOST, "sshhost", "낮음"), (TMP, "tmpname", "낮음"), (PUBLIC_COPY, "pubcopy", "높음"), (RANDOM, "token", "중간")):
            for m in self.hits(pattern):
                if key == "openmode" and NOT_OPEN.search(m[0]) or key == "tls" and re.search(r"//(?:localhost|127\.|\[::1)", self.row(m.start())):
                    continue
                self.add(key, m.start(), severity)
        for m in SUDO_ALL.finditer(self.raw):
            if not re.search(r"^[ \t]*#", self.raw[self.starts[self.line(m.start()) - 1]:m.start()]):
                self.add("sudoall", m.start(), "중간")
        for pattern in ON_LINE:
            for m in self.hits(pattern):
                value = m[1].strip("\"'")
                if "$" in value or "`" in value:
                    self.add("argpass", m.start(), "낮음")
                elif len(value) >= 4 and not MADE_UP.fullmatch(value):
                    self.out.secrets.add(value)
                    self.add("secret", m.start(), "높음")
        for m in self.hits(HASHED):
            if PASSWORD_WORD.search(m[1].replace("_", " ")):
                self.add("storage", m.start(), "중간")

    def secrets(self):
        for m in ASSIGN.finditer(self.bare):
            value = VALUE.match(self.whole, m.end())[0].strip("\"'")
            if is_secret(m[1], value) and not NAME_OF.match(m[1]) and not re.search(r"[$`]|^/|^\.{0,2}/|^--?\w", value) and not re.fullmatch(r"(?i)[a-z]+(?:[_ -][a-z]+)*", value):
                self.out.secrets.add(value)
                self.add("secret", m.start(1), "높음")


def looks_like_shell(text) -> bool:
    if re.match(r"\s*#!\s*/\S{0,60}\b(?:env[ \t]+(?:-S[ \t]+)?)?(?:ba|z|da|k|a)?sh\b", text):
        return True
    return not re.match(r"\s*(?:#!|<)", text) and bool(re.search(r"^[ \t]*if[ \t]+\[\[?[ \t].{1,300}?\]\]?[ \t]*;?[ \t]*(?:then)?[ \t]*$|^[ \t]*\w+[ \t]*\([ \t]*\)[ \t]*\{[ \t]*$", text, re.M) and re.search(r"^[ \t]*(?:fi|done|esac)\b|^[ \t]*(?:echo|local|export)[ \t]", text, re.M))


def check(text) -> Problems:
    out = Problems(text, "shell")
    Shell(text, out)
    return out
