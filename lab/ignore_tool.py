"""`.gitignore`, `.dockerignore`, `.npmignore`, `package.json`과 파일 목록을 함께 받아, 비밀 파일이 어디로 나가는지 셈한다.

아무것도 올리거나 만들지 않는다. 규칙을 읽는 법은 `lab/ignore_rules.py`에 있다.
"""

import json
import re
from dataclasses import dataclass

from flask import render_template, request

from lab.ignore_rules import BadRule, Npm, docker_out, docker_rule, git_out, git_rule, lines_of, npm_rule
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HEAD = re.compile(r"^==>[ \t]{0,5}(?:\./)?([^\n]{1,200}?)[ \t]{0,5}<==[ \t\r]{0,5}$", re.M)
NAMES = (".gitignore", ".dockerignore", ".npmignore", "package.json")
FILES = "files"
SECRET = re.compile(r"(?:^|/)(?:\.env(?:\.(?!example$|sample$|template$|dist$|defaults$)[\w.-]{1,40})?|[\w.-]{1,60}\.(?:pem|p12|pfx|jks|keystore|kdbx|ppk|tfstate|tfvars|ovpn)|id_(?:rsa|dsa|ecdsa|ed25519)|[\w.-]{0,40}\.key|\.(?:npmrc|pypirc|netrc|htpasswd|pgpass|git-credentials)|"
                    r"(?:service[-_]?account|credentials|secrets?)[\w.-]{0,30}\.(?:json|ya?ml|toml|txt)|\.aws/credentials|\.kube/config|\.docker/config\.json|[\w.-]{0,60}(?:dump|backup)[\w.-]{0,40}\.(?:sql|gz|zip|tar|bak)|[\w.-]{1,60}\.(?:sqlite3?|bak)|\.git/config)$", re.I)
PUBLIC = re.compile(r"\.pub$|(?:^|/)(?:ca|public|cacert|fullchain|chain|cert)[\w.-]{0,20}\.pem$|(?:^|/)node_modules/", re.I)
GUESSES = (".env", ".env.production", "config/.env", "server/config/.env", "certs/server.key", "backup.sql")
MAX_FILES, SHOWN = 20_000, 200
WHERE = {"git": "git 저장소", "docker": "도커 이미지", "npm": "npm 꾸러미"}

GOOD_DOCKER = """# .dockerignore  도커는 맨 위 폴더부터 견줍니다. 깊은 곳까지 빼려면 **/를 붙입니다.
.git
**/.env
**/.env.*
**/*.pem
**/*.key"""
GOOD_NPM = """// package.json  빼는 목록 대신 담을 것만 적습니다.
{
  "files": ["dist", "README.md"]
}

# 올리기 전에 무엇이 담기는지 봅니다.
npm pack --dry-run"""
GOOD_GIT = """# 이미 저장소에 들어간 파일은 .gitignore에 적어도 계속 따라갑니다. 저장소에서만 뺍니다.
git rm --cached .env
echo '.env' >> .gitignore
git commit -m '비밀 파일을 저장소에서 뺌'
# 예전 커밋에는 남아 있습니다. 그 안의 비밀번호와 열쇠는 새로 만드세요."""


@dataclass
class Looked:
    findings: list
    notes: list
    table: list  # (파일, 비밀로 보이는지, {곳: (빠지는지, 줄)})
    places: list
    guessed: bool


def read_parts(text):
    """`head`가 여러 파일을 보여 줄 때 붙이는 `==> 이름 <==`로 나눈다."""
    pieces = HEAD.split(text.replace("\r\n", "\n"))
    if len(pieces) < 3:
        raise ValueError("`==> .gitignore <==`처럼 파일 이름이 적힌 줄이 없습니다. 아래의 명령이 보여 준 글을 그대로 넣으세요.")
    found = {}
    for name, body in zip(pieces[1::2], pieces[2::2]):
        if name in NAMES or name == FILES:
            found.setdefault(name, body.removeprefix("\n"))
    if not any(name in found for name in NAMES):
        raise ValueError("`.gitignore`, `.dockerignore`, `.npmignore`, `package.json` 가운데 맨 위 폴더의 것이 하나도 없습니다.")
    return found


def is_ignore(text):
    names = {m[1] for m in HEAD.finditer(text[:300_000])}
    return bool(names & set(NAMES[:3])) or FILES in names and "package.json" in names


def list_files(text):
    names = []
    for line in text.split("\n"):
        line = line.strip().replace("\\", "/")
        line = line[2:] if line.startswith("./") else line
        if line and not line.endswith("/") and len(line) < 400 and line.count("/") < 40 and not line.startswith("/") and not re.search(r"[\"{}<>|=]|: ", line):
            names.append(line)
    return list(dict.fromkeys(names))[:MAX_FILES]


def rule_row(text, no):
    rows = lines_of(text)
    return f"{no}행  {clean(rows[no - 1].strip(), 100)}" if 0 < no <= len(rows) else "맞는 줄 없음"


class Reader:
    def __init__(self, parts, paths):
        self.parts, self.broken = parts, ""
        self.places = [p for p, name in (("git", ".gitignore"), ("docker", ".dockerignore")) if name in parts]
        package = {}
        if "package.json" in parts:
            try:
                package = json.loads(parts["package.json"])
            except (ValueError, RecursionError):
                raise ValueError("`package.json`을 읽지 못했습니다. 파일을 처음부터 끝까지 넣으세요.") from None
            package = package if isinstance(package, dict) else {}
        self.private = package.get("private") is True
        self.npm = None
        if (package or ".npmignore" in parts) and not self.private:
            self.npm = Npm({k: parts[k] for k in (".npmignore", ".gitignore") if k in parts}, package, paths)
            self.places.append("npm")
        if "docker" in self.places:
            for no, line in enumerate(lines_of(parts[".dockerignore"]), 1):
                try:
                    docker_rule(line)
                except BadRule:
                    self.broken = f"{no}행  {clean(line.strip(), 100)}"
                    self.places.remove("docker")
                    break

    def ask(self, path):
        made = {}
        for place in self.places:
            made[place] = git_out(self.parts[".gitignore"], path) if place == "git" else docker_out(self.parts[".dockerignore"], path) if place == "docker" else self.npm.out(path)
        return made

    def reason(self, place, no):
        if place == "npm" and self.npm.source not in self.parts:
            return self.npm.source or "npm이 늘 지키는 규칙"
        name = {"git": ".gitignore", "docker": ".dockerignore"}.get(place) or self.npm.source
        return f"{name} {rule_row(self.parts[name], no)}"


def rows_of(files, limit=8):
    return [clean(f, 160) for f in files[:limit]] + ([f"그 밖에 {len(files) - limit}개"] if len(files) > limit else [])


def look_ignore(text):
    parts = read_parts(text)
    paths = list_files(parts.get(FILES, ""))
    reader = Reader(parts, paths)
    guessed = not paths
    secret = [p for p in paths if SECRET.search(p) and not PUBLIC.search(p)][:300]
    most = min(300, max(20, 40_000 // (1 + sum(len(lines_of(parts[n])) for n in NAMES[:3] if n in parts))))
    cut, secret = len(secret) > most, secret[:most]
    asked = {p: reader.ask(p) for p in (list(GUESSES) if guessed else secret)}
    findings, notes = [], []
    add = lambda *a: findings.append(Finding(*a))  # noqa: E731

    goes = {place: [p for p, made in asked.items() if place in made and not made[place][0]] for place in WHERE}
    held = lambda p, but: next((w for w in reader.places if w != but and asked[p][w][0] and asked[p][w][1]), "")  # noqa: E731
    if reader.broken:
        add("높음", "도커가 읽지 못하는 줄이 있음", [f".dockerignore {reader.broken}"], "`[`를 닫지 않았거나 `!`만 적은 줄입니다. 이런 줄이 있으면 `docker build`가 멈추거나, 그 줄을 견주는 때에 멈춥니다. 나머지 줄이 막는 것도 셈할 수 없습니다.", "`[`와 `]`의 짝을 맞춥니다. 글자 그대로의 `[`는 `\\[`로 적습니다.", GOOD_DOCKER)
    for place, title, why, fix, good in (
        ("npm", "비밀 파일이 npm 꾸러미에 담김", "`npm publish`를 하면 누구나 내려받습니다. 올린 판을 지워도 이미 받아 간 사람과 거울 서버에는 남습니다.", "`files`에 담을 것만 적고 `npm pack --dry-run`으로 확인합니다. 이미 올렸다면 파일을 빼기 전에 그 안의 열쇠부터 새로 만듭니다.", GOOD_NPM),
        ("docker", "비밀 파일이 도커 이미지에 담김", "`COPY . .`을 하면 이미지에 들어갑니다. 이미지를 받은 사람은 `docker save`로 꺼냅니다. 도커는 `.env`라고 적으면 맨 위 폴더의 것만 뺍니다.", "`**/.env`처럼 `**/`를 붙입니다. 비밀 값은 켤 때 넘깁니다.", GOOD_DOCKER),
        ("git", "비밀 파일이 git에 올라감", "`git add .`을 하면 저장소에 들어갑니다. 한 번 올린 파일은 지워도 예전 커밋에 남습니다.", "`.gitignore`에 적습니다. 이미 올라가 있으면 저장소에서도 빼고, 열쇠를 새로 만듭니다.", GOOD_GIT),
    ):
        gone = goes[place]
        if guessed:
            gone = [p for p in gone if held(p, place)]
        if not gone:
            continue
        proof = [f"{clean(p, 120)}  {reader.reason(place, asked[p][place][1])}" for p in gone[:6]] + ([f"그 밖에 {len(gone) - 6}개"] if len(gone) > 6 else [])
        other = held(gone[0], place)
        if other:
            proof.append(f"{WHERE[other]}에서는 빠짐: {reader.reason(other, asked[gone[0]][other][1])}")
        add("중간" if guessed or place == "docker" else "높음", ("이런 " + title.replace("비밀 파일이", "이름의 파일이 있으면")) if guessed else title, proof, why, fix, good)

    if ".npmignore" in parts and ".gitignore" in parts and reader.npm and reader.npm.source == ".npmignore":
        add("낮음", "`.npmignore`가 있어 npm은 `.gitignore`를 읽지 않음".replace("`", ""), [f".gitignore의 규칙 {sum(1 for line in lines_of(parts['.gitignore']) if git_rule(line))}줄", f".npmignore의 규칙 {sum(1 for line in lines_of(parts['.npmignore']) if npm_rule(line))}줄"],
            "두 목록을 합쳐 주지 않습니다. `.npmignore`를 새로 만드는 순간 `.gitignore`가 빼 주던 파일이 다시 담깁니다.", "`.npmignore`를 지우고 `files`로 담을 것만 적습니다.", GOOD_NPM)
    for name in NAMES[:3]:
        if name not in parts:
            continue
        rows = lines_of(parts[name])
        noted = [n for n, row in enumerate(rows, 1) if re.match(r"[^#\s!][^\s#]{0,200}[ \t]{1,20}#", row)]
        if noted:
            add("중간", f"{name}: 규칙 뒤에 적은 설명까지 이름으로 읽음", [rule_row(parts[name], n) for n in noted[:6]], "`#`은 줄의 맨 앞에 있을 때만 설명입니다. 뒤에 적으면 띄어쓰기와 설명까지 모두 파일의 이름이 되어, 아무것도 빠지지 않습니다.", "설명을 윗줄로 옮깁니다.", "# 비밀 값\n.env")
    if ".gitignore" in parts:
        dead = []
        rows = lines_of(parts[".gitignore"])
        for n, row in enumerate(rows, 1):
            rule = git_rule(row)
            path = row.strip().lstrip("!").strip("/")
            if rule and rule[0] and "/" in path and not re.search(r"[*?\[\\]", path):
                out, by = git_out("\n".join(rows[:n]), path)
                if out and by != n:
                    dead.append((n, by))
        if dead:
            add("낮음", ".gitignore: 다시 넣으려는 줄이 듣지 않음", [f"{rule_row(parts['.gitignore'], n)}  ({by}행이 폴더째 뺌)" for n, by in dead[:6]], "git은 뺀 폴더의 안을 보지 않으므로 그 안의 파일을 `!`로 다시 넣을 수 없습니다. 도커와 npm은 다시 넣습니다. 같은 줄이 두 곳에서 반대로 움직입니다.", "폴더 대신 안의 것을 빼고 다시 넣습니다.", "config/*\n!config/public.json")

    if ".dockerignore" not in parts:
        notes.append("`.dockerignore`는 없었습니다. 도커를 쓴다면 `COPY . .`이 `.gitignore`와 관계없이 모든 파일을 담습니다.")
    if reader.private:
        notes.append("`package.json`에 `\"private\": true`가 있어 npm에는 올라가지 않습니다. npm 쪽은 셈하지 않았습니다.")
    if "git" in reader.places:
        notes.append("이미 저장소에 들어간 파일은 `.gitignore`에 적어도 계속 따라갑니다. `git ls-files`에 비밀 파일이 있는지 따로 보세요.")
    if cut:
        notes.append(f"비밀로 보이는 파일이 많아 처음 {most}개만 셈했습니다.")
    if guessed:
        notes.append("파일 목록이 없어, 흔한 비밀 파일의 이름 여섯 가지로 견주었습니다.")
    if any("{" in row or re.search(r"[+@!?*]\(", row) for row in lines_of(parts.get(".npmignore", ""))):
        notes.append("`.npmignore`의 `{a,b}`는 셈했지만 `@(a|b)`나 `{1..3}` 같은 묶음은 셈하지 못합니다.")
    notes.append("맨 위 폴더의 목록만 봅니다. 안쪽 폴더에 따로 둔 `.gitignore`, `.npmignore`는 셈하지 않습니다.")

    rest = [p for p in paths if p not in asked]
    table = [(clean(p, 160), not guessed, made) for p, made in list(asked.items())[:SHOWN]] + [(clean(p, 160), False, reader.ask(p)) for p in rest[:max(0, min(SHOWN, most) - len(asked))]]
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return Looked(findings, notes, table, reader.places, guessed)


def as_text(looked):
    lines = ["제외 목록 살펴보기 보고서", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", *(f"   {p}" for p in f.proof), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join(lines + looked.notes).replace("`", "") + "\n"


SAMPLE_DOCKER = """\
==> .gitignore <==
node_modules/
dist/
.env
*.pem

==> .dockerignore <==
node_modules
.git
.env
*.pem

==> files <==
./package.json
./Dockerfile
./.env
./server/app.js
./server/.env
./server/certs/api.pem
./web/index.html
./web/.env.example
"""
SAMPLE_NPM = """\
==> .gitignore <==
node_modules/
.env
*.key

==> .npmignore <==
test/
docs/

==> package.json <==
{"name": "leaf-date", "version": "2.1.0", "main": "index.js"}

==> files <==
./index.js
./package.json
./README.md
./.env
./deploy/server.key
./test/a.test.js
./docs/guide.md
"""
SAMPLE_NOTE = """\
==> .gitignore <==
.env        # 비밀 값
config/
!config/public.json

==> files <==
./.env
./app.py
./config/public.json
./config/secrets.yml
"""


def register(app):
    @app.route("/tools/ignore", methods=["GET", "POST"])
    def ignore_tool():
        looked = error = None
        if request.method == "POST":
            text = {"docker": SAMPLE_DOCKER, "npm": SAMPLE_NPM, "note": SAMPLE_NOTE}.get(request.form.get("sample")) or sent_text()
            try:
                looked = look_ignore(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("ignore_tool.html", looked=looked, error=error, shown=SHOWN, where=WHERE)
