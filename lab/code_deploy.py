"""배포 파일 검사: Dockerfile, docker-compose, GitHub Actions 워크플로에서 위험한 줄을 찾는다. 실행하지 않고 글자로만 읽는다.

쿠버네티스와 Terraform은 code_cloud.py, GitLab CI와 Jenkinsfile, Ansible은 code_ci.py에 있다.
"""

import re

from lab import code_ci, code_cloud, code_policy
from lab.code_base import PLACEHOLDER, Problems, is_secret
from lab.code_conf import Out

DOCKER = re.compile(r"^[ \t]*FROM\s+(?:--platform=\S+\s+)?[\w./:@${}-]+(?:\s+AS\s+[\w.-]+)?\s*$", re.M | re.I)
COMPOSE = re.compile(r"^services\s*:\s*(?:#.*)?$", re.M)
ACTIONS = re.compile(r"^jobs\s*:\s*(?:#.*)?$", re.M)
ROW = re.compile(r"(\s*)((?:- )*)\s*(?:([\w./$-]+|\"[^\"\n]*\"|'[^'\n]*')\s*:(?:\s+|$))?(.*)")
# 누구나 글을 써서 정할 수 있는 값
OUTSIDER = re.compile(r"\$\{\{[^}]{0,200}?\b(github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages|workflow_run)"
                      r"\b[\w.*\[\]'-]{0,80}?(?:title|body|message|(?<!full_)name|email|label|ref|default_branch|head_branch|page_name)))\s*[^}]{0,100}\}\}")
CHECKS_WHO = re.compile(r"author_association|getCollaboratorPermission|/collaborators/|\bgithub\.(?:actor|triggering_actor|event\.(?:comment\.user|sender)\.login)\b|check-user-permission|permission-check|isCollaborator|write-access", re.I)
THEIR_CODE = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|pull)\b[^\n;&|]{0,200}(?:refs/)?pull/")
THEIR_REF = re.compile(r"refs/pull/|github\.event\.(?:issue\.number|workflow_run\.head_(?:sha|branch)|workflow_run\.head_commit)|steps\.[\w-]{1,60}\.outputs\.[\w-]{0,40}(?:sha|ref|branch|head)|needs\.[\w-]{1,60}\.outputs\.[\w-]{0,40}(?:sha|ref|branch|head)", re.I)
TO_ENV = re.compile(r">>\s*[\"']?\$\{?GITHUB_(?:ENV|PATH)\b")
DATABASES = {"3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis", "27017": "MongoDB", "9200": "Elasticsearch", "11211": "Memcached", "1433": "SQL Server", "2375": "Docker"}
SECRET_FILE = re.compile(r"(?:^|/)(?:\.env(?:\.(?!example|sample)\w+)?|id_(?:rsa|ed25519|ecdsa)|[\w.-]+\.(?:pem|key|pfx|p12)|\.aws|\.ssh)/?$", re.I)
PIPE_TO_SHELL = re.compile(r"\b(?:curl|wget)\b[^|;&\n]{0,500}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
NO_CHECK = re.compile(r"\bcurl\b[^|;&\n]{0,300}\s(?:-[a-zA-Z]{0,6}k\b|--insecure\b)|--no-check-certificate|--trusted-host\b|strict-ssl\s+false|http\.sslVerify[= ]false")
MANY = 50_000  # 이보다 긴 줄은 앞부분만 본다


def add_shell(out, line, text):
    """세 가지 파일에 모두 나오는 셸 명령. line은 글 안의 위치를 줄 번호로 바꾸는 함수다."""
    if m := PIPE_TO_SHELL.search(text):
        out.add("중간", "내려받은 스크립트를 바로 실행함", line(m.start()), "그 사이트가 뚫리거나 내용이 바뀌면 공격자의 명령이 그대로 실행됩니다.", "파일로 받아 지문(SHA-256)을 확인한 뒤 실행합니다.",
                "curl -fsSLo install.sh https://example.com/install.sh\necho \"<확인한 SHA-256>  install.sh\" | sha256sum -c -\nsh install.sh", "")
    if m := NO_CHECK.search(text):
        out.add("중간", "HTTPS 인증서를 확인하지 않음", line(m.start()), "중간에서 가짜 파일을 끼워 넣어도 알 수 없습니다.", "확인을 끄는 옵션을 지웁니다.", "curl -fsSLO https://example.com/file.tar.gz", "")


def add_secret(out, no, name, value, stays):
    value = value.strip().strip("\"'")
    if is_secret(name, value) and not value.startswith("$") and not PLACEHOLDER.match(value):
        out.problems.secrets.add(value)
        out.add("높음", "비밀 값을 배포 파일에 적음", no, stays, "값은 실행할 때 넣고, 이미 올린 값은 새로 바꿉니다.", {
            "docker": "docker run --env-file .env my-app   # .env는 .gitignore와 .dockerignore에 적는다",
            "compose": f"environment:\n  {name}: ${{{name}}}   # 값은 .env에 두고 .gitignore에 적는다",
            "gitlab": f"# 저장소의 Settings > CI/CD > Variables에 {name}을 넣고 Masked와 Protected를 켠다\nscript:\n  - ./deploy.sh  # ${name}으로 읽는다",
            "jenkins": f"environment {{\n    {name} = credentials('{name.lower().replace('_', '-')}')  // Jenkins의 보관함에서 읽는다\n}}",
            "ansible": f"{name}: \"{{{{ vault_{name} }}}}\"  # 값은 ansible-vault로 잠근 파일에 둔다",
            "actions": f"env:\n  {name}: ${{{{ secrets.{name.upper()} }}}}"}[out.kind], "")


# ---- Dockerfile ----

def check_docker(text, out):
    out.kind = "docker"
    rows, users, base, stages, going = [], [], 0, set(), False
    for no, row in enumerate(text.split("\n"), 1):
        row = row[:MANY].strip()
        if not row or row[0] == "#":
            continue
        if not going:
            rows.append([])
        going = row[-1] == "\\"  # 다음 줄로 이어진다
        rows[-1].append((no, row.rstrip("\\").strip()))
    for pieces in rows:
        no, row = pieces[0][0], " ".join(piece for _no, piece in pieces)
        word, _, rest = row.partition(" ")
        word = word.upper()

        def line(at, pieces=pieces, skip=len(word) + 1):
            """이어 쓴 명령에서 문제가 되는 글자가 실제로 몇 번째 줄인지."""
            at += skip
            for number, piece in pieces:
                if at <= len(piece):
                    return number
                at -= len(piece) + 1
            return pieces[-1][0]
        if word == "FROM":
            words = [w for w in rest.split() if not w.startswith("--")]
            image, base, users = words[0] if words else "", no, []
            tag = image.rpartition("/")[2].partition(":")[2]
            if image and image != "scratch" and image.lower() not in stages and "@" not in image and "$" not in image and tag in ("", "latest"):
                out.add("낮음", "버전을 정하지 않은 이미지", no, "만들 때마다 내용이 달라질 수 있어, 어떤 취약점이 들어 있는지 알 수 없습니다.", "버전을 적고, 새 버전이 나오면 올립니다.",
                        f"FROM {image.partition(':')[0]}:<버전>", "")
            if len(words) > 2:
                stages.add(words[2].lower())
        elif word == "USER":
            users.append((no, rest.partition(":")[0]))
        elif word in ("ENV", "ARG"):
            pairs = re.findall(r"([\w.-]+)=(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S*)", rest) or [rest.split(None, 1)] * (word == "ENV" and len(rest.split()) > 1)
            for name, value in pairs:
                add_secret(out, no, name, value, "이미지 안에 남아서, 이미지를 받은 사람은 `docker history`로 읽을 수 있습니다. 나중 줄에서 지워도 남습니다.")
                add_debug(out, no, name, value)
        elif word in ("COPY", "ADD"):
            files = [w.strip("[],\"'") for w in rest.split() if not w.startswith("--")]
            if any(SECRET_FILE.search(f) for f in files[:-1]):
                out.add("높음", "비밀 파일을 이미지에 넣음", no, "이미지를 받은 사람은 누구나 꺼내 볼 수 있고, 나중 줄에서 지워도 남습니다.", "만들 때만 필요하면 빌드 비밀로 넘기고, 실행할 때 필요하면 그때 연결합니다.",
                        "RUN --mount=type=secret,id=key cat /run/secrets/key", "")
            elif files[:-1] in (["."], ["./"]) and "--from" not in rest:
                out.add("낮음", "폴더를 통째로 이미지에 넣음", no, "`.env`, `.git`, 백업 파일까지 함께 들어갈 수 있습니다.", "`.dockerignore`에 뺄 것을 적거나, 필요한 폴더만 넣습니다.", "# .dockerignore\n.env*\n.git\n*.pem\n*.sql", "")
        elif word == "RUN":
            add_shell(out, line, rest)
            if m := re.search(r"\bchmod\s+(?:-R\s+)?0?777\b", rest):
                out.add("낮음", "누구나 쓸 수 있게 권한을 엶", line(m.start()), "앱이 뚫리면 공격자가 코드나 설정을 바꿀 수 있습니다.", "쓰기가 필요한 폴더의 주인만 앱 사용자로 바꿉니다.", "RUN chown app:app /app/uploads", "")
        if word in ("CMD", "ENTRYPOINT") and re.search(r"--debug\b|runserver\b", rest):
            out.add("중간", "개발용 서버로 실행함", no, "오류 화면에 코드와 설정이 보이고, 많은 접속을 견디지 못합니다.", "실제 서비스용 서버로 실행합니다.", 'CMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]')
    if base and (not users or users[-1][1] in ("root", "0")):
        out.add("중간", "관리자(root)로 실행함", users[-1][0] if users else base, "앱이 뚫리면 공격자가 컨테이너의 관리자가 되어, 바깥 컴퓨터까지 넘어가기 쉬워집니다. 바탕 이미지가 이미 다른 사용자로 바꿔 두었다면 괜찮습니다.",
                "전용 사용자를 만들고 마지막에 바꿉니다.", "RUN useradd --system app\nUSER app", "")


def add_debug(out, no, name, value):
    value = value.strip().strip("\"'").lower()
    if name.upper() in ("FLASK_DEBUG", "DEBUG", "DJANGO_DEBUG") and value in ("1", "true", "on") or name.upper() == "FLASK_ENV" and value == "development":
        out.add("중간", "디버그 모드를 켬", no, "오류 화면에 코드와 설정이 보이고, Flask에서는 코드 실행까지 이어질 수 있습니다.", "실제 서비스에서는 끕니다.", f"{name}=0" if "DEBUG" in name.upper() else f"{name}=production")


# ---- YAML ----

def read_yaml(text):
    """(줄 번호, 위쪽 이름들, 이름, 값). 배포 파일에 쓰이는 모양만 들여쓰기로 읽는다."""
    path, block = [], None  # path: (들여쓰기, 이름)
    for no, row in enumerate(text.split("\n"), 1):
        row = row[:MANY]
        if not row.strip():
            continue
        depth = len(row) - len(row.lstrip())
        if block is not None:
            if depth > block[0]:
                yield no, block[1], block[2], row.strip()
                continue
            block = None
        if row.lstrip()[0] == "#":
            continue
        space, dashes, key, value = ROW.fullmatch(row).groups()
        at = len(space) + len(dashes)
        # `- 이름: 값`의 줄표는 위쪽 이름과 같은 칸에 있어도 그 아래에 속한다.
        while path and path[-1][0] >= (at if not dashes else len(space) + 1):
            path.pop()
        above = tuple(name for _depth, name in path)
        value = re.sub(r"\s+#.*$", "", value.strip()) if value[:1] not in "\"'" else re.sub(r"([\"'])\s+#[^\"']*$", r"\1", value.strip())
        key = (key or "").strip("\"'")
        if key:
            path.append((at, key))
            if re.fullmatch(r"[|>][+-]?\d?", value):
                block = (at if not dashes else len(space), above, key)
                continue
        yield no, above, key, value


def check_compose(text, out):
    out.kind = "compose"
    for no, above, key, value in read_yaml(text):
        plain = value.strip("\"'")
        inside = above[-1] if above else ""
        if key == "privileged" and plain == "true" or inside == "cap_add" and plain.upper() in ("ALL", "SYS_ADMIN") or key == "cap_add" and re.search(r"\b(ALL|SYS_ADMIN)\b", value):
            out.add("높음", "컨테이너에 모든 권한을 줌", no, "컨테이너가 뚫리면 바깥 컴퓨터까지 바로 넘어갑니다.", "권한을 모두 빼고, 꼭 필요한 것만 더합니다.", "cap_drop: [ALL]\nsecurity_opt: [\"no-new-privileges:true\"]", "")
        elif (inside == "volumes" or key == "source") and re.match(r"/var/run/docker\.sock|/run/docker\.sock", plain):
            out.add("높음", "Docker를 조종하는 소켓을 넘김", no, "이 컨테이너가 뚫리면 다른 컨테이너를 마음대로 만들고, 바깥 컴퓨터의 파일까지 읽습니다. 읽기 전용(`:ro`)으로 넘겨도 막히지 않습니다.",
                    "소켓을 빼거나, 필요한 명령만 허락하는 프록시를 사이에 둡니다.", "# 이 줄을 지운다\n# - /var/run/docker.sock:/var/run/docker.sock", "")
        elif inside == "volumes" and re.match(r"(?:/|/etc|/root|/home):", plain):
            out.add("높음", "컴퓨터의 시스템 폴더를 넘김", no, "컨테이너가 뚫리면 바깥 컴퓨터의 설정과 키를 읽거나 바꿀 수 있습니다.", "앱이 쓰는 폴더만 넘기고, 읽기만 하면 `:ro`를 붙입니다.", "- ./data:/app/data", "")
        elif inside == "ports" and (m := re.fullmatch(r"(?:(\d+):)?(\d+)(?:/tcp)?", plain)) and m.group(2) in DATABASES:
            out.add("중간", "데이터베이스를 바깥에 엶", no, f"{DATABASES[m.group(2)]} 포트가 이 컴퓨터의 모든 주소에서 열립니다. Docker가 여는 포트는 방화벽(ufw) 설정을 지나치기도 합니다.",
                    "같은 compose 안에서는 `ports` 없이도 이름으로 접속됩니다. 내 컴퓨터에서만 볼 때는 주소를 붙입니다.", f'- "127.0.0.1:{m.group(1) or m.group(2)}:{m.group(2)}"', "access")
        elif key in ("network_mode", "pid", "ipc") and plain == "host":
            out.add("중간", "바깥 컴퓨터와 나누지 않음", no, "네트워크나 프로그램 목록을 함께 써서, 내 컴퓨터에서만 여는 서비스에도 닿습니다.", "이 줄을 지우고 필요한 포트만 엽니다.", 'ports:\n  - "127.0.0.1:8000:8000"', "")
        elif key == "image" and "$" not in plain and "@" not in plain and plain.rpartition("/")[2].partition(":")[2] in ("", "latest"):
            out.add("낮음", "버전을 정하지 않은 이미지", no, "받을 때마다 내용이 달라질 수 있어, 어떤 취약점이 들어 있는지 알 수 없습니다.", "버전을 적고, 새 버전이 나오면 올립니다.", f"image: {plain.partition(':')[0]}:<버전>", "")
        name, setting = (key, plain) if inside == "environment" and key else (plain.partition("=")[0], plain.partition("=")[2]) if inside == "environment" else ("", "")
        if name:
            add_secret(out, no, name, setting, "저장소를 볼 수 있는 사람은 모두 읽을 수 있고, 지워도 기록에 남습니다.")
            add_debug(out, no, name, setting)
            if name in ("MYSQL_ALLOW_EMPTY_PASSWORD", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD", "ALLOW_EMPTY_PASSWORD") and setting.lower() in ("1", "true", "yes") or (
                    name == "POSTGRES_HOST_AUTH_METHOD" and setting == "trust") or name == "xpack.security.enabled" and setting == "false":
                out.add("높음", "비밀번호 없이 데이터베이스를 엶", no, "이 포트에 닿는 사람은 누구나 모든 데이터를 읽고 지울 수 있습니다.", "비밀번호를 정해 `.env`에서 넘깁니다.",
                        "environment:\n  POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}" if "POSTGRES" in name else f"# {name} 줄을 지우고 비밀번호를 정한다", "access")


OTHERS_CODE = (
    ("높음", "남이 보낸 코드를 비밀 값과 함께 실행함", "`pull_request_target`은 저장소의 비밀 값과 쓰기 권한을 가진 채 돌아갑니다. 거기서 남의 코드를 받아 빌드하면 모두 빼앗길 수 있습니다.", "남의 코드를 다루는 작업은 `pull_request`로 돌립니다.", "on: pull_request"),
    ("높음", "남이 부른 작업이 남의 코드를 받음", "`issue_comment`와 `workflow_run`은 기본 가지의 작업이라 비밀 값과 쓰기 권한을 가진 채 돕니다. 댓글은 누구나 쓰고, PR도 누구나 보냅니다. 누가 불렀는지 보지 않고 그 코드를 받아 빌드하면 비밀 값이 나갑니다.", "누가 불렀는지 확인하고, 확인한 커밋 번호로만 받습니다. 빌드는 비밀 값이 없는 작업에서 합니다.", "if: github.event.issue.pull_request && contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.comment.author_association)"),
)


def check_actions(text, out):
    out.kind = "actions"
    rows = list(read_yaml(text))
    # `on:`에 적힌 실행 조건
    events = " ".join(f"{key} {value}" for _no, above, key, value in rows if key == "on" and not above or above[:1] == ("on",))
    outside = re.search(r"\bpull_request_target\b", events)
    talk, after = re.search(r"\bissue_comment\b", events), re.search(r"\bworkflow_run\b", events)
    checked = bool(CHECKS_WHO.search(text)) or after and re.search(r"workflow_run\.event\s*==\s*['\"](?:push|release|schedule)|workflow_run\.head_repository|^[ \t]*branches\s*:", text, re.M)
    fetched = any(key == "uses" and "download-artifact" in value or key in ("run", "script") and re.search(r"downloadArtifact|gh\s+run\s+download", value) for _no, _a, key, value in rows)
    theirs = {key for _no, above, key, value in rows if above[-1:] == ("env",) and OUTSIDER.search(value)}
    job_line = next((no for no, above, key, _v in rows if key == "jobs" and not above), 1)
    if not any(key == "permissions" for _no, _a, key, _v in rows):
        out.add("낮음", "자동 토큰의 권한을 정하지 않음", job_line, "저장소 설정에 따라, 뚫린 단계가 코드를 바꿔 올릴 수 있는 권한을 받을 수 있습니다.", "읽기만 주고, 필요한 작업에만 더합니다.", "permissions:\n  contents: read", "access")
    for no, above, key, value in rows:
        plain = value.strip("\"'")
        inside = above[-1] if above else ""
        if key in ("run", "script") and (m := OUTSIDER.search(value)):
            node = key == "script"
            out.add("높음", "남이 쓴 글이 명령에 섞임", no, f"`{m.group(1)}`은 누구나 정할 수 있습니다. 실행하기 전에 글자가 그대로 들어가므로, 제목에 `\"; 명령; \"`을 적으면 명령이 실행됩니다.",
                    "값은 환경 변수로 넘기고, 명령에서는 변수로 씁니다.", f"env:\n  TEXT: ${{{{ {m.group(1)} }}}}\n" + ("script: console.log(process.env.TEXT)" if node else 'run: echo "$TEXT"'), "cmdi")
        if key == "run":
            add_shell(out, lambda _at, no=no: no, value)
            if THEIR_CODE.search(value) and (outside or talk) and not checked:
                out.add(*OTHERS_CODE[bool(talk and not outside)][:2], no, *OTHERS_CODE[bool(talk and not outside)][2:], "access")
            if TO_ENV.search(value) and (after and fetched and re.search(r"\b(?:cat|echo)\b[^>]{0,300}(?:\$\(|\.\w{2,4}\b|`)", value) or any(re.search(rf"\$\{{?{re.escape(name[:100])}\b", value) for name in theirs)):
                out.add("높음", "남이 쓴 글로 다음 단계의 환경 변수를 정함", no, "글에 줄바꿈이 있으면 변수를 몇 개든 더 넣습니다. `BASH_ENV`나 `LD_PRELOAD`를 넣으면 다음 단계에서 공격자의 명령이 돕니다. 앞 작업이 올린 파일도 남이 보낸 코드가 만든 것일 수 있습니다.",
                        "모양을 확인한 값만 넘깁니다. 환경 변수 대신 그 단계 안에서만 씁니다.", "run: |\n  NUMBER=$(cat pr.txt)\n  [[ \"$NUMBER\" =~ ^[0-9]+$ ]] || exit 1\n  echo \"PR_NUMBER=$NUMBER\" >> \"$GITHUB_ENV\"", "cmdi")
            if re.search(r"\bgh\s+pr\s+review\b[^\n;&|]{0,200}\s(?:--approve|-a)\b", value) and not re.search(r"dependabot|renovate", text, re.I):
                out.add("중간", "작업이 PR을 스스로 승인함", no, "사람이 보지 않은 코드가 '승인 한 명'을 채웁니다. 작업 파일을 고칠 수 있는 사람은 누구나 제 PR을 이렇게 합칩니다.", "승인은 사람이 합니다. 저장소 설정에서 '작업이 PR을 승인하는 것'도 끕니다.", "gh api -X PUT repos/내아이디/저장소/actions/permissions/workflow \\\n  -F can_approve_pull_request_reviews=false", "access")
            if re.search(r"\b(?:echo|printf|cat)\b[^|>\n]{0,200}\$\{\{\s*secrets\.[^}]*\}\}[^|>\n]{0,200}$", value):
                out.add("중간", "비밀 값을 실행 기록에 찍음", no, "GitHub이 가려 주지만, 모양이 조금만 바뀌어도 그대로 보입니다.", "출력하지 않고 환경 변수로만 넘깁니다.", "env:\n  API_KEY: ${{ secrets.API_KEY }}", "")
        elif key == "uses":
            name, _, version = plain.partition("@")
            if version in ("main", "master", "latest", "dev"):
                out.add("중간", "바뀔 수 있는 액션을 씀", no, "액션 저장소가 뚫리면 다음 실행부터 공격자의 코드가 비밀 값과 함께 돌아갑니다.", "확인한 커밋 번호로 고정합니다.", f"uses: {name}@<커밋 SHA 40자리>  # {version}", "")
            elif version and not re.fullmatch(r"[0-9a-f]{40}", version) and not name.startswith(("actions/", "github/", "./", "docker://")):
                out.add("낮음", "태그로만 고정한 액션", no, "태그는 나중에 다른 코드로 옮길 수 있습니다. 실제로 이 방법으로 비밀 값이 새어 나간 일이 있습니다.", "확인한 커밋 번호로 고정합니다.", f"uses: {name}@<커밋 SHA 40자리>  # {version}", "")
        elif key in ("ref", "repository") and inside == "with" and outside and re.search(r"github\.(?:event\.pull_request\.head|head_ref)", value):
            out.add("높음", "남이 보낸 코드를 비밀 값과 함께 실행함", no, "`pull_request_target`은 저장소의 비밀 값과 쓰기 권한을 가진 채 돌아갑니다. 거기서 남의 코드를 받아 빌드하면 모두 빼앗길 수 있습니다.",
                    "남의 코드를 다루는 작업은 `pull_request`로 돌립니다.", "on: pull_request", "access")
        elif key == "ref" and inside == "with" and (talk or after) and not checked and THEIR_REF.search(value):
            out.add(*OTHERS_CODE[1][:2], no, *OTHERS_CODE[1][2:], "access")
        elif key == "permissions" and plain == "write-all":
            out.add("중간", "자동 토큰에 모든 권한을 줌", no, "뚫린 단계 하나가 코드, 배포, 패키지를 모두 바꿀 수 있습니다.", "읽기만 주고, 필요한 작업에만 더합니다.", "permissions:\n  contents: read", "access")
        elif key == "runs-on" and "self-hosted" in value and re.search(r"\bpull_request", events):
            out.add("중간", "남이 보낸 코드를 내 컴퓨터에서 실행함", no, "공개 저장소라면 누구나 PR을 보내 이 컴퓨터에서 명령을 실행할 수 있습니다.", "PR은 GitHub이 빌려주는 컴퓨터에서 돌립니다.", "runs-on: ubuntu-latest", "")
        elif key != "if" and re.search(r"\$\{\{[^}]{0,100}\btojson\(\s*secrets\s*\)", value, re.I):
            out.add("중간", "비밀 값을 모두 한꺼번에 넘김", no, "이 단계는 쓰지도 않는 비밀 값까지 다 받습니다. 여기서 쓰는 라이브러리나 액션 하나가 뚫리면 전부 나갑니다. 2025년 3월의 tj-actions 사건에서도 작업에 넘긴 값이 기록으로 새었습니다.", "쓰는 것만 이름을 적어 넘깁니다.", "env:\n  API_KEY: ${{ secrets.API_KEY }}", "")
        elif inside == "env":
            add_secret(out, no, key, value, "저장소를 볼 수 있는 사람은 모두 읽을 수 있고, 지워도 기록에 남습니다.")


def looks_like_deploy(text) -> bool:
    return bool(code_policy.is_policy(text) or code_cloud.is_kube(text) or code_cloud.is_terraform(text) or code_ci.looks_like_ci(text) or DOCKER.search(text) and re.search(r"^[ \t]*(?:RUN|COPY|CMD|ENTRYPOINT|WORKDIR|ENV|USER)\s", text, re.M) or COMPOSE.search(text) or
                ACTIONS.search(text) and re.search(r"^[ \t]*(?:runs-on|uses|['\"]?on['\"]?)\s*:", text, re.M))


def check(text: str, terraform: bool = False) -> Problems:
    problems = Problems(text, "deploy")
    out = Out(problems, "deploy")
    if code_policy.is_policy(text):
        code_policy.check_policy(text, out)
    elif code_cloud.is_kube(text):
        code_cloud.check_kube(text, out)
    elif code_cloud.is_terraform(text) or terraform:
        code_cloud.check_terraform(text, out)
    elif code_ci.is_jenkins(text):
        code_ci.check_jenkins(text, out)
    elif ACTIONS.search(text):
        check_actions(text, out)
    elif COMPOSE.search(text):
        check_compose(text, out)
    elif code_ci.check(text, out):
        pass
    elif DOCKER.search(text):
        check_docker(text, out)
    return problems
