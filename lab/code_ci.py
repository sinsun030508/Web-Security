"""배포 자동화 파일 검사: GitLab CI(.gitlab-ci.yml), Jenkinsfile, Ansible(플레이북, ansible.cfg, 접속 목록).

파일에 적힌 셸 명령은 줄 번호를 지킨 채 따로 모아 셸 스크립트 검사(code_shell.py)에 맡긴다. GitLab CI의 `$이름`은 환경 변수라서 셸이 값으로만 넣지만,
Jenkinsfile의 큰따옴표와 Ansible의 `{{ }}`는 명령을 실행하기 전에 글자를 끼워 넣는다.
"""

import re
from bisect import bisect_right

from lab.code_base import cover, is_secret
from lab.pcap_base import clean

SCRIPTS = {"script", "before_script", "after_script"}
JOB = re.compile(r"^[ \t]{1,8}(?:script|extends|trigger)[ \t]*:", re.M)
GITLAB = re.compile(r"^(?:stages|include|workflow|default|before_script|image|variables)[ \t]*:|^[ \t]{1,8}(?:stage|before_script)[ \t]*:|\$\{?CI_[A-Z]", re.M)
PIPELINE = re.compile(r"^[ \t]*pipeline[ \t]*\{|^[ \t]*node[ \t]*(?:\([^()\n]{0,100}\)[ \t]*)?\{", re.M)
PLAY = re.compile(r"^(?:-[ \t]+|[ \t]{1,4})hosts[ \t]*:", re.M)
PLAY_PART = re.compile(r"^[ \t]{1,8}(?:tasks|roles|become|gather_facts|vars|vars_files|pre_tasks|post_tasks|handlers|connection)[ \t]*:", re.M)
TASK = re.compile(r"^[ \t]*-[ \t]+(?:name|hosts|include_tasks|import_tasks|ansible\.\w+\.\w+)[ \t]*:", re.M)
TASK_PART = re.compile(r"^[ \t]+(?:-[ \t]+)?(?:(?:ansible\.(?:builtin|posix|windows|netcommon)|community\.\w+|amazon\.aws)\.\w+|become|notify|register|with_items|delegate_to|no_log)[ \t]*:", re.M)
INI = re.compile(r"^[ \t]*(?:host_key_checking|roles_path|private_key_file|vault_password_file|remote_user|become_method)[ \t]*=|^[^#;\n]{0,200}\bansible_(?:host|user|password|connection|port|ssh_\w+|become_\w+)=", re.M)

REMOTE = re.compile(r"\bssh\b[^\n\"|;]{0,300}\"((?:\\.|[^\"\\\n]){1,2000})\"")
WRITTEN = re.compile(r"\$\{?(CI_(?:COMMIT_(?:MESSAGE|TITLE|DESCRIPTION|REF_NAME|BRANCH|TAG)|MERGE_REQUEST_(?:TITLE|DESCRIPTION|SOURCE_BRANCH_NAME)))\b")
SHOWN = re.compile(r"(?:^|(?<=[;&\s]))(?:echo|printf)[ \t][^|>;&\n]{0,200}?(?<!\\)\$\{?(\w*(?:PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY|PRIVATE_KEY)\w*)\}?(?![^\n]*[|>])", re.I)
ALL_SHOWN = re.compile(r"(?:^|(?<=[;&]))[ \t]*(?:env|printenv|export|set)[ \t]*(?:$|;|\|[ \t]*sort)", re.M)

# Groovy: 주석과 문자열
GROOVY = re.compile(r"//[^\n]*|/\*(?:(?!\*/).)*(?:\*/|\Z)|'''(?:\\.|(?!''').)*(?:'''|\Z)|\"\"\"(?:\\.|(?!\"\"\").)*(?:\"\"\"|\Z)|'(?<!\\')(?:\\.|[^'\\\n])*'|\"(?<!\\\")(?:\\.|[^\"\\\n])*\"", re.S)
STEP = re.compile(r"\b(?:sh|bat|powershell|pwsh)\s*(?:\(\s*)?(?:\[?\s*(?:\w+\s*:\s*[\w'\"]{1,40}\s*,\s*){0,4}script\s*:\s*)?$")
NAMED = re.compile(r"(\w+)\s*[:=]\s*$")
MIXED = re.compile(r"(?<!\\)\$(?:\{([^{}\n]{1,200})\}|([A-Za-z_][\w.]*))")
JOINED = re.compile(r"\s*\+\s*((?:params|env)\.\w+)")
ANYONE = re.compile(r"(?:env\.)?((?:CHANGE_(?:TITLE|BRANCH|AUTHOR\w*)|ghprb(?:PullTitle|PullLongDescription|SourceBranch|CommentBody)|gitlab(?:SourceBranch|MergeRequestTitle|MergeRequestDescription|TriggerPhrase)))$")
MEMBER = re.compile(r"(?:env\.)?(BRANCH_NAME|GIT_BRANCH|TAG_NAME)$|params\.(\w+)$")
MADE_SAFE = re.compile(r"toInteger|replaceAll|toBoolean|shellQuote|\.matches")
LIMITED = re.compile(r"\b(?:booleanParam|choice)\s*\(?([^()\n]{0,500})")
CREDENTIAL = re.compile(r"\b(?:passwordVariable|string\s*\([^()\n]{0,200}\bvariable)\s*:\s*['\"](\w+)['\"]|\b(\w+)\s*=\s*credentials\s*\(")
LOCAL = re.compile(r"\b(?:def|String|var)\s+(\w+)\s*=\s*((?:params|env)\.\w+)\s*(?:$|;)", re.M)

FILLED = re.compile(r"\{\{[^{}\n]{0,300}\}\}")
SECRET_VALUE = re.compile(r"\{\{[^{}\n]{0,200}?(?<![a-z])(?:password|passwd|token|secret|api_?key|private_key)(?!\w*(?:file|path|dir|name|id\b))\w*[^{}\n]{0,100}\}\}", re.I)
OPEN_MODE = re.compile(r"0?[02-7]?[0-7][0-7][2367]|[ugoa]*[oa][ugoa]*[+=][rx]*w[rwxX]*")
NOT_SECRET = re.compile(r"(?i)update_password|\w*(?:variable|_?id|_file|_path|_name|_hash|_length|_expire\w*|_policy|_lock)$")
RUNS = {"shell", "command", "raw", "win_shell", "win_command"}
OFF, ON = {"false", "no", "off", "0"}, {"true", "yes", "on", "1"}

GOOD = {
    "remote": 'case "$CI_COMMIT_REF_NAME" in *[!A-Za-z0-9._/-]*) exit 1 ;; esac  # 정해 둔 글자만 받는다\nssh deploy@server.example "deploy \'$CI_COMMIT_REF_SLUG\'"  # 또는 GitLab이 다듬은 값을 쓴다',
    "remote_include": "include:\n  - remote: https://example.com/ci.yml\n    integrity: sha256-<확인한 값>  # GitLab 17.9부터",
    "component": "include:\n  - component: $CI_SERVER_FQDN/team/build/job@1.4.2",
    "shown": "- test -n \"$DEPLOY_TOKEN\"  # 값이 있는지만 확인한다",
    "groovy": "sh 'git checkout \"$TARGET\"'  // 작은따옴표로 적으면 셸이 환경 변수의 값으로만 넣는다",
    "groovy_secret": "withCredentials([string(credentialsId: 'deploy', variable: 'TOKEN')]) {\n    sh 'curl -H \"Authorization: Bearer $TOKEN\" https://api.example/'  // 작은따옴표\n}",
    "jenkins_tls": "httpRequest url: 'https://api.example/'  // ignoreSslErrors를 지운다",
    "quote": "ansible.builtin.command:\n  argv: [ls, \"{{ folder }}\"]  # 셸을 거치지 않는다. 꼭 shell을 써야 하면 {{ folder | quote }}",
    "no_log": "- name: 비밀번호를 쓰는 작업\n  ansible.builtin.command: ...\n  no_log: true",
    "ansible_secret": "db_password: \"{{ vault_db_password }}\"  # 값은 ansible-vault로 잠근 파일에 둔다",
    "ansible_mode": 'mode: "0750"', "ansible_tls": "validate_certs: true  # 사설 인증서는 ca_path로 넘긴다",
    "gpg": "gpgcheck: true\ngpgkey: https://repo.example/RPM-GPG-KEY",
    "download": "ansible.builtin.get_url:\n  url: https://files.example/shop.tar.gz\n  dest: /srv/shop.tar.gz\n  checksum: sha256:<확인한 값>",
    "hostkey": "[defaults]\nhost_key_checking = True  # 서버의 지문은 known_hosts 모듈로 미리 적어 둔다",
}
# 빌드가 끝나면 버리는 컨테이너 안이라 뜻이 적은 것
THROWN = ("tmpname", "openmode", "sudoall")
TEST_DATABASE = re.compile(r"(?:POSTGRES|MYSQL|MYSQL_ROOT|MARIADB|MARIADB_ROOT|PG|MSSQL_SA|RABBITMQ_DEFAULT)_?(?:PASSWORD|PASS)")
IN_REPO = "저장소를 볼 수 있는 사람은 모두 읽을 수 있고, 지워도 기록에 남습니다."


def is_gitlab(text) -> bool:
    return bool(JOB.search(text) and GITLAB.search(text)) and not re.search(r"^(?:jobs|services|on)[ \t]*:[ \t]*$|^[ \t]*runs-on[ \t]*:", text, re.M)


def is_jenkins(text) -> bool:
    return bool(PIPELINE.search(text)) and bool(re.search(r"\bstages?\b|\bsh\b[ \t]*[('\"]|\bcheckout[ \t]+scm\b", text))


def is_ansible(text) -> bool:
    return bool(PLAY.search(text) and PLAY_PART.search(text) or TASK.search(text) and TASK_PART.search(text) or INI.search(text))


def looks_like_ci(text) -> bool:
    return is_jenkins(text) or is_gitlab(text) or is_ansible(text)


def check_commands(rows, out, skip=()):
    """{줄 번호: 셸 명령}을 셸 스크립트 검사에 맡기고, 찾은 것을 옮겨 온다."""
    from lab import code_shell
    if not rows:
        return
    text = "\n".join(rows.get(no, "") for no in range(1, max(rows) + 1))
    found = code_shell.check(text)
    out.problems.secrets |= found.secrets
    for spot, problem in found.found.items():
        if spot[0] in skip:
            continue
        problem.source = clean(cover(out.problems.rows[problem.line - 1].strip()[:2000]), 200)
        out.problems.found.setdefault(spot, problem)


def show_secrets(no, row, out):
    if SHOWN.search(row) and "helper" not in row or ALL_SHOWN.search(row):
        out.add("중간", "비밀 값을 실행 기록에 찍음", no, "도구가 가려 주기도 하지만, 모양이 조금만 바뀌어도 그대로 보입니다. 실행 기록은 저장소보다 많은 사람이 봅니다.", "출력하지 않습니다. 값이 있는지만 확인합니다.", GOOD["shown"], "")


def loose_image(no, image, out):
    if image and "$" not in image and "{" not in image and "@" not in image and image.rpartition("/")[2].partition(":")[2] in ("", "latest"):
        out.add("낮음", "버전을 정하지 않은 이미지", no, "받을 때마다 내용이 달라질 수 있어, 어떤 취약점이 들어 있는지 알 수 없습니다.", "버전을 적고, 새 버전이 나오면 올립니다.", f"image: {image.partition(':')[0]}:<버전>", "")


def unquoted(value):
    """YAML 목록의 한 줄에서 `- `와 바깥 따옴표를 벗긴다."""
    value = re.sub(r"^-[ \t]+", "", value.strip())
    if len(value) > 1 and value[0] == value[-1] == "'" and "'" not in value[1:-1].replace("''", ""):
        return value[1:-1].replace("''", "'")
    if len(value) > 1 and value[0] == value[-1] == '"' and not re.search(r'(?<!\\)"', value[1:-1]):
        return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return "" if re.fullmatch(r"[|>][+-]?\d?|\[?\]?", value) else value


# ---- GitLab CI ----

def check_gitlab(text, out):
    from lab.code_deploy import SECRET_FILE, add_secret, read_yaml
    out.kind = "gitlab"
    raw, commands = text.split("\n"), {}
    rows = list(read_yaml(text))
    sealed = {no + step for no, _a, key, _v in rows if key == "integrity" for step in (-2, -1, 1, 2)}
    for no, above, key, value in rows:
        plain, inside = value.strip("\"'"), above[-1] if above else ""
        if key in SCRIPTS or SCRIPTS & set(above):
            row = unquoted(value if key in SCRIPTS else raw[no - 1][:50_000])
            commands[no] = row
            if (m := REMOTE.search(row)) and (name := WRITTEN.search(m[1])):
                out.problems.add("cmdi", no, "높음" if "MERGE" in name[1] or name[1].endswith(("MESSAGE", "TITLE", "DESCRIPTION")) else "중간", False, GOOD["remote"])
            show_secrets(no, row, out)
        elif key and inside == "variables" or key == "value" and "variables" in above[-2:-1]:
            name = inside if key == "value" and inside != "variables" else key
            add_secret(out, no, name, value, IN_REPO)
            if TEST_DATABASE.fullmatch(name) and (found := out.problems.found.get(("비밀 값을 배포 파일에 적음", no))):
                found.severity, found.why = "낮음", "시험할 때만 띄우는 데이터베이스라면 괜찮습니다. 실제 서비스에도 같은 값을 쓴다면, 저장소를 볼 수 있는 사람이 모두 압니다."
            if name in ("CI_DEBUG_TRACE", "CI_DEBUG_SERVICES") and plain.lower() in ON:
                out.add("중간", "비밀 값까지 모두 기록에 찍음", no, f"`{name}`를 켜면 그 작업이 받은 모든 변수와 비밀 값이 실행 기록에 남습니다.", "이 줄을 지우고, 이미 남은 기록도 지운 뒤 값을 바꿉니다.", f'{name}: "false"', "")
            elif name == "GIT_SSL_NO_VERIFY" and plain.lower() in ON:
                out.problems.add("tls", no, "중간", False, "# 이 줄을 지우고, 사설 인증서는 GIT_SSL_CAINFO로 넘긴다")
        elif key == "remote" and "include" in above[:1] and no not in sealed:
            out.add("높음" if plain.startswith("http:") else "중간", "바깥의 설정을 확인 없이 가져옴", no, "그 주소의 내용이 바뀌면 다음 실행부터 공격자의 명령이 이 저장소의 비밀 값과 함께 돌아갑니다.",
                    "우리 저장소로 옮겨 두거나, `integrity`에 확인한 지문을 적습니다.", GOOD["remote_include"], "")
        elif key == "component" and re.search(r"@(?:~latest|main|master)$", plain):
            out.add("낮음", "바뀔 수 있는 설정 묶음을 씀", no, "그 저장소가 뚫리면 다음 실행부터 공격자의 명령이 돌아갑니다.", "버전이나 커밋 번호로 고정합니다.", GOOD["component"], "")
        elif key == "image" and value and len(above) <= 1 or key == "name" and inside == "image":
            loose_image(no, plain, out)
        elif above[-2:] == ("artifacts", "paths") and not key and SECRET_FILE.search(re.sub(r"^-[ \t]+", "", plain)):
            out.add("높음", "비밀 파일을 실행 결과로 남김", no, "실행 결과(artifacts)는 이 저장소의 실행 기록을 볼 수 있는 사람이면 내려받을 수 있습니다.", "목록에서 빼고, 필요한 작업에 변수로 넘깁니다.", "artifacts:\n  paths: [dist/]", "")
    check_commands(commands, out, THROWN)


# ---- Jenkinsfile ----

def check_jenkins(text, out):
    from lab.code_deploy import add_secret
    out.kind = "jenkins"
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    limited = {name for m in LIMITED.finditer(text) for name in re.findall(r"name\s*:\s*['\"](\w+)", m[1])}
    limited |= {m[1] for m in re.finditer(r"\bchoice\s*\([^()]{0,1000}?\bname\s*:\s*['\"](\w+)", text)}
    secret = {a or b for a, b in CREDENTIAL.findall(text)}
    secret |= {f"{name}_PSW" for name in secret}
    copied = dict(LOCAL.findall(text))
    commands, last = {}, 0

    def line(position):
        return bisect_right(starts, position)

    for m in GROOVY.finditer(text):
        word = m[0]
        if word[0] == "/":
            continue
        size = 3 if word[:3] in ("'''", '"""') else 1
        inside, at = word[size:-size], m.start() + size
        before = text[max(last, m.start() - 200):m.start()]
        last = m.end() if word[0] == '"' or not re.search(r"\w+\s*:\s*$", before) else last
        if STEP.search(before):
            groovy = word[0] == '"'
            for i, row in enumerate(inside.split("\n")):
                commands[line(at) + i] = (commands.get(line(at) + i, "") + "; " + row).removeprefix("; ")
                # 큰따옴표의 `$이름`은 Groovy가 넣으므로, 셸이 넣는 것은 `\$이름`뿐이다.
                show_secrets(line(at) + i, row, out)
            mixed = [(n.start(), (n[1] or n[2]).strip()) for n in MIXED.finditer(inside)] if groovy else []
            if joined := JOINED.match(text, m.end()):
                mixed.append((len(inside), joined[1]))
            for position, name in mixed:
                name, no = copied.get(name, name), line(at + position)
                if MADE_SAFE.search(name):
                    continue
                if name.removeprefix("env.") in secret:
                    out.add("중간", "비밀 값을 큰따옴표로 명령에 끼워 넣음", no, "Groovy가 실행하기 전에 값을 글자로 넣으므로, 같은 컴퓨터의 다른 사용자가 `ps`로 볼 수 있습니다. Jenkins도 이럴 때 경고합니다.",
                            "작은따옴표로 적어 셸이 환경 변수에서 읽게 합니다.", GOOD["groovy_secret"], "")
                elif ANYONE.match(name):
                    out.problems.add("cmdi", no, "높음", False, GOOD["groovy"])
                elif (n := MEMBER.match(name)) and n[2] not in limited:
                    out.problems.add("cmdi", no, "중간", False, GOOD["groovy"])
        elif n := NAMED.search(before):
            if not NOT_SECRET.fullmatch(n[1]) and "$" not in inside:
                add_secret(out, line(m.start()), n[1], inside, IN_REPO)
        if re.search(r"\bargs\s*\(?\s*$|\.inside\s*\(\s*$|\bwithRun\s*\(\s*$", before) and (n := re.search(r"--privileged\b|/var/run/docker\.sock", inside)):
            out.add("높음", "컨테이너에 모든 권한을 줌" if n[0][0] == "-" else "Docker를 조종하는 소켓을 넘김", line(at), "이 작업에서 도는 코드 하나가 뚫리면 빌드 컴퓨터 전체와 다른 저장소의 비밀 값까지 넘어갑니다.",
                    "권한 없이 이미지를 만드는 도구(BuildKit rootless, Buildah)를 쓰거나, 쓰고 버리는 빌드 컴퓨터를 따로 둡니다.", "agent { docker { image 'node:22.11' } }  // args를 지운다", "")
        if re.search(r"\bimage\s*\(?\s*$", before) and re.fullmatch(r"[\w./:@-]+", inside):
            loose_image(line(at), inside, out)
    for m in re.finditer(r"\bignoreSslErrors\s*:\s*true\b", text):
        out.problems.add("tls", line(m.start()), "중간", False, GOOD["jenkins_tls"])
    check_commands(commands, out, THROWN)


# ---- Ansible ----

def task_has(raw, no, pattern):
    """그 줄이 든 작업(`- `로 시작해 다음 `- `까지)에 pattern이 있는지."""
    top = no - 1
    depth = len(raw[top]) - len(raw[top].lstrip())
    while top > 0 and no - top < 60:
        row = raw[top]
        here = len(row) - len(row.lstrip())
        if row.lstrip().startswith("- ") and here <= depth and (here < depth or top == no - 1):
            break
        top -= 1
    edge = len(raw[top]) - len(raw[top].lstrip())
    for i in range(top, min(len(raw), top + 60)):
        if i > top and raw[i].strip() and len(raw[i]) - len(raw[i].lstrip()) <= edge:
            break
        if pattern.search(raw[i][:500]):
            return True
    return False


NO_LOG = re.compile(r"^[ \t]*(?:-[ \t]+)?no_log[ \t]*:[ \t]*['\"]?(?:true|yes|on|\{\{)", re.I)


def check_ansible(text, out):
    from lab.code_deploy import add_secret, read_yaml
    from lab.code_shell import SSH_HOST, SUDO_ALL
    out.kind = "ansible"
    raw, commands, asked = text.split("\n"), {}, set()
    if INI.search(text) and not TASK.search(text) and not PLAY.search(text):
        for no, row in enumerate(raw, 1):
            row = row[:5000].strip()
            if not row or row[0] in "#;":
                continue
            if re.match(r"host_key_checking\s*=\s*(?:false|no|0|off)\b", row, re.I) or SSH_HOST.search(row):
                out.problems.add("sshhost", no, "낮음", False, GOOD["hostkey"])
            for name, value in re.findall(r"\b(ansible_\w*pass(?:word)?|\w*(?:password|secret|token))\s*=\s*(\"[^\"]*\"|'[^']*'|\S+)", row):
                if "{{" not in value and value[0] not in "/~":
                    add_secret(out, no, name, value, IN_REPO)
        return
    quiet = bool(re.search(r"^[ \t]{0,4}no_log[ \t]*:[ \t]*(?:true|yes)", text, re.M | re.I)) and bool(PLAY.search(text))
    rows = list(read_yaml(text))
    asked = {value.strip("\"'") for _no, above, key, value in rows if key == "name" and above[-1:] == ("vars_prompt",)}
    for no, above, key, value in rows:
        plain, short, inside = value.strip("\"'"), key.rpartition(".")[2], above[-1].rpartition(".")[2] if above else ""
        run = short in RUNS or inside in RUNS and short in ("cmd", "_raw_params", "") or not key and any(a.rpartition(".")[2] in RUNS for a in above[-1:])
        if run and value:
            row = unquoted(value)
            commands[no] = FILLED.sub(lambda m: "$" + "J" * (len(m[0]) - 1), row)
            for m in FILLED.finditer(row):
                name = re.match(r"\{\{-?\s*(\w+)", m[0])
                if name and name[1] in asked and "quote" not in m[0] and (short if short in RUNS else inside) in ("shell", "raw", "win_shell"):
                    out.problems.add("cmdi", no, "중간", False, GOOD["quote"])
        if (run or "uri" in [a.rpartition(".")[2] for a in above]) and SECRET_VALUE.search(value) and not quiet and not task_has(raw, no, NO_LOG):
            out.add("낮음", "비밀 값을 쓰는 작업이 기록에 남음", no, "작업이 실패하거나 `-v`로 실행하면 명령과 결과에 든 비밀 값이 화면과 기록에 그대로 나옵니다.", "그 작업에 `no_log: true`를 붙입니다.", GOOD["no_log"], "")
        if run or not key:
            continue
        low = plain.lower()
        if is_secret(short, plain) and "{{" not in value and value[0] not in "/~!$*&[{" and not NOT_SECRET.fullmatch(short) and not (short == "secret" and re.fullmatch(r"[a-z]+(?:-[a-z0-9]+)+", plain)) and low not in ("always", "on_create", "present", "absent"):
            add_secret(out, no, short, plain, IN_REPO)
        if short in ("validate_certs", "verify_ssl", "ssl_verify", "validate_cert") and low in OFF or short.endswith("cert_validation") and low == "ignore" and "winrm" in short:
            out.problems.add("tls", no, "중간", False, GOOD["ansible_tls"])
        elif short in ("mode", "directory_mode") and OPEN_MODE.fullmatch(plain):
            out.problems.add("openmode", no, "중간", False, GOOD["ansible_mode"])
        elif short in ("gpgcheck", "repo_gpgcheck") and low in OFF and short == "gpgcheck" or short in ("disable_gpg_check", "allow_unauthenticated") and low in ON:
            out.add("중간", "꾸러미의 서명을 확인하지 않음", no, "저장소나 중간의 통신이 뚫리면 가짜 프로그램이 관리자 권한으로 설치됩니다.", "서명 확인을 켜고 저장소의 공개 키를 등록합니다.", GOOD["gpg"], "")
        elif short in ("url", "src") and re.match(r"http://(?!localhost|127\.|\{\{|10\.|192\.168\.)", plain) and inside in ("get_url", "unarchive", "apt_key", "rpm_key") and not task_has(raw, no, re.compile(r"\bchecksum[ \t]*:")):
            out.add("중간", "암호화하지 않은 주소에서 받은 파일을 씀", no, "중간에서 내용을 바꿔도 알 수 없고, 그 파일이 관리자 권한으로 풀리거나 실행됩니다.", "`https://`로 받고 `checksum`에 확인한 지문을 적습니다.", GOOD["download"], "")
        elif SSH_HOST.search(plain) or short == "ansible_host_key_checking" and low in OFF:
            out.problems.add("sshhost", no, "낮음", False, GOOD["hostkey"])
        if SUDO_ALL.search(plain):
            out.problems.add("sudoall", no, "중간", False, "line: 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop'")
    check_commands(commands, out)


def check(text, out) -> bool:
    """어느 파일인지 가려 검사한다. 아니면 False."""
    if is_jenkins(text):
        check_jenkins(text, out)
    elif is_gitlab(text):
        check_gitlab(text, out)
    elif is_ansible(text):
        check_ansible(text, out)
    else:
        return False
    return True
