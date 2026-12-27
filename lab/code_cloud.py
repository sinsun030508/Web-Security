"""클라우드 배포 파일 검사: 쿠버네티스 YAML과 Terraform(.tf)에서 위험한 줄을 찾는다. 적용하거나 서버에 묻지 않고 글자로만 읽는다.

적지 않았을 때의 기본값은 2026-12-26에 쿠버네티스 문서와 AWS·Google 공급자 문서에서 확인했다.
"""

import base64
import binascii
import re

from lab import code_policy
from lab.code_base import PLACEHOLDER, is_secret

ANYWHERE = {"0.0.0.0/0", "::/0", "*", "internet", "any"}
PORTS = {22: "SSH", 3389: "원격 데스크톱", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 1433: "SQL Server",
         2375: "Docker", 2379: "etcd", 6443: "쿠버네티스 API", 10250: "kubelet"}
DATABASES = {3306, 5432, 6379, 27017, 9200, 11211, 1433}
FILE_STAYS = "저장소를 볼 수 있는 사람은 모두 읽을 수 있고, 지워도 기록에 남습니다."


def unknown(value):
    """템플릿이나 변수라서 파일만 보고는 알 수 없는 값."""
    return not value or "{{" in value or "$" in value or value.startswith("ENC[") or bool(PLACEHOLDER.match(value))


# ---- 쿠버네티스 ----

class Node:
    """YAML 한 조각: 글자 값, 이름이 붙은 것(items), 목록(rows)."""

    def __init__(self, line=0, value=""):
        self.line, self.value, self.items, self.rows = line, value, {}, []

    def get(self, *names):
        node = self
        for name in names:
            node = node.items.get(name) or EMPTY
        return node

    def on(self, name):
        return self.get(name).value.lower() in ("true", "yes", "on")


EMPTY = Node()
KEY = re.compile(r"""("[^"\n]{0,300}"|'[^'\n]{0,300}'|[^\s:#"'\[\]{},&*!|>][^\s:#]{0,300})\s*:(?:\s+(.*))?""")


def plain(text):
    text = text.strip()
    if text[:1] in ("'", '"'):
        end = text.find(text[0], 1)
        return text[1:end] if end > 0 else text[1:]
    return re.split(r"\s#", text, maxsplit=1)[0].strip()


def fill(node, text):
    """`[a, b]`와 `{a: b}`로 한 줄에 적은 값까지 읽는다. 겹쳐 적은 것은 읽지 않는다."""
    text = text.strip()
    if text[:1] == "[" and "]" in text:
        node.rows = [Node(node.line, plain(part)) for part in text[1:text.rindex("]")].split(",")[:200] if part.strip()]
    elif text[:1] == "{" and "}" in text and text[:2] != "{{":
        for part in text[1:text.rindex("}")].split(",")[:200]:
            name, colon, value = part.partition(":")
            if colon:
                node.items[plain(name)] = Node(node.line, plain(value))
    else:
        node.value = plain(text)[:5000]


def read_docs(text):
    """`---`로 나눈 문서마다 Node 하나. 배포 파일에 쓰이는 모양만 들여쓰기로 읽는다."""
    docs, root, stack, block = [], Node(), [], None  # stack: (들여쓰기, 목록의 칸인지, Node)
    for no, row in enumerate(text.split("\n"), 1):
        row = row[:5000].rstrip()
        body = row.lstrip(" ")
        depth = len(row) - len(body)
        if row.startswith("---"):
            docs.append(root)
            root, stack, block = Node(), [], None
            continue
        if not body or block is not None and depth > block:
            continue
        block = None
        if body[0] == "#" or body.startswith("{{"):
            continue
        for _ in range(20):
            if body != "-" and not body.startswith("- "):
                break
            while stack and (stack[-1][0] > depth or stack[-1][0] == depth and stack[-1][1]):
                stack.pop()
            node = Node(no)
            (stack[-1][2] if stack else root).rows.append(node)
            stack.append((depth, True, node))
            rest = body[1:].lstrip(" ")
            depth += len(body) - len(rest)
            body = rest
        if not body:
            continue
        while stack and stack[-1][0] >= depth:
            stack.pop()
        parent = stack[-1][2] if stack else root
        if m := KEY.fullmatch(body):
            node = Node(no)
            value = m[2] or ""
            if re.match(r"[|>][+-]?\d?\s*(?:#.*)?$", value):
                block = depth
            else:
                fill(node, value)
            parent.items.setdefault(plain(m[1]), node)
            if len(stack) < 60:
                stack.append((depth, False, node))
        elif not parent.value:
            fill(parent, body)
    docs.append(root)
    return docs


def is_kube(text):
    return bool(re.search(r"^apiVersion[ \t]*:", text, re.M) and re.search(r"^kind[ \t]*:", text, re.M))


HOST_PATHS = re.compile(r"/(?:etc|root|proc|home|boot|run|var/run|var/lib/(?:kubelet|docker|etcd|containerd))?(?:/.*)?")
SOCKET = re.compile(r"(?:docker|containerd|crio|cri-dockerd)\.sock$")
TOO_STRONG = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "CAP_SYS_ADMIN"}


def check_kube(text, out):
    todo = read_docs(text)[:500]
    while todo:
        doc = todo.pop()
        kind = doc.get("kind").value
        if kind == "List":
            todo += doc.get("items").rows[:500]
        elif kind in ("Secret", "ConfigMap"):
            check_values(doc, kind, out)
        elif kind == "ClusterRoleBinding" or kind == "RoleBinding":
            check_binding(doc, kind, out)
        elif kind in ("ClusterRole", "Role"):
            for rule in doc.get("rules").rows:
                if all("*" in [row.value for row in rule.get(name).rows] for name in ("resources", "verbs")):
                    out.add("중간", "모든 것을 할 수 있는 역할", rule.line, "이 역할을 받은 프로그램이 뚫리면 비밀 값을 모두 읽고 새 컨테이너까지 띄울 수 있습니다.", "쓰는 자원과 동작만 적습니다.",
                            'resources: ["configmaps"]\nverbs: ["get", "list"]', "access")
                else:
                    check_rule(rule, kind, out)
        elif kind == "Service":
            check_service(doc, out)
        else:
            spec = doc.get("spec")
            if kind == "CronJob":
                spec = spec.get("jobTemplate", "spec")
            if kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"):
                spec = spec.get("template", "spec")
            elif kind != "Pod":
                continue
            check_pod(spec, out)


def check_rule(rule, kind, out):
    """역할의 규칙 하나: 이름은 작아 보여도 클러스터를 넘겨주는 권한."""
    what, does = ([row.value for row in rule.get(name).rows] for name in ("resources", "verbs"))
    if "secrets" in what and {"list", "watch", "*"} & set(does) and not rule.get("resourceNames").rows:
        wide = kind == "ClusterRole"
        out.add("중간" if wide else "낮음", "비밀을 모두 읽을 수 있는 역할", next(row.line for row in rule.get("resources").rows if row.value == "secrets"),
                "`list`는 이름만 주는 것처럼 보이지만 값까지 함께 줍니다. 이 역할을 받은 앱 하나가 뚫리면 " + ("모든 네임스페이스의" if wide else "네임스페이스의 다른") + " 비밀이 함께 나갑니다.",
                "쓰는 비밀의 이름을 적고 `get`만 허락합니다. 비밀을 볼륨이나 환경 변수로 받으면 이 권한이 아예 필요 없습니다. 배포 프로그램처럼 꼭 필요한 것도 있습니다.",
                'resources: ["secrets"]\nresourceNames: ["shop"]\nverbs: ["get"]', "access")
    for row in rule.get("resources").rows:
        if row.value in ("pods/exec", "pods/attach", "nodes/proxy") and {"create", "get", "*"} & set(does):
            out.add("중간", f"다른 컨테이너에 들어갈 수 있는 권한: {row.value}", row.line, "이 역할을 받은 앱이 뚫리면 데이터베이스를 포함한 다른 컨테이너 안에서 명령을 실행할 수 있습니다.", "앱의 역할에서는 뺍니다. 사람이 고칠 때 쓰는 역할은 따로 만들어 필요한 사람에게만 줍니다.", 'resources: ["pods/log"]\nverbs: ["get"]', "access")
    for row in rule.get("verbs").rows:
        if row.value in ("escalate", "bind", "impersonate"):
            out.add("중간", f"더 큰 권한으로 올라갈 수 있는 동작: {row.value}", row.line, "자기에게 없는 권한을 스스로에게 주거나 다른 계정으로 일할 수 있습니다.", "권한을 다루는 프로그램이 아니면 뺍니다.", 'verbs: ["get", "list"]', "access")


def check_values(doc, kind, out):
    for part in ("data", "stringData"):
        for name, node in doc.get(part).items.items():
            value = node.value
            if unknown(value) or len(value) < 4 or name.endswith((".crt", ".pub")):
                continue
            if kind == "ConfigMap":
                if is_secret(name, value):
                    out.problems.secrets.add(value)
                    out.add("높음", "비밀 값을 ConfigMap에 적음", node.line, "ConfigMap은 비밀 값을 두는 곳이 아니라서 볼 수 있는 사람이 많고, 이 파일도 저장소에 남습니다.", "Secret으로 옮기고, 이미 쓴 값은 새로 바꿉니다.",
                            "kubectl create secret generic shop --from-env-file=.env", "")
                continue
            out.problems.secrets.add(value)
            if part == "data":
                try:
                    real = base64.b64decode(value, validate=True).decode().strip()
                except (binascii.Error, ValueError):
                    real = ""
                if len(real) >= 4:
                    out.problems.secrets.add(real)
            out.add("높음", "Secret의 값을 파일에 적음", node.line, "base64는 암호화가 아니라서 누구나 되돌릴 수 있습니다. " + FILE_STAYS, "파일에는 이름만 두고 값은 클러스터에서 만듭니다. 저장소에 두려면 Sealed Secrets나 SOPS로 암호화하고, 이미 올린 값은 새로 바꿉니다.",
                    "kubectl create secret generic shop --from-env-file=.env", "")


def check_binding(doc, kind, out):
    role = doc.get("roleRef", "name")
    if role.value == "cluster-admin":
        out.add("높음" if kind == "ClusterRoleBinding" else "중간", "관리자 역할(cluster-admin)을 줌", role.line, "이 계정을 쓰는 프로그램 하나만 뚫려도 클러스터 전체를 빼앗깁니다.", "필요한 동작만 적은 역할을 만들어 연결합니다.",
                "roleRef:\n  kind: Role\n  name: shop-reader", "access")
    for row in doc.get("subjects").rows:
        name = row.get("name")
        if name.value in ("system:anonymous", "system:unauthenticated", "system:authenticated"):
            out.add("높음", "로그인하지 않은 사람에게 권한을 줌" if name.value != "system:authenticated" else "로그인한 모든 계정에 권한을 줌", name.line, "API 주소에 닿기만 하면 이 권한을 쓸 수 있습니다." if name.value != "system:authenticated" else
                    "다른 앱의 계정까지 이 권한을 함께 받습니다.", "권한이 필요한 계정의 이름을 적습니다.", "subjects:\n- kind: ServiceAccount\n  name: shop\n  namespace: shop", "access")
        elif name.value == "system:serviceaccounts" or name.value.startswith("system:serviceaccounts:") and not name.value.startswith("system:serviceaccounts:kube-"):
            out.add("중간", "모든 앱의 계정에 권한을 줌", name.line, ("네임스페이스" if name.value.count(":") == 2 else "클러스터") + " 안의 모든 파드가 이 권한을 받습니다. 나중에 띄우는 것까지 포함해서, 그 가운데 가장 허술한 앱 하나가 뚫리면 권한도 넘어갑니다.",
                    "권한이 필요한 앱의 계정 하나만 적습니다.", "subjects:\n- kind: ServiceAccount\n  name: deployer\n  namespace: shop", "access")
        elif row.get("kind").value == "ServiceAccount" and name.value == "default" and row.get("namespace").value != "kube-system":
            out.add("중간", "기본 계정(default)에 권한을 줌", name.line, "계정을 따로 적지 않은 파드는 모두 이 계정을 씁니다. 상관없는 앱까지 권한을 받습니다.", "앱마다 계정을 만들고 `serviceAccountName`으로 정합니다.",
                    "subjects:\n- kind: ServiceAccount\n  name: deployer\n  namespace: shop", "access")


def check_service(doc, out):
    kind = doc.get("spec", "type")
    if kind.value not in ("NodePort", "LoadBalancer"):
        return
    if any("internal" in name or node.value.lower() == "internal" for name, node in doc.get("metadata", "annotations").items.items()):
        return
    for row in doc.get("spec", "ports").rows:
        numbers = {int(row.get(name).value) for name in ("port", "targetPort") if re.fullmatch(r"\d{1,5}", row.get(name).value)}
        if port := next(iter(sorted(numbers & (DATABASES | {2375, 2379}))), None):
            out.add("높음", f"{PORTS[port]} 포트를 클러스터 바깥에 엶", kind.line, f"`{kind.value}`는 클러스터 바깥에서도 접속됩니다. 방화벽이 막지 않으면 누구나 비밀번호를 대입해 볼 수 있습니다.",
                    "같은 클러스터의 앱만 쓰면 `ClusterIP`로 충분합니다. 잠깐 볼 때는 `kubectl port-forward`를 씁니다.", "type: ClusterIP", "access")


def check_pod(spec, out):
    for name in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.on(name):
            out.add("중간", "서버와 나누지 않음", spec.get(name).line, "네트워크나 프로그램 목록을 서버와 함께 써서, 서버 안에서만 여는 서비스에도 닿습니다.", "이 줄을 지웁니다. 로그 수집기처럼 꼭 필요한 것만 남깁니다.", f"{name}: false", "")
    for row in spec.get("volumes").rows:
        path = row.get("hostPath", "path")
        if SOCKET.search(path.value):
            out.add("높음", "컨테이너를 조종하는 소켓을 넘김", path.line, "이 컨테이너가 뚫리면 서버의 다른 컨테이너를 마음대로 만들고, 서버의 파일까지 읽습니다.", "이 볼륨을 뺍니다. 이미지를 만들려면 BuildKit처럼 소켓이 필요 없는 도구를 씁니다.", "volumes:\n- name: work\n  emptyDir: {}", "")
        elif path.value and HOST_PATHS.fullmatch(path.value):
            out.add("중간", "서버의 시스템 폴더를 넘김", path.line, "컨테이너가 뚫리면 서버의 설정과 키를 읽거나 바꿀 수 있습니다.", "앱의 자료는 PersistentVolumeClaim에 둡니다. 꼭 필요하면 좁은 폴더를 읽기 전용으로 넘깁니다.",
                    "volumes:\n- name: data\n  persistentVolumeClaim:\n    claimName: shop-data", "")
    boxes = [box for name in ("initContainers", "containers") for box in spec.get(name).rows]
    weak = []
    for box in boxes:
        own, shared = box.get("securityContext"), spec.get("securityContext")
        if own.on("privileged"):
            out.add("높음", "컨테이너에 모든 권한을 줌", own.get("privileged").line, "컨테이너가 뚫리면 서버까지 바로 넘어갑니다.", "이 줄을 지우고, 꼭 필요한 권한만 더합니다.",
                    'securityContext:\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: ["ALL"]', "")
        for cap in own.get("capabilities", "add").rows:
            if cap.value.upper() in TOO_STRONG:
                out.add("높음", f"너무 큰 권한을 더함: {cap.value}", cap.line, "이 권한이 있으면 컨테이너 밖으로 나가는 길이 생깁니다.", "모두 빼고 필요한 것만 더합니다.", 'capabilities:\n  drop: ["ALL"]\n  add: ["NET_BIND_SERVICE"]', "")
        user = own.get("runAsUser") if own.get("runAsUser").value else shared.get("runAsUser")
        not_root = own.on("runAsNonRoot") or shared.on("runAsNonRoot") and own.get("runAsNonRoot").value != "false" or user.value not in ("", "0")
        if not own.on("privileged") and not (not_root and own.get("allowPrivilegeEscalation").value == "false"):
            weak.append((box, not_root, own))
        image = box.get("image")
        if image.value and not unknown(image.value) and "@" not in image.value and image.value.rpartition("/")[2].partition(":")[2] in ("", "latest"):
            out.add("낮음", "버전을 정하지 않은 이미지", image.line, "받을 때마다 내용이 달라질 수 있어, 어떤 취약점이 들어 있는지 알 수 없습니다.", "버전을 적고, 새 버전이 나오면 바꿉니다.",
                    f"image: {image.value.removesuffix(':latest')}:<버전>", "")
        for row in box.get("env").rows:
            name, value = row.get("name").value, row.get("value")
            if not unknown(value.value) and is_secret(name, value.value):
                out.problems.secrets.add(value.value)
                out.add("높음", "비밀 값을 배포 파일에 적음", value.line, FILE_STAYS, "Secret에 두고 이름으로 가져옵니다. 이미 올린 값은 새로 바꿉니다.",
                        f"- name: {name}\n  valueFrom:\n    secretKeyRef:\n      name: shop\n      key: {name.lower()}", "")
    if weak:
        box, not_root, own = weak[0]
        name = box.get("name").value[:60]
        name = name if not unknown(name) else "컨테이너"
        more = f" 외 {len(weak) - 1}개" if len(weak) > 1 else ""
        why = ([] if not_root else ["이미지가 관리자(root)로 만들어졌으면 그대로 관리자로 돌아갑니다."]) + (
            [] if own.get("allowPrivilegeEscalation").value == "false" else ["`allowPrivilegeEscalation`은 적지 않으면 켜져 있어, 안에서 권한을 더 얻을 수 있습니다."])
        out.add("낮음", f"컨테이너의 권한을 줄이지 않음: {name}{more}", box.line, " ".join(why), "일반 사용자로 돌리고 권한을 더 얻지 못하게 막습니다. 이미지가 root로만 돌아가면 이미지부터 고쳐야 합니다.",
                "securityContext:\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: [\"ALL\"]", "")


# ---- Terraform ----

class Block:
    """`resource "종류" "이름" { ... }` 한 덩어리. 값은 적힌 글자 그대로 둔다."""

    def __init__(self, line, words):
        self.line, self.words, self.values, self.blocks = line, words, {}, []

    def text(self, name):
        return self.values.get(name, ("", self.line))[0]

    def at(self, name):
        return self.values.get(name, ("", self.line))[1]

    def on(self, name):
        return self.text(name).strip('"').lower() == "true"

    def off(self, name):
        return self.text(name).strip('"').lower() == "false"

    def inside(self, *names):
        return [b for b in self.blocks if b.words[0] in names or b.words[0] == "dynamic" and len(b.words) > 1 and b.words[1] in names]


OPEN = re.compile(r"""([\w-]{1,100})((?:\s+"[^"\n]{0,200}"|\s+[\w-]{1,100})*)\s*\{(.*)""")
SET = re.compile(r"""("[^"\n]{1,200}"|[\w.-]{1,200})\s*=(?![=>])\s*(.*)""")
HEREDOC = re.compile(r"<<[-~]?\s*\"?(\w{1,60})\"?\s*$")
WORDS = re.compile(r'"((?:[^"\\\n]|\\.){0,300})"')


def strip_comment(row):
    """글자 밖의 `#`와 `//`부터 지운다."""
    if "#" not in row and "//" not in row:
        return row
    quoted, at = False, 0
    while at < len(row):
        sign = row[at]
        if quoted:
            if sign == "\\":
                at += 1
            elif sign == '"':
                quoted = False
        elif sign == '"':
            quoted = True
        elif sign == "#" or row.startswith("//", at):
            return row[:at]
        at += 1
    return row


def balance(row):
    row = WORDS.sub("", row)
    return sum(row.count(sign) for sign in "[{(") - sum(row.count(sign) for sign in "]})")


def read_terraform(text):
    top = Block(1, [""])
    stack, open_value, heredoc, comment = [top], None, None, False
    for no, row in enumerate(text.split("\n"), 1):
        row = row[:5000]
        if heredoc:
            if row.strip() == heredoc[0]:
                block, name, line, rows = heredoc[1:]
                block.values[name] = ("\n".join(rows)[:50_000], line)
                heredoc = None
            else:
                heredoc[4].append(row)
            continue
        if comment:
            comment = "*/" not in row
            continue
        if row.lstrip().startswith("/*"):
            comment = "*/" not in row
            continue
        row = strip_comment(row).strip()
        if not row:
            if open_value:
                open_value[3].append("")  # 줄 번호를 지킨다
            continue
        if open_value:
            block, name, line, rows, depth = open_value
            rows.append(row)
            depth += balance(row)
            open_value = (block, name, line, rows, depth) if depth > 0 else None
            if depth <= 0:
                block.values[name] = ("\n".join(rows)[:50_000], line)
            continue
        if m := SET.fullmatch(row):
            name, value = m[1].strip('"'), m[2]
            if h := HEREDOC.search(value):
                heredoc = (h[1], stack[-1], name, no, [""])  # 글은 다음 줄부터 시작한다
            elif (depth := balance(value)) > 0:
                open_value = (stack[-1], name, no, [value], depth)
            else:
                stack[-1].values[name] = (value, no)
        elif m := OPEN.fullmatch(row):
            block = Block(no, [m[1], *(a or b for a, b in re.findall(r'"([^"]*)"|([\w-]+)', m[2]))])
            stack[-1].blocks.append(block)
            rest = m[3].strip()
            if rest.endswith("}"):
                if n := SET.fullmatch(rest[:-1].strip()):
                    block.values[n[1].strip('"')] = (n[2].strip(), no)
            elif len(stack) < 40:
                stack.append(block)
        elif row[0] == "}" and len(stack) > 1:
            stack.pop()
    return top


def is_terraform(text):
    return bool(re.search(r"""^(?:(?:resource|data)[ \t]+"?[\w-]{1,100}"?[ \t]+"?[\w-]{1,100}"?|(?:provider|module|variable|output)[ \t]+"?[\w-]{1,100}"?|terraform|locals)[ \t]*\{""", text, re.M))


def strings(value):
    return [m.lower() for m in WORDS.findall(value)]


def ports_of(low, high):
    m, n = re.fullmatch(r'"?(\d{1,5})"?', low.strip()), re.fullmatch(r'"?(\d{1,5})"?', high.strip())
    return (int(m[1]), int(n[1])) if m and n else None


def add_open(out, line, reach, good):
    """reach: (시작 포트, 끝 포트). 웹처럼 누구나 와야 하는 포트는 알리지 않는다."""
    low, high = reach
    if high - low > 1000 or (low, high) == (0, 0):
        out.add("높음", "모든 곳에 포트를 거의 다 엶", line, "인터넷의 누구나 이 서버의 프로그램에 하나씩 접속해 볼 수 있습니다. 데이터베이스나 관리 화면까지 보입니다.", "쓰는 포트만 적고, 관리용 포트는 내 주소에서만 열어 둡니다.", good, "access")
    elif port := next((p for p in PORTS if low <= p <= high), None):
        out.add("높음", f"{PORTS[port]} 포트를 모든 곳에 엶", line, "인터넷의 누구나 접속해 비밀번호를 대입하거나, 새로 나온 취약점을 써 볼 수 있습니다. 이런 포트는 열자마자 자동으로 찾아다니는 접속이 옵니다.",
                "내 주소나 앱 서버의 보안 그룹에서만 열어 둡니다.", good, "access")


def check_terraform(text, out):
    top = read_terraform(text)
    for name, (value, line) in top.values.items():  # .tfvars
        add_literal(out, name, value, line)
    todo = [(block, "") for block in top.blocks]
    while todo:
        block, above = todo.pop()
        kind = block.words[1] if block.words[0] in ("resource", "data") and len(block.words) > 1 else ""
        todo += [(inner, kind or above) for inner in block.blocks]
        if block.words[0] == "variable" and len(block.words) > 1:
            add_literal(out, block.words[1], block.text("default"), block.at("default"))
        for name, (value, line) in block.values.items():
            add_literal(out, name, value, line)
        check_network(kind, block, out)
        check_storage(kind, block, out)
        check_rights(kind or above, block, out)
        check_launch(block, out)


def add_literal(out, name, value, line):
    m = re.fullmatch(r'"((?:[^"\\]|\\.){1,500})"', value.strip())
    if m and not unknown(m[1]) and name not in ("secret_id", "secret_name", "token_type", "password_policy") and is_secret(name, m[1]) and not re.match(r"(?:arn:|/|https?://)", m[1]):
        out.problems.secrets.add(m[1])
        out.add("높음", f"비밀 값을 배포 파일에 적음: {name[:60]}", line, FILE_STAYS, "변수로 받고 값은 환경 변수(`TF_VAR_...`)나 비밀 보관소에서 넣습니다. 이미 올린 값은 새로 바꿉니다. 상태 파일(tfstate)에도 값이 남으므로 저장소에 올리지 않습니다.",
                'variable "db_password" {\n  type      = string\n  sensitive = true\n}\n\npassword = var.db_password', "")


LAUNCH = {"user_data", "user_data_base64", "user_data_raw", "custom_data", "metadata_startup_script", "startup-script", "startup_script"}
SECRET_WORD = r"(?:password|passwd|secret|token|api_?key|private_?key|access_?key)"
# 스크립트에 끼워 넣는 비밀 변수. 비밀 보관소에서 찾을 이름(secret_id, secret_arn)은 값이 아니다
GIVEN = re.compile(rf"(?i)(?<![\w.])(?:(?:var|local)\.\w{{0,60}}{SECRET_WORD}(?!\w{{0,20}}_?(?:id|ids|arn|arns|name|names|path|version|enabled|length|key_id)\b)\w{{0,20}}|random_password\.[\w-]{{1,60}}(?:\[[^\]\n]{{0,40}}\])?\.result|(?:data\.)?aws_secretsmanager_secret_version\.[\w-]{{1,60}}\.secret_string|(?:data\.)?aws_ssm_parameter\.[\w-]{{1,60}}\.value|tls_private_key\.[\w-]{{1,60}}\.private_key_\w{{1,20}}|aws_iam_access_key\.[\w-]{{1,60}}\.secret)")
WRITTEN = re.compile(rf"(?i)(?:^|[\s;\"'])(?:export\s{{1,3}}|-e\s{{1,3}})?([a-z_]{{0,40}}{SECRET_WORD}[a-z_]{{0,20}})=[\"']?([^\s\"'$<{{}}]{{6,200}})")


def given_value(name, value):
    """실행 환경에 넣는 비밀 값인가. `SLACK_TOKEN`처럼 토큰으로 끝나는 이름은 값의 모양까지 본다."""
    return is_secret(name, value) or bool(re.search(r"(?i)token$", name) and re.fullmatch(r"(?=[^\d\s]{0,300}\d)(?=[^A-Za-z\s]{0,300}[A-Za-z])[^\s:/]{16,300}", value))


def check_launch(block, out):
    """서버를 켤 때 넘기는 스크립트(user_data)에 든 비밀 값. 한 덩어리에 한 번만 알린다."""
    for name in LAUNCH & set(block.values):
        value, line = block.values[name]
        for no, row in enumerate(value.split("\n"), line):
            row = row[:2000]
            if row.lstrip().startswith(("#", "//")) or "secretsmanager get-secret-value" in row or re.search(r"\?[^:]{0,200}:", row) and "${" not in row:
                continue
            given = GIVEN.search(row)
            written = next((m for m in WRITTEN.finditer(row) if not unknown(m[2]) and given_value(m[1], m[2])), None)
            if written:
                out.problems.secrets.add(written[2])
            if given or written:
                out.add("높음" if written else "중간", "서버를 켤 때 넘기는 스크립트에 비밀 값이 들어감", no,
                        "이 스크립트는 암호화되지 않습니다. **그 서버 안에서 도는 모든 프로그램**이 `169.254.169.254`에서 읽을 수 있습니다. AWS에서 예전 방식(IMDSv1)을 막지 않았다면 웹의 SSRF 하나로도 새어 나갑니다. 클라우드 콘솔에서 서버를 보기만 하는 사람과 상태 파일(tfstate)에도 보입니다.",
                        "스크립트에는 값 대신 **어디서 읽을지만** 적습니다. 서버에 비밀 하나만 읽는 역할을 주고, 켜질 때 비밀 보관소에서 읽습니다. 이미 넘긴 값은 새로 만듭니다.",
                        'user_data = <<-EOF\n  #!/bin/bash\n  DB_PASSWORD=$(aws secretsmanager get-secret-value --secret-id shop/db --query SecretString --output text)\nEOF', "ssrf")
                return


AWS_FIX = 'ingress {\n  from_port   = 22\n  to_port     = 22\n  protocol    = "tcp"\n  cidr_blocks = ["203.0.113.10/32"]   # 내 주소\n}'


def check_network(kind, block, out):
    rules = []
    if kind in ("aws_security_group", "aws_default_security_group"):
        rules = [(b, "cidr_blocks", "ipv6_cidr_blocks", "protocol") for b in block.inside("ingress")]
    elif kind == "aws_security_group_rule" and strings(block.text("type")) == ["ingress"]:
        rules = [(block, "cidr_blocks", "ipv6_cidr_blocks", "protocol")]
    elif kind == "aws_vpc_security_group_ingress_rule":
        rules = [(block, "cidr_ipv4", "cidr_ipv6", "ip_protocol")]
    for rule, four, six, protocol in rules:
        where = next((name for name in (four, six) if ANYWHERE & set(strings(rule.text(name)))), None)
        if where and strings(rule.text(protocol)) not in (["icmp"], ["icmpv6"]):
            reach = (0, 65535) if rule.text(protocol).strip('" ').lower() in ("-1", "all") else ports_of(rule.text("from_port"), rule.text("to_port"))
            if reach:
                add_open(out, rule.at(where), reach, AWS_FIX)
    if kind == "google_compute_firewall" and ANYWHERE & set(strings(block.text("source_ranges"))) and "EGRESS" not in block.text("direction") and not block.on("disabled"):
        for allow in block.inside("allow"):
            protocol = strings(allow.text("protocol"))
            spans = [part.split("-") for part in strings(allow.text("ports"))]
            reaches = [ports_of(span[0], span[-1]) for span in spans] or [(0, 65535) if protocol in (["tcp"], ["all"], ["udp"]) and not allow.text("ports") else None]
            for reach in reaches:
                if reach:
                    add_open(out, allow.at("ports") if "ports" in allow.values else allow.line, reach, 'source_ranges = ["203.0.113.10/32"]   # 내 주소')
    azure = [block] if kind == "azurerm_network_security_rule" else block.inside("security_rule") if kind == "azurerm_network_security_group" else []
    for rule in azure:
        if strings(rule.text("access")) != ["allow"] or strings(rule.text("direction")) != ["inbound"]:
            continue
        where = next((name for name in ("source_address_prefix", "source_address_prefixes") if ANYWHERE & set(strings(rule.text(name)))), None)
        for part in strings(rule.text("destination_port_range") + " " + rule.text("destination_port_ranges")) if where else ():
            span = part.split("-")
            if reach := (0, 65535) if part == "*" else ports_of(span[0], span[-1]):
                add_open(out, rule.at(where), reach, 'source_address_prefix = "203.0.113.10/32"   # 내 주소')


def check_storage(kind, block, out):
    if kind in ("aws_s3_bucket", "aws_s3_bucket_acl") and (acl := strings(block.text("acl"))) and acl[0] in ("public-read", "public-read-write", "authenticated-read"):
        out.add("높음", "저장소(S3)를 누구나 볼 수 있음" if "write" not in acl[0] else "저장소(S3)에 누구나 쓸 수 있음", block.at("acl"), "주소만 알면 안의 파일을 모두 내려받을 수 있습니다. 백업이나 개인정보가 이렇게 새는 일이 많습니다.",
                "비공개로 두고, 공개할 파일은 CloudFront 같은 앞단으로만 내보냅니다.", 'acl = "private"', "access")
    if kind == "aws_s3_bucket_public_access_block":
        weak = [name for name in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets") if block.off(name) or name not in block.values]
        if weak:
            out.add("중간", "저장소(S3)의 공개 막기를 다 켜지 않음", block.at(weak[0]), f"`{weak[0]}`가 꺼져 있습니다. 적지 않아도 꺼집니다. 나중에 누군가 실수로 공개해도 막아 주지 못합니다.", "네 가지를 모두 켭니다.",
                    "block_public_acls       = true\nblock_public_policy     = true\nignore_public_acls      = true\nrestrict_public_buckets = true", "access")
    if kind.startswith("google_storage_bucket") and any(word in ("allusers", "allauthenticatedusers") for name in ("member", "members", "entity", "role_entity") for word in strings(block.text(name).lower().replace(":", '"'))):
        name = next(n for n in ("member", "members", "entity", "role_entity") if n in block.values)
        out.add("높음", "저장소를 누구나 볼 수 있음", block.at(name), "주소만 알면 안의 파일을 모두 내려받을 수 있습니다.", "읽을 계정만 적습니다.", 'member = "serviceAccount:shop@PROJECT.iam.gserviceaccount.com"', "access")
    if block.on("publicly_accessible") and kind.startswith("aws_"):
        out.add("높음", "데이터베이스에 바깥 주소를 줌", block.at("publicly_accessible"), "인터넷에서 닿을 수 있는 주소가 생깁니다. 보안 그룹을 한 번만 잘못 열어도 누구나 접속합니다.", "끄고, 앱과 같은 내부 네트워크에서만 접속합니다.", "publicly_accessible = false", "access")
    if kind in ("aws_db_instance", "aws_ebs_volume", "aws_efs_file_system"):
        name = "storage_encrypted" if kind == "aws_db_instance" else "encrypted"
        copied = any(n in block.values for n in ("replicate_source_db", "snapshot_identifier", "snapshot_id"))
        if block.off(name) or name not in block.values and not copied:
            out.add("낮음", "저장한 자료를 암호화하지 않음", block.at(name), f"`{name}`을 적지 않으면 꺼진 것으로 봅니다. 디스크나 스냅샷이 새어 나가면 그대로 읽힙니다.", "켭니다. 데이터베이스는 만든 뒤에 바꿀 수 없어, 암호화한 스냅샷으로 옮겨야 합니다." if "db" in kind else "켭니다. 만든 뒤에 바꾸면 새로 만들어집니다.", f"{name} = true", "storage")
    if block.words[0] == "metadata_options" and strings(block.text("http_tokens")) == ["optional"]:
        out.add("중간", "서버 정보 주소를 토큰 없이 열어 줌", block.at("http_tokens"), "앱에 SSRF가 있으면 `169.254.169.254`에서 서버의 권한 열쇠를 읽어 갈 수 있습니다. 토큰을 요구하면(IMDSv2) 단순한 SSRF로는 읽지 못합니다.", "토큰을 요구합니다.", 'metadata_options {\n  http_tokens = "required"\n}', "ssrf")


def statements(value):
    """정책 글에서 `{ ... Effect ... }` 하나씩: (글, 몇 줄째인지). 안쪽에 겹친 묶음은 바깥 것에 넣는다."""
    starts = [m.start() for m in re.finditer(r'"?\bEffect"?\s*[:=]', value)][:200]
    found, seen = [], -1
    for at in starts:
        depth, begin = 0, at
        while begin > max(0, at - 5000):
            begin -= 1
            depth += {"}": 1, "{": -1}.get(value[begin], 0)
            if depth < 0:
                break
        depth, end = 1, begin + 1
        while end < min(len(value), begin + 8000) and depth:
            depth += {"{": 1, "}": -1}.get(value[end], 0)
            end += 1
        if begin != seen:
            found.append((value[begin:end], value.count("\n", 0, begin)))
            seen = begin
    return found


DOCUMENT = {"actions": "action", "not_actions": "notaction", "resources": "resource", "not_resources": "notresource"}


def from_block(block):
    """`aws_iam_policy_document`의 statement를 JSON 정책과 같은 모양으로 바꾼다."""
    def node(name, value=None, line=0):
        made = code_policy.Node(line or block.at(name))
        made.rows = [code_policy.Node(made.line, word) for word in WORDS.findall(value if value is not None else block.text(name))]
        return made
    top = code_policy.Node(block.line)
    top.items["effect"] = code_policy.Node(block.line, "Deny" if strings(block.text("effect")) == ["deny"] else "Allow")  # 적지 않으면 허락이다
    top.items.update({new: node(old) for old, new in DOCUMENT.items() if old in block.values})
    for old, new in (("principals", "principal"), ("not_principals", "notprincipal")):
        for who in block.inside(old):
            kind = "".join(WORDS.findall(who.text("type"))[:1]).lower()
            top.items.setdefault(new, code_policy.Node(who.line)).items["aws" if kind == "*" else kind] = node("", who.text("identifiers"), who.at("identifiers"))
    for n, test in enumerate(block.inside("condition")):
        kind = top.items.setdefault("condition", code_policy.Node(test.line)).items.setdefault(str(n), code_policy.Node(test.line))
        kind.items["".join(strings(test.text("variable"))[:1])] = node("", test.text("values"), test.at("values"))
    return top


def check_rights(kind, block, out):
    if kind == "aws_iam_policy_document" and any(inner.words[0] == "statement" for inner in block.blocks):
        code_policy.check_rules([from_block(inner) for inner in block.blocks if inner.words[0] == "statement"], out, "hcl")
    if not kind.startswith("aws_"):
        return
    for name in ("policy", "assume_role_policy", "access_policies", "container_definitions"):
        value, line = block.values.get(name, ("", 0))
        found = []
        for part, row in statements(value) if "Effect" in value else ():
            try:
                found.append(code_policy.read(part, line + row))
            except ValueError:
                continue  # 함수나 조건을 섞어 적은 문장
        code_policy.check_rules(found, out, "hcl" if "jsonencode" in value else "json")
    if kind == "aws_iam_role_policy_attachment" and "policy/AdministratorAccess" in block.text("policy_arn"):
        out.add("높음", "모든 것을 할 수 있는 권한", block.at("policy_arn"), "이 권한을 가진 열쇠 하나가 새면 계정 전체를 빼앗깁니다.", "쓰는 동작과 자원만 적은 정책을 만들어 붙입니다.",
                'policy_arn = aws_iam_policy.shop.arn', "access")
