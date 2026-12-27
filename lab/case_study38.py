"""사고 조사 연습의 서른여덟 번째 사건: 파일 내려받기의 구멍으로 파드 안의 열쇠를 읽고, 바깥에서 클러스터를 다루었다."""

from lab.audit_log import kube_row

THIEF, NODE, OFFICE = "203.0.113.59", "10.0.4.12", "192.0.2.15"
WEB = "system:serviceaccount:shop:web"
TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"
UP = "..%2f" * 5


def _web(ip, at, ask, code, size):
    return f'{ip} - - [08/Nov/2027:{at} +0900] "GET {ask} HTTP/1.1" {code} {size} "-" "Mozilla/5.0"'


WEBLOG = "\n".join([
    _web("198.51.100.7", "23:02:15", "/manuals?name=mixer.pdf", 200, 88214), _web("198.51.100.52", "23:09:40", "/items/8", 200, 5120),
    _web(THIEF, "23:20:03", "/manuals?name=mixer.pdf", 200, 88214), _web(THIEF, "23:21:44", "/manuals?name=..%2fmixer.pdf", 404, 41), _web(THIEF, "23:22:10", f"/manuals?name={UP}etc%2fpasswd", 200, 922),
    _web(THIEF, "23:24:37", f"/manuals?name={UP[:-3]}{TOKEN.replace('/', '%2f')}", 200, 1163), _web(THIEF, "23:25:02", f"/manuals?name={UP[:-3]}{TOKEN.replace('/', '%2f').replace('token', 'namespace')}", 200, 4),
    _web("198.51.100.7", "23:40:11", "/items/8", 200, 5120)]) + "\n"


def _audit():
    day = "2027-11-08T14"
    rows = [kube_row("2027-11-08T01:10:22", "mina", OFFICE, "patch", "deployments", "shop", "web", body={"spec": {"template": {"spec": {"containers": [{"name": "web", "image": "registry.example/web:88"}]}}}}),
            kube_row(f"{day}:00:05", "system:serviceaccount:kube-system:generic-garbage-collector", NODE, "list", "secrets", "", "")]
    rows += [kube_row(f"{day}:{at}", WEB, THIEF, "list", kind, space, code=code) for at, kind, space, code in [
        ("31:07", "nodes", "", 403), ("31:12", "namespaces", "", 403), ("31:20", "secrets", "", 403), ("31:58", "secrets", "shop", 200), ("32:30", "pods", "shop", 200)]]
    rows += [kube_row(f"{day}:36:41", WEB, THIEF, "create", "pods/exec", "shop", "orders-db-0", 101, command=("pg_dump", "shop")), kube_row(f"{day}:52:09", WEB, THIEF, "create", "pods", "shop", "helper", 403)]
    return "\n".join(rows) + "\n"


AUDIT = _audit()
RIGHTS = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: deploy-helper
  namespace: shop
rules:
- apiGroups: ["apps"]
  resources: ["deployments"]
  verbs: ["get", "list", "patch"]
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "list"]
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get", "list"]
- apiGroups: [""]
  resources: ["pods/exec"]
  verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: deploy-helper
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: deploy-helper
subjects:
- kind: Group
  apiGroup: rbac.authorization.k8s.io
  name: system:serviceaccounts:shop
"""
CODE = '''\
import os

from flask import Flask, abort, request, send_file

app = Flask(__name__)
MANUALS = "/srv/app/data/files/manuals"


@app.get("/manuals")
def manual():
    name = request.args.get("name", "")
    path = os.path.join(MANUALS, name)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path)
'''
CLUES = [
    ("단서 1. 웹 접속 기록", "8일 밤의 기록입니다. 시각은 한국 시각이고, 줄 끝의 숫자는 응답 코드와 보낸 크기입니다. `%2f`는 `/`입니다.", WEBLOG, "log_checker"),
    ("단서 2. 쿠버네티스의 감사 기록", f"API 서버가 남긴 기록입니다. 시각은 UTC입니다. 회사의 주소는 `{OFFICE}`, 노드의 주소는 `10.0.4.0/24`이고, API 서버는 인터넷에서도 닿습니다.", AUDIT, "audit_log"),
    ("단서 3. 권한 파일", "석 달 전에 배포 프로그램을 들이면서 만든 역할과 연결입니다.", RIGHTS, "code_checker"),
    ("단서 4. 설명서를 내려받는 코드", "`web` 파드에서 도는 쇼핑몰의 일부입니다.", CODE, "code_checker"),
]
QUESTIONS = [
    ("공격자가 읽은 파일 가운데 클러스터의 열쇠였던 것의 이름은? (폴더는 빼고)", ["token"], f"단서 1에서 `{THIEF}`가 `serviceaccount` 폴더에서 읽은 것을 보세요.", "쿠버네티스는 파드마다 서비스 계정의 토큰을 파일로 넣어 줍니다. 앱이 읽을 수 있는 파일이면 앱의 구멍으로도 읽힙니다."),
    ("그 구멍을 만든 줄은 코드의 몇 번째 줄?", ["15", "15행", "15번째"], "단서 4를 도구로 살펴보세요. 파일을 실제로 내보내는 줄입니다.", "`os.path.join`은 `..`을 지우지 않습니다. `send_from_directory(MANUALS, name)`이면 폴더 밖의 이름에 404로 답합니다."),
    ("공격자가 그 열쇠를 처음 쓴 때는 한국 시각으로 몇 시 몇 분? (예: 09:05)", ["23:31", "23시 31분", "오후 11시 31분", "23시31분"], "단서 2의 시각은 UTC라 9시간을 더해야 단서 1과 이어집니다.", "열쇠를 읽은 지 7분 만입니다. 시간대를 맞추지 않으면 열쇠를 훔치기 9시간 전에 쓴 것처럼 보입니다."),
    ("이 열쇠의 주인인 서비스 계정의 이름은?", ["web", WEB, "shop:web"], "단서 2에서 바깥 주소를 쓴 계정을 보세요. `system:serviceaccount:네임스페이스:이름`의 모양입니다.", "파드 안에서만 쓰여야 할 계정이 회사도 노드도 아닌 주소에서 나타났습니다. 이것 하나만으로도 알림을 보낼 만합니다."),
    ("웹 서버의 계정이 비밀을 읽을 수 있었던 까닭은 권한을 받은 이름에 있습니다. 그 이름은?", ["system:serviceaccounts:shop"], "단서 3의 `subjects`를 보세요. 단서 2의 계정과 닮았지만 글자 하나가 다릅니다.", "`s`가 붙으면 계정 하나가 아니라 `shop` 안의 모든 계정입니다. 배포 프로그램에만 주려던 권한을 웹 서버도 받았습니다."),
    ("공격자가 자료를 꺼내려고 들어간 파드의 이름은?", ["orders-db-0"], "단서 2에서 `pods/exec`를 찾으세요.", "비밀에서 읽은 비밀번호를 쓸 필요도 없이, 데이터베이스의 컨테이너 안에서 바로 명령을 실행했습니다."),
    ("그 안에서 실행한 프로그램은?", ["pg_dump"], "같은 줄의 주소에 `command=`로 적혀 있습니다.", "데이터베이스를 통째로 내려받는 프로그램입니다. 접속은 API 서버를 거쳤으므로 데이터베이스의 방화벽은 아무것도 보지 못했습니다."),
]
STORY = [("석 달 전", "배포 프로그램의 권한을 `shop` 안의 모든 서비스 계정에 줍니다."), ("11월 8일 23:22", "공격자가 설명서를 내려받는 주소로 서버의 파일을 읽습니다."), ("23:24", "파드 안에 놓인 서비스 계정의 토큰을 읽습니다."),
         ("23:31", "그 토큰으로 바깥에서 API 서버에 말을 걸어 할 수 있는 일을 더듬습니다. 클러스터 전체는 막히고 `shop`은 열립니다."), ("23:36", "데이터베이스 파드에 들어가 주문을 통째로 내려받습니다."), ("23:52", "새 파드를 만들려다 거절당합니다."), ("11월 9일", "담당자가 감사 기록에서 모르는 주소를 발견합니다.")]
TODO = ["`web` 서비스 계정을 지웠다 다시 만들어 나간 토큰을 못 쓰게 합니다. API 서버에 닿을 수 있는 주소도 회사와 배포 서버로 좁힙니다.", "권한 연결을 지우고 `deployer` 계정 하나에만 다시 줍니다. 역할에서 `pods/exec`와 비밀의 `list`를 뺍니다.", "`shop` 네임스페이스의 비밀을 모두 새로 만듭니다. 목록을 읽었으므로 값도 모두 나갔습니다.",
        "내려받기는 `send_from_directory`로 바꾸고, 같은 모양이 다른 곳에도 있는지 코드를 검사합니다.", "API를 쓰지 않는 파드는 `automountServiceAccountToken: false`로 두어 열쇠를 아예 넣지 않습니다.", "주문한 회원의 정보가 나갔으므로 사고 대응 순서의 신고 기한을 확인합니다. 바깥 주소에서 서비스 계정이 쓰이면 알리게 합니다."]
