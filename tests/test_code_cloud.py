"""쿠버네티스 YAML과 Terraform 검사."""

import base64
import random
import time

import pytest

from lab.code_check import check_code, guess_lang
from lab.code_cloud import read_docs, read_terraform

SAFE_BOX = """securityContext:
        runAsNonRoot: true
        allowPrivilegeEscalation: false"""
APP = """# 쇼핑몰
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  template:
    spec:
      POD
      containers:
      - name: web
        image: shop:1.2
        BOX
"""


def app(pod="hostNetwork: false", box=""):
    return APP.replace("POD", pod).replace("BOX", (SAFE_BOX.replace("\n", "\n  ") + ("\n        " + box if box else "")))


def found(text, name="a.yaml"):
    result = check_code(text, name)
    assert result.lang == "deploy" and not result.error
    return [(i.severity, i.title, i.line) for i in result.issues]


def test_safe_workload():
    assert not found(app())
    assert found(APP.replace("POD", "").replace("BOX", "")) == [("낮음", "컨테이너의 권한을 줄이지 않음: web", 11)]
    # 파드 전체에 적은 값도 함께 본다
    pod = "securityContext:\n        runAsUser: 1000"
    assert not found(APP.replace("POD", pod).replace("BOX", "securityContext: {allowPrivilegeEscalation: false}"))
    assert found(APP.replace("POD", pod).replace("BOX", "securityContext: {allowPrivilegeEscalation: false, runAsUser: 0}"))


@pytest.mark.parametrize("pod, box, expected", [
    ("hostPID: true", "", ("중간", "서버와 나누지 않음", 9)),
    ("volumes:\n      - name: a\n        hostPath:\n          path: /var/run/docker.sock", "", ("높음", "컨테이너를 조종하는 소켓을 넘김", 12)),
    ("volumes:\n        - name: a\n          hostPath: {path: /etc}", "", ("중간", "서버의 시스템 폴더를 넘김", 11)),
    ("volumes:\n      - name: a\n        hostPath:\n          path: /data/shop", "", None),
    ("hostNetwork: false", "env:\n        - name: DB_PASSWORD\n          value: \"Zq7CanaryX9k2\"", ("높음", "비밀 값을 배포 파일에 적음", 18)),
    ("hostNetwork: false", "env:\n        - name: DB_PASSWORD\n          valueFrom:\n            secretKeyRef: {name: shop, key: db}", None),
    ("hostNetwork: false", "env:\n        - name: DB_PASSWORD\n          value: {{ .Values.password }}", None),
])
def test_workload(pod, box, expected):
    text = app(pod, box)
    assert found(text) == ([expected] if expected else [])
    assert "Zq7CanaryX9k2" not in str(check_code(text, "a.yaml"))


def test_containers_are_seen_one_by_one():
    text = app() + "      - name: helper\n        image: helper\n        securityContext:\n          privileged: true\n"
    assert found(text) == [("높음", "컨테이너에 모든 권한을 줌", 19), ("낮음", "버전을 정하지 않은 이미지", 17)]
    caps = app(box="").replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: false\n          capabilities:\n            add: [\"SYS_ADMIN\", \"NET_BIND_SERVICE\"]")
    assert [title for _s, title, _l in found(caps)] == ["너무 큰 권한을 더함: SYS_ADMIN"]


def test_other_kinds():
    cron = "apiVersion: batch/v1\nkind: CronJob\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          hostNetwork: true\n"
    assert found(cron) == [("중간", "서버와 나누지 않음", 8)]
    listed = "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n  spec:\n    hostIPC: true\n"
    assert found(listed) == [("중간", "서버와 나누지 않음", 7)]
    bind = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nroleRef:\n  kind: ClusterRole\n  name: {}\nsubjects:\n- kind: User\n  name: {}\n"
    assert not found(bind.format("view", "kim"))
    assert found(bind.format("cluster-admin", "kim")) == [("높음", "관리자 역할(cluster-admin)을 줌", 5)]
    assert found(bind.format("view", "system:anonymous")) == [("높음", "로그인하지 않은 사람에게 권한을 줌", 8)]
    role = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n- apiGroups: ['*']\n  resources: ['*']\n  verbs: {}\n"
    assert found(role.format("['*']")) and not found(role.format("[get, list]"))
    service = "apiVersion: v1\nkind: Service\nspec:\n  type: {}\n  ports:\n  - port: {}\n"
    assert found(service.format("NodePort", 5432)) == [("높음", "PostgreSQL 포트를 클러스터 바깥에 엶", 4)]
    assert not found(service.format("ClusterIP", 5432)) and not found(service.format("LoadBalancer", 443))


def test_secret_values_are_hidden():
    hidden = base64.b64encode(b"Zq7CanaryX9k2").decode()
    text = f"apiVersion: v1\nkind: Secret\ndata:\n  password: {hidden}\n  tls.crt: LS0tLS1CRUdJTg==\nstringData:\n  token: Wm8CanaryY7n3\n"
    result = check_code(text + "---\n" + app(), "a.yaml")
    assert [(i.severity, i.line) for i in result.issues] == [("높음", 4), ("높음", 7)]
    assert not any(word in str(result) for word in (hidden, "Zq7CanaryX9k2", "Wm8CanaryY7n3"))
    assert not found("apiVersion: v1\nkind: Secret\ndata:\n  password: {{ .Values.a | b64enc }}\n")
    assert found("apiVersion: v1\nkind: ConfigMap\ndata:\n  DB_PASSWORD: Zq7CanaryX9k2\n  MODE: production\n") == [("높음", "비밀 값을 ConfigMap에 적음", 4)]


GROUP = 'resource "aws_security_group" "web" {\n  ingress {\n    from_port   = %s\n    to_port     = %s\n    protocol    = "%s"\n    cidr_blocks = %s\n  }\n}\n'


@pytest.mark.parametrize("values, expected", [
    ((22, 22, "tcp", '["0.0.0.0/0"]'), "SSH 포트를 모든 곳에 엶"),
    ((5432, 5432, "tcp", '["0.0.0.0/0"]'), "PostgreSQL 포트를 모든 곳에 엶"),
    ((0, 0, "-1", '["0.0.0.0/0"]'), "모든 곳에 포트를 거의 다 엶"),
    ((0, 65535, "tcp", '["0.0.0.0/0"]'), "모든 곳에 포트를 거의 다 엶"),
    ((443, 443, "tcp", '["0.0.0.0/0"]'), None),
    ((22, 22, "tcp", '["203.0.113.10/32"]'), None),
    ((22, 22, "tcp", "var.office"), None),
])
def test_aws_ports(values, expected):
    rows = found(GROUP % values, "main.tf")
    assert rows == ([("높음", expected, 6)] if expected else [])
    assert not found((GROUP % values).replace("ingress", "egress"), "main.tf")


def test_other_firewalls():
    rule = 'resource "aws_security_group_rule" "a" {\n  type = "ingress"\n  from_port = 3389\n  to_port = 3389\n  protocol = "tcp"\n  cidr_blocks = [\n    "10.0.0.0/8",\n    "0.0.0.0/0", # 어디서나\n  ]\n}\n'
    assert found(rule, "a.tf") == [("높음", "원격 데스크톱 포트를 모든 곳에 엶", 6)] and not found(rule.replace('"ingress"', '"egress"'), "a.tf")
    google = 'resource "google_compute_firewall" "a" {\n  allow {\n    protocol = "tcp"\n    ports = ["80", "3306"]\n  }\n  source_ranges = ["0.0.0.0/0"]\n}\n'
    assert found(google, "a.tf") == [("높음", "MySQL 포트를 모든 곳에 엶", 4)] and not found(google.replace(', "3306"', ""), "a.tf")
    azure = 'resource "azurerm_network_security_rule" "a" {\n  access = "Allow"\n  direction = "Inbound"\n  destination_port_range = "20-25"\n  source_address_prefix = "*"\n}\n'
    assert found(azure, "a.tf") == [("높음", "SSH 포트를 모든 곳에 엶", 5)] and not found(azure.replace("Allow", "Deny"), "a.tf")


@pytest.mark.parametrize("text, expected", [
    ('resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}', [("높음", 2)]),
    ('resource "aws_s3_bucket_acl" "a" {\n  acl = "private"\n}', []),
    ('resource "aws_s3_bucket_public_access_block" "a" {\n  block_public_acls = true\n  block_public_policy = false\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}', [("중간", 3)]),
    ('resource "google_storage_bucket_iam_member" "a" {\n  member = "allUsers"\n}', [("높음", 2)]),
    ('resource "aws_db_instance" "a" {\n  storage_encrypted = true\n  publicly_accessible = true\n}', [("높음", 3)]),
    ('resource "aws_db_instance" "a" {\n  storage_encrypted = true\n  password = var.db_password\n}', []),
    ('resource "aws_db_instance" "a" {\n  storage_encrypted = true\n  password = "Zq7CanaryX9k2"\n}', [("높음", 3)]),
    ('variable "db_password" {\n  default = "Zq7CanaryX9k2"\n}', [("높음", 2)]),
    ('variable "db_password" {\n  description = "비밀번호"\n  sensitive = true\n}', []),
    ('resource "aws_ebs_volume" "a" {\n  size = 1\n}', [("낮음", 1)]),
    ('resource "aws_instance" "a" {\n  metadata_options {\n    http_tokens = "optional"\n  }\n}', [("중간", 3)]),
    ('data "aws_iam_policy_document" "a" {\n  statement {\n    actions = ["*"]\n    resources = ["*"]\n  }\n}', [("높음", 3)]),
    ('data "aws_iam_policy_document" "a" {\n  statement {\n    effect = "Deny"\n    actions = ["*"]\n    resources = ["*"]\n  }\n}', []),
    ('resource "aws_iam_policy" "a" {\n  policy = <<EOF\n{"Statement": [{\n  "Effect": "Allow",\n  "Action": "*",\n  "Resource": "*"\n}]}\nEOF\n}', [("높음", 5)]),
    ('resource "aws_iam_policy" "a" {\n  policy = jsonencode({\n    Statement = [{\n      Effect = "Allow"\n      Action = ["s3:GetObject"]\n      Resource = "*"\n    }]\n  })\n}', []),
    ('resource "aws_s3_bucket_policy" "a" {\n  policy = jsonencode({\n    Statement = [{\n      Effect = "Allow"\n      Principal = "*"\n      Action = "s3:GetObject"\n    }]\n  })\n}', [("중간", 5)]),
    ('resource "aws_iam_role" "a" {\n  assume_role_policy = jsonencode({\n    Statement = [{\n      Effect = "Allow"\n      Principal = { Service = "ec2.amazonaws.com" }\n      Action = "sts:AssumeRole"\n    }]\n  })\n}', []),
])
def test_terraform(text, expected):
    result = check_code(text, "main.tf")
    assert result.lang == "deploy" and [(i.severity, i.line) for i in result.issues] == expected
    assert "Zq7CanaryX9k2" not in str(result)


def test_comments_and_variables_file():
    text = GROUP % (22, 22, "tcp", '["0.0.0.0/0"]')
    assert not found("terraform {\n}\n" + "".join(f"# {row}\n" for row in text.split("\n")), "a.tf")
    assert not found("terraform {\n}\n/*\n" + text + "*/\n", "a.tf")
    result = check_code('db_password = "Zq7CanaryX9k2"\nurl = "http://a.example/#x"\n', "prod.tfvars")
    assert [i.line for i in result.issues] == [1] and "Zq7CanaryX9k2" not in str(result)


def test_guess():
    assert guess_lang(app()) == guess_lang(GROUP % (1, 1, "tcp", "[]")) == "deploy"
    assert guess_lang("resource = open('a')\nprint(resource)\n") == "python"


def test_broken_and_large_files():
    dice, terraform = random.Random(9), GROUP % (22, 22, "tcp", '["0.0.0.0/0"]')
    for _ in range(200):
        for text, name in ((app("volumes:\n      - name: a\n        hostPath: {path: /}"), "a.yaml"), (terraform, "a.tf")):
            rows = list(text)
            for _ in range(dice.randint(1, 30)):
                rows[dice.randrange(len(rows))] = dice.choice("{}[]\"':-=#<|\n ")
            check_code("".join(rows), name)
    began = time.perf_counter()
    head, policy = "apiVersion: v1\nkind: Pod\nspec:\n", 'resource "aws_iam_policy" "a" {\n  policy = <<EOF\n'
    for part in ("- ", "a: ", "a:\n", "- a:\n", "[", "{", "{a: ", "- - - a\n", " ", "'", "a: |\n", "---\n", "\n"):
        for text in (head + part * (300_000 // len(part)), head + "".join(" " * (n % 300) + "a:\n" for n in range(1500))):
            check_code(text, "a.yaml")
            guess_lang(text)
    for part in ('"', "a = ", "a = [\n", "a {\n", "}\n", "<<EOF\n", "a = <<EOF\n", "/*", "\\", '"a" ', "a ", " ", "a = \"${", "(", "# "):
        for text in ('terraform {\n' + part * (300_000 // len(part)), 'terraform {\n' + (part * 40 + "\n") * (300_000 // len(part) // 40)):
            check_code(text, "a.tf")
            guess_lang(text)
    for part in ('"Effect": ', '{"Effect":', "{", "}", '"Action": ["*"', "Effect = {"):
        check_code(policy + (part * 30 + "\n") * (300_000 // len(part) // 30) + "EOF\n}\n", "a.tf")
    assert time.perf_counter() - began < 20
    assert read_docs("a: 1")[0].get("a").value == "1" and read_terraform("a = 1").values == {"a": ("1", 1)}


RULE = """apiVersion: rbac.authorization.k8s.io/v1
kind: {}
metadata: {{name: a}}
rules:
- apiGroups: [""]
  resources: [{}]
  verbs: [{}]
"""


@pytest.mark.parametrize("kind, resources, verbs, title, level", [
    ("ClusterRole", '"secrets"', '"list"', "비밀을 모두 읽을 수 있는 역할", "중간"),
    ("Role", '"secrets", "configmaps"', '"get", "watch"', "비밀을 모두 읽을 수 있는 역할", "낮음"),
    ("Role", '"secrets"', '"get"', None, ""),
    ("Role", '"pods/exec"', '"create"', "다른 컨테이너에 들어갈 수 있는 권한: pods/exec", "중간"),
    ("Role", '"pods/log"', '"get"', None, ""),
    ("ClusterRole", '"clusterroles"', '"bind"', "더 큰 권한으로 올라갈 수 있는 동작: bind", "중간"),
])
def test_role_rules(kind, resources, verbs, title, level):
    assert [(i.severity, i.title) for i in check_code(RULE.format(kind, resources, verbs), lang="deploy").issues] == ([(level, title)] if title else [])


def test_one_named_secret_is_fine():
    assert not check_code(RULE.format("Role", '"secrets"', '"get", "list"') + '  resourceNames: ["registry"]\n', lang="deploy").issues


@pytest.mark.parametrize("who, title", [
    ("kind: Group, name: system:serviceaccounts:shop", "모든 앱의 계정에 권한을 줌"), ("kind: Group, name: system:serviceaccounts", "모든 앱의 계정에 권한을 줌"), ("kind: Group, name: system:serviceaccounts:kube-system", None),
    ("kind: ServiceAccount, name: default, namespace: shop", "기본 계정(default)에 권한을 줌"), ("kind: ServiceAccount, name: web, namespace: shop", None),
])
def test_binding_people(who, title):
    text = f"apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {{name: a}}\nroleRef: {{kind: Role, name: b}}\nsubjects:\n- {{{who}}}\n"
    assert [i.title for i in check_code(text, lang="deploy").issues] == ([title] if title else [])
