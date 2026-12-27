"""GitLab CI, Jenkinsfile, Ansible 검사."""

import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import check_code

GITLAB = "stages: [build]\nbuild:\n  stage: build\n  image: node:22.11\n"
JENKINS = "pipeline {\n  agent any\n  parameters { string(name: 'TARGET'); choice(name: 'WHERE', choices: ['a', 'b']) }\n  environment {\n    TOKEN = credentials('deploy')\n  }\n  stages {\n    stage('a') {\n      steps {\n        %s\n      }\n    }\n  }\n}\n"
ANSIBLE = "- name: 서버\n  hosts: web\n  become: true\n  vars_prompt:\n    - name: folder\n      prompt: 폴더\n  tasks:\n    - name: 작업\n%s\n"


def found(text, name=""):
    result = check_code(text, name)
    assert not result.error and result.lang == "deploy"
    return [(i.title if i.key == "deploy" else i.key, i.severity) for i in sorted(result.issues, key=lambda i: i.line)]


@pytest.mark.parametrize("script, key, severity", [
    ('echo "$CI_MERGE_REQUEST_TITLE"', "", ""), ('eval "echo $CI_MERGE_REQUEST_TITLE"', "cmdi", "높음"), ('ssh a@b.example "x $CI_COMMIT_BRANCH"', "cmdi", "중간"), ('ssh a@b.example "x $CI_COMMIT_REF_SLUG"', "", ""),
    ("curl https://a.example/x | sh", "pipeshell", "중간"), ("curl -k https://a.example/x", "tls", "중간"), ('echo "$DEPLOY_TOKEN" | docker login --password-stdin', "", ""), ('echo "$DEPLOY_TOKEN"', "비밀 값을 실행 기록에 찍음", "중간"),
    ("env", "비밀 값을 실행 기록에 찍음", "중간"), ("docker login -u ci -p $CI_REGISTRY_PASSWORD r.example", "argpass", "낮음"), ("chmod -R 777 public", "", ""), ("# curl https://a.example/x | sh", "", ""),
])
def test_gitlab_commands(script, key, severity):
    expected = [(key, severity)] if key else []
    assert found(f"{GITLAB}  script:\n    - {script}\n", ".gitlab-ci.yml") == expected
    assert found(f"{GITLAB}  script: |\n    npm ci\n    {script}\n") == expected
    if "'" not in script:
        assert found(f"{GITLAB}  before_script:\n    - '{script}'\n  script: [make]\n") == expected


@pytest.mark.parametrize("part, titles", [
    ('variables:\n  API_KEY: "pX93kd02ks"', ["비밀 값을 배포 파일에 적음"]), ("variables:\n  API_KEY: $OTHER", []), ('variables:\n  API_KEY:\n    value: "pX93kd02ks"', ["비밀 값을 배포 파일에 적음"]),
    ('variables:\n  CI_DEBUG_TRACE: "true"', ["비밀 값까지 모두 기록에 찍음"]), ("include:\n  - remote: https://a.example/ci.yml", ["바깥의 설정을 확인 없이 가져옴"]),
    ("include:\n  - remote: https://a.example/ci.yml\n    integrity: sha256-abc", []), ("include:\n  - component: a.example/b/c@~latest", ["바뀔 수 있는 설정 묶음을 씀"]), ("include:\n  - component: a.example/b/c@1.2.0", []),
    ("image: alpine", ["버전을 정하지 않은 이미지"]), ("x:\n  script: [make]\n  artifacts:\n    paths:\n      - dist/\n      - .env", ["비밀 파일을 실행 결과로 남김"]),
])
def test_gitlab_settings(part, titles):
    assert [t for t, _ in found(f"{GITLAB}  script: [make]\n{part}\n")] == titles


def test_password_of_a_database_used_only_in_tests():
    assert found(f"{GITLAB}  script: [make]\nvariables:\n  POSTGRES_PASSWORD: pX93kd02ks\n") == [("비밀 값을 배포 파일에 적음", "낮음")]


@pytest.mark.parametrize("step, key, severity", [
    ('sh "x ${params.TARGET}"', "cmdi", "중간"), ("sh 'x \"$TARGET\"'", "", ""), ('sh "x ${params.WHERE}"', "", ""), ('sh "x ${env.CHANGE_TITLE}"', "cmdi", "높음"), ('sh "x $CHANGE_BRANCH"', "cmdi", "높음"), ('sh "x \\$CHANGE_TITLE"', "", ""),
    ('sh """\n x ${env.BRANCH_NAME}\n"""', "cmdi", "중간"), ('sh(script: "x " + params.TARGET, returnStdout: true)', "cmdi", "중간"), ('sh(returnStdout: true, script: "x ${params.TARGET}")', "cmdi", "중간"), ('sh "x ${params.TARGET.toInteger()}"', "", ""),
    ('// sh "x ${params.TARGET}"', "", ""), ('echo "x ${params.TARGET}"', "", ""), ('sh "x ${TOKEN}"', "비밀 값을 큰따옴표로 명령에 끼워 넣음", "중간"), ("sh 'x $TOKEN'", "", ""), ("sh 'curl https://a.example/x | sh'", "pipeshell", "중간"),
    ("httpRequest url: 'https://a.example', ignoreSslErrors: true", "tls", "중간"), ("def name = params.TARGET\nsh \"x ${name}\"", "cmdi", "중간"), ("x(password: 'pX93kd02ks')", "비밀 값을 배포 파일에 적음", "높음"),
])
def test_jenkins(step, key, severity):
    assert found(JENKINS % step, "Jenkinsfile") == found(JENKINS % step) == ([(key, severity)] if key else [])


@pytest.mark.parametrize("task, keys", [
    ('      shell: ls {{ folder }}', ["cmdi"]), ('      shell: ls {{ folder | quote }}', []), ('      command: ls {{ folder }}', []), ('      ansible.builtin.shell: ls {{ other }}', []),
    ('      get_url:\n        url: https://a.example/x\n        validate_certs: no', ["tls"]), ('      file:\n        path: /a\n        mode: "0777"', ["openmode"]), ('      file:\n        path: /a\n        mode: "1777"', []),
    ('      file:\n        path: /a\n        mode: a+w', ["openmode"]), ('      file:\n        path: /a\n        mode: "0644"', []), ('      user:\n        name: a\n        password: pX93kd02ks', ["비밀 값을 배포 파일에 적음"]),
    ('      user:\n        name: a\n        password: "{{ pw }}"\n        update_password: on_create', []), ('      command: login {{ db_password }}', ["비밀 값을 쓰는 작업이 기록에 남음"]), ('      command: login {{ db_password }}\n      no_log: true', []),
    ('      shell: |\n        cd /a\n        curl https://a.example/x | sh', ["pipeshell"]), ('      yum:\n        name: a\n        disable_gpg_check: yes', ["꾸러미의 서명을 확인하지 않음"]),
    ('      get_url:\n        url: http://a.example/x', ["암호화하지 않은 주소에서 받은 파일을 씀"]), ('      get_url:\n        url: http://a.example/x\n        checksum: sha256:abc', []),
    ('      lineinfile:\n        path: /etc/sudoers.d/a\n        line: "a ALL=(ALL) NOPASSWD: ALL"', ["sudoall"]),
])
def test_ansible(task, keys):
    assert [k for k, _ in found(ANSIBLE % task)] == keys


def test_ansible_settings_and_vault():
    text = "[defaults]\nhost_key_checking = False\n# ansible_password=pX93kd02ks\n[web]\na.example ansible_user=root ansible_password=pX93kd02ks\n"
    assert [k for k, _ in found(text, "ansible.cfg")] == ["sshhost", "비밀 값을 배포 파일에 적음"]
    assert "pX93kd02ks" not in " ".join(i.source for i in check_code(text).issues)
    vault = "- hosts: web\n  vars:\n    db_password: !vault |\n      $ANSIBLE_VAULT;1.1;AES256\n      3461336435\n    api_key: \"{{ vault_api_key }}\"\n  tasks: []\n"
    assert found(vault) == []
    boot = check_code(ANSIBLE % "      shell: ls {{ folder }}", "bootstrap.yml")
    assert boot.lang == "deploy" and boot.issues[0].source == "shell: ls {{ folder }}"


def test_other_files_are_left_alone():
    assert tool_for_text(JENKINS % "sh 'make'") == tool_for_text(GITLAB + "  script: [make]\n") == "code_checker"
    actions = "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: a\n        run: echo ${{ github.head_ref }}\n"
    assert ("남이 쓴 글이 명령에 섞임", "높음") in found(actions)
    assert [t for t, _ in found("services:\n  a:\n    image: postgres\n")] == ["버전을 정하지 않은 이미지"]


def test_broken_and_large_files():
    dice, whole = random.Random(9), [JENKINS % 'sh "x ${params.TARGET}"', GITLAB + "  script:\n    - eval \"$CI_COMMIT_BRANCH\"\n", ANSIBLE % "      shell: ls {{ folder }}"]
    for _ in range(100):
        for text in whole:
            a, b = sorted(dice.randrange(len(text)) for _ in range(2))
            check_code(text[:a] + text[b:], dice.choice(["", "a.yml", "Jenkinsfile"]))
    for piece in ("- ", "'", '"', "sh ", 'sh "${a}"\n', "sh '''", "/*", "{", "{{ ", "    - echo $A\n", "    - |\n", "    - name: a\n      shell: x {{ a_password }}\n", "      shell: |\n", "\n", " ", "a: ", "ssh ", "echo $", "choice(", "script: a, ", "      url: http://a\n"):
        for text in whole:
            start = time.time()
            check_code(text + piece * (200_000 // len(piece)))
            assert time.time() - start < 6, piece
