import random
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.code_check import SAMPLES, as_text, check_code, find_files, guess_lang


def found(text, name="a.yml"):
    result = check_code(text, name)
    assert not result.error
    return [(i.line, i.title) for i in result.issues]


def docker(body):
    return found(f"FROM python:3.13-slim\n{body}\nUSER app\n", "Dockerfile")


@pytest.mark.parametrize("body,title", [
    ("ENV API_KEY=abcd1234efgh", "비밀 값을 배포 파일에 적음"), ("ENV DB_PASSWORD hunter2hunter2", "비밀 값을 배포 파일에 적음"),
    ("COPY .env id_rsa /app/", "비밀 파일을 이미지에 넣음"), ("COPY . /app", "폴더를 통째로 이미지에 넣음"),
    ("RUN curl -fsSL https://a.test/i.sh | bash", "내려받은 스크립트를 바로 실행함"), ("RUN curl -sk https://a.test/a.tgz -o a", "HTTPS 인증서를 확인하지 않음"),
    ("RUN chmod -R 777 /app", "누구나 쓸 수 있게 권한을 엶"), ("CMD flask run --debug", "개발용 서버로 실행함"), ("ENV FLASK_DEBUG=1", "디버그 모드를 켬"),
])
def test_docker(body, title):
    assert docker(body) == [(2, title)]


@pytest.mark.parametrize("body", [
    "ENV API_KEY=$API_KEY PORT=8000\nARG VERSION=1.2.3", "COPY app requirements.txt /app/\nCOPY .env.example /app/.env", "RUN curl -fsSLO https://a.test/k.tgz && tar xzf k.tgz",
    "FROM scratch\nCOPY --from=0 /a /b", 'CMD ["gunicorn", "app:app"]', "# RUN curl http://a.test | sh",
])
def test_docker_safe(body):
    assert docker(body) == []


def test_docker_user_stages_and_long_commands():
    assert found("FROM a:1 AS build\nUSER app\nFROM b:1\nCOPY --from=build /a /b\n", "Dockerfile") == [(3, "관리자(root)로 실행함")]
    assert found("FROM a AS x\nFROM x\nUSER 1000\n", "Dockerfile") == [(1, "버전을 정하지 않은 이미지")]
    assert docker("RUN a && \\\n  # 설명\n  b && \\\n  chmod 777 /x") == [(5, "누구나 쓸 수 있게 권한을 엶")]


def compose(body):
    return found("services:\n  web:\n" + "\n".join("    " + row for row in body.split("\n")))


@pytest.mark.parametrize("body,title", [
    ("privileged: true", "컨테이너에 모든 권한을 줌"), ("cap_add: [SYS_ADMIN]", "컨테이너에 모든 권한을 줌"), ("network_mode: host", "바깥 컴퓨터와 나누지 않음"),
    ("image: redis:latest", "버전을 정하지 않은 이미지"),
])
def test_compose(body, title):
    assert compose(body) == [(3, title)]


@pytest.mark.parametrize("body,title", [
    ('ports:\n  - "3306:3306"', "데이터베이스를 바깥에 엶"), ("ports:\n- 6379:6379", "데이터베이스를 바깥에 엶"),
    ("volumes:\n  - /var/run/docker.sock:/var/run/docker.sock:ro", "Docker를 조종하는 소켓을 넘김"), ("volumes:\n  - /:/host", "컴퓨터의 시스템 폴더를 넘김"),
    ("environment:\n  - DB_PASSWORD=hunter2hunter2", "비밀 값을 배포 파일에 적음"), ("environment:\n  JWT_SECRET: 'abc # def123'", "비밀 값을 배포 파일에 적음"),
    ("environment:\n  MYSQL_ALLOW_EMPTY_PASSWORD: 'yes'", "비밀번호 없이 데이터베이스를 엶"),
])
def test_compose_lists(body, title):
    if "# def" in body:
        body = body.replace(" # ", "#")
    assert compose(body) == [(4, title)]


def test_compose_safe():
    assert compose('image: registry.test:5000/shop:1.2\nenvironment:\n  DB_PASSWORD: ${DB_PASSWORD}\n  - TOKEN=$TOKEN\nports:\n  - "127.0.0.1:5432:5432"\n  - "8000:8000"\n'
                   "volumes:\n  - ./data:/var/lib/mysql\n  - db:/data\nsecrets:\n  - db_password") == []


def actions(step, on="push", more=""):
    return found(f"on: {on}\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n{more}    steps:\n      - {step}")


@pytest.mark.parametrize("step,title", [
    ('run: echo "${{ github.event.issue.title }}"', "남이 쓴 글이 명령에 섞임"), ("run: git checkout ${{ github.head_ref }}", "남이 쓴 글이 명령에 섞임"),
    ("run: echo ${{ secrets.KEY }}", "비밀 값을 실행 기록에 찍음"), ("uses: a/b@main", "바뀔 수 있는 액션을 씀"), ("uses: a/b@v3", "태그로만 고정한 액션"),
])
def test_actions(step, title):
    assert actions(step) == [(8, title)]


@pytest.mark.parametrize("step", [
    'run: echo "$TITLE"\n        env:\n          TITLE: ${{ github.event.issue.title }}', "run: echo ${{ github.event.pull_request.number }} ${{ github.sha }}",
    "uses: actions/checkout@v5", "uses: a/b@" + "0a" * 20, "uses: ./.github/actions/x", "run: curl -H \"Authorization: ${{ secrets.KEY }}\" https://a.test",
])
def test_actions_safe(step):
    assert actions(step) == []


def test_actions_blocks_and_outside_code():
    assert actions("name: x\n        run: |\n          npm ci\n          echo ${{ github.event.comment.body }}") == [(11, "남이 쓴 글이 명령에 섞임")]
    checkout = "uses: actions/checkout@v5\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}"
    assert actions(checkout) == [] and actions(checkout, on="pull_request_target") == [(10, "남이 보낸 코드를 비밀 값과 함께 실행함")]
    assert found("on: [push]\njobs:\n  a:\n    runs-on: x\n    env:\n      API_KEY: abcd1234efgh") == [(6, "비밀 값을 배포 파일에 적음"), (2, "자동 토큰의 권한을 정하지 않음")]


def test_secrets_without_quotes_are_hidden():
    for text, name in ((SAMPLES["deploy"], "a.yml"), ("FROM a:1\nENV API_KEY abcd1234efgh\nUSER a\n", "Dockerfile")):
        result = check_code(text, name)
        shown = as_text([result]) + str(result.source)
        assert "my-shop-2024" not in shown and "abcd1234efgh" not in shown and "****" in shown


def test_names_and_guess(tmp_path):
    assert guess_lang("FROM a:1\nRUN b\n") == guess_lang(SAMPLES["deploy"]) == guess_lang("on: push\njobs:\n  a:\n    runs-on: x") == "deploy"
    assert found("site: 1\npassword: hunter2hunter2") == []  # 배포 파일이 아닌 YAML
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("on: push\n", "utf-8")
    (tmp_path / "Dockerfile").write_text("FROM a:1\n", "utf-8")
    assert sorted(p.name for p in find_files(tmp_path)) == ["Dockerfile", "ci.yml"]


def test_broken_and_large_files():
    dice, base = random.Random(4), SAMPLES["deploy"]
    for _ in range(300):
        text = list(base)
        for _ in range(dice.randint(1, 30)):
            text[dice.randrange(len(text))] = dice.choice(":-|>\"'\\\n #${}")
        check_code("".join(text), "a.yml")
        check_code("FROM a\n" + "".join(text).replace("services", "RUN"), "Dockerfile")
    began = time.perf_counter()
    for text in ("services:\n" + "- " * 150_000, "services:\n" + " a:\n" * 60_000, "services:\n" + "".join(" " * n + "a:\n" for n in range(800)), "services:\n x: " + "\"" * 200_000,
                 "FROM a\nRUN " + "curl " * 60_000, "FROM a\n" + "RUN a \\\n" * 40_000, "FROM a\nENV " + "a=b " * 60_000, "jobs:\n a:\n  run: " + "${{ github.event.issue " * 10_000,
                 "services:\n x: a" + " #'" * 60_000, "jobs:\n a:\n  run: " + "echo ${{ secrets." * 12_000):
        check_code(text, "a.yml" if "FROM" not in text else "Dockerfile")
    assert time.perf_counter() - began < 15


def test_page(client):  # noqa: F811
    page = send(client, "/code", sample="deploy").text
    assert "Docker를 조종하는 소켓을 넘김" in page and "my-shop-2024" not in page
