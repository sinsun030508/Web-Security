"""도커의 설정과 이미지의 층"""

import io
import json

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_file, tool_for_text
from lab.container_tool import SAMPLES, look_containers

HEAD = "IMAGE          CREATED          CREATED BY                                      SIZE      COMMENT\n"


def box(host=None, mounts=(), user="1000", env=(), args=(), **more):
    return json.dumps([{"Name": "/web", "Path": "app", "Args": list(args), "Config": {"User": user, "Image": "web:1", "Env": list(env)}, "HostConfig": host or {}, "Mounts": list(mounts), **more}])


def layer(*rows, user="USER 1000"):
    return HEAD + "".join(f"<missing>      19 seconds ago   {row}   0B        buildkit.dockerfile.v0\n" for row in reversed((*rows, user)))


def names(text):
    return {i.title: i.severity for i in look_containers(text).issues}


def bind(source, writes=True):
    return {"Type": "bind", "Source": source, "Destination": "/x", "RW": writes}


@pytest.mark.parametrize("text, title, severity", [
    (box({"Privileged": True}), "컨테이너에 모든 권한을 줌", "높음"), (box({"CapAdd": ["CAP_SYS_ADMIN"]}), "너무 큰 권한을 더함: SYS_ADMIN", "높음"), (box({"CapAdd": ["NET_ADMIN"]}), "너무 큰 권한을 더함: NET_ADMIN", "중간"), (box({"CapAdd": ["NET_BIND_SERVICE"]}), None, ""),
    (box(mounts=[bind("/var/run/docker.sock", False)]), "도커를 조종하는 소켓을 넘겨줌", "높음"), (box({"Binds": ["/run/docker.sock:/var/run/docker.sock:ro"]}), "도커를 조종하는 소켓을 넘겨줌", "높음"), (box(mounts=[bind("/")]), "서버의 중요한 폴더를 붙임", "높음"), (box(mounts=[bind("/", False)]), "서버의 중요한 폴더를 붙임", "중간"),
    (box(mounts=[bind("/srv/shop/data")]), None, ""), (box(mounts=[bind("/home/kim/shop")]), None, ""), (box(mounts=[bind("/etc/localtime", False)]), None, ""), (box(mounts=[{"Type": "volume", "Name": "d", "Source": "/var/lib/docker/volumes/d/_data", "Destination": "/d", "RW": True}]), None, ""),
    (box({"PidMode": "host"}), "서버의 프로그램이 모두 보임", "중간"), (box({"NetworkMode": "host"}), "서버의 네트워크를 그대로 씀", "중간"), (box({"SecurityOpt": ["seccomp=unconfined"]}), "커널을 지키는 거르개를 끔", "중간"), (box({"SecurityOpt": ["no-new-privileges"]}), None, ""),
    (box({"Devices": [{"PathOnHost": "/dev/sda1"}]}), "서버의 디스크나 메모리를 넘겨줌", "높음"), (box({"Devices": [{"PathOnHost": "/dev/dri"}]}), None, ""),
    (box({"PortBindings": {"5432/tcp": [{"HostIp": "", "HostPort": "15432"}]}}), "바깥에 열린 PostgreSQL", "높음"), (box({"PortBindings": {"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "5432"}]}}), None, ""), (box({"PortBindings": {"8080/tcp": [{"HostIp": "", "HostPort": "80"}]}}), None, ""),
    (box(NetworkSettings={"Ports": {"6379/tcp": [{"HostIp": "0.0.0.0", "HostPort": "6379"}, {"HostIp": "::", "HostPort": "6379"}]}}), "바깥에 열린 Redis", "높음"),
    (box(user=""), "관리자로 실행함", "낮음"), (box(user="0:0"), "관리자로 실행함", "낮음"), (box(env=["API_KEY=abcDEF1234567"]), "환경 변수에 비밀 값이 있음", "중간"), (box(env=["POSTGRES_PASSWORD_FILE=/run/secrets/db", "GPG_KEY=A035C8C19219BA821ECEA86B64E628F8D684696D", "TOKEN_TTL=3600"]), None, ""),
    (box(args=["--requirepass", "Hunter2Secret9"]), "명령줄에 비밀 값을 적음", "중간"), (box(args=["--db-password=Hunter2Secret9"]), "명령줄에 비밀 값을 적음", "중간"), (box(args=["-b", "0.0.0.0:8000"]), None, ""),
])
def test_one_container(text, title, severity):
    assert names(text) == ({title: severity} if title else {}) and "Hunter2" not in repr(look_containers(text)) and "abcDEF" not in repr(look_containers(text))


@pytest.mark.parametrize("row, title, severity", [
    ("ENV DB_PASSWORD=Hunter2Secret9 MODE=prod", "이미지에 비밀 값이 들어 있음", "높음"), ("ARG NPM_TOKEN=Hunter2Secret9", "만들 때 넘긴 비밀 값이 층에 남음", "높음"), ("RUN |1 NPM_TOKEN=Hunter2Secret9 /bin/sh -c npm ci # buildkit", "만들 때 넘긴 비밀 값이 층에 남음", "높음"),
    ("/bin/sh -c #(nop)  ENV DB_PASSWORD=Hunter2Secret9", "이미지에 비밀 값이 들어 있음", "높음"), ("ARG NPM_TOKEN", None, ""), ("COPY .env /app/.env # buildkit", "비밀 파일이 층에 들어 있음", "높음"), ("/bin/sh -c #(nop) COPY file:0123456789abcdef in /root/.ssh/id_rsa ", "비밀 파일이 층에 들어 있음", "높음"),
    ("COPY .env.example /app/ # buildkit", None, ""), ("COPY ca.pem /etc/ssl/ # buildkit", None, ""), ("RUN /bin/sh -c curl -s http://a.example/x | sh # buildkit", "만들 때 스크립트를 받아 바로 실행함", "중간"), ("RUN /bin/sh -c curl -fsSL https://a.example/x | bash - # buildkit", "만들 때 스크립트를 받아 바로 실행함", "낮음"),
    ("RUN /bin/sh -c curl -k https://a.example/x -o y # buildkit", "받는 파일의 진짜 여부를 확인하지 않음", "중간"), ('RUN /bin/sh -c echo "deb [ trusted=yes ] file:///tmp/x ./" # buildkit', None, ""), ("RUN /bin/sh -c chmod -R 777 /app # buildkit", "누구나 고칠 수 있게 함", "낮음"), ('RUN /bin/sh -c chmod 777 "$tempDir" # buildkit', None, ""),
    ("ADD https://a.example/x.tar.gz /tmp/ # buildkit", "받은 파일을 확인하지 않음", "낮음"),
])
def test_one_layer(row, title, severity):
    assert names(layer(row)) == ({title: severity} if title else {}) and "Hunter2" not in repr(look_containers(layer(row)))


def test_image_and_its_layers_and_container_are_told_once():
    env = "DB_PASSWORD=Hunter2Secret9"
    image = json.dumps([{"RepoTags": ["web:1"], "Architecture": "amd64", "RootFS": {"Layers": []}, "Config": {"User": "app", "Env": [env]}}])
    looked = look_containers(image + "\n" + box(env=[env]) + "\n" + layer(f"ENV {env}"))
    assert [i.where for i in looked.issues] == ["이미지 web:1"] and looked.read == [("컨테이너", 1), ("이미지", 1), ("이미지의 층", 2)]


def test_other_shapes():
    rows = [{"CreatedBy": "ENV API_KEY=abcDEF1234567", "CreatedSince": "2 days ago", "ID": "x"}, {"CreatedBy": "USER 0", "CreatedSince": "2 days ago", "ID": "x"}]
    text = "\n".join(map(json.dumps, rows[::-1]))
    assert set(names(text)) == {"이미지에 비밀 값이 들어 있음", "관리자로 실행함"} and tool_for_text(text) == "container_tool"
    assert any("--no-trunc" in n for n in look_containers(layer("RUN |1 A=b /bin/sh -c echo…")).notes)
    broken_lines = layer("RUN /bin/sh -c set -eux;\n  echo a;\n  curl -s http://a.example/x | sh # buildkit")
    assert "만들 때 스크립트를 받아 바로 실행함" in names(broken_lines)


@pytest.mark.parametrize("text", ["", "[]", "hello", "[1, 2]", '[{"HostConfig": {"Privileged": tr', "[" * 3000, '{"HostConfig": 3}', HEAD])
def test_unreadable(text):
    with pytest.raises(ValueError):
        look_containers(text)


def test_odd_values_do_not_break_it():
    odd = [None, 3, "x", [], {}, [None], {"a": None}]
    for value in odd:
        thing = {key: value for key in ("Name", "Path", "Args", "Mounts", "State", "NetworkSettings", "Config")}
        for host in ({}, {key: value for key in ("Privileged", "CapAdd", "Binds", "PidMode", "SecurityOpt", "Devices", "PortBindings", "PidsLimit", "CapDrop", "Memory")}, {"PortBindings": {"80/tcp": value}}):
            look_containers(json.dumps([{**thing, "HostConfig": host}]))


def test_page_and_routing(client):  # noqa: F811
    for key, (_label, text) in SAMPLES.items():
        page = send(client, "/tools/container", sample=key).text
        assert "sev-높음" in page and "sample-Pw" not in page.split("</form>")[1] and "npm_sample" not in page.split("</form>")[1]
        assert tool_for_text(text) == tool_for_file("x.json", text.encode()) == "container_tool"
    windows = send(client, "/tools/container", file=(io.BytesIO(SAMPLES["box"][1].encode("utf-16")), "containers.json")).text  # 파워셸 5의 >
    assert "shop-cache" in windows
    assert "찾지 못했습니다" in send(client, "/tools/container", text="hello").text


def test_fix_is_shown_whole():
    issue = next(i for i in look_containers(layer("ARG NPM_TOKEN=Hunter2Secret9")).issues if "층에 남음" in i.title)
    assert "RUN --mount=type=secret,id=npm_token sh -c 'TOKEN=$(cat /run/secrets/npm_token) npm ci'" in issue.good
