"""docker save로 만든 이미지 파일"""

import gzip
import io
import json
import tarfile
import zipfile

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import image_file
from lab.any_tool import tool_for_file
from lab.image_file import is_image, look_image, main

PW = "Hunter2Secret9"
PEM = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gt\n-----END OPENSSH PRIVATE KEY-----\n"


def pack(files, zipped=False):
    box = io.BytesIO()
    with tarfile.open(fileobj=box, mode="w:gz" if zipped else "w") as tar:
        for name, data in files:
            info = tarfile.TarInfo(name)
            data = data.encode() if isinstance(data, str) else data
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return box.getvalue()


def image(*layers, history=None, user="app", oci=False, zipped=True, config=None):
    """layers: 층마다 (이름, 내용)의 목록."""
    settings = json.dumps({"config": config if config is not None else {"User": user}, "history": history if history is not None else [{"created_by": f"COPY part{n} / # buildkit"} for n in range(len(layers))]})
    blobs = [(f"blobs/sha256/{n:064x}", pack(files, zipped)) for n, files in enumerate(layers, 10)]
    files = [("blobs/sha256/" + "c" * 64, settings), *blobs]
    if oci:
        part = {"config": {"digest": "sha256:" + "c" * 64}, "layers": [{"digest": name.removeprefix("blobs/").replace("/", ":")} for name, _data in blobs]}
        files += [("blobs/sha256/" + "d" * 64, json.dumps(part)), ("blobs/sha256/" + "e" * 64, json.dumps({"manifests": [{"digest": "sha256:" + "d" * 64, "platform": {"os": "linux"}}, {"digest": "sha256:" + "f" * 64, "platform": {"os": "unknown"}}]})),
                  ("index.json", json.dumps({"manifests": [{"digest": "sha256:" + "e" * 64}]})), ("oci-layout", "{}")]
    else:
        files.append(("manifest.json", json.dumps([{"Config": files[0][0], "RepoTags": ["shop:1"], "Layers": [name for name, _data in blobs]}])))
    return pack(files)


def look(data, **more):
    looked = look_image(io.BytesIO(data), **more)
    assert PW not in repr(looked) and "b3BlbnNz" not in repr(looked)
    return looked


@pytest.mark.parametrize("oci", [False, True])
@pytest.mark.parametrize("zipped", [False, True])
def test_deleted_file_is_still_there(oci, zipped):
    data = image([("app/.env", f"DB_PASSWORD={PW}\nMODE=prod\n")], [("app/.wh..env", "")], oci=oci, zipped=zipped)
    issue, = look(data).issues
    assert issue.severity == "높음" and "1번째 층" in issue.where and issue.source.endswith("DB_PASSWORD") and "2번째 층에서 지웠지만" in issue.why
    assert is_image(data) and is_image(gzip.compress(data)) and look(gzip.compress(data)).issues and tool_for_file("image.tar", data) == "container_tool"


@pytest.mark.parametrize("path, text, severity", [
    ("app/.env", f"API_KEY={PW}", "높음"), ("app/.env", "MODE=prod", "낮음"), ("app/.env.example", f"API_KEY={PW}", ""), ("root/.ssh/id_rsa", PEM, "높음"), ("srv/any.txt", PEM, "높음"), ("usr/lib/python3/test/key.pem", PEM, "낮음"), ("etc/ssl/private/ssl-cert-snakeoil.key", PEM, "낮음"), ("app/ca.pem", "-----BEGIN CERTIFICATE-----\nMIIB", ""),
    ("root/.npmrc", f"//registry.npmjs.org/:_authToken={PW}", "높음"), ("root/.npmrc", "registry=https://registry.npmjs.org/", ""), ("root/.aws/credentials", f"[default]\naws_secret_access_key = {PW}", "높음"), ("root/.docker/config.json", '{"auths": {"a.example": {"auth": "' + PW + '"}}}', "높음"),
    ("app/.git/HEAD", "ref: refs/heads/main\n", "중간"), ("root/.ash_history", "ls\ncd /app\napk add curl\n", "낮음"), ("root/.bash_history", "", ""), ("app/config.js", 'const id = "AKIAQWERTYUIOPASDFGH";', "높음"), ("app/config.js", 'const id = "AKIAIOSFODNN7EXAMPLE";', ""), ("app/logo.png", b"\x89PNG\0" + PEM.encode(), ""),
])
def test_one_file(path, text, severity):
    assert [i.severity for i in look(image([(path, text)])).issues] == ([severity] if severity else [])


def test_later_layers():
    env = ("app/.env", f"API_KEY={PW}")
    assert "2번째 층에서 다른 내용으로" in look(image([env], [("app/.env", "MODE=prod")])).issues[0].why
    assert "2번째 층에서 지웠지만" in look(image([env], [(".wh.app", "")])).issues[0].why
    assert "2번째 층에서 지웠지만" in look(image([env], [("app/.wh..wh..opq", ""), ("app/new", "x")])).issues[0].why
    assert "지웠지만" not in look(image([env], [("app/.wh..envrc", "")])).issues[0].why
    assert "지웠지만" not in look(image([("app/.wh..wh..opq", ""), env])).issues[0].why  # 같은 층의 표시는 앞의 층에만 듣는다


def test_history_and_settings_are_read_too():
    history = [{"created_by": "ENV A=b", "empty_layer": True}, {"created_by": "COPY .env /app/.env # buildkit"}, {"created_by": f"RUN |1 NPM_TOKEN={PW} /bin/sh -c npm ci # buildkit"}]
    looked = look(image([("app/.env", f"API_KEY={PW}")], [("app/x", "y")], history=history, config={"User": "", "Env": [f"DB_PASSWORD={PW}"]}))
    assert sorted(i.title for i in looked.issues) == sorted(["비밀 파일이 층에 들어 있음", "만들 때 넘긴 비밀 값이 층에 남음", "이미지에 비밀 값이 들어 있음", "관리자로 실행함"])
    assert "2번째 층(아래부터): COPY .env" in next(i for i in looked.issues if "비밀 파일" in i.title).where


@pytest.mark.parametrize("data", [b"", b"hello", pack([("a", "b")]), pack([("manifest.json", "[]")]), pack([("manifest.json", "{")]), pack([("manifest.json", '[{"Config": "x", "Layers": ["y"]}]')]), pack([("index.json", '{"manifests": 3}')]), image([("a", "b")])[:900], gzip.compress(b"x" * 5000, mtime=0)])
def test_unreadable(data):
    with pytest.raises(ValueError):
        look(data)


def test_limits_and_unknown_layers():
    big = image([("app/.env", f"API_KEY={PW}")], [("zeros", b"\0" * 3_000_000)], [("app/x", "y")])
    looked = look(big, limit=1_000_000)
    assert len(looked.issues) == 1 and any("2번째 층에서 멈췄" in n for n in looked.notes)
    odd = pack([("c", '{"config": null, "history": [3, {"created_by": null}]}'), ("l", b"\x28\xb5\x2f\xfd" + b"x" * 600), ("manifest.json", json.dumps([{"Config": "c", "Layers": ["l", "none"]}]))])
    assert any("zstd" in n for n in look(odd).notes)


def test_page_and_command(client, tmp_path, capsys, monkeypatch):  # noqa: F811
    data = image([("app/.env", f"DB_PASSWORD={PW}")], [("app/.wh..env", "")])
    page = send(client, "/tools/container", file=(io.BytesIO(data), "image.tar")).text
    assert "2번째 층에서 지웠지만" in page and PW not in page
    (tmp_path / "image.tar").write_bytes(data)
    monkeypatch.setattr(image_file.sys.stdout, "reconfigure", lambda **_: None, raising=False)
    assert main([str(tmp_path / "image.tar")]) == 0 and "[높음] 비밀 파일이" in capsys.readouterr().out
    assert main([str(tmp_path / "image.tar"), "--out", str(tmp_path / "r.txt")]) == 0 and "DB_PASSWORD" in (tmp_path / "r.txt").read_text(encoding="utf-8")
    assert main([str(tmp_path / "r.txt")]) == 1 and main([str(tmp_path / "none")]) == 1


def meta(name, version, where="usr/local/lib/python3.12/site-packages"):
    return f"{where}/{name}-{version}.dist-info/METADATA", f"Name: {name}\nVersion: {version}\n"


def npm(name, version, where="srv"):
    return f"{where}/node_modules/{name}/package.json", json.dumps({"name": name, "version": version})


def jar(*names):
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w") as zipped:
        for name in names:
            zipped.writestr(name, "x")
    return box.getvalue()


@pytest.mark.parametrize("file, severity", [
    (meta("Jinja2", "3.0.3"), "중간"), (meta("Jinja2", "3.1.6"), ""), (meta("PyYAML", "5.3.1"), "높음"), (meta("PyYAML", "5.3.1", "usr/lib/python3/dist-packages"), ""), (npm("lodash", "4.17.15"), "높음"), (npm("lodash", "4.17.15", "usr/lib/node_modules/npm"), "낮음"), (npm("@solana/web3.js", "1.95.6"), "높음"),
    (("srv/node_modules/lodash/package.json", "{"), ""), (("srv/node_modules/lodash/package.json", '{"version": 3}'), ""), (("srv/node_modules/lodash/fp/package.json", '{"version": "4.17.15"}'), ""), (("srv/package.json", '{"version": "4.17.15"}'), ""),
    (("srv/vendor/composer/installed.json", '{"packages": [{"name": "laravel/framework", "version": "v6.0.0"}, 3, {"name": 3}]}'), "높음"), (("srv/vendor/composer/installed.json", "[]"), ""), (("usr/local/bundle/specifications/rack-2.0.1.gemspec", "x"), "높음"),
    (("opt/log4j-core-2.14.1.jar", b"PK"), "높음"), (("opt/log4j-core-2.99.1.jar", b"PK"), ""), (("opt/shop.jar", jar("BOOT-INF/lib/log4j-core-2.14.1.jar", "BOOT-INF/lib/ours-1.0.jar")), "높음"), (("opt/shop.war", b"no"), ""), (("opt/snakeyaml-1.33.jar", b""), "중간"),
])
def test_libraries(file, severity):
    issues = look(image([file])).issues
    assert [i.severity for i in issues] == ([severity] if severity else []), issues


def test_only_libraries_left_at_the_end_count():
    old, new = meta("Jinja2", "3.0.3"), meta("Jinja2", "3.1.6")
    gone = (old[0].replace("jinja2", "Jinja2").rpartition("/")[0].replace("/Jinja2", "/.wh.Jinja2"), "")
    assert not look(image([old], [gone, new])).issues
    assert len(look(image([old], [new])).issues) == 1  # 지우지 않고 함께 두면 옛것도 남아 있다
    assert look(image([npm("lodash", "4.17.15")], [npm("lodash", "4.17.21")])).issues == []
    looked = look(image([npm("lodash", "4.17.15"), npm("lodash", "4.17.15", "opt")]))
    assert "외 1곳" in looked.issues[0].source and ("라이브러리", 1) in looked.read and "trivy" in looked.notes[-1]


def test_too_big_for_the_page_shows_the_command(client):  # noqa: F811
    page = send(client, "/tools/container", file=(io.BytesIO(b"x" * 21_000_000), "image.tar"))
    assert page.status_code == 413 and r"python -m lab.image_file image.tar" in page.text and "<h1>" in page.text
    assert "python -m" not in send(client, "/tools/mail", file=(io.BytesIO(b"x" * 21_000_000), "a.eml")).text
