import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.code_practice import TASKS, grade

NUMBERS = range(1, len(TASKS) + 1)


@pytest.mark.parametrize("number", NUMBERS)
def test_solution_passes_and_start_does_not(client, number):  # noqa: F811
    task, path = TASKS[number - 1], f"/code/practice/{number}"
    passed, issues, lost, error = grade(task, task.solution)
    assert passed, (issues, lost, error)
    assert not grade(task, task.code)[0] and grade(task, task.code)[1]
    assert "채점하기" in client.get(path).text and "아직 남았습니다" not in client.get(path).text
    assert "잘 고쳤습니다" in send(client, path, code=task.solution.replace("\n", "\r\n")).text
    assert "아직 남았습니다" in send(client, path, code=task.code).text


@pytest.mark.parametrize("task", TASKS, ids=lambda t: t.title)
def test_deleting_the_feature_is_not_a_fix(task):
    mark = "#" if task.lang in ("python", "deploy", "conf", "ruby", "shell", "api", "graphql", "ps") else "'" if task.lang == "vba" else "--" if task.lang == "sql" else "//"
    hidden = "\n".join(f"{mark} {row}" for row in task.solution.split("\n"))
    if task.lang == "deps":
        hidden = f"<project><modelVersion>4.0.0</modelVersion>\n<!--\n{task.solution}\n-->\n</project>"
    if task.lang == "html":
        hidden = "\n".join(f"<!-- {row} -->" for row in task.solution.split("\n"))
    for code in ("", hidden, {"php": "<?php\n"}.get(task.lang, "") + hidden):
        assert not grade(task, code)[0]


def test_other_right_answers():
    members, order, ping, hello = TASKS[:4]
    assert grade(members, members.code.replace("f\"", '"').replace("'{name}'\"", ':name", {"name": name}'))[0]
    assert grade(order, '''
ORDERS = {"name": "name", "price": "price DESC"}
@app.get("/products")
def products():
    order = ORDERS.get(request.args.get("order"), "name")
    return db.execute(f"SELECT * FROM products ORDER BY {order}").fetchall()
''')[0]
    assert grade(ping, ping.code.replace('"ping -c 1 " + host, shell=True', '["ping", "-c", "1", host]'))[0]
    assert grade(hello, '@app.get("/hello/<name>")\ndef hello(name):\n    return render_template("hello.html", name=name)')[0]


def test_edges(client):  # noqa: F811
    assert client.get("/code/practice/0").status_code == client.get("/code/practice/999").status_code == 404
    page = send(client, "/code/practice/1", code="def (").text
    assert "파이썬 문법으로 읽지 못했습니다" in page
    assert "</textarea><script>" not in send(client, "/code/practice/1", code="</textarea><script>alert(1)</script>").text
    assert '"/code/practice"' in client.get("/code").text


def task(title):
    return next(t for t in TASKS if t.title == title)


def test_half_fixes_are_told_apart():
    fetch, upload = task("사진 가져오기"), task("사진 올리기")
    assert not grade(fetch, fetch.solution.replace(", allow_redirects=False", ""))[0]
    assert not grade(fetch, fetch.solution.replace("parts.hostname not in ALLOWED", "not url.startswith('https://cdn.shop.example')"))[0]
    assert not grade(upload, upload.code.replace("sent.filename)", "secure_filename(sent.filename))"))[0]
    profile = task("내 정보 바꾸기")
    assert not grade(profile, profile.code.replace(", req.body", ", { $set: req.body }"))[0]
    image, folder, title = task("이미지 만들기"), task("그림 폴더 열어 주기"), task("제목 검사하기")
    assert not grade(image, image.solution.replace("USER shop\n", ""))[0]
    assert not grade(folder, folder.solution.replace("location /static/", "location /static"))[0]
    assert not grade(title, title.solution.replace('"$TITLE"', '"${{ github.event.pull_request.title }}"'))[0]
    assert not grade(title, title.solution.replace("on: pull_request\n", "on: pull_request_target\n").replace("@v5\n", "@v5\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"))[0]


def test_other_right_answers_in_new_tasks():
    fetch, cart, upload, profile = (task(t) for t in ("사진 가져오기", "장바구니 되살리기", "사진 올리기", "내 정보 바꾸기"))
    assert grade(fetch, fetch.solution.replace("parts = urlsplit(url)", "host = urlparse(url).hostname").replace('parts.scheme != "https" or parts.hostname', "host"))[0]
    assert grade(cart, '@app.get("/cart")\ndef cart():\n    items = session.get("cart", [])\n    return render_template("cart.html", items=items)')[0]
    assert grade(upload, upload.solution.replace("uuid.uuid4().hex", "secrets.token_hex(16)"))[0]
    assert grade(profile, profile.solution.replace("{ name: String(name), intro: String(intro) }", "{ $set: { name, intro } }"))[0]
    go = task("상품 찾기")
    assert grade(go, go.solution.replace('fmt.Fprintf(w, "<h1>%s: %d개</h1>", html.EscapeString(word), count)', 'page.Execute(w, map[string]any{"Word": word, "Count": count})'))[0]
    assert not grade(go, go.solution.replace("html.EscapeString(word)", "word"))[0]
    folder = task("그림 폴더 열어 주기")
    assert grade(folder, folder.solution.replace("alias /srv/shop/static/;", "root /srv/shop;"))[0]


def test_cloud_and_library_tasks():
    kube, cloud, libs = task("쿠버네티스에 올리기"), task("클라우드 서버 열기"), task("라이브러리 올리기")
    assert len(grade(kube, kube.code)[1]) == 4 and len(grade(cloud, cloud.code)[1]) == 4 and len(grade(libs, libs.code)[1]) == 4  # 글에 적은 수와 같다
    assert not grade(kube, kube.solution.replace("          runAsNonRoot: true\n", ""))[0]
    assert not grade(kube, kube.solution.replace("persistentVolumeClaim:\n          claimName: shop-photos", "hostPath:\n          path: /srv/photos"))[0]
    assert grade(kube, kube.solution.replace(":1.4.2", "@sha256:" + "a" * 64).replace("runAsNonRoot: true", "runAsUser: 1000"))[0]
    assert not grade(cloud, cloud.solution.replace('["0.0.0.0/0"]', '["203.0.113.10/32"]'))[0]
    assert not grade(cloud, cloud.solution.replace("  storage_encrypted   = true\n", ""))[0]
    assert grade(cloud, cloud.solution.replace("password            = var.db_password", "manage_master_user_password = true"))[0]
    assert not grade(libs, libs.solution.replace("https://", "http://"))[0]
    assert not grade(libs, libs.solution.replace("${log4j.version}", "2.17.0").replace("log4j-core</artifactId>\n      <version>2.17.0</version>", "log4j-core</artifactId>"))[0]


def test_missing_admin_check_task():
    admin = task("관리자 주소 막기")
    assert [i.key for i in grade(admin, admin.code)[1]] == ["noguard"]
    assert grade(admin, admin.code.replace('"/admin/points", async', '"/admin/points", requireAdmin, async'))[0]
    assert not grade(admin, admin.code.replace(", requireAdmin", ""))[0]
