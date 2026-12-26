"""고쳤는지 확인하는 테스트: 문제 종류마다 공격을 그대로 보내 보는 pytest 코드.

tests/test_code_tests.py가 이 글을 실제로 실행해, 취약한 앱에서는 실패하고 고친 앱에서는 통과하는지 확인한다.
"""

SETUP = '''\
# tests/conftest.py
import pytest
from shop import create_app  # 내 앱을 만드는 함수


@pytest.fixture
def app():
    app = create_app()
    app.testing = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()
'''

TESTS = {
    "sqli": '''\
def test_search_does_not_run_sql(client):
    attack = "x' UNION SELECT 'te' || 'sted', '' --"
    page = client.get("/products", query_string={"q": attack}).text
    assert "tested" not in page  # DB가 두 글자를 이어 붙였다면 SQL로 실행된 것''',
    "nosql": '''\
def test_login_accepts_only_text(client):
    reply = client.post("/login", json={"id": "admin", "pw": {"$ne": ""}})
    assert reply.status_code in (400, 401)''',
    "cmdi": '''\
import pytest


@pytest.mark.parametrize("sign", [";", "&&", "|"])
def test_host_is_not_a_command(client, sign):
    page = client.get("/ping", query_string={"host": f"127.0.0.1{sign} id"}).text
    assert "uid=" not in page''',
    "ssti": '''\
def test_greeting_is_not_a_template(client):
    page = client.get("/hello", query_string={"greeting": "{{ 1234 * 4321 }}"}).text
    assert "5332114" not in page''',
    "xss": '''\
def test_search_word_is_shown_as_text(client):
    page = client.get("/search", query_string={"q": "<i id=probe>"}).text
    assert "<i id=probe>" not in page  # &lt;i id=probe&gt; 로 나와야 한다''',
    "deserialize": '''\
import pickle


def test_saved_data_is_not_code(client, tmp_path):
    mark = tmp_path / "opened"

    class Trap:
        def __reduce__(self):
            return open, (str(mark), "w")  # 되살리는 순간 파일을 만든다

    client.post("/import", data=pickle.dumps(Trap()))
    assert not mark.exists()''',
    "xxe": '''\
def test_xml_does_not_open_files(client, tmp_path):
    (tmp_path / "secret.txt").write_text("top-secret", encoding="utf-8")
    xml = f\'\'\'<!DOCTYPE c [<!ENTITY x SYSTEM "file://{tmp_path}/secret.txt">]>
<contact><name>&x;</name></contact>\'\'\'
    assert "top-secret" not in client.post("/contacts", data=xml).text''',
    "traversal": '''\
import pytest


@pytest.mark.parametrize("name", ["../secret.txt", "a/../../secret.txt", "/etc/passwd"])
def test_only_public_files_open(app, client, tmp_path, name):
    (tmp_path / "public").mkdir()
    (tmp_path / "secret.txt").write_text("top-secret", encoding="utf-8")
    app.config["FILES"] = str(tmp_path / "public")
    reply = client.get("/files", query_string={"name": name})
    assert "top-secret" not in reply.text and "root:" not in reply.text''',
    "upload": '''\
import io


def test_only_pictures_are_accepted(client):
    page = io.BytesIO(b"<script>alert(1)</script>")
    reply = client.post("/avatar", data={"file": (page, "me.png.html")})
    assert reply.status_code == 400''',
    "zipslip": '''\
import io
import zipfile


def test_zip_stays_in_its_folder(app, client, tmp_path):
    app.config["UPLOADS"] = str(tmp_path / "uploads")
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w") as z:
        z.writestr("../outside.txt", "x")
    box.seek(0)
    client.post("/theme", data={"file": (box, "theme.zip")})
    assert not (tmp_path / "outside.txt").exists()''',
    "redirect": '''\
import pytest


@pytest.mark.parametrize("where", ["https://evil.example/", "//evil.example/", "/\\\\evil.example/"])
def test_login_returns_only_to_our_site(client, where):
    reply = client.get("/login", query_string={"next": where})
    assert "evil.example" not in reply.headers.get("Location", "")''',
    "ssrf": '''\
import pytest


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://2130706433/", "http://169.254.169.254/latest/"])
def test_preview_does_not_open_inner_address(client, monkeypatch, url):
    asked = []
    monkeypatch.setattr("shop.preview.fetch", lambda url: asked.append(url) or "")
    client.get("/preview", query_string={"url": url})
    assert asked == []  # 주소를 여는 함수까지 가면 안 된다''',
    "hostlink": '''\
import pytest


@pytest.mark.parametrize("header", ["Host", "X-Forwarded-Host"])
def test_reset_link_goes_to_our_site(client, monkeypatch, header):
    sent = []
    monkeypatch.setattr("shop.mail.send", lambda to, body: sent.append(body))
    client.post("/password/forgot", data={"email": "alice@example.com"}, headers={header: "evil.example"})
    assert all("evil.example" not in body for body in sent)''',
    "owner": '''\
def test_other_members_order_is_hidden(client):
    client.post("/login", data={"name": "alice", "pw": "alice-pass"})
    assert client.get("/orders/1001").status_code == 200  # 내 주문
    assert client.get("/orders/1002").status_code in (403, 404)  # bob의 주문''',
    "noguard": '''\
ADMIN = [("GET", "/admin/members"), ("POST", "/admin/points")]  # 관리자 주소를 모두 적는다


def test_admin_pages_need_admin(client):
    for method, path in ADMIN:  # 로그인하지 않은 사람
        assert client.open(path, method=method).status_code in (302, 401, 403), path
    client.post("/login", data={"name": "alice", "pw": "alice-pass"})
    for method, path in ADMIN:  # 보통 회원
        assert client.open(path, method=method).status_code in (403, 404), path''',
    "mass": '''\
def test_member_cannot_become_admin(client):
    client.post("/login", data={"name": "alice", "pw": "alice-pass"})
    client.post("/profile", json={"name": "alice", "role": "admin"})
    assert client.get("/profile").json["role"] == "user"''',
    "csrf": '''\
def test_change_needs_our_form(app, client):
    app.config["WTF_CSRF_ENABLED"] = True  # 테스트에서 꺼 두었다면 이 테스트에서만 켠다
    client.post("/login", data={"name": "alice", "pw": "alice-pass"})
    reply = client.post("/email", data={"email": "me@evil.example"})
    assert reply.status_code in (400, 403)''',
    "cookie": '''\
def test_login_cookie_is_protected(client):
    reply = client.post("/login", data={"name": "alice", "pw": "alice-pass"})
    cookie = reply.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite" in cookie''',
    "cors": '''\
import pytest


@pytest.mark.parametrize("site", ["https://evil.example", "https://shop.example.evil.example", "null"])
def test_other_sites_cannot_read(client, site):
    reply = client.get("/api/me", headers={"Origin": site})
    assert reply.headers.get("Access-Control-Allow-Origin") not in (site, "*")''',
    "jwt": '''\
import base64
import json


def part(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


def test_unsigned_token_is_refused(client):
    token = part({"alg": "none", "typ": "JWT"}) + "." + part({"sub": "admin"}) + "."
    reply = client.get("/api/me", headers={"Authorization": f"Bearer {token}"})
    assert reply.status_code == 401''',
    "errors": '''\
def test_error_page_says_little(app, client):
    app.testing = False  # 실제로 켰을 때처럼 오류 화면을 받는다
    page = client.get("/products/abc").text
    assert "Traceback" not in page and ".py" not in page''',
    "webhook": '''\
import pytest


@pytest.mark.parametrize("sign", ["", "0" * 64])
def test_fake_payment_is_refused(client, sign):
    news = {"orderId": 1001, "status": "DONE"}
    reply = client.post("/webhooks/payment", json=news, headers={"X-Pay-Signature": sign})
    assert reply.status_code in (400, 401, 403)''',
    "race": '''\
from concurrent.futures import ThreadPoolExecutor


def test_coupon_works_once(app):
    def use(_):
        return app.test_client().post("/coupon", data={"code": "SPRING"}).status_code

    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(use, range(8)))
    assert codes.count(200) == 1''',
    "redos": '''\
import time

from shop.checks import NAME  # 입력을 확인하는 정규식


def test_long_name_is_checked_quickly():
    start = time.perf_counter()
    NAME.fullmatch("a" * 26 + "!")
    assert time.perf_counter() - start < 0.2''',
    "apinologin": '''\
OPEN = {"/", "/login", "/static/<path:filename>"}  # 로그인 없이 열려야 하는 곳


def test_everything_else_needs_login(app, client):
    for rule in app.url_map.iter_rules():
        if rule.rule in OPEN or rule.arguments or "GET" not in rule.methods:
            continue
        assert client.get(rule.rule).status_code in (302, 401, 403), rule.rule''',
}

NODE_SETUP = '''\
// tests/security.test.mjs 맨 위에 한 번만 적는다. 서버를 켜 두고 돌리므로, 어느 언어로 만든 서버든 쓸 수 있다
import test from "node:test";
import assert from "node:assert/strict";

const SHOP = process.env.SHOP || "http://127.0.0.1:3000";
const get = (path, headers = {}) => fetch(SHOP + path, { headers, redirect: "manual" });
const post = (path, data, headers = {}) =>
  fetch(SHOP + path, { method: "POST", body: new URLSearchParams(data), headers, redirect: "manual" });
const login = async () => {
  const reply = await post("/login", { name: "alice", pw: "alice-pass" });
  return { cookie: reply.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ") };
};
'''

NODE_TESTS = {
    "sqli": '''\
test("검색어를 SQL로 실행하지 않는다", async () => {
  const attack = "x' UNION SELECT 'te' || 'sted', '' --";
  const page = await (await get("/products?q=" + encodeURIComponent(attack))).text();
  assert.ok(!page.includes("tested"));  // DB가 두 글자를 이어 붙였다면 SQL로 실행된 것
});''',
    "nosql": '''\
test("로그인은 글자만 받는다", async () => {
  const reply = await fetch(SHOP + "/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id: "admin", pw: { $ne: "" } }),
  });
  assert.ok([400, 401].includes(reply.status));
});''',
    "cmdi": '''\
test("호스트 이름을 명령으로 읽지 않는다", async () => {
  for (const sign of [";", "&&", "|"]) {
    const page = await (await get("/ping?host=" + encodeURIComponent(`127.0.0.1${sign} id`))).text();
    assert.ok(!page.includes("uid="), sign);
  }
});''',
    "xss": '''\
test("검색어를 글자로 보여 준다", async () => {
  const page = await (await get("/search?q=" + encodeURIComponent("<i id=probe>"))).text();
  assert.ok(!page.includes("<i id=probe>"));
});''',
    "traversal": '''\
test("공개 폴더 밖의 파일을 열지 않는다", async () => {
  for (const name of ["../../../../../../../../etc/passwd", "/etc/passwd"]) {
    const page = await (await get("/files?name=" + encodeURIComponent(name))).text();
    assert.ok(!page.includes("root:"), name);
  }
});''',
    "upload": '''\
test("그림이 아닌 파일을 받지 않는다", async () => {
  const form = new FormData();
  form.append("file", new Blob(["<script>alert(1)</script>"]), "me.png.html");
  const reply = await fetch(SHOP + "/avatar", { method: "POST", body: form });
  assert.equal(reply.status, 400);
});''',
    "redirect": '''\
test("로그인한 뒤 우리 사이트로만 돌아간다", async () => {
  for (const where of ["https://evil.example/", "//evil.example/", "/\\\\evil.example/"]) {
    const reply = await get("/login?next=" + encodeURIComponent(where));
    assert.ok(!(reply.headers.get("location") || "").includes("evil.example"), where);
  }
});''',
    "owner": '''\
test("다른 회원의 주문은 보이지 않는다", async () => {
  const alice = await login();
  assert.equal((await get("/orders/1001", alice)).status, 200);  // 내 주문
  assert.ok([403, 404].includes((await get("/orders/1002", alice)).status));  // bob의 주문
});''',
    "noguard": '''\
test("관리자 주소는 관리자만 부를 수 있다", async () => {
  const alice = await login();
  for (const [method, path] of [["GET", "/admin/members"], ["POST", "/admin/points"]]) {  // 관리자 주소를 모두 적는다
    for (const headers of [{}, alice]) {
      const reply = await fetch(SHOP + path, { method, headers, redirect: "manual" });
      assert.ok([302, 401, 403, 404].includes(reply.status), `${method} ${path}: ${reply.status}`);
    }
  }
});''',
    "mass": '''\
test("회원이 스스로 관리자가 되지 못한다", async () => {
  const alice = await login();
  await fetch(SHOP + "/profile", {
    method: "POST",
    headers: { ...alice, "Content-Type": "application/json" },
    body: JSON.stringify({ name: "alice", role: "admin" }),
  });
  assert.equal((await (await get("/profile", alice)).json()).role, "user");
});''',
    "csrf": '''\
test("우리 화면의 폼에서 온 요청만 받는다", async () => {
  const headers = { ...(await login()), Origin: "https://evil.example" };
  const reply = await post("/email", { email: "me@evil.example" }, headers);
  assert.ok([400, 403].includes(reply.status));
});''',
    "cookie": '''\
test("로그인 쿠키에 보호 설정이 있다", async () => {
  const reply = await post("/login", { name: "alice", pw: "alice-pass" });
  const [cookie] = reply.headers.getSetCookie();
  for (const word of ["HttpOnly", "Secure", "SameSite"]) assert.match(cookie, new RegExp(word, "i"));
});''',
    "cors": '''\
test("다른 사이트가 읽지 못한다", async () => {
  for (const site of ["https://evil.example", "https://shop.example.evil.example", "null"]) {
    const reply = await get("/api/me", { Origin: site });
    assert.ok(![site, "*"].includes(reply.headers.get("access-control-allow-origin")), site);
  }
});''',
    "jwt": '''\
test("서명 없는 토큰을 받지 않는다", async () => {
  const part = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const token = `${part({ alg: "none", typ: "JWT" })}.${part({ sub: "admin" })}.`;
  assert.equal((await get("/api/me", { Authorization: `Bearer ${token}` })).status, 401);
});''',
    "errors": '''\
test("오류 화면이 서버의 속을 드러내지 않는다", async () => {
  const page = await (await get("/products/abc")).text();
  assert.doesNotMatch(page, /Traceback|node_modules|\\.(?:py|js|java):\\d+/);
});''',
    "webhook": '''\
test("서명이 틀린 결제 알림을 받지 않는다", async () => {
  for (const sign of ["", "0".repeat(64)]) {
    const headers = { "Content-Type": "application/json", "X-Pay-Signature": sign };
    const body = JSON.stringify({ orderId: 1001, status: "DONE" });
    const reply = await fetch(SHOP + "/webhooks/payment", { method: "POST", headers, body });
    assert.ok([400, 401, 403].includes(reply.status), String(reply.status));
  }
});''',
    "race": '''\
test("쿠폰은 한 번만 쓰인다", async () => {
  const replies = await Promise.all(Array.from({ length: 8 }, () => post("/coupon", { code: "SPRING" })));
  assert.equal(replies.filter((r) => r.status === 200).length, 1);
});''',
}
