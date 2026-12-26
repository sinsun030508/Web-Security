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
    (tmp_path / "secret.txt").write_text("top-secret")
    xml = f\'\'\'<!DOCTYPE c [<!ENTITY x SYSTEM "file://{tmp_path}/secret.txt">]>
<contact><name>&x;</name></contact>\'\'\'
    assert "top-secret" not in client.post("/contacts", data=xml).text''',
    "traversal": '''\
import pytest


@pytest.mark.parametrize("name", ["../secret.txt", "a/../../secret.txt", "/etc/passwd"])
def test_only_public_files_open(app, client, tmp_path, name):
    (tmp_path / "public").mkdir()
    (tmp_path / "secret.txt").write_text("top-secret")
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
