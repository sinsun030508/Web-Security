"""화면에 보여 주는 테스트 코드가 취약한 앱에서는 실패하고 고친 앱에서는 통과하는지, 작은 앱을 만들어 실제로 돌려 본다."""

import base64
import hmac
import inspect
import json
import os
import pickle
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import types
import urllib.parse
import zipfile
from pathlib import Path

import pytest
from flask import Flask, Response, abort, jsonify, redirect, render_template_string, request, session
from markupsafe import escape
from werkzeug.serving import make_server
from test_pcap_auto import client  # noqa: F401

from lab.code_base import HELP
from lab.code_check import check_code
from lab.code_tests import NODE_SETUP, NODE_TESTS, SETUP, TESTS
from lab.host_name import inner_address

MEMBERS, ORDERS = {"alice": "alice-pass", "bob": "bob-pass"}, {1001: "alice", 1002: "bob"}


def make(safe):
    """취약한 앱과 고친 앱. 셸과 외부 접속은 흉내만 낸다."""
    shop, mail, preview, checks = (types.ModuleType(n) for n in ("shop", "shop.mail", "shop.preview", "shop.checks"))
    mail.send, preview.fetch = lambda to, body: None, lambda url: ""
    checks.NAME = re.compile(r"[a-z]+" if safe else r"(a|a)+")
    shop.mail, shop.preview, shop.checks = mail, preview, checks
    app = Flask("shop")
    app.secret_key = "test"
    app.config.update(SESSION_COOKIE_SECURE=safe, SESSION_COOKIE_SAMESITE="Lax" if safe else None, SESSION_COOKIE_HTTPONLY=safe, FILES=".", UPLOADS=".")
    role, used, lock = {"alice": "user"}, [], threading.Lock()

    @app.get("/products")
    def products():
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE products (name, price)")
        q = request.args["q"]
        rows = db.execute("SELECT name, price FROM products WHERE name = ?", (q,)) if safe else db.execute(f"SELECT name, price FROM products WHERE name = '{q}'")
        return str(rows.fetchall())

    @app.get("/products/<number>")
    def product(number):
        if safe:
            abort(404)
        return 'Traceback (most recent call last):\n  File "/srv/shop.py", line 3'

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.is_json:
            sent = request.json
            if safe and not isinstance(sent["pw"], str):
                abort(400)
            return "ok"
        if request.method == "POST":
            if MEMBERS.get(request.form["name"]) != request.form["pw"]:
                abort(401)
            session["name"] = request.form["name"]
            return "ok"
        where = request.args.get("next", "/")
        return redirect(where if not safe or re.fullmatch(r"/(?![/\\]).*", where) else "/")

    @app.get("/admin/members")
    def members():
        return abort(403) if session.get("name") != "admin" else "members"

    @app.post("/admin/points")
    def points():
        return abort(403) if safe and session.get("name") != "admin" else "ok"

    @app.get("/ping")
    def ping():
        host = request.args["host"]
        if safe and not re.fullmatch(r"[\w.-]+", host):
            abort(400)
        return "PING" + (" uid=33(www-data)" if re.search(r"[;&|]\s*id", host) else "")

    @app.get("/hello")
    def hello():
        return render_template_string("{{ g }}", g=request.args["greeting"]) if safe else render_template_string(request.args["greeting"])

    @app.get("/search")
    def search():
        return f"<p>{escape(request.args['q']) if safe else request.args['q']}</p>"

    @app.post("/import")
    def load():
        if not safe:
            pickle.loads(request.data)
        return "ok"

    @app.post("/contacts")
    def contacts():
        found = re.search(r'SYSTEM "file://([^"]+)"', request.get_data(as_text=True))
        return Path(found[1]).read_text("utf-8") if found and not safe else "ok"

    @app.get("/files")
    def files():
        if not safe and request.args["name"].endswith("etc/passwd"):  # 윈도우에도 있는 셈 친다
            return "root:x:0:0:root:/root:/bin/sh"
        folder = Path(app.config["FILES"]).resolve()
        path = (folder / request.args["name"]).resolve()
        if safe and not path.is_relative_to(folder) or not path.is_file():
            abort(404)
        return path.read_text("utf-8")

    @app.post("/avatar")
    def avatar():
        name = request.files["file"].filename
        return ("no", 400) if safe and not name.endswith(".png") or ".png" not in name else "ok"

    @app.post("/theme")
    def theme():
        folder = Path(app.config["UPLOADS"]).resolve()
        folder.mkdir(exist_ok=True)
        with zipfile.ZipFile(request.files["file"]) as box:
            for name in box.namelist():
                if safe and not (folder / name).resolve().is_relative_to(folder):
                    abort(400)
                (folder / name).write_bytes(box.read(name))
        return "ok"

    @app.get("/preview")
    def show():
        url = request.args["url"]
        if inner_address(url) if safe else urllib.parse.urlsplit(url).hostname == "localhost":
            abort(400)
        return preview.fetch(url)

    @app.post("/password/forgot")
    def forgot():
        host = "shop.example" if safe else request.headers.get("X-Forwarded-Host", request.host)
        mail.send(request.form["email"], f"https://{host}/reset?token=x")
        return "ok"

    @app.get("/orders/<int:number>")
    def order(number):
        if safe and ORDERS.get(number) != session.get("name"):
            abort(404)
        return f"{ORDERS[number]}의 주문"

    @app.route("/profile", methods=["GET", "POST"])
    def profile():
        if safe and "name" not in session:
            abort(401)
        if request.method == "POST":
            role["alice"] = request.json.get("role", "user") if not safe else "user"
        return jsonify(name="alice", role=role["alice"])

    @app.post("/email")
    def email():
        if safe and request.form.get("csrf_token") != session.get("csrf_token", "none"):
            abort(400)
        return "ok"

    @app.get("/api/me")
    def me():
        head, _, rest = request.headers.get("Authorization", "")[7:].partition(".")
        reply = Response("{}")
        if head:
            alg = json.loads(base64.urlsafe_b64decode(head + "=="))["alg"]
            if safe and (alg != "HS256" or not hmac.compare_digest(rest.partition(".")[2], "signature")):
                abort(401)
        origin = request.headers.get("Origin")
        if origin and (not safe or origin == "https://shop.example"):
            reply.headers["Access-Control-Allow-Origin"] = origin
        return reply

    @app.post("/coupon")
    def coupon():
        if safe:
            with lock:
                if used:
                    abort(409)
                used.append(1)
        else:
            if used:
                abort(409)
            time.sleep(.1)
            used.append(1)
        return "ok"

    @app.post("/webhooks/payment")
    def payment_done():
        made = hmac.new(b"hook-key", request.get_data(), "sha256").hexdigest()
        if safe and not hmac.compare_digest(made, request.headers.get("X-Pay-Signature", "")):
            abort(400)
        return "", 204

    @app.get("/admin")
    def admin():
        return "", 401 if safe else 200

    shop.create_app = lambda: app
    return app, {"shop": shop, "shop.mail": mail, "shop.preview": preview, "shop.checks": checks}


def run(key, safe, tmp_path, monkeypatch):
    """보여 주는 글을 pytest처럼 돌린다. 하나라도 틀리면 AssertionError."""
    app, modules = make(safe)
    app.testing = True
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)
    space = {}
    exec(compile(TESTS[key], key, "exec"), space)
    if key == "apinologin":  # 작은 앱에서 일부러 열어 둔 곳은 뺀다
        space["OPEN"] |= {r.rule for r in app.url_map.iter_rules()} - {"/admin"}
    tests = [f for name, f in space.items() if name.startswith("test_")]
    assert len(tests) == 1
    marks = [m for m in getattr(tests[0], "pytestmark", []) if m.name == "parametrize"]
    given = [{marks[0].args[0]: v} for v in marks[0].args[1]] if marks else [{}]
    results = []
    for number, values in enumerate(given):
        folder = tmp_path / str(number)
        folder.mkdir()
        ready = {"app": app, "client": app.test_client(), "tmp_path": folder, "monkeypatch": monkeypatch, **values}
        try:
            tests[0](**{name: ready[name] for name in inspect.signature(tests[0]).parameters})
            results.append(True)
        except AssertionError:
            results.append(False)
    return results


@pytest.mark.parametrize("key", TESTS)
def test_shown_test_tells_the_two_apps_apart(key, tmp_path, monkeypatch):
    (tmp_path / "bad").mkdir()
    (tmp_path / "good").mkdir()
    assert not all(run(key, False, tmp_path / "bad", monkeypatch)), "취약한 앱인데 통과했다"
    assert all(run(key, True, tmp_path / "good", monkeypatch)), "고친 앱인데 실패했다"


def test_shown_tests_are_real_kinds_and_clean():
    assert set(TESTS) <= set(HELP)
    compile(SETUP, "conftest", "exec")
    for key, code in TESTS.items():
        assert max(map(len, code.split("\n"))) <= 118, key
        assert not [i for i in check_code(code).issues if i.severity == "높음"], key
    assert set(NODE_TESTS) <= set(TESTS)
    for key, code in NODE_TESTS.items():
        assert max(map(len, code.split("\n"))) <= 118 and not [i for i in check_code(code, lang="js").issues if i.severity == "높음"], key


@pytest.mark.skipif(not shutil.which("node"), reason="Node가 없음")
@pytest.mark.parametrize("safe", [False, True])
def test_node_tests_tell_the_two_apps_apart(safe, tmp_path):
    version = subprocess.run(["node", "--version"], capture_output=True, text=True, encoding="utf-8").stdout
    if int(version[1:].split(".")[0]) < 20:
        pytest.skip("Node 20 이상이 필요함")
    app, _modules = make(safe)
    (tmp_path / "security.test.mjs").write_text(NODE_SETUP + "\n" + "\n\n".join(NODE_TESTS.values()) + "\n", encoding="utf-8")
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()} | {"SHOP": f"http://127.0.0.1:{server.port}"}
        out = subprocess.run(["node", "--test", "--test-reporter=tap", "security.test.mjs"], cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", timeout=50).stdout
    finally:
        server.shutdown()
    results = re.findall(r"^[ ]*(ok|not ok) \d+ - (?!security)", out, re.M)
    assert results == ["ok" if safe else "not ok"] * len(NODE_TESTS), out[-3000:]


def test_tests_are_on_the_screens(client):  # noqa: F811
    page = client.get("/code/cards?q=sqli").text
    assert "고쳤는지 확인하는 테스트" in page and "test_search_does_not_run_sql" in page and "conftest" in page
    code = 'from flask import request\n\n@app.get("/")\ndef f():\n    return db.execute("SELECT * FROM t WHERE a = \'" + request.args["q"] + "\'")\n'
    page = client.post("/code", data={"csrf_token": client.token, "code": code, "lang": "python"}).text
    assert 'href="/code/cards#sqli-test"' in page
    assert "sqli-test" in client.post("/code", data={"csrf_token": client.token, "code": '<?php $db->query("SELECT 1 WHERE a=" . $_GET["q"]);', "lang": "php"}).text
