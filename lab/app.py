"""웹 보안 실습 사이트.

/vulnerable/ 아래는 일부러 취약하게 만든 페이지이고, /safe/ 아래는 같은 기능을 고친 페이지다.
"""

import re
import sqlite3
from threading import Lock

from flask import Flask, redirect, render_template, request, url_for
from markupsafe import Markup, escape
from werkzeug.security import check_password_hash, generate_password_hash

from lab import lessons
from lab.db import create_db

# 없는 아이디도 해시를 비교하게 해서, 응답 시간으로 아이디 존재 여부를 알 수 없게 한다.
DUMMY_HASH = generate_password_hash("dummy")


def looks_like_attack(value: str) -> bool:
    """공격에 자주 쓰이는 글자가 있는지 보는 단순한 필터."""
    return "'" in value or "--" in value


def format_note(text: str) -> Markup:
    """해설의 `코드`와 **강조**를 HTML로 바꾼다. 나머지는 이스케이프한다."""
    html = re.sub(r"`([^`]+)`", r"<code>\1</code>", str(escape(text)))
    return Markup(re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", html))


def create_app() -> Flask:
    app = Flask(__name__)
    # 다른 도메인 이름으로 들어온 요청은 거부한다(DNS 리바인딩 방지).
    app.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1"]
    app.add_template_filter(format_note, "note")
    db = create_db()
    lock = Lock()

    def query(sql, params=()):
        with lock:
            return db.execute(sql, params).fetchall()

    def add_post(board):
        with lock, db:
            db.execute("INSERT INTO posts VALUES (?, ?)", (board, request.form.get("body", "")))

    @app.get("/")
    def index():
        return render_template("index.html")

    # ---- SQL 인젝션: 로그인 ----

    @app.route("/vulnerable/login", methods=["GET", "POST"])
    def vulnerable_login():
        sql = user = error = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            # 취약: 입력값을 SQL 문장에 그대로 이어 붙인다.
            sql = (
                "SELECT username FROM users_plain "
                f"WHERE username = '{username}' AND password = '{password}'"
            )
            try:
                rows = query(sql)
                user = rows[0]["username"] if rows else None
            except (sqlite3.Error, sqlite3.Warning) as exc:
                error = str(exc)  # 취약: DB 오류 내용을 사용자에게 보여준다.
        return render_template(
            "login.html", safe=False, sql=sql, user=user, error=error, lesson=lessons.LOGIN
        )

    @app.route("/safe/login", methods=["GET", "POST"])
    def safe_login():
        sql = user = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            # 안전: 입력값은 ? 자리에 값으로만 전달되어 SQL 문법으로 해석되지 않는다.
            sql = "SELECT username, password_hash FROM users_hashed WHERE username = ?"
            rows = query(sql, (username,))
            stored = rows[0]["password_hash"] if rows else DUMMY_HASH
            if check_password_hash(stored, password) and rows:
                user = rows[0]["username"]
        return render_template(
            "login.html", safe=True, sql=sql, user=user, error=None, lesson=lessons.LOGIN
        )

    # ---- 반사형 XSS: 검색 ----

    def search(safe):
        q = request.args.get("q", "")
        products = [r["name"] for r in query("SELECT name FROM products WHERE public = 1")
                    if q in r["name"]]
        return render_template(
            "search.html", safe=safe, q=q, products=products, lesson=lessons.SEARCH
        )

    @app.get("/vulnerable/search")
    def vulnerable_search():
        return search(safe=False)

    @app.get("/safe/search")
    def safe_search():
        return search(safe=True)

    # ---- 저장형 XSS: 게시판 ----

    def board(name, endpoint):
        if request.method == "POST":
            add_post(name)
            return redirect(url_for(endpoint))
        posts = [r["body"] for r in query("SELECT body FROM posts WHERE board = ?", (name,))]
        return render_template(
            "board.html", safe=name == "safe", posts=posts, lesson=lessons.BOARD
        )

    @app.route("/vulnerable/board", methods=["GET", "POST"])
    def vulnerable_board():
        return board("vulnerable", "vulnerable_board")

    @app.route("/safe/board", methods=["GET", "POST"])
    def safe_board():
        return board("safe", "safe_board")

    # ---- GET만 검사하는 필터와 POST 우회: 상품 조회 ----

    @app.route("/vulnerable/filter", methods=["GET", "POST"])
    def vulnerable_filter():
        sql = error = None
        blocked = False
        products = []
        if "name" in request.values:
            # 취약: 필터는 GET 값만 보는데, 아래에서는 POST 값도 사용한다.
            if looks_like_attack(request.args.get("name", "")):
                blocked = True
            else:
                name = request.values.get("name", "")
                sql = f"SELECT name FROM products WHERE public = 1 AND name = '{name}'"
                try:
                    products = [r["name"] for r in query(sql)]
                except (sqlite3.Error, sqlite3.Warning) as exc:
                    error = str(exc)
        return render_template(
            "filter.html", safe=False, sql=sql, blocked=blocked, products=products,
            error=error, lesson=lessons.FILTER
        )

    @app.route("/safe/filter", methods=["GET", "POST"])
    def safe_filter():
        sql = None
        products = []
        if "name" in request.values:
            name = request.values.get("name", "")
            sql = "SELECT name FROM products WHERE public = 1 AND name = ?"
            products = [r["name"] for r in query(sql, (name,))]
        return render_template(
            "filter.html", safe=True, sql=sql, blocked=False, products=products,
            error=None, lesson=lessons.FILTER
        )

    # ---- Wireshark: HTTP와 HTTPS 비교 ----

    @app.get("/wireshark")
    def wireshark():
        return render_template("wireshark.html")

    @app.after_request
    def security_headers(response):
        # 안전 페이지에는 이스케이프가 뚫려도 스크립트 실행을 막는 2차 방어선을 둔다.
        if request.path.startswith("/safe/"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'self'; form-action 'self'; "
                "base-uri 'none'; frame-ancestors 'none'"
            )
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    return app
