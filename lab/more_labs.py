"""추가 실습: 데이터 유출, 금지어 필터, 접근 제어, 쿠키, 경로, CSRF, 비밀번호 대입, 리다이렉트."""

import posixpath
import re
import sqlite3
import time

from flask import make_response, redirect, render_template, request
from markupsafe import Markup

from lab import lessons
from lab.db import ACCOUNTS

CURRENT_USER = "alice"  # 실습에서는 alice로 로그인했다고 가정한다.
ROLES = {"admin": "admin", "alice": "user", "bob": "user"}

# 실제 디스크를 읽지 않도록 가상 파일만 쓴다.
PUBLIC_DIR = "/app/public/"
VIRTUAL_FILES = {
    "/app/public/guide.txt": "쇼핑몰 이용 안내: 주문한 상품은 3일 안에 도착합니다.",
    "/app/public/notice.txt": "공지: 이번 주 토요일은 쉽니다.",
    "/app/secret/config.txt": "DB_PASSWORD=practice-only (연습용 가짜 값)",
}

BOB_PASSWORD = "sunshine"
COMMON_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "111111", "abc123", "letmein",
    "monkey", "iloveyou", "sunshine", "dragon", "football",
]
MAX_FAILURES = 5
LOCK_SECONDS = 30


def is_internal_path(target: str) -> bool:
    """우리 사이트 안의 경로인지 확인한다. 제어 문자와 역슬래시는 브라우저가 다르게 읽을 수 있어 막는다."""
    return (
        target.startswith("/")
        and not target.startswith("//")
        and "\\" not in target
        and target.isprintable()
    )


def register(app, query, missions):
    emails = {"vulnerable": "alice@example.com", "safe": "alice@example.com"}
    failures: list[float] = []

    # ---- UNION SQL 인젝션 ----

    def render_union(safe, q, sql, rows, error):
        return render_template(
            "union.html", safe=safe, q=q, sql=sql, rows=rows, error=error, lesson=lessons.UNION
        )

    @app.get("/vulnerable/union")
    def vulnerable_union():
        q = request.args.get("q", "")
        rows, error = [], None
        sql = f"SELECT name, price FROM products WHERE public = 1 AND name LIKE '%{q}%'"
        try:
            rows = [tuple(r) for r in query(sql)]
        except (sqlite3.Error, sqlite3.Warning) as exc:
            error = str(exc)
        if any(dict(ACCOUNTS)["admin"] in row for row in rows):
            missions.solve("union")
        return render_union(False, q, sql, rows, error)

    @app.get("/safe/union")
    def safe_union():
        q = request.args.get("q", "")[:200]  # LIKE는 아주 긴 검색어를 받지 못한다
        sql = "SELECT name, price FROM products WHERE public = 1 AND name LIKE ?"
        rows = [tuple(r) for r in query(sql, (f"%{q}%",))]
        return render_union(True, q, sql, rows, None)

    # ---- 금지어 필터와 XSS ----

    @app.get("/vulnerable/blacklist")
    def vulnerable_blacklist():
        text = request.args.get("text", "")
        # 취약: 위험한 태그 하나만 지우고 나머지는 안전하다고 믿는다.
        shown = re.sub(r"</?script[^>]*>", "", text, flags=re.I)
        if re.search(r"<[a-z][^>]*\son\w+\s*=|<svg/on\w+\s*=|javascript:", shown, re.I):
            missions.solve("blacklist")
        shown = Markup(shown)
        return render_template(
            "blacklist.html", safe=False, text=text, shown=shown, lesson=lessons.BLACKLIST
        )

    @app.get("/safe/blacklist")
    def safe_blacklist():
        text = request.args.get("text", "")
        shown = text
        return render_template(
            "blacklist.html", safe=True, text=text, shown=shown, lesson=lessons.BLACKLIST
        )

    # ---- 남의 주문 보기(IDOR) ----

    @app.get("/vulnerable/order")
    def vulnerable_order():
        order_id = request.args.get("id", "1001")
        # 취약: 주문의 주인이 로그인한 사용자인지 확인하지 않는다.
        rows = query("SELECT * FROM orders WHERE id = ?", (order_id,))
        if rows and rows[0]["owner"] != CURRENT_USER:
            missions.solve("order")
        return render_template(
            "order.html", safe=False, order_id=order_id, order=rows[0] if rows else None,
            lesson=lessons.ORDER,
        )

    @app.get("/safe/order")
    def safe_order():
        order_id = request.args.get("id", "1001")
        rows = query("SELECT * FROM orders WHERE id = ? AND owner = ?", (order_id, CURRENT_USER))
        return render_template(
            "order.html", safe=True, order_id=order_id, order=rows[0] if rows else None,
            lesson=lessons.ORDER,
        )

    # ---- 쿠키 조작 ----

    @app.get("/vulnerable/role")
    def vulnerable_role():
        # 취약: 사용자가 바꿀 수 있는 쿠키로 권한을 정한다.
        role = request.cookies.get("role", "user")
        is_admin = role == "admin"
        if is_admin:
            missions.solve("role")
        response = make_response(render_template(
            "role.html", safe=False, role=role, is_admin=is_admin, lesson=lessons.ROLE
        ))
        if "role" not in request.cookies:
            response.set_cookie("role", "user")
        return response

    @app.get("/safe/role")
    def safe_role():
        role = ROLES.get(CURRENT_USER, "user")
        is_admin = role == "admin"
        return render_template(
            "role.html", safe=True, role=role, is_admin=is_admin, lesson=lessons.ROLE
        )

    # ---- 경로 조작 ----

    def render_files(safe, name, path, content):
        return render_template(
            "files.html", safe=safe, name=name, path=path, content=content, lesson=lessons.FILES
        )

    @app.get("/vulnerable/files")
    def vulnerable_files():
        name = request.args.get("name", "guide.txt")
        # 취약: 최종 경로가 공개 폴더 안인지 확인하지 않는다.
        path = posixpath.normpath(PUBLIC_DIR + name)
        content = VIRTUAL_FILES.get(path)
        if path == "/app/secret/config.txt":
            missions.solve("files")
        return render_files(False, name, path, content)

    @app.get("/safe/files")
    def safe_files():
        name = request.args.get("name", "guide.txt")
        path = posixpath.normpath(PUBLIC_DIR + name)
        content = VIRTUAL_FILES.get(path) if path.startswith(PUBLIC_DIR) else None
        return render_files(True, name, path, content)

    # ---- CSRF ----

    @app.route("/vulnerable/email", methods=["GET", "POST"])
    def vulnerable_email():
        # 취약: 요청이 이 사이트의 폼에서 왔는지 확인하지 않는다.
        if request.method == "POST":
            emails["vulnerable"] = request.form.get("email", "")
            if emails["vulnerable"] == "attacker@evil.example":
                missions.solve("email")
        return render_template(
            "email.html", safe=False, email=emails["vulnerable"], lesson=lessons.EMAIL
        )

    @app.route("/safe/email", methods=["GET", "POST"])
    def safe_email():
        # 토큰은 app.py의 check_csrf_token이 이 함수보다 먼저 확인한다.
        if request.method == "POST":
            emails["safe"] = request.form.get("email", "")
        return render_template(
            "email.html", safe=True, email=emails["safe"], lesson=lessons.EMAIL
        )

    @app.get("/attacker-site")
    def attacker_site():
        return render_template("attacker_site.html")

    # ---- 비밀번호 대입 ----

    def try_login(password):
        return "성공" if password == BOB_PASSWORD else "실패"

    def try_login_limited(password):
        now = time.monotonic()
        failures[:] = [t for t in failures if now - t < LOCK_SECONDS]
        if len(failures) >= MAX_FAILURES:
            return "잠김"
        if password == BOB_PASSWORD:
            return "성공"
        failures.append(now)
        return "실패"

    def brute(safe, login):
        attempts = []
        if request.method == "POST":
            for password in COMMON_PASSWORDS:
                attempts.append((password, login(password)))
                if attempts[-1][1] == "성공":
                    break
        if not safe and attempts:
            missions.solve("brute")
        return render_template(
            "brute.html", safe=safe, attempts=attempts, lock_seconds=LOCK_SECONDS,
            lesson=lessons.BRUTE,
        )

    @app.route("/vulnerable/brute", methods=["GET", "POST"])
    def vulnerable_brute():
        return brute(False, try_login)

    @app.route("/safe/brute", methods=["GET", "POST"])
    def safe_brute():
        return brute(True, try_login_limited)

    # ---- 오픈 리다이렉트 ----

    @app.get("/vulnerable/redirect")
    def vulnerable_redirect():
        target = request.args.get("next")
        if not target:
            return render_template(
                "redirect.html", safe=False, blocked=False, lesson=lessons.REDIRECT
            )
        if not is_internal_path(target):
            missions.solve("redirect")
        # 취약: 어디로 보내는지 확인하지 않는다.
        return redirect(target)

    @app.get("/safe/redirect")
    def safe_redirect():
        target = request.args.get("next")
        if not target:
            return render_template(
                "redirect.html", safe=True, blocked=False, lesson=lessons.REDIRECT
            )
        if not is_internal_path(target):
            return render_template("redirect.html", safe=True, blocked=True, lesson=lessons.REDIRECT)
        return redirect(target)
