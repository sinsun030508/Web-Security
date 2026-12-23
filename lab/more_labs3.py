"""추가 실습 3차: 블라인드 SQL 인젝션, 템플릿 인젝션(SSTI), 가격 조작.

SSTI는 안전을 위해 Jinja SandboxedEnvironment에서만 계산되게 한다(서버 코드 실행 불가).
"""

import sqlite3

from flask import render_template, request
from jinja2.sandbox import SandboxedEnvironment
from markupsafe import escape

from lab import lessons

# 가격은 서버가 가진 값이 진짜다.
PRICES = {"노트북": 1200000, "키보드": 80000, "마우스": 30000}

sandbox_env = SandboxedEnvironment()

# 샌드박스는 위험한 '기능'은 막지만 '계산 시간'은 막지 않는다.
# {% for %} 반복이나 ** 거듭제곱으로 아주 무거운 계산을 넣으면 서버가 느려질 수 있어,
# 길이와 몇 가지 문법을 미리 거른다(실습·심화 데모 공용).
SSTI_MAX_LEN = 200


def ssti_too_heavy(expr: str) -> bool:
    return len(expr) > SSTI_MAX_LEN or "{%" in expr or "**" in expr


def to_int(value, default):
    """잘못된 값이 와도 500 오류 대신 기본값을 쓴다."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def register(app, query, missions):
    # ---- 블라인드 SQL 인젝션 ----

    def blind(safe):
        username = request.args.get("username", "")
        exists = result = None
        if username:
            if safe:
                sql = "SELECT 1 FROM users_plain WHERE username = ?"
                exists = bool(query(sql, (username,)))
            else:
                sql = f"SELECT 1 FROM users_plain WHERE username = '{username}'"
                try:
                    exists = bool(query(sql))
                except (sqlite3.Error, sqlite3.Warning):
                    exists = False
                if "substr(password" in username.lower() and exists:
                    missions.solve("blind")
            result = "있음" if exists else "없음"
        return render_template("blind.html", safe=safe, username=username, result=result,
                               lesson=lessons.BLIND)

    app.add_url_rule("/vulnerable/blind", "vulnerable_blind", lambda: blind(False))
    app.add_url_rule("/safe/blind", "safe_blind", lambda: blind(True))

    # ---- 템플릿 인젝션(SSTI) ----

    def ssti(safe):
        greeting = request.args.get("greeting", "")
        rendered = None
        if greeting:
            if safe:
                rendered = escape(greeting)
            elif ssti_too_heavy(greeting):
                rendered = "입력이 너무 길거나 허용되지 않는 문법입니다({%, ** 또는 200자 초과 — 무거운 계산 방지)."
            else:
                try:
                    template = sandbox_env.from_string(greeting)
                    rendered = template.render()
                except Exception as exc:  # 샌드박스에서 식을 평가하다 나는 오류를 모두 글자로 보여 준다
                    rendered = f"템플릿 오류: {exc}"
                if rendered and rendered.strip() == "49":
                    missions.solve("ssti")
        return render_template("ssti.html", safe=safe, greeting=greeting, rendered=rendered,
                               lesson=lessons.SSTI)

    app.add_url_rule("/vulnerable/ssti", "vulnerable_ssti", lambda: ssti(False))
    app.add_url_rule("/safe/ssti", "safe_ssti", lambda: ssti(True))

    # ---- 가격 조작 ----

    def price_lab(safe):
        item = request.values.get("item", "노트북")
        if item not in PRICES:
            item = "노트북"
        quantity = max(1, to_int(request.values.get("quantity"), 1))
        total = None
        if request.values.get("checkout"):
            if safe:
                price = PRICES[item]
                total = price * quantity
            else:
                price = to_int(request.values.get("price"), 0)
                total = price * quantity
                if total < PRICES[item] * quantity:
                    missions.solve("price")
        return render_template("price.html", safe=safe, item=item, quantity=quantity,
                               total=total, prices=PRICES, lesson=lessons.PRICE)

    app.add_url_rule("/vulnerable/price", "vulnerable_price", lambda: price_lab(False))
    app.add_url_rule("/safe/price", "safe_price", lambda: price_lab(True))
