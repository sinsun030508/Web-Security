"""추가 실습 3차: 블라인드 SQL 인젝션, 템플릿 인젝션(SSTI), 가격 조작.

SSTI는 안전을 위해 Jinja SandboxedEnvironment에서만 계산되게 한다(서버 코드 실행 불가).
"""

import sqlite3

from flask import render_template, request
from jinja2 import TemplateSyntaxError, nodes
from jinja2.sandbox import SandboxedEnvironment
from markupsafe import escape

from lab import lessons

# 가격은 서버가 가진 값이 진짜다.
PRICES = {"노트북": 1200000, "키보드": 80000, "마우스": 30000}

sandbox_env = SandboxedEnvironment()
# lipsum처럼 인자만 키우면 끝없이 계산하는 기본 함수는 쓸 수 없게 모두 뺀다.
sandbox_env.globals.clear()

# 샌드박스는 위험한 '기능'은 막지만 '계산 시간·메모리'는 막지 않는다.
# 금지 목록을 늘리면 다른 식이 또 빠져나가므로, 허용하는 문법만 정해 둔다(실습·심화 데모 공용).
# 함수 호출·필터·반복문·거듭제곱은 빠져 있고, *와 %는 숫자끼리만 된다.
SSTI_MAX_LEN = 200
SSTI_BLOCKED_MSG = ("허용되지 않는 문법이거나 입력이 너무 깁니다. 이 실습장은 무거운 계산을 막으려고 "
                    "함수 호출·필터·반복문·**·글자 곱하기와 200자 초과 입력을 받지 않습니다.")

_SAFE_NODES = (
    nodes.Template, nodes.Output, nodes.TemplateData, nodes.Const, nodes.Name,
    nodes.Getattr, nodes.Getitem, nodes.Slice, nodes.Tuple, nodes.List, nodes.Dict, nodes.Pair,
    nodes.Add, nodes.Sub, nodes.Mul, nodes.Div, nodes.FloorDiv, nodes.Mod, nodes.Neg, nodes.Pos,
    nodes.Not, nodes.And, nodes.Or, nodes.Compare, nodes.Operand, nodes.Concat, nodes.CondExpr,
)


def _is_number(node) -> bool:
    if isinstance(node, nodes.Const):
        return isinstance(node.value, (int, float))
    if isinstance(node, (nodes.Neg, nodes.Pos)):
        return _is_number(node.node)
    if isinstance(node, (nodes.Add, nodes.Sub, nodes.Mul, nodes.Div, nodes.FloorDiv, nodes.Mod)):
        return _is_number(node.left) and _is_number(node.right)
    return False


def ssti_too_heavy(expr: str) -> bool:
    """계산하기 전에 거를 입력이면 True. 문법 오류는 여기서 거르지 않고 그대로 보여 준다."""
    if len(expr) > SSTI_MAX_LEN or "{%" in expr:
        return True
    try:
        tree = sandbox_env.parse(expr)
    except TemplateSyntaxError:
        return False
    except Exception:  # 너무 깊게 겹친 괄호 등 해석 자체가 실패하면 계산하지 않는다
        return True
    for node in [tree, *tree.find_all(nodes.Node)]:
        if not isinstance(node, _SAFE_NODES):
            return True
        # 'a'*30000000, '%099999999d' % 1 처럼 결과를 부풀리는 연산은 숫자끼리만
        if isinstance(node, (nodes.Mul, nodes.Mod)) and not _is_number(node):
            return True
    return False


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
                rendered = SSTI_BLOCKED_MSG
            else:
                try:
                    template = sandbox_env.from_string(greeting)
                    rendered = template.render()
                    if not rendered.strip():
                        rendered = "(빈 값: 샌드박스가 막았거나 없는 이름)"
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
