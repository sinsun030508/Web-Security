"""추가 실습 8차: CSV 수식 주입, 로그 위조.

파일·로그는 화면에 보여 주기만 하고 실제로 만들지 않는다.
"""

import csv
import io
import re
from urllib.parse import unquote

from flask import render_template, request

from lab import lessons

FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r", "\n")
PLAIN_NUMBER = re.compile(r"[+-]?\d+(\.\d+)?")


def csv_text(name: str) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["이름", "등급"])
    writer.writerow([name, "일반"])
    return out.getvalue()


def cell_unsafe(name: str) -> str:
    """일부러 취약하게: 입력을 그대로 칸에 넣는다."""
    return name


def cell_safe(name: str) -> str:
    """안전하게: 수식으로 읽힐 수 있는 시작 글자 앞에 작은따옴표를 붙인다."""
    if name.startswith(FORMULA_STARTS):
        return "'" + name
    return name


def is_formula(cell: str) -> bool:
    # -5, +3.14 같은 평범한 숫자는 수식이 아니다.
    return (cell.startswith(FORMULA_STARTS) and len(cell) > 1
            and not PLAIN_NUMBER.fullmatch(cell))


def log_line_unsafe(name: str) -> str:
    """일부러 취약하게: 줄바꿈이 든 이름을 그대로 로그에 쓴다."""
    value = unquote(name)
    return f"10:00:00 LOGIN FAIL user={value}"


def log_line_safe(name: str) -> str:
    """안전하게: 출력할 수 없는 글자(줄바꿈·제어 문자)를 모두 눈에 보이는 표기로 바꾼다."""
    value = "".join(c if c.isprintable() else repr(c)[1:-1] for c in unquote(name))
    return f"10:00:00 LOGIN FAIL user={value}"


def forged_success(log: str) -> bool:
    return any("LOGIN OK user=admin" in line for line in log.splitlines()[1:])


def register(app, query, missions):
    # ---- CSV 수식 주입 ----

    def csvi(safe):
        name = request.args.get("name", "")[:200]
        text = None
        formula = False
        if name:
            cell = (cell_safe if safe else cell_unsafe)(name)
            text = csv_text(cell)
            formula = is_formula(cell)
            if not safe and formula:
                missions.solve("csvi")
        return render_template("csvi.html", safe=safe, name=name, text=text, formula=formula,
                               lesson=lessons.CSVI)

    # ---- 로그 위조 ----

    def logforge(safe):
        name = request.args.get("name", "")[:200]
        log = None
        if name:
            log = (log_line_safe if safe else log_line_unsafe)(name)
            if not safe and forged_success(log):
                missions.solve("logforge")
        return render_template("logforge.html", safe=safe, name=name, log=log,
                               lesson=lessons.LOGFORGE)

    for key, view in (("csvi", csvi), ("logforge", logforge)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
