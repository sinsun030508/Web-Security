"""추가 실습 6차: 안전하지 않은 역직렬화, 세션 고정.

pickle 같은 진짜 역직렬화는 쓰지 않는다. 명령 실행은 가짜 셸이 흉내만 낸다.
"""

import json
import secrets

from flask import render_template, request

from lab import lessons
from lab.more_labs2 import fake_shell

EXAMPLE_OBJECT = '{"__type__": "Command", "cmd": "whoami"}'


def parse_object(text: str):
    """JSON 객체가 아니면 None."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def printable(text: str) -> str:
    """JSON의 짝 없는 유니코드(\\ud800 등)는 화면에 쓸 수 없어 바꿔 둔다."""
    return text.encode("utf-8", "replace").decode()


def ran_command(output: str) -> bool:
    """가짜 셸에서 실제로 실행된 명령이 하나라도 있었는지."""
    return any(line.strip() and "command not found" not in line
               for line in output.splitlines()) and output != "실행할 명령이 없습니다."


def load_unsafe(data: dict) -> str:
    """일부러 취약하게: 입력이 말하는 타입의 객체를 만들고, 그 동작까지 실행한다."""
    if data.get("__type__") == "Command":
        return printable(fake_shell(str(data.get("cmd", "")))) or "실행할 명령이 없습니다."
    return printable(f"설정 불러옴: theme={data.get('theme', 'light')}")


def load_safe(data: dict) -> str:
    """안전하게: 정해 둔 항목의 글자 값만 읽고, 타입 지정은 거부한다."""
    if "__type__" in data:
        return "거부: 타입 지정은 받지 않습니다."
    theme = data.get("theme", "light")
    if theme not in ("light", "dark"):
        theme = "light"
    return f"설정 불러옴: theme={theme}"


def session_after_login_unsafe(planted: str) -> str:
    """일부러 취약하게: 로그인 전의 세션 ID를 그대로 계속 쓴다."""
    return planted


def session_after_login_safe(planted: str) -> str:
    """안전하게: 로그인할 때 새 세션 ID를 만든다."""
    return secrets.token_urlsafe(16)


def register(app, query, missions):
    # ---- 안전하지 않은 역직렬화 ----

    def deserialize(safe):
        text = request.args.get("data", "")
        result = None
        if len(text) > 500:
            text, result = text[:500], "데이터가 너무 깁니다(500자까지)."
        elif text:
            data = parse_object(text)
            if data is None:
                result = "JSON 객체 형식이 아닙니다."
            else:
                result = (load_safe if safe else load_unsafe)(data)
                if not safe and data.get("__type__") == "Command" and ran_command(result):
                    missions.solve("deserialize")
        return render_template("deserialize.html", safe=safe, data=text, result=result,
                               lesson=lessons.DESERIALIZE)

    # ---- 세션 고정 ----

    def fixation(safe):
        planted = request.args.get("sid", "").strip()[:60]
        attempt = request.args.get("use", "").strip()[:60]
        issued = owner = None
        if planted:
            issued = (session_after_login_safe if safe else session_after_login_unsafe)(planted)
            if attempt:
                owner = "alice" if attempt == issued else None
                if not safe and owner:
                    missions.solve("fixation")
        return render_template("fixation.html", safe=safe, planted=planted, attempt=attempt,
                               issued=issued, owner=owner, lesson=lessons.FIXATION)

    for key, view in (("deserialize", deserialize), ("fixation", fixation)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
