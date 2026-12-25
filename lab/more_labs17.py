"""추가 실습 17차: 예측 가능한 세션 번호, 경로 정규화 차이로 접근 제한 우회.

세션과 앞단 서버는 흉내다. 실제 로그인 세션은 건드리지 않는다.
"""

import posixpath
import secrets

from flask import render_template, request

from lab import lessons

# ---- 예측 가능한 세션 번호 ----

MY_NUMBER = 1042
ADMIN_SESSION_UNSAFE = f"sess-{MY_NUMBER - 1}"  # 관리자가 나보다 바로 먼저 로그인했다
ADMIN_SESSION_SAFE = f"sess-{secrets.token_urlsafe(24)}"
MY_SESSION_SAFE = f"sess-{secrets.token_urlsafe(24)}"
NOBODY = "없는 세션입니다."


def who_is_unsafe(session_id: str) -> str:
    """일부러 취약하게: 세션 번호를 1씩 늘려 발급한다."""
    owners = {ADMIN_SESSION_UNSAFE: "admin", f"sess-{MY_NUMBER}": "alice"}
    return owners.get(session_id, NOBODY)


def who_is_safe(session_id: str) -> str:
    """안전하게: 추측할 수 없는 긴 난수를 세션 번호로 쓴다."""
    owners = {ADMIN_SESSION_SAFE: "admin", MY_SESSION_SAFE: "alice"}
    return owners.get(session_id, NOBODY)


# ---- 경로 정규화 차이 ----

ADMIN_PAGE = "관리자 화면: 전체 주문 128건"
FRONT_BLOCKED = "앞단 서버가 막았습니다."
NOT_FOUND = "없는 페이지입니다."
NEEDS_SLASH = "주소는 /로 시작해야 합니다."


def normalize(path: str) -> str:
    """뒤의 앱이 주소를 읽는 방식: 겹친 /, . 과 .. 를 정리하고 대소문자를 가리지 않는다."""
    return posixpath.normpath("/" + path.lstrip("/")).lower()


def serve(path: str) -> str:
    return ADMIN_PAGE if path == "/admin" else NOT_FOUND


def open_unsafe(path: str) -> str:
    """일부러 취약하게: 앞단은 적힌 글자 그대로 검사하고, 앱은 정리한 뒤 처리한다."""
    if not path.startswith("/"):
        return NEEDS_SLASH
    if path.startswith("/admin"):
        return FRONT_BLOCKED
    return serve(normalize(path))


def open_safe(path: str) -> str:
    """안전하게: 먼저 정리하고, 정리한 그 주소로 검사와 처리를 모두 한다."""
    if not path.startswith("/"):
        return NEEDS_SLASH
    clean = normalize(path)
    if clean == "/admin" or clean.startswith("/admin/"):
        return FRONT_BLOCKED
    return serve(clean)


def register(app, query, missions):
    def predictid(safe):
        session_id = request.args.get("sid", "").strip()[:60]
        result = None
        if session_id:
            result = (who_is_safe if safe else who_is_unsafe)(session_id)
            if not safe and result == "admin":
                missions.solve("predictid")
        return render_template("predictid.html", safe=safe, sid=session_id, result=result,
                               mine=MY_SESSION_SAFE if safe else f"sess-{MY_NUMBER}",
                               lesson=lessons.PREDICTID)

    def pathbypass(safe):
        path = request.args.get("path", "").strip()[:100]
        result = None
        if path:
            result = (open_safe if safe else open_unsafe)(path)
            if not safe and result == ADMIN_PAGE:
                missions.solve("pathbypass")
        return render_template("pathbypass.html", safe=safe, path=path, result=result,
                               lesson=lessons.PATHBYPASS)

    for key, view in (("predictid", predictid), ("pathbypass", pathbypass)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
