"""추가 실습 9차: 2단계 인증 우회, 웹 캐시 속이기.

로그인 상태와 캐시는 흉내만 낸다. 저장하는 것은 없다.
"""

import posixpath

from flask import make_response, render_template, request

from lab import lessons

ACCOUNT_PAGE = "alice님의 계정: 이메일 alice@shop.example, 적립금 12,000원"
OTP_PAGE = "인증번호를 입력하는 화면으로 보냅니다."
CACHEABLE_EXTENSIONS = (".css", ".js", ".png", ".jpg")


def open_page_unsafe(path: str, session: dict) -> str:
    """일부러 취약하게: 비밀번호만 통과했으면 로그인한 것으로 본다."""
    if path == "/mypage" and session.get("password_ok"):
        return ACCOUNT_PAGE
    return OTP_PAGE if path == "/otp" else "없는 페이지입니다."


def open_page_safe(path: str, session: dict) -> str:
    """안전하게: 2단계 인증까지 끝나야 계정 화면을 보여 준다."""
    if path == "/mypage":
        if session.get("password_ok") and session.get("otp_ok"):
            return ACCOUNT_PAGE
        return OTP_PAGE
    return OTP_PAGE if path == "/otp" else "없는 페이지입니다."


def is_account_path(path: str) -> bool:
    return path == "/account" or path.startswith("/account/")


def visit_unsafe(path: str):
    """일부러 취약하게: 뒤에 붙은 글자는 무시하고 계정 화면을 주고, 확장자만 보고 캐시에 넣는다."""
    if not is_account_path(path):
        return "없는 페이지입니다.", False
    cached = posixpath.splitext(path)[1].lower() in CACHEABLE_EXTENSIONS
    return ACCOUNT_PAGE, cached


def visit_safe(path: str):
    """안전하게: 정확한 주소만 받고, 개인 화면은 캐시하지 않는다(Cache-Control: no-store)."""
    if path != "/account":
        return "없는 페이지입니다.", False
    return ACCOUNT_PAGE, False


def register(app, query, missions):
    # 비밀번호는 맞았지만 2단계 인증은 아직인 상태
    half_login = {"password_ok": True, "otp_ok": False}

    def twofa(safe):
        path = request.args.get("path", "").strip()[:100]
        result = None
        if path:
            result = (open_page_safe if safe else open_page_unsafe)(path, half_login)
            if not safe and result == ACCOUNT_PAGE:
                missions.solve("twofa")
        return render_template("twofa.html", safe=safe, path=path, result=result,
                               lesson=lessons.TWOFA)

    def cachetrick(safe):
        path = request.args.get("path", "").strip()[:100]
        page = attacker = None
        cached = False
        if path:
            page, cached = (visit_safe if safe else visit_unsafe)(path)
            # 캐시에 들어갔다면, 로그인하지 않은 공격자가 같은 주소로 같은 내용을 받는다.
            attacker = page if cached else "로그인이 필요합니다."
            if not safe and cached:
                missions.solve("cachetrick")
        response = make_response(render_template(
            "cachetrick.html", safe=safe, path=path, page=page,
            cached=cached, attacker=attacker, lesson=lessons.CACHETRICK))
        if safe:
            response.headers["Cache-Control"] = "no-store"
        return response

    for key, view in (("twofa", twofa), ("cachetrick", cachetrick)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
