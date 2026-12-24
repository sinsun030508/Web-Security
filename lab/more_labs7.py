"""추가 실습 7차: 약한 비밀번호 저장, 오류 메시지 정보 노출.

비밀번호·설정 값은 모두 연습용 가짜다.
"""

import hashlib
import logging

from flask import render_template, request
from werkzeug.security import check_password_hash, generate_password_hash

from lab import lessons

log = logging.getLogger(__name__)

LEAKED_PASSWORDS = {"alice": "letmein", "bob": "sunshine", "carol": "sunshine"}
ITEMS = {"1": "노트북", "2": "키보드", "3": "마우스"}
FAKE_CONFIG = "DB_PASSWORD=practice-only (연습용 가짜 값)"


def weak_hash(password: str) -> str:
    """일부러 취약하게: 솔트 없는 빠른 해시."""
    return hashlib.md5(password.encode("utf-8", "replace")).hexdigest()


def strong_hash(password: str) -> str:
    """안전하게: 사용자마다 다른 솔트를 넣은 느린 해시."""
    return generate_password_hash(password.encode("utf-8", "replace").decode())


def find_item_unsafe(item_id: str) -> str:
    """일부러 취약하게: 오류를 만나면 내부 정보를 그대로 화면에 보여 준다."""
    try:
        return ITEMS[str(int(item_id))]
    except (ValueError, KeyError) as exc:
        return f"Traceback: {type(exc).__name__}: {exc}\n  File \"/srv/shop/items.py\", line 12\n  설정: {FAKE_CONFIG}"


def find_item_safe(item_id: str) -> str:
    """안전하게: 사용자에게는 일반적인 안내만 준다(자세한 내용은 서버 로그에 남긴다)."""
    try:
        return ITEMS[str(int(item_id))]
    except (ValueError, KeyError) as exc:
        log.warning("상품 조회 실패: %s", type(exc).__name__)  # 입력값은 남기지 않는다
        return "요청하신 상품을 찾을 수 없습니다."


def register(app, query, missions):
    # 안전한 쪽의 저장 값은 처음 한 번만 만든다(느린 해시라서).
    stored = {}

    def storage(safe):
        if safe and not stored:
            stored.update({name: strong_hash(pw) for name, pw in LEAKED_PASSWORDS.items()})
        table = stored if safe else {name: weak_hash(pw) for name, pw in LEAKED_PASSWORDS.items()}
        guess = request.args.get("guess", "")[:100]
        matched = []
        if guess:
            if safe:
                matched = [n for n, h in table.items() if check_password_hash(h, guess)]
            else:
                matched = [n for n, h in table.items() if h == weak_hash(guess)]
                if "bob" in matched:
                    missions.solve("storage")
        return render_template("storage.html", safe=safe, table=table, guess=guess,
                               matched=matched, lesson=lessons.STORAGE)

    def errors(safe):
        item_id = request.args.get("id", "")[:100]
        result = None
        if item_id:
            result = (find_item_safe if safe else find_item_unsafe)(item_id)
            if not safe and FAKE_CONFIG in result:
                missions.solve("errors")
        return render_template("errors.html", safe=safe, item_id=item_id, result=result,
                               lesson=lessons.ERRORS)

    for key, view in (("storage", storage), ("errors", errors)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
