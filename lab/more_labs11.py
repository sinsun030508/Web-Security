"""추가 실습 11차: 파라미터 중복(HPP), 압축 파일 경로 조작(Zip Slip).

송금과 압축 풀기는 흉내다. 돈도 파일도 실제로 움직이지 않는다.
"""

import posixpath
from urllib.parse import parse_qs

from flask import render_template, request

from lab import lessons

ALLOWED_PAYEE = "alice-savings"
UPLOAD_DIR = "uploads"
NOT_ALLOWED = "등록한 계좌로만 보낼 수 있습니다."


def transfer_unsafe(raw: str) -> str:
    """일부러 취약하게: 검사는 첫 번째 값으로, 실행은 마지막 값으로 한다."""
    values = parse_qs(raw).get("to", [])
    if not values or values[0] != ALLOWED_PAYEE:
        return NOT_ALLOWED
    return f"{values[-1]} 계좌로 10,000원을 보냈습니다."


def transfer_safe(raw: str) -> str:
    """안전하게: 값이 정확히 하나일 때만 받고, 검사한 그 값으로 실행한다."""
    values = parse_qs(raw, keep_blank_values=True).get("to", [])
    if len(values) != 1 or values[0] != ALLOWED_PAYEE:
        return NOT_ALLOWED
    return f"{values[0]} 계좌로 10,000원을 보냈습니다."


def extract_target_unsafe(name: str) -> str:
    """일부러 취약하게: 압축 파일 안의 이름을 그대로 이어 붙인다."""
    return posixpath.normpath(posixpath.join(UPLOAD_DIR, name))


def extract_target_safe(name: str):
    """안전하게: 정리한 결과가 업로드 폴더 안일 때만 푼다. 아니면 None."""
    if "\\" in name or ":" in name:  # 윈도우에서는 역슬래시와 드라이브 문자도 경로가 된다
        return None
    target = posixpath.normpath(posixpath.join(UPLOAD_DIR, name))
    if not target.startswith(UPLOAD_DIR + "/"):
        return None
    return target


def register(app, query, missions):
    def hpp(safe):
        raw = request.args.get("params", "").strip()[:200]
        result = None
        if raw:
            result = (transfer_safe if safe else transfer_unsafe)(raw)
            sent_to = parse_qs(raw).get("to", [""])[-1]
            if not safe and result != NOT_ALLOWED and sent_to == "mallory":
                missions.solve("hpp")
        return render_template("hpp.html", safe=safe, params=raw, result=result, lesson=lessons.HPP)

    def zipslip(safe):
        name = request.args.get("name", "").strip()[:100]
        result = None
        if name:
            target = (extract_target_safe if safe else extract_target_unsafe)(name)
            if target is None:
                result = "업로드 폴더 밖이라 풀지 않았습니다."
            else:
                result = f"{target} 위치에 풀었습니다(흉내)."
                if not safe and target == "app.py":
                    missions.solve("zipslip")
        return render_template("zipslip.html", safe=safe, name=name, result=result,
                               lesson=lessons.ZIPSLIP)

    for key, view in (("hpp", hpp), ("zipslip", zipslip)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
