"""공격 심화 페이지.

실습이 '해 보는' 곳이라면, 여기는 한 공격을 처음부터 끝까지 '이해하는' 곳이다.
동작 원리, 공격 유형, 단계별 예시, 실제 피해, 방어를 디자인된 페이지로 보여 준다.
각 심화 페이지는 관련 실습으로 연결된다.
"""

from flask import abort, render_template

# key -> (제목, 한 줄 설명, 심각도, OWASP, 템플릿). 첫 페이지 카드와 /deep 목록에 쓰인다.
TOPICS = {
    "sqli": ("SQL 인젝션 심화", "입력값이 DB 명령으로 바뀌는 과정을 처음부터 끝까지.",
             "높음", "A03", "deep_sqli.html"),
    "xss": ("XSS 심화", "남의 브라우저에서 내 스크립트가 실행되는 원리와 막는 법.",
            "높음", "A03", "deep_xss.html"),
    "csrf": ("CSRF 심화", "로그인된 사용자가 모르는 새 요청이 보내지는 원리와 토큰 방어.",
             "중간", "A01", "deep_csrf.html"),
    "access": ("접근 제어 심화", "번호만 바꿔 남의 자료를 보는 IDOR와 권한 확인의 기본.",
               "높음", "A01", "deep_access.html"),
    "jwt": ("JWT 심화", "토큰의 구조와, 서명을 검증하지 않을 때 위조되는 원리.",
            "높음", "A02", "deep_jwt.html"),
    "ssrf": ("SSRF 심화", "서버가 공격자가 준 주소로 대신 요청하게 만드는 공격.",
             "높음", "A10", "deep_ssrf.html"),
    "cmdi": ("명령어 주입 심화", "입력값이 서버의 운영체제 명령에 섞여 실행되는 원리.",
             "높음", "A03", "deep_cmdi.html"),
    "upload": ("파일 업로드 심화", "올린 파일이 코드로 실행되거나 그대로 출력될 때 생기는 공격.",
               "높음", "A03", "deep_upload.html"),
}


def register(app):
    @app.get("/deep")
    def deep_index():
        topics = [(key, *meta) for key, meta in TOPICS.items()]
        return render_template("deep_index.html", topics=topics)

    @app.get("/deep/<key>")
    def deep_topic(key):
        meta = TOPICS.get(key)
        if not meta:
            abort(404)
        title, summary, severity, owasp, template = meta
        return render_template(template, title=title, summary=summary,
                               severity=severity, owasp=owasp, key=key)
