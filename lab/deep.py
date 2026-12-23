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
