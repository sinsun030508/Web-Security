"""자가 점검 퀴즈: 실습에서 배운 '왜'를 스스로 확인한다.

서버에서 채점하고, 각 문제의 해설과 관련 실습으로 가는 링크를 보여 준다.
자바스크립트 없이 순수한 폼으로만 동작한다(CSP 안전).
"""

from flask import render_template, request

from lab import lessons

# (질문, 보기 목록, 정답 보기 번호(0부터), 해설, 관련 실습 key 또는 (링크 글자, 경로) 또는 None)
# 정답 위치는 한곳에 몰리거나 규칙이 보이지 않도록 보기 순서를 섞어 두었다.
QUESTIONS = [
    ("SQL 인젝션을 근본적으로 막는 방법은?",
     ["입력에서 작은따옴표를 지운다",
      "SELECT를 대문자로만 받는다",
      "자리표시자(?)로 값을 따로 전달한다",
      "에러 메시지를 숨긴다"],
     2,
     "값을 SQL 문자열에 붙이지 않고 자리표시자로 따로 넘기면, 값이 명령으로 해석되지 않습니다. "
     "작은따옴표 제거 같은 필터는 우회할 수 있어 근본 대책이 아닙니다.",
     "login"),
    ("저장형 XSS가 반사형보다 위험한 이유는?",
     ["서버에 저장되어, 그 글을 보는 모든 사람에게 실행된다",
      "공격 코드가 더 짧다",
      "HTTPS에서만 동작한다",
      "관리자만 당한다"],
     0,
     "반사형은 요청을 보낸 그 사람에게만 실행되지만, 저장형은 서버에 저장되어 그 페이지를 보는 "
     "모두에게 실행됩니다.",
     "board"),
    ("CSRF를 막는 표준적인 방법은?",
     ["비밀번호를 자주 바꾼다",
      "폼마다 추측 불가능한 CSRF 토큰을 넣고 서버가 확인한다",
      "GET 대신 POST만 쓴다",
      "로그를 남긴다"],
     1,
     "다른 사이트는 알 수 없는 토큰을 폼에 넣고 서버가 확인하면, 본인도 모르게 보내진 요청을 "
     "걸러낼 수 있습니다.",
     "email"),
    ("비밀번호를 안전하게 저장하려면?",
     ["평문 그대로 저장한다",
      "거꾸로 뒤집어 저장한다",
      "쿠키에 저장한다",
      "솔트를 넣은 해시로 저장한다"],
     3,
     "해시는 되돌릴 수 없고, 솔트를 넣으면 같은 비밀번호라도 저장값이 달라져 미리 만든 표로 "
     "뚫기 어렵습니다.",
     "login"),
    ("'남의 주문 보기'(IDOR)가 생기는 원인은?",
     ["로그인만 확인하고, 그 자료의 주인인지(권한)를 확인하지 않아서",
      "번호를 숫자로 썼기 때문",
      "주문이 너무 많아서",
      "HTTPS를 안 써서"],
     0,
     "로그인 여부만 보고 '이 자료가 이 사람 것인가'를 확인하지 않으면, 번호만 바꿔 남의 자료를 "
     "볼 수 있습니다.",
     "order"),
    ("오픈 리다이렉트를 막으려면?",
     ["이동 주소를 그대로 믿는다",
      "리다이렉트를 로그로 남긴다",
      "이동할 주소를 허용 목록으로 검사한다",
      "주소를 Base64로 숨긴다"],
     2,
     "이동 주소를 확인하지 않으면 믿는 사이트를 거쳐 가짜 사이트로 보낼 수 있습니다. 허용된 "
     "주소만 받도록 검사해야 합니다.",
     "redirect"),
    ("클릭재킹을 막는 응답 헤더는?",
     ["Content-Type",
      "User-Agent",
      "Accept-Language",
      "X-Frame-Options(또는 CSP frame-ancestors)"],
     3,
     "이 헤더로 내 페이지가 남의 창(iframe)에 들어가지 못하게 막으면, 투명한 창으로 덮는 "
     "클릭재킹을 방어할 수 있습니다.",
     "clickjack"),
    ("JWT에서 서명을 검증하지 않으면 왜 위험한가?",
     ["토큰이 길어진다",
      "payload의 role 같은 값을 위조해 관리자 행세를 할 수 있다",
      "토큰이 만료되지 않는다",
      "쿠키가 사라진다"],
     1,
     "서명은 토큰이 위조되지 않았음을 보장합니다. 검증하지 않고 payload를 믿으면 누구나 "
     "role을 admin으로 바꿔 넣을 수 있습니다.",
     "jwt"),
    ("금지어(블랙리스트) 필터가 약한 이유는?",
     ["대소문자·인코딩·변형으로 우회할 수 있어서",
      "느려서",
      "정규식을 못 써서",
      "한글을 못 막아서"],
     0,
     "막을 것을 일일이 나열하면 빠진 변형으로 뚫립니다. 위험한 것을 막기보다 안전한 것만 "
     "허용하는 방식이 더 튼튼합니다.",
     "blacklist"),
    ("탐지 로그나 WAF만 있으면 충분한가?",
     ["그렇다, 공격을 모두 막는다",
      "그렇다, 코드를 안 고쳐도 된다",
      "아니다, 로그는 쓸모없다",
      "아니다, 근본 수정(이스케이프·값 바인딩 등)이 먼저다"],
     3,
     "탐지는 보조 수단입니다. 패턴을 피한 공격은 통과하므로, 입력을 안전하게 다루는 근본 "
     "수정이 우선입니다.",
     ("공격 탐지 로그 보기", "/logs")),
]


def register(app):
    labs_by_key = {lab.key: lab for lab in lessons.LABS}

    @app.get("/quiz")
    def quiz():
        answered = any(f"q{i}" in request.args for i in range(len(QUESTIONS)))
        items = []
        score = 0
        for i, (q, options, correct, explain, target) in enumerate(QUESTIONS):
            picked = request.args.get(f"q{i}", "")
            # 보기 번호(0~보기수)로 읽을 수 있을 때만 받는다.
            # 아주 긴 숫자나 없는 번호(예: 99)는 '안 푼 문제'로 처리한다.
            picked_idx = int(picked) if (picked.isdecimal() and len(picked) <= 3) else None
            if picked_idx is not None and not (0 <= picked_idx < len(options)):
                picked_idx = None
            is_correct = picked_idx == correct
            if is_correct:
                score += 1
            lab = extra = None
            if isinstance(target, tuple):
                extra = target
            elif target:
                lab = labs_by_key.get(target)
            items.append({
                "num": i + 1, "q": q, "options": options, "correct": correct,
                "explain": explain, "lab": lab, "extra": extra,
                "picked": picked_idx, "is_correct": is_correct,
            })
        return render_template(
            "quiz.html", items=items, answered=answered,
            score=score, total=len(QUESTIONS),
        )
