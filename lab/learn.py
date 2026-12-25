"""학습 자료 페이지: 용어 사전, OWASP Top 10, 공격 치트시트."""

from flask import render_template

from lab import lessons

GLOSSARY = [
    ("취약점(Vulnerability)", "공격자가 악용할 수 있는 프로그램의 약점."),
    ("페이로드(Payload)", "공격을 위해 넣는 입력값. 예: `<img src=x onerror=alert(1)>`."),
    ("이스케이프(Escape)", "`<` 같은 특수 문자를 `&lt;`처럼 바꿔, 코드가 아니라 글자로 보이게 하는 것."),
    ("자리표시자(Placeholder, ?)", "SQL에서 값이 들어갈 자리를 비워 두는 `?`. 값이 명령으로 해석되지 않게 한다."),
    ("SQL 인젝션", "입력값을 SQL 명령에 끼워 넣어, 데이터베이스를 공격자 뜻대로 조작하는 공격."),
    ("XSS(크로스 사이트 스크립팅)", "입력값을 HTML에 넣어 다른 사용자의 브라우저에서 스크립트를 실행하는 공격."),
    ("반사형/저장형 XSS", "반사형은 요청에 담겨 그 사람에게만, 저장형은 서버에 저장되어 보는 모든 사람에게 실행된다."),
    ("CSRF", "로그인된 사용자의 브라우저로, 본인도 모르게 요청을 보내게 만드는 공격."),
    ("CSRF 토큰", "폼마다 넣는 추측 불가능한 값. 다른 사이트는 알 수 없어 CSRF를 막는다."),
    ("SSRF", "서버가 공격자가 준 주소로 대신 접속하게 만들어, 내부망을 엿보는 공격."),
    ("IDOR(접근 제어 미흡)", "번호만 바꿔 남의 데이터에 접근하는 것. 로그인만 확인하고 소유자를 확인하지 않을 때 생긴다."),
    ("명령어 주입", "입력값을 운영체제 명령에 끼워 넣어 서버에서 명령을 실행하는 공격."),
    ("경로 조작(Path Traversal)", "`../`로 허용된 폴더 밖의 파일을 읽는 공격."),
    ("권한 상승(Mass Assignment)", "요청에 숨은 항목(예: `role`)을 넣어 권한을 올리는 공격."),
    ("오픈 리다이렉트", "이동 주소를 확인하지 않아, 믿는 사이트를 거쳐 가짜 사이트로 보내는 공격."),
    ("클릭재킹", "투명한 창(iframe)으로 덮어, 사용자가 다른 버튼을 누르게 만드는 공격."),
    ("무차별 대입(Brute Force)", "가능한 비밀번호를 계속 넣어 보는 공격. 시도 제한이 없으면 뚫린다."),
    ("해시(Hash)", "비밀번호를 되돌릴 수 없는 값으로 바꿔 저장하는 방법. 유출돼도 원문을 바로 알기 어렵다."),
    ("CSP(콘텐츠 보안 정책)", "스크립트·프레임 등의 출처를 제한하는 응답 헤더. XSS·클릭재킹의 2차 방어선."),
    ("보안 헤더", "`X-Frame-Options`, `X-Content-Type-Options` 등 브라우저에 안전 규칙을 알려 주는 응답 헤더."),
    ("캐시(Cache)", "같은 응답을 저장해 두었다가 다음 사람에게 바로 주는 장치. 잘못 저장되면 여러 사람이 함께 피해를 본다."),
    ("LDAP", "회사의 직원·계정 목록 같은 디렉터리를 조회하는 규약. 괄호로 된 검색식을 쓴다."),
    ("프로토타입(Prototype)", "자바스크립트 객체들이 함께 쓰는 원형. 여기에 값이 섞이면 모든 객체에 보인다."),
    ("프롬프트 인젝션", "AI가 읽는 글에 지시를 숨겨, 개발자가 시키지 않은 일을 하게 만드는 공격."),
    ("허용 목록(Allow-list)", "위험한 것을 막기보다, 안전한 것만 허용하는 방식. 금지 목록보다 안전하다."),
    ("WAF(웹 방화벽)", "공격 패턴을 걸러 주는 보조 장치. 근본 수정을 대신하지 못한다."),
]

# (OWASP 2021 항목, 설명, 해당 실습 key 목록, 추가 링크(이름, 경로) 또는 None)
OWASP = [
    ("A01 접근 제어 실패", "로그인·권한 확인이 제대로 안 되는 문제.",
     ["order", "role", "files", "mass", "redirect", "email", "graphql", "zipslip", "method", "pathbypass", "unicodename", "cswsh"], None),
    ("A02 암호화 실패", "비밀번호 평문 저장, 서명 미검증, 통신 미암호화 등.",
     ["login", "jwt", "storage", "timing", "weakjwt"], None),
    ("A03 인젝션", "SQL·명령어·HTML 등에 입력값이 명령으로 섞여 드는 문제.",
     ["login", "search", "board", "filter", "blacklist", "union", "cmdinj", "upload", "blind", "ssti", "nosql", "crlf", "csvi", "secondsql", "ldap", "prompt", "mailheader", "xpath"], None),
    ("A04 안전하지 않은 설계", "기능 설계 단계의 약점. 시도 제한 없음, 가격을 사용자가 정함 등.",
     ["brute", "price", "race", "hpp", "redos", "smuggle", "negative", "coupon"], None),
    ("A05 보안 설정 오류", "보안 헤더 누락, XML 외부 개체 허용 등.",
     ["clickjack", "xxe", "cors", "hostreset", "errors", "cachetrick", "takeover", "cachepoison", "tabnab", "refleak", "robots"], None),
    ("A07 인증 실패", "약한 비밀번호, 추측 가능한 세션 등.",
     ["brute", "token", "fixation", "twofa", "oauth", "xff", "enum", "predictid", "oldcookie", "pwchange"], None),
    ("A08 무결성 실패", "믿을 수 없는 데이터를 검증 없이 객체로 되살리는 문제 등.",
     ["deserialize", "proto", "postmessage"], None),
    ("A09 로깅·모니터링 실패", "공격을 기록하거나 알아채지 못하는 문제.",
     ["logforge"], ("공격 탐지 로그 보기", "/logs")),
    ("A10 SSRF", "서버가 공격자가 준 주소로 대신 요청하는 문제.",
     ["ssrf", "ssrfip"], None),
]

# 각 실습의 '대표' OWASP 항목(첫 페이지 꼬리표용). 한 실습이 여러 항목에 걸쳐도 하나만 고른다.
PRIMARY = {
    "login": "A03", "search": "A03", "board": "A03", "filter": "A03", "blacklist": "A03",
    "union": "A03", "cmdinj": "A03", "upload": "A03", "blind": "A03", "ssti": "A03",
    "secondsql": "A03", "ldap": "A03", "prompt": "A03", "predictid": "A07", "pathbypass": "A01", "weakjwt": "A02", "unicodename": "A01", "mailheader": "A03", "cswsh": "A01", "xpath": "A03", "oldcookie": "A07", "negative": "A04", "pwchange": "A07", "coupon": "A04", "robots": "A05", "refleak": "A05", "postmessage": "A08", "smuggle": "A04", "tabnab": "A05",
    "cachepoison": "A05", "enum": "A07", "proto": "A08",
    "order": "A01", "role": "A01", "files": "A01", "mass": "A01", "redirect": "A01", "email": "A01",
    "brute": "A07", "token": "A07",
    "jwt": "A02", "clickjack": "A05", "xxe": "A05", "price": "A04", "ssrf": "A10", "cors": "A05", "nosql": "A03", "hostreset": "A05", "crlf": "A03", "race": "A04", "deserialize": "A08", "fixation": "A07", "storage": "A02", "errors": "A05", "csvi": "A03", "logforge": "A09", "graphql": "A01", "hpp": "A04", "oauth": "A07", "xff": "A07", "redos": "A04", "ssrfip": "A10", "method": "A01", "timing": "A02", "zipslip": "A01", "takeover": "A05", "twofa": "A07", "cachetrick": "A05",
}


def owasp_tag_map():
    """실습 key -> 대표 OWASP 항목 코드(첫 페이지 꼬리표용)."""
    return dict(PRIMARY)


# HTTP 기초: 실습을 이해하는 데 필요한 요청/응답의 기본 요소.
# (이름, 설명, 연결된 실습 key 또는 None)
HTTP_METHODS = [
    ("GET", "자료를 가져올 때. 값이 주소(URL)에 담겨 기록·공유되기 쉽다.", "filter"),
    ("POST", "자료를 보낼 때(로그인·글쓰기 등). 값이 본문에 담긴다.", "filter"),
    ("PUT / PATCH", "기존 자료를 통째로/일부 바꿀 때.", None),
    ("DELETE", "자료를 지울 때.", None),
    ("HEAD / OPTIONS", "본문 없이 헤더만 보거나, 허용된 메서드를 물어볼 때.", None),
]
HTTP_STATUS = [
    ("2xx 성공", "200 OK(정상), 201 Created(만들어짐).", None),
    ("3xx 이동", "301/302(다른 주소로 보냄). 확인 없이 보내면 오픈 리다이렉트가 된다.", "redirect"),
    ("4xx 요청 잘못", "400(형식 오류), 401(로그인 필요), 403(권한 없음), 404(없음), 405(안 되는 메서드).", None),
    ("5xx 서버 오류", "500(서버 내부 오류). 입력 처리 중 예외가 그대로 터지면 흔히 나온다.", None),
]
HTTP_HEADERS = [
    ("Cookie / Set-Cookie", "브라우저와 서버가 세션을 주고받는 값. 조작·추측에 주의.", "role"),
    ("Content-Type", "본문의 형식(form, JSON, XML 등). XXE는 XML 본문에서 생긴다.", "xxe"),
    ("Authorization", "토큰·인증 정보를 담는 헤더. JWT가 여기 실린다.", "jwt"),
    ("Location", "3xx 응답에서 이동할 주소. 오픈 리다이렉트와 이어진다.", "redirect"),
    ("Content-Security-Policy", "스크립트·프레임의 출처를 제한하는 방어 헤더. XSS·클릭재킹을 줄인다.", "clickjack"),
    ("X-Frame-Options", "내 페이지가 남의 창(iframe)에 들어가지 못하게 막는다.", "clickjack"),
]


def register(app):
    labs_by_key = {lab.key: lab for lab in lessons.LABS}

    @app.get("/http-basics")
    def http_basics():
        def link(items):
            return [(name, desc, labs_by_key.get(key)) for name, desc, key in items]
        return render_template(
            "http_basics.html",
            methods=link(HTTP_METHODS),
            status=link(HTTP_STATUS),
            headers=link(HTTP_HEADERS),
        )

    @app.get("/glossary")
    def glossary():
        return render_template("glossary.html", terms=GLOSSARY)

    @app.get("/owasp")
    def owasp():
        groups = [(name, desc, [labs_by_key[k] for k in keys if k in labs_by_key], extra)
                  for name, desc, keys, extra in OWASP]
        return render_template("owasp.html", groups=groups)

    @app.get("/cheatsheet")
    def cheatsheet():
        rows = [lab for lab in lessons.LABS]
        return render_template("cheatsheet.html", rows=rows)

    @app.get("/defense")
    def defense():
        rows = []
        for lab in lessons.LABS:
            fix = next(iter(lab.fixed.marks.values()), "")
            rows.append({"lab": lab, "fix": fix})
        return render_template("defense.html", rows=rows)
