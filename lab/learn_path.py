"""학습 순서: 실습을 주제별 단계로 묶고, 어디까지 했는지와 다음에 할 것을 보여 준다."""

from flask import render_template

from lab.lessons import LABS

# (단계, 이 단계에서 배우는 것, 실습, [(더 할 것, 주소)])
STEPS = [
    ("요청을 직접 바꿔 보기", "브라우저가 보내는 값은 모두 사용자가 바꿀 수 있습니다. 모든 공격이 여기서 시작합니다.",
     ["price", "order", "role", "mass", "filter", "method", "hpp"], [("HTTP 기초", "/http-basics"), ("Wireshark로 요청 보기", "/wireshark")]),
    ("SQL 인젝션", "값이 명령으로 바뀌는 까닭과, 값을 따로 넘기는 방법을 익힙니다.",
     ["login", "union", "blind", "secondsql"], [("회원 검색 코드 고치기", "/code/practice/1")]),
    ("XSS와 브라우저", "다른 사람의 브라우저에서 스크립트가 실행되면 무엇이 가능한지 봅니다.",
     ["search", "board", "blacklist", "clickjack", "tabnab", "cors", "email", "refleak", "postmessage", "cswsh"], [("인사말 코드 고치기", "/code/practice/4")]),
    ("로그인과 세션", "비밀번호, 세션, 토큰을 지키는 방법을 배웁니다.",
     ["enum", "brute", "xff", "predictid", "token", "fixation", "oldcookie", "twofa", "storage", "hostreset", "timing", "jwt", "weakjwt", "oauth"],
     [("쿠키와 JWT 풀어 보기", "/tools/token"), ("회원 가입 코드 고치기", "/code/practice/6")]),
    ("다른 곳에 섞이는 값", "SQL이 아니어도, 값을 문장에 이어 붙이는 곳에서는 같은 문제가 생깁니다.",
     ["nosql", "ldap", "xpath", "cmdinj", "ssti", "crlf", "mailheader", "csvi", "logforge", "prompt"],
     [("서버 연결 확인 코드 고치기", "/code/practice/3")]),
    ("파일과 주소", "서버가 파일을 열거나 다른 곳에 접속할 때 생기는 문제입니다.",
     ["files", "upload", "zipslip", "pathbypass", "unicodename", "redirect", "ssrf", "ssrfip", "xxe"],
     [("설명서 내려받기 코드 고치기", "/code/practice/5")]),
    ("설계와 구조의 빈틈", "코드 한 줄이 아니라 여러 부분이 맞물리는 곳에서 생깁니다.",
     ["errors", "graphql", "race", "redos", "deserialize", "proto", "takeover", "cachetrick", "cachepoison", "smuggle"],
     [("취약한 줄 찾기", "/code/quiz"), ("직접 고쳐 보기", "/code/practice"), ("한 줄 정리", "/code/cards")]),
    ("지키는 쪽에서 보기", "내 코드와 서버를 점검하고, 공격 흔적을 찾습니다.", [],
     [("내 코드 검사", "/code"), ("보안 설정 만들기", "/harden"), ("접속 기록 분석", "/logs/file"), ("패킷 자동 분석", "/packets/auto"), ("사고 조사 연습", "/tools/case"),
      ("자가 점검 퀴즈", "/quiz")]),
]


def build(solved):
    """(단계 목록, 다음에 할 실습). 단계에 아직 넣지 않은 새 실습은 따로 모아 빠뜨리지 않는다."""
    labs = {lab.key: lab for lab in LABS}
    placed = {key for _t, _w, keys, _m in STEPS for key in keys}
    rest = [key for key in labs if key not in placed]
    steps = [*STEPS[:-1], *([("그 밖의 실습", "새로 들어온 실습입니다.", rest, [])] if rest else []), STEPS[-1]]
    shown = []
    for title, why, keys, more in steps:
        chosen = [labs[key] for key in keys if key in labs]
        shown.append((title, why, chosen, more, sum(lab.key in solved for lab in chosen)))
    after = next((lab for _t, _w, chosen, _m, _n in shown for lab in chosen if lab.key not in solved), None)
    return shown, after


def drills(missions):
    """[(이름, 주소, 푼 수, 모두, 다음에 풀 것의 주소)]"""
    from lab.case_study import CASES
    from lab.code_practice import TASKS
    from lab.code_quiz import PUZZLES

    rows = []
    for name, kind, home, items in (("취약한 줄 찾기", "quiz", "/code/quiz", PUZZLES), ("직접 고쳐 보기", "practice", "/code/practice", TASKS), ("사고 조사 연습", "case", "/tools/case", CASES)):
        done = missions.finished(kind) & set(range(1, len(items) + 1))
        todo = next((n for n in range(1, len(items) + 1) if n not in done), None)
        rows.append((name, home, len(done), len(items), f"{home}/{todo}" if todo else ""))
    return rows


def register(app, missions):
    @app.get("/path")
    def learn_path():
        steps, after = build(missions.solved)
        return render_template("learn_path.html", steps=steps, after=after, drills=drills(missions), total=len(LABS),
                               done=sum(lab.key in missions.solved for lab in LABS))
