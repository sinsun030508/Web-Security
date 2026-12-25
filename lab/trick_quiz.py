"""속임수 가려내기: 주소, 파일, 쿠키, 명령을 보고 괜찮은지 직접 고른 뒤, 살펴보기 도구의 판정으로 답을 맞춰 본다."""

from flask import render_template, request

from lab.command_tool import look_command
from lab.file_tool import look_file
from lab.token_tool import read_tokens
from lab.url_tool import look_address

JPEG = b"\xff\xd8\xff\xe0\x00\x07JFIF\x00\xff\xda\x00\x04ab\x12\xff\xd9"

# (종류, 보여 줄 것, 도구에 넣을 것, 위험한지, 배울 점). 위험한지는 테스트가 도구의 판정과 맞춰 본다.
QUESTIONS = [
    ("url", "https://www.naver.com.account-check.example/login", None, True, "주소의 주인은 첫 빗금(/) 바로 앞의 끝부분으로 정해집니다. 앞에 붙은 `www.naver.com`은 누구나 붙일 수 있습니다."),
    ("url", "https://nid.naver.com/nidlogin.login?mode=form", None, False, "`nid`가 낯설어도 끝부분이 `naver.com`이라 네이버가 만든 이름입니다."),
    ("file", "견적서.pdf.exe", b"MZ\x90\x00\x03", True, "진짜 확장자는 맨 뒤의 `.exe`입니다. 윈도우는 아는 확장자를 숨기므로 `견적서.pdf`로 보입니다. 탐색기의 보기에서 파일 확장명을 켜 두세요."),
    ("url", "https://www.google.com@login.example/", None, True, "`@` 앞은 접속할 때 쓰는 아이디 자리입니다. 실제로는 `login.example`로 갑니다."),
    ("url", "https://accounts.google.com/signin?continue=https://mail.google.com/", None, False, "주소 안에 다른 주소가 있어도 같은 `google.com`입니다. 로그인한 뒤 돌아갈 곳을 적은 흔한 모양입니다."),
    ("cookie", "session=1042", None, True, "숫자가 차례로 늘어나는 값이면 `1041`이나 `1043`으로 바꿔 남의 로그인을 쓸 수 있습니다."),
    ("url", "https://аррle.com/", None, True, "눈으로는 구별할 수 없는 문제입니다. `а`, `р`가 러시아 글자입니다. 받은 링크 대신 주소를 직접 치거나 즐겨찾기로 들어가야 하는 까닭입니다."),
    ("file", "휴가사진.jpg", JPEG, False, "`FF D8 FF`는 JPEG 그림의 시작입니다. 이름과 내용이 맞습니다."),
    ("url", "https://shop.example/login?next=https://shop.example.evil.example/", None, True, "시작은 진짜 쇼핑몰이라도, 로그인한 뒤 가짜 쇼핑몰로 넘어가 비밀번호를 한 번 더 물을 수 있습니다."),
    ("url", "https://한국인터넷정보센터.한국/", None, False, "한글로만 된 주소는 정상입니다. 위험한 것은 영어 사이에 닮은 글자를 섞은 주소입니다."),
    ("file", "영수증.png", b"MZ\x90\x00\x03", True, "PNG 그림은 `89 50 4E 47`로 시작합니다. `4D 5A`는 윈도우 실행 파일의 시작입니다."),
    ("cookie", "sid=q3VbX0r8mZtLw2NfYk7JhPdS5aGcUe9RoTi1BxQv6Ms", None, False, "길고 규칙이 없어 맞힐 수 없습니다. 뜻을 담지 않은 난수라 고쳐 봐야 소용이 없습니다."),
    ("command", "mshta https://human-check.example/v.hta   # 로봇이 아닙니다. 확인 번호 4821", None, True, "`#` 뒤는 실행되지 않는 말입니다. 좁은 실행 창에 이 말만 보이게 하려고 붙였습니다. 진짜 확인 화면은 명령을 붙여 넣으라고 하지 않습니다."),
    ("command", "docker run --rm -p 127.0.0.1:5432:5432 postgres:17", None, False, "길어도 내용은 단순합니다. 데이터베이스를 켜고 이 컴퓨터에서만 닿게 합니다."),
    ("command", "rm -rf ~ /tmp/build", None, True, "`~`와 `/tmp` 사이에 빈칸이 하나 들어갔습니다. `/tmp/build`만이 아니라 내 폴더 전체를 먼저 지웁니다. 나쁜 뜻이 없어도 일어나는 사고입니다."),
    ("command", "rm -rf ./node_modules && npm ci", None, False, "지금 폴더의 `node_modules`만 지우고 다시 받습니다. `rm -rf`가 있다고 모두 위험하지는 않습니다. 무엇을 지우는지가 중요합니다."),
]
NAMES = {"url": ("이 주소를 열어도 될까요?", "url_tool"), "file": ("이 파일을 열어도 될까요?", "file_tool"), "cookie": ("로그인 쿠키로 써도 될까요?", "token_tool"),
         "command": ("이 명령을 실행해도 될까요?", "command_tool")}


def judge(kind, shown, data) -> list[tuple[str, str]]:
    """도구가 찾은 위험: (심각도, 설명)"""
    if kind == "url":
        return [(i.severity, f"{i.title}. {i.why}") for i in look_address(shown).issues]
    if kind == "file":
        return [(i.severity, f"{i.title}. {i.why}") for i in look_file(shown, data).issues]
    if kind == "command":
        return [(i.severity, f"{i.title}. {i.why}") for i in look_command(shown).issues]
    return [(severity, why) for token in read_tokens(shown) for severity, why, _fix, _deep in token.issues]


def mark(form) -> dict:
    items = []
    for i, (kind, shown, data, risky, lesson) in enumerate(QUESTIONS):
        picked = form.get(f"q{i}", "")
        picked = picked if picked in ("ok", "risky") else ""
        items.append({"ask": NAMES[kind][0], "tool": NAMES[kind][1], "shown": shown, "bytes": data[:5].hex(" ").upper() if data else "", "picked": picked, "risky": risky,
                      "right": picked == ("risky" if risky else "ok"), "lesson": lesson, "found": judge(kind, shown, data) if picked else []})
    return {"items": items, "tried": sum(bool(i["picked"]) for i in items), "score": sum(i["right"] for i in items)}


def register(app):
    @app.get("/tools/quiz")
    def trick_quiz():
        return render_template("trick_quiz.html", **mark(request.args))
