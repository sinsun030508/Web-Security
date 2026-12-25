"""내 캡처로 연습 문제 만들기: 보고서가 아는 사실을 Wireshark로 직접 찾아보게 묻는다."""

from collections import Counter

from lab.pcap_base import PASSWORD_FIELD, clean


def make_quiz(report) -> list[tuple[str, list[str], str, str]]:
    """(질문, 받아 주는 답들, 힌트, 해설). 답이 하나로 정해지는 것만 묻는다. 비밀 값은 묻지 않는다."""
    quiz = []
    # HTTP/2와 웹소켓은 Wireshark의 필터 이름이 달라 문제에서 뺀다.
    plain = [m for m in report.messages if not (m.encrypted or m.http2 or m.method == "WS")]
    if len(report.talkers) > 1 and report.talkers[0][2] > report.talkers[1][2]:
        a, b, count = report.talkers[0]
        quiz.append(("패킷을 가장 많이 주고받은 두 주소는? (쉼표로)", [f"{a},{b}", f"{b},{a}"],
                     "메뉴의 Statistics > Conversations에서 IPv4나 IPv6 탭을 열고 Packets로 정렬하세요.",
                     f"두 주소가 패킷 {count}개를 주고받았습니다."))
    if report.names:
        quiz.append(("DNS로 가장 먼저 찾아본 이름은?", [report.names[0]], "`dns.flags.response == 0`",
                     "접속하기 전에 이름을 주소로 바꾸므로, 어디에 접속하려 했는지 알 수 있습니다."))
    posts = [m for m in plain if m.method == "POST"]
    if posts:
        quiz.append(("POST 요청은 모두 몇 개인가요?", [str(len(posts))],
                     '`http.request.method == "POST"`를 넣고 화면 오른쪽 아래의 Displayed를 보세요.',
                     "로그인이나 글쓰기처럼 값을 보내는 요청입니다."))
        fields = [k for k, v in posts[0].params if PASSWORD_FIELD.search(k) and v]
        if fields:
            quiz.append(("첫 POST 요청에서 비밀번호가 담긴 칸의 이름은?", list(dict.fromkeys(fields)),
                         "첫 POST 패킷을 눌러 HTML Form이나 JSON 부분을 펼치세요.",
                         "HTTP라서 이름뿐 아니라 값도 그대로 보입니다."))
    failed = next((m for m in plain if m.status >= 400), None)
    if failed:
        quiz.append(("오류 응답(400 이상)이 처음 나온 요청의 응답 코드는?", [str(failed.status)],
                     "`http.response.code >= 400`", f"{failed.method} {clean(failed.path)} 요청의 응답입니다."))
    cookie = next((v.partition("=")[0] for m in plain for n, v in m.reply_headers if n == "set-cookie"), "")
    if cookie:
        quiz.append(("서버가 처음으로 준 쿠키의 이름은?", [clean(cookie)], "`http.set_cookie`",
                     "응답의 Set-Cookie 헤더에 있습니다. HttpOnly와 SameSite도 붙어 있는지 보세요."))
    actors = Counter(f.actor for f in report.findings if f.actor)
    if len(actors) == 1 and not report.local_only:
        quiz.append(("공격으로 보이는 통신을 보낸 주소는?", [next(iter(actors))],
                     "여러 포트를 두드리거나 이상한 값을 보낸 주소를 찾으세요.",
                     "보고서의 '행동 순서'에서 한 일을 시간순으로 볼 수 있습니다."))
    by_title = Counter(f.title for f in report.findings)
    for f in report.findings:
        if by_title[f.title] == 1 and len(quiz) < 10:
            hint = f"`{f.filter}`" if not f.filter.startswith("frame.number") else (
                f"{clean(f.where)}에서 오간 패킷을 살펴보세요.")
            quiz.append((f"'{f.title}'에 해당하는 패킷 번호 하나는?", [str(n) for n in f.frames], hint, f.why))
    return quiz
