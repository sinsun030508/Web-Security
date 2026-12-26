"""패킷 분석 도전: 연습용 공격 캡처를 Wireshark로 열어 직접 답을 찾는다."""

from flask import Response, abort, render_template, request

from lab import pcap_challenge2 as second

# (질문, 받아 주는 답들, 힌트, 해설). 답은 sample-attack.pcap에 있고 테스트가 실제 파일과 맞춰 본다.
QUESTIONS = [
    ("피해자 컴퓨터(10.0.0.5)가 처음에 찾아본 사이트의 이름은?", ["shop.example.test"],
     "필터에 `dns`를 넣어 보세요.", "접속하기 전에 DNS로 이름을 주소로 바꿉니다."),
    ("alice가 로그인할 때 보낸 비밀번호는?", ["practice-pass-1"],
     '`http.request.method == "POST"`로 찾은 첫 패킷에서 Follow > HTTP Stream을 여세요.',
     "HTTP라서 비밀번호가 그대로 보입니다."),
    ("/admin에 접속한 사람의 비밀번호는?", ["practice-pass-2"],
     "`http.authorization`으로 찾은 값을 페이로드 도구에서 Base64 디코딩해 보세요.",
     "Basic 인증은 암호화가 아니라 표기만 바꾼 것입니다."),
    ("공유기(10.0.0.1)인 척한 장치의 MAC 주소는?", ["02:00:00:00:00:66", "02-00-00-00-00-66"],
     "`arp`로 찾은 두 패킷의 Sender MAC을 비교하세요.",
     "같은 IP를 두 장치가 자기 것이라고 답했습니다. ARP 스푸핑입니다."),
    ("공격자의 IP 주소는?", ["10.0.0.66"],
     "`tcp.flags.syn == 1 && tcp.flags.ack == 0`에서 여러 포트를 두드리는 주소를 찾으세요.",
     "앞 문제의 MAC 끝자리와도 같습니다."),
    ("포트 스캔에서 열려 있던 포트 두 개는? (작은 수부터, 쉼표로)", ["22,80"],
     "`tcp.srcport < 9000 && tcp.dstport == 40000 && tcp.flags.syn == 1 && tcp.flags.ack == 1`",
     "열린 포트는 SYN+ACK로, 닫힌 포트는 RST로 답합니다."),
    ("공격자가 알아낸 admin의 비밀번호는?", ["practice-pass-3"],
     "로그인 요청들의 응답을 보세요. 401이 이어지다가 처음으로 302가 나온 요청입니다.",
     "응답이 바뀐 순간이 성공한 순간입니다. `http.response.code == 302`로도 찾을 수 있습니다."),
    ("비밀번호 없이 로그인하려고 아이디 칸에 넣은 값은?", ["admin'--"],
     "마지막 `POST /login`의 폼 값을 보세요.",
     "`--` 뒤는 SQL 주석이 되어 비밀번호 확인이 사라집니다."),
    ("공격자가 읽어 낸 서버 파일의 경로는?", ["/etc/passwd", "../../etc/passwd", "etc/passwd"],
     '`http.request.uri contains ".."`', "응답에 파일 내용이 그대로 담겨 있어 공격이 통했습니다."),
    ("서버가 막아 낸 공격의 응답 코드는?", ["400"],
     '`http.request.uri contains "ping"` 다음 응답을 보세요.',
     "입력 형식을 확인해 명령어 주입을 거부했습니다."),
]


def normal(text: str) -> str:
    return "".join(text.lower().split())


def mark(questions, form):
    """적은 답을 채점해 화면에 보일 모양으로 돌려준다."""
    items = []
    for i, (question, answers, hint, explain) in enumerate(questions):
        typed = form.get(f"a{i}", "").strip()[:100]
        right = bool(typed) and normal(typed) in map(normal, answers)
        items.append({"question": question, "typed": typed, "right": right, "hint": hint,
                      "explain": explain, "answer": answers[0].replace(",", ", ").replace("'--", "' --")})
    return {"items": items, "show": form.get("show") == "1", "tried": any(i["typed"] for i in items),
            "score": sum(i["right"] for i in items)}


def register(app):
    @app.get("/packets/challenge", defaults={"number": 1})
    @app.get("/packets/challenge/<int:number>")
    def packets_challenge(number):
        if number not in (1, 2):
            abort(404)
        return render_template("packets_challenge.html", number=number, **mark(QUESTIONS if number == 1 else second.QUESTIONS, request.args))

    @app.get("/captures/sample-shop.pcap")
    def shop_capture():
        return Response(second.capture(), content_type="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": f"attachment; filename={second.FILE_NAME}"})
