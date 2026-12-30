"""사고 조사 연습의 열일곱 번째 사건: 요청의 머리글로 주소를 만들어, 회사가 보낸 진짜 메일에 남의 사이트가 적혔다."""

THIEF, OWNER, FAKE = "203.0.113.231", "192.0.2.77", "shop.example.pw-help.example"

MAIL = f"""\
Received: from out.shop.example (out.shop.example [198.51.100.5]) by mx.mail.example; Thu, 11 Mar 2027 21:04:18 +0900
Authentication-Results: mx.mail.example; spf=pass; dkim=pass header.d=shop.example; dmarc=pass
From: "쇼핑몰" <no-reply@shop.example>
To: hana@mail.example
Subject: 비밀번호를 다시 정해 주세요
Date: Thu, 11 Mar 2027 21:04:17 +0900
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>아래 버튼을 눌러 새 비밀번호를 정하세요. 1시간 동안 쓸 수 있습니다.</p>
<p><a href="https://{FAKE}/reset?token=Zk3vT0qLr8">비밀번호 다시 정하기</a></p>
"""
REQUEST = f"""\
POST /forgot HTTP/1.1
Host: shop.example
X-Forwarded-Host: {FAKE}
User-Agent: curl/8.11.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 25

email=hana%40mail.example
"""
CODE = """\
@app.post("/forgot")
def forgot():
    user = User.query.filter_by(email=request.form["email"]).first()
    if user:
        token = secrets.token_urlsafe(32)
        save_reset(user.id, hash_token(token), minutes=60)
        host = request.headers.get("X-Forwarded-Host", request.host)
        link = f"https://{host}/reset?token={token}"
        send_mail(user.email, "reset.html", link=link)
    return render_template("forgot_done.html")


@app.post("/reset")
def reset():
    row = find_reset(hash_token(request.form["token"]))
    if row is None or row.expired:
        abort(400)
    row.user.password_hash = generate_password_hash(request.form["password"])
    row.delete()
    return redirect("/login")
"""


def _log() -> str:
    phone, thief = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_2 like Mac OS X) Safari/605.1", "curl/8.11.1"
    rows = [("20:51:09", OWNER, "GET /orders", 200, 6120, phone), ("20:58:40", "198.51.100.64", "POST /forgot", 200, 980, phone), ("20:59:31", "198.51.100.64", "GET /reset?token=pV7e", 200, 1430, phone), ("21:00:02", "198.51.100.64", "POST /reset", 302, 199, phone),
            ("21:04:16", THIEF, "POST /forgot", 200, 980, thief), ("21:11:52", THIEF, "POST /reset", 302, 199, thief), ("21:12:05", THIEF, "POST /login", 302, 210, thief), ("21:12:31", THIEF, "GET /me/points", 200, 2210, thief), ("21:13:10", THIEF, "POST /points/gift", 302, 204, thief),
            ("21:20:44", OWNER, "GET /login", 200, 2100, phone), ("21:20:58", OWNER, "POST /login", 401, 2230, phone), ("21:21:13", OWNER, "POST /login", 401, 2230, phone)]
    return "".join(f'{ip} - - [11/Mar/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


ACCESS = _log()
HOST_LINE = CODE[:CODE.index("link = f")].count("\n") + 1
CLUES = [
    ("단서 1. 회원이 받은 메일", "비밀번호를 바꿔 달라고 한 적이 없는 회원이 받은 메일의 원본입니다. 회원은 쇼핑몰이 보낸 것이 맞는지 보낸 주소까지 확인하고 버튼을 눌렀습니다.", MAIL, "mail_check"),
    ("단서 2. 메일을 보내게 한 요청", "메일이 나가기 바로 앞에 쇼핑몰이 받은 요청입니다.", REQUEST, "request_tool"),
    ("단서 3. 비밀번호를 다시 정하는 코드", "앞에 있는 서버(프록시)가 원래 주소를 `X-Forwarded-Host`에 적어 준다고 믿고 쓴 코드입니다. 그런데 이 쇼핑몰의 프록시는 손님이 적어 보낸 값을 지우지 않습니다.", CODE, "code_checker"),
    ("단서 4. 접속 기록", f"그날 밤 쇼핑몰의 기록입니다. 피해를 본 회원의 휴대전화는 `{OWNER}`입니다.", ACCESS, "log_checker"),
]
QUESTIONS = [
    ("메일을 정말 쇼핑몰이 보냈는지 알려 주는 DMARC의 결과는?", ["pass", "dmarc=pass"], "단서 1의 `Authentication-Results`를 보세요.", "쇼핑몰의 서버가 보낸 진짜 메일입니다. 보낸 주소를 확인하는 것만으로는 이번 일을 막을 수 없었습니다."),
    ("버튼을 누르면 가는 사이트의 전체 이름은?", [FAKE, f"https://{FAKE}"], "`href`에서 `https://`와 다음 빗금 사이입니다.", "`shop.example`로 시작하지만 주인은 맨 끝의 `pw-help.example`입니다."),
    ("범인은 어떤 머리글(헤더)에 자기 사이트를 적어 보냈나요?", ["X-Forwarded-Host"], "단서 2에서 `Host`와 값이 다른 줄을 찾으세요.", "요청의 머리글은 모두 보내는 사람이 정합니다. `Host`도 마찬가지입니다."),
    ("그 이름으로 메일의 링크를 만든 코드는 몇 번째 줄?", [str(HOST_LINE), f"{HOST_LINE}행", f"{HOST_LINE}번째", f"{HOST_LINE}줄"], "도구로 단서 3을 열어 보세요.", "바로 윗줄에서 읽은 이름이 그대로 링크가 됩니다. 토큰 자체는 길고 무작위라 흠이 없습니다."),
    ("범인이 새 비밀번호를 정한 시각은? (시:분:초)", ["21:11:52"], f"단서 4에서 `{THIEF}`의 `POST /reset`입니다.", "회원이 버튼을 눌렀을 때 토큰이 가짜 사이트의 접속 기록에 남았고, 범인은 그것을 진짜 사이트에 냈습니다."),
    ("범인이 메일을 보내게 한 때부터 새 비밀번호를 정할 때까지 몇 초 걸렸나요?", ["456", "456초"], "21:04:16부터 앞 문제의 시각까지입니다.", "토큰은 1시간 동안 쓸 수 있었습니다. 10분으로 줄여도 이번에는 막지 못했을 것입니다."),
    ("로그인한 뒤 적립금을 보낸 주소는?", ["/points/gift", "POST /points/gift"], f"`{THIEF}`의 마지막 줄입니다.", "비밀번호를 바꾼 지 80초도 안 되어 적립금을 다른 사람에게 보냈습니다."),
    ("회원이 바뀐 비밀번호 때문에 로그인에 처음 실패한 시각은? (시:분:초)", ["21:20:58"], f"`{OWNER}`에서 401이 나온 첫 줄입니다.", "비밀번호가 바뀌었다는 알림 메일이 있었다면 9분 먼저 알았을 것입니다."),
]
STORY = [("21:04:16", f"범인이 `X-Forwarded-Host`에 자기 사이트를 적어, 회원의 비밀번호 재설정을 신청합니다."), ("21:04:17", "쇼핑몰이 진짜 메일을 보냅니다. 버튼의 주소만 범인의 사이트입니다."), ("21:04~21:11", "회원이 버튼을 누릅니다. 토큰이 범인의 사이트로 갑니다. 쇼핑몰의 기록에는 없는 일이라 앞뒤로 미루어 짐작한 것입니다."),
         ("21:11:52", "범인이 그 토큰으로 새 비밀번호를 정합니다."), ("21:12:05~21:13:10", "로그인해 적립금을 다른 사람에게 보냅니다."), ("21:20:58", "회원이 로그인에 실패하고 이상한 일을 알아챕니다.")]
TODO = ["메일에 적는 주소는 요청에서 읽지 않고 설정에 적어 둔 `https://shop.example`만 씁니다.", "프록시가 바깥에서 온 `X-Forwarded-Host`를 지우고 스스로 다시 적게 합니다. 서버는 정해 둔 이름이 아닌 `Host`를 400으로 돌려보냅니다.",
        "비밀번호가 바뀌면 그 계정의 로그인을 모두 끊고, 알림 메일을 보냅니다.", "비밀번호를 바꾼 뒤 하루 동안은 적립금을 보내지 못하게 합니다.", "보낸 메일의 기록에서 주소가 `shop.example`이 아닌 링크를 찾아 다른 피해자가 있는지 봅니다. 그 토큰은 모두 버립니다.", "회원의 비밀번호를 다시 정하게 하고, 빼앗긴 적립금을 되돌립니다."]
