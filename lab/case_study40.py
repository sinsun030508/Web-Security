"""사고 조사 연습의 마흔 번째 사건: 누구나 받을 수 있게 올린 이미지의 층에, 지운 줄 알았던 비밀번호 파일이 남아 있었다."""

from lab.mail_log import mail_lines

THIEF, OFFICE, SERVER, FAKE = "203.0.113.164", "192.0.2.33", "192.0.2.20", "shop-example.refund-check.example"
DOCKERFILE = """\
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py seed.py ./
COPY templates ./templates
COPY .env .
RUN python seed.py && rm .env
USER 1000
CMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]
"""


def _layers():
    rows = [('CMD ["gunicorn" "-b" "0.0.0.0:8000" "app:app"]', "0B"), ("USER 1000", "0B"), ("RUN /bin/sh -c python seed.py && rm .env # buildkit", "41kB"), ("COPY .env . # buildkit", "187B"), ("COPY templates ./templates # buildkit", "9.4kB"),
            ("COPY app.py seed.py ./ # buildkit", "12.6kB"), ("RUN /bin/sh -c pip install --no-cache-dir -r requirements.txt # buildkit", "38.1MB"), ("COPY requirements.txt . # buildkit", "61B"), ("WORKDIR /app", "0B"), ('CMD ["python3"]', "0B"), ("ENV PYTHON_VERSION=3.12.11", "0B"),
            ("ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "0B"), ("# debian.sh --arch 'amd64' out/ 'trixie'", "78.6MB")]
    head = f"{'IMAGE':<15}{'CREATED':<15}{'CREATED BY':<96}{'SIZE':<10}COMMENT"
    return "\n".join([head, *(f"{'c81d90ae4f27' if n == 0 else '<missing>':<15}{'4 days ago' if n < 9 else '3 weeks ago':<15}{row:<96}{size:<10}buildkit.dockerfile.v0" for n, (row, size) in enumerate(rows))]) + "\n"


LAYERS = _layers()


def _mail_log():
    coupon = "coupon@shop.example"
    rows = [mail_lines(at, f"7A1C40{n:04X}", SERVER, coupon, [who], coupon) for n, (at, who) in enumerate([("Nov 18 10:05:12", "han@mail.example"), ("Nov 19 11:31:40", "lee@mail.example"), ("Nov 20 15:20:09", "yuna@mail.example")])]
    rows.append(mail_lines("Nov 20 18:02:33", "7A1C4100A1", OFFICE, "sky@shop.example", ["han@partner.example"], "sky@shop.example"))
    rows.append(mail_lines("Nov 21 02:47:18", "7B1C500001", THIEF, coupon, ["test8812@freemail.example"], coupon))
    rows += [mail_lines(f"Nov 21 03:{n:02d}:06", f"7B1C51{n:04X}", THIEF, coupon, [f"user{n * 20 + i}@mail.example" for i in range(20)], coupon, {3, 11}) for n in range(12)]
    return "\n".join(rows) + "\n"


MAIL_LOG = _mail_log()
MAIL = f"""\
Received: from mail.shop.example (mail.shop.example [192.0.2.25]) by mx.mail.example; Sun, 21 Nov 2027 03:06:08 +0900
Authentication-Results: mx.mail.example; spf=pass smtp.mailfrom=shop.example; dkim=pass header.d=shop.example; dmarc=pass header.from=shop.example
From: "SHOP 쿠폰" <coupon@shop.example>
To: user137@mail.example
Subject: [SHOP] 쓰지 않은 쿠폰 30,000원을 환불해 드립니다
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>안녕하세요, SHOP입니다.</p>
<p>오늘까지 확인하지 않으면 환불이 취소됩니다. 아래에서 로그인하고 카드 번호를 확인해 주세요.</p>
<p><a href="http://{FAKE}/login">https://shop.example/refund</a></p>
"""
CLUES = [
    ("단서 1. 올린 이미지의 층", "발표에서 보여 주려고 11월 18일에 누구나 받을 수 있게 올린 `shop-coupon-demo` 이미지입니다. 그 이미지를 받아 `docker history --no-trunc`를 실행한 결과입니다. 위가 나중에 쌓인 층입니다.", LAYERS, "container_tool"),
    ("단서 2. 이미지를 만든 Dockerfile", "만든 사람은 \"비밀번호 파일은 쓰고 나서 지웠다\"고 말합니다.", DOCKERFILE, "code_checker"),
    ("단서 3. 메일 서버의 기록", f"회사 메일 서버의 기록입니다. 쿠폰 앱이 도는 서버는 `{SERVER}`, 사무실은 `{OFFICE}`입니다.", MAIL_LOG, "mail_log"),
    ("단서 4. 손님이 받은 메일", "손님이 보내 준 메일의 원본입니다. 받은 쪽의 확인은 모두 통과했습니다.", MAIL, "mail_check"),
]
QUESTIONS = [
    ("이미지의 층에 남아 있던, 비밀번호가 든 파일의 이름은?", [".env", "env"], "단서 1을 도구로 살펴보세요.", "크기가 187바이트인 층에 그대로 들어 있습니다. 이미지를 받아 `docker save`로 풀면 누구나 꺼낼 수 있습니다."),
    ("그 파일을 넣은 줄은 Dockerfile의 몇 번째 줄?", ["7", "7행", "7번째"], "단서 2에서 `COPY`를 보세요.", "다음 줄에서 지웠지만, `RUN`은 새 층을 하나 더 쌓을 뿐입니다. 위층에서 가려질 뿐 아래층은 그대로입니다. 만들 때만 필요한 값은 `RUN --mount=type=secret`으로 넘깁니다."),
    ("공격자가 회사의 메일 서버에 들어온 주소는?", [THIEF], "단서 3에서 서버도 사무실도 아닌 주소를 찾으세요.", "쿠폰 앱의 계정은 늘 서버 한 곳에서만 썼습니다. 그 계정이 다른 주소에서 쓰이면 알리게 해 두었다면 새벽에 알 수 있었습니다."),
    ("그 주소가 비밀번호를 맞히기 전에 틀린 횟수는?", ["0", "0번", "없음", "0회"], "단서 3에서 그 주소의 `authentication failed`를 찾아보세요.", "한 번도 틀리지 않았다는 것은 맞힌 것이 아니라 이미 알고 있었다는 뜻입니다. 비밀번호가 어디에 적혀 있었는지부터 찾아야 합니다."),
    ("공격자가 자기 메일함으로 시험 삼아 한 통을 보낸 시각은? (11월 21일, 시:분:초)", ["02:47:18", "2:47:18"], "단서 3에서 손님들에게 보내기 바로 전의 메일을 보세요.", "이미지를 올린 지 사흘째입니다. 새로 올라온 이미지를 받아 비밀 값만 찾는 사람들이 있습니다."),
    ("손님이 눌렀을 때 실제로 가는 도메인은?", [FAKE], "단서 4의 글자가 아니라 `href`를 보세요.", "글자에는 진짜 주소가 적혀 있습니다. 앞쪽이 회사 이름과 비슷하지만 도메인의 주인은 맨 뒤를 보고 압니다."),
    ("SPF, DKIM, DMARC가 모두 통과한 까닭은, 메일을 보낸 서버가 누구의 것이기 때문인가요? (우리 회사 / 공격자)", ["우리 회사", "회사", "우리"], "단서 3과 단서 4의 `Received`를 함께 보세요.", "훔친 비밀번호로 진짜 서버에서 보냈으므로 받는 쪽에서는 가려낼 수 없습니다. 보내는 쪽에서 한 계정이 한 시간에 보낼 수 있는 수를 정해 두어야 합니다."),
]
STORY = [("18일 목요일", "발표에 쓸 이미지를 만들어 누구나 받을 수 있게 올립니다. `.env`는 지운 줄 압니다."), ("21일 02:47", "공격자가 층에서 꺼낸 비밀번호로 메일 서버에 들어와, 자기 메일함으로 한 통을 보내 봅니다."),
         ("03:00", "쿠폰 계정으로 손님들에게 가짜 환불 메일 240통을 보냅니다."), ("22일 월요일", "손님들의 문의로 알게 됩니다.")]
TODO = ["먼저 쿠폰 계정의 메일 비밀번호를 바꿉니다. 이미지를 지우는 것보다 급합니다. 이미 받아 간 사람이 있기 때문입니다.", "`.env`에 있던 다른 값(데이터베이스, 결제 키)도 모두 새로 만들고, 11월 18일 뒤로 쓰인 적이 있는지 봅니다.", "이미지를 내리고, `.dockerignore`에 `.env`를 적어 다시 만듭니다. 만들 때 필요한 값은 `RUN --mount=type=secret`으로 넘깁니다.",
        "메일을 받은 손님에게 진짜 도메인에서 알리고, 로그인한 손님은 비밀번호를 바꾸게 하고 카드 번호를 넣은 손님은 카드 회사에 알리게 합니다.", f"`{FAKE}`를 한국인터넷진흥원(118)에 신고합니다.", "계정마다 한 시간에 보낼 수 있는 수와 쓸 수 있는 주소를 정합니다. 이미지를 올리기 전에 비밀 값을 찾는 검사를 자동으로 돌립니다."]
