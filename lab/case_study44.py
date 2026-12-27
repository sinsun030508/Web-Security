"""사고 조사 연습의 마흔네 번째 사건: 재설정 토큰이 PHP의 uniqid라서, 자기 것과 남의 것을 같은 때에 요청한 사람이 사이에 있는 값을 모두 넣어 봤다."""

THIEF, OWNER = "203.0.113.144", "198.51.100.31"
MADE = 1_831_054_329  # 2028-01-10 03:12:09 (한국 시각)
PAIR = (f"{MADE:x}{0x51A03:05x}", f"{MADE:x}{0x51B42:05x}", f"{MADE:x}{0x51C77:05x}")  # 도둑의 것, 주인의 것, 도둑의 것


def _tokens():
    rows = [(MADE - 266_411, 0x9C1F0), (MADE - 180_322, 0x2207B), (MADE - 91_010, 0xE01D4), (MADE - 14_788, 0x77A15)]
    return "\n".join([*(f"{at:x}{part:05x}" for at, part in rows), *PAIR]) + "\n"


def _web():
    phone, tool = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "python-requests/2.32.5"
    rows = [("10/Jan/2028:03:11:20", THIEF, "GET /forgot", 200, 2210, phone), ("10/Jan/2028:03:12:09", THIEF, "POST /forgot", 302, 0, tool), ("10/Jan/2028:03:12:09", THIEF, "POST /forgot", 302, 0, tool), ("10/Jan/2028:03:12:09", THIEF, "POST /forgot", 302, 0, tool)]
    start, target = int(PAIR[0], 16), int(PAIR[1], 16)
    for n, value in enumerate(range(start + 1, target + 1)):
        at = 3 * 3600 + 14 * 60 + n // 8
        rows.append((f"10/Jan/2028:{at // 3600:02d}:{at // 60 % 60:02d}:{at % 60:02d}", THIEF, f"GET /reset?token={value:x}", 200 if value == target else 404, 1874 if value == target else 312, tool))
    rows += [("10/Jan/2028:03:15:31", THIEF, "POST /reset", 302, 0, phone), ("10/Jan/2028:03:15:58", THIEF, "POST /login", 302, 0, phone), ("10/Jan/2028:03:16:40", THIEF, "GET /my/points", 200, 5120, phone), ("10/Jan/2028:09:02:11", OWNER, "POST /login", 401, 1190, phone)]
    return "\n".join(f'{ip} - - [{at} +0900] "{what} HTTP/1.1" {status} {size} "-" "{agent}"' for at, ip, what, status, size, agent in rows) + "\n"


WEB, TOKENS = _web(), _tokens()
MAILS = f"""\
Jan 10 03:12:09 mail postfix/smtp[2201]: 4C1A7: to=<sujin.han@example.com>, relay=mx.example.com[192.0.2.25]:25, delay=0.6, dsn=2.0.0, status=sent (250 OK)
Jan 10 03:12:10 mail postfix/smtp[2202]: 4C1A8: to=<reader77@mailbox.example>, relay=mx.mailbox.example[192.0.2.80]:25, delay=0.7, dsn=2.0.0, status=sent (250 OK)
Jan 10 03:12:10 mail postfix/smtp[2203]: 4C1A9: to=<reader77@mailbox.example>, relay=mx.mailbox.example[192.0.2.80]:25, delay=0.7, dsn=2.0.0, status=sent (250 OK)
"""
CODE = '''\
<?php
require 'db.php';

$email = $_POST['email'] ?? '';
$find = $pdo->prepare('SELECT id, email FROM members WHERE email = ?');
$find->execute([$email]);
[$id, $email] = $find->fetch(PDO::FETCH_NUM) ?: [null, null];

if ($id) {
    // 겹치지 않는 값이라 토큰으로 씀
    $token = uniqid();
    $save = $pdo->prepare('INSERT INTO resets (member_id, token, made_at) VALUES (?, ?, NOW())');
    $save->execute([$id, $token]);
    send_reset_mail($email, $token);
}
header('Location: /forgot/sent');
'''
CLUES = [
    ("단서 1. 웹 서버의 접속 기록", "책 모임 사이트의 1월 10일 기록입니다. 시각은 한국 시각입니다.", WEB, "log_checker"),
    ("단서 2. 그 새벽에 보낸 메일", "메일 서버의 기록입니다. 비밀번호 재설정 메일 세 통이 나갔습니다. `sujin.han@example.com`이 포인트를 잃은 회원입니다.", MAILS, ""),
    ("단서 3. 만들어 둔 재설정 토큰", "데이터베이스의 `resets` 표에서 만든 순서대로 뽑았습니다. 앞의 넷은 며칠 사이 다른 회원의 것이고, 뒤의 셋이 그 새벽의 것입니다. 모두 이미 못 쓰게 했습니다.", TOKENS, "random_tool"),
    ("단서 4. 재설정 메일을 보내는 코드", "`/forgot`에 이메일을 적으면 실행됩니다.", CODE, "code_checker"),
]
TRIES = int(PAIR[1], 16) - int(PAIR[0], 16)
QUESTIONS = [
    ("공격자의 주소는?", [THIEF], "단서 1에서 `/reset`을 수백 번 부른 주소를 찾으세요.", f"`{OWNER}`은 아침에 로그인하지 못한 주인입니다. 비밀번호가 바뀌어 있었습니다."),
    ("공격자가 받아 볼 수 있던 메일 주소는?", ["reader77@mailbox.example"], "단서 2에서 두 통을 받은 주소를 보세요.", "자기 계정의 재설정을 두 번 요청하고, 그 사이에 피해자의 것을 요청했습니다. 앞뒤의 값을 알면 가운데 값은 그 사이에 있습니다."),
    ("토큰의 앞 여덟 글자는 무엇으로 만들었나요? (한 낱말)", ["시각", "시간", "초", "타임스탬프", "timestamp", "time", "만든 시각", "유닉스 시각"], "단서 3을 도구에 넣어 보세요. 뒤의 세 값은 앞 여덟 글자가 같습니다.", "`uniqid`는 1970년부터 센 초를 여덟 글자로, 백만분의 1초를 다섯 글자로 적습니다. 난수는 들어 있지 않습니다."),
    ("공격자가 넣어 본 토큰은 모두 몇 개인가요?", [str(TRIES), f"{TRIES}개", f"{TRIES}번"], "단서 1에서 `GET /reset`의 수를 세세요. 도구가 세어 준 거절된 값의 수에 맞은 것 하나를 더해도 됩니다. 단서 3의 다섯째 값과 여섯째 값의 차이와 같습니다.", "해시처럼 어지러워 보여도 짐작할 것은 이만큼뿐이었습니다. 1분도 걸리지 않았습니다."),
    ("토큰이 맞은 시각은? (예: 09:05)", ["03:14", "3:14", f"03:14:{(TRIES - 1) // 8:02d}", "3시 14분"], "`/reset`에서 응답이 200인 줄을 찾으세요.", "앞의 것은 모두 404입니다. 틀린 토큰이 몇 번 나왔을 때 멈추게 했다면 여기서 끝났을 일입니다."),
    ("토큰을 만드는 줄은 코드의 몇 번째 줄?", ["11", "11행", "11번째"], "단서 4에서 `$token`에 값을 넣는 곳을 찾으세요.", "겹치지 않는 것과 짐작할 수 없는 것은 다릅니다. PHP의 설명서도 `uniqid`를 비밀 값에 쓰지 말라고 합니다."),
]
STORY = [("월요일 03:12:09", "공격자가 자기 계정, 피해자의 계정, 자기 계정의 재설정 요청을 한꺼번에 보냅니다. 세 토큰이 같은 1초 안에 만들어집니다."), ("03:12:10", "자기에게 온 메일 두 통에서 앞뒤의 토큰을 봅니다. 가운데 것은 그 사이에 있습니다."),
         ("03:14", f"사이의 값을 차례로 {TRIES}번 넣어 피해자의 토큰을 맞힙니다."), ("03:15", "비밀번호를 바꾸고 로그인해 포인트를 씁니다."), ("09:02", "주인이 로그인하지 못합니다.")]
TODO = ["11번째 줄을 `$token = bin2hex(random_bytes(32));`로 바꾸고, 남아 있는 토큰을 모두 버립니다.", "표에는 토큰의 해시만 저장하고, 15분쯤 지나거나 한 번 쓰면 못 쓰게 합니다.", "`/reset`에서 틀린 토큰이 여러 번 나온 주소를 잠시 막습니다.", "코드 전체에서 `uniqid`, `time()`, `rand`로 만든 비밀 값을 코드 검사로 찾습니다.",
        "비밀번호가 바뀌면 다른 곳의 로그인을 모두 끊고 주인에게 메일로 알립니다.", "접속 기록에서 `/reset`이 거듭 404였던 다른 날이 있는지 찾아, 같은 일을 당한 회원이 더 있는지 봅니다."]
