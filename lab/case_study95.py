"""사고 조사 연습의 아흔다섯 번째 사건: 가입 코드가 확인한 주소와 Nodemailer가 메일을 보낸 주소가 달랐다."""

TALK = """\
2028-12-23 10:15  하늘 도서관

인사를 맡은 다온
  "직원 게시판에 모르는 사람이 휴가 일정을 내려받은 기록이 있어요. 회원 목록에는 분명히
   우리 도서관 메일로 가입했다고 나오는데, 그런 직원은 없어요."

게시판을 맡은 이든
  "가입은 @haneul.example 메일로만 돼요. 주소의 끝을 확인하고, 그 주소로 보낸 링크를
   열어야 가입이 끝나요. 도서관 메일함을 열 수 없는 사람은 링크를 볼 수 없어요."

메일 서버를 맡은 로아
  "어제 게시판이 보낸 메일은 다섯 통인데, 우리 메일함에 들어온 것은 네 통이에요."
"""
WAITING = """\
도메인: haneul.example
daon@haneul.example
eden.kim@haneul.example
"visitor77@outside.example lib"@haneul.example
roa+board@haneul.example
night-desk@haneul.example
"""
CODE = """\
// package.json: "nodemailer": "7.0.6"
app.post("/signup", limitSignup, async (req, res) => {
  const email = String(req.body.email).trim().toLowerCase();
  if (email.length > 254 || !email.endsWith("@haneul.example")) {
    return res.status(400).send("도서관 메일로만 가입할 수 있습니다.");
  }
  const token = randomBytes(32).toString("hex");
  await members.addWaiting({ email, tokenHash: sha256(token) });
  await mailer.sendMail({
    to: email,
    subject: "가입을 마쳐 주세요",
    text: `https://board.haneul.example/welcome?t=${token}`,
  });
  res.send("메일을 확인해 주세요.");
});
"""
LOG = """\
Dec 22 09:02:11 board postfix/smtp[3101]: 7A1C01: to=<daon@haneul.example>, relay=mail.haneul.example[192.0.2.10]:25, delay=0.4, dsn=2.0.0, status=sent (250 OK)
Dec 22 09:40:52 board postfix/smtp[3114]: 7A1C02: to=<eden.kim@haneul.example>, relay=mail.haneul.example[192.0.2.10]:25, delay=0.3, dsn=2.0.0, status=sent (250 OK)
Dec 22 13:27:38 board postfix/smtp[3160]: 7A1C03: to=<visitor77@outside.example>, relay=mx.outside.example[198.51.100.77]:25, delay=0.9, dsn=2.0.0, status=sent (250 OK)
Dec 22 15:11:04 board postfix/smtp[3192]: 7A1C04: to=<roa+board@haneul.example>, relay=mail.haneul.example[192.0.2.10]:25, delay=0.4, dsn=2.0.0, status=sent (250 OK)
Dec 22 21:55:19 board postfix/smtp[3240]: 7A1C05: to=<night-desk@haneul.example>, relay=mail.haneul.example[192.0.2.10]:25, delay=0.3, dsn=2.0.0, status=sent (250 OK)
"""
CLUES = [
    ("단서 1. 세 사람의 말", "모르는 회원을 찾은 날 아침의 이야기입니다.", TALK, ""),
    ("단서 2. 어제 가입한 주소들", "회원 목록에 저장된 주소를 가입한 순서대로 옮겼습니다.", WAITING, "address_tool"),
    ("단서 3. 가입을 받는 코드", "`limitSignup`은 요청 횟수를 막습니다. 첫 줄은 설치된 Nodemailer의 버전입니다.", CODE, ""),
    ("단서 4. 게시판 서버가 보낸 메일의 기록", "다섯 통이 나간 시각과 받은 서버입니다.", LOG, ""),
]
QUESTIONS = [
    ("다섯 통 가운데 도서관 밖으로 나간 메일은 어느 주소로 갔나요?", ["visitor77@outside.example"], "단서 4에서 `relay`가 다른 줄을 보세요.", "`visitor77@outside.example`입니다. 13시 27분에 나간 셋째 메일입니다."),
    ("셋째로 가입한 주소에서 마지막 `@` 뒤는 무엇인가요?", ["haneul.example", "@haneul.example"], "단서 2의 셋째 주소를 오른쪽 끝에서부터 읽으세요.", "`haneul.example`입니다. 메일 주소의 규칙으로는 도서관의 메일이 맞습니다. 앞의 따옴표 안은 메일함의 이름입니다."),
    ("그 주소를 `outside.example`로 가는 주소로 읽은 프로그램은 무엇인가요?", ["nodemailer", "nodemailer 7.0.6", "nodemailer7.0.6", "노드메일러"], "단서 2를 도구에 넣고 셋째 주소의 결과를 보세요.", "Nodemailer 7.0.6입니다. 따옴표 안의 글에서 주소처럼 생긴 것을 찾아 그쪽으로 보냅니다. 파이썬과 Go는 `haneul.example`로 읽습니다."),
    ("단서 3에서 도메인을 확인하는 줄은 몇 번째 줄인가요? 숫자만 적으세요.", ["4", "4번째", "4행"], "`endsWith`가 있는 줄입니다.", "4번째 줄입니다. 글의 끝은 정말 `@haneul.example`이라서 확인이 틀렸다고 하기는 어렵습니다. 확인한 글과 메일을 보내는 프로그램이 읽은 주소가 달랐습니다."),
    ("이 문제를 고친 Nodemailer의 첫 버전은 무엇인가요?", ["7.0.7", "v7.0.7"], "도구 화면의 맨 아래 설명을 보세요.", "7.0.7입니다. 버전을 올리는 것과 함께, 가입 칸에서 따옴표와 빈칸이 든 주소를 받지 않아야 다른 프로그램에서도 갈리지 않습니다."),
    ("이든의 말처럼 링크를 연 사람은 그 메일함의 주인이 맞나요? 회원 목록의 주소가 그 사람의 것이라는 뜻인가요? (예/아니오로 뒤의 물음에 답하세요)", ["아니오", "아니요", "no", "아니다"], "링크가 간 주소와 저장한 주소가 같은가요?", "아니오입니다. 링크를 연 것은 `visitor77@outside.example`의 주인인데, 목록에는 확인한 적 없는 도서관 주소가 저장됐습니다. 메일을 보낸 주소와 저장한 주소가 같아야 확인이 뜻을 가집니다."),
]
STORY = [("12월 22일 13:27", "바깥 사람이 따옴표 안에 자기 주소를 넣은 글로 가입합니다."), ("바로 뒤", "코드는 글의 끝이 `@haneul.example`인 것을 보고 통과시킵니다. Nodemailer는 따옴표 안의 주소로 링크를 보냅니다."), ("그날 오후", "그 사람이 링크를 열어 직원으로 가입하고 휴가 일정을 내려받습니다."), ("12월 23일 10:15", "다온이 모르는 회원을 찾습니다.")]
TODO = ["그 회원의 로그인을 모두 끊고 계정을 멈춥니다. 내려받은 자료와 시각은 기록으로 남깁니다.", "Nodemailer를 7.0.7 이상으로 올리고 잠금 파일도 함께 바꿉니다.", "가입 칸은 `^[\\w.+-]+@haneul\\.example$`처럼 따옴표, 괄호, 빈칸이 없는 주소만 받습니다.",
        "저장된 주소를 모두 같은 규칙으로 다시 봅니다. 맞지 않는 회원이 더 있으면 확인합니다.", "메일 서버에서 게시판이 도서관 밖으로 보낸 메일을 찾아, 지난 가입까지 되짚습니다.", "휴가 일정처럼 직원만 볼 자료는 메일 주소만 믿지 않고 직원 명단이나 회사의 로그인 연동으로 확인합니다."]
