"""수상한 문자 살펴보기, 인증번호를 응답에 싣는 코드 검사."""

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study127 import MESSAGE
from lab.code_base import HELP
from lab.code_check import check_code
from lab.sms_tool import SAMPLES, TRICKS, look_sms, split_messages


def one(text):
    message = look_sms(text).messages[0]
    return [t.key for t in message.tricks], [(f.severity, f.title) for f in message.findings], message


# 금융감독원과 경찰청의 안내, 기사에 인용된 문구. 주소는 지어낸 것
@pytest.mark.parametrize("text,key,severity", [
    ("CJ통운 배송불가(도로명불일치) 주소지확인.>> {}", "parcel", "높음"), ("추석배송 물량증가로 배송이 지연되고 있습니다. 배송일정 확인하세요 {}", "parcel", "높음"), ("[배송조회] 9/9 고객주소가 잘못되었습니다. 반송 처리되어 주소지 정정 {}", "parcel", "높음"),
    ("[Web발신] CJ대한통운: 주소 불일치로 배송이 보류되었습니다. 주소 확인: cj-delivery-check[.]example/ok", "parcel", "높음"), ("경찰청 교통민원 과태료 통지 발송 알림 {}", "fine", "높음"), ("[민원24] 층간소음으로 민원이 접수되어 안내 드립니다 {}", "fine", "높음"),
    ("건강검진 보고서 발송완료 {}", "health", "높음"), ("환급금 신청 안내 {}", "refund", "높음"), ("아버지께서 금일 아침 별세하셨기에 삼가 알려드립니다 {}", "funeral", "중간"), ("두 사람의 새로운 출발을 축복해주세요 {}", "wedding", "중간"),
    ("설 명절 직접 찾아뵈어야 하는데 영상으로라도 인사드립니다. {}", "greet", "중간"), ("[국외발신] 회원님의 개인정보가 유출되었습니다. 확인 및 조치: privacy-check[.]example", "account", "높음"),
    ("[마을카드] (5499) 카드 신청접수 고객님 신청이 아니시면 사고예방접수: 1551-0000", "pay", "중간"), ("[국제발신] 해외결제 540,000원 승인완료 본인 아닐 경우 문의 070-0000-1234", "pay", "높음"),
    ("엄마 나 폰 액정 깨졌어 이 번호로 문자 줘", "family", "높음"), ("원금 보장 월 30% 수익 리딩방 무료 입장 open.kakao.com/o/abc", "invest", "높음"), ("해외 상담원 모집 고수익 알바 항공권 지원 텔레그램 @aaa", "job", "높음"), ("저금리 대환대출 가능 수수료 30만원 먼저 입금 바랍니다 010-0000-1111", "loan", "높음"),
])
def test_tricks(text, key, severity):
    keys, found, _m = one(text.format("http://a-b.example/x"))
    assert key in keys and found[0][0] == severity


@pytest.mark.parametrize("text", [
    "[Web발신] 신한카드 승인 신*호 12,000원 일시불 12/27 12:01 마을서점", "[Web발신] [CJ대한통운] 고객님의 상품을 오늘 배송할 예정입니다. https://www.cjlogistics.com/ko/tool", "엄마 나 지금 끝났어 버스 타고 갈게", "택배 문 앞에 두었습니다. 좋은 하루 보내세요.",
    "비밀번호는 절대 다른 사람에게 알려주지 마세요. 마을은행", "회의 자료는 https://docs.example/d/abc 에 있습니다", "[Web발신] 내일은 정기 휴무입니다. 마을치과 02-000-1234", "연락할 때 말투 자체가 다르죠.", "수색대 출신인데 어디서 뻥을 치고 난리야",
    "부친 신길동님께서 12월 26일 별세하셨기에 알려 드립니다. 빈소 마을병원 장례식장 3호실, 발인 12월 28일 07시", SAMPLES["real"][1],
])
def test_ordinary_texts(text):
    assert one(text)[1] == []


def test_code_message_and_verdicts():
    _k, found, message = one("[Web발신] [인증번호 482915] 타인에게 알려주지 마세요. 5분 안에 입력해 주세요.")
    assert found == [] and "482915" not in str(message) and "내가 방금 요청한 것이 아니라면" in message.notes[0]
    assert "안전하다는 뜻은 아닙니다" in one("오늘 저녁에 정문에서 만나자")[2].verdict
    assert "알 수 없습니다" in one(MESSAGE)[2].verdict and "누르거나 답하지 마세요" in one(SAMPLES["family"][1])[2].verdict


def test_links_are_told_by_owner():
    titles = [t for _s, t in one("[우체국] 소포 주소 확인 https://parcel.example/a")[1]]
    assert titles == ["우체국이라고 하면서 다른 곳의 주소를 보냄"]
    assert "유명한 이름을 흉내 냄" in str(one("[우체국] 소포 주소 확인 https://epost.go.kr.check.example/a")[1])
    assert "정부24라고 하면서 다른 곳의 주소를 보냄" in str(one("[정부24] 지원금 안내 https://a.example/")[1])
    assert one("[교통민원24] 과태료 안내 https://www.efine.go.kr/main")[1] == []


def test_values_are_hidden():
    shown = str(look_sms("[Web발신] 택배 주소 확인 http://a.example/user8841?t=abcdef 인증번호: 991122 문의 010-1234-5678 비밀번호 hunter22 계좌 110-234-567890 입금"))
    assert not [x for x in ("user8841", "abcdef", "991122", "1234-5678", "hunter22", "234-567890") if x in shown] and "010-****-5678" in str(look_sms("해외결제 승인완료 본인 아닐 경우 문의 010-1234-5678"))


def test_many_messages():
    assert len(split_messages("[Web발신]\n[국제발신]\n가\n\n나\n[Web발신]\n다")) == 2 and len(look_sms(SAMPLES["parcel"][1]).messages) == 2
    for text in ("", "   ", "1234"):
        with pytest.raises(ValueError):
            look_sms(text)
    assert len({t.key for t in TRICKS}) == len(TRICKS) == 17


def test_guessing():
    for text in (MESSAGE, *[t for _n, t in SAMPLES.values()], "[Web발신] 택배 확인 http://bit.ly/a"):
        assert tool_for_text(text) == "sms_tool"
    assert tool_for_text("https://a.example/택배-주소-확인") != "sms_tool" and tool_for_text("def a():\n    # 택배 주소 확인 https://a.example\n    return 1") == "code_checker"


def test_page():
    client = create_app(progress_path=None).test_client()
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/sms", data={"csrf_token": "t", "sample": "parcel"}).text
    assert "CJ대한통운이라고 하면서" in page and "2번째 문자" in page and 'href="http://bit' not in page
    assert "비행기 모드" in client.get("/tools/sms").text and "붙여 넣으세요" in client.post("/tools/sms", data={"csrf_token": "t", "text": ""}).text


def lines(code, lang):
    return [(i.line, i.severity) for i in check_code(code, lang=lang).issues if i.key == "codeback"]


@pytest.mark.parametrize("lang,code,want", [
    ("js", "app.post('/sms', async (req, res) => {\n  const authNum = Math.floor(Math.random() * 900000) + 100000;\n  await sendSMS(req.body.phone, authNum);\n  res.json({ ok: true, authNum });\n});", 4),
    ("js", "router.post('/mail', async (req, res) => {\n  const number = generateRandom(111111, 999999);\n  smtpTransport.sendMail(options, () => {\n    res.status(200).json({\n      ok: true,\n      authNum: number,\n    });\n  });\n});", 6),
    ("python", "def send(request):\n    otp = random.randint(100000, 999999)\n    client.messages.create(to=phone, body=f'{otp}')\n    return JsonResponse({'otp': otp})", 4), ("python", "async def send(phone: str):\n    code = make_code()\n    await send_sms(phone, code)\n    return {'sent': True, 'code': code}", 4),
    ("php", "<?php\nfunction send($phone) {\n  $otp = rand(100000, 999999);\n  sendSms($phone, $otp);\n  echo json_encode(['otp' => $otp]);\n}", 5),
    ("java", "@PostMapping(\"/sms\")\npublic String sendSms(String phone) {\n  String numStr = \"\";\n  for (int i = 0; i < 4; i++) {\n    numStr += Integer.toString(rand.nextInt(10));\n  }\n  smsService.sendMessage(phone, numStr);\n  return numStr;\n}", 8),
    ("kotlin", "@PostMapping(\"/sms\")\nfun send(phone: String): ResponseEntity<Any> {\n  val code = Random.nextInt(1000000).toString()\n  smsService.sendMessage(phone, code)\n  return ResponseEntity.ok(mapOf(\"code\" to code))\n}", 5),
    ("cs", "public async Task<IActionResult> Send(string phone)\n{\n  var code = Random.Shared.Next(100000, 999999);\n  await _sms.SendMessageAsync(phone, code);\n  return Ok(new { sent = true, code });\n}", 5),
    ("ruby", "def create\n  code = rand(100000..999999)\n  SmsSender.send_message(phone, code)\n  render json: { code: code }\nend", 4),
    ("go", "func send(c *gin.Context) {\n\tcode := randomCode()\n\tsendSMS(phone, code)\n\tc.JSON(200, gin.H{\"code\": code})\n}", 4),
])
def test_codeback(lang, code, want):
    assert lines(code, lang) == [(want, "높음")]


@pytest.mark.parametrize("lang,code", [
    ("js", "app.post('/sms', async (req, res) => {\n  const code = makeCode();\n  await sendSMS(phone, code);\n  res.json({ code: 0, message: 'ok' });\n});"), ("js", "app.post('/key', (req, res) => {\n  const code = randomCode();\n  res.json({ code });\n});"),
    ("python", "def send():\n    code = make_code()\n    send_sms(phone, code)\n    return jsonify(sent=True, length=code.length)"), ("java", "public String makeAndSend(String phone) {\n  String code = randomCode();\n  smsService.sendMessage(phone, code);\n  return code;\n}"),
])
def test_codeback_quiet(lang, code):
    assert lines(code, lang) == []


def test_codeback_only_for_development_is_low():
    assert lines("app.post('/sms', async (req, res) => {\n  const code = makeCode();\n  await sendSMS(phone, code);\n  if (process.env.NODE_ENV !== 'production') return res.json({ sent: true, code });\n  res.json({ sent: true });\n});", "js") == [(4, "낮음")]


def test_help_examples_are_quiet():
    for lang, good in HELP["codeback"][4].items():
        assert lines(good, lang) == []
