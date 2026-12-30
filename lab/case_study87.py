"""사고 조사 연습의 여든일곱 번째 사건: 쉼표 하나로 잔액이 NaN이 되고, 그 뒤로는 모자란지 보는 조건이 언제나 지나갔다."""

TALK = """\
2028-11-13 16:40  대학 구내 카페 '낮은의자'의 앱 카드

카페를 맡은 소담
  "앱 카드로 나간 커피가 충전된 돈보다 많아요. 지난주부터 41만 원쯤 모자라요."

앱을 만든 한결
  "잔액이 모자라면 결제가 안 돼요. 선물은 한 번에 5만 원까지고, 0원이나
   음수도 막았어요. 11월 8일에 고장 신고가 하나 있었는데 금액 칸이 이상하다는
   얘기라 다음 달에 보려고 미뤄 뒀어요."

처음 신고한 학생 윤슬 (11월 8일의 신고 글)
  "친구한테 5,000원을 선물했는데 제 잔액이 이상한 글자로 나와요. 친구 것도요.
   그런데 결제는 계속 돼요. 돈이 안 줄어드는데 이거 괜찮은 건가요?"
"""
CODE = """\
app.post("/card/gift", requireLogin, async (req, res) => {
  const mine = Number(await redis.get(`balance:${req.user.id}`));
  const theirs = Number(await redis.get(`balance:${req.body.to}`));
  const amount = Number(req.body.amount);
  if (amount <= 0 || amount > 50000 || amount > mine) {
    return res.sendStatus(400);
  }
  await redis.set(`balance:${req.user.id}`, String(mine - amount));
  await redis.set(`balance:${req.body.to}`, String(theirs + amount));
  res.sendStatus(204);
});

app.post("/card/pay", requireLogin, async (req, res) => {
  const mine = Number(await redis.get(`balance:${req.user.id}`));
  const price = PRICES[req.body.menu];
  if (!price) return res.sendStatus(404);
  if (mine < price) return res.sendStatus(402);
  await redis.set(`balance:${req.user.id}`, String(mine - price));
  res.json({ ok: true });
});
"""
VALUES = """\
3000
10000
5,000
NaN
"""
GIFTS = """\
시각              보낸 사람   받은 사람   적은 금액
11-07 12:31:08    haneul      bada        3000
11-08 13:02:55    yunseul     sebom       5,000
11-09 18:20:14    bada        haneul      10000
11-10 21:47:30    sebom       doyun       1,000
11-10 21:49:02    sebom       jiho        1,000
11-11 09:15:40    doyun       minjae      1,000
11-11 10:03:21    haneul      bada        2000
"""
BALANCES = """\
$ redis-cli --scan --pattern 'balance:*' | sort | while read k; do echo "$k $(redis-cli get $k)"; done
balance:bada 6200
balance:doyun NaN
balance:garam 12500
balance:haneul 8100
balance:jiho NaN
balance:minjae NaN
balance:sebom NaN
balance:yunseul NaN
"""
CLUES = [
    ("단서 1. 세 사람의 말", "첫 신고 글도 함께 있습니다.", TALK, ""),
    ("단서 2. 선물과 결제의 코드", "잔액은 Redis에 글자로 담아 둡니다.", CODE, "code_checker"),
    ("단서 3. 선물에 적힌 금액들", "한도는 5만 원입니다. 네 가지를 저마다 어떻게 읽는지 보세요.", VALUES, "number_tool"),
    ("단서 4. 선물 기록", "금액은 받은 글자를 그대로 적어 두었습니다.", GIFTS, ""),
    ("단서 5. 지금의 잔액", "11월 13일 오후에 꺼낸 것입니다.", BALANCES, ""),
]
QUESTIONS = [
    ("이 일을 처음 일으킨 선물에서, 금액 칸에 적힌 글자는 무엇인가요?", ["5,000", "5,000원"], "단서 4에서 다른 줄과 모양이 다른 금액을 찾으세요.", "`5,000`입니다. 자바스크립트의 `Number`는 쉼표가 든 글자를 읽지 못하고 `NaN`을 줍니다. 윤슬은 공격한 것이 아니라 평소처럼 적었을 뿐입니다."),
    ("그 선물이 거절되었어야 하는 곳은 단서 2의 몇 번째 줄인가요? 숫자만 적으세요.", ["5", "5번째", "5행"], "`NaN <= 0`, `NaN > 50000`, `NaN > mine`은 저마다 참일까요, 거짓일까요?", "5번째 줄입니다. 세 조건이 모두 거짓이라 거절하지 않았습니다. `NaN`은 무엇과 견주어도 거짓이어서, 거절할 것을 늘어놓는 조건은 언제나 지나갑니다."),
    ("잔액이 `NaN`인 사람이 커피를 살 때, 모자란지 보는 조건 `mine < price`는 참인가요, 거짓인가요?", ["거짓", "false", "아니오", "거짓이다"], "역시 `NaN`과 견주는 일입니다.", "거짓입니다. 그래서 402를 돌려주지 않고 결제가 됩니다. 뺀 뒤의 잔액도 `NaN`이라 몇 번을 사도 달라지지 않습니다."),
    ("`sebom`의 잔액이 `NaN`이 된 것은 며칠인가요? 예) 11-01", ["11-08", "11월 8일", "2028-11-08", "8일"], "선물을 보낸 사람만 잔액이 바뀌나요? 9번째 줄을 보세요.", "11월 8일입니다. 받은 사람의 잔액에도 `NaN`을 더합니다. `sebom`은 아무것도 하지 않았는데 돈이 줄지 않는 카드를 갖게 되었습니다."),
    ("잔액이 `NaN`인 `sebom`이 금액을 `1000`이라고 제대로 적어 보내면, 받는 사람의 잔액도 `NaN`이 되나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "9번째 줄은 받는 사람의 원래 잔액에 무엇을 더하나요?", "되지 않습니다. 더하는 것은 `sebom`의 잔액이 아니라 금액 1000입니다. 받는 사람은 없던 돈 1,000원을 얻습니다. 11월 10일과 11일의 선물 셋은 모두 `1,000`으로 적혔기 때문에 받은 카드까지 `NaN`이 되었습니다."),
    ("선물의 금액을 정수인지 확인하도록 고쳤습니다. 그것만으로 이미 `NaN`인 카드의 공짜 결제가 멈추나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "17번째 줄의 조건에 쓰는 값은 어디에서 왔나요?", "멈추지 않습니다. 저장된 잔액이 이미 `NaN`이라 `mine < price`는 계속 거짓입니다. 다섯 장의 잔액을 기록으로 다시 셈해 고쳐 넣고, 결제 쪽도 `if (!(mine >= price))`처럼 받을 때를 확인하는 조건으로 바꿔야 합니다."),
]
STORY = [("11월 8일", "윤슬이 `5,000`이라고 적어 선물하고, 보낸 카드와 받은 카드의 잔액이 모두 `NaN`이 됩니다. 바로 신고했지만 미뤄집니다."), ("11월 10일 ~ 11일", "돈이 줄지 않는다는 것을 안 두 사람이 친구 셋에게 `1,000`을 보내, 그 카드들도 `NaN`이 됩니다."), ("11월 13일", "카페의 정산이 맞지 않아 알게 됩니다. 잔액이 `NaN`인 카드는 다섯 장입니다.")]
TODO = ["잔액이 수가 아닌 카드 다섯 장의 결제를 멈추고, 충전과 결제 기록으로 잔액을 다시 셈합니다.", "금액은 정수인지 먼저 보고 1원부터 5만 원 사이일 때만 받습니다. 쉼표를 받아 주고 싶으면 화면에서 떼어 냅니다.", "결제는 잔액이 충분할 때만 되게 `if (!(mine >= price)) return res.sendStatus(402);`로 바꿉니다.",
        "잔액을 글자로 담지 말고, 정수만 들어가고 0보다 작아질 수 없는 칸에 담습니다. Redis라면 `DECRBY`처럼 정수만 받는 명령을 씁니다. 읽고 쓰는 사이에 다른 결제가 끼어드는 문제도 함께 사라집니다.", "윤슬은 처음부터 알려 준 사람입니다. 잘못이 없다고 전하고, 돈과 얽힌 신고는 미루지 않기로 정합니다.", "잔액이 수가 아니거나 0보다 작은 카드가 생기면 바로 알림이 오게 합니다."]
