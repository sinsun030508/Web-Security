"""사고 조사 연습의 백다섯 번째 사건: 화면 설정을 합치는 코드로 모든 객체의 원형에 값이 적혀, 서버를 다시 켤 때까지 모든 회원이 직원 화면을 열 수 있었다."""

TALK = """\
2029-02-06 10:20  동네 책 바꿔 읽기 모임

운영자 다온
  "어제저녁에 회원들이 직원 화면에 들어갈 수 있었대요. 누가 무슨 책을 빌렸는지 다 보여요.
   회원 표를 열어 봤는데, 회원에게 직원 표시가 붙은 줄은 하나도 없었어요."

사이트를 만든 이든
  "밤 11시에 새 판을 올리면서 서버를 껐다 켰더니 말끔히 나았어요. 고친 것은 글꼴뿐인데요.
   이상한 건, 예전에 직원이었다가 그만둔 라온 님만 줄곧 못 들어갔다는 거예요."

회원 표에서 셋만 뽑음 (비어 있는 칸은 읽을 때 넣지 않음)
  번호  이름   staff
     3  다온   true
    12  라온   false
    47  하람   (비어 있음)
"""
CODE = """\
// settings.js  내 화면 설정을 저장하고 직원 화면을 여는 서버
import express from "express";
import { currentUser, saveSettings, allLoans } from "./store.js";

const app = express();
app.use(express.json({ limit: "20kb" }));

function merge(target, source) {
  for (const key in source) {
    if (source[key] !== null && typeof source[key] === "object") {
      target[key] = merge(target[key] ?? {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.post("/me/settings", async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.sendStatus(401);
  const settings = merge({ theme: "light", mail: { weekly: true } }, req.body);
  await saveSettings(user.id, settings);
  res.json({ saved: true });
});

app.get("/staff/loans", async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.sendStatus(401);
  if (!user.staff) return res.sendStatus(403);
  res.json(await allLoans());
});

app.listen(3000, "127.0.0.1");
"""
LOG = """\
# 앱이 남긴 줄 (2월 5일, 설정 저장은 보낸 내용도 적음)
19:58:40  GET  /staff/loans    회원 47  403
20:11:05  POST /me/settings    회원 47  200  {"theme":"dark"}
20:14:32  POST /me/settings    회원 47  200  {"theme":"dark","__proto__":{"staff":true}}
20:14:50  GET  /staff/loans    회원 47  200
20:31:17  GET  /staff/loans    회원 12  403
20:40:09  GET  /staff/loans    회원 63  200
21:22:44  GET  /staff/loans    회원 88  200
23:00:12  서버 다시 시작
23:04:36  GET  /staff/loans    회원 47  403
"""
CLUES = [
    ("단서 1. 두 사람의 말과 회원 표", "표에는 아무도 손대지 않았습니다.", TALK, ""),
    ("단서 2. 설정을 저장하는 서버", "직원 화면도 같은 프로그램이 엽니다.", CODE, "code_checker"),
    ("단서 3. 그날 저녁의 기록", "직원 화면과 설정 저장만 모았습니다.", LOG, ""),
]
QUESTIONS = [
    ("모두에게 직원 화면이 열리게 한 요청은 몇 시 몇 분 몇 초에 왔나요?", ["20:14:32", "20시 14분 32초"], "그 앞뒤로 회원 47번의 직원 화면이 어떻게 바뀌었는지 보세요.", "20:14:32입니다. 설정에 `__proto__`라는 이름을 넣었습니다. 단서 2의 11번째 줄에서 `target[\"__proto__\"]`를 읽는 순간, 새 객체가 아니라 모든 객체가 함께 쓰는 원형이 나옵니다."),
    ("그 안으로 들어가는, 단서 2에서 고쳐야 할 줄은 몇 번째 줄인가요? 숫자만 적으세요.", ["11", "11번째", "11행"], "도구에 넣으면 줄을 알려 줍니다.", "11번째 줄입니다. `target[key]`가 원형이고 `source[key]`가 `{staff: true}`라서, 다시 부른 `merge`가 원형에 `staff`를 적습니다."),
    ("라온 님(12번)만 못 들어간 까닭은 회원 표의 어떤 값 때문인가요? 적힌 그대로 쓰세요.", ["false", "staff false", "staff=false"], "객체에 직접 적힌 값과 원형의 값 가운데 어느 것을 먼저 읽을까요?", "`false`입니다. 자바스크립트는 객체에 그 이름이 있으면 그 값을 쓰고, 없을 때만 원형을 봅니다. 다른 회원은 칸이 비어 있어 원형의 `true`를 읽었습니다."),
    ("서버를 다시 켜자 나은 까닭은, 바뀐 값이 어디에만 있었기 때문인가요? (표 / 파일 / 메모리)", ["메모리", "memory", "램"], "회원 표에는 흔적이 없었습니다.", "메모리입니다. 원형은 돌고 있는 프로그램 안에만 있습니다. 구멍은 그대로이므로, 같은 요청이 다시 오면 또 열립니다."),
    ("그날 저녁 직원 화면을 연 회원은 47번을 빼고 몇 명인가요? 숫자만 적으세요.", ["2", "2명", "두 명"], "200으로 답한 줄을 세세요.", "2명입니다. 63번과 88번입니다. 이 두 사람은 아무 공격도 하지 않았고, 열려 있는 문으로 들어왔을 뿐입니다."),
]
STORY = [("2월 5일 19:58", "회원 47번이 직원 화면을 열어 보고 거절당합니다."), ("20:14:32", "설정에 `__proto__`를 넣어 보내, 모든 객체의 원형에 `staff: true`가 적힙니다."), ("20:14:50", "직원 화면이 열립니다. 그 뒤로 다른 회원에게도 열립니다."), ("23:00", "새 판을 올리며 서버를 다시 켜, 흔적과 함께 사라집니다.")]
TODO = ["설정은 `const { theme } = req.body`처럼 아는 이름만 골라 담습니다. 꼭 깊게 합쳐야 하면 `__proto__`, `constructor`, `prototype`을 건너뜁니다.", "권한은 `user.staff`만 보지 말고 `Object.hasOwn(user, \"staff\")`까지 보거나 표에서 읽을 때 언제나 참과 거짓을 채웁니다.",
        "Node를 `--disable-proto=delete`로 켜면 `__proto__`로 들어가는 길 하나가 막힙니다. `constructor.prototype`으로 가는 길은 남으므로 코드도 고쳐야 합니다.", "대출 기록을 본 세 회원의 요청을 모아 무엇이 나갔는지 확인하고, 해당 회원에게 알립니다.", "까닭을 모르는데 다시 켜서 나은 일은 끝난 일로 치지 않고, 그 전의 기록부터 남깁니다."]
