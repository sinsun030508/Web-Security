"""사고 조사 연습의 아흔두 번째 사건: 파이썬이 거짓으로 읽던 `no`를 자바스크립트가 글로 읽어서, 꺼 둔 손님 보기가 프로그램을 바꾼 날 켜졌다."""

TALK = """\
2028-12-11 13:20  달빛 마을도서관

사서 정아
  "독서 모임 회원 명단이 인터넷 검색에 나온다고 연락이 왔어요. 이름이랑 전화번호가
   다 보인대요. 명단은 로그인한 회원만 볼 수 있어야 해요."

사이트를 맡은 시우
  "12월 6일에 파이썬으로 만든 것을 노드로 다시 만들어 바꿨어요. 화면도 주소도
   똑같아요. 설정 파일은 한 글자도 안 바꿨고, 손님 보기는 처음부터 `no`예요.
   로그인해서 다 눌러 봤는데 잘 됐어요."

검색 회사의 답장
  "저희 로봇은 로그인하지 않고 열리는 페이지만 모읍니다. 해당 페이지는 12월 8일에
   모았고, 그 전에는 로그인 화면으로 넘어갔습니다."
"""
SETTINGS = """\
site:
  title: 달빛 마을도서관
  book_requests: yes
  guest_view: no
  mail_digest: on
  show_errors: off
  page_size: 20
"""
CODE = """\
import { readFileSync } from "node:fs";
import { load } from "js-yaml";
import express from "express";
import { currentMember } from "./session.js";
import { db } from "./db.js";

const settings = load(readFileSync("site.yml", "utf8"));
const app = express();

app.use(async (req, res, next) => {
  req.member = await currentMember(req);
  if (!req.member && !settings.site.guest_view) return res.redirect("/login");
  next();
});

app.get("/clubs/:id/members", async (req, res) => {
  const members = await db.members(Number(req.params.id));
  res.render("members", { members });
});

app.listen(3000, "127.0.0.1");
"""
OLD = """\
settings = yaml.safe_load(open("site.yml", encoding="utf-8"))["site"]

@app.before_request
def only_members():
    if current_member() is None and not settings["guest_view"] and request.endpoint != "login":
        return redirect(url_for("login"))
"""
LOG = """\
시각                 로그인  요청                     상태
2028-12-05 20:14:02  손님    GET /clubs/3/members     302
2028-12-06 09:41:37  손님    GET /clubs/3/members     302
2028-12-06 10:30:00  -       (새 프로그램으로 바꿈)   -
2028-12-06 10:33:15  회원    GET /clubs/3/members     200
2028-12-06 18:52:48  손님    GET /clubs/3/members     200
2028-12-08 03:11:20  손님    GET /clubs/1/members     200
2028-12-08 03:11:24  손님    GET /clubs/2/members     200
2028-12-08 03:11:29  손님    GET /clubs/3/members     200
2028-12-10 15:07:55  손님    GET /clubs/3/members     200
"""
CLUES = [
    ("단서 1. 세 사람의 말", "모두 본 것을 그대로 말했습니다. 하지만 한 사람은 시험할 때 빠뜨린 것이 있습니다.", TALK, ""),
    ("단서 2. 설정 파일 site.yml", "프로그램을 바꾼 앞뒤로 내용이 똑같습니다.", SETTINGS, "yaml_tool"),
    ("단서 3. 새 프로그램", "12월 6일부터 돌고 있는 노드 코드입니다. YAML은 js-yaml 4로 읽습니다.", CODE, "code_checker"),
    ("단서 4. 옛 프로그램", "12월 6일까지 돌던 파이썬 코드에서 로그인을 보는 곳만 떼었습니다. YAML은 PyYAML로 읽습니다.", OLD, ""),
    ("단서 5. 회원 명단을 연 기록", "로그인하지 않은 요청은 `손님`으로 적었습니다. 302는 로그인 화면으로 넘긴 것입니다.", LOG, ""),
]
QUESTIONS = [
    ("새 프로그램의 js-yaml은 `guest_view: no`를 어떤 종류의 값으로 읽나요?", ["글", "문자열", "string", "글자"], "단서 2를 도구에 넣고 js-yaml 칸을 보세요.", "글입니다. `\"no\"`라는 두 글자가 됩니다. 자바스크립트에서 비어 있지 않은 글은 참이라 `!settings.site.guest_view`는 거짓이 됩니다."),
    ("단서 3에서 그 값을 잘못 쓰는 줄은 몇 번째 줄인가요? 숫자만 적으세요.", ["12", "12번째", "12행"], "로그인하지 않은 사람을 돌려보내는 `if`를 찾으세요.", "12번째 줄입니다. 손님을 돌려보내려면 두 조건이 모두 참이어야 하는데 뒤의 것이 언제나 거짓입니다. `settings.site.guest_view !== true`로 적으면 정말 참일 때만 손님을 받습니다."),
    ("프로그램을 바꾼 뒤 손님이 명단을 연 것은 모두 몇 번인가요? 숫자만 적으세요.", ["5", "5번", "다섯 번"], "12월 6일 10:30 뒤에서 `손님`이면서 200인 줄을 세세요.", "5번입니다. 6일 저녁에 한 번, 8일 새벽에 세 번, 10일에 한 번입니다. 8일의 세 번은 검색 회사의 말과 때가 맞습니다."),
    ("시우의 시험이 이 틈을 찾지 못한 까닭은 무엇인가요? 어떤 상태로 시험하지 않았나요?", ["로그인하지 않은 상태", "로그아웃", "손님", "로그아웃한 상태", "로그인 안 한 상태", "비로그인", "로그인하지 않고"], "시우는 어떻게 하고 눌러 보았다고 했나요?", "로그인하지 않은 상태입니다. 되어야 할 일이 되는지만 보고, 막혀야 할 일이 막히는지는 보지 않았습니다. 권한을 시험할 때는 손님과 다른 회원으로도 눌러 봐야 합니다."),
    ("단서 2에서 js-yaml이 참으로 여기게 되는, 끄려고 적은 설정은 `guest_view` 말고 무엇인가요?", ["show_errors", "show_errors: off", "off"], "`no`와 비슷한 말로 꺼 둔 줄을 찾으세요.", "`show_errors`입니다. `off`도 글로 읽힙니다. 새 프로그램이 이 값을 `if (settings.site.show_errors)`로 쓰게 되면 오류의 속 내용이 손님에게 보입니다."),
    ("설정 파일의 `no`를 `false`로 바꾸면 두 프로그램이 모두 거짓으로 읽나요? (예/아니오)", ["예", "네", "응", "yes"], "`true`와 `false`를 다르게 읽는 라이브러리가 있나요?", "예입니다. `true`와 `false`는 일곱 라이브러리가 모두 똑같이 읽습니다. 그래도 코드의 12번째 줄도 함께 고쳐야, 다음에 누가 `no`라고 적어도 닫혀 있습니다."),
]
STORY = [("12월 6일 10:30", "파이썬 프로그램을 노드로 바꿉니다. 설정 파일은 그대로입니다."), ("18:52", "로그인하지 않은 사람에게 회원 명단이 처음 열립니다."), ("12월 8일 03:11", "검색 로봇이 명단 세 쪽을 모읍니다."), ("12월 11일", "검색에서 이름과 전화번호를 본 사람이 도서관에 알립니다.")]
TODO = ["12번째 줄을 `settings.site.guest_view !== true`로 바꾸고, 설정 파일의 `yes`, `no`, `on`, `off`를 모두 `true`와 `false`로 고칩니다.", "프로그램을 켤 때 설정의 종류를 확인해서, 참거짓 자리에 글이 있으면 시작하지 않게 합니다.", "검색 회사에 모아 둔 쪽과 미리 보기를 지워 달라고 요청합니다.",
        "손님으로 연 다섯 번의 기록을 남기고, 명단에 있던 회원에게 무엇이 언제부터 보였는지 알립니다. 개인정보가 새어 나간 일이므로 신고해야 하는지도 확인합니다.", "로그인하지 않은 채 막혀야 할 주소를 모두 열어 보는 시험을 만들어, 바꿀 때마다 돌립니다.", "명단처럼 개인정보가 있는 쪽은 설정과 상관없이 그 주소에서 한 번 더 로그인을 확인합니다."]
