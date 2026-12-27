"""사고 조사 연습의 백아홉 번째 사건: 화면은 그대로인데, 표에 칸 하나를 더한 날부터 판매자의 전화번호가 응답에 실려 나갔다."""

import json

TALK = """\
2029-02-19 19:30  동네 중고 장터

판매자 은우
  "모르는 번호로 자꾸 전화가 와요. 제가 올린 의자를 보고 걸었대요. 그런데 글에는 전화번호를 적은 적이 없어요.
   프로필에 번호를 넣기는 했는데, 거래가 정해진 사람에게만 보인다고 적혀 있었어요."

앱을 만든 솔비
  "목록 화면에는 물건 이름, 값, 판매자 별명만 나와요. 방금도 확인했어요. 화면 코드도 목록을 주는 서버 코드도 지난해 11월부터 손대지 않았어요."

바꾼 일의 기록에서
  2028-11-20  물건 목록 API를 만듦
  2029-01-15  members 표에 note 칸을 더함 (직원이 적는 메모)
  2029-02-12  members 표에 phone 칸을 더함 (거래가 정해지면 보여 줄 번호)
  2029-02-13  프로필에 번호를 넣는 칸을 엶
"""


def reply():
    """앱이 목록을 그릴 때 받는 응답. 모두 지어낸 값이다."""
    sellers = [("은우", "010-0000-3141", ""), ("바람", None, ""), ("새봄", "010-0000-2718", "거래 취소 3번, 지켜볼 것"), ("푸름", "010-0000-1618", ""), ("다올", None, ""), ("시내", "010-0000-1414", "")]
    goods = [("나무 의자", 15000), ("책꽂이", 9000), ("전기 주전자", 12000), ("화분 세 개", 5000), ("우산", 3000), ("겨울 외투", 20000)]
    return json.dumps([{"id": 9001 + i * 13, "title": t, "price": p, "seller": {"id": 300 + i * 7, "nickname": s, "note": note, "phone": phone}} for i, ((t, p), (s, phone, note)) in enumerate(zip(goods, sellers))], ensure_ascii=False, indent=1)


CODE = """\
// goods.js  물건 목록과 판매자의 소개
import express from "express";
import { db, currentUser } from "./app.js";

const router = express.Router();

router.get("/api/goods", async (req, res) => {
  const goods = await db.any("SELECT id, title, price, member_id FROM goods WHERE sold = false ORDER BY id LIMIT 50");
  const { rows } = await db.query("SELECT * FROM members WHERE id = ANY($1)", [goods.map((g) => g.member_id)]);
  const sellers = new Map(rows.map((row) => [row.id, row]));
  res.json(goods.map((g) => ({ id: g.id, title: g.title, price: g.price, seller: sellers.get(g.member_id) })));
});

router.get("/api/members/:id", async (req, res) => {
  if (!(await currentUser(req))) return res.sendStatus(401);
  const member = await db.oneOrNone("SELECT * FROM members WHERE id = $1", [Number(req.params.id)]);
  if (!member) return res.sendStatus(404);
  res.json(member);
});

export default router;
"""
CLUES = [
    ("단서 1. 두 사람의 말과 바꾼 일", "", TALK, ""),
    ("단서 2. 앱이 받은 응답", "목록 화면을 열고 개발자 도구에서 응답을 복사했습니다.", reply(), "reply_tool"),
    ("단서 3. 목록과 소개를 주는 서버 코드", "지난해 11월부터 그대로입니다.", CODE, "code_checker"),
]
QUESTIONS = [
    ("전화를 건 사람들은 응답의 어떤 칸을 보았나요? 칸의 이름을 적으세요.", ["phone", "seller.phone", "[].seller.phone"], "화면에는 없는데 응답에는 있는 칸을 찾으세요.", "`phone`입니다. 화면이 그리지 않을 뿐, 목록을 연 모든 사람에게 보냈습니다. 개발자 도구를 열면 바로 보입니다."),
    ("이 응답에서 번호가 드러난 판매자는 몇 명인가요? 숫자만 적으세요.", ["4", "4명", "네 명"], "값이 `null`인 사람은 번호를 넣지 않았습니다.", "4명입니다. 은우, 새봄, 푸름, 시내 님입니다. 은우 님만 알려 왔을 뿐입니다."),
    ("서버 코드는 그대로인데 이 칸이 응답에 끼어들 수 있게 된 날은 언제인가요?", ["2월 12일", "2029-02-12", "02-12", "12일"], "바꾼 일의 기록에서 표에 칸을 더한 날을 보세요.", "2월 12일입니다. 서버가 표의 줄을 통째로 읽어 담으므로, 표에 칸이 생기는 순간 응답에도 생깁니다. 다음 날부터 진짜 번호가 채워졌습니다."),
    ("목록을 주는 코드에서 판매자의 모든 칸을 읽어 오는 줄은 몇 번째 줄인가요? 숫자만 적으세요.", ["9", "9번째", "9행"], "`*`가 있는 줄이 둘입니다. 목록을 주는 쪽을 보세요. 도구는 같은 실수를 한 다른 주소를 짚어 줍니다.", "9번째 줄입니다. 도구가 짚은 18번째 줄은 판매자 소개로, 읽은 줄을 바로 돌려주어 눈에 잘 띕니다. 목록 쪽은 다른 객체에 담아 보내서 도구가 놓쳤습니다. 하나를 찾으면 같은 표를 읽는 곳을 모두 봐야 합니다."),
    ("전화번호보다 먼저 새고 있던 다른 칸은 무엇인가요? 칸의 이름을 적으세요.", ["note", "seller.note", "메모"], "1월에 더한 칸을 보세요.", "`note`입니다. 직원이 적은 메모가 1월 15일부터 나가고 있었습니다. 전화가 오지 않아 아무도 몰랐습니다."),
]
STORY = [("2028년 11월 20일", "표의 줄을 통째로 담는 목록 API가 만들어집니다. 그때는 별명과 번호(id)뿐이었습니다."), ("2029년 1월 15일", "직원의 메모 칸이 생기고, 그날부터 응답에도 실립니다."), ("2월 12일", "전화번호 칸이 생깁니다."), ("2월 13일 뒤", "판매자들이 번호를 넣자 목록을 연 모든 사람에게 나갑니다."), ("2월 19일", "은우 님이 모르는 전화를 받고 알립니다.")]
TODO = ["`SELECT id, nickname FROM members`처럼 쓸 칸의 이름을 적습니다. 응답을 만들 때도 칸을 하나씩 적습니다.", "같은 표를 `*`로 읽는 곳을 모두 찾아 고칩니다. 화면에서 감추는 것으로는 막지 못합니다.", "응답에 정해 둔 칸만 있는지 보는 시험을 더합니다. 표에 칸이 늘면 시험이 먼저 알려 줍니다.",
        "번호가 드러난 사람들에게 알리고, 원하면 번호를 지우게 합니다. 개인정보가 새어 나간 일이니 신고할 일인지도 확인합니다.", "캐시나 CDN에 남은 옛 응답을 지웁니다."]
