"""사고 조사 연습의 스물아홉 번째 사건: nginx에서만 막은 관리자 주소를 대문자 하나로 돌아서 들어왔다."""

THIEF, OFFICE, SHOPPER = "203.0.113.77", "192.0.2.15", "198.51.100.88"
NGINX = """\
server {
    listen 443 ssl;
    server_name shop.example;

    # 관리자 주소는 회사에서만
    location /admin {
        allow 192.0.2.0/24;
        deny all;
        proxy_pass http://127.0.0.1:3000;
    }

    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
"""
CODE = """\
import express from "express";
import { requireLogin } from "./auth.js";
import { allMembers, saveNotice, ordersOf } from "./store.js";

const app = express();
app.use(express.json());

app.get("/my/orders", requireLogin, (req, res) => {
  res.json(ordersOf(req.user.id));
});

// 회사 밖에서는 nginx가 막아 주므로 여기서는 확인하지 않음
app.get("/admin/export", (req, res) => {
  res.type("text/csv").send(allMembers());
});

app.post("/admin/notice", (req, res) => {
  saveNotice(req.body.text);
  res.sendStatus(204);
});

app.listen(3000, "127.0.0.1");
"""


def _log() -> str:
    office, thief, person = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/151.0.0.0 Safari/537.36", "Mozilla/5.0 (X11; Linux x86_64) Firefox/152.0", "Mozilla/5.0 (iPhone; CPU iPhone OS 19_5 like Mac OS X) Safari/605.1"
    rows = [("09:05:12", OFFICE, "GET /admin/export", 200, 84120, office), ("09:40:31", OFFICE, "POST /admin/notice", 204, 0, office), ("11:02:08", SHOPPER, "GET /my/orders", 200, 1830, person),
            ("23:14:02", THIEF, "GET /admin", 403, 153, thief), ("23:14:20", THIEF, "GET /admin/export", 403, 153, thief), ("23:15:41", THIEF, "GET //admin/export", 403, 153, thief),
            ("23:16:05", THIEF, "GET /Admin", 404, 142, thief), ("23:16:33", THIEF, "GET /Admin/export", 200, 84377, thief), ("23:21:10", THIEF, "POST /Admin/notice", 204, 0, thief), ("23:58:47", THIEF, "GET /Admin/export", 200, 84377, thief)]
    return "".join(f'{ip} - - [26/Jul/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


LOG = _log()
NOTICE = "공지 바뀐 기록\n\n09:40  무더위 배송 안내: 냉장 상품은 오전에만 보냅니다.\n23:21  결제 오류로 환불해 드립니다. https://shop-refund.example/ 에서 카드 번호를 다시 넣어 주세요.\n"
CLUES = [
    ("단서 1. nginx 설정", "바깥에서 온 요청이 가장 먼저 지나는 곳입니다. 서버는 리눅스입니다.", NGINX, ""),
    ("단서 2. 쇼핑몰의 코드", "nginx 뒤에서 도는 익스프레스 프로그램입니다. 도구는 주소마다 확인하는 곳이 보이는지 적습니다.", CODE, "code_routes"),
    ("단서 3. 접속 기록", f"7월 26일의 기록입니다. `{OFFICE}`는 회사의 주소입니다. 단서 2를 연 화면의 '접속 기록도 함께 넣어' 칸에 붙여 넣으면 견주어 볼 수 있습니다.", LOG, ""),
    ("단서 4. 공지", "첫 화면 맨 위에 보이는 글입니다. 회사에서는 하루에 한 번만 바꿨습니다.", NOTICE, ""),
]
QUESTIONS = [
    ("회원 목록을 통째로 내주는 주소는? (코드에 적힌 대로)", ["/admin/export", "GET /admin/export"], "단서 2에서 `allMembers()`를 부르는 곳을 보세요.", "회원 전체를 파일 하나로 주는 주소인데, 누가 불렀는지 코드에서는 보지 않습니다."),
    ("공격자가 막힘을 돌아 처음 성공한 주소는?", ["/Admin/export", "GET /Admin/export"], "단서 3에서 공격자가 처음 200을 받은 줄을 보세요. 글자를 그대로 적어야 합니다.", "같은 주소에 대문자 하나만 바꿨습니다."),
    ("`/Admin/export`는 nginx의 어느 `location`에 걸렸을까요?", ["/", "location /"], "nginx는 주소의 앞부분을 글자 그대로 견줍니다. 대문자와 소문자는 다른 글자입니다.", "리눅스의 nginx에서 `location /admin`은 `/Admin`과 맞지 않습니다. 그래서 `deny all`이 없는 `location /`로 갔습니다."),
    ("그런데 익스프레스는 왜 같은 주소로 알아들었을까요? (대문자와 소문자를 구별하지 않아서 / nginx가 주소를 고쳐 보내서)", ["대문자와 소문자를 구별하지 않아서", "구별하지 않아서", "대소문자를 구별하지 않아서"], "공격자가 `/Admin/export`로 받은 크기를 회사에서 받은 것과 견주어 보세요.", "익스프레스는 따로 설정하지 않으면 `/Admin`과 `/admin`을 같게 봅니다. 두 프로그램이 같은 글자를 다르게 읽는 틈으로 들어왔습니다."),
    ("`//admin/export`는 왜 403이었을까요? (nginx가 /를 하나로 합쳐서 / 익스프레스가 막아서)", ["nginx가 /를 하나로 합쳐서", "nginx", "합쳐서"], "nginx에는 `merge_slashes`라는 기본 설정이 있습니다.", "nginx는 견주기 전에 겹친 `/`를 하나로 합칩니다. 어떤 모양은 막히고 어떤 모양은 지나가므로, 하나를 시험해 보고 안심하면 안 됩니다."),
    ("공격자가 공지에 넣은 가짜 사이트의 주소는?", ["shop-refund.example", "https://shop-refund.example/", "https://shop-refund.example"], "단서 4의 23:21을 보세요.", "진짜 쇼핑몰의 공지에 적혔으므로 믿기 쉽습니다. 훔친 회원 목록보다 이쪽의 피해가 더 빨리 납니다."),
    ("가장 먼저 고칠 곳은 어디인가요? (nginx 설정 / 쇼핑몰의 코드)", ["쇼핑몰의 코드", "코드"], "nginx에 `/Admin`을 더 적으면 `/aDmin`은 어떻게 될까요?", "막을 모양을 하나씩 늘리는 것은 끝이 없습니다. 코드에서 관리자 주소 전체에 로그인과 권한을 확인하면 어떤 모양으로 들어와도 막힙니다. nginx는 그 앞의 한 겹으로 남겨 둡니다."),
]
STORY = [("23:14", "관리자 주소를 열어 보고 403으로 막히는 것을 봅니다."), ("23:15", "`/`를 겹쳐 적어 보지만 막힙니다."), ("23:16", "대문자로 바꾸자 403이 404로 바뀝니다. 막는 곳을 지나갔다는 뜻입니다. 곧바로 회원 목록을 받습니다."), ("23:21", "첫 화면의 공지를 가짜 환불 안내로 바꿉니다."), ("23:58", "회원 목록을 한 번 더 받습니다.")]
TODO = ["공지를 곧바로 내리고, 그 글을 보고 카드 번호를 넣었을 수 있는 회원에게 알립니다.", "`/admin` 아래 전체에 로그인과 관리자 확인을 겁니다: `app.use(\"/admin\", requireLogin, requireAdmin)`.", "그동안은 nginx에서 `location ~* ^/admin`으로 대문자와 소문자를 가리지 않고 막습니다. `location`은 정규식이 앞부분 견주기보다 먼저라는 것도 함께 확인합니다.",
        "접속 기록에서 `/admin`을 대문자로 섞어 적은 요청이 전에도 있었는지 찾습니다.", "회원 목록이 새어 나갔으므로 개인정보 유출 신고와 알림의 기한을 확인합니다.", "로그인하지 않은 채로 관리자 주소를 부르는 테스트를, nginx를 거치지 않고 프로그램에 바로 대고 돌립니다."]
