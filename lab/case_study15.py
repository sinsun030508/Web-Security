"""사고 조사 연습의 열다섯 번째 사건: 프로필을 돌려주는 API가 비밀번호의 해시까지 함께 내보내, 직원의 비밀번호가 밖에서 풀렸다."""

import hashlib

THIEF, STAFF, STAFF_ID = "203.0.113.199", "192.0.2.40", 3

SPEC = """\
openapi: 3.1.0
info:
  title: 쇼핑몰 앱 API
  version: "1.8"
servers:
  - url: https://api.shop.example/v1
security:
  - bearerAuth: []
paths:
  /products/{id}/reviews:
    get:
      summary: 상품의 후기
      responses:
        "200":
          content:
            application/json:
              schema:
                type: array
                items: { $ref: "#/components/schemas/Review" }
  /profiles/{id}:
    get:
      summary: 후기를 쓴 사람의 프로필
      responses:
        "200":
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/Member"
  /me/password:
    put:
      summary: 내 비밀번호 바꾸기
      responses:
        "204": { description: 바꿈 }
components:
  securitySchemes:
    bearerAuth: { type: http, scheme: bearer }
  schemas:
    Review:
      type: object
      properties:
        body: { type: string }
        writer: { type: integer }
    Member:
      type: object
      properties:
        id: { type: integer }
        nickname: { type: string }
        photo: { type: string }
        role: { type: string }
        passwordHash:
          type: string
"""
HASH = hashlib.md5(b"shop1234").hexdigest()


def _log() -> str:
    app, thief = "ShopApp/1.8 (Android 16)", "Mozilla/5.0 (X11; Linux x86_64) Firefox/147.0"
    rows = [("20:11:08", "198.51.100.23", "GET /v1/products/31/reviews", 200, 2210, app), ("20:11:12", "198.51.100.23", "GET /v1/profiles/9", 200, 214, app), ("20:30:41", THIEF, "GET /openapi.yaml", 200, 1602, thief), ("20:33:02", THIEF, "GET /v1/products/31/reviews", 200, 2210, thief)]
    rows += [(f"20:34:{10 + n * 2}", THIEF, f"GET /v1/profiles/{n}", 404 if n in (4, 7, 11) else 200, 38 if n in (4, 7, 11) else 205 + n, thief) for n in range(1, 15)]
    rows += [("20:50:19", "192.0.2.200", "GET /.env", 404, 162, "Mozilla/5.0 zgrab/0.x"), ("21:26:47", THIEF, "POST /staff/login", 302, 0, thief), ("21:26:48", THIEF, "GET /staff", 200, 5120, thief), ("21:29:30", THIEF, "GET /staff/members/export", 200, 3914822, thief),
             ("21:41:05", "198.51.100.61", "GET /v1/products/12/reviews", 200, 1840, app), ("09:02:11", STAFF, "POST /staff/login", 302, 0, thief)]
    return "".join(f'{ip} - - [{17 if at < "10" else 16}/Feb/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


ACCESS = _log()
FIELD_LINE = SPEC[:SPEC.index("passwordHash:")].count("\n") + 1
CLUES = [
    ("단서 1. 앱이 쓰는 API의 설명서", "`/openapi.yaml`에 열려 있어 누구나 받아 볼 수 있습니다. 서버도 이 설명서대로 응답을 만듭니다.", SPEC, "code_checker"),
    ("단서 2. 접속 기록", f"2월 16일 밤의 기록입니다. 직원의 자리는 `{STAFF}`이고, 관리자 화면은 `/staff`입니다. 후기에는 판매를 맡은 직원이 단 답글도 있습니다.", ACCESS, "log_checker"),
    ("단서 3. 직원의 프로필에 들어 있던 값", f"`/v1/profiles/{STAFF_ID}`을 다시 불러 보니 응답에 `role`이 `staff`로, `passwordHash`가 이렇게 들어 있었습니다.", HASH, "password_tool"),
]
QUESTIONS = [
    ("비밀번호의 해시를 함께 내보낸 주소는? (설명서에 적힌 대로)", ["/profiles/{id}", "/v1/profiles/{id}", "/profiles", "/v1/profiles"], "단서 1에서 `Member`를 돌려주는 주소입니다.", "화면에는 별명과 사진만 나왔지만, 응답에는 회원 자료가 통째로 들어 있었습니다."),
    ("설명서에서 그 항목이 적힌 줄은 몇 번째인가요?", [str(FIELD_LINE), f"{FIELD_LINE}행", f"{FIELD_LINE}번째", f"{FIELD_LINE}줄"], "도구로 단서 1을 열면 줄 번호가 나옵니다.", "설명서만 읽어도 어디를 부르면 되는지 알 수 있었습니다. 설명서를 숨기는 것은 답이 아니고, 항목을 빼야 합니다."),
    ("범인이 실제로 받아 간 프로필은 몇 개인가요?", ["11", "11개", "열한 개"], "1번부터 14번까지 불렀습니다. 200이 나온 것만 세어 보세요.", "번호를 하나씩 올려 부르는 것만으로 모든 회원의 해시를 모을 수 있었습니다."),
    ("단서 3의 값은 어떤 해시인가요?", ["MD5"], "단서 3을 도구로 열어 보세요. 16진수 32글자입니다.", "소금도 없는 빠른 해시라, 흔한 비밀번호는 자기 컴퓨터에서 몇 초면 맞힙니다."),
    ("관리자 화면에 로그인한 시각은? (시:분:초)", ["21:26:47"], "단서 2에서 `/staff/login`을 찾아보세요. 직원의 자리가 아닌 곳입니다.", "프로필을 모은 뒤 50분 넘게 아무 요청도 없습니다. 그동안 밖에서 비밀번호를 맞혔습니다."),
    ("그 전에 로그인에 실패한 것은 몇 번인가요? (숫자)", ["0", "0번", "없음"], "범인의 IP가 보낸 `/staff/login`을 모두 세어 보세요.", "해시로 답을 알고 왔으므로 한 번에 맞혔습니다. 로그인 실패를 세는 잠금이나 알림으로는 잡을 수 없습니다."),
    ("회원 자료를 내려받은 시각은? (시:분:초)", ["21:29:30"], "응답의 크기가 혼자 큰 줄입니다.", "로그인하고 3분이 걸리지 않았습니다."),
]
STORY = [("20:30:41", "범인이 열려 있는 API 설명서를 받아 읽습니다."), ("20:34", "프로필 번호를 1번부터 차례로 불러 해시를 모읍니다. 그중 하나가 직원입니다."), ("20:34~21:26", "직원의 MD5 해시를 자기 컴퓨터에서 풉니다. 서버의 기록에는 아무것도 남지 않습니다."),
         ("21:26:47", "맞힌 비밀번호로 관리자 화면에 한 번에 로그인합니다."), ("21:29:30", "회원 자료를 통째로 내려받습니다.")]
TODO = ["응답용 모양을 따로 만들어 `id`, `nickname`, `photo`만 내보냅니다. 서버의 코드에서도 회원 자료를 통째로 돌려주지 않습니다.", "모든 회원의 해시가 새었다고 보고, 비밀번호를 다시 정하게 합니다. 직원의 계정을 먼저 바꿉니다.",
        "비밀번호는 Argon2id나 bcrypt로 저장합니다. 새더라도 맞히는 데 오래 걸립니다.", "관리자 화면에는 2단계 인증을 붙이고, 직원의 회원 계정과 비밀번호를 나눕니다.", "번호를 차례로 부르는 요청을 막고 알림을 보냅니다.",
        "응답에 `password`가 든 항목이 있으면 실패하는 시험을 만들어, 설명서와 서버를 함께 확인합니다.", "회원 자료가 나갔으니 기한 안에 신고하고 회원에게 알립니다."]
