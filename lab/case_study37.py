"""사고 조사 연습의 서른일곱 번째 사건: 별명에 넣어 둔 SQL이 가입할 때는 얌전하다가, 밤마다 도는 집계 프로그램에서 실행되었다."""

THIEF, WEB, BATCH = "203.0.113.38", "10.0.0.20", "10.0.0.31"
FIRST, SECOND = "별빛'", "별빛', (select string_agg(phone, ' ') from members)) -- "
OTHERS = [("하늘", 12), ("바다", 9), ("초록", 7)]


def _line(at, pid, who, ip, level, said):
    return f"{at}.031 KST [{pid}] {who}@shop {ip} {level}:  {said}"


def _database() -> str:
    rows = []
    for day, pid, bad in (("2027-10-29", 7101, None), ("2027-10-30", 7188, FIRST), ("2027-10-31", 7260, SECOND)):
        rows.append(_line(f"{day} 03:00:01", pid, "batch", BATCH, "LOG", "connection authorized: user=batch database=shop"))
        rows.append(_line(f"{day} 03:00:01", pid, "batch", BATCH, "LOG", "statement: select nickname, count(*) from reviews join members on members.id = member_id group by nickname limit 100"))
        for n, (name, score) in enumerate([*OTHERS, *([(bad, 1)] if bad else [])], 2):
            sql = f"insert into ranking (nickname, score) values ('{name}', {score})"
            rows.append(_line(f"{day} 03:00:{n:02d}", pid, "batch", BATCH, "LOG", "statement: " + sql))
            if name == FIRST:
                rows += [_line(f"{day} 03:00:{n:02d}", pid, "batch", BATCH, "ERROR", "unterminated quoted string at or near \"', 1)\" at character 55"), _line(f"{day} 03:00:{n:02d}", pid, "batch", BATCH, "STATEMENT", sql)]
    return "\n".join(rows) + "\n"


DATABASE = _database()
MEMBERS = f"""\
번호   별명                                                                 가입한 때               가입한 주소
811   하늘                                                                 2027-08-02 10:20:11   198.51.100.7
842   바다                                                                 2027-09-14 21:03:40   198.51.100.52
902   {FIRST:<66} 2027-10-29 14:11:26   {THIEF}
903   {SECOND:<66} 2027-10-30 09:42:05   {THIEF}
"""
CODE = '''\
import psycopg2


def sign_up(db, nickname, phone):
    with db.cursor() as cur:
        cur.execute("INSERT INTO members (nickname, phone) VALUES (%s, %s)", (nickname, phone))


def count_reviews(db):
    """밤 세 시에 돈다. 후기를 많이 쓴 별명을 첫 화면에 보여 준다."""
    with db.cursor() as cur:
        cur.execute("SELECT nickname, count(*) FROM reviews JOIN members ON members.id = member_id GROUP BY nickname LIMIT 100")
        for nickname, score in cur.fetchall():
            cur.execute(f"INSERT INTO ranking (nickname, score) VALUES ('{nickname}', {score})")
'''
WEBLOG = "".join(f'{ip} - - [{at} +0900] "{ask} HTTP/1.1" {code} {size} "-" "Mozilla/5.0"\n' for ip, at, ask, code, size in [
    ("198.51.100.7", "29/Oct/2027:09:12:44", "GET /ranking", 200, 1204), (THIEF, "29/Oct/2027:14:11:26", "POST /signup", 302, 0), (THIEF, "29/Oct/2027:14:13:02", "POST /items/3/reviews", 302, 0),
    (THIEF, "30/Oct/2027:08:55:10", "GET /ranking", 200, 0), (THIEF, "30/Oct/2027:09:42:05", "POST /signup", 302, 0), (THIEF, "30/Oct/2027:09:43:31", "POST /items/3/reviews", 302, 0),
    ("198.51.100.52", "30/Oct/2027:20:31:09", "GET /items/3", 200, 5120), (THIEF, "31/Oct/2027:03:04:18", "GET /ranking", 200, 48211), ("198.51.100.7", "31/Oct/2027:08:30:57", "GET /ranking", 200, 48211)])
CLUES = [
    ("단서 1. 데이터베이스의 기록", f"새벽 세 시마다 집계 서버(`{BATCH}`)가 `batch` 계정으로 붙습니다. 웹 서버(`{WEB}`)는 `shop` 계정을 쓰는데, 웹 서버의 문장에는 이상한 것이 없어 뺐습니다.", DATABASE, "db_log"),
    ("단서 2. 회원 목록의 일부", "관리자가 본 회원 표입니다. 별명은 글자 수만 확인하고 받습니다.", MEMBERS, ""),
    ("단서 3. 가입과 집계의 코드", "두 함수는 같은 파일에 있습니다.", CODE, "code_checker"),
    ("단서 4. 웹 접속 기록", "줄 끝에서 두 번째 숫자가 응답 코드이고, 그다음이 보낸 크기입니다. `/ranking`은 로그인하지 않아도 볼 수 있는 첫 화면의 순위입니다.", WEBLOG, ""),
]
QUESTIONS = [
    ("공격 문장을 실행한 데이터베이스 계정은?", ["batch"], "단서 1에서 다른 줄보다 긴 `insert`를 찾으세요.", "손님의 요청을 받는 웹 서버가 아니라, 밤에 혼자 도는 집계 프로그램입니다."),
    ("공격자가 그 문장을 넣은 회원 정보의 칸은? (한 단어)", ["별명", "nickname"], "단서 1의 문장과 단서 2의 표를 견주어 보세요.", "가입할 때 적은 값이 하루 가까이 데이터베이스에 얌전히 들어 있었습니다."),
    ("별명을 안전하게 저장한 함수의 이름은?", ["sign_up"], "단서 3에서 값을 따로 넘기는 쪽입니다.", "가입할 때는 `%s`로 넘겨서 아무 일도 없었습니다. 웹의 코드만 점검하면 문제가 없다고 나옵니다."),
    ("구멍이 있는 줄은 코드의 몇 번째 줄?", ["14", "14행", "14번째"], "단서 3을 도구로 살펴보세요.", "데이터베이스에서 꺼낸 값을 믿고 글자로 이어 붙였습니다. 우리 표에서 나왔어도 처음 적은 사람은 손님입니다."),
    ("첫 시도가 실패했다는 것을 알려 주는 오류의 첫 단어는? (영문)", ["unterminated"], "단서 1의 `ERROR`를 보세요.", "따옴표 하나만 넣어 본 것입니다. 이 오류를 이튿날 아침에 보았다면 막을 시간이 하루 있었습니다."),
    ("공격자가 읽어 간 회원 정보의 칸은?", ["phone", "전화번호"], "두 번째 별명에서 `string_agg` 안을 보세요.", "모든 회원의 전화번호를 하나로 이어 순위 표의 점수 칸에 넣게 했습니다."),
    ("공격자가 결과를 가져간 주소(경로)는?", ["/ranking", "ranking"], f"단서 4에서 `{THIEF}`가 마지막에 연 주소와 보낸 크기를 보세요.", "평소 1KB쯤이던 화면이 48KB가 되었습니다. 누구나 볼 수 있는 화면이라, 아침에 들어온 다른 손님에게도 보였습니다."),
]
STORY = [("10월 29일 14:11", "공격자가 별명 끝에 따옴표를 붙여 가입하고 후기를 하나 씁니다."), ("10월 30일 03:00", "집계 프로그램이 그 별명에서 오류를 내고 멈춥니다. 아무도 보지 않습니다."), ("08:55", "공격자가 텅 빈 순위 화면을 보고, 별명이 어딘가에서 문장이 된다는 것을 압니다."),
         ("09:42", "이번에는 전화번호를 모두 이어 붙이는 문장을 별명으로 적고 다시 가입합니다."), ("10월 31일 03:00", "집계 프로그램이 그 문장을 실행합니다."), ("03:04", "공격자가 순위 화면에서 전화번호를 가져갑니다."), ("11월 1일", "순위 화면이 이상하다는 손님의 전화를 받습니다.")]
TODO = ["순위 화면을 내리고 `ranking` 표에서 그 줄을 지웁니다. 화면을 저장해 둔 캐시도 함께 지웁니다.", "집계 코드의 `INSERT`도 `%s`로 값을 넘기게 고칩니다. 데이터베이스에서 꺼낸 값도 손님이 적은 값으로 다룹니다.", "같은 모양이 다른 밤 작업, 관리자 화면, 엑셀로 내보내는 기능에도 있는지 찾습니다.",
        "`batch` 계정이 `members`의 전화번호를 읽지 못하게 열마다 권한을 나눕니다.", "밤 작업이 실패하면 아침까지 기다리지 말고 담당자에게 알립니다. 데이터베이스의 문법 오류는 하나라도 알림을 보냅니다.", "31일 03시부터 화면을 내릴 때까지 `/ranking`을 연 주소를 모두 세고, 전화번호가 나간 회원들에게 알리고 신고합니다."]
