"""사고 조사 연습의 마흔두 번째 사건: 거래처가 올리는 XML 주문서에 외부 개체를 적어 서버의 비밀번호 파일을 읽고, 바깥에 열린 데이터베이스로 들어왔다."""

THIEF, PARTNER = "203.0.113.184", "198.51.100.61"
SECRET = "/run/secrets/db_password"


def _row(at, pid, said):
    """공식 postgres 이미지가 적는 모양"""
    return f"{at}.120 UTC [{pid}] LOG:  {said}"


def _logs():
    agent, script = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "python-requests/2.32.3"
    web = [f'{ip} - - [{at} +0000] "{what} HTTP/1.1" {status} {size} "-" "{who}"' for at, ip, what, status, size, who in [
        ("04/Dec/2027:01:20:11", PARTNER, "POST /login", 302, 0, agent), ("04/Dec/2027:01:24:40", PARTNER, "POST /orders/import", 201, 58, agent), ("04/Dec/2027:01:24:41", PARTNER, "GET /orders/8829", 200, 2210, agent),
        ("04/Dec/2027:13:02:05", THIEF, "GET /login", 200, 1880, script), ("04/Dec/2027:13:02:06", THIEF, "POST /login", 302, 0, script), ("04/Dec/2027:13:14:20", THIEF, "POST /orders/import", 201, 58, script), ("04/Dec/2027:13:14:21", THIEF, "GET /orders/8830", 200, 2195, script),
        ("04/Dec/2027:13:21:37", THIEF, "POST /orders/import", 201, 58, script), ("04/Dec/2027:13:21:38", THIEF, "GET /orders/8831", 200, 2207, script)]]
    db = [_row("2027-12-04 01:24:40", 71, "connection received: host=172.20.0.3 port=41822"), _row("2027-12-04 01:24:40", 71, "connection authorized: user=parts database=parts"),
          _row("2027-12-04 01:24:40", 71, "statement: INSERT INTO orders (partner, memo) VALUES ('hanbit', '오전 배송 부탁드립니다')"),
          _row("2027-12-04 13:21:37", 71, "statement: INSERT INTO orders (partner, memo) VALUES ('demo', '(기록에서 지움)')"),
          _row("2027-12-04 13:34:52", 93, f"connection received: host={THIEF} port=52210"), _row("2027-12-04 13:34:52", 93, "connection authorized: user=parts database=parts"),
          _row("2027-12-04 13:35:20", 93, "statement: SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"), _row("2027-12-04 13:36:44", 93, "statement: COPY partner_contacts TO STDOUT")]
    return "\n".join([*(f"db-1   | {row}" for row in db), *(f"web-1  | {row}" for row in web)]) + "\n"


LOGS = _logs()
ORDER = f'''\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE order [
  <!ENTITY note SYSTEM "file://{SECRET}">
]>
<order>
  <item code="R-1002" count="1"/>
  <memo>&note;</memo>
</order>
'''
CODE = '''\
from flask import Flask, abort, jsonify, request, session
from lxml import etree

from store import orders

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200_000


@app.post("/orders/import")
def import_order():
    if "partner" not in session:
        abort(401)
    parser = etree.XMLParser(resolve_entities=True, no_network=True)
    root = etree.fromstring(request.files["order"].read(), parser)
    items = [(row.get("code"), int(row.get("count"))) for row in root.findall("item")]
    if not 1 <= len(items) <= 200:
        abort(400)
    number = orders.add(session["partner"], items, root.findtext("memo", "")[:500])
    return jsonify(id=number), 201


@app.get("/orders/<int:number>")
def show_order(number):
    order = orders.find(number, session.get("partner"))
    return jsonify(order) if order else abort(404)
'''
COMPOSE = f"""\
services:
  web:
    image: parts-web:3.2
    ports:
      - "443:8443"
    secrets: [db_password]
    environment:
      DB_HOST: db
      DB_PASSWORD_FILE: {SECRET}
  db:
    image: postgres:16
    ports:
      - "5432:5432"
    secrets: [db_password]
    environment:
      POSTGRES_USER: parts
      POSTGRES_PASSWORD_FILE: {SECRET}
secrets:
  db_password:
    file: ./db_password.txt
"""
CLUES = [
    ("단서 1. 컨테이너의 기록", "부품을 파는 회사의 서버에서 `docker compose logs`로 받은 것입니다. 웹(`web-1`)과 데이터베이스(`db-1`)의 기록이 섞여 있습니다. 시각은 UTC입니다. 도구는 저마다 읽을 수 있는 컨테이너의 줄만 골라 읽습니다. 파일로 저장해 `여러 기록 함께`에 넣으면 컨테이너마다 나누어 한 시간표에 놓습니다.", LOGS, "db_log"),
    ("단서 2. 8831번 주문서", "거래처는 주문서를 XML로 올립니다. 서버에 남아 있던 원본입니다.", ORDER, "file_tool"),
    ("단서 3. 주문서를 받는 코드", "주문을 넣으면 `memo`는 주문 화면에 그대로 보입니다.", CODE, "code_checker"),
    ("단서 4. compose.yaml", "데이터베이스의 비밀번호는 환경 변수에 적지 않고 파일로 넘기고 있었습니다.", COMPOSE, "code_checker"),
]
QUESTIONS = [
    ("데이터베이스에 바깥에서 들어온 주소는?", [THIEF], "단서 1의 `db-1` 줄에서 `host=`를 보세요. `172.20.0.3`은 옆에 있는 `web` 컨테이너입니다.", "한 번도 틀리지 않고 들어왔습니다. 비밀번호를 맞힌 것이 아니라 이미 알고 있었습니다."),
    ("8831번 주문서가 읽게 한 서버의 파일은?", [SECRET, "file://" + SECRET, "db_password"], "단서 2의 `ENTITY`가 있는 줄을 보세요.", "`&note;`가 있던 자리에 파일의 내용이 들어갑니다. 이런 것을 외부 개체라고 합니다."),
    ("외부 개체를 읽게 만든 줄은 코드의 몇 번째 줄?", ["14", "14행", "14번째"], "단서 3에서 XML을 읽는 방법을 정하는 줄을 찾으세요.", "`resolve_entities=True`입니다. `no_network=True`는 다른 서버로 나가는 것만 막고, `file://`은 막지 못합니다."),
    ("공격자가 읽은 값을 본 주소(경로)는?", ["/orders/8831", "GET /orders/8831", "8831"], "주문서를 올리고 1초 뒤의 요청을 보세요.", "읽은 값이 화면에 돌아오는 곳이 있어야 바로 볼 수 있습니다. 여기서는 `memo`가 그 자리였습니다. 화면에 보이지 않아도 다른 서버로 보내게 해서 빼내는 방법이 있으니, 숨기는 것으로는 막지 못합니다."),
    ("훔친 비밀번호를 바깥에서 쓸 수 있게 한 줄은 compose.yaml의 몇 번째 줄?", ["13", "13행", "13번째"], "단서 4에서 `db`의 포트를 보세요.", "`web`은 같은 네트워크에 있어 `db:5432`로 바로 닿으므로 이 줄은 없어도 됩니다. 이 줄이 없었다면 비밀번호를 알아도 들어올 수 없었습니다."),
    ("데이터베이스에 들어온 시각은 한국 시각으로 몇 시 몇 분? (예: 09:05)", ["22:34", "22시 34분", "22시34분"], "기록은 UTC이니 아홉 시간을 더하세요.", "주문서로 비밀번호를 읽은 지 13분 만입니다."),
    ("통째로 내려받은 표의 이름은?", ["partner_contacts"], "맨 끝의 문장을 보세요.", "거래처 담당자의 연락처입니다. 알려야 할 사람들이 정해졌습니다."),
]
STORY = [("토요일 22:02", "공격자가 시험용으로 만들어 둔 `demo` 거래처 계정으로 로그인합니다."), ("22:14", "외부 개체를 넣은 주문서를 처음 올려, 읽히는지 떠봅니다."), ("22:21", f"`{SECRET}`를 읽게 한 주문서를 올리고, 주문 화면에서 비밀번호를 봅니다."),
         ("22:34", "바깥에 열린 5432번 포트로 데이터베이스에 바로 들어갑니다."), ("22:36", "거래처 연락처를 통째로 내려받습니다."), ("월요일", "거래처 여러 곳에서 입금 계좌가 바뀌었다는 가짜 메일을 받았다고 알려 옵니다.")]
TODO = ["`compose.yaml`에서 `db`의 `ports`를 지우고 다시 올립니다.", "데이터베이스의 비밀번호와, 같은 자리에 있던 다른 비밀을 모두 새로 만듭니다.", "`etree.XMLParser(resolve_entities=False)`로 바꾸고, `<!DOCTYPE`이 든 주문서는 받지 않습니다.", "남아 있는 주문서에서 `<!ENTITY`를 찾아, 무엇을 더 읽었는지 확인합니다.",
        "시험용 `demo` 계정을 없앱니다.", "거래처에 연락처가 나갔다는 사실과, 계좌가 바뀌었다는 메일은 전화로 확인하라는 말을 전합니다."]
