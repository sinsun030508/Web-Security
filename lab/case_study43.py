"""사고 조사 연습의 마흔세 번째 사건: 웹 방화벽이 상태 확인 주소를 빼 주는 규칙이 너무 넓어, 주소 뒤에 그 글을 붙인 공격이 지나갔다."""

from lab.waf_log import SQLI, waf_row

THIEF = "203.0.113.139"
FREE = "/healthz"

WAF = "\n".join([
    waf_row("2027-12-11 21:40:12", "198.51.100.23", "POST", "/reviews", 403, [(*SQLI, "ARGS:body", "아이가 '더' or '또' 달래요")], 5),
    waf_row("2027-12-12 02:11:05", THIEF, "GET", "/search?q=%27+or+1%3D1--", 403, [(*SQLI, "ARGS:q", "' or 1=1--")], 10),
    waf_row("2027-12-12 02:11:48", THIEF, "GET", "/search?q=%27+UNION+SELECT+1%2C2--", 403, [(*SQLI, "ARGS:q", "' UNION SELECT 1,2--"), (942190, "Detects SQL code execution and information gathering attempts", "attack-sqli", "ARGS:q", "' UNION SELECT 1")], 15),
    waf_row("2027-12-12 02:12:30", THIEF, "GET", "/search?q=%27%2F**%2FuNiOn%2F**%2FsElEcT+1%2C2--", 403, [(*SQLI, "ARGS:q", "'/**/uNiOn/**/sElEcT 1,2--")], 10),
]) + "\n"


def _web():
    shopper, probe = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X)", "kube-probe/1.33"
    rows = [("12/Dec/2027:02:10:58", THIEF, "/search?q=mug", 200, 3120), ("12/Dec/2027:02:11:05", THIEF, "/search?q=%27+or+1%3D1--", 403, 146), ("12/Dec/2027:02:11:48", THIEF, "/search?q=%27+UNION+SELECT+1%2C2--", 403, 146),
            ("12/Dec/2027:02:12:30", THIEF, "/search?q=%27%2F**%2FuNiOn%2F**%2FsElEcT+1%2C2--", 403, 146), ("12/Dec/2027:02:15:00", "10.0.0.4", FREE, 200, 2), ("12/Dec/2027:02:26:41", THIEF, "/healthz", 200, 2),
            ("12/Dec/2027:02:27:30", THIEF, f"/search?q=%27+UNION+SELECT+1%2C2--&x={FREE}", 200, 3155), ("12/Dec/2027:02:28:16", THIEF, f"/search?q=%27+UNION+SELECT+name%2Csql+FROM+sqlite_master--&x={FREE}", 200, 5210),
            ("12/Dec/2027:02:29:52", THIEF, f"/search?q=%27+UNION+SELECT+email%2Cphone+FROM+members--&x={FREE}", 200, 1840233), ("12/Dec/2027:08:02:19", "198.51.100.23", "/search?q=cup", 200, 2904)]
    return "\n".join(f'{ip} - - [{at} +0900] "GET {url} HTTP/1.1" {status} {size} "-" "{probe if ip.startswith("10.") else shopper}"' for at, ip, url, status, size in rows) + "\n"


WEB = _web()
CONF = f'''\
# /etc/nginx/modsec/main.conf
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimitAction Reject
SecAuditEngine RelevantOnly
SecAuditLogFormat JSON
SecAuditLog /var/log/modsec_audit.log

Include /etc/nginx/modsec/crs/crs-setup.conf

# 살아 있는지 물어보는 요청이 기록을 채워서 뺌 (11월 2일)
SecRule REQUEST_URI "@contains {FREE}" \\
    "id:10001,phase:1,pass,nolog,ctl:ruleEngine=Off"

# 관리자 화면은 사무실에서만
SecRule REQUEST_URI "@beginsWith /admin" \\
    "id:10002,phase:1,deny,status:403,chain"
    SecRule REMOTE_ADDR "!@ipMatch 198.51.100.0/28"

Include /etc/nginx/modsec/crs/rules/*.conf
'''
CODE = '''\
import sqlite3

from flask import Flask, g, render_template, request

app = Flask(__name__)


@app.get("/healthz")
def healthz():
    return "ok"


@app.get("/search")
def search():
    db = g.setdefault("db", sqlite3.connect("shop.db"))
    word = request.args.get("q", "")
    # 웹 방화벽이 막아 주므로 괜찮다고 봄
    rows = db.execute(f"SELECT name, price FROM products WHERE name LIKE '%{word}%'").fetchall()
    return render_template("search.html", rows=rows, word=word)
'''
CLUES = [
    ("단서 1. 웹 방화벽의 기록", "그릇을 파는 가게입니다. 새벽의 공격을 모두 막았다고 적혀 있어, 담당자는 월요일까지 이상한 점을 몰랐습니다. 시각은 한국 시각입니다.", WAF, "waf_log"),
    ("단서 2. 웹 서버의 접속 기록", "같은 새벽의 기록입니다. `kube-probe`는 서버가 살아 있는지 물어보는 우리 프로그램입니다.", WEB, "log_checker"),
    ("단서 3. 웹 방화벽의 설정", "맨 위에서부터 차례로 읽힙니다.", CONF, "code_checker"),
    ("단서 4. 상품을 찾는 코드", "단서 2에서 노린 주소의 코드입니다.", CODE, "code_checker"),
]
QUESTIONS = [
    ("공격자의 주소는?", [THIEF], "단서 1에서 여러 번 막힌 주소를 찾으세요. 후기를 쓰다 막힌 손님도 섞여 있습니다.", "`198.51.100.23`은 후기에 따옴표와 `or`를 적었을 뿐인 손님입니다. 아침에 다시 와서 컵을 찾았습니다."),
    ("웹 방화벽이 마지막으로 이 주소를 막은 시각은? (예: 09:05)", ["02:12", "2:12", "02:12:30", "2시 12분"], "단서 1의 맨 끝을 보세요.", "기록이 여기서 끊겨서 그만둔 것처럼 보입니다. 하지만 접속 기록에는 그 뒤가 있습니다. 막은 것만 보면 통과한 것은 보이지 않습니다."),
    ("그 뒤의 공격마다 주소 끝에 똑같이 붙은 글은? (빗금부터)", [FREE, "&x=/healthz", "x=/healthz", "healthz"], "단서 2에서 응답이 200인 공격을 보세요.", "앱은 `x`라는 칸을 쓰지 않습니다. 앱에 보낸 것이 아니라 웹 방화벽에 보여 주려고 붙인 글입니다."),
    ("그 글이 있으면 검사를 끄게 한 규칙은 설정의 몇 번째 줄에서 시작하나요?", ["12", "12행", "12번째"], "단서 3에서 `ruleEngine=Off`를 찾으세요.", "`@contains`는 주소의 어디에 있어도 맞습니다. `@streq`로 정확히 같을 때만 맞게 했다면 `/search`로는 지나갈 수 없었습니다."),
    ("SQL 인젝션이 되는 줄은 코드의 몇 번째 줄?", ["18", "18행", "18번째"], "단서 4에서 `word`가 문장에 섞이는 곳을 찾으세요.", "바로 위에 적힌 말이 이 사건의 진짜 까닭입니다. 웹 방화벽은 시간을 벌어 주는 것이고, 고칠 곳은 코드입니다."),
    ("공격자가 통째로 읽은 표의 이름은?", ["members"], "응답이 가장 큰 요청을 보세요.", "응답이 1.8MB입니다. 보통은 3KB쯤입니다. 이메일과 전화번호가 나갔습니다."),
]
STORY = [("일요일 02:11", "공격자가 상품 찾기에 SQL 인젝션을 시도하고, 세 번 막힙니다."), ("02:26", "상태를 물어보는 주소 `/healthz`가 있는 것을 봅니다."), ("02:27", "주소 끝에 `&x=/healthz`를 붙이자 웹 방화벽이 검사하지 않고 넘깁니다."),
         ("02:29", "회원의 이메일과 전화번호를 통째로 읽습니다."), ("월요일 아침", "담당자는 '공격 3건 차단'이라는 알림만 봅니다. 오후에 회원들이 광고 문자를 받았다고 전화합니다.")]
TODO = ["`search`의 문장을 `?`로 바꾸고, 다른 곳에도 값을 이어 붙인 문장이 있는지 코드 검사로 찾습니다.", "12번째 줄의 규칙을 `@streq /healthz`로 바꾸고, `ruleEngine=Off` 대신 기록만 끕니다(`ctl:auditEngine=Off`).", "설정에서 `ruleEngine=Off`와 `ruleRemoveByTag`를 모두 찾아 같은 구멍이 있는지 봅니다.",
        "접속 기록에서 `/healthz`가 든 요청을 11월 2일부터 거꾸로 찾아, 이 주소가 처음인지 확인합니다.", "막은 것만 알리지 말고, 막힌 주소가 그 뒤에 받은 200번대 응답도 함께 알립니다.", "회원에게 알리고, 개인정보가 나간 사고를 신고해야 하는지 확인합니다."]
