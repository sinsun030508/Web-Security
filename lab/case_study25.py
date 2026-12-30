"""사고 조사 연습의 스물다섯 번째 사건: 직원 찾기 화면의 LDAP 검색식에 조건을 끼워 넣어, 있음과 없음만 보고 사번을 알아냈다."""

from urllib.parse import quote

THIEF, OFFICE, TARGET, NUMBER = "203.0.113.205", "192.0.2.40", "jiho", "40721"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/151.0"
CODE = """\
from flask import Flask, abort, request
from ldap3 import Connection, Server

app = Flask(__name__)
BASE = "ou=staff,dc=shop,dc=example"


@app.get("/staff")
def staff():
    name = request.args.get("id", "")
    with Connection(Server("ldap.internal.example"), auto_bind=True) as conn:
        conn.search(BASE, f"(&(objectClass=person)(uid={name}))", attributes=["cn", "ou"])
        if len(conn.entries) != 1:
            abort(404)
        return {"name": str(conn.entries[0].cn), "team": str(conn.entries[0].ou)}
"""


def _log() -> str:
    asked = [("20:58:10", OFFICE, "sora", True), ("20:58:44", OFFICE, "jihoo", False), ("21:03:02", THIEF, TARGET, True), ("21:03:40", THIEF, f"{TARGET})(cn=*", True), ("21:04:05", THIEF, f"{TARGET})(employeeNumber=*", True)]
    known, second = "", 0
    for digit in NUMBER:
        for guess in range(int(digit) + 1):
            minute, rest = divmod(second, 60)
            asked.append((f"21:{5 + minute:02}:{rest:02}", THIEF, f"{TARGET})(employeeNumber={known}{guess}*", guess == int(digit)))
            second += 4
        known += digit
    asked += [("21:07:30", THIEF, f"{TARGET})(employeeNumber={NUMBER}", True), ("21:20:15", OFFICE, "minji", True)]
    return "".join(f'{ip} - - [08/Jun/2027:{at} +0900] "GET /staff?id={quote(name, safe="*()=")} HTTP/1.1" {200 if there else 404} {61 if there else 207} "-" "{BROWSER if ip == OFFICE else "python-requests/2.34.0"}"\n'
                   for at, ip, name, there in asked)


LOG = _log()
LOGIN = f"""\
Jun  8 09:01:22 files sshd[3101]: Accepted password for {TARGET} from {OFFICE} port 50231 ssh2
Jun  8 21:11:48 files sshd[3420]: Accepted password for {TARGET} from {THIEF} port 40122 ssh2
Jun  8 21:14:03 files sudo[3466]:   {TARGET} : PWD=/home/{TARGET} ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
Jun  8 21:16:30 files sudo[3480]:   {TARGET} : PWD=/home/{TARGET} ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/contracts.tgz /srv/contracts
"""
CLUES = [
    ("단서 1. 직원 찾기 화면의 코드", "아이디를 넣으면 이름과 부서를 알려 주는 화면입니다. 거래처도 담당자를 찾을 수 있게 로그인 없이 열어 두었습니다. 사번은 화면에 보여 주지 않습니다.", CODE, "code_checker"),
    ("단서 2. 직원 찾기 화면의 접속 기록", "6월 8일 저녁의 기록입니다. 찾는 직원이 있으면 200, 없으면 404로 답합니다. 주소에 든 `%29`나 `%28`은 괄호입니다.", LOG, "log_checker"),
    ("단서 3. 파일 서버의 로그인 기록", f"같은 날의 기록입니다. 회사의 주소는 `{OFFICE}`입니다.", LOGIN, "login_log"),
    ("단서 4. 더 알아본 것", f"새 직원의 첫 비밀번호는 `Shop`에 사번 다섯 자리를 붙인 것이고, 처음 로그인하면 바꾸라고 안내합니다. {TARGET}는 바꾸지 않았다고 합니다. 이 규칙은 회사의 채용 안내 문서에 그대로 적혀 있었고, 그 문서는 검색으로도 나옵니다.", "", ""),
]
QUESTIONS = [
    ("코드에서 사용자가 보낸 값이 검색식에 그대로 들어가는 변수의 이름은?", ["name"], "단서 1에서 `uid=` 뒤의 중괄호 안을 보세요.", "값에 `)`를 넣으면 괄호가 닫혀, 그 뒤에 적은 것이 새 조건이 됩니다."),
    ("공격자가 알아내려고 한 항목의 이름은? (화면에는 나오지 않는 것)", ["employeeNumber"], "단서 2에서 되풀이되는 `=` 앞의 이름을 보세요.", "화면은 이름과 부서만 보여 주지만, 조건으로는 디렉터리에 든 어느 항목이나 물어볼 수 있습니다."),
    (f"알아낸 {TARGET}의 사번 다섯 자리는?", [NUMBER], "`*`는 '그 뒤는 아무것이나'라는 뜻입니다. 200으로 답한 줄만 차례로 읽으세요.", "한 자리마다 많아야 열 번이면 맞힐 수 있어, 십만 가지를 다 넣어 보지 않아도 됩니다. 있음과 없음만 알려 줘도 내용이 새어 나갑니다."),
    ("그 사번으로 짐작한 비밀번호는?", [f"Shop{NUMBER}"], "단서 4의 규칙에 사번을 넣어 보세요.", "사번처럼 다른 곳에서도 쓰는 값으로 만든 첫 비밀번호는 비밀번호라고 할 수 없습니다."),
    ("파일 서버에서 비밀번호를 틀린 횟수는?", ["0", "0번", "없음"], "단서 3에 `Failed`가 있는지 보세요.", "로그인을 여러 번 틀리면 잠그는 설정은 이번에 아무 도움이 되지 않았습니다. 맞히는 일은 다른 화면에서 끝났습니다."),
    ("공격자가 묶어 간 폴더는?", ["/srv/contracts", "contracts"], "`tar` 뒤에는 만들 파일과 묶을 폴더가 차례로 옵니다.", "거래처와 맺은 계약서입니다. 로그인한 뒤 5분 만에 가져갔습니다."),
    ("검색식에 넣기 전에 했어야 하는 처리는? (이스케이프 / 대문자로 바꾸기)", ["이스케이프", "escape", "escape_filter_chars"], "단서 1을 도구로 열어 고친 코드를 보세요.", "`escape_filter_chars`를 거치면 괄호와 별표가 뜻을 잃고 보통 글자가 됩니다."),
]
STORY = [("21:03", "직원 찾기 화면에 괄호를 넣어, 조건을 끼워 넣을 수 있는지 확인합니다."), ("21:05~21:07", "사번을 앞자리부터 하나씩 맞힙니다."), ("21:11", "첫 비밀번호의 규칙에 사번을 넣어 파일 서버에 한 번에 들어옵니다."), ("21:14", "모든 계정의 비밀번호 해시를 읽습니다."), ("21:16", "계약서 폴더를 묶습니다.")]
TODO = ["직원 찾기 화면을 닫고, 검색식에 넣는 값을 이스케이프하도록 고칩니다. 아이디에 쓰는 글자만 받게 하면 더 좋습니다.", f"{TARGET}의 비밀번호를 바꾸고 로그인을 모두 끊습니다. 첫 비밀번호를 그대로 쓰는 다른 직원도 찾아 바꿉니다.", "`/etc/shadow`를 읽어 갔으니 이 서버의 모든 비밀번호를 바꿉니다. 다른 서버에서 같은 비밀번호를 썼다면 그곳도 바꿉니다.",
        "첫 비밀번호는 사람마다 무작위로 만들고, 바꾸기 전에는 다른 일을 할 수 없게 합니다.", "화면이 쓰는 LDAP 계정은 이름과 부서만 읽을 수 있게 줄입니다. 이름 없이 접속하는 것도 막습니다.", "나간 계약서의 거래처에 알립니다."]
