"""사고 조사 연습의 스무 번째 사건: 링크를 미리 보여 주는 기능에 숫자로 적은 내부 주소를 넣어, 서버의 클라우드 열쇠를 꺼내 갔다."""

import json
from urllib.parse import quote

THIEF, SERVER, ROLE, INNER, NUMBER = "203.0.113.58", "198.51.100.9", "shop-web", "169.254.169.254", "2852039166"
HERE = "/latest/meta-data/iam/security-credentials/"
ASKED = f"http://{NUMBER}{HERE}{ROLE}"

CODE = f"""\
from urllib.parse import urlsplit

BLOCKED = {{"localhost", "127.0.0.1", "0.0.0.0", "{INNER}"}}


@app.get("/api/preview")
def preview():
    url = request.args.get("url", "")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.hostname in BLOCKED:
        abort(400)
    page = requests.get(url, timeout=3)
    title = re.search(r"<title>([^<]{{1,200}})", page.text)
    return jsonify(title=title[1] if title else "", text=page.text[:3000])
"""


def _log() -> str:
    phone, thief = "Mozilla/5.0 (Linux; Android 16) Chrome/146.0", "curl/8.12.1"
    rows = [("13:20:44", "198.51.100.73", "https://news.example/spring", 200, 1410, phone)]
    rows += [(at, THIEF, url, status, size, thief) for at, url, status, size in [
        ("13:41:02", "https://example.org/", 200, 702), ("13:41:20", "http://127.0.0.1/", 400, 173), ("13:41:33", f"http://{INNER}/", 400, 173), ("13:42:15", f"http://{NUMBER}/", 200, 431),
        ("13:42:40", f"http://{NUMBER}{HERE}", 200, 52), ("13:42:58", ASKED, 200, 1467)]]
    rows += [("14:10:19", "198.51.100.73", "https://news.example/rain", 200, 1388, phone)]
    return "".join(f'{ip} - - [28/Mar/2027:{at} +0900] "GET /api/preview?url={quote(url, safe="")} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, url, status, size, agent in rows)


def _cloud() -> str:
    rows = []

    def add(at, ip, source, name, asked, error=""):
        rows.append({"eventTime": f"2027-03-28T{at}Z", "sourceIPAddress": ip, "awsRegion": "ap-northeast-2", "eventSource": f"{source}.amazonaws.com", "eventName": name, **({"errorCode": error} if error else {}),
                     "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::111122223333:assumed-role/{ROLE}/i-0a1b2c3d4e5f60718", "accessKeyId": "ASIAEXAMPLESHOPWEB00", "sessionContext": {"sessionIssuer": {"userName": ROLE}}},
                     "requestParameters": asked, "responseElements": None})

    for at in ("00:05:11", "01:05:12", "02:05:11", "03:05:13", "04:05:11"):
        add(at, SERVER, "secretsmanager", "GetSecretValue", {"secretId": "shop/mail"})
    add("04:46:30", THIEF, "sts", "GetCallerIdentity", None)
    add("04:47:02", THIEF, "iam", "ListUsers", None, "AccessDenied")
    add("04:47:41", THIEF, "s3", "ListBuckets", None)
    add("04:48:25", THIEF, "secretsmanager", "GetSecretValue", {"secretId": "shop/database"})
    add("05:05:12", SERVER, "secretsmanager", "GetSecretValue", {"secretId": "shop/mail"})
    return '{"Records": [\n' + ",\n".join(json.dumps(row) for row in rows) + "\n]}\n"


ACCESS, CLOUD = _log(), _cloud()
FETCH_LINE = CODE[:CODE.index("requests.get")].count("\n") + 1
CLUES = [
    ("단서 1. 링크를 미리 보여 주는 코드", "게시판에 주소를 적으면 서버가 그 페이지를 받아 와 제목과 앞부분을 보여 줍니다. 내부 주소는 막아 두었습니다. 서버는 AWS에서 돌고, 열쇠를 파일에 두지 않으려고 서버에 역할(`shop-web`)을 붙여 두었습니다.", CODE, "code_checker"),
    ("단서 2. 접속 기록", "3월 28일 낮의 기록입니다(한국 시각). `url`에 적힌 값을 풀어서 읽어 보세요.", ACCESS, "log_checker"),
    ("단서 3. 범인이 마지막으로 적은 주소", "단서 2의 마지막 요청에서 `url`만 풀어 놓은 것입니다.", ASKED, "url_tool"),
    ("단서 4. 클라우드의 활동 기록", f"CloudTrail의 기록입니다. 시각은 세계 표준시라 한국보다 9시간 늦습니다. 쇼핑몰 서버의 주소는 `{SERVER}`입니다.", CLOUD, "cloud_log"),
]
QUESTIONS = [
    ("범인이 처음으로 내부 주소를 넣어 본 시각은? (시:분:초)", ["13:41:20"], f"단서 2에서 `{THIEF}`가 400을 받은 첫 줄입니다.", "`127.0.0.1`은 막는 목록에 있어 거절됐습니다."),
    (f"`{NUMBER}`은 실제로 어떤 IP 주소인가요?", [INNER], "단서 3을 도구로 열어 보세요.", "IP 주소는 원래 숫자 하나입니다. 점으로 나눠 적든 한 덩어리로 적든 같은 곳으로 갑니다."),
    ("막는 목록이 있는데도 통한 까닭은, 코드가 무엇을 비교했기 때문인가요? (글자 / 실제로 접속할 IP)", ["글자"], "단서 1의 `parts.hostname in BLOCKED`를 보세요.", f"글자 `{NUMBER}`은 목록에 없습니다. 이름을 풀어 나온 IP가 공개된 주소인지 확인해야 합니다. 리다이렉트로 옮겨 간 곳도 마찬가지입니다."),
    ("그 주소로 서버가 접속하게 한 코드는 몇 번째 줄?", [str(FETCH_LINE), f"{FETCH_LINE}행", f"{FETCH_LINE}번째", f"{FETCH_LINE}줄"], "도구로 단서 1을 열어 보세요.", "이 기능은 받아 온 내용의 앞부분까지 돌려주므로, 열쇠가 그대로 보였습니다."),
    ("새어 나간 열쇠는 어떤 역할의 것인가요?", [ROLE], "마지막 주소의 맨 끝을 보세요.", "서버에 붙인 역할의 열쇠는 이 내부 주소에서 나옵니다. 몇 시간이면 바뀌지만, 그동안은 어디서든 쓸 수 있습니다."),
    ("열쇠를 받고 몇 초 뒤에 처음 썼나요?", ["212", "212초"], "단서 2의 마지막 시각과, 단서 4에서 범인의 첫 기록을 견주어 보세요. 04:46:30은 한국의 13:46:30입니다.", "처음 한 일은 `GetCallerIdentity`, 곧 '나는 누구인가'입니다. 훔친 열쇠를 처음 쓸 때 흔히 부릅니다."),
    ("범인이 읽어 간 비밀 값의 이름은?", ["shop/database"], f"단서 4에서 `{THIEF}`의 `GetSecretValue`입니다.", "서버는 메일의 비밀 값만 쓰는데, 역할에는 모든 비밀 값을 읽을 권한이 있었습니다."),
]
STORY = [("13:41:20", "범인이 링크 미리 보기에 내부 주소를 넣어 봅니다. 막힙니다."), ("13:42:15", f"같은 주소를 숫자 하나(`{NUMBER}`)로 적자 통합니다."), ("13:42:58", "서버에 붙은 역할의 임시 열쇠를 받아 냅니다."),
         ("13:46:30", "자기 컴퓨터에서 그 열쇠를 씁니다."), ("13:48:25", "데이터베이스의 비밀번호를 읽습니다.")]
TODO = ["서버가 접속하기 전에 이름을 IP로 풀어, 공개된 주소일 때만 그 IP로 접속합니다. 리다이렉트는 따라가지 않거나 옮길 때마다 다시 확인합니다.", "내부 정보 주소는 IMDSv2만 받게 합니다(`HttpTokens: required`). 먼저 `PUT`으로 토큰을 받아야 하므로 이런 기능으로는 읽기 어렵습니다.", "링크를 받아 오는 일은 권한이 없는 서버에서 따로 합니다.",
        "역할의 권한을 `shop/mail` 하나로 줄입니다.", "역할의 지금 세션을 모두 끊습니다. 임시 열쇠는 지울 수 없어서, 정해진 시각 전에 받은 것을 거절하는 정책을 붙입니다.", "데이터베이스의 비밀번호를 바꾸고, 그날 낮부터의 접속을 살펴봅니다."]
