"""사고 조사 연습의 일흔다섯 번째 사건: 신고를 보고 정책을 저절로 고치던 프로그램이, 지어낸 신고를 믿고 공격자의 주소를 허락해 주었다."""

from lab.csp_log import row

SITE, BAD = "https://malssi.example", "https://static.malssi-cdn.test/player.js"
TALK = """\
2028-08-16 14:00  온라인 말하기 학원 '말씨'

학원장 나래
  "오늘 볼 승급 시험 문제가 어젯밤에 단체 대화방에 돌았어요. 문제는 강사 화면에서만 볼 수 있습니다.
   강사 다섯 분 모두 비밀번호를 알려 준 적이 없고, 두 번째 확인도 켜 두었어요."

개발을 맡은 시우
  "수강 후기에 태그를 넣을 수 있는 구멍이 있었다는 건 오늘 알았습니다.
   그래도 정책(CSP)이 있잖아요. 정해 둔 곳이 아닌 스크립트는 브라우저가 막습니다. 막으면 신고도 오고요.
   그런데 15일에는 그런 신고가 하나도 없었어요."

예전에 서버를 맡았던 로아
  "신고가 하루에 수백 개씩 와서, 자주 나오는 주소는 밤마다 저절로 정책에 더하게 해 두었어요. 화면이 깨졌다는 말이 싹 사라졌죠."
"""


def _reports() -> str:
    rows = [row(f"{SITE}/lectures/{n}", "img-src", f"https://img.malssi.example/{n}.webp", f"203.0.113.{n}", f"2028-08-12T{n % 12:02d}:{n % 60:02d}:10Z") for n in range(20, 46)]
    rows += [row(f"{SITE}/lectures/{n}", "script-src-elem", "chrome-extension", f"203.0.113.{n}", f"2028-08-12T0{n % 9}:31:44Z", source="chrome-extension") for n in range(30, 36)]
    rows += [row(f"{SITE}/lectures/{n}", "script-src-elem", BAD, "198.51.100.77", f"2028-08-12T13:0{n // 12}:{n * 5 % 60:02d}Z") for n in range(1, 25)]
    rows += [row(f"{SITE}/lectures/{n}", "font-src", "https://fonts.gstatic.com/s/a.woff2", f"203.0.113.{n}", f"2028-08-12T1{n % 5}:12:09Z") for n in range(50, 54)]
    return "\n".join(rows) + "\n"


REPORTS = _reports()
UPDATER = '''\
# 밤마다 02:00에 돈다. 신고가 잦은 주소를 정책에 더한다 (로아, 2027-11)
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

ENOUGH = 20

seen = Counter()
for line in Path("csp-reports.jsonl").read_text().splitlines():
    report = json.loads(line)["report"]["csp-report"]
    place = urlsplit(report["blocked-uri"])
    if place.scheme == "https":
        seen[report["effective-directive"].removesuffix("-elem"), place.netloc] += 1

policy = json.loads(Path("policy.json").read_text())
for (kind, host), times in seen.items():
    if times >= ENOUGH and f"https://{host}" not in policy[kind]:
        policy[kind].append(f"https://{host}")
        print("더함", kind, host, times)
Path("policy.json").write_text(json.dumps(policy, indent=2))
'''
AFTER = """\
# 정책을 고치는 프로그램이 남긴 것 (한국 시각)
2028-08-13 02:00:03  더함 img-src img.malssi.example 26
2028-08-13 02:00:03  더함 script-src static.malssi-cdn.test 24

# 도메인을 산 때 (whois)
malssi.example      2021-03-04
malssi-cdn.test     2028-08-11    우리가 산 것이 아님

# 2028-08-15 19:42에 올라온 수강 후기 (데이터베이스에서 그대로)
선생님 목소리가 또렷해서 좋아요!<script src="https://static.malssi-cdn.test/player.js"></script>

# 그 뒤에 후기 관리 화면을 연 사람
2028-08-15 20:11  강사 하람  /admin/reviews

# 시험 문제를 연 기록
2028-08-15 20:12  강사 하람  /admin/exams/12    같은 브라우저에서 보냄
"""
CLUES = [
    ("단서 1. 세 사람의 말", "학원장, 지금 개발자, 예전 담당자에게 들은 것입니다.", TALK, ""),
    ("단서 2. 8월 12일에 온 CSP 신고", "서버가 하루 동안 받은 것입니다. 시각은 UTC라서 한국 시각은 아홉 시간 뒤입니다. `ip`는 신고를 보낸 주소입니다.", REPORTS, "csp_log"),
    ("단서 3. 신고를 보고 정책을 고치는 프로그램", "예전 담당자가 만든 것입니다. 오류 없이 밤마다 돌고 있었습니다.", UPDATER, ""),
    ("단서 4. 그 뒤에 남은 것", "정책이 바뀐 기록, 도메인을 산 때, 문제의 후기입니다.", AFTER, ""),
]
QUESTIONS = [
    ("8월 13일 새벽에 정책에 더해진 주소 가운데 우리 것이 아닌 것은?", ["static.malssi-cdn.test", "https://static.malssi-cdn.test", "malssi-cdn.test"], "단서 4에서 더해진 두 주소를 도메인을 산 때와 견주세요.", "`malssi.example`의 하위 도메인인 `img.malssi.example`은 우리 것입니다. `malssi-cdn.test`는 이틀 전에 누군가 산 다른 도메인입니다. 이름에 우리 이름이 들어 있어도 우리 것이 아닙니다."),
    ("그 주소가 막혔다는 신고 24개는 몇 군데의 IP 주소에서 왔나요? 숫자만 적으세요.", ["1", "1곳", "1군데", "한 곳", "하나"], "단서 2의 `ip`를 보세요. 다른 신고와 견주면 차이가 보입니다.", "그림의 신고 26개는 26곳에서 왔는데, 이 24개는 한 곳에서 몇 분 사이에 몰아서 왔습니다. 그런 스크립트를 부르는 강의 페이지는 없었습니다. 브라우저가 보낸 것이 아니라 지어낸 신고로 보입니다."),
    ("신고는 로그인하지 않아도 보낼 수 있습니다. 공격자가 정책에 자기 주소를 넣으려면 신고를 적어도 몇 번 보내야 했나요? 숫자만 적으세요.", ["20", "20번"], "단서 3에서 세는 수와 견주는 값을 찾으세요.", "`ENOUGH = 20`입니다. 이 프로그램은 바깥에서 온 글을 그대로 보안 설정에 적었습니다. SQL이나 명령에 값을 이어 붙인 것은 아니지만, 믿을 수 없는 값이 중요한 곳에 닿은 것은 같습니다."),
    ("8월 15일에 진짜 공격이 있었는데 신고가 없었던 까닭은? (1) 강사의 브라우저가 신고를 보내지 못해서 (2) 이미 허락된 주소라 어긋난 것이 없어서 (3) 스크립트가 돌지 않아서. 번호로 적으세요.", ["2", "2번", "(2)"], "신고는 언제 만들어지나요? 13일 새벽에 무엇이 바뀌었나요?", "정책이 허락한 곳에서 온 스크립트는 막히지도, 신고되지도 않습니다. 신고가 없다는 것은 정책대로 되었다는 뜻일 뿐, 나쁜 일이 없었다는 뜻이 아닙니다."),
    ("강사의 브라우저에서 스크립트가 돌게 한, 태그가 그대로 저장된 곳은 어디인가요?", ["수강 후기", "후기", "리뷰", "reviews", "/admin/reviews"], "단서 4의 데이터베이스에 있는 글을 보세요.", "후기를 이스케이프하지 않고 보여 준 저장형 XSS입니다. 강사의 로그인된 브라우저에서 돌았으니 비밀번호도 두 번째 확인도 필요 없었습니다. CSP는 이 구멍을 가려 주던 두 번째 벽이었고, 그 벽에 문이 났습니다."),
    ("`ENOUGH`를 200으로 올리면 이 문제가 풀리나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "공격자가 신고를 200번 보내는 데 얼마나 걸릴까요?", "더 많이 보내면 그만입니다. 여러 주소에서 온 것만 세어도 주소를 바꿔 가며 보낼 수 있습니다. 신고는 사람이 살펴볼 실마리로만 쓰고, 정책은 저장소에서 사람이 고칩니다."),
]
STORY = [("2027년 11월", "신고가 잦은 주소를 밤마다 정책에 저절로 더하게 합니다."), ("8월 11일", "누군가 `malssi-cdn.test`를 삽니다. 신고가 정책을 바꾸는 것을 며칠 지켜보고 알아챘을 수 있습니다."), ("8월 12일 밤 10시쯤", "그 주소가 막혔다는 신고 24개를 지어내 보냅니다."), ("8월 13일 02:00", "프로그램이 그 주소를 `script-src`에 더합니다."),
         ("8월 15일 19:42", "수강 후기에 그 주소의 스크립트를 넣습니다."), ("20:11", "강사 하람 님이 후기 관리 화면을 열자 스크립트가 돌고, 1분 뒤 시험 문제를 읽어 갑니다."), ("8월 16일", "시험 문제가 돈 것을 알게 됩니다.")]
TODO = ["정책에서 `static.malssi-cdn.test`를 빼고, 정책을 저절로 고치는 프로그램을 멈춥니다. 2027년 11월부터 더해진 주소를 모두 다시 봅니다.", "그 후기를 증거로 남긴 뒤 내리고, 후기를 보여 주는 화면에서 이스케이프합니다. 다른 글에도 같은 주소가 있는지 찾습니다.", "강사의 로그인을 모두 끊습니다. 8월 15일 저녁부터 강사 화면에서 한 일을 모두 살피고, 새로 생긴 계정이 없는지 봅니다.",
        "오늘의 승급 시험은 다른 문제로 바꿉니다. 수강생의 정보도 읽었는지 확인합니다.", "`script-src`를 주소 목록 대신 `nonce`로 바꿉니다. 주소가 늘어날 일이 없어집니다.", "신고를 받을 때 페이지의 주소, 크기, 보낸 횟수를 보고 이상하면 버립니다. 신고의 추세는 사람이 봅니다.", "시험 문제처럼 중요한 화면은 두 번째 확인을 한 번 더 받습니다."]
