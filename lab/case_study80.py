"""사고 조사 연습의 여든 번째 사건: HSTS를 www에만 준 관리비 사이트. 가짜 와이파이가 첫 평문 요청을 가로채 계좌를 바꾼 화면을 보여 주었다."""

TALK = """\
2028-09-19 10:15  솔밭아파트 관리사무소

주민 호연
  "17일에 역 앞 카페에서 태블릿으로 관리비를 보냈는데 안 들어왔대요. 화면에 뜬 계좌로 보냈어요.
   주소도 맞았어요. solbat-apt.example. 늘 외워서 치는 주소예요."

주민 다온
  "저도 그날 그 카페에서 봤어요. 저는 앞에 www를 붙여 치는데, 계좌가 평소와 같았어요."

사이트를 맡은 시우
  "저희 사이트는 전부 HTTPS고 HSTS도 있어요. 점검 사이트에서 A를 받았고요.
   서버의 계좌 화면은 봄부터 한 번도 안 바뀌었어요."
"""
TRAFFIC = """\
$ curl -sIL http://solbat-apt.example
HTTP/1.1 301 Moved Permanently
Server: nginx
Location: https://www.solbat-apt.example/

HTTP/2 200
server: nginx
content-type: text/html; charset=utf-8
strict-transport-security: max-age=31536000
cache-control: no-cache

$ curl -sI https://solbat-apt.example
curl: (7) Failed to connect to solbat-apt.example port 443: Connection refused
"""
SEEN = """\
# 태블릿과 휴대전화의 방문 기록 (2028-09-17, 두 기기 모두 카페 와이파이)
호연의 태블릿  14:21:07  http://solbat-apt.example/          솔밭아파트 관리비
호연의 태블릿  14:21:40  http://solbat-apt.example/fee       이번 달 관리비 계좌
다온의 전화    14:33:12  https://www.solbat-apt.example/     솔밭아파트 관리비
다온의 전화    14:33:30  https://www.solbat-apt.example/fee  이번 달 관리비 계좌

# 두 사람이 전에 들른 때
호연  지난달 20일, 집에서    http://solbat-apt.example → https://www.solbat-apt.example
다온  지난달 21일, 집에서    http://www.solbat-apt.example → https://www.solbat-apt.example

# 호연의 태블릿은 'https를 먼저 시도' 설정이 없는 옛 브라우저를 씀
"""
SERVED = """\
# 사이트의 접속 기록 (2028-09-17 14:00~15:00, 카페의 공인 주소 203.0.113.90에서 온 것)
14:33:12  https  www.solbat-apt.example  GET /      200
14:33:30  https  www.solbat-apt.example  GET /fee   200

# 카페 주인에게 물은 것
"저희 와이파이 이름은 STATION_CAFE 하나예요. STATION_CAFE_FREE요? 저희 것이 아닌데요."

# 두 기기에 남은 와이파이 이름
호연  STATION_CAFE_FREE
다온  STATION_CAFE_FREE
"""
CLUES = [
    ("단서 1. 세 사람의 말", "주민 두 사람과 사이트를 맡은 사람에게 들은 것입니다.", TALK, ""),
    ("단서 2. 이동을 따라가 본 것", "19일 아침에 관리사무소의 컴퓨터에서 해 본 것입니다.", TRAFFIC, "https_tool"),
    ("단서 3. 두 기기의 방문 기록", "두 사람이 보여 준 것을 옮겼습니다.", SEEN, ""),
    ("단서 4. 접속 기록과 와이파이", "사이트에 남은 것과 카페에서 들은 것입니다.", SERVED, ""),
]
QUESTIONS = [
    ("호연 님이 14시 21분에 본 화면은 솔밭아파트의 서버가 준 것인가요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "단서 3의 시각을 단서 4의 접속 기록에서 찾아보세요.", "아닙니다. 그때 카페에서 온 요청이 서버에는 없습니다. 와이파이 `STATION_CAFE_FREE`를 켠 사람이 중간에서 대신 답했습니다. 서버를 아무리 살펴도 바뀐 곳이 없는 까닭입니다."),
    ("다온 님도 같은 가짜 와이파이에 있었습니다. 다온 님의 전화가 첫 요청부터 https로 간 것은 지난달에 받은 어느 응답 헤더 때문인가요? 이름만 적으세요.", ["Strict-Transport-Security", "strict-transport-security", "HSTS"], "다온 님은 `www`를 붙여 칩니다. 단서 2를 도구에 넣어 두 번째부터 어떻게 되는지 보세요.", "`Strict-Transport-Security`입니다. 지난달에 `www.solbat-apt.example`에서 받아 1년 동안 외웁니다. 평문 요청이 아예 나가지 않으니 중간에서 답할 틈이 없었습니다. https로 가면 가짜는 맞는 인증서를 내놓지 못합니다."),
    ("호연 님도 지난달에 같은 사이트를 들렀습니다. 그런데도 HSTS가 듣지 않은 이름은 무엇인가요?", ["solbat-apt.example", "http://solbat-apt.example"], "도구의 '두 번째부터는' 표에서 '또 평문'인 이름을 보세요.", "`solbat-apt.example`입니다. 이 이름은 평문으로 이동시키기만 하고 https로는 열리지도 않아 HSTS를 줄 기회가 없었습니다. 호연 님은 다섯 해 동안 올 때마다 평문으로 시작한 셈입니다."),
    ("시우 님이 `www`의 HSTS에 `includeSubDomains`를 붙이겠다고 합니다. 이것만으로 호연 님의 길이 막히나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "`includeSubDomains`는 어느 쪽으로 듣나요?", "아래로만 듣습니다. `a.www.solbat-apt.example`은 덮어도 위에 있는 `solbat-apt.example`은 덮지 못합니다. 거꾸로 위의 이름에서 주면 `www`까지 덮입니다."),
    ("위의 이름에서 https를 열고 HSTS를 주려고 합니다. 지금 80번이 하는 이동에 헤더만 더해 `http` 응답에 넣으면 되나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "브라우저는 평문으로 받은 HSTS를 어떻게 하나요?", "평문으로 받은 HSTS는 버립니다. 443번을 열고 `solbat-apt.example`이 든 인증서를 넣은 뒤, 80번은 같은 이름의 https로 보내고, https에서 HSTS를 주면서 `www`로 보내야 합니다."),
    ("모두 고쳤습니다. 이 사이트를 한 번도 연 적 없는 새 태블릿으로 가짜 와이파이에서 주소를 치면, HSTS만으로 막을 수 있나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "HSTS는 언제 외우나요?", "처음 한 번은 외운 것이 없습니다. 그래서 브라우저에 미리 넣어 두는 목록(preload)이 있고, https를 먼저 시도하는 요즘 브라우저의 설정도 이 틈을 메웁니다. 둘 다 없는 브라우저라면 첫 방문은 여전히 믿을 수 없습니다."),
]
STORY = [("몇 해 전", "시우 님이 `www`에 HTTPS와 HSTS를 넣습니다. 위의 이름은 80번에서 이동만 시킵니다."), ("지난달", "두 사람이 집에서 사이트를 엽니다. 다온 님의 전화만 자기가 치는 이름의 HSTS를 외웁니다."), ("9월 17일 낮", "누군가 카페 앞에서 `STATION_CAFE_FREE`라는 와이파이를 켭니다."), ("14:21:07", "호연 님의 첫 요청이 평문으로 나가고, 가짜가 이동 대신 화면을 줍니다."),
         ("14:21:40", "바뀐 계좌를 보고 관리비를 보냅니다."), ("14:33:12", "다온 님의 전화는 바로 https로 가서 진짜 화면을 봅니다."), ("9월 19일", "두 사람의 방문 기록에서 `http`와 `https`가 다른 것을 찾습니다.")]
TODO = ["호연 님은 돈을 보낸 은행에 바로 지급 정지를 부탁하고 경찰에 신고합니다. 계좌 화면을 찍은 것과 방문 기록을 지우지 않습니다.", "그 와이파이를 쓴 주민이 더 있는지 알리고, 두 기기에서 `STATION_CAFE_FREE`를 지웁니다. 진짜 카페에도 알립니다.",
        "`solbat-apt.example`의 인증서를 받아 443번을 열고, 80번은 같은 이름의 https로 보냅니다.", "위의 이름에서 `max-age`를 짧게 한 `includeSubDomains`로 시작해, 하위 이름이 모두 https로 열리는 것을 확인하며 1년까지 늘립니다. 그다음에 preload 목록에 신청할지 정합니다.",
        "안내문과 문자의 링크를 `https://www.solbat-apt.example`로 바꿉니다.", "점검 사이트의 등급은 넣은 이름 하나만 본 것입니다. 사람들이 실제로 치는 이름마다 `curl -sIL http://이름`으로 확인합니다."]
