"""사고 조사 연습의 서른한 번째 사건: 결제 화면에 넣은 남의 채팅 스크립트가 바뀌어 카드 번호를 가져갔다."""

DROP, WIDGET = "img-stat.example", "https://cdn.chat-widget.example/v2/widget.js"
OLD, NEW = "4b1f7c0e", "e2905ad3"
PAGE = f"""\
<!doctype html>
<html lang="ko">
<head>
  <title>결제하기 - shop.example</title>
  <script src="/static/shop.js"></script>
  <script src="{WIDGET}" async></script>
</head>
<body>
  <h1>결제하기</h1>
  <form action="/checkout" method="post">
    <input type="hidden" name="csrf_token" value="b3JkZXItNTEyMA">
    <label>카드 번호 <input name="card" autocomplete="cc-number"></label>
    <label>유효 기간 <input name="expires" autocomplete="cc-exp"></label>
    <label>뒷면 세 자리 <input name="cvc" autocomplete="cc-csc"></label>
    <button>결제</button>
  </form>
</body>
</html>
"""
NETWORK = f"""\
시험용 카드 번호를 넣고 '결제'를 누르기까지, 브라우저가 보낸 요청

순서  방법  주소                                        상태  보낸 크기  부른 곳
1     GET   https://shop.example/checkout               200   0          (주소 입력)
2     GET   https://shop.example/static/shop.js         200   0          checkout:5
3     GET   {WIDGET}  200   0          checkout:6
4     GET   https://cdn.chat-widget.example/v2/room     200   0          widget.js
5     POST  https://{DROP}/p.gif                204   164        widget.js
6     POST  https://shop.example/checkout               302   118        (단추)
"""
HASHES = f"""\
결제 화면이 부르는 스크립트를 날마다 받아 적어 둔 지문(sha256의 앞 8자리)

날짜        /static/shop.js   widget.js   widget.js의 크기
8월 19일    91c3aa07          {OLD}    48,102
8월 20일    91c3aa07          {OLD}    48,102
8월 21일    91c3aa07          {NEW}    48,977
8월 22일    91c3aa07          {NEW}    48,977
8월 23일    91c3aa07          {NEW}    48,977
"""
HEADERS = """\
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Strict-Transport-Security: max-age=31536000
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.chat-widget.example; connect-src *; img-src *; frame-ancestors 'none'; base-uri 'none'; object-src 'none'
"""
CLUES = [
    ("단서 1. 결제 화면의 소스", "브라우저에서 '페이지 소스 보기'로 연 것입니다. 우리가 만든 그대로이고, 서버의 파일도 바뀌지 않았습니다.", PAGE, "page_analyzer"),
    ("단서 2. 브라우저가 보낸 요청", "개발자 도구의 네트워크 탭을 옮겨 적은 것입니다. 단추를 한 번 눌렀을 뿐인데 `POST`가 두 번 나갔습니다.", NETWORK, ""),
    ("단서 3. 스크립트의 지문", "날마다 적어 두기만 하고 아무도 보지 않던 표입니다.", HASHES, ""),
    ("단서 4. 결제 화면의 응답 헤더", "CSP가 있어서 안심하고 있었습니다. 도구는 헤더마다 빈틈을 알려 줍니다.", HEADERS, "header_tool"),
]
QUESTIONS = [
    ("카드 정보를 받아 간 사이트의 이름은?", [DROP, f"https://{DROP}/p.gif", f"{DROP}/p.gif"], "단서 2에서 우리 사이트도 채팅 회사도 아닌 곳을 찾으세요.", "이름과 주소는 그림을 세는 통계처럼 꾸몄지만, 그림을 받아 오는 것이 아니라 164바이트를 보냈습니다."),
    ("그 요청을 보낸 스크립트의 파일 이름은?", ["widget.js", WIDGET], "단서 2의 맨 오른쪽 칸을 보세요.", "페이지에 넣은 스크립트는 누가 만들었든 화면의 모든 칸을 읽을 수 있습니다. 채팅 스크립트라고 채팅만 하는 것이 아닙니다."),
    ("그 파일이 바뀐 날짜는? (예: 8월 1일)", ["8월 21일", "8/21", "08-21", "2027-08-21"], "단서 3에서 지문이 처음 달라진 줄을 보세요.", "우리 서버에서는 아무것도 바뀌지 않았습니다. 채팅 회사가 뚫려, 그 회사가 나눠 주는 파일이 바뀐 것입니다."),
    ("우리 서버의 접속 기록을 뒤지면 카드 정보가 나간 흔적이 있을까요? (예 / 아니요)", ["아니요", "아니오", "아니"], "단서 2의 5번 요청이 어디에서 어디로 갔는지 보세요.", "방문자의 브라우저에서 공격자의 사이트로 바로 갔습니다. 우리 서버를 지나지 않아 기록도 없습니다. 그래서 카드 회사의 연락을 받고서야 알게 되는 일이 많습니다."),
    ("CSP가 5번 요청을 막지 못한 까닭이 된 항목은? (이름만)", ["connect-src", "connect-src *", "connect-src*"], "단서 4의 CSP에서 `*`이 붙은 것 가운데, 스크립트가 보내는 요청을 정하는 것입니다.", "`script-src`는 어떤 스크립트를 돌릴지만 정합니다. 믿기로 한 스크립트가 어디로 보낼지는 `connect-src`가 정하는데, 모두 허용했습니다. `img-src *`도 같은 틈이 됩니다."),
    ("스크립트 태그에 무엇을 적어 두었다면, 바뀐 파일이 아예 실행되지 않았을까요? (속성 이름)", ["integrity"], "단서 1을 도구로 열어 고치는 법을 보세요.", "`integrity`에 적은 지문과 다르면 브라우저가 실행하지 않습니다. 다만 회사가 파일을 고칠 때마다 채팅이 멈추므로, 결제 화면에는 처음부터 넣지 않는 편이 낫습니다."),
    ("피해를 입었을 수 있는 사람은 누구인가요? (결제를 마친 사람만 / 카드 번호를 넣은 사람 모두)", ["카드 번호를 넣은 사람 모두", "카드 번호를 넣은 사람", "모두"], "5번 요청과 6번 요청의 차례를 보세요.", "5번이 6번보다 먼저입니다. 결제가 실패했거나 우리 주문 목록에 없는 사람의 번호도 나갔습니다."),
]
STORY = [("8월 20일 밤", "공격자가 채팅 회사에 들어가 모든 고객에게 나눠 주는 `widget.js`를 바꿉니다."), ("8월 21일", "쇼핑몰의 결제 화면이 바뀐 파일을 그대로 받아 실행합니다."), ("8월 21~23일", "방문자가 카드 번호를 넣고 단추를 누를 때마다, 브라우저가 공격자의 사이트로 먼저 보냅니다. 결제는 멀쩡히 됩니다."), ("8월 23일", "카드 회사가 부정 사용된 카드들이 모두 이 쇼핑몰에서 쓰였다고 알려 옵니다.")]
TODO = ["결제 화면에서 채팅 스크립트를 곧바로 뺍니다. 화면을 저장해 둔 캐시도 비웁니다.", "바뀐 `widget.js`를 그대로 보관하고 채팅 회사에 알립니다. 같은 스크립트를 쓰는 다른 사이트도 피해를 입고 있을 수 있습니다.", "8월 21일부터 결제 화면을 연 회원에게 알리고, 카드 회사와 함께 카드를 다시 발급합니다. 개인정보 유출 신고의 기한도 확인합니다.",
        "결제 화면에는 결제에 필요한 스크립트만 둡니다. 카드 번호 칸은 결제 회사가 주는 별도의 틀(iframe)로 바꾸면 우리 화면의 스크립트가 읽지 못합니다.", "CSP의 `connect-src`, `img-src`, `form-action`에 필요한 곳만 적고, 어긴 요청을 보고받습니다.", "스크립트의 지문이 바뀌면 사람에게 알림이 가게 합니다. 적어 두기만 해서는 이틀 동안 아무도 몰랐습니다."]
