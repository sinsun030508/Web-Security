"""사고 대응 순서: 무슨 일이 있었는지 고르면 지금, 오늘, 이번 주에 할 일을 차례로 보여 준다.

고른 일과 표시한 항목은 주소에만 담고 저장하지 않는다. 법과 신고처는 CHECKED에 적은 날에 확인한 내용이다.
"""

from dataclasses import dataclass

from flask import render_template, request

from lab.any_tool import TOOLS

CHECKED = "2026년 12월 26일"
NOW, TODAY, WEEK = "지금 바로", "오늘 안에", "이번 주에"


@dataclass(frozen=True)
class Step:
    key: str  # 주소에 적히므로 바꾸지 않는다. 다른 사고의 같은 일에는 같은 키를 쓴다
    when: str
    what: str
    how: str
    tool: str = ""


@dataclass(frozen=True)
class Place:
    name: str
    call: str
    what: str
    link: str
    source: str


CUT = Step("cut", NOW, "그 기기의 인터넷을 끊습니다.", "와이파이를 끄거나 랜선을 뽑습니다. 전원은 끄지 않습니다. 메모리에 남은 흔적이 사라집니다.")
OTHER = Step("other", NOW, "깨끗한 다른 기기에서 비밀번호를 바꿉니다.", "이메일부터 바꿉니다. 이메일을 빼앗기면 다른 비밀번호를 모두 다시 정할 수 있기 때문입니다. 은행, 자주 쓰는 사이트가 그다음입니다.", "password_tool")
SIGNOUT = Step("signout", NOW, "'모든 기기에서 로그아웃'을 누릅니다.", "로그인 쿠키를 훔쳤으면 비밀번호를 바꿔도 계속 들어와 있을 수 있습니다. 계정 설정의 '로그인한 기기'에서 모르는 기기도 지웁니다.")
MFA = Step("mfa", TODAY, "2단계 인증을 켭니다.", "문자보다 인증 앱이나 패스키가 낫습니다. 이미 켰다면 등록된 기기와 복구 이메일이 내 것인지 확인합니다.")
BANK = Step("bank", NOW, "돈이 나갔거나 카드 번호를 넣었다면 바로 은행이나 카드사에 전화합니다.", "지급 정지는 빠를수록 돌려받을 가능성이 큽니다. 전화번호는 받은 문자가 아니라 카드 뒷면이나 공식 앱에서 찾습니다.")
KEEP = Step("keep", NOW, "지우기 전에 증거를 남깁니다.", "화면을 찍고, 받은 메일과 문자, 주소, 시각을 적어 둡니다. 나중에 신고할 때도 필요합니다.")
SNAPSHOT = Step("snapshot", NOW, "서버를 떼어 놓고 디스크의 사본을 남깁니다.", "클라우드라면 스냅샷을 뜨고 방화벽에서 내 주소만 남깁니다. 바로 다시 설치하면 어떻게 들어왔는지 영영 알 수 없습니다.")
ROTATE = Step("rotate", TODAY, "서버에 있던 비밀 값을 모두 새로 발급받습니다.", "데이터베이스 비밀번호, API 키, 로그인 토큰의 서명 키, SSH 열쇠를 모두 바꿉니다. 하나라도 남기면 그것으로 다시 들어옵니다.")
LEAKED = Step("leaked", TODAY, "개인정보가 새어 나갔는지 확인합니다.", "공격자가 닿을 수 있던 표와 파일을 적고, 접속 기록에서 큰 응답을 찾습니다. 새어 나갔거나 그럴 가능성이 크면 알리고 신고할 기한이 72시간입니다. 아래의 신고처를 보세요.", "log_checker")
REBUILD = Step("rebuild", WEEK, "깨끗한 운영체제로 서버를 새로 만듭니다.", "관리자 권한까지 넘어갔다면 뒷문을 하나씩 지우는 것으로는 끝났는지 알 수 없습니다. 코드는 저장소에서, 자료는 사고 전의 백업에서 가져옵니다.")
BASELINE = Step("baseline", WEEK, "멀쩡할 때의 목록을 뽑아 다른 곳에 둡니다.", "포트, 자동 실행, 계정, 파일 지문입니다. 다음에는 비교 한 번으로 달라진 것을 찾습니다.", "changes_tool")
TELL = Step("tell", TODAY, "회사 기기나 계정이라면 보안 담당자에게 알립니다.", "혼자 고치려다 늦어지는 것이 가장 나쁩니다. 같은 메일을 받은 다른 사람도 막을 수 있습니다.")

CASES = [
    ("phish", "가짜 화면에 비밀번호를 넣었어요", [
        Step("samepw", NOW, "그 비밀번호를 바꿉니다. 같은 것을 쓴 다른 곳도 모두 바꿉니다.", "링크를 누르지 말고 주소를 직접 치거나 공식 앱에서 바꿉니다. 새어 나간 비밀번호는 다른 사이트에도 차례로 넣어 봅니다.", "password_tool"),
        SIGNOUT, BANK, KEEP, MFA,
        Step("forward", TODAY, "메일의 자동 전달과 연결된 앱을 확인합니다.", "메일 설정에서 모르는 전달 주소, 필터, 앱 비밀번호를 지웁니다. 비밀번호를 바꿔도 남는 뒷문입니다."),
        Step("newadmin", TODAY, "회사 계정이라면 새로 생긴 관리자와 꺼진 2단계 인증을 찾습니다.", "들어온 사람은 계정을 하나 더 만들어 둡니다. 관리자 화면에서 받은 계정 목록을 넣습니다.", "account_tool"),
        Step("look", TODAY, "받은 메일과 주소를 살펴봅니다.", "무엇을 흉내 냈는지 알면 같은 속임수를 또 알아볼 수 있습니다. 링크를 다시 열지는 마세요.", "mail_check"), TELL]),
    ("command", "시키는 대로 명령을 붙여 넣었어요", [
        CUT, OTHER, SIGNOUT, BANK, KEEP,
        Step("read", TODAY, "무엇을 하는 명령이었는지 봅니다.", "붙여 넣은 명령을 살펴보기에 넣습니다. 다시 실행하지는 마세요.", "command_tool"),
        Step("startup", TODAY, "저절로 실행되게 심은 것이 있는지 봅니다.", "자동 실행과 예약 작업의 목록을 뽑아 낯선 것을 찾습니다.", "startup_tool"),
        Step("scan", TODAY, "백신의 오프라인 검사를 돌립니다.", "윈도우는 'Windows 보안'의 검사 옵션에 있습니다. 켜지기 전에 검사해서 숨은 것도 찾습니다."), TELL,
        Step("reinstall", WEEK, "운영체제를 새로 설치합니다.", "관리자 권한으로 실행했거나 검사에서 무언가 나왔다면 새로 까는 것이 확실합니다. 문서만 옮기고 프로그램은 다시 받습니다.")]),
    ("file", "수상한 첨부 파일이나 앱을 열었어요", [
        CUT, KEEP,
        Step("whatfile", TODAY, "어떤 파일이었는지 봅니다.", "다시 열지 말고 살펴보기에 넣습니다. 이름과 진짜 종류가 다른지, 스크립트가 숨었는지 보여 줍니다.", "file_tool"),
        OTHER, SIGNOUT, BANK,
        Step("phone", NOW, "휴대전화에 앱을 깔았다면 비행기 모드로 바꿉니다.", "악성 앱은 은행에 거는 전화를 가로채기도 합니다. 신고 전화는 다른 전화기로 겁니다."),
        Step("scan", TODAY, "백신의 오프라인 검사를 돌립니다.", "윈도우는 'Windows 보안'의 검사 옵션에 있습니다. 켜지기 전에 검사해서 숨은 것도 찾습니다."),
        Step("startup", TODAY, "저절로 실행되게 심은 것이 있는지 봅니다.", "자동 실행과 예약 작업의 목록을 뽑아 낯선 것을 찾습니다.", "startup_tool"), TELL]),
    ("ransom", "파일이 잠기고 돈을 달라고 해요", [
        CUT, KEEP,
        Step("spread", NOW, "백업 장치와 공유 폴더를 떼어 놓습니다.", "연결된 외장 디스크와 네트워크 드라이브도 함께 잠급니다. 아직 멀쩡한 것부터 지킵니다."),
        Step("nopay", TODAY, "돈을 보내지 말고 먼저 신고합니다.", "보내도 풀어 준다는 보장이 없습니다. 무료로 풀 수 있는 종류인지 '노 모어 랜섬'에서 확인합니다."),
        Step("restore", WEEK, "깨끗하게 다시 설치한 뒤 백업으로 되살립니다.", "들어온 길을 막기 전에 백업을 연결하면 백업까지 잠깁니다."), TELL, LEAKED]),
    ("site", "내 사이트가 뚫렸어요", [
        SNAPSHOT,
        Step("sitelog", NOW, "접속 기록을 다른 곳에 복사합니다.", "기록은 며칠이 지나면 저절로 지워지고, 공격자가 지우기도 합니다."),
        Step("how", TODAY, "어떻게 들어왔는지 찾습니다.", "접속 기록, 로그인 기록을 합쳐 같은 주소가 한 일을 봅니다. 구멍을 막지 않고 되살리면 같은 날 다시 뚫립니다.", "together"),
        Step("webshell", TODAY, "바뀌거나 새로 생긴 파일을 찾습니다.", "저장소의 원본과 서버의 파일 지문을 비교합니다. 올린 파일 폴더에 실행되는 파일이 있는지도 봅니다.", "changes_tool"),
        ROTATE, LEAKED,
        Step("logoutall", TODAY, "모든 회원의 로그인을 끊습니다.", "세션 저장소를 비우거나 토큰의 서명 키를 바꿉니다. 비밀번호 해시가 새어 나갔다면 비밀번호도 다시 정하게 합니다."),
        Step("shares", WEEK, "공유 폴더를 누구에게 열어 두었는지 봅니다.", "비밀번호 없이 열리는 공유는 들어온 사람이 옆으로 옮겨 가는 길이 됩니다.", "share_tool"),
        Step("sudo", WEEK, "sudo로 허용한 명령을 다시 봅니다.", "명령 하나만 허용했어도 그 안에서 셸을 켤 수 있으면 관리자와 같습니다. 각 계정으로 `sudo -l`을 해 봅니다.", "sudo_tool"),
        Step("cage", WEEK, "다음에 뚫려도 덜 잃게 서비스의 권한을 줄입니다.", "전용 계정으로 실행하고 시스템 폴더와 홈 폴더를 막습니다. 구멍을 고치는 일을 대신하지는 않습니다.", "unit_tool"),
        Step("fix", WEEK, "들어온 구멍을 코드에서 고칩니다.", "고친 뒤 같은 방법으로 다시 들어가 지지 않는지 시험 서버에서 확인합니다.", "code_checker"), REBUILD, BASELINE]),
    ("server", "서버에 모르는 계정이나 프로그램이 있어요", [
        SNAPSHOT,
        Step("sshlog", NOW, "로그인 기록을 다른 곳에 복사합니다.", "`/var/log/auth.log`나 윈도우의 보안 이벤트입니다. 지워지기 전에 옮깁니다.", "login_log"),
        Step("doors", TODAY, "남겨 둔 뒷문을 모두 찾습니다.", "눈에 띄는 계정 하나만 지우면 다시 들어옵니다. 계정, SUID 파일, SSH 열쇠, sudo 규칙을 봅니다.", "perm_tool"),
        Step("startup", TODAY, "저절로 실행되게 심은 것이 있는지 봅니다.", "자동 실행과 예약 작업의 목록을 뽑아 낯선 것을 찾습니다.", "startup_tool"),
        Step("runlog", TODAY, "실행한 프로그램의 기록에서 웹 서버가 띄운 셸을 찾습니다.", "auditd나 윈도우의 4688 이벤트를 켜 두었을 때만 남습니다. 없으면 그 사실도 적고, 이번 일이 끝난 뒤에 켭니다.", "run_log"),
        Step("sshkeys", TODAY, "모든 계정에 등록된 SSH 열쇠를 확인합니다.", "비밀번호를 바꿔도 등록된 열쇠는 그대로 통합니다. 로그인 기록과 함께 넣으면 언제 어디서 쓴 열쇠인지 이어 줍니다.", "ssh_tool"),
        Step("vpnpeers", TODAY, "VPN에 모르는 사용자가 있는지 봅니다.", "`wg show`와 설정 파일을 견줍니다. 바로 넣은 사용자는 파일에 남지 않습니다.", "vpn_tool"),
        Step("webroot", TODAY, "웹 폴더의 파일 목록에서 남은 뒷문을 찾습니다.", "하나를 찾았어도 더 있다고 봅니다. 고친 때는 꾸밀 수 있으니 손댄 때와 주인까지 보고, 저장소의 파일 목록과 견줍니다.", "webroot_tool"),
        Step("typed", TODAY, "모든 계정의 명령 기록을 봅니다.", "`.bash_history`와 PowerShell의 기록입니다. 들어온 사람이 고칠 수 있는 파일이라, 비어 있다고 아무 일도 없었던 것은 아닙니다. 적혀 있던 비밀번호는 모두 새어 나갔다고 봅니다.", "history_log"),
        Step("open", TODAY, "바깥에 열린 포트를 확인합니다.", "모르는 프로그램이 듣고 있거나, 데이터베이스가 열려 있지 않은지 봅니다.", "port_tool"),
        Step("walls", TODAY, "방화벽 규칙이 바뀌지 않았는지 봅니다.", "공격자는 다시 들어올 문을 열어 두기도 합니다. 규칙을 뽑아 인터넷에서 닿는 포트를 보고, 예전 것이 있으면 견줍니다.", "firewall_tool"),
        Step("weblog", TODAY, "프록시가 있으면 바깥으로 나간 웹 요청을 봅니다.", "일정하게 되풀이된 접속과 큰 업로드를 찾습니다. 프록시의 시각은 대개 UTC이니 다른 기록과 견주기 전에 맞춥니다.", "proxy_log"),
        Step("walllog", TODAY, "방화벽 기록에서 안에서 나간 접속을 찾습니다.", "기록이 지워지기 전에 옮긴 다음, 막히다가 통과한 접속과 모르는 곳으로 나간 자료가 있는지 봅니다.", "fire_log"),
        Step("dblog", TODAY, "데이터베이스 기록에서 정말로 실행된 문장을 찾습니다.", "웹 기록의 공격이 실제로 통했는지, 어느 표를 읽었는지는 여기에 남습니다. 오류만 적는 설정이면 그 사실도 적어 둡니다.", "db_log"), ROTATE, LEAKED, REBUILD, BASELINE]),
    ("key", "비밀번호나 키를 공개 저장소에 올렸어요", [
        Step("revoke", NOW, "그 키를 발급한 곳에서 못 쓰게 만들고 새로 발급받습니다.", "저장소에서 지우는 것보다 먼저입니다. 공개 저장소를 훑어 키만 모으는 프로그램이 있어, 올린 지 몇 분 만에 쓰이기도 합니다."),
        Step("usage", TODAY, "그 키가 쓰인 기록을 봅니다.", "클라우드라면 모르는 지역의 서버와 요금을 확인합니다. 코인을 캐는 서버가 켜져 있는 일이 많습니다. 모르는 일이 보이면 위의 '클라우드 열쇠가 샜거나 모르는 서버가 켜졌어요'로 이어서 합니다.", "cloud_log"),
        Step("orglog", TODAY, "GitHub 조직의 감사 기록을 내려받습니다.", "샌 것이 GitHub의 토큰이면 새 배포 키, 공개로 바뀐 저장소, 꺼진 보호 규칙이 있는지 봅니다. 코드를 내려받은 기록은 7일이면 사라지니 오늘 받아 둡니다.", "audit_log"),
        Step("history", TODAY, "저장소의 기록까지 확인합니다.", "새 커밋에서 지워도 옛 커밋에 남아 있습니다. 키를 못 쓰게 했다면 기록까지 고쳐 쓸 필요는 대개 없습니다. 개인정보처럼 바꿀 수 없는 값만 기록에서 지우고, 다른 사람의 복사본에는 남는다는 점을 기억하세요.", "code_checker"),
        Step("envfile", WEEK, "비밀 값을 코드 밖으로 옮깁니다.", "환경 변수나 비밀 저장소에 두고 `.env`를 `.gitignore`에 넣습니다. 저장소의 비밀 값 검사도 켭니다.")]),
    ("cloud", "클라우드 열쇠가 샜거나 모르는 서버가 켜졌어요", [
        Step("keyoff", NOW, "샌 열쇠를 지우지 말고 끕니다.", "끄면 바로 못 쓰게 되고, 멈추면 안 되는 프로그램이 있을 때 되돌릴 수도 있습니다. 클라우드 회사가 먼저 알아채고 일부 권한을 막아 두기도 하지만, 열쇠는 살아 있으니 직접 꺼야 합니다."),
        Step("session", NOW, "그 열쇠로 받아 둔 임시 권한도 끊습니다.", "열쇠를 꺼도 이미 받은 임시 열쇠는 기간이 끝날 때까지 쓸 수 있습니다. 그 계정에 모든 것을 막는 정책을 붙입니다. 역할을 맡았다면 역할의 '활성 세션 취소'도 누릅니다."),
        Step("cloudpw", NOW, "루트와 관리자의 비밀번호를 바꾸고 2단계 인증을 확인합니다.", "등록된 이메일, 전화번호, 인증 기기가 내 것인지도 봅니다. 루트의 열쇠가 있다면 지웁니다.", "password_tool"),
        Step("trailon", NOW, "활동 기록이 꺼졌으면 다시 켭니다.", "들어온 사람은 흔적을 감추려고 기록부터 끄기도 합니다. 남아 있는 기록은 다른 곳에 복사합니다."),
        Step("trail", TODAY, "활동 기록에서 그 열쇠가 한 일을 찾습니다.", "CloudTrail의 이벤트 기록을 JSON으로 내려받아 넣습니다. 이벤트 기록은 지역마다 따로 보이고 90일까지만 남습니다.", "cloud_log"),
        Step("backdoor", TODAY, "새로 생긴 계정, 열쇠, 역할을 모두 끕니다.", "처음 샌 열쇠만 끄면 새로 만들어 둔 것으로 다시 들어옵니다. 다른 계정을 믿는 역할과, 저절로 실행되는 함수도 봅니다."),
        Step("regions", TODAY, "모든 지역에서 모르는 서버를 찾아 끕니다.", "평소에 쓰지 않는 지역에 켜 두면 화면에 보이지 않습니다. 요금 화면을 지역별로 나눠 보면 빨리 찾습니다. 조사할 서버는 끄기 전에 디스크의 사본을 남깁니다."),
        Step("bucketlog", TODAY, "저장소에서 나간 파일이 있는지 봅니다.", "저장소의 접속 기록을 켜 두었다면 넣어 봅니다. 공개로 바뀐 저장소와 디스크 사본도 찾아 닫습니다.", "log_checker"),
        Step("support", TODAY, "클라우드 회사의 고객 지원에 알립니다.", "내가 쓰지 않은 요금은 바로 알려야 조정을 상의할 수 있습니다. 받은 경고 메일이 있으면 링크를 누르지 말고 콘솔에서 직접 확인합니다."),
        ROTATE, LEAKED,
        Step("noroot", WEEK, "오래 쓰는 열쇠를 없앱니다.", "서버에는 역할을 주고, 사람은 한곳에서 로그인하게 합니다. 짧게 쓰고 사라지는 열쇠는 새어도 곧 못 쓰게 됩니다.", "code_checker"),
        Step("bill", WEEK, "요금 알림을 켜고 쓰지 않는 지역을 막습니다.", "다음에는 며칠이 아니라 몇 시간 만에 알아챌 수 있습니다.")]),
    ("privacy", "회원의 개인정보가 새어 나갔어요", [
        Step("clock", NOW, "알게 된 시각을 적습니다.", "72시간은 조사가 끝난 때가 아니라 알게 된 때부터 셉니다."),
        Step("stop", NOW, "더 새어 나가지 않게 막습니다.", "뚫린 기능을 끄거나 사이트를 잠깐 닫습니다. 공개된 파일이면 내리고, 검색 결과에서도 지워 달라고 요청합니다."),
        Step("scope", TODAY, "누구의 어떤 정보인지 셉니다.", "사람 수, 항목, 시점을 적습니다. 주민등록번호 같은 고유식별정보나 건강 같은 민감정보가 있으면 한 명이어도 신고 대상입니다.", "log_checker"),
        Step("notice", TODAY, "당사자에게 72시간 안에 알립니다.", "새어 나간 항목, 시점과 경위, 피해를 줄이는 방법, 회사가 한 일, 물어볼 곳, 배상을 청구하고 분쟁 조정을 신청할 수 있다는 점을 적습니다. 다 밝혀지지 않았으면 확인된 것부터 알립니다. 2026년 9월부터는 새어 나갔을 가능성이 클 때도 알려야 합니다."),
        Step("report", TODAY, "해당하면 72시간 안에 신고합니다.", "1천 명 이상이거나, 고유식별정보나 민감정보가 들어 있거나, 바깥에서 불법으로 들어와 새어 나갔다면 신고합니다. 해킹이면 사람 수와 상관없습니다."),
        Step("report24", TODAY, "해킹이면 침해사고도 따로 신고합니다.", "정보통신서비스를 제공하는 곳은 알게 된 때부터 24시간 안입니다. 개인정보 신고와 다른 제도라 둘 다 해야 할 수 있습니다."), ROTATE, REBUILD]),
]
KEYS = [key for key, _name, _steps in CASES]
PLACES = [
    Place("개인정보 유출 신고 (개인정보보호위원회, KISA)", "", "개인정보를 다루는 곳이 72시간 안에 신고합니다. 1천 명 이상, 고유식별정보나 민감정보, 바깥의 불법 접근 가운데 하나라도 해당하면 대상입니다.",
          "https://www.privacy.go.kr/", "https://www.kisa.or.kr/1030402"),
    Place("침해사고 신고 (KISA 보호나라)", "118", "정보통신서비스를 제공하는 곳은 해킹을 안 때부터 24시간 안에 신고합니다. 118에서는 누구나 해킹, 스팸, 개인정보 침해를 상담할 수 있습니다.",
          "https://www.boho.or.kr/", "https://www.krcert.or.kr/kr/subPage.do?menuNo=205033"),
    Place("보이스피싱과 문자 사기 (경찰청 통합대응단)", "1394", "피해 상담과 수상한 전화번호, 사이트의 제보를 받습니다. 돈이 나가고 있는 급한 상황이면 112입니다.",
          "", "https://www.hankyung.com/amp/2026020163931"),
]


def choose(args):
    """(고른 사고의 번호나 None, [(언제, 할 일들)], 표시한 항목)"""
    if args.get("c") not in KEYS:
        return None, [], set()
    number = KEYS.index(args["c"])
    steps = CASES[number][2]
    groups = [(when, [s for s in steps if s.when == when]) for when in (NOW, TODAY, WEEK)]
    return number, [(when, rows) for when, rows in groups if rows], {s.key for s in steps} & set(args.getlist("ok"))


def as_text(name, groups, done) -> str:
    lines = [f"사고 대응 순서: {name}", ""]
    for when, steps in groups:
        lines += [f"== {when}", ""]
        for s in steps:
            lines += [f"[{'v' if s.key in done else ' '}] {s.what}", f"    {s.how}"]
        lines.append("")
    lines += [f"== 신고와 상담 ({CHECKED}에 확인한 내용)", ""]
    for p in PLACES:
        lines += [f"- {p.name}{' 전화 ' + p.call if p.call else ''}{' ' + p.link if p.link else ''}", f"    {p.what}"]
    return "\n".join(lines).replace("`", "") + "\n"


def register(app):
    names = {name: title for name, title, _about in TOOLS}

    @app.get("/tools/respond")
    def respond():
        number, groups, done = choose(request.args)
        title = CASES[number][1] if number is not None else ""
        if number is not None and request.args.get("format") == "txt":
            return as_text(title, groups, done), 200, {"Content-Type": "text/plain; charset=utf-8", "Content-Disposition": "attachment; filename=respond.txt"}
        return render_template("respond.html", cases=CASES, picked=KEYS[number] if number is not None else "", title=title, groups=groups, done=done,
                               total=sum(len(steps) for _when, steps in groups), places=PLACES, checked=CHECKED, tools=names)
