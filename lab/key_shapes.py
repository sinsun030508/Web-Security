"""서비스마다 다른 열쇠의 모양. 모양과 설명은 2026-12-26에 각 서비스의 문서와 gitleaks의 규칙에서 확인했다.

여기 적힌 것으로 접속해 보지 않는다. 살아 있는지는 발급한 곳의 화면에서만 확인한다.
"""

import base64
import re
import zlib
from dataclasses import dataclass

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"


@dataclass(frozen=True)
class Shape:
    key: str
    name: str
    pattern: str
    level: str
    can: str  # 이것으로 할 수 있는 일
    off: tuple  # 끊는 순서
    look: str  # 쓰였는지 볼 기록
    sure: bool = False  # 이 모양이면 다른 것일 수 없다. 코드 검사와 가리기에도 쓴다


END = r"(?![A-Za-z0-9_-])"
START = r"(?<![A-Za-z0-9_-])"
SHAPES = [
    Shape("google-json", "구글 클라우드 서비스 계정 열쇠", r"\"type\"\s{0,5}:\s{0,5}\"service_account\"", HIGH, "그 서비스 계정이 가진 권한을 모두 씁니다. 사람이 아니라서 2단계 인증을 묻지 않고, 기한도 없습니다.",
          ("콘솔의 'IAM 및 관리자 > 서비스 계정 > 키'에서 `private_key_id`가 같은 열쇠를 찾아 새것을 만들어 바꾼 뒤 지웁니다.", "되도록 열쇠 파일 대신 워크로드 아이덴티티를 씁니다."), "Cloud Audit Logs에서 그 서비스 계정(`principalEmail`)이 한 일을 봅니다."),
    Shape("aws", "AWS 액세스 키 번호", START + r"AKIA[A-Z0-9]{16}" + END, HIGH, "짝이 되는 비밀 키(40글자)와 함께 있으면, 그 사용자의 권한으로 서버를 켜고 저장소를 읽습니다. 번호만으로는 아무것도 하지 못하지만 보통 둘이 나란히 적혀 있습니다.",
          ("IAM에서 그 사용자의 액세스 키를 새로 만들어 프로그램에 넣습니다.", "옛 키를 '비활성화'합니다. 지우기 전에 끄면 멈춘 프로그램이 있을 때 되돌릴 수 있습니다.", "그 키로 받아 간 임시 권한도 끊습니다(사용자 정책에 `aws:TokenIssueTime` 조건을 붙인 거부 규칙).", "며칠 지켜본 뒤 지웁니다."), "CloudTrail에서 이 키 번호로 찾습니다. 모르는 지역의 `RunInstances`, `CreateAccessKey`, `GetCallerIdentity`부터 봅니다.", True),
    Shape("aws-temp", "AWS 임시 키 번호", START + r"ASIA[A-Z0-9]{16}" + END, MIDDLE, "짝이 되는 비밀 키와 세션 토큰이 함께 있어야 쓸 수 있고, 길어야 몇 시간에서 하루 반이면 끝납니다.",
          ("역할의 화면에서 '세션 취소'를 눌러 이미 나간 임시 권한을 모두 끊습니다.",), "CloudTrail에서 이 키 번호로 찾습니다. 서버의 역할에서 나온 것이면 그 서버가 뚫렸는지도 봅니다."),
    Shape("aws-secret", "AWS 비밀 키", r"(?i:aws_?secret_?(?:access_?)?key[\"']?\s{0,5}[=:]\s{0,5}[\"']?)(?P<value>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", HIGH, "키 번호와 짝이 되는 진짜 비밀입니다. 둘을 가지면 그 사용자의 권한으로 무엇이든 합니다.",
          ("짝이 되는 키 번호(`AKIA…`)를 찾아 그것을 끕니다. 비밀 키만 따로 바꿀 수는 없습니다.",), "CloudTrail에서 짝이 되는 키 번호로 찾습니다."),
    Shape("github-fine", "GitHub 개인 토큰(권한을 고른 것)", START + r"github_pat_[A-Za-z0-9_]{50,255}" + END, HIGH, "만들 때 고른 저장소를 읽거나 바꿉니다. 2단계 인증을 묻지 않습니다.",
          ("GitHub의 'Settings > Developer settings > Personal access tokens'에서 지웁니다. 바로 끊깁니다.",), "조직의 감사 기록에서 그 사람이 평소와 다른 주소로 한 일을 봅니다. 보안 기록(Security log)에서는 새 배포 키와 SSH 열쇠를 찾습니다.", True),
    Shape("github", "GitHub 개인 토큰", START + r"ghp_[A-Za-z0-9]{36}" + END, HIGH, "그 사람이 볼 수 있는 모든 저장소에 적힌 권한을 그대로 씁니다. 2단계 인증을 묻지 않고, 기한이 없는 것도 많습니다.",
          ("GitHub의 'Settings > Developer settings > Personal access tokens (classic)'에서 지웁니다. 바로 끊깁니다.", "다시 만들 때는 저장소와 기한을 고르는 새 방식(fine-grained)을 씁니다."), "조직의 감사 기록에서 그 사람이 평소와 다른 주소로 한 일을 봅니다. 한꺼번에 내려받은 저장소, 새 배포 키, 새 워크플로를 찾습니다.", True),
    Shape("github-app", "GitHub 앱이나 자동 빌드의 토큰", START + r"gh(?:s_(?:\d{1,12}_ey[A-Za-z0-9_-]{10,1000}\.[A-Za-z0-9_-]{10,2000}\.[A-Za-z0-9_-]{10,1000}|[A-Za-z0-9]{36})|[our]_[A-Za-z0-9]{36,255})" + END, MIDDLE, "앱이나 자동 빌드가 얻은 권한을 씁니다. `ghs_`는 한 시간이면, 자동 빌드의 것은 그 작업이 끝나면 못 쓰게 됩니다. `gho_`는 사용자가 앱을 끊을 때까지 살아 있습니다.",
          ("`gho_`와 `ghu_`는 'Settings > Applications'에서 그 앱의 허락을 거둡니다.", "`ghs_`는 앱의 비밀 열쇠가 함께 새지 않았는지 봅니다. 기록에 남은 까닭도 고칩니다."), "감사 기록에서 그 앱이 한 일을 봅니다.", True),
    Shape("gitlab", "GitLab 토큰", START + r"gl(?:pat|dt|rt|ptt|cbt|oas|soat)-[A-Za-z0-9_.-]{20,300}" + END, HIGH, "`glpat-`는 만든 사람의 저장소를, `gldt-`는 배포할 때 받을 저장소와 이미지를, `glrt-`는 빌드 서버로 등록하는 일을 합니다.",
          ("GitLab의 '사용자 설정 > 액세스 토큰'(배포 토큰은 프로젝트의 '설정 > 저장소')에서 취소합니다.",), "GitLab의 감사 이벤트와 그 토큰의 '마지막 사용'을 봅니다.", True),
    Shape("npm", "npm 토큰", START + r"npm_[A-Za-z0-9]{36}" + END, HIGH, "올리는 권한이 있으면 내 이름으로 악성 버전을 올립니다. 그 라이브러리를 쓰는 모든 사람이 당합니다.",
          ("npmjs.com의 'Access Tokens'에서 지웁니다.", "올리는 일은 토큰 대신 신뢰하는 게시(trusted publishing)로 바꿉니다."), "라이브러리마다 버전 목록의 올린 때를 보고, 내가 올리지 않은 버전이 있는지 확인합니다.", True),
    Shape("pypi", "PyPI 토큰", START + r"pypi-AgE[A-Za-z0-9_-]{50,1000}" + END, HIGH, "내 이름으로 파이썬 라이브러리의 새 버전을 올립니다.",
          ("pypi.org의 '계정 설정 > API 토큰'에서 지웁니다.", "올리는 일은 토큰 대신 신뢰하는 게시(trusted publishing)로 바꿉니다."), "프로젝트의 '보안 기록(Security history)'에서 올린 때와 방법을 봅니다.", True),
    Shape("rubygems", "RubyGems 토큰", START + r"rubygems_[a-f0-9]{48}" + END, HIGH, "내 이름으로 루비 라이브러리의 새 버전을 올립니다.", ("rubygems.org의 '설정 > API 키'에서 지웁니다.",), "gem의 버전 목록에서 내가 올리지 않은 것을 찾습니다.", True),
    Shape("docker", "Docker Hub 토큰", START + r"dckr_[po]at_[A-Za-z0-9_-]{20,100}" + END, HIGH, "비공개 이미지를 받고, 쓰기 권한이 있으면 같은 이름의 이미지를 바꿔치기합니다.", ("Docker Hub의 '계정 설정 > 개인 액세스 토큰'에서 지웁니다.",), "이미지마다 태그의 '마지막으로 올린 때'와 지문(digest)을 봅니다.", True),
    Shape("slack-hook", "슬랙 웹훅 주소", r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/+]{30,120}", MIDDLE, "정해진 채널에 글을 올립니다. 읽지는 못하지만, 회사 봇인 척 가짜 링크를 보내기 좋습니다.", ("슬랙의 앱 관리 화면에서 그 웹훅을 지우고 새로 만듭니다.",), "그 채널에 봇의 이름으로 올라온 글을 봅니다."),
    Shape("slack", "슬랙 토큰", START + r"(?:xox[abeoprs]-[A-Za-z0-9-]{10,300}|xapp-\d-[A-Za-z0-9-]{20,300})" + END, HIGH, "`xoxb-`는 봇이 들어간 채널을, `xoxp-`는 그 사람이 볼 수 있는 모든 대화를 읽고 글을 씁니다. 대화에 적힌 다른 비밀번호까지 새어 나갑니다.",
          ("api.slack.com의 앱 화면에서 토큰을 취소하거나(`auth.revoke`) 앱을 다시 설치합니다.",), "유료 요금제라면 접속 기록에서 그 앱이 들어온 주소를 봅니다.", True),
    Shape("discord-hook", "디스코드 웹훅 주소", r"https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/webhooks/\d{15,22}/[A-Za-z0-9_-]{50,100}", MIDDLE, "정해진 채널에 글을 올립니다. 악성코드가 훔친 것을 보내는 곳으로도 자주 쓰입니다.", ("채널의 '연동 > 웹후크'에서 지웁니다. 내 것이 아니라면 악성코드의 주소일 수 있으니 적힌 파일을 의심합니다.",), "그 채널에 올라온 글을 봅니다."),
    Shape("telegram", "텔레그램 봇 토큰", r"(?<![\w-])\d{8,10}:AA[A-Za-z0-9_-]{33}" + END, HIGH, "봇이 받은 글을 모두 읽고, 봇의 이름으로 글을 보냅니다.", ("텔레그램에서 @BotFather에게 `/revoke`를 보내 새로 받습니다.",), "봇이 보낸 글을 봅니다. 받은 글의 기록은 하루만 남습니다."),
    Shape("stripe", "스트라이프 비밀 키(실제 결제)", START + r"[sr]k_live_[A-Za-z0-9]{16,200}" + END, HIGH, "결제와 고객 정보를 보고, 환불하고, 돈을 다른 계좌로 보냅니다. `rk_`는 고른 권한만 씁니다.", ("대시보드의 '개발자 > API 키'에서 '키 교체'를 누릅니다. 옛 키가 끝나는 때를 '지금'으로 고릅니다.",), "대시보드의 '개발자 > 로그'에서 모르는 주소의 요청을 찾습니다.", True),
    Shape("stripe-test", "스트라이프 시험용 키", START + r"[sr]k_test_[A-Za-z0-9]{16,200}" + END, LOW, "시험 환경만 다룹니다. 진짜 돈은 움직이지 않습니다.", ("시험용이라도 저장소에는 적지 않습니다. 여유 있을 때 바꿉니다.",), "시험 환경의 로그를 봅니다."),
    Shape("stripe-public", "스트라이프 공개 키", START + r"pk_(?:live|test)_[A-Za-z0-9]{16,200}" + END, "", "브라우저에 보이라고 만든 것입니다. 이것만으로는 결제 내역을 볼 수 없습니다.", (), ""),
    Shape("toss", "토스페이먼츠 비밀 키(실제 결제)", START + r"live_g?sk_[A-Za-z0-9]{20,100}" + END, HIGH, "결제를 승인하고 취소하며, 결제 내역을 봅니다.", ("개발자센터의 'API 키'에서 다시 발급받고 서버에 새것을 넣습니다.",), "상점 관리자에서 모르는 취소가 있는지 봅니다.", True),
    Shape("toss-test", "토스페이먼츠 시험용 키나 클라이언트 키", START + r"(?:test_g?[sc]k|live_g?ck)_[A-Za-z0-9]{20,100}" + END, "", "`ck`는 브라우저에 보이라고 만든 것이고, `test_`는 진짜 돈을 움직이지 않습니다.", (), ""),
    Shape("anthropic", "Anthropic API 키", START + r"sk-ant-(?:api|admin|oat|ort)\d{2}-[A-Za-z0-9_-]{60,200}" + END, HIGH, "내 요금으로 모델을 씁니다. `admin`은 조직의 사람과 키까지 관리합니다.", ("Console의 'API Keys'에서 끄고 새로 만듭니다. 요금 한도도 정해 둡니다.",), "Console의 사용량에서 그 키의 시간대별 사용을 봅니다.", True),
    Shape("openai", "OpenAI API 키", START + r"sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,100})?[A-Za-z0-9_-]{0,80}T3BlbkFJ[A-Za-z0-9_-]{20,100}" + END, HIGH, "내 요금으로 모델을 쓰고, 올려 둔 파일을 봅니다. `admin`은 조직까지 관리합니다.", ("플랫폼의 'API keys'에서 지우고 새로 만듭니다. 프로젝트마다 한도를 정해 둡니다.",), "사용량 화면에서 그 키나 프로젝트의 시간대별 사용을 봅니다.", True),
    Shape("google", "구글 API 키", START + r"AIza[A-Za-z0-9_-]{35}" + END, MIDDLE, "지도처럼 브라우저에 보이는 데 쓰기도 해서, 무엇을 할 수 있는지는 콘솔에서 허락한 API에 달려 있습니다. 허락을 좁혀 두지 않은 프로젝트에서 Gemini를 켜면, 지도에 쓰던 옛 키로도 내 요금으로 Gemini를 쓰고 올려 둔 파일을 볼 수 있습니다.",
          ("Google Cloud 콘솔의 'API 및 서비스 > 사용자 인증 정보'에서 그 키가 쓸 수 있는 API와 주소를 먼저 좁힙니다.", "새 키를 만들어 바꾸고 옛 키를 지웁니다. 지운 뒤에도 20분 넘게 쓰인 일이 확인되었으니, 그동안의 사용도 봅니다."), "같은 화면의 '측정항목'에서 API마다의 사용량을 봅니다. 요금 알림도 켭니다.", True),
    Shape("google-auth", "구글 API 키(새 모양)", START + r"AQ\.[A-Za-z0-9_-]{40,120}" + END, HIGH, "Gemini 같은 API를 내 요금으로 씁니다. 2026년부터 새로 나오는 모양입니다.", ("Google AI Studio나 Google Cloud 콘솔에서 지우고 새로 만듭니다.",), "콘솔의 사용량과 요금을 봅니다."),
    Shape("google-client", "구글 로그인 앱의 비밀 값", START + r"GOCSPX-[A-Za-z0-9_-]{28}" + END, HIGH, "'구글로 로그인'하는 내 앱인 척합니다. 훔친 코드를 토큰으로 바꿀 때 필요합니다.", ("콘솔의 '사용자 인증 정보'에서 그 OAuth 클라이언트에 새 비밀 값을 더하고, 바꾼 뒤 옛 값을 끕니다.",), "로그인한 앱의 기록에서 모르는 주소를 찾습니다.", True),
    Shape("google-token", "구글 액세스 토큰", START + r"ya29\.[A-Za-z0-9_-]{20,1000}" + END, MIDDLE, "허락받은 범위(메일, 드라이브 등)를 한 시간 동안 씁니다.", ("계정의 '서드 파티 앱 및 서비스'에서 그 앱을 끊습니다. 갱신 토큰(`1//`)까지 함께 끊깁니다.",), "계정의 '최근 보안 활동'을 봅니다."),
    Shape("azure-client", "Azure 앱의 비밀 값", r"(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])", HIGH, "그 앱(서비스 주체)의 권한으로 회사의 메일, 파일, 서버를 다룹니다.", ("Entra ID의 '앱 등록 > 인증서 및 비밀'에서 새 값을 더하고, 바꾼 뒤 옛 값을 지웁니다.",), "Entra ID의 '로그인 로그 > 서비스 주체 로그인'에서 모르는 주소를 찾습니다."),
    Shape("azure-storage", "Azure 저장소 계정 키", r"AccountKey=(?P<value>[A-Za-z0-9+/]{86}==)", HIGH, "그 저장소의 모든 파일과 표를 읽고 바꾸고 지웁니다.", ("저장소 계정의 '액세스 키'에서 쓰지 않는 쪽(key2)으로 프로그램을 옮긴 뒤, 샌 쪽을 '회전'합니다.", "이 키로 만든 공유 주소(SAS)도 함께 끊깁니다."), "저장소의 진단 로그에서 모르는 주소의 읽기를 찾습니다."),
    Shape("sendgrid", "SendGrid API 키", START + r"SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}" + END, HIGH, "우리 회사의 이름과 도메인으로 메일을 보냅니다. 인증까지 통과하는 진짜 같은 피싱 메일이 됩니다.", ("'Settings > API Keys'에서 지우고, 보내기만 되는 새 키를 만듭니다.",), "'Activity'에서 보내지 않은 메일이 있는지 봅니다.", True),
    Shape("mailgun", "Mailgun 키", START + r"key-[a-f0-9]{32}" + END, HIGH, "우리 회사의 도메인으로 메일을 보냅니다.", ("'API Security'에서 새로 만들고 옛것을 지웁니다.",), "보낸 기록에서 모르는 메일을 찾습니다."),
    Shape("twilio", "Twilio API 키 번호", START + r"SK[a-f0-9]{32}" + END, MIDDLE, "짝이 되는 비밀 값과 함께 있으면 문자와 전화를 겁니다. 비싼 번호로 걸어 요금을 가로채는 사기에 쓰입니다.", ("콘솔의 'API keys & tokens'에서 지웁니다. 짝이 되는 비밀 값이 함께 새었는지 봅니다.",), "문자와 통화 기록에서 모르는 나라를 찾습니다."),
    Shape("digitalocean", "DigitalOcean 토큰", START + r"do[opr]_v1_[a-f0-9]{64}" + END, HIGH, "서버를 켜고 지우고, 디스크를 복사합니다.", ("'API > Tokens'에서 지웁니다.",), "'Security history'에서 모르는 주소를 찾습니다.", True),
    Shape("cloudflare", "Cloudflare 원본 인증서 키", START + r"v1\.0-[a-f0-9]{24}-[a-f0-9]{146}" + END, HIGH, "내 도메인의 원본 서버 인증서를 만듭니다.", ("'내 프로필 > API 토큰 > Origin CA 키'에서 바꿉니다.",), "계정의 감사 로그를 봅니다."),
    Shape("vault", "Vault 토큰", START + r"hv[sbr]\.[A-Za-z0-9_-]{24,300}" + END, HIGH, "금고(HashiCorp Vault)에 담긴 비밀 값을 꺼냅니다. 하나가 아니라 여러 비밀이 한꺼번에 새는 셈입니다.", ("`vault token revoke -accessor <번호>`로 끊습니다. 그 토큰으로 꺼낼 수 있던 비밀도 모두 바꿉니다.",), "Vault의 감사 기록에서 그 토큰의 `accessor`로 꺼낸 경로를 봅니다.", True),
    Shape("terraform", "Terraform Cloud 토큰", r"(?<![A-Za-z0-9])[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}" + END, HIGH, "클라우드 전체를 만들고 바꾸는 상태 파일을 봅니다. 상태 파일에는 비밀번호가 그대로 들어 있습니다.", ("'User Settings > Tokens'에서 지웁니다. 상태 파일에 적힌 비밀 값도 바꿉니다.",), "조직의 감사 기록과 실행 목록을 봅니다."),
    Shape("databricks", "Databricks 토큰", START + r"dapi[a-f0-9]{32}(?:-\d)?" + END, HIGH, "회사의 분석 자료를 조회하고 코드를 돌립니다.", ("'설정 > 개발자 > 개인 액세스 토큰'에서 취소합니다.",), "감사 로그에서 그 사용자의 활동을 봅니다."),
    Shape("huggingface", "Hugging Face 토큰", START + r"hf_[A-Za-z]{34}" + END, MIDDLE, "비공개 모델과 자료를 받고, 쓰기 권한이 있으면 모델 파일을 바꿔치기합니다.", ("'Settings > Access Tokens'에서 지웁니다.",), "저장소마다 커밋 목록에서 모르는 것을 찾습니다."),
    Shape("shopify", "쇼피파이 관리 토큰", START + r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}" + END, HIGH, "주문과 고객 정보를 보고 상품을 바꿉니다.", ("관리자의 '앱 개발'에서 앱을 지웠다 다시 설치하거나 비밀 값을 바꿉니다.",), "관리자의 활동 기록을 봅니다.", True),
    Shape("supabase", "Supabase 비밀 키", START + r"sb_secret_[A-Za-z0-9_-]{20,100}" + END, HIGH, "행마다의 권한 규칙(RLS)을 무시하고 데이터베이스의 모든 표를 읽고 바꿉니다.", ("프로젝트의 'Settings > API Keys'에서 새 비밀 키를 만들어 바꾸고 옛것을 지웁니다.",), "프로젝트의 'Logs > API'에서 모르는 주소를 찾습니다."),
    Shape("supabase-public", "Supabase 공개 키", START + r"sb_publishable_[A-Za-z0-9_-]{20,100}" + END, "", "브라우저에 보이라고 만든 것입니다. 표마다 권한 규칙(RLS)이 켜져 있을 때만 안전합니다.", (), ""),
    Shape("notion", "노션 토큰", START + r"ntn_[A-Za-z0-9]{40,60}" + END, MIDDLE, "연결해 준 문서를 읽고 바꿉니다.", ("notion.so의 '내 통합'에서 비밀 값을 새로 고칩니다.",), "연결된 문서의 편집 기록을 봅니다."),
    Shape("linear", "Linear API 키", START + r"lin_api_[A-Za-z0-9]{40}" + END, MIDDLE, "그 사람이 볼 수 있는 업무 목록을 읽고 바꿉니다.", ("'Settings > Security & access'에서 지웁니다.",), "감사 기록을 봅니다."),
    Shape("grafana", "Grafana 서비스 토큰", START + r"glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}" + END, MIDDLE, "화면과 연결된 데이터 원본을 조회합니다.", ("'관리 > 서비스 계정'에서 지웁니다.",), "서비스 계정의 '마지막 사용'을 봅니다."),
    Shape("postman", "Postman API 키", START + r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}" + END, MIDDLE, "모아 둔 요청과 환경 변수를 봅니다. 그 안에 다른 열쇠가 적혀 있는 일이 많습니다.", ("'계정 설정 > API keys'에서 지웁니다. 작업 공간의 환경 변수에 적힌 열쇠도 봅니다.",), "작업 공간의 활동 목록을 봅니다."),
    Shape("age", "age 비밀 열쇠", START + r"AGE-SECRET-KEY-1[A-Z0-9]{58}" + END, HIGH, "이 열쇠로 잠근 파일을 모두 풉니다(SOPS로 잠근 설정도 포함).", ("새 열쇠로 파일을 다시 잠그고, 그 안에 있던 비밀 값을 모두 바꿉니다. 옛 파일은 이미 풀린 것으로 봅니다.",), "남는 기록이 없습니다."),
    Shape("webhook-sign", "웹훅의 서명 열쇠", START + r"whsec_[A-Za-z0-9+/=]{24,100}(?![A-Za-z0-9+/=])", MIDDLE, "결제가 끝났다는 알림을 지어내 보낼 수 있습니다.", ("웹훅을 보내는 서비스의 화면에서 서명 열쇠를 바꿉니다.",), "돈이 들어오지 않았는데 '결제 완료'가 된 주문을 찾습니다."),
    Shape("private", "비밀 열쇠(PEM)", r"-----BEGIN (?:[A-Z0-9]{2,12} ){0,2}PRIVATE KEY-----", HIGH, "SSH 열쇠라면 그 열쇠를 받아들이는 모든 서버에 들어갑니다. 인증서의 열쇠라면 내 사이트인 척할 수 있습니다.",
          ("SSH 열쇠: 서버마다 `authorized_keys`와 GitHub의 'SSH keys', 배포 키에서 짝이 되는 공개 열쇠를 지웁니다.", "인증서의 열쇠: 새 열쇠로 인증서를 다시 받고, 옛 인증서는 폐기를 요청합니다."), "서버의 로그인 기록에서 그 열쇠의 지문(SHA256)으로 들어온 주소를 봅니다."),
    Shape("database", "주소에 적힌 데이터베이스 비밀번호", r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)(?:\+\w{1,20})?://[^\s:/@\"'<>]{0,80}:(?P<value>[^\s@\"'<>{}$*]{3,200})@(?P<host>[\w.\[\]:-]{1,200})", HIGH, "데이터베이스에 닿을 수 있으면 자료를 모두 읽고 바꿉니다.",
          ("비밀번호를 바꾸고 프로그램에 새것을 넣습니다.", "바깥에서 닿는 곳이라면 방화벽부터 막습니다."), "데이터베이스의 접속 기록에서 프로그램이 아닌 주소를 찾습니다."),
    Shape("jwt", "JWT(로그인 토큰)", START + r"eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{16,1000}" + END, MIDDLE, "적힌 사람으로 로그인된 상태를 씁니다. 끝나는 때가 지나면 못 쓰지만, 그 전에는 비밀번호를 바꿔도 끊기지 않는 곳이 많습니다.",
          ("발급한 서비스에서 로그인을 모두 끊습니다. 내가 만든 서비스라면 서명 열쇠를 바꾸면 모든 토큰이 끊깁니다.",), "누구의 것이고 언제 끝나는지는 '쿠키와 토큰 풀어 보기'에서 봅니다."),
]
SURE = re.compile(START + "(?:" + "|".join(s.pattern.removeprefix(START).removesuffix(END) for s in SHAPES if s.sure) + ")" + END)
BY_KEY = {s.key: s for s in SHAPES}
LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def tail(body):
    """GitHub 토큰의 마지막 여섯 글자: 앞부분의 CRC32를 62진수로 적은 것."""
    number, out = zlib.crc32(body.encode()), ""
    while number:
        number, left = divmod(number, 62)
        out = LETTERS[left] + out
    return out.rjust(6, "0")


def github_real(value):
    """GitHub가 만든 것인지. 새 모양처럼 알 수 없으면 None."""
    m = re.fullmatch(r"gh[pousr]_([A-Za-z0-9]{30})([A-Za-z0-9]{6})", value)
    return tail(m[1]) == m[2] if m else None


def aws_account(value):
    """AWS 키 번호에 들어 있는 계정 번호. 2019년 앞의 옛 키는 맞지 않는다."""
    try:
        whole = base64.b32decode(value[4:20])
    except ValueError:
        return ""
    return f"{(int.from_bytes(whole[:6], 'big') & 0x7FFFFFFFFF80) >> 7:012d}"
