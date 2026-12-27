"""앱 연결 화면의 권한 이름(OAuth scope)을 우리말로 풀어 준다. 표에 없는 이름은 모양으로 짐작했다고 알린다."""

import re
from dataclasses import dataclass, field

HIGH, MID, LOW = "높음", "중간", "낮음"


@dataclass
class Power:
    scope: str  # 보여 줄 이름
    maker: str  # google, microsoft, github, kakao, slack, common
    can: str  # 앱이 할 수 있는 일
    level: str = LOW
    kinds: set = field(default_factory=set)
    narrow: str = ""  # 더 좁은 권한
    guess: bool = False


GOOGLE_HEAD = "https://www.googleapis.com/auth/"
# 이름, 할 수 있는 일, 위험, 갈래, 더 좁은 권한
GOOGLE = {
    "https://mail.google.com/": ("지메일의 모든 메일을 읽고, 쓰고, 보내고, 완전히 지웁니다.", HIGH, "mailread mailsend", "보내기만 하면 gmail.send"),
    "gmail.modify": ("지메일의 모든 메일을 읽고, 쓰고, 보냅니다.", HIGH, "mailread mailsend", "보내기만 하면 gmail.send"),
    "gmail.messages": ("지메일의 모든 메일을 읽고, 고치고, 완전히 지웁니다.", HIGH, "mailread", ""),
    "gmail.messages.delete": ("지메일의 모든 메일을 완전히 지웁니다.", HIGH, "other", ""),
    "gmail.messages.modify": ("지메일의 메일에 표시를 달거나 옮깁니다.", MID, "other", ""),
    "gmail.messages.readonly": ("지메일의 모든 메일을 읽습니다.", HIGH, "mailread", ""),
    "gmail.readonly": ("지메일의 모든 메일과 설정을 읽습니다.", HIGH, "mailread", "제목만 보면 gmail.metadata"),
    "gmail.metadata": ("메일의 보낸 사람, 제목, 분류를 봅니다. 본문은 보지 못합니다.", MID, "people", ""),
    "gmail.compose": ("메일을 쓰고 내 이름으로 보냅니다. 임시 보관함도 읽습니다.", MID, "mailsend", "gmail.send"),
    "gmail.drafts": ("임시 보관함의 메일을 읽고, 쓰고, 보냅니다.", MID, "mailsend", ""),
    "gmail.drafts.create": ("새 임시 메일을 만듭니다.", LOW, "", ""), "gmail.drafts.readonly": ("임시 보관함의 메일을 읽습니다.", MID, "people", ""),
    "gmail.send": ("내 이름으로 메일을 보냅니다. 받은 메일은 읽지 못합니다.", MID, "mailsend", ""), "gmail.send.self": ("나에게만 메일을 보냅니다.", LOW, "", ""),
    "gmail.insert": ("내 편지함에 메일을 끼워 넣습니다. 받지 않은 메일을 받은 것처럼 보이게 할 수 있습니다.", MID, "other", ""),
    "gmail.labels": ("메일 라벨을 보고 고칩니다.", LOW, "", ""), "gmail.labels.create": ("메일 라벨을 만듭니다.", LOW, "", ""), "gmail.labels.readonly": ("메일 라벨을 봅니다.", LOW, "", ""),
    "gmail.settings.basic": ("메일 필터와 설정을 바꿉니다.", HIGH, "mailrule", ""), "gmail.settings.filters": ("메일 필터를 만들고 지웁니다.", HIGH, "mailrule", ""), "gmail.settings.filters.readonly": ("메일 필터를 봅니다.", LOW, "", ""),
    "gmail.settings.sharing": ("메일을 전달할 곳과 내 메일을 대신 볼 사람을 바꿉니다.", HIGH, "mailrule", ""),
    "gmail.addons.current.action.compose": ("부가 기능을 쓸 때만 메일을 쓰고 보냅니다.", LOW, "", ""), "gmail.addons.current.message.action": ("부가 기능을 쓸 때만 열어 둔 메일을 읽습니다.", LOW, "", ""),
    "gmail.addons.current.message.metadata": ("부가 기능을 쓸 때만 열어 둔 메일의 제목 줄을 봅니다.", LOW, "", ""), "gmail.addons.current.message.readonly": ("부가 기능을 쓸 때만 열어 둔 메일을 읽습니다.", LOW, "", ""),
    "drive": ("구글 드라이브의 모든 파일을 보고, 고치고, 지웁니다.", HIGH, "files", "앱에서 고른 파일만이면 drive.file"),
    "drive.readonly": ("구글 드라이브의 모든 파일을 보고 내려받습니다.", HIGH, "files", "앱에서 고른 파일만이면 drive.file"),
    "drive.file": ("이 앱으로 만들었거나 이 앱에서 고른 드라이브 파일만 다룹니다.", LOW, "", ""), "drive.appdata": ("드라이브에 숨겨 둔 이 앱의 설정만 다룹니다.", LOW, "", ""), "drive.appfolder": ("드라이브에 숨겨 둔 이 앱의 설정만 다룹니다.", LOW, "", ""),
    "drive.metadata": ("모든 드라이브 파일의 이름과 공유 상태를 보고 고칩니다. 내용은 보지 못합니다.", MID, "people", ""), "drive.metadata.readonly": ("모든 드라이브 파일의 이름과 공유 상태를 봅니다. 내용은 보지 못합니다.", MID, "people", ""),
    "drive.meet.readonly": ("구글 미트가 만든 드라이브 파일(녹화, 회의록)을 보고 내려받습니다.", HIGH, "files", ""), "drive.photos.readonly": ("구글 포토의 사진과 동영상을 모두 봅니다.", HIGH, "files", ""),
    "drive.scripts": ("내 Apps Script의 동작을 바꿉니다. 스크립트가 가진 권한까지 쓰게 될 수 있습니다.", HIGH, "code", ""), "drive.apps.readonly": ("드라이브에 연결한 앱의 목록을 봅니다.", LOW, "", ""),
    "documents": ("구글 문서를 모두 보고, 고치고, 지웁니다.", HIGH, "files", "drive.file"), "documents.readonly": ("구글 문서를 모두 봅니다.", HIGH, "files", "drive.file"),
    "spreadsheets": ("구글 시트를 모두 보고, 고치고, 지웁니다.", HIGH, "files", "drive.file"), "spreadsheets.readonly": ("구글 시트를 모두 봅니다.", HIGH, "files", "drive.file"),
    "presentations": ("구글 슬라이드를 모두 보고, 고치고, 지웁니다.", HIGH, "files", "drive.file"), "presentations.readonly": ("구글 슬라이드를 모두 봅니다.", HIGH, "files", "drive.file"),
    "forms.responses.readonly": ("내 설문에 들어온 모든 답을 봅니다.", MID, "people", ""), "forms.currentonly": ("이 앱을 단 설문만 다룹니다.", LOW, "", ""),
    "contacts": ("연락처를 모두 보고, 고치고, 지웁니다.", MID, "people", "contacts.readonly"), "contacts.readonly": ("연락처를 모두 보고 내려받습니다.", MID, "people", ""), "contacts.other.readonly": ("메일을 주고받아 저절로 저장된 연락처를 봅니다.", MID, "people", ""),
    "https://www.google.com/m8/feeds": ("연락처를 모두 보고, 고치고, 지웁니다.", MID, "people", "contacts.readonly"), "https://www.google.com/calendar/feeds": ("모든 캘린더를 보고, 고치고, 지웁니다.", MID, "people", "calendar.events.readonly"),
    "calendar.app.created": ("이 앱이 만든 캘린더만 다룹니다.", LOW, "", ""), "calendar.events.public.readonly": ("공개된 캘린더의 일정을 봅니다.", LOW, "", ""), "calendar.freebusy": ("언제 바쁜지만 봅니다. 일정의 내용은 보지 못합니다.", LOW, "", ""), "calendar.events.freebusy": ("언제 바쁜지만 봅니다. 일정의 내용은 보지 못합니다.", LOW, "", ""),
    "cloud-platform": ("구글 클라우드의 모든 자원을 내 권한으로 보고, 고치고, 지웁니다.", HIGH, "cloud", "쓰는 서비스의 권한만"), "cloud-platform.read-only": ("구글 클라우드의 모든 자원을 봅니다.", HIGH, "cloud", ""),
    "devstorage.read_only": ("클라우드 저장소의 파일을 모두 봅니다.", MID, "cloud", ""), "cloudkms": ("클라우드에 둔 암호 열쇠와 비밀 값을 다룹니다.", HIGH, "cloud", ""),
    "userinfo.email": ("내 메일 주소를 봅니다.", LOW, "login", ""), "userinfo.profile": ("내 이름과 사진을 봅니다.", LOW, "login", ""), "youtube.upload": ("유튜브에 동영상을 올리고 관리합니다.", MID, "other", ""), "youtube.readonly": ("유튜브의 시청 목록과 구독을 봅니다.", LOW, "", ""),
    "script.projects": ("Apps Script의 코드를 만들고 고칩니다.", HIGH, "code", ""), "script.deployments": ("Apps Script를 배포합니다.", HIGH, "code", ""), "script.external_request": ("이 스크립트가 바깥 사이트에 요청을 보냅니다. 읽은 자료를 밖으로 옮길 수 있습니다.", MID, "other", ""), "script.scriptapp": ("이 스크립트가 내가 없을 때도 저절로 돌게 합니다.", MID, "stay", ""),
    "sdm.service": ("고른 집 안 기기(카메라, 온도 조절기)를 보고 조종합니다.", MID, "people", ""), "siteverification.verify_only": ("새 사이트가 내 것인지 구글에 확인합니다.", LOW, "", ""), "siteverification": ("내가 관리하는 사이트와 도메인의 확인 목록을 바꿉니다.", MID, "other", ""), "ediscovery": ("회사의 보존 자료와 증거 자료를 다룹니다.", HIGH, "admin", ""), "ediscovery.readonly": ("회사의 보존 자료와 증거 자료를 봅니다.", HIGH, "admin", ""),
}
# 앞머리, 무엇, 읽기만 할 때의 위험, 바꿀 때의 위험, 갈래
GOOGLE_AREAS = [
    (r"admin\.directory\.(?:user|rolemanagement|domain|customer|group|orgunit)", "회사의 계정, 그룹, 관리자 역할", MID, HIGH, "admin"), (r"admin\.directory", "회사의 기기와 자원 목록", LOW, MID, "admin"), (r"admin\.(?:reports|contact)", "회사의 사용 기록과 연락처", MID, MID, "admin"), (r"admin\.", "회사의 관리 설정", LOW, HIGH, "admin"),
    (r"apps\.(?:alerts|reports|order|licensing|groups)|cloud-identity|chrome\.management|androidmanagement|androidenterprise|verifiedaccess", "회사의 계정과 기기 관리", MID, HIGH, "admin"),
    (r"dataportability\.", "내 구글 활동 기록(검색, 방문, 시청, 위치)의 사본", MID, MID, "people"), (r"drive\.activity", "드라이브 파일을 누가 언제 열고 고쳤는지", MID, MID, "people"), (r"chat\.(?:app\.)?(?:all\.)?(?:messages(?!\.reactions)|import|delete)|chat\.app\.all\.messages", "구글 챗의 대화 내용", HIGH, HIGH, "talk"), (r"chat\.", "구글 챗의 대화방과 참여자", LOW, MID, "talk"),
    (r"calendar(?:\.|\Z)", "캘린더와 일정", MID, MID, "people"), (r"keep", "구글 킵의 메모", HIGH, HIGH, "files"), (r"photoslibrary|photospicker|photosambient", "구글 포토", MID, MID, "people"), (r"fitness\.|googlehealth\.|health", "건강과 운동 기록", MID, MID, "people"),
    (r"user\.", "내 주소, 생일, 전화번호 같은 개인정보", MID, MID, "people"), (r"classroom\.", "클래스룸의 수업, 과제, 성적", MID, MID, "people"), (r"directory\.readonly", "회사의 직원 연락처", MID, MID, "people"), (r"meetings\.", "구글 미트의 회의", MID, MID, "people"), (r"tasks|books|games|blogger|forms|drive\.|youtube|yt-|groups|homegraph|streetview|wallet|script\.|colab|notebooks", "내 자료", LOW, MID, "other"),
    (r"compute|container|devstorage|bigquery|bigtable|datastore|firebase|pubsub|spanner|sqlservice|appengine|cloud|logging|monitoring|trace|run\b|ndev|dataproc|aiplatform|service|apikeys|iam|securitycenter|organizationpolicy|dataplex|datalineage|redis|discoveryengine|dialogflow|agentregistry|apigateway|apihub|assuredworkloads|securesourcemanager|saasservicemgmt|ces|jobs|source|genomics|earthengine|gemini|generative|cloudasset|developer", "구글 클라우드의 자원", MID, HIGH, "cloud"),
    (r"adwords|adsense|admob|ad\w*|analytics|webmasters|tagmanager|content|display-video|dfa|ddm|doubleclick|merchant|manufacturer|marketing|postmaster|androidpublisher|play|chromewebstore|indexing|realtime|authorized-buyers|curation|datamanager|business|agencies|factcheck|webcontent|sasportal|maps-platform|appsmarketplace", "광고, 통계, 상점 관리", LOW, MID, "other"),
]
GOOGLE_AREAS = [(re.compile(rule), *rest) for rule, *rest in GOOGLE_AREAS]
READS = re.compile(r"(?:\Adataportability|cloud_search\.query|[._](?:read[._-]?only|read)\b(?!.?write)|\.report\Z|\.(?:availability|metrics|processes)\Z)", re.I)

# Microsoft: 이름, 무엇, 갈래, 성격(own 내 자료, talk 대화, admin 회사 전체, plain 그 밖)
MICROSOFT = {
    "Mail": ("메일", "own"), "MailboxItem": ("편지함의 모든 항목", "own"), "MailboxFolder": ("편지함의 폴더", "plain"), "MailboxSettings": ("메일 규칙과 편지함 설정", "plain"), "MailboxConfigItem": ("편지함의 설정 항목", "plain"), "User-Mail": ("다른 계정의 메일 주소", "admin"), "MailTips": ("메일을 쓸 때의 안내", "plain"),
    "Files": ("OneDrive와 공유 폴더의 파일", "own"), "Sites": ("SharePoint 사이트의 문서", "own"), "Lists": ("SharePoint 목록", "plain"), "ListItems": ("SharePoint 목록의 항목", "plain"), "FileStorageContainer": ("앱의 파일 보관함", "plain"), "Notes": ("OneNote 공책", "note"), "ShortNotes": ("스티커 메모", "note"),
    "Chat": ("Teams 대화", "own"), "ChatMessage": ("Teams 대화의 메시지", "own"), "ChannelMessage": ("Teams 채널의 글", "own"), "Channel": ("Teams 채널", "plain"), "ChatMember": ("Teams 대화의 참여자", "plain"), "Team": ("Teams 팀", "plain"), "TeamMember": ("팀의 구성원", "plain"), "TeamsAppInstallation": ("Teams에 깐 앱", "plain"), "TeamsTab": ("Teams의 탭", "plain"),
    "OnlineMeetings": ("온라인 회의", "plain"), "OnlineMeetingTranscript": ("회의의 받아쓴 글", "own"), "OnlineMeetingRecording": ("회의의 녹화", "own"), "OnlineMeetingAiInsight": ("회의의 요약", "own"), "CallRecordings": ("통화 녹음", "own"), "CallTranscripts": ("통화를 받아쓴 글", "own"), "AiEnterpriseInteraction": ("코파일럿과 나눈 대화", "own"),
    "Calendars": ("일정", "person"), "Contacts": ("연락처", "person"), "OrgContact": ("회사의 바깥 연락처", "person"), "People": ("자주 연락하는 사람", "person"), "Tasks": ("할 일 목록", "plain"), "Bookings": ("예약", "person"), "Presence": ("자리에 있는지", "plain"), "ProfilePhoto": ("프로필 사진", "plain"), "UserCloudClipboard": ("기기 사이에 나누는 클립보드", "own"),
    "User": ("계정 정보", "admin"), "Group": ("그룹과 그 안의 글, 파일", "admin"), "GroupMember": ("그룹의 구성원", "admin"), "Directory": ("회사의 계정, 그룹, 앱 전체", "admin"), "Organization": ("회사 정보", "admin"), "AdministrativeUnit": ("관리 단위", "admin"), "Domain": ("회사의 도메인", "admin"), "Device": ("등록한 기기", "admin"),
    "RoleManagement": ("관리자 역할", "admin"), "RoleAssignmentSchedule": ("관리자 역할을 주는 일정", "admin"), "RoleEligibilitySchedule": ("관리자가 될 수 있는 사람", "admin"), "RoleManagementPolicy": ("관리자 역할의 규칙", "admin"), "PrivilegedAccess": ("잠깐 쓰는 관리자 권한", "admin"), "PrivilegedAssignmentSchedule": ("특권 그룹의 배정", "admin"), "PrivilegedEligibilitySchedule": ("특권 그룹의 자격", "admin"),
    "Application": ("회사에 등록한 앱과 그 비밀 값", "admin"), "AppRegistration": ("앱 등록", "admin"), "AppRoleAssignment": ("앱에 준 권한", "admin"), "DelegatedPermissionGrant": ("앱에 준 허락", "admin"), "ConsentRequest": ("앱 허락 요청", "admin"), "Policy": ("로그인과 보안 규칙", "admin"), "Synchronization": ("계정 동기화", "admin"),
    "UserAuthenticationMethod": ("로그인 수단(비밀번호, 인증 앱, 패스키)", "admin"), "User-PasswordProfile": ("다른 계정의 비밀번호", "admin"), "IdentityProvider": ("로그인을 맡긴 곳", "admin"), "CustomAuthenticationExtension": ("로그인 과정에 끼워 넣는 기능", "admin"), "AuditLog": ("로그인과 감사 기록", "admin"), "BitlockerKey": ("디스크 암호의 복구 열쇠", "key"), "DeviceLocalCredential": ("컴퓨터 관리자의 비밀번호", "key"),
    "SecurityEvents": ("보안 경고", "admin"), "SecurityAlert": ("보안 경고", "admin"), "SecurityIncident": ("보안 사고 기록", "admin"), "SecurityActions": ("보안 조치", "admin"), "ThreatHunting": ("회사 전체의 보안 기록", "admin"), "eDiscovery": ("회사의 증거 자료", "key"), "Reports": ("사용 통계", "admin"), "ExternalItem": ("검색에 넣은 바깥 자료", "plain"),
    "IMAP": ("메일", "own"), "POP": ("메일", "own"), "EWS": ("메일, 일정, 연락처", "own"), "SMTP": ("메일", "own"), "MCP": ("Graph에 연결하는 AI 도구", "plain"),
}
MS_FAMILIES = [("DeviceManagement", "회사가 관리하는 기기와 앱", "admin"), ("UserAuthMethod", "로그인 수단", "admin"), ("LifecycleWorkflows", "입사와 퇴사 처리", "admin"), ("SecurityIdentities", "계정 보안 설정", "admin"), ("AgentIdentity", "AI 에이전트의 계정", "admin"), ("Edu", "학교의 수업과 학생 정보", "person"), ("Print", "인쇄", "plain"), ("CrossTenant", "다른 회사와의 연결", "admin"), ("OrgSettings", "회사 전체의 설정", "admin"), ("NetworkAccess", "회사의 접속 규칙", "admin"),
               ("TrustFramework", "로그인에 쓰는 서명 열쇠", "admin"), ("CustomSecAttribute", "보안 속성", "admin"), ("Entitlement", "권한 배정", "admin"), ("TenantGovernance", "회사 사이의 관리", "admin"), ("MultiTenant", "회사 사이의 연결", "admin"), ("OnPremDirectory", "사내 계정 동기화", "admin"), ("BackupRestore", "백업과 복구", "admin")]
MS_ACTIONS = {"Read": "봅니다", "ReadBasic": "기본 정보만 봅니다", "ReadWrite": "보고, 만들고, 고치고, 지웁니다", "Write": "씁니다", "Create": "새로 만들기만 합니다", "Send": "내 이름으로 보냅니다", "Manage": "모두 관리합니다", "FullControl": "모두 관리하고 권한도 바꿉니다", "AccessAsUser": "나와 똑같이 다룹니다", "Delete": "지웁니다", "Export": "통째로 내보냅니다", "ImportExport": "통째로 내보내고 넣습니다", "Selected": "관리자가 고른 것만 다룹니다", "SelectedOperations": "관리자가 고른 것만 다룹니다"}
MS_READS = re.compile(r"(?:Read(?:Basic|ForChat|ForTeam|ForUser|Executions|Anonymous|All)?|Evaluate|Compute)\Z")

GITHUB = {
    "repo": ("비공개 저장소까지 모든 코드를 보고, 고치고, 설정을 바꿉니다.", HIGH, "code", "저장소를 고르는 GitHub App이나 세분화된 토큰"), "public_repo": ("내 공개 저장소의 코드를 고칩니다.", MID, "code", ""), "repo:status": ("커밋의 상태 표시만 다룹니다.", LOW, "", ""), "repo_deployment": ("배포 상태만 다룹니다.", LOW, "", ""), "repo:invite": ("저장소 초대를 받거나 거절합니다.", LOW, "", ""), "security_events": ("코드에서 찾은 보안 문제의 목록을 보고 고칩니다.", MID, "code", ""),
    "admin:repo_hook": ("저장소의 웹훅을 만들고 지웁니다.", MID, "code", ""), "write:repo_hook": ("저장소의 웹훅을 만듭니다.", MID, "code", ""), "read:repo_hook": ("저장소의 웹훅을 봅니다.", LOW, "", ""), "admin:org": ("조직의 팀과 구성원을 모두 관리합니다.", HIGH, "admin", "read:org"), "write:org": ("조직의 구성원과 프로젝트를 고칩니다.", HIGH, "admin", "read:org"), "read:org": ("조직의 구성원과 팀을 봅니다.", LOW, "", ""),
    "manage_runners:org": ("조직의 자체 실행기를 관리합니다.", HIGH, "admin", ""), "admin:public_key": ("계정에 SSH 공개 키를 더하고 지웁니다.", HIGH, "keyadd", ""), "write:public_key": ("계정에 SSH 공개 키를 더합니다.", HIGH, "keyadd", ""), "read:public_key": ("SSH 공개 키의 목록을 봅니다.", LOW, "", ""), "admin:org_hook": ("조직의 웹훅을 만들고 지웁니다.", MID, "admin", ""), "gist": ("Gist를 만들고 고칩니다.", LOW, "", ""), "notifications": ("알림을 봅니다.", LOW, "", ""),
    "user": ("프로필을 보고 고칩니다. 메일 주소도 봅니다.", LOW, "", "read:user"), "read:user": ("프로필을 봅니다.", LOW, "login", ""), "user:email": ("메일 주소를 봅니다.", LOW, "login", ""), "user:follow": ("다른 사람을 따르거나 그만둡니다.", LOW, "", ""), "project": ("프로젝트 판을 보고 고칩니다.", LOW, "", ""), "read:project": ("프로젝트 판을 봅니다.", LOW, "", ""), "delete_repo": ("관리하는 저장소를 지웁니다.", HIGH, "code", ""),
    "write:packages": ("패키지를 올립니다. 그것을 쓰는 사람에게 바꾼 코드를 보낼 수 있습니다.", HIGH, "code", "read:packages"), "read:packages": ("패키지를 내려받습니다.", LOW, "", ""), "delete:packages": ("패키지를 지웁니다.", MID, "code", ""), "admin:gpg_key": ("커밋 서명에 쓰는 열쇠를 더하고 지웁니다.", MID, "keyadd", ""), "write:gpg_key": ("커밋 서명에 쓰는 열쇠를 더합니다.", MID, "keyadd", ""), "read:gpg_key": ("커밋 서명에 쓰는 열쇠를 봅니다.", LOW, "", ""),
    "codespace": ("Codespace를 만들고 그 안에서 명령을 실행합니다.", HIGH, "code", ""), "workflow": ("Actions의 작업 파일을 고칩니다. 작업이 쓰는 비밀 값까지 닿습니다.", HIGH, "code", ""), "admin:enterprise": ("기업 계정을 모두 관리합니다.", HIGH, "admin", ""), "manage_runners:enterprise": ("기업의 자체 실행기를 관리합니다.", HIGH, "admin", ""), "manage_billing:enterprise": ("기업의 결제를 보고 고칩니다.", MID, "admin", ""), "read:enterprise": ("기업 계정의 정보를 봅니다.", LOW, "", ""), "read:audit_log": ("감사 기록을 봅니다.", MID, "admin", ""), "site_admin": ("GitHub Enterprise 서버를 관리합니다.", HIGH, "admin", ""),
}
KAKAO = {"account_email": "카카오계정의 메일 주소를 봅니다.", "profile_nickname": "닉네임을 봅니다.", "profile_image": "프로필 사진을 봅니다.", "phone_number": "전화번호를 봅니다.", "birthday": "생일을 봅니다.", "birthyear": "태어난 해를 봅니다.", "age_range": "연령대를 봅니다.", "gender": "성별을 봅니다.", "shipping_address": "배송지를 봅니다.", "account_ci": "본인 확인에 쓰는 고유 값(CI)을 봅니다. 다른 회사의 자료와 이을 수 있습니다.",
         "friends": "카카오톡 친구 가운데 이 앱에 허락한 사람의 목록을 봅니다.", "talk_message": "카카오톡으로 나나 친구에게 메시지를 보냅니다.", "talk_calendar": "톡캘린더의 일정을 보고 고칩니다.", "plusfriends": "추가한 카카오톡 채널의 목록을 봅니다."}
KAKAO_MID = {"phone_number", "shipping_address", "account_ci", "friends", "talk_message", "talk_calendar"}
SLACK = {"channels": "공개 채널", "groups": "비공개 채널", "im": "일대일 대화", "mpim": "여럿이 하는 대화", "files": "올린 파일", "users": "구성원", "chat": "메시지", "search": "검색 결과", "team": "작업 공간의 정보", "admin": "작업 공간의 관리", "reactions": "반응", "bookmarks": "북마크", "pins": "고정한 글", "emoji": "이모지", "commands": "명령", "links": "링크", "reminders": "알림", "usergroups": "구성원 묶음", "dnd": "방해 금지", "calls": "통화", "canvases": "캔버스", "auditlogs": "감사 기록"}
COMMON = {"openid": ("누구인지 확인합니다(로그인).", LOW, "login"), "email": ("내 메일 주소를 봅니다.", LOW, "login"), "profile": ("내 이름과 사진을 봅니다.", LOW, "login"), "offline_access": ("내가 쓰지 않을 때도 계속 접근합니다. 새 토큰을 스스로 받아 갑니다.", LOW, "stay"), "phone": ("내 전화번호를 봅니다.", MID, "people"), "address": ("내 주소를 봅니다.", MID, "people")}


def mark(word):
    """받침에 맞는 '을'이나 '를'. 괄호 안의 말은 건너뛴다."""
    last = re.sub(r"\([^()]*\)", "", word)[-1]
    return "을" if "가" <= last <= "힣" and (ord(last) - 44032) % 28 else "를"


def google(name):
    short = name.removeprefix(GOOGLE_HEAD).rstrip("/")
    if short in ("https://mail.google.com", "mail.google.com"):
        short = "https://mail.google.com/"
    if short in GOOGLE:
        can, level, kinds, narrow = GOOGLE[short]
        return Power(short, "google", can, level, set(kinds.split()), narrow)
    for rule, what, low, high, kind in GOOGLE_AREAS:
        if rule.match(short):
            read = bool(READS.search(short))
            level = low if read else high
            return Power(short, "google", f"{what}{mark(what)} {'봅니다.' if read else '보고, 고치거나 만듭니다.'}", level, {kind} if level != LOW else set(), guess=True)
    return Power(short, "google", "이 도구가 모르는 구글 권한입니다. 허락 화면의 설명을 읽어 보세요.", MID, {"other"}, guess=True)


def microsoft(name):
    short = name.rsplit("/", 1)[-1]
    if short in ("full_access_as_user", "user_impersonation"):
        return Power(short, "microsoft", "그 서비스를 나와 똑같이 다룹니다. Exchange라면 메일을 모두 읽고 보냅니다.", HIGH, {"mailread", "mailsend"} if short.startswith("full") else {"other"})
    if short == ".default":
        return Power(short, "microsoft", "앱에 미리 정해 둔 권한 전부입니다. 이 이름만으로는 무엇인지 알 수 없습니다.", MID, {"other"})
    resource, action, *rest = short.split(".")
    what, nature, guess = *MICROSOFT.get(resource, ("", "")), False
    if not what:
        guess = True
        what, nature = next(((w, n) for head, w, n in MS_FAMILIES if resource.startswith(head)), (f"`{resource}`에 드는 자료", "plain"))
    limit = rest[-1] if rest else ""
    whole, read = limit == "All", bool(MS_READS.match(action))
    doing = MS_ACTIONS.get(action) or ("봅니다" if read else "다룹니다")
    guess = guess or action not in MS_ACTIONS
    kinds, level = set(), LOW
    if limit in ("AppFolder", "Selected", "CreatedByApp") or action in ("Selected", "SelectedOperations"):
        return Power(short, "microsoft", f"{'이 앱이 만든 것만' if limit != 'Selected' and action != 'Selected' and action != 'SelectedOperations' else '관리자나 내가 고른 것만'} 다룹니다: {what}.", LOW, set())
    if resource in ("IMAP", "POP", "EWS"):
        return Power(short, "microsoft", f"{'메일 프로그램처럼 내 메일을 모두 읽습니다.' if resource != 'EWS' else '내 메일, 일정, 연락처를 모두 다룹니다.'}", HIGH, {"mailread"} | ({"mailsend"} if resource == "EWS" else set()), "Mail.Read")
    if action == "Send" and resource in ("Mail", "SMTP"):
        return Power(short, "microsoft", "내 이름으로 메일을 보냅니다." + (" 함께 쓰는 편지함의 이름으로도 보냅니다." if limit == "Shared" else ""), MID, {"mailsend"})
    if resource == "MailboxSettings":
        return Power(short, "microsoft", "메일 규칙(자동 전달, 자동 삭제)과 편지함 설정을 바꿉니다." if not read else "편지함 설정을 봅니다.", LOW if read else HIGH, set() if read else {"mailrule"}, "" if read else "MailboxSettings.Read")
    if nature in ("own", "key"):
        if action == "ReadBasic":
            level, kinds = MID, {"people"}
        elif action in ("Create", "Send", "Edit"):
            level, kinds = MID if action != "Create" else LOW, {"other"} if action != "Create" else set()
        else:
            level = HIGH
            kinds = {"mailread"} if resource in ("Mail", "MailboxItem") else {"files"} if resource in ("Files", "Sites") else {"admin"} if nature == "key" else {"talk"}
    elif nature == "admin":
        mine = resource == "User" and not whole and limit != "Shared"
        level = LOW if mine or action == "ReadBasic" else MID if read else HIGH
        kinds = {"login"} if mine and read else {"admin"} if level != LOW else set()
        if mine:
            what = "내 계정 정보"
    elif nature in ("person", "note"):
        level, kinds = (LOW, set()) if action in ("Create", "ReadBasic") else (MID, {"people"})
    elif not read and action != "Create":
        level, kinds = MID, {"other"}
    if limit == "Shared":
        doing += " (나와 공유된 것까지)"
    scope_of = "회사 전체에서 내가 닿을 수 있는 " if whole and nature != "admin" else "회사 전체의 " if whole and resource == "User" else ""
    narrow = {"Mail": "본문이 필요 없으면 Mail.ReadBasic", "Files": "앱의 폴더만이면 Files.ReadWrite.AppFolder", "Sites": "고른 사이트만이면 Sites.Selected"}.get(resource, "") if level == HIGH else ""
    return Power(short, "microsoft", f"{scope_of}{what}{mark(what)} {doing}.", level, kinds, narrow, guess)


def slack(name):
    head, _, verb = name.partition(":")
    head = head.split(".")[0]
    what, base = SLACK[head], verb.split(".")[0]
    if head == "admin" or head == "auditlogs":
        level, kinds = HIGH, {"admin"}
    elif base == "history" or name == "search:read" or name == "files:read":
        level, kinds = HIGH, {"talk"}
    elif base in ("write", "manage"):
        level, kinds = MID, {"other"}
    else:
        level, kinds = LOW, set()
    doing = "읽습니다" if base == "history" else "봅니다" if base == "read" else "쓰거나 바꿉니다" if base else "씁니다"
    return Power(name, "slack", f"슬랙의 {what}{' 내용' if base == 'history' else ''}{'을' if base == 'history' else mark(what)} {doing}.", level, kinds)


ACTION = r"(?:Read|Write|Create|Send|Manage|FullControl|AccessAsUser|Delete|Export|ImportExport|Selected|Edit|Submit|Invite|Remove|Migrate|Archive|Command|Upload|Privileged|Evaluate|Compute|Process|EnableDisable|RevokeSessions|ConfigManage|Provision|Server|Start|Activate|AddRemoveCreds|Update)[A-Za-z]{0,30}"
MS_NAME = re.compile(rf"(?:https://(?:graph\.microsoft\.com|outlook\.office(?:365)?\.com|\w{{1,40}}\.sharepoint\.com)/)?(?:(?:[A-Z]|eD)[A-Za-z0-9-]{{1,50}}\.{ACTION}(?:\.[A-Z][A-Za-z0-9]{{1,40}}){{0,2}}|full_access_as_user|user_impersonation|\.default)")
GOOGLE_NAME = re.compile(r"https://(?:www\.googleapis\.com/auth/[a-z][\w.-]{1,90}|mail\.google\.com/?|www\.google\.com/(?:m8|calendar)/feeds/?)")
SLACK_NAME = re.compile(rf"(?:{'|'.join(SLACK)})(?:\.[a-z_]{{2,30}}){{0,2}}:[a-z]{{2,12}}(?:\.[a-z_]{{2,20}}){{0,2}}")


def power(word):
    """권한 이름 하나의 뜻. 권한의 모양이 아니면 None."""
    if GOOGLE_NAME.fullmatch(word):
        return google(word)
    if word in COMMON:
        can, level, kind = COMMON[word]
        return Power(word, "common", can, level, {kind})
    if word in GITHUB:
        can, level, kinds, narrow = GITHUB[word]
        return Power(word, "github", can, level, set(kinds.split()), narrow)
    if word in KAKAO:
        return Power(word, "kakao", KAKAO[word], MID if word in KAKAO_MID else LOW, {"people"} if word in KAKAO_MID else {"login"})
    if word.startswith(("gmail.", "drive.", "calendar.", "contacts.", "auth/")) and re.fullmatch(r"[a-z][a-z._-]{1,60}", word.removeprefix("auth/")):
        return google(word.removeprefix("auth/"))
    if MS_NAME.fullmatch(word):
        return microsoft(word)
    if SLACK_NAME.fullmatch(word):
        return slack(word)
    return None


# 허락 화면의 문장을 권한 이름으로. 먼저 맞는 것을 쓴다
MAIL = r"(?:e-?mails?\b|\bmail\b|\bmailbox|gmail|이메일|지메일|메일|편지함)"
SENTENCES = [(re.compile(rule, re.I), scope) for rule, scope in [
    (r"maintain access|접근[^\n]{0,10}유지|액세스[^\n]{0,12}유지|access[^\n]{0,30}any ?time", "offline_access"),
    (r"(?:email|e-mail|이메일|메일) ?(?:address|주소)|sign you in|기본 ?프로필|로그인하(?:여|고)[^\n]{0,15}프로필|personal info|개인 ?정보 ?보기|openid", "openid"),
    (r"when you interact|when the add-on|부가 ?기능[^\n]{0,20}(?:사용|실행)", "https://www.googleapis.com/auth/gmail.addons.current.message.readonly"), (r"its own (?:configuration|data)|자체 ?(?:설정|구성) ?데이터", "https://www.googleapis.com/auth/drive.appdata"),
    (r"availability|free.?busy|바쁜지|한가한", "https://www.googleapis.com/auth/calendar.freebusy"), (r"(?:metadata|activity record|information about|메타데이터|활동 ?기록|정보 ?보기)[^\n]{0,40}(?:files|파일)|파일[^\n]{0,20}(?:메타데이터|활동 ?기록)", "https://www.googleapis.com/auth/drive.metadata"),
    (r"(?:specific|이 ?앱(?:에서|으로|과)[^\n]{0,20}(?:사용|만든|연)|특정)[^\n]{0,40}(?:drive|드라이브|파일|files)", "https://www.googleapis.com/auth/drive.file"),
    (rf"{MAIL}[^\n]{{0,50}}(?:filters?|필터|settings|설정|규칙)[^\n]{{0,20}}(?:change|edit|create|manage|변경|수정|관리|만들)|(?:edit|create|change|manage|write)[^\n]{{0,60}}(?:{MAIL} ?(?:settings|filters)|your filters)|(?:사서함|편지함) ?설정[^\n]{{0,12}}(?:쓰기|변경|수정)", "https://www.googleapis.com/auth/gmail.settings.basic"),
    (rf"(?=[^\n]*{MAIL})(?=[^\n]*(?:\bread|\bview|access to|읽|보기|확인|조회|액세스))(?=[^\n]*(?:\bsend|compose|보내|전송|발송|작성))", "https://mail.google.com/"),
    (rf"(?=[^\n]*{MAIL})(?=[^\n]*(?:\bsend|보내|전송|발송))", "https://www.googleapis.com/auth/gmail.send"),
    (rf"(?=[^\n]*{MAIL})(?=[^\n]*(?:metadata|label|basic|draft|메타데이터|라벨|제목|기본|임시))", "https://www.googleapis.com/auth/gmail.metadata"),
    (rf"(?=[^\n]*{MAIL})(?=[^\n]*(?:\bread|\bview|access to|읽|보기|확인|조회|액세스))", "https://www.googleapis.com/auth/gmail.readonly"),
    (r"(?=[^\n]*(?:drive|드라이브|onedrive|\bfiles\b|파일))(?=[^\n]*(?:edit|create|delete|full access|수정|편집|삭제|만들|생성|모든 ?권한|전체 ?권한))", "https://www.googleapis.com/auth/drive"),
    (r"(?=[^\n]*(?:drive|드라이브|onedrive|\bfiles\b|파일))(?=[^\n]*(?:\bsee|\bview|\bread|download|access|보기|읽|확인|다운로드|액세스|조회))", "https://www.googleapis.com/auth/drive.readonly"),
    (r"google (?:docs|sheets|slides|photos)|구글 ?(?:문서|시트|슬라이드|포토)|Google ?(?:문서|스프레드시트|시트|슬라이드|포토)|site collections|sharepoint|사이트 ?모음", "https://www.googleapis.com/auth/documents"), (r"onenote|notebooks?\b|전자 ?필기장", "Notes.Read"), (r"apps script", "https://www.googleapis.com/auth/script.projects"),
    (r"(?=[^\n]*(?:applications|directory|organization|디렉터리|조직))(?=[^\n]*(?:write|manage|쓰기|관리))", "Directory.ReadWrite.All"),
    (r"\bcontacts?\b|연락처|주소록", "https://www.googleapis.com/auth/contacts"), (r"\bcalendars?\b|캘린더|일정", "https://www.googleapis.com/auth/calendar"),
    (r"(?:chat|채팅|대화)[^\n]{0,20}(?:messages?|메시지|read|읽)|read[^\n]{0,20}chat", "Chat.Read"), (r"google cloud|구글 ?클라우드", "https://www.googleapis.com/auth/cloud-platform"),
]]


# 화면의 문장에 섞인 열쇠, 메일 주소, 긴 값은 보여 주지 않는다
MIXED = re.compile(r"[^\s=]{0,60}=\S{0,120}|\S{1,80}@\S{1,80}|(?=[^\s]{0,60}\d)[A-Za-z0-9+/_.-]{10,120}|\S{25,120}")


def sentence(row):
    for rule, scope in SENTENCES:
        if rule.search(row[:300]):
            found = power(scope)
            found.scope = MIXED.sub("…", " ".join(row.split())[:120])
            found.narrow = ""
            return found
    return None
