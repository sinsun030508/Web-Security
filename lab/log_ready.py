"""기록 준비 안내: 사고가 나기 전에 켜 두어야 할 기록을 쓰는 것에 맞춰 골라 보여 준다. 설정은 보여 주기만 하고 적용하지 않는다."""

from dataclasses import dataclass

from flask import render_template, request

from lab.csp_log import SETUP
from lab.proxy_log import FORMAT

CHECKED = "2026년 12월 26일"


@dataclass(frozen=True)
class Source:
    key: str
    name: str
    plain: str  # 켜지 않았을 때 어떤지
    setup: str
    keep: str
    blind: str  # 이 기록만으로 알 수 없는 것
    tool: str = ""


SOURCES = [
    Source("web", "웹 서버(nginx, Apache)", "처음부터 남습니다. 우분투의 nginx는 14일이 지나면 지웁니다.",
           """# /etc/nginx/conf.d/log.conf
log_format watch '$remote_addr - $remote_user [$time_local] "$request" '
                 '$status $body_bytes_sent "$http_referer" "$http_user_agent"';
access_log /var/log/nginx/access.log watch;

# 앞에 CDN이나 부하 분산기가 있을 때만: 그 서버의 주소에서 온 말만 믿고 진짜 주소를 적는다
# set_real_ip_from 10.0.0.0/8;
# real_ip_header X-Forwarded-For;

# /etc/logrotate.d/nginx 에서 daily 줄은 그대로 두고
#   rotate 14  →  rotate 365""",
           "1년. 주소에 비밀번호나 토큰을 실으면 기록에도 남으니 먼저 고칩니다.", "POST로 보낸 내용과 어떤 계정이었는지는 남지 않습니다. 요청이 통했는지도 응답 코드만으로는 알 수 없습니다.", "log_checker"),
    Source("app", "내가 만든 앱", "아무것도 남지 않습니다. 만든 사람이 적어야만 있습니다.",
           """import logging

logging.basicConfig(filename="audit.log", level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
audit = logging.getLogger("audit")

def note(what, user, target="", ok=True):
    # 줄바꿈이 섞인 값은 가짜 줄을 만들 수 있어 !r 로 적는다. 비밀번호와 토큰은 적지 않는다.
    audit.info("what=%s user=%r target=%r ok=%s ip=%s", what, user, target, ok, request.remote_addr)

note("login", form_name, ok=False)          # 로그인 성공과 실패
note("role", me.name, target=other.name)    # 권한을 바꾼 일
note("export", me.name, target="orders")    # 많은 자료를 내려받은 일""",
           "1년. 개인정보를 다루는 사람이 언제 누구의 정보를 봤는지는 따로 오래 둡니다.", "적지 않은 일은 영영 알 수 없습니다. 사고가 났을 때 묻게 될 말, 곧 누가 무엇을 봤는지를 미리 적습니다.", "app_log"),
    Source("linux", "리눅스 서버", "로그인은 남지만 우분투는 4주쯤이면 지웁니다. 무엇을 실행했는지는 남지 않습니다.",
           """# /etc/systemd/journald.conf.d/keep.conf : 껐다 켜도 남기고, 1년 동안 둔다
[Journal]
Storage=persistent
SystemMaxUse=4G
MaxRetentionSec=1year

# /etc/audit/rules.d/run.rules (auditd를 설치한 뒤) : 사람이 실행한 프로그램과 바뀐 계정 파일
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k run
# 웹 서버는 로그인을 거치지 않아 위의 줄에 걸리지 않는다. 33은 우분투의 www-data 번호(id -u www-data)
-a always,exit -F arch=b64 -S execve -F uid=33 -k web
-w /etc/passwd -p wa -k account
-w /etc/sudoers -p wa -k account
-w /etc/ssh/sshd_config -p wa -k ssh""",
           "로그인은 1년, 실행한 프로그램은 양이 많아 석 달.", "관리자 권한을 얻은 사람은 이 기록을 지울 수 있습니다. 다른 곳에도 보내 두어야 믿을 수 있습니다. 로그인은 아래 도구로, auditd의 기록은 실행한 프로그램의 기록으로 봅니다.", "login_log"),
    Source("windows", "윈도우 컴퓨터", "로그인은 남지만 보안 기록이 20MB를 넘으면 오래된 것부터 지웁니다. 실행한 프로그램은 남지 않습니다.",
           """rem 관리자 명령 프롬프트에서. 보안 기록을 1GB까지 늘린다
wevtutil sl Security /ms:1073741824

rem 실행한 프로그램(4688)을 남긴다. 이름 대신 번호를 써서 한글 윈도우에서도 된다
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

rem PowerShell이 실행한 글을 남긴다(4104)
reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f""",
           "1GB면 컴퓨터 한 대에서 몇 달쯤이지만, 얼마나 쓰는지에 따라 크게 다릅니다.", "명령줄에 적은 비밀번호도 함께 남습니다. 파일을 열어 봤는지는 따로 켜야 하고 양이 아주 많습니다. 실행한 프로그램은 실행한 프로그램의 기록으로 봅니다.", "login_log"),
    Source("wall", "방화벽과 공유기", "ufw는 막은 것만 조금씩 남기고 4주쯤이면 지웁니다. 집 공유기는 껐다 켜면 사라지는 것이 많습니다. AWS의 흐름 기록은 켜야 남습니다.",
           """# 리눅스 ufw : 막은 접속을 남긴다(통과한 것까지 보려면 규칙마다 log 를 붙인다)
ufw logging low
ufw allow log 22/tcp

# AWS : VPC의 모든 접속을 S3에 남긴다
aws ec2 create-flow-logs --resource-type VPC --resource-ids vpc-EXAMPLE \\
  --traffic-type ALL --log-destination-type s3 --log-destination arn:aws:s3:::my-flow-logs""",
           "석 달에서 1년.", "누가 어디에 얼마나 보냈는지는 알아도 무엇을 보냈는지는 모릅니다.", "fire_log"),
    Source("dns", "DNS 서버", "Pi-hole을 빼면 대부분 꺼져 있습니다.",
           """# dnsmasq : /etc/dnsmasq.d/log.conf
log-queries=extra
log-facility=/var/log/dnsmasq.log

# Unbound : server: 아래에
log-queries: yes
log-replies: yes""",
           "석 달. 사람이 어디에 갔는지가 그대로 남으니, 함께 쓰는 사람에게 알리고 볼 사람을 정합니다.", "브라우저가 암호화된 DNS를 쓰면 남지 않습니다. 주소를 바로 적어 접속한 것도 보이지 않습니다.", "dns_log"),
    Source("proxy", "나가는 웹 프록시(Squid)", "처음부터 남지만 받은 크기만 적습니다. 얼마나 나갔는지는 알 수 없습니다.",
           """# /etc/squid/squid.conf : 보낸 크기까지 적는다
""" + FORMAT,
           "석 달. 사람이 어디에 갔는지가 남으니 알리고 볼 사람을 정합니다.", "HTTPS는 어디로 갔는지만 남습니다. 프록시를 거치지 않고 나갈 수 있으면 이 기록은 반쪽입니다. 방화벽에서 프록시만 나가게 합니다.", "proxy_log"),
    Source("csp", "CSP 위반 신고", "정책에 신고할 주소를 적어야 옵니다. 적지 않으면 브라우저가 막고도 아무 말을 하지 않습니다.",
           SETUP,
           "석 달. 페이지의 주소에 토큰이나 이름이 들어올 수 있으니 물음표 뒤는 지우고 남깁니다.", "누구나 지어낸 신고를 보낼 수 있습니다. 신고만 보고 정책을 저절로 고치게 하지 않습니다.", "csp_log"),
    Source("mail", "메일 서버", "Postfix와 Dovecot은 처음부터 남깁니다. 우분투는 4주쯤이면 지웁니다.",
           """# /etc/dovecot/conf.d/10-logging.conf : 어느 주소에서 왜 틀렸는지 적는다. 비밀번호는 적지 않는다
auth_verbose = yes
auth_verbose_passwords = no

# /etc/logrotate.d/rsyslog 의 rotate 4 → rotate 52 (weekly일 때 1년)""",
           "1년.", "메일의 제목과 내용, 읽은 메일이 무엇인지는 남지 않습니다. 회사 메일 서비스를 빌려 쓰면 그쪽 관리 화면의 기록을 봐야 합니다.", "mail_log"),
    Source("db", "데이터베이스", "PostgreSQL은 틀린 문장만 남기고, 누가 접속했는지는 켜야 남습니다. MySQL은 거의 남기지 않습니다.",
           """# postgresql.conf
log_connections = on
log_disconnections = on
log_line_prefix = '%m [%p] %u@%d %h '
log_statement = 'ddl'                  # 표를 만들고 지운 문장
log_min_duration_statement = 2000      # 2초 넘게 걸린 문장. 통째로 읽는 일이 걸린다
log_parameter_max_length = 0           # 문장에 넣은 값은 적지 않는다""",
           "석 달에서 1년.", "빨리 끝난 `SELECT`는 남지 않아, 무엇을 읽어 갔는지 모두 알 수는 없습니다. 모두 남기면(`all`) 개인정보가 기록에 쌓이고 느려집니다.", "db_log"),
    Source("aws", "AWS", "켜지 않아도 콘솔에서 90일 동안의 관리 활동은 보입니다. S3의 파일을 누가 내려받았는지는 남지 않습니다.",
           """aws cloudtrail create-trail --name all --s3-bucket-name my-trail-logs \\
  --is-multi-region-trail --enable-log-file-validation
aws cloudtrail start-logging --name all

# 중요한 저장소 하나는 파일을 읽고 쓴 일까지 (돈이 더 든다)
aws cloudtrail put-event-selectors --trail-name all --event-selectors \\
 '[{"ReadWriteType":"All","IncludeManagementEvents":true,"DataResources":[{"Type":"AWS::S3::Object","Values":["arn:aws:s3:::shop-private/"]}]}]'""",
           "1년. 기록을 모으는 저장소는 다른 계정에 두고 지우지 못하게 잠급니다.", "서버 안에서 한 일은 보이지 않습니다. 그것은 서버의 기록에 있습니다.", "cloud_log"),
    Source("github", "GitHub 조직", "처음부터 남고 180일 동안 보입니다. 코드를 내려받고 올린 일은 7일만 남습니다. 개인 계정에는 본인의 보안 기록만 있습니다.",
           """조직의 Settings → Logs → Audit log
  1. Settings 탭에서 주소(IP)를 보이게 켠다
  2. 석 달에 한 번 Export → JSON 으로 받아 둔다
  3. 사고가 의심되면 그날 바로 Export Git Events 도 받는다(7일이 지나면 사라진다)""",
           "내려받아 1년. 큰 회사용 요금제는 다른 저장소로 계속 보낼 수 있습니다.", "공개 저장소를 누가 내려받았는지는 남지 않습니다. 새어 나간 토큰으로 무엇을 읽었는지도 일부만 보입니다.", "audit_log"),
    Source("kube", "쿠버네티스", "직접 만든 클러스터는 꺼져 있습니다. EKS도 켜야 남습니다.",
           """# /etc/kubernetes/audit-policy.yaml
# API 서버에 --audit-policy-file, --audit-log-path, --audit-log-maxage=90 을 준다
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  # 비밀은 값이 남지 않게 누가 읽었는지만
  - level: Metadata
    resources: [{group: "", resources: ["secrets", "configmaps", "serviceaccounts/token"]}]
  # 권한과 파드는 무엇을 만들었는지까지
  - level: Request
    verbs: ["create", "update", "patch", "delete"]
    resources: [{group: "rbac.authorization.k8s.io"}, {group: "", resources: ["pods"]}, {group: "apps"}, {group: "batch"}]
  - level: Metadata""",
           "석 달에서 1년. 파드가 사라지면 파드 안의 기록도 사라지므로 앱의 기록은 따로 모읍니다.", "컨테이너 안에 들어간 뒤에 친 명령은 남지 않습니다. 들어간 사람과 시각만 남습니다.", "audit_log"),
]
KEYS = {s.key for s in SOURCES}

# 사고가 나면 묻게 되는 말 → 답해 줄 기록
QUESTIONS = [
    ("어떻게 들어왔나?", {"web": "공격 요청", "app": "로그인 성공과 실패", "linux": "SSH 로그인", "windows": "원격 로그인", "mail": "메일 계정 로그인", "aws": "콘솔과 열쇠의 사용", "github": "새 토큰과 앱", "kube": "이름 없는 요청"}),
    ("들어와서 무엇을 했나?", {"app": "바꾼 권한과 자료", "linux": "실행한 프로그램", "windows": "실행한 프로그램", "aws": "만들고 지운 자원", "github": "바꾼 설정", "kube": "만든 파드와 권한"}),
    ("어떤 자료를 봤나?", {"app": "누가 누구의 정보를 봤는지", "db": "오래 걸린 문장", "aws": "저장소의 파일(따로 켰을 때)", "github": "내려받은 저장소(7일)", "kube": "읽은 비밀"}),
    ("바깥으로 무엇이 나갔나?", {"wall": "어디로 얼마나", "dns": "찾아간 이름", "proxy": "접속한 곳과 보낸 크기", "web": "크게 나간 응답", "mail": "보낸 메일의 수", "csp": "막힌 요청이 가려던 곳"}),
    ("다시 들어올 길을 남겼나?", {"linux": "새 계정과 sudo", "windows": "새 계정", "aws": "새 열쇠와 사용자", "github": "배포 키와 소유자", "kube": "권한 연결", "app": "새 관리자"}),
]

ALWAYS = [
    ("시계를 맞춥니다", "기록끼리 1분만 어긋나도 순서를 알 수 없습니다. `timedatectl`에서 `System clock synchronized: yes`인지 보고, 시간대(UTC인지 한국인지)를 적어 둡니다."),
    ("다른 곳에도 보냅니다", "서버를 차지한 사람은 기록부터 지웁니다. 쓰기만 되고 지우지는 못하는 저장소나 다른 컴퓨터로 바로 보냅니다."),
    ("가끔 꺼내 읽어 봅니다", "켜 두었다고 믿었는데 비어 있는 일이 흔합니다. 일부러 비밀번호를 한 번 틀리고, 그 줄을 찾을 수 있는지 봅니다."),
    ("비밀은 적지 않습니다", "비밀번호, 토큰, 카드 번호가 기록에 남으면 기록이 새는 것이 곧 사고입니다."),
]


def choose(args):
    """고른 것. 아무것도 고르지 않으면 빈 집합."""
    return {key for key in args.getlist("h") if key in KEYS}


def coverage(have):
    """질문마다 (질문, 답해 줄 수 있는 기록, 더 켜면 좋은 기록)"""
    names = {s.key: s.name for s in SOURCES}
    return [(question, [(names[k], told) for k, told in found.items() if k in have], [(names[k], told) for k, told in found.items() if k not in have]) for question, found in QUESTIONS]


def as_text(picked, rows):
    lines = ["기록 준비 안내", ""]
    for s in picked:
        lines += [f"[{s.name}]", f"켜지 않으면: {s.plain}", "", s.setup, "", f"보관: {s.keep}", f"이 기록만으로 모르는 것: {s.blind}", ""]
    lines += ["사고가 나면 묻게 되는 말", *(f"- {q} " + (", ".join(f"{name}({told})" for name, told in yes) if yes else "답해 줄 기록이 없습니다.") for q, yes, _no in rows), ""]
    return "\n".join([*lines, "언제나 할 일", *(f"- {a}. {b}" for a, b in ALWAYS)]).replace("`", "") + "\n"


def register(app):
    @app.get("/logs/ready")
    def log_ready():
        have = choose(request.args)
        picked, rows = [s for s in SOURCES if s.key in have], coverage(have)
        if picked and request.args.get("format") == "txt":
            return as_text(picked, rows), 200, {"Content-Type": "text/plain; charset=utf-8", "Content-Disposition": "attachment; filename=log-ready.txt"}
        return render_template("log_ready.html", sources=SOURCES, have=have, picked=picked, rows=rows, always=ALWAYS, checked=CHECKED)
