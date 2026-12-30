"""사고 조사 연습의 마흔다섯 번째 사건: 비밀번호 로그인을 껐다고 믿었지만, 먼저 읽히는 다른 설정 파일이 켜 두고 있었다."""

THIEF, STAFF, USER, TABLE = "203.0.113.151", "198.51.100.12", "intern", "patients"


def _login():
    rows, say = [], lambda at, pid, text: rows.append(f"Jan {at} clinic1 {f'sshd[{pid}]' if pid else 'sudo'}: {text}")
    key = "ssh2: ED25519 SHA256:cHJhY3RpY2UtY2xpbmljLWtleS1vbmx5"
    say("14 09:02:11", 3101, f"Accepted publickey for yuna from {STAFF} port 50811 {key}")
    say("14 09:20:47", 0, "    yuna : TTY=pts/0 ; PWD=/home/yuna ; USER=root ; COMMAND=/usr/bin/nano /etc/ssh/sshd_config")
    say("14 09:22:05", 0, "    yuna : TTY=pts/0 ; PWD=/home/yuna ; USER=root ; COMMAND=/usr/bin/systemctl restart ssh")
    for n, who in enumerate(["root", "admin", "test", "ubuntu", "doctor", USER] * 5):
        say(f"16 03:{10 + n // 12:02d}:{n % 12 * 5:02d}", 4200 + n, f"Failed password for {'' if who in ('root', USER) else 'invalid user '}{who} from {THIEF} port {42000 + n} ssh2")
    say("16 03:12:34", 4240, f"Accepted password for {USER} from {THIEF} port 42100 ssh2")
    say("17 09:01:30", 4611, f"Accepted publickey for yuna from {STAFF} port 50902 {key}")
    return "\n".join(rows) + "\n"


LOGIN = _login()
CONF = """\
# sudo cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 로 읽는 순서대로 이어 붙인 것

# ---- /etc/ssh/sshd_config.d/50-cloud-init.conf ----
PasswordAuthentication yes

# ---- /etc/ssh/sshd_config ----
Port 22
PermitRootLogin no
PubkeyAuthentication yes

# 1월 14일 유나: 비밀번호 로그인을 끔
PasswordAuthentication no

UsePAM yes
Subsystem sftp /usr/lib/openssh/sftp-server
"""
HBA = """\
# 종류  데이터베이스  사용자  주소            방법
local   all           all                     peer
host    clinic        clinic   10.0.0.20/32    scram-sha-256
# 백업 프로그램이 비밀번호를 물어봐서 바꿈
host    all           all      127.0.0.1/32    trust
"""
SQL = """\
2028-01-16 03:00:02.114 KST [1201] clinic@clinic 10.0.0.20 LOG:  statement: SELECT id, starts_at FROM visits WHERE starts_at::date = '2028-01-16'
2028-01-16 03:15:41.502 KST [1288] postgres@clinic 127.0.0.1 LOG:  statement: SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'
2028-01-16 03:16:20.877 KST [1288] postgres@clinic 127.0.0.1 LOG:  statement: COPY patients TO STDOUT WITH CSV HEADER
2028-01-16 09:00:02.093 KST [1410] clinic@clinic 10.0.0.20 LOG:  statement: SELECT id, starts_at FROM visits WHERE starts_at::date = '2028-01-16'
"""
CLUES = [
    ("단서 1. 서버의 로그인 기록", f"예약을 받는 서버입니다. `yuna`는 서버를 맡은 직원이고 자리는 {STAFF}입니다. `{USER}`은 지난여름에 다녀간 실습생의 계정입니다.", LOGIN, "login_log"),
    ("단서 2. SSH 설정", "sshd가 읽는 순서대로 이어 붙였습니다. 유나는 아래쪽 파일만 고쳤습니다.", CONF, "code_checker"),
    ("단서 3. 데이터베이스의 접속 규칙", "같은 서버에 있는 PostgreSQL의 `pg_hba.conf`입니다.", HBA, "code_checker"),
    ("단서 4. 데이터베이스의 기록", "그 새벽의 기록입니다.", SQL, "db_log"),
]
QUESTIONS = [
    ("공격자의 주소는?", [THIEF], "단서 1에서 여러 이름으로 거듭 틀린 주소를 찾으세요.", "3분도 걸리지 않았습니다."),
    ("공격자가 들어온 계정은?", [USER], "그 주소로 `Accepted`가 적힌 줄을 보세요.", "반년 전에 끝난 계정입니다. 떠난 사람의 계정을 그날 잠갔다면 맞힐 비밀번호가 없었습니다."),
    ("진짜로 쓰인 설정은 단서 2의 몇 번째 줄인가요?", ["4", "4행", "4번째"], "`PasswordAuthentication`이 두 번 나옵니다. sshd는 어느 쪽을 쓸까요?", "sshd는 먼저 나온 값을 씁니다. 서버를 처음 만들 때 생긴 파일이 켜 두었고, 12행은 읽히지만 쓰이지 않았습니다."),
    ("진짜로 쓰이는 값을 보여 주는 sshd의 옵션은? (빼기표와 한 글자)", ["-T", "T", "sshd -T", "sudo sshd -T"], "단서 2를 도구에 넣으면 확인하는 명령이 나옵니다.", "파일을 고친 뒤에는 파일이 아니라 결과를 봅니다. 다른 컴퓨터에서 `ssh -o PubkeyAuthentication=no`로 들어가 보는 것도 좋습니다."),
    ("실습생 계정으로 데이터베이스 관리자가 될 수 있었던 줄은 단서 3의 몇 번째 줄인가요?", ["5", "5행", "5번째"], "비밀번호를 확인하지 않는 방법을 찾으세요.", "`trust`는 묻지 않는다는 뜻입니다. 서버에 들어온 사람은 누구나 `psql -h 127.0.0.1 -U postgres`로 관리자가 됩니다."),
    ("공격자가 통째로 내려받은 표는?", [TABLE], "단서 4에서 `COPY`를 찾으세요.", "환자의 이름과 연락처, 진료 내용이 든 표입니다."),
]
STORY = [("1월 14일 09:20", "유나가 `sshd_config`에서 비밀번호 로그인을 끄고 SSH를 다시 켭니다. 다른 파일이 이미 켜 둔 것은 모릅니다."), ("1월 16일 03:10", "공격자가 흔한 이름으로 비밀번호를 맞혀 봅니다."), ("03:12", "실습생의 계정으로 들어옵니다."),
         ("03:15", "비밀번호 없이 데이터베이스의 관리자로 접속합니다."), ("03:16", "환자의 표를 통째로 내려받습니다."), ("1월 17일 월요일", "유나가 출근해 로그인 기록에서 낯선 주소를 봅니다.")]
TODO = ["`50-cloud-init.conf`의 줄을 `no`로 바꾸고 `sudo sshd -T | grep -i passwordauthentication`으로 확인합니다.", "실습생의 계정을 잠그고, 떠난 사람의 계정이 더 있는지 계정 목록에서 찾습니다.", "`pg_hba.conf`의 `trust`를 `scram-sha-256`으로 바꾸고, 백업 프로그램의 비밀번호는 `~/.pgpass`(권한 600)에 둡니다.",
        "공격자가 남긴 키, 예약 작업, 새 계정이 있는지 봅니다.", "데이터베이스의 관리자는 서버에서 명령도 실행할 수 있으니, 서버를 새로 만들지 판단합니다.", "진료 내용은 민감한 정보입니다. 환자에게 알리고 신고 기한을 바로 확인합니다."]
