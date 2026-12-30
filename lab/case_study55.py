"""사고 조사 연습의 쉰다섯 번째 사건: 서버의 지문이 바뀌었다는 경고를 지우고 접속했다. 가운데에서 비밀번호를 받아 간 사람이 그날 밤 진짜 서버에 들어왔다."""

from lab.ssh_tool import made_key, mark_of

CAFE, OFFICE, THIEF = "203.0.113.90", "192.0.2.20", "198.51.100.205"
REAL, FAKE, KEY = made_key("studio real host"), made_key("studio fake host"), made_key("haru laptop")
TERMINAL = f"""\
haru@laptop:~$ ssh haru@files.studio.example
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!
The fingerprint for the ED25519 key sent by the remote host is
{mark_of(FAKE)}.
Host key verification failed.
haru@laptop:~$ ssh-keygen -R files.studio.example
haru@laptop:~$ ssh haru@files.studio.example
The authenticity of host 'files.studio.example' can't be established.
Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
haru@files.studio.example's password:
Welcome to files
"""
HOSTS = f"""\
github.example {made_key('github host')}
files.studio.example {FAKE}
files.studio.example {REAL}
"""
CHECK = f"""\
256 {mark_of(REAL)} root@files (ED25519)
"""
LOGIN = f"""\
Apr  7 10:12:09 files sshd[810]: Accepted publickey for miso from {OFFICE} port 50121 ssh2: ED25519 {mark_of(made_key('miso'))}
Apr  8 14:26:31 files sshd[1204]: Accepted password for haru from {CAFE} port 49711 ssh2
Apr  8 23:51:07 files sshd[1388]: Accepted password for haru from {THIEF} port 39120 ssh2
Apr  8 23:58:44 files sudo[1402]:     haru : TTY=pts/0 ; PWD=/srv/works ; USER=root ; COMMAND=/usr/sbin/useradd -m -G sudo render
Apr  8 23:58:44 files useradd[1405]: new user: name=render, UID=1004, GID=1004, home=/home/render, shell=/bin/sh, from=/dev/pts/0
Apr  8 23:58:44 files useradd[1405]: add 'render' to group 'sudo'
Apr  9 03:20:15 files sshd[1467]: Accepted password for render from {THIEF} port 39566 ssh2
Apr 10 09:03:50 files sshd[1533]: Accepted publickey for miso from {OFFICE} port 50388 ssh2: ED25519 {mark_of(made_key('miso'))}
"""
CLUES = [
    ("단서 1. 하루 님의 터미널", "4월 8일 토요일 오후, 카페의 무선 인터넷에서 접속한 화면입니다. 들어간 뒤에는 평소와 똑같이 일했다고 합니다.", TERMINAL, ""),
    ("단서 2. 하루 님 노트북의 known_hosts", "4월 10일에 복사했습니다. 그날 아침 사무실에서 또 경고가 떠서, `ssh-keyscan files.studio.example >> ~/.ssh/known_hosts`를 쳤더니 사라졌다고 합니다.", HOSTS, "ssh_tool"),
    ("단서 3. 서버에서 직접 뽑은 지문", "서버가 있는 방에 가서 모니터를 붙이고 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`을 쳤습니다. 서버의 열쇠는 3년 동안 바꾼 적이 없습니다.", CHECK, ""),
    ("단서 4. 서버의 로그인 기록", f"사무실은 `{OFFICE}`, 카페는 `{CAFE}`입니다. 하루 님은 8일 저녁부터는 접속하지 않았다고 합니다.", LOGIN, "login_log"),
]
QUESTIONS = [
    ("카페에서 처음 응답한 것은 진짜 서버였나요? (예 / 아니요)", ["아니요", "아니오", "아니"], "단서 1의 지문을 단서 3의 지문과 맞춰 보세요.", "지문이 다릅니다. 서버의 열쇠를 바꾼 적이 없으니, 다른 컴퓨터가 서버인 척 대답한 것입니다. 앞 글자 몇 개만 보지 말고 끝까지 견주어야 합니다."),
    ("그 경고를 없애려고 하루 님이 친 명령은? 그대로 적으세요.", ["ssh-keygen -R files.studio.example", "ssh-keygen -R"], "단서 1에서 경고 바로 다음에 친 줄입니다.", "인터넷에서 찾으면 가장 먼저 나오는 해결 방법입니다. 서버를 새로 설치했을 때는 맞지만, 까닭을 모를 때 치면 경보기를 떼는 것과 같습니다."),
    ("단서 2에서 가짜 서버의 지문이 적힌 것은 몇 번째 줄인가요?", ["2", "2번째", "2행", "2번째 줄"], "단서 2를 도구로 살펴보면 줄마다 지문을 계산해 줍니다. 단서 1의 지문과 같은 것을 찾으세요.", "이 줄이 남아 있으면 다음에 가짜 서버가 나와도 경고가 뜨지 않습니다. 두 줄이 다 있어서 진짜와 가짜를 모두 믿는 상태입니다."),
    ("빼앗긴 비밀번호로 밤에 들어온 IP 주소는?", [THIEF], "단서 4에서 하루 님이 접속하지 않았다고 한 시각을 보세요.", "비밀번호를 한 번도 틀리지 않았습니다. 가짜 서버가 하루 님이 친 것을 그대로 받아 적었기 때문입니다."),
    ("그 사람이 다시 들어오려고 만든 계정의 이름은?", ["render"], "단서 4에서 `sudo`로 한 일을 보세요.", "영상을 만드는 회사에 있을 법한 이름을 골랐습니다. 하루 님의 비밀번호를 바꿔도 이 계정으로 들어옵니다."),
    ("그 계정으로 처음 들어온 시각은? (월-일 시:분)", ["04-09 03:20", "4월 9일 03:20", "4/9 03:20", "4-9 03:20", "2028-04-09 03:20"], "단서 4에서 그 이름의 `Accepted`를 찾으세요.", "만든 지 세 시간 반 뒤입니다. 이 뒤에 한 일은 하루 님의 계정이 아니라 이 이름으로 찾아야 합니다."),
    ("하루 님도 미소 님처럼 들어왔다면 가짜 서버가 받아 간 것을 다시 쓸 수 없었습니다. 미소 님의 로그인 방법은? (비밀번호 / 열쇠)", ["열쇠", "publickey", "공개 열쇠", "SSH 열쇠", "키"], "단서 4의 `Accepted` 뒤에 적힌 말을 견주세요.", "열쇠로 들어갈 때는 비밀이 건너가지 않고, 접속마다 다른 서명을 보냅니다. 가짜 서버가 그 서명을 진짜 서버에 다시 보내도 맞지 않습니다."),
]
STORY = [("8일 14:20", "카페의 무선 인터넷에 있던 누군가가 서버의 이름을 물으면 자기 주소를 알려 주게 해 둡니다."), ("14:25", "ssh가 지문이 다르다며 멈춥니다. 하루 님은 전에도 본 경고라고 생각하고 옛 줄을 지웁니다."),
         ("14:26", "가짜 서버는 받은 비밀번호로 진짜 서버에 들어가고, 오가는 것을 그대로 전해 줍니다. 하루 님에게는 평소와 똑같아 보입니다."), ("23:51", "받아 둔 비밀번호로 진짜 서버에 들어옵니다."), ("23:58", "관리자 계정을 하나 만듭니다."), ("10일 아침", "미소 님이 모르는 계정을 발견합니다.")]
TODO = ["`render` 계정을 잠그고, 그 계정과 하루 님의 계정이 8일 밤부터 한 일을 모두 찾습니다. 관리자였으므로 서버를 새로 만드는 것이 안전합니다.", "하루 님의 비밀번호를 바꾸고, 같은 비밀번호를 쓰는 다른 곳도 바꿉니다.", "모든 노트북의 `known_hosts`에서 가짜 지문을 지우고 진짜 지문을 적어 나눠 줍니다.",
        "비밀번호 로그인을 끄고 열쇠로만 들어오게 합니다.", "서버의 지문을 직원이 볼 수 있는 곳에 적어 둡니다. 견줄 것이 있어야 경고가 떴을 때 확인할 수 있습니다.", "바깥에서는 회사의 VPN을 거쳐 접속하고, 지문이 바뀌었다는 경고가 뜨면 멈추고 묻기로 정합니다."]
