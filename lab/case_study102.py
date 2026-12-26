"""사고 조사 연습의 백두 번째 사건: 컴퓨터실을 네트워크로 켜 주는 서버가 나눠 줄 폴더를 정하지 않아, TFTP로 서버의 시험지까지 내주었다."""

TALK = """\
2029-01-15 08:50  컴퓨터실의 서버와 실기 시험지

정보 선생님 해솔
  "금요일에 볼 실기 시험지가 어제 단체 대화방에 올라왔어요. 아직 인쇄도 안 했고,
   제 컴퓨터와 컴퓨터실 서버의 /srv/exam 폴더에만 있어요."

서버를 돌보는 나루
  "그 서버에 SSH로 들어올 수 있는 사람은 저뿐이고, 들어온 기록도 제 것뿐이에요.
   웹 서버도 공유 폴더도 없어요. 학생 컴퓨터를 네트워크로 켜 주는 일만 해요.
   지난주에 부팅이 안 돼서 dnsmasq 설정을 조금 줄였고, 그 뒤로 잘 돼요."

서버의 폴더 (나루가 보내 준 ls -l)
  -rw-r--r-- 1 root   root    948112  /srv/tftp/pxelinux.0
  -rw-r--r-- 1 haesol haesol  231540  /srv/exam/2029-practical.pdf
  -rw------- 1 haesol haesol   40122  /srv/exam/answers.xlsx
"""
CONF = """\
# /etc/dnsmasq.conf  컴퓨터실의 이름, 주소, 부팅
interface=eth1
domain-needed
bogus-priv
stop-dns-rebind
server=192.168.20.1
dhcp-range=192.168.20.100,192.168.20.180,8h
dhcp-name-match=set:wpad-ignore,wpad
dhcp-ignore-names=tag:wpad-ignore
dhcp-boot=/srv/tftp/pxelinux.0
enable-tftp
# tftp-root=/srv/tftp
# tftp-secure
"""
LOG = """\
# dnsmasq의 기록 가운데 TFTP (1월 12일)
09:02:11 dnsmasq-tftp[733]: sent /srv/tftp/pxelinux.0 to 192.168.20.112
09:02:14 dnsmasq-tftp[733]: sent /srv/tftp/pxelinux.0 to 192.168.20.131
12:41:08 dnsmasq-tftp[733]: sent /etc/passwd to 192.168.20.131
12:42:30 dnsmasq-tftp[733]: cannot access /etc/shadow: Permission denied
12:47:55 dnsmasq-tftp[733]: file /srv/exam/exam.pdf not found for 192.168.20.131
12:49:20 dnsmasq-tftp[733]: sent /srv/exam/2029-practical.pdf to 192.168.20.131
12:50:02 dnsmasq-tftp[733]: file /srv/exam/2029-answers.pdf not found for 192.168.20.131

# 같은 날 서버가 나눠 준 주소
12:38:51 dnsmasq-dhcp[733]: DHCPACK(eth1) 192.168.20.131 02:00:5e:10:00:31 lab-pc-31
"""
CLUES = [
    ("단서 1. 두 사람의 말과 서버의 폴더", "로그인한 사람도 없고 웹 서버도 없다고 합니다.", TALK, ""),
    ("단서 2. 서버의 dnsmasq 설정", "지난주에 줄였다는 설정입니다.", CONF, "nameserver_tool"),
    ("단서 3. 파일을 보낸 기록", "부팅할 때 쓰는 TFTP도 dnsmasq가 맡습니다.", LOG, ""),
]
QUESTIONS = [
    ("시험지를 서버 밖으로 내보낸 프로토콜의 이름은 무엇인가요?", ["TFTP", "tftp"], "단서 3의 줄마다 프로그램 이름 뒤에 적혀 있습니다.", "TFTP입니다. 네트워크로 컴퓨터를 켤 때 쓰는 아주 단순한 파일 전송이라 로그인이라는 것이 없습니다. SSH의 기록에는 남을 일이 없었습니다."),
    ("지난주에 설정에서 빠져, 서버의 모든 폴더가 열리게 만든 설정의 이름은 무엇인가요?", ["tftp-root", "tftp-root=/srv/tftp"], "단서 2를 도구에 넣어 보세요. 주석이 된 줄 가운데 하나입니다.", "`tftp-root`입니다. 적지 않으면 나눠 줄 폴더가 정해지지 않아, 경로만 알면 서버의 어느 파일이든 달라고 할 수 있습니다."),
    ("시험지를 받아 간 기계의 주소는 무엇인가요?", ["192.168.20.131", "lab-pc-31"], "`sent`로 시작하는 줄 가운데 시험지가 든 것을 보세요.", "`192.168.20.131`입니다. 점심시간에 주소를 새로 받은 `lab-pc-31`로 보입니다. 다만 이름과 MAC 주소는 기계가 스스로 말하는 값이고, 그때 앉은 사람이 누구인지는 이 기록으로 알 수 없습니다."),
    ("정답이 든 `answers.xlsx`는 이름을 알아도 받을 수 없었습니다. 막아 준 것은 파일의 무엇인가요?", ["권한", "파일 권한", "퍼미션", "권한 600", "600", "-rw-------"], "단서 1의 맨 앞 칸에서 시험지와 정답의 다른 점을 보세요.", "권한입니다. dnsmasq는 낮은 계정으로 바꿔 돌기 때문에 다른 사람도 읽을 수 있는 파일만 보냅니다. `/etc/shadow`를 보내지 못한 까닭도 같습니다. 이 기록에는 정답 파일의 이름을 물은 줄이 없습니다."),
    ("`tftp-root`를 다시 적은 뒤에도 바뀌지 않는 것은 무엇인가요? 1: 이미 나간 시험지, 2: 서버의 다른 폴더가 열린 상태. 번호로 적으세요.", ["1", "1번", "시험지", "이미 나간 시험지"], "설정은 앞으로 올 요청에만 듣습니다.", "1번입니다. 구멍은 한 줄로 막히지만 시험지는 새로 내야 합니다. `/etc/passwd`에 적힌 계정 이름도 나갔으므로, 그 이름으로 하는 로그인 시도를 살펴봅니다."),
]
STORY = [("1월 첫 주", "부팅이 되지 않자 나루가 `tftp-root`와 `tftp-secure`를 주석으로 바꾸고, 부팅 파일을 전체 경로로 적습니다. 부팅은 됩니다."), ("1월 12일 12:41", "`lab-pc-31`에서 누군가 `/etc/passwd`를 달라고 해 봅니다. 서버가 보내 줍니다."),
         ("12:42", "비밀번호가 든 `/etc/shadow`는 권한 때문에 받지 못합니다."), ("12:49", "폴더와 이름을 바꿔 보다가 `/srv/exam/2029-practical.pdf`를 받습니다."), ("1월 14일", "시험지가 단체 대화방에 올라옵니다.")]
TODO = ["`tftp-root=/srv/tftp`를 되살리고, 부팅 파일의 이름을 그 폴더에서 시작하게(`dhcp-boot=pxelinux.0`) 고칩니다.", "`tftp-secure`를 켜면 dnsmasq를 돌리는 계정이 가진 파일만 보냅니다. 지난주에 부팅이 안 된 까닭은 부팅 파일의 주인이 root였기 때문일 수 있으니, 주인을 바꾸고 켜 봅니다.",
        "시험지를 새로 냅니다.", "시험지처럼 감출 파일은 부팅 서버에 두지 않고, 두어야 하면 다른 계정이 읽지 못하게 합니다.", "12일 전의 기록에서도 `/srv/tftp` 밖의 파일을 보낸 줄이 있는지 찾습니다."]
