"""사고 조사 연습의 쉰일곱 번째 사건: 나간 직원이 남의 VPN 주소를 제 열쇠에 옮겨 달았다. 파일 서버의 기록에는 아무 잘못 없는 직원의 주소가 남았다."""

from lab.vpn_tool import made, shared

MINJI, EXTRA, SORA = shared("case57 minji"), shared("case57 extra"), shared("case57 sora")
HOME, THIEF, ADDRESS = "203.0.113.20", "198.51.100.44", "10.8.0.7"
FILES = f"""\
파일 서버의 기록 (한국 시각)
2028-04-17 09:41:10  {ADDRESS}   읽음    /영업/4월 견적.xlsx
2028-04-17 11:20:55  10.8.0.9   읽음    /공지/휴가 신청서.docx
2028-04-17 22:14:31  {ADDRESS}   읽음    /계약/2028/거래처 계약서 모음.zip
2028-04-17 22:16:02  {ADDRESS}   읽음    /계약/2028/단가표.xlsx
2028-04-17 22:19:47  {ADDRESS}   읽음    /인사/급여 대장.xlsx
"""
CONF = f"""\
==> /etc/wireguard/wg0.conf <==
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = {made('case57 server')}

[Peer]
# 이민지, 노트북
PublicKey = {MINJI}
AllowedIPs = {ADDRESS}/32

[Peer]
# 최소라, 노트북
PublicKey = {SORA}
AllowedIPs = 10.8.0.9/32

==> wg show, 2028-04-18 10:05 <==
interface: wg0
  public key: {shared('case57 server')}
  private key: (hidden)
  listening port: 51820

peer: {MINJI}
  endpoint: {HOME}:51123
  allowed ips: (none)
  latest handshake: 41 seconds ago
  transfer: 88.21 MiB received, 214.40 MiB sent

peer: {SORA}
  endpoint: 203.0.113.61:40870
  allowed ips: 10.8.0.9/32
  latest handshake: 1 minute, 52 seconds ago
  transfer: 9.02 MiB received, 31.77 MiB sent

peer: {EXTRA}
  endpoint: {THIEF}:40112
  allowed ips: {ADDRESS}/32
  latest handshake: 11 hours, 40 minutes, 8 seconds ago
  transfer: 2.31 MiB received, 1.02 GiB sent
"""
LOGIN = f"""\
Apr 17 09:12:40 vpn sshd[701]: Accepted publickey for sora from 203.0.113.61 port 50110 ssh2: ED25519 SHA256:3xT0bq0iQf9w4b1Zx6m2Gk7Vh8yRr5cNn1uLJpKQd2E
Apr 17 21:58:03 vpn sshd[1190]: Failed password for taeo from {THIEF} port 40210 ssh2
Apr 17 21:58:19 vpn sshd[1190]: Accepted password for taeo from {THIEF} port 40210 ssh2
Apr 17 22:03:26 vpn sudo[1204]:     taeo : TTY=pts/0 ; PWD=/home/taeo ; USER=root ; COMMAND=/usr/bin/wg show
Apr 17 22:07:45 vpn sudo[1211]:     taeo : TTY=pts/0 ; PWD=/home/taeo ; USER=root ; COMMAND=/usr/bin/wg set wg0 peer {EXTRA} allowed-ips {ADDRESS}/32
Apr 17 22:08:02 vpn sudo[1215]:     taeo : TTY=pts/0 ; PWD=/home/taeo ; USER=root ; COMMAND=/usr/bin/tee /etc/sudoers.d/90-sync
"""
ASKED = """\
사내 메신저, 4월 18일
09:02  이민지   아침부터 VPN은 연결됐다고 나오는데 파일 서버가 안 열려요. 껐다 켜도 똑같아요.
09:10  최소라   저는 되는데요?
09:31  이민지   어젯밤엔 노트북을 꺼 두고 잤어요. 오늘 처음 켰어요.

인사팀의 명단
김태오  전산 담당  2028-03-31 퇴사
이민지  영업
최소라  전산 담당 (4월 1일부터)
"""
CLUES = [
    ("단서 1. 파일 서버의 기록", f"파일 서버는 사람의 이름이 아니라 VPN의 주소만 적습니다. 주소표에는 `{ADDRESS}`이 이민지 님의 노트북이라고 적혀 있습니다.", FILES, ""),
    ("단서 2. VPN 서버의 설정과 지금 상태", "최소라 님이 18일 아침에 뽑았습니다. 앞은 설정 파일이고 뒤는 지금 돌고 있는 상태입니다.", CONF, "vpn_tool"),
    ("단서 3. VPN 서버의 로그인 기록", "한국 시각입니다.", LOGIN, "login_log"),
    ("단서 4. 메신저와 명단", "", ASKED, ""),
]
QUESTIONS = [
    ("17일 밤 계약서를 읽은 VPN 주소는?", [ADDRESS], "단서 1에서 22시 뒤의 줄을 보세요.", "주소표만 보면 이민지 님입니다. 하지만 이 주소는 VPN 서버가 열쇠에 붙여 준 것이고, 붙이는 곳은 언제든 바꿀 수 있습니다."),
    ("18일 아침, 그 주소를 가진 사용자의 열쇠는? 앞 네 글자만 적어도 됩니다.", [EXTRA, EXTRA[:4]], "단서 2의 뒤쪽, 지금 상태에서 `allowed ips`를 보세요.", "설정 파일에는 없는 열쇠입니다. `wg set`으로 바로 넣은 것은 파일에 남지 않아서, 파일만 보면 아무 이상이 없습니다."),
    ("이민지 님의 열쇠에 지금 붙어 있는 주소는? (없으면 '없음')", ["없음", "none", "(none)"], "단서 2에서 이민지 님의 열쇠를 찾아 지금 상태를 보세요.", "주소 하나는 한 열쇠만 가집니다. 다른 열쇠에 주면 앞의 것은 빼앗깁니다. 이민지 님의 VPN이 연결만 되고 아무 데도 닿지 않은 까닭입니다."),
    ("주소를 옮겨 단 시각은? (시:분)", ["22:07", "22시 7분", "22:07:45", "오후 10:07"], "단서 3에서 `wg set`을 찾으세요.", "7분 뒤에 계약서를 읽었습니다. 이민지 님의 노트북은 그때 꺼져 있었습니다."),
    ("그 명령을 친 계정은?", ["taeo", "김태오"], "단서 3의 `sudo` 줄에서 사람의 이름을 보세요.", "김태오 님의 계정입니다. 본인이 한 일인지, 비밀번호를 얻은 다른 사람인지는 이 기록만으로 알 수 없습니다."),
    ("그 계정은 언제 막았어야 했나요? (월-일)", ["03-31", "3월 31일", "3-31", "3/31", "2028-03-31"], "단서 4의 명단을 보세요.", "퇴사한 지 17일이 지났는데 계정, 비밀번호 로그인, 관리자 권한이 모두 살아 있었습니다."),
    ("그 사람이 들어온 바깥의 IP 주소는?", [THIEF], "단서 2의 `endpoint`와 단서 3의 `from`이 같은 곳을 찾으세요.", "로그인한 곳과 VPN에 붙은 곳이 같습니다. 두 기록이 서로를 뒷받침합니다."),
]
STORY = [("3월 31일", "전산 담당 김태오 님이 회사를 나갑니다. VPN 설정에서는 지웠지만 VPN 서버의 계정은 그대로 둡니다."), ("4월 17일 21:58", "그 계정으로 VPN 서버에 들어옵니다."), ("22:03", "누가 접속하지 않았는지 목록을 봅니다."),
         ("22:07", "새 열쇠에 이민지 님의 주소를 붙입니다. 파일에는 남기지 않습니다."), ("22:14", "이민지 님의 주소로 파일 서버에서 계약서와 급여 대장을 읽습니다."), ("18일 09:02", "이민지 님의 노트북이 연결은 되지만 아무 데도 닿지 않습니다."), ("10:05", "최소라 님이 `wg show`에서 모르는 열쇠를 봅니다.")]
TODO = ["모르는 열쇠를 `wg set wg0 peer 열쇠 remove`로 끊고, 끊기 전의 상태를 저장해 둡니다.", "`taeo` 계정을 잠그고 `/etc/sudoers.d/90-sync`에 무엇을 적었는지 봅니다. 다시 들어올 길일 수 있습니다.", "읽힌 파일의 목록을 만들고, 급여 대장에는 개인정보가 있으니 신고할 일인지 확인합니다.", "이민지 님에게 의심이 풀렸다고 분명히 알립니다.",
        "퇴사하는 날 닫을 것의 목록에 VPN의 열쇠뿐 아니라 VPN 서버의 계정도 넣습니다.", "파일 서버가 주소가 아니라 사람의 로그인으로 확인하게 합니다. VPN의 주소는 어디서 왔는지일 뿐 누구인지가 아닙니다.", "하루에 한 번 `wg show`와 설정 파일을 견주어 다르면 알립니다."]
