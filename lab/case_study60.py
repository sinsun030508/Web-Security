"""사고 조사 연습의 예순 번째 사건: 개봉 전 예고편이 새어 나갔다. 공유 설정의 빈칸 하나가 편집실의 폴더를 손님 무선 랜까지 열어 두었다."""

SHARES = """\
==> /etc/samba/smb.conf <==
[global]
   workgroup = STUDIO
   server min protocol = SMB3
   server signing = mandatory
   map to guest = Never

[scripts]
   path = /srv/scripts
   valid users = @writers
   read only = no

==> /etc/exports <==
# 편집실의 컴퓨터 두 대
/srv/cut 192.168.0.21(rw,sync,no_subtree_check) 192.168.0.22 (rw,sync,no_subtree_check)
"""
MOUNTS = """\
May  3 09:02:11 film rpc.mountd[812]: authenticated mount request from 192.168.0.21:901 for /srv/cut (/srv/cut)
May  3 09:05:40 film rpc.mountd[812]: authenticated mount request from 192.168.0.22:744 for /srv/cut (/srv/cut)
May  3 13:18:26 film rpc.mountd[812]: refused mount request from 192.168.7.143 for /srv/scripts (/): not exported
May  3 13:19:02 film rpc.mountd[812]: authenticated mount request from 192.168.7.143:823 for /srv/cut (/srv/cut)
May  3 13:47:55 film rpc.mountd[812]: authenticated unmount request from 192.168.7.143:823 for /srv/cut (/srv/cut)
"""
LEASES = """\
받은 시각     주소            이름             무선 랜
05-03 08:51   192.168.0.21    edit-1           (유선)
05-03 08:55   192.168.0.22    edit-2           (유선)
05-03 12:58   192.168.7.140   Galaxy-S         studio-guest
05-03 13:11   192.168.7.143   mbp-visitor      studio-guest
05-03 15:30   192.168.7.150   iPad             studio-guest
"""
ACCESS = """\
2028-05-03 파일 서버의 접근 기록 (한국 시각)
시각      주소            UID    한 일      파일                             결과
13:19:20  192.168.7.143   0      목록 보기  /srv/cut                         됨
13:20:05  192.168.7.143   0      읽기       /srv/cut/trailer/final_v7.mov    거절 (65534로 바뀜)
13:21:33  192.168.7.143   1004   읽기       /srv/cut/trailer/final_v7.mov    됨 (3.1GB)
13:40:12  192.168.7.143   1004   쓰기       /srv/cut/trailer/readme.txt      됨
13:41:30  192.168.7.143   0      읽기       /srv/cut/contract/cast.pdf       거절 (65534로 바뀜)
13:42:02  192.168.7.143   1004   읽기       /srv/cut/contract/cast.pdf       거절
"""
OWNERS = """\
$ ls -ln /srv/cut/trailer /srv/cut/contract
/srv/cut/trailer:
-rw-r----- 1 1004 1500 3328599654 May  2 19:20 final_v7.mov
/srv/cut/contract:
-rw------- 1 1001 1001     482113 Apr 11 10:02 cast.pdf
$ getent passwd 1001 1004
seoyun:x:1001:1001::/home/seoyun:/bin/bash
dohyun:x:1004:1004::/home/dohyun:/bin/bash
"""
CLUES = [
    ("단서 1. 폴더를 붙인 기록", "예고편이 5월 3일 저녁에 인터넷에 올라왔습니다. 화면 구석의 번호로 편집실 서버의 final_v7.mov라는 것까지는 알았습니다. 그날 서버의 폴더를 붙인 컴퓨터는 셋입니다.", MOUNTS, ""),
    ("단서 2. 주소를 나누어 준 기록", "공유기가 어느 기기에 어떤 주소를 주었는지 적은 것입니다. studio-guest는 손님에게 알려 주는 무선 랜입니다.", LEASES, ""),
    ("단서 3. 파일을 읽은 기록", "UID는 붙인 쪽의 컴퓨터가 알려 준 번호입니다. 서버는 이 번호를 확인하지 않습니다.", ACCESS, ""),
    ("단서 4. 파일의 주인", "서버에서 본 파일의 주인과 권한입니다.", OWNERS, ""),
    ("단서 5. 공유 설정", "담당자는 편집실의 두 대에만 열었다고 말합니다.", SHARES, "share_tool"),
]
QUESTIONS = [
    ("예고편을 가져간 컴퓨터의 주소는?", ["192.168.7.143"], "단서 3에서 final_v7.mov를 읽는 데 성공한 줄을 보세요.", "편집실의 주소(192.168.0.x)가 아닙니다."),
    ("그 컴퓨터는 어느 무선 랜에 붙어 있었나요?", ["studio-guest", "손님 무선 랜", "손님용", "guest"], "단서 2에서 그 주소를 찾으세요.", "손님 무선 랜에서 파일 서버까지 길이 열려 있던 것도 잘못입니다. 설정이 틀렸어도 네트워크가 나뉘어 있었다면 닿지 못했습니다."),
    ("단서 5의 exports에서 뜻을 바꿔 버린 글자는 무엇인가요?", ["빈칸", "공백", "띄어쓰기", "스페이스", "space", "빈 칸"], "두 주소의 뒤를 견주어 보세요. `21`과 `22`의 뒤가 다릅니다.", "주소와 괄호가 떨어지면 괄호는 따로 읽혀 '모든 컴퓨터'에 적용됩니다. 정작 192.168.0.22는 읽기만 할 수 있게 되었습니다."),
    ("가져간 사람은 몇 번 UID인 척했나요?", ["1004"], "단서 3에서 거절된 뒤에 번호가 어떻게 바뀌었는지 보세요.", "목록에 파일 주인의 번호가 보이므로, 자기 노트북에 같은 번호의 계정을 만들면 됩니다. 암호는 필요 없습니다. NFS의 처음 방식은 번호를 그대로 믿습니다."),
    ("그 번호의 주인인 직원의 계정은?", ["dohyun"], "단서 4의 `getent` 결과를 보세요.", "이 기록만 보면 도현 님이 읽은 것처럼 보입니다. 주소까지 보아야 누명을 벗습니다."),
    ("root인 척했을 때 막아 준 것은 exports의 어떤 옵션인가요? (적지 않아도 켜져 있음)", ["root_squash", "루트 스쿼시"], "0번이 65534번으로 바뀌었습니다. 이것을 끄는 옵션은 `no_root_squash`입니다.", "root를 아무 힘도 없는 번호로 바꿉니다. 하지만 다른 번호는 바꾸지 않으므로 보통 직원인 척하는 것은 막지 못합니다."),
    ("출연 계약서(cast.pdf)는 새어 나갔나요? (예/아니요)", ["아니요", "아니오", "아니", "no"], "단서 3의 마지막 두 줄을 보세요.", "주인(1001)만 읽는 파일이었고 1001번인 척은 하지 않았습니다. 해 보았다면 열렸습니다. 운이 좋았을 뿐입니다."),
]
STORY = [("그전 언젠가", "편집실에 컴퓨터를 한 대 더 들이면서 exports에 주소를 더하다가 빈칸을 넣습니다. 두 번째 컴퓨터에서 저장이 안 된다는 말이 있었지만 넘어갔습니다."), ("5월 3일 13:11", "회의하러 온 손님의 노트북이 손님 무선 랜에 붙습니다."), ("13:19", "파일 서버의 폴더를 붙입니다. 비밀번호를 묻지 않습니다."), ("13:20", "root인 척하지만 거절됩니다."),
         ("13:21", "파일 주인의 번호인 척해서 예고편을 받아 갑니다."), ("13:47", "폴더를 떼고 나갑니다."), ("저녁", "예고편이 인터넷에 올라옵니다.")]
TODO = ["빈칸을 지우고 `sudo exportfs -rav`를 한 뒤 `sudo exportfs -v`에 `<world>`가 없는지 봅니다.", "손님 무선 랜에서 안쪽 네트워크로 가는 길을 막습니다. 방화벽에서 2049번과 445번 포트를 편집실의 주소에만 엽니다.", "그날 회의에 온 사람과 노트북의 이름을 확인합니다. 기기 이름은 바꿀 수 있으니 출입 기록과 함께 봅니다.",
        "남기고 간 readme.txt는 열지 말고 사본을 남깁니다.", "예고편처럼 새면 안 되는 것은 사람을 확인하는 방식(`sec=krb5p`)이나 `valid users`를 적은 Samba로 옮깁니다.", "'한 대만 저장이 안 된다'는 말처럼 이상한 일은 까닭을 끝까지 찾습니다. 이번에는 그것이 유일한 신호였습니다."]
