"""사고 조사 연습의 쉰여덟 번째 사건: 같은 구멍으로 두 서버에 들어왔는데 한 대만 모두 빼앗겼다. 달랐던 것은 서비스에 덧붙인 파일 하나였다."""

UNIT = """\
[Unit]
Description=Ticket web
After=network.target

[Service]
User=ticket
Group=ticket
WorkingDirectory=/srv/ticket
EnvironmentFile=/etc/ticket/ticket.env
ExecStart=/usr/bin/node /srv/ticket/server.js
Restart=always
StateDirectory=ticket
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
"""
EAST = "# /etc/systemd/system/ticket.service\n" + UNIT + """
# /etc/systemd/system/ticket.service.d/90-export.conf
# 2028-02-11 보고서를 /home/share에 저장하지 못해서 잠깐 품. 다음 주에 되돌릴 것
[Service]
User=root
ProtectHome=no
ProtectSystem=no
CapabilityBoundingSet=~
"""
WEST = "# /etc/systemd/system/ticket.service\n" + UNIT
EAST_SAID = """\
east 서버, 2028-04-22 (한국 시각)
23:40:08  보낸 명령  id
23:40:08  답         uid=0(root) gid=0(root) groups=0(root)
23:41:30  보낸 명령  ls /home
23:41:30  답         gaeun  jisoo  share
23:42:11  보낸 명령  cat /home/gaeun/.ssh/id_ed25519
23:42:11  답         (비밀 열쇠의 내용. 가려 둠)
23:44:52  보낸 명령  cp /tmp/.k /usr/local/bin/ticket-sync
23:44:52  답         (없음)
23:45:20  보낸 명령  systemctl enable --now ticket-sync
23:45:21  답         Created symlink /etc/systemd/system/multi-user.target.wants/ticket-sync.service
"""
WEST_SAID = """\
west 서버, 2028-04-22 (한국 시각)
23:51:16  보낸 명령  id
23:51:16  답         uid=998(ticket) gid=998(ticket) groups=998(ticket)
23:51:49  보낸 명령  ls /home
23:51:49  답         ls: cannot open directory '/home': Permission denied
23:52:20  보낸 명령  sudo -l
23:52:20  답         sudo: The "no new privileges" flag is set, which prevents sudo from running as root.
23:53:07  보낸 명령  cp /tmp/.k /usr/local/bin/ticket-sync
23:53:07  답         cp: cannot create regular file '/usr/local/bin/ticket-sync': Read-only file system
23:55:41  보낸 명령  env
23:55:41  답         PORT=8080 DB_PASSWORD=(가려 둠) NODE_ENV=production
23:58:02  (접속이 끊김)
"""
CLUES = [
    ("단서 1. east 서버에서 오간 명령", "표를 파는 사이트는 같은 프로그램을 서버 두 대에서 돌립니다. 파일 이름을 확인하지 않는 구멍으로 들어온 사람이 보낸 것과 받은 것을 패킷에서 풀었습니다.", EAST_SAID, ""),
    ("단서 2. west 서버에서 오간 명령", "10분 뒤에 같은 주소가 같은 구멍으로 들어왔습니다.", WEST_SAID, ""),
    ("단서 3. east 서버의 서비스", "`systemctl cat ticket`의 결과입니다. 앞이 원래 파일이고 뒤가 덧붙인 파일입니다.", EAST, "unit_tool"),
    ("단서 4. west 서버의 서비스", "프로그램의 판과 원래 파일은 east와 한 글자도 다르지 않습니다.", WEST, ""),
]
QUESTIONS = [
    ("east에서 들어온 사람은 어떤 계정의 권한을 얻었나요?", ["root", "루트"], "단서 1에서 `id`의 답을 보세요.", "들어오자마자 서버의 주인이 되었습니다. 권한을 높이는 수고조차 필요 없었습니다."),
    ("그렇게 만든 파일의 이름은? (폴더는 빼고)", ["90-export.conf"], "단서 3에서 `User=`가 두 번 나옵니다. 나중 것이 어느 파일에 있나요?", "덧붙인 파일은 원래 파일보다 뒤에 읽습니다. 원래 파일의 `User=ticket`과 보호는 그대로 적혀 있어서, 그 파일만 보는 점검은 통과합니다."),
    ("그 파일은 언제 만들었나요? (월-일)", ["02-11", "2월 11일", "2-11", "2/11", "2028-02-11"], "파일 안의 주석을 보세요.", "'다음 주에 되돌릴 것'이 두 달 넘게 남아 있었습니다. 잠깐 푼 것에는 되돌릴 날과 사람을 함께 정해야 합니다."),
    ("west에서 /home을 읽지 못하게 막은 설정의 이름은?", ["ProtectHome", "ProtectHome=yes"], "단서 4에서 홈 폴더를 다루는 줄을 찾으세요.", "east에서는 이것이 꺼져 있어 가은 님의 SSH 열쇠가 나갔습니다. 그 열쇠로 들어갈 수 있는 다른 서버도 모두 살펴봐야 합니다."),
    ("west에서 뒷문을 /usr/local/bin에 두지 못하게 막은 설정의 이름은?", ["ProtectSystem", "ProtectSystem=strict"], "답은 `Read-only file system`이었습니다. 단서 4에서 시스템 폴더를 읽기만 하게 하는 줄을 찾으세요.", "서비스에게는 이 폴더가 읽기 전용으로 보입니다. ticket 계정은 원래도 여기에 쓸 수 없지만, 계정 설정이 틀렸더라도 한 번 더 막아 줍니다."),
    ("west에서도 나간 것이 있습니다. 바꿔야 하는 비밀 값의 이름은?", ["DB_PASSWORD"], "단서 2의 마지막 답을 보세요.", "보호 설정은 서비스가 원래 읽을 수 있는 것까지 막지는 못합니다. 구멍을 막는 일과 비밀 값을 바꾸는 일은 west에서도 해야 합니다."),
    ("east에 남긴 뒷문의 이름은?", ["ticket-sync", "ticket-sync.service"], "단서 1에서 다시 켜도 실행되게 한 것을 찾으세요.", "원래 서비스와 비슷한 이름입니다. root로 심었으니 이것만 지워서는 안 되고 서버를 새로 만들어야 합니다."),
]
STORY = [("2월 11일", "보고서를 공유 폴더에 저장하지 못하자, east에만 덧붙인 파일로 보호를 끄고 root로 바꿉니다."), ("4월 22일 23:40", "올린 파일의 이름으로 명령을 실행하는 구멍으로 east에 들어옵니다. 바로 root입니다."), ("23:42", "가은 님의 SSH 열쇠를 읽습니다."), ("23:45", "켤 때마다 실행되는 뒷문을 심습니다."),
         ("23:51", "west에도 같은 방법으로 들어오지만 ticket 계정입니다."), ("23:53", "뒷문을 두지 못합니다."), ("23:55", "환경 변수에서 데이터베이스 비밀번호를 읽고 나갑니다.")]
TODO = ["east는 디스크의 사본을 남기고 새로 만듭니다. root를 빼앗긴 서버는 고쳐 쓰지 않습니다.", "가은 님의 열쇠를 모든 서버의 `authorized_keys`에서 지우고, 23시 42분 뒤에 그 열쇠로 들어온 기록을 찾습니다.", "데이터베이스 비밀번호를 바꾸고, 앱에는 환경 변수 대신 `LoadCredential=`로 넘깁니다.", "파일 이름을 명령에 이어 붙인 코드를 고칩니다. 두 서버 모두 해야 합니다.",
        "보고서는 `/var/lib/ticket`에 저장하고 공유 폴더로 옮기는 일은 따로 합니다. 꼭 필요하면 그 폴더 하나만 `ReadWritePaths=`로 엽니다.", "서버마다 `systemd-delta`로 덧붙인 파일을 뽑아 서로 견줍니다. 같아야 할 서버가 다르면 까닭을 찾습니다."]
