"""사고 조사 연습의 쉰아홉 번째 사건: 기록만 보라고 준 계정이 관리자가 되었다. 막으려고 만든 파일은 이름에 점이 있어서 읽히지 않았다."""

SUDOERS = """\
==> /etc/sudoers <==
Defaults env_reset
Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
root ALL=(ALL:ALL) ALL
%admins ALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d

==> /etc/sudoers.d/20-event <==
haram ALL=(root) /usr/bin/systemctl restart event
nuri ALL=(root) /usr/bin/tail -n 200 /var/log/event/app.log

==> /etc/sudoers.d/30-watch <==
# 외주 업체가 기록을 보는 계정
sol ALL=(root) /usr/bin/less /var/log/event/app.log

==> /etc/sudoers.d/40-watch.fix <==
# 2028-04-20 보안 점검에서 지적받아 고침
sol ALL=(root) NOEXEC: /usr/bin/less /var/log/event/app.log
"""
AUTH = """\
2028-04-27 (한국 시각)
20:52:10  haram  (root) /usr/bin/systemctl restart event
20:52:11         관리자 권한 끝
21:03:37  nuri   (root) /usr/bin/tail -n 200 /var/log/event/app.log
21:03:37         관리자 권한 끝
21:14:05  sol    (root) /usr/bin/less /var/log/event/app.log
21:31:48         관리자 권한 끝
21:40:20  nuri   (root) /usr/bin/tail -n 200 /var/log/event/app.log
21:40:20         관리자 권한 끝
"""
AUDIT = """\
시각      번호   부모   auid   uid   실행한 것
21:03:37  4371   4370   nuri   root  /usr/bin/tail
21:14:05  4412   4411   sol    root  /usr/bin/less
21:16:22  4420   4412   sol    root  /bin/sh
21:17:09  4423   4420   sol    root  /usr/bin/cp /etc/event/prize.yml /tmp/p.yml
21:22:41  4431   4420   sol    root  /usr/bin/cp /tmp/p.yml /etc/event/prize.yml
21:23:15  4433   4420   sol    root  /usr/bin/touch -d 2028-04-01 /etc/event/prize.yml
21:40:20  4502   4501   nuri   root  /usr/bin/tail
"""
DIFF = """\
--- backup/2028-04-27-0300/etc/event/prize.yml
+++ /etc/event/prize.yml
@@ -3,6 +3,7 @@
 draw_at: 2028-04-28 12:00
 prize: 노트북
 winners: 1
 pick: random
+always_include: M-40718
 notify: true
"""
CLUES = [
    ("단서 1. 달라진 설정", "추첨 전날 밤, 새벽에 받아 둔 사본과 서버의 추첨 설정이 달랐습니다. 파일의 날짜는 4월 1일로 되어 있어서 아무도 몰랐습니다.", DIFF, ""),
    ("단서 2. 관리자 권한을 쓴 기록", "그날 저녁에 `sudo`를 쓴 사람은 셋입니다. 셋 다 자기에게 허용된 명령만 썼습니다.", AUTH, ""),
    ("단서 3. 실행한 프로그램의 기록", "리눅스의 감사 기록(auditd)에서 추린 것입니다. `uid`는 지금의 권한이고 `auid`는 처음에 로그인한 계정입니다. 관리자가 되어도 `auid`는 바뀌지 않습니다.", AUDIT, ""),
    ("단서 4. sudo 설정", "`tail -n +1 /etc/sudoers /etc/sudoers.d/*`의 결과입니다.", SUDOERS, "sudo_tool"),
]
QUESTIONS = [
    ("설정을 바꾼 사람이 로그인한 계정은?", ["sol"], "단서 3에서 prize.yml을 덮어쓴 줄의 `auid`를 보세요.", "`uid`만 보면 모두 root라서 누구인지 알 수 없습니다. 이 계정은 외주 업체의 네 사람이 함께 쓰고 있었습니다. 계정까지는 알아도 사람은 모르는 까닭입니다."),
    ("그 셸(/bin/sh)을 켠 프로그램의 이름은?", ["less", "/usr/bin/less"], "셸의 부모 번호 4412가 무엇인지 찾으세요.", "기록을 넘겨 보는 프로그램입니다. 안에서 다른 명령을 켤 수 있고, 관리자로 켰으니 그 셸도 관리자입니다."),
    ("sudo 기록에서 수상했어야 할 것은 명령이 아니라 시간입니다. sol의 관리자 권한은 몇 시 몇 분에 끝났나요? (시:분)", ["21:31", "21:31:48", "21시 31분"], "단서 2에서 시작과 끝을 견주세요.", "17분 동안 열려 있었습니다. 셸에서 한 일은 `sudo` 기록에 남지 않습니다. `sudo`는 자기가 켠 첫 명령만 적기 때문입니다."),
    ("일주일 전에 이 구멍을 막으려고 만든 파일의 이름은? (폴더는 빼고)", ["40-watch.fix"], "단서 4에서 `NOEXEC:`가 있는 파일을 찾으세요.", "내용은 맞았습니다. 그런데 `sudoers.d`에서는 이름에 `.`이 있는 파일을 읽지 않습니다. 오류도 나지 않아서 고쳤다고 믿었습니다."),
    ("같은 기록을 보면서도 셸을 켤 수 없던 사람의 계정은?", ["nuri"], "단서 4에서 기록을 바로 찍고 끝나는 명령을 쓰는 사람을 찾으세요.", "`tail -n 200`에 파일 이름까지 고정했습니다. 결과를 찍고 바로 끝나므로 그 안에서 할 수 있는 일이 없습니다."),
    ("추첨에 늘 뽑히게 적어 넣은 회원 번호는?", ["M-40718", "40718"], "단서 1에서 `+`로 시작하는 줄을 보세요.", "추첨 전에 알아서 되돌렸습니다. 이 회원이 바꾼 사람과 한편인지는 이 기록만으로는 알 수 없습니다."),
    ("파일의 날짜를 4월 1일로 되돌린 프로그램의 이름은?", ["touch", "/usr/bin/touch"], "단서 3에서 21시 23분의 줄을 보세요.", "파일의 날짜는 쉽게 바꿀 수 있어서 증거가 되지 못합니다. 내용을 사본과 견준 덕분에 찾았습니다."),
]
STORY = [("4월 20일", "점검에서 지적받은 담당자가 `NOEXEC:`를 붙인 파일을 만듭니다. 이름에 점이 있어 읽히지 않습니다."), ("4월 27일 21:14", "외주 업체의 계정 sol이 허용된 대로 기록을 엽니다."), ("21:16", "기록을 보던 프로그램 안에서 관리자의 셸을 켭니다."), ("21:22", "추첨 설정을 바꾼 것으로 덮어씁니다."),
         ("21:23", "파일의 날짜를 4월 1일로 되돌립니다."), ("21:31", "프로그램을 닫습니다. sudo 기록에는 '기록을 보았다'고만 남습니다."), ("4월 28일 아침", "추첨 전에 사본과 견주다가 한 줄이 다른 것을 찾습니다.")]
TODO = ["추첨을 미루고, 설정을 27일 새벽 3시의 사본으로 되돌립니다.", "sol 계정을 잠그고, 외주 업체에 그 시각에 누가 썼는지 묻습니다. 계정은 한 사람에 하나씩 새로 만듭니다.", "17분 동안 관리자였으므로 바뀐 것이 이것뿐이라고 믿지 않습니다. 감사 기록의 나머지와 뒷문을 살펴봅니다.", "sol의 줄을 `less` 대신 `tail -n 200`으로 바꾸고, `visudo -c`로 어느 파일을 읽는지 확인합니다.",
        "고친 뒤에는 그 계정으로 `sudo -l`을 해서 정말 바뀌었는지 봅니다. 설정 파일을 고친 것과 설정이 바뀐 것은 다릅니다.", "추첨 설정은 두 사람이 확인해야 바뀌게 하고, 바뀔 때마다 알립니다."]
