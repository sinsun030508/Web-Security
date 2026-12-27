"""사고 조사 연습의 일흔세 번째 사건: 두 주 동안 알림이 없었다. 규칙은 켜져 있었지만, 고친 두 줄 때문에 아무것도 찾지 못했다."""

import json

TALK = """\
2028-08-01 09:20  주문 가구를 만드는 회사 '나무결'

대표 서현
  "단골 카페에 납품할 의자 도면이 다른 공방의 상품으로 올라왔어요. 치수까지 같습니다. 도면은 도면 서버에만 있고요."

서버를 맡은 준호
  "회선 업체에 물으니 지난주 화요일 새벽에 바깥으로 41GB가 나갔답니다.
   이상한 게, 자료를 바깥 저장소로 보내는 프로그램이 돌면 알리는 규칙이 있거든요. 켜져 있고 오류도 없는데 두 주 동안 한 번도 울리지 않았어요.
   그래서 아무 일도 없는 줄 알았습니다."

야간에 알림을 받던 수연
  "7월 중순까지는 밤마다 울렸어요. 우리 백업도 같은 프로그램을 쓰니까요. 제가 백업은 빼 달라고 했고, 그 뒤로 조용해져서 고맙다고 했죠."
"""
RULE = r"""title: 자료를 바깥 저장소로 보내는 프로그램
id: 0b8c4f0e-6a53-4a51-9b6e-3d1f7a2c9e44
status: test
description: 이름을 바꿔도 명령줄의 모양으로 찾는다
logsource:
    category: process_creation
    product: windows
detection:
    by_name:
        Image|endswith: '\rclone.exe'
    by_word:
        CommandLine|contains|all:
            - ' copy '
            - '--config'
        CommandLine|contains|all:
            - ' sync '
            - '--config'
    filter_backup:
        CommandLine|contains: 'backup'
    condition: 1 of by_* and not filter_backup
falsepositives:
    - 밤마다 도는 백업
level: high
"""


def _events() -> str:
    rows = []

    def add(at, user, image, line, parent):
        rows.append({"EventID": 1, "UtcTime": f"2028-07-{at}", "Computer": "DRAW01", "User": user, "Image": image, "CommandLine": line, "ParentImage": parent})

    explorer, shell, service = r"C:\Windows\explorer.exe", r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\svchost.exe"
    backup = (r"NT AUTHORITY\SYSTEM", r"C:\Tools\rclone.exe", r"C:\Tools\rclone.exe sync D:\drawings nas:backup/drawings --config C:\Tools\nas.conf", service)
    add("23 18:00:02", *backup)
    add("24 08:41:17", r"NAMU\seohyun", r"C:\Program Files\Viewer\viewer.exe", r'"C:\Program Files\Viewer\viewer.exe" D:\drawings\chair-07.dwg', explorer)
    add("24 16:52:40", r"NAMU\cnc-support", shell, r"cmd.exe", explorer)
    add("24 16:58:09", r"NAMU\cnc-support", r"C:\Users\Public\updater.exe", r"updater.exe copy D:\drawings out:d --config C:\Users\Public\u.conf", shell)
    add("24 17:31:55", r"NAMU\cnc-support", r"C:\ProgramData\rclone.exe", r"rclone.exe copy D:\backup\orders out:o --config C:\Users\Public\u.conf", shell)
    add("24 18:00:02", *backup)
    return "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"


EVENTS = _events()
CHANGES = """\
# 규칙 파일을 고친 기록 (오래된 것부터)

2028-05-09  준호   처음 만듦. by_name만 있음
                   시험: 시험용 폴더를 rclone으로 보내 봄. 알림이 옴

2028-07-11  준호   이름을 바꿔 돌리는 경우도 찾게 by_word를 더함
                   +    by_word:
                   +        CommandLine|contains|all:
                   +            - ' copy '
                   +            - '--config'
                   +        CommandLine|contains|all:
                   +            - ' sync '
                   +            - '--config'
                   시험: 규칙을 읽는 프로그램이 오류 없이 받아들임

2028-07-17  준호   밤마다 울리는 백업을 뺌 (수연 님 부탁)
                   +    filter_backup:
                   +        CommandLine|contains: 'backup'
                   -    condition: 1 of by_*
                   +    condition: 1 of by_* and not filter_backup
                   시험: 그날 밤 알림이 오지 않음. 수연 님 "조용해졌어요, 고마워요"

# cnc-support는 재단 기계를 고치는 업체에 준 계정이다. 업체는 7월에 접속한 일이 없다고 한다.
"""
CLUES = [
    ("단서 1. 세 사람의 말", "대표, 서버 담당자, 야간 담당자에게 들은 것입니다. 모두 한국 시각입니다.", TALK, ""),
    ("단서 2. 켜져 있던 탐지 규칙", "Sigma 형식입니다. 도구에서 단서 3의 줄들을 '맞춰 볼 기록'에 함께 넣으면 어느 줄이 왜 빠졌는지 볼 수 있습니다.", RULE, "sigma_tool"),
    ("단서 3. 도면 서버에서 실행한 프로그램", "7월 24일 앞뒤의 기록에서 관계있는 것만 뽑았습니다. 시각은 UTC라서 한국 시각은 아홉 시간 뒤입니다.", EVENTS, ""),
    ("단서 4. 규칙을 고친 기록", "언제 누가 무엇을 고치고, 어떻게 시험했는지 적혀 있습니다.", CHANGES, ""),
]
QUESTIONS = [
    ("도면(D:\\drawings)을 바깥으로 보낸 파일의 이름은? (예: a.exe)", ["updater.exe", r"C:\Users\Public\updater.exe", "updater"], "단서 3에서 ` copy `가 있는 줄을 찾으세요. 프로그램의 이름은 마음대로 바꿀 수 있습니다.", "`copy D:\\drawings out:d --config …`는 rclone의 명령과 같은 모양입니다. 이름만 `updater.exe`로 바꾼 것으로 보입니다. 이름으로 찾는 `by_name`은 이 줄을 볼 수 없습니다."),
    ("이 줄은 `by_word`의 첫 조건(` copy `와 `--config`)에 맞는데도 걸리지 않았습니다. 그 조건이 없는 것이 된 까닭은? (한 낱말로: 규칙에서 무엇이 두 번 나오나요?)", ["CommandLine", "CommandLine|contains|all", "이름", "칸", "칸 이름", "키", "같은 이름", "같은 칸"], "단서 2의 `by_word` 아래에서 똑같은 글을 찾으세요.", "YAML에서 같은 이름을 두 번 적으면, 이 규칙을 읽은 프로그램처럼 뒤의 것만 남기는 경우가 많습니다. 남은 것은 ` sync `뿐입니다. 오류도 나지 않았습니다. 두 묶음으로 나누어 적었어야 합니다."),
    ("17:31의 줄은 이름이 `rclone.exe` 그대로인데도 빠졌습니다. 어느 묶음 때문인가요?", ["filter_backup", "backup"], "이 줄의 명령줄에 들어 있는 낱말과 빼는 조건을 견주세요.", "주문서가 우연히 `D:\\backup\\orders`에 있었습니다. 명령줄에 `backup`이라는 글만 있으면 빼 주니, 규칙을 모르는 사람도 피해 갑니다. 알고 피했는지는 이 자료만으로는 알 수 없습니다."),
    ("7월 17일의 시험은 '알림이 오지 않음'이었습니다. 그때 함께 확인했어야 하는 것은? (1) 규칙 파일의 크기 (2) 전에 걸리던 나쁜 기록이 여전히 걸리는지 (3) 백업이 끝난 시각. 번호로 적으세요.", ["2", "2번", "(2)"], "알림이 없는 것과 규칙이 고장 난 것은 어떻게 구별하나요?", "조용해진 것은 좋은 소식이 아니라 확인할 일입니다. 5월의 시험처럼 걸려야 할 것을 하나 돌려 보았다면 두 잘못이 바로 드러났습니다."),
    ("백업만 정확히 빼려면, 명령줄의 낱말 대신 무엇을 함께 보아야 할까요? 백업 줄에만 있는 계정의 이름을 적으세요.", [r"NT AUTHORITY\SYSTEM", "SYSTEM", "NT AUTHORITY/SYSTEM"], "단서 3의 백업 줄과 공격 줄의 `User`를 견주세요.", "계정, 프로그램의 전체 경로, 부모 프로그램을 모두 맞추면 업체 계정으로 돌린 것은 빠지지 않습니다. 다만 관리자 권한까지 뺏기면 이것도 흉내 낼 수 있어, 빼는 조건은 늘 좁게 적습니다."),
    ("'두 주 동안 알림이 없었으니 7월 24일 말고는 아무 일도 없었다'고 말할 수 있나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "규칙이 고장 난 때는 언제부터인가요?", "7월 17일 뒤의 조용함은 아무것도 말해 주지 않습니다. 고친 규칙을 지난 기록에 다시 맞춰 보아야 다른 날과 다른 서버에서도 있었는지 알 수 있습니다."),
]
STORY = [("5월 9일", "자료를 바깥으로 보내는 프로그램을 찾는 규칙을 만듭니다. 이때는 시험까지 했습니다."), ("7월 11일", "이름을 바꾼 경우도 찾으려고 조건을 더합니다. 같은 칸을 두 번 적어 앞의 조건이 사라집니다."), ("7월 17일", "명령줄에 `backup`이 있으면 모두 빼게 합니다. 알림이 멈추자 잘된 것으로 여깁니다."),
         ("7월 25일 01:52", "기계 수리 업체의 계정으로 누군가 도면 서버에 들어와 명령 창을 엽니다."), ("01:58", "이름을 바꾼 프로그램으로 도면을 바깥으로 보냅니다."), ("02:31", "주문서도 보냅니다. 규칙은 두 번 모두 조용합니다."), ("03:00", "진짜 백업이 돕니다."), ("8월 1일", "다른 공방의 상품에서 도면을 알아봅니다.")]
TODO = ["`cnc-support` 계정을 끄고, 언제 어디에서 들어왔는지 로그인 기록을 찾습니다. 업체의 계정은 쓸 때만 켜고 두 번째 확인을 답니다.", "`C:\\Users\\Public\\u.conf`를 지우지 말고 남깁니다. 어느 저장소로 보냈는지 적혀 있을 수 있습니다.", "주문서에 고객의 이름과 주소가 있었으면 고객에게 알리고, 개인정보 유출 신고의 기한을 확인합니다.",
        "규칙의 `by_word`를 두 묶음으로 나누고, `filter_backup`은 계정, 전체 경로, 부모 프로그램이 모두 맞을 때만 빼게 고칩니다. 고친 규칙을 7월의 기록 전체에 다시 맞춰 봅니다.", "규칙마다 걸려야 할 기록과 걸리지 말아야 할 기록을 하나씩 곁에 두고, 고칠 때마다 저절로 맞춰 보게 합니다.", "갑자기 조용해진 규칙도 알리게 합니다. 밤마다 울리던 규칙이 0번이 되면 확인할 일입니다.",
        "도면 서버에서 바깥으로 나가는 길을 막고, 백업에 필요한 곳만 엽니다. 하룻밤에 41GB가 나가면 회선에서도 알 수 있게 합니다."]
