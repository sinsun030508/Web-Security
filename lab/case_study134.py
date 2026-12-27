"""사고 조사 연습의 백서른네 번째 사건: 아무것도 설치하지 않았는데, 내가 접속한 쪽이 내 디스크를 읽었다."""

TALK = """\
2029-09-13 09:40  건축 사무소의 직원 한도윤

  "9월 10일에 클라우드 회사에서 '도면 저장소의 보안 점검' 메일이 왔어요. 파일이 두 개 붙어 있었습니다. 하나는 '점검 준비', 하나는 '저장소 연결 점검'이었어요. 순서대로 열라고 해서 그렇게 했습니다.

   두 번째 파일을 여니 방패 그림이 있는 창이 뜨고 '점검 중 34%' 같은 막대가 천천히 올라갔어요. 22분쯤 지나 '이상 없음'이라고 나와서 닫았습니다. 프로그램을 설치하거나 비밀번호를 친 적은 없어요. 서명된 파일이라고 나왔고요.

   그런데 어제 입찰 상대가 우리 도면을 가지고 있다는 것을 알았습니다. 백신은 두 번 돌렸는데 아무것도 없다고 합니다."
"""

READY = r"""Windows Registry Editor Version 5.00

; 1단계: 점검 창이 바르게 보이도록 준비합니다
[HKEY_CURRENT_USER\Software\Microsoft\Terminal Server Client]
"ShowShutdownDialog"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Client]
"RedirectionWarningDialogVersion"=dword:00000001
"""

CONNECT = """\
screen mode id:i:2
full address:s:kr-2.drawing-storage.example
alternate full address:s:kr-2.drawing-storage.example
authentication level:i:2
prompt for credentials:i:0
drivestoredirect:s:*
redirectclipboard:i:1
redirectprinters:i:0
redirectsmartcards:i:0
remoteapplicationmode:i:1
remoteapplicationname:s:저장소 연결 점검
remoteapplicationprogram:s:||저장소 연결 점검
remoteapplicationicon:s:C:\\Windows\\SystemApps\\Microsoft.Windows.SecHealthUI_cw5n1h2txyewy\\Assets\\Health.contrast-white.ico
remoteapplicationcmdline:s:%USERNAME% %COMPUTERNAME%
signscope:s:Full Address,Alternate Full Address,DrivesToRedirect,RemoteApplicationProgram,RemoteApplicationMode,RemoteApplicationCmdLine
signature:s:AQABAAEAAAA=
"""

RECORDS = """\
한도윤의 컴퓨터, 9월 10일에 새로 실행된 프로그램 (한국 시각)
  14:06:12  regedit.exe    '1_점검 준비.reg'
  14:07:03  mstsc.exe      '2_저장소 연결 점검.rdp'      (원격 데스크톱 연결)
  14:29:41  mstsc.exe      끝남
  그 사이에 다른 새 프로그램 없음

회사의 방화벽, 한도윤의 컴퓨터에서 나간 접속
  14:07:05 ~ 14:29:41   kr-2.drawing-storage.example:3389   보냄 1.8 GB   받음 41 MB

그날 새로 생긴 파일
  14:28:50  C:\\Users\\doyun\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\sync-helper.vbs
            만든 프로그램: mstsc.exe    (한도윤은 9월 11일부터 휴가라 아직 다시 켜지 않음)

백신의 검사
  2029-09-10 18:00   발견 0개
  2029-09-13 09:00   발견 0개   (사용자 폴더의 스크립트는 검사에서 빠져 있음)
"""

CLUES = [("단서 1. 한도윤의 이야기", "본 것과, 그렇게 생각한 것을 나누어 적어 보세요.", TALK, ""),
         ("단서 2. 첫 번째 파일 '점검 준비'", "도구로 열어, 이 파일이 무엇을 바꾸는지 보세요. 설명 글은 만든 사람이 마음대로 적습니다.", READY, "setfile_tool"),
         ("단서 3. 두 번째 파일 '저장소 연결 점검'", "같은 도구로 여세요. 방패 그림이 어디에서 왔는지도 보세요.", CONNECT, "setfile_tool"),
         ("단서 4. 컴퓨터와 방화벽의 기록", "22분 동안 어느 쪽으로 얼마나 오갔는지, 새로 생긴 것이 있는지 보세요.", RECORDS, "")]
QUESTIONS = [
    ("방패 그림이 있던 창을 실제로 띄운 프로그램은 무엇인가요? (실행 파일 이름)", ["mstsc.exe", "mstsc", "원격 데스크톱 연결", "원격 데스크톱"], "단서 4에서 14:07에 실행된 것을 보세요.", "`mstsc.exe`, 윈도우에 원래 있는 원격 데스크톱 연결입니다. `remoteapplicationmode`가 켜져 있어 상대 컴퓨터의 창 하나만 내 컴퓨터의 프로그램처럼 보였습니다. 설치한 것이 없으니 백신도 찾을 것이 없습니다."),
    ("첫 번째 파일이 1로 바꾸어 새 경고 창을 예전 모양으로 되돌린 값의 이름은 무엇인가요?", ["RedirectionWarningDialogVersion"], "단서 2를 도구로 열어 '높음'을 보세요.", "`RedirectionWarningDialogVersion`입니다. 이 값이 없었다면 윈도우가 '드라이브를 넘길까요?'를 꺼진 칸으로 물어보았을 것입니다. '점검 창이 바르게 보이도록'이라는 설명은 거짓입니다."),
    ("디스크를 모두 상대에게 넘긴 줄의 이름은 무엇인가요?", ["drivestoredirect", "drivestoredirect:s:*"], "단서 3을 도구로 열어 '디스크'가 나온 것을 보세요.", "`drivestoredirect`입니다. 값이 `*`라 C 드라이브와 도면이 든 네트워크 드라이브까지 모두 상대의 컴퓨터에 나타났습니다."),
    ("22분 동안 이 컴퓨터에서 나간 양은 몇 GB인가요?", ["1.8", "1.8GB", "1.8 GB"], "단서 4의 방화벽 기록에서 '보냄'을 보세요.", "`1.8` GB입니다. 화면만 보는 원격 접속은 **받는** 양이 훨씬 많습니다. 보낸 양이 40배나 많다는 것은 파일이 나갔다는 뜻입니다. 막대가 천천히 올라간 것은 복사가 끝나기를 기다리게 하려는 것이었습니다."),
    ("상대가 이 컴퓨터에 남기고 간 파일의 이름은 무엇인가요?", ["sync-helper.vbs"], "디스크를 넘기면 읽기만 할 수 있는 것이 아닙니다. 단서 4의 새 파일을 보세요.", "`sync-helper.vbs`입니다. 시작 프로그램 폴더에 있어 **다음에 로그인하면** 실행됩니다. 다행히 휴가라 아직 실행되지 않았습니다. 켜기 전에 지워야 합니다."),
]
STORY = [("9월 10일 14:06", "'점검 준비'를 열어, 원격 접속 파일의 새 경고를 스스로 없앱니다."), ("9월 10일 14:07", "'연결 점검'을 열자 상대의 서버에 접속하고, 디스크가 모두 넘어갑니다. 화면에는 가짜 점검 막대가 나옵니다."), ("9월 10일 14:07~14:29", "도면 1.8GB가 나갑니다."), ("9월 10일 14:28", "시작 프로그램 폴더에 스크립트를 넣어 둡니다."), ("9월 12일", "입찰 상대가 도면을 가지고 있다는 것을 압니다.")]
TODO = ["그 컴퓨터를 켜지 말고 네트워크를 뽑습니다. 이미 켜져 있으면 로그아웃하지 말고, 다른 관리자가 `sync-helper.vbs`를 복사해 둔 뒤 지웁니다.", "`RedirectionWarningDialogVersion`을 지우고 윈도우 업데이트를 합니다. 다른 직원의 컴퓨터에도 같은 값이 있는지 봅니다.", "나간 것으로 봅니다: 디스크와 네트워크 드라이브의 파일 전부, 그 안의 열쇠와 비밀번호, 그날 복사해 둔 글. 비밀번호와 열쇠는 새로 만듭니다.", "방화벽에서 회사 밖으로 나가는 3389를 막고, 메일 서버에서 `.rdp`와 `.reg` 첨부를 막습니다.", "같은 메일을 받은 사람을 찾고, 클라우드 회사와 경찰에 알립니다. 도면에 남의 개인정보가 있으면 알려야 하는지 확인합니다.", "서명은 **누가 만들었는지**를 말할 뿐입니다. 이름이 모르는 곳이면 서명이 있어도 열지 않습니다."]
