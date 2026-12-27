"""사고 조사 연습의 여든여덟 번째 사건: 루비의 `^`와 `$`가 줄마다 맞아서, 열쇠를 적는 칸에 두 줄을 적은 사람이 묶이지 않은 열쇠를 얻었다."""

from lab.ssh_tool import made_key

PREFIX = 'restrict,command="internal-sftp -d /entries"'
FIRST, SECOND, THIRD, HIDDEN = (made_key(f"festival {n}") for n in ("dana", "taeyang", "mystery", "mystery second"))
TALK = """\
2028-11-17 10:05  바닷마을 단편 영화제 사무국

사무국의 하람
  "아직 상영하지 않은 출품작 세 편이 어젯밤 인터넷에 올라왔어요. 감독님들은
   올린 적이 없대요. 파일은 저희 접수 서버에만 있었어요."

접수 서버를 만든 도윤
  "출품하는 분이 SSH 공개 열쇠를 적어 내면, 앱이 파일을 올릴 때만 쓸 수 있게 묶어서
   등록해요. 명령은 못 치고 `/entries` 폴더에서 파일만 주고받는 열쇠예요.
   열쇠의 모양도 정규식으로 확인해서, 이상한 글자가 있으면 받지 않아요."

서버를 빌려준 회사
  "비밀번호 로그인은 꺼져 있고 뚫린 흔적은 없습니다. 모두 등록된 열쇠로 들어왔습니다."
"""
RULE = f"/^ssh-ed25519 [A-Za-z0-9+\\/]{{68}}$/\n{FIRST}\n"
CODE = """\
class EntryKeysController < ApplicationController
  before_action :require_entrant

  KEYS = "/home/entry/.ssh/authorized_keys".freeze
  LIMIT = 'restrict,command="internal-sftp -d /entries"'.freeze

  def create
    key = params[:key].to_s.strip
    unless key.match?(/^ssh-ed25519 [A-Za-z0-9+\\/]{68}$/)
      return render :new, status: :unprocessable_entity
    end

    File.open(KEYS, "a") { |file| file.puts("#{LIMIT} #{key}") }
    redirect_to entry_path, notice: "열쇠를 등록했습니다."
  end
end
"""
KEYS = f"{PREFIX} {FIRST}\n{PREFIX} {SECOND}\n{PREFIX} {THIRD}\n{HIDDEN}\n"
AUTH = """\
Nov 15 14:20:11 entry-1 sshd[4102]: Accepted publickey for entry from 198.51.100.31 port 50122 ssh2: ED25519 (열쇠 1)
Nov 15 14:20:12 entry-1 internal-sftp[4110]: session opened for local user entry from [198.51.100.31]
Nov 15 19:44:50 entry-1 sshd[4377]: Accepted publickey for entry from 198.51.100.84 port 41200 ssh2: ED25519 (열쇠 2)
Nov 15 19:44:51 entry-1 internal-sftp[4381]: session opened for local user entry from [198.51.100.84]
Nov 16 22:51:07 entry-1 sshd[5520]: Accepted publickey for entry from 203.0.113.140 port 39018 ssh2: ED25519 (열쇠 3)
Nov 16 22:51:08 entry-1 internal-sftp[5526]: session opened for local user entry from [203.0.113.140]
Nov 16 22:53:36 entry-1 sshd[5541]: Accepted publickey for entry from 203.0.113.140 port 39044 ssh2: ED25519 (열쇠 4)
Nov 16 22:53:36 entry-1 systemd-logind[611]: New session 88 of user entry.
Nov 16 23:18:02 entry-1 sshd[5541]: Disconnected from user entry 203.0.113.140 port 39044
"""
CLUES = [
    ("단서 1. 세 사람의 말", "하나는 사실과 다릅니다. 말한 사람도 모르고 있습니다.", TALK, ""),
    ("단서 2. 열쇠를 확인하는 정규식", "앱의 코드에서 정규식만 떼어, 제대로 된 열쇠 하나와 함께 적었습니다.", RULE, "anchor_tool"),
    ("단서 3. 열쇠를 등록하는 코드", "레일스로 만든 접수 화면입니다.", CODE, "code_checker"),
    ("단서 4. 서버의 authorized_keys", "출품자가 등록한 열쇠가 순서대로 적힌 파일입니다.", KEYS, "ssh_tool"),
    ("단서 5. SSH 접속 기록", "열쇠의 지문 대신 단서 4의 몇 번째 줄인지로 바꿔 적었습니다.", AUTH, ""),
]
QUESTIONS = [
    ("단서 4에서 파일만 주고받게 묶이지 않은 열쇠는 몇 번째 줄에 있나요? 숫자만 적으세요.", ["4", "4번째", "네 번째"], "줄의 맨 앞을 견주어 보세요.", "4번째 줄입니다. 앞의 셋은 `restrict,command=`로 시작하지만 이 줄은 열쇠로 바로 시작합니다. 이 열쇠로는 셸을 열 수 있습니다."),
    ("앱의 코드는 등록할 때마다 앞에 묶는 말을 붙입니다. 출품자 세 명이 등록 화면을 모두 몇 번 썼을까요? 숫자만 적으세요.", ["3", "3번", "세 번"], "묶는 말이 붙은 줄은 몇 개인가요?", "3번입니다. 네 번째 줄은 따로 등록된 것이 아니라, 세 번째 등록에 들어 있던 두 번째 줄입니다. 묶는 말은 값의 맨 앞에 한 번만 붙었습니다."),
    ("정규식의 `^`와 `$`가 글 전체가 아니라 줄마다 맞는 언어는 무엇인가요?", ["Ruby", "루비", "ruby on rails", "레일스"], "단서 2를 도구에 넣고 `다음 줄에 다른 글` 줄에서 통과한 언어를 보세요.", "루비입니다. 다른 언어는 `m` 표시가 있어야 이렇게 움직입니다. 두 줄 가운데 한 줄만 열쇠의 모양이면 전체가 통과합니다."),
    ("고치려면 단서 3의 몇 번째 줄을 바꿔야 하나요? 숫자만 적으세요.", ["9", "9번째", "9행"], "확인하는 줄을 찾으세요. 8번째 줄의 `strip`은 가운데의 줄바꿈도 지우나요?", "9번째 줄입니다. `/\\A...\\z/`로 바꾸면 글 전체를 봅니다. 8번째 줄의 `strip`은 앞뒤만 다듬으므로 두 줄 사이의 줄바꿈은 그대로 남습니다."),
    ("묶이지 않은 열쇠로 들어와 머문 시간은 약 몇 분인가요? 숫자만 적으세요.", ["24", "25", "24분", "25분"], "열쇠 4로 들어온 시각과 나간 시각을 견주세요.", "약 24분입니다. 22:53:36에 들어와 23:18:02에 나갔습니다. 바로 다음 줄이 `internal-sftp`가 아니라 `New session`인 것도 셸을 연 흔적입니다."),
    ("4번째 줄만 지우면 끝난 일일까요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "24분 동안 셸로 무엇을 할 수 있었을까요? 세 번째 열쇠의 주인은 누구인가요?", "아니오입니다. 같은 사람의 세 번째 열쇠도 지워야 합니다. `entry` 계정으로 쓸 수 있는 곳에 다른 열쇠나 자동 실행을 남겼을 수 있고, 다른 출품작도 읽었을 수 있습니다. 서버를 깨끗한 것으로 바꾸고 나간 파일의 범위를 확인해야 합니다."),
]
STORY = [("11월 16일 저녁", "출품자로 가입한 사람이 공개 열쇠를 적는 칸에 두 줄을 적어 냅니다. 첫 줄이 맞는 모양이라 통과합니다."), ("22:51", "첫 번째 줄의 열쇠로 들어와 파일만 주고받을 수 있는 것을 봅니다."), ("22:53 ~ 23:18", "두 번째 줄의 열쇠로 셸을 열고 다른 사람의 출품작을 가져갑니다."), ("11월 17일", "상영하지 않은 작품 세 편이 인터넷에 올라옵니다.")]
TODO = ["3번째와 4번째 줄의 열쇠를 지우고 그 출품자의 접수를 멈춥니다. 접속해 있는 연결도 끊습니다.", "정규식을 `/\\Assh-ed25519 [A-Za-z0-9+\\/]{68}\\z/`로 바꿉니다. 저장할 때 줄바꿈이 있으면 한 번 더 물리칩니다.", "묶는 일을 값의 앞에 붙이는 글에 맡기지 않습니다. `sshd_config`에서 `Match User entry` 아래에 `ForceCommand internal-sftp`와 `ChrootDirectory`를 두면 어느 열쇠로 들어와도 셸이 열리지 않습니다.",
        "출품자마다 계정이나 폴더를 나누어, 한 사람이 다른 사람의 작품을 읽을 수 없게 합니다.", "`entry` 계정이 쓸 수 있던 곳을 모두 살피고, 서버를 새로 만들어 옮깁니다. 앱의 다른 정규식에서도 `^`와 `$`를 찾아 고칩니다.", "작품이 나간 감독들에게 무엇이 언제 나갔는지 알리고, 올라온 곳에 지워 달라고 요청합니다."]
