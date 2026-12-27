"""사고 조사 연습의 백세 번째 사건: 급여 보고서를 만드는 프로그램이 모두가 쓰는 폴더에 정해진 이름으로 파일을 만들어, 같은 서버의 다른 계정이 달마다 복사해 갔다."""

TALK = """\
2029-01-17 14:05  급여 명세 212명

경영지원 다온
  "이번 달 급여표가 사내 익명 게시판에 올라왔어요. 급여 폴더는 저와 급여 프로그램만
   열 수 있고, 열어 본 기록도 저뿐이에요. 글에는 지난달 것도 있다고 적혀 있어요."

서버를 돌보는 이레
  "급여 폴더 /srv/pay는 700이에요. sudo 기록도 깨끗하고요. 그 서버에는 통계를 내는
   stats 계정도 로그인해요. 일반 계정이라 /srv/pay에는 들어가지 못해요."

이레가 다시 돌려 보면서 남긴 ls -l --time-style=full-iso (줄임)
  drwx------  2 pay  pay     4096  02:10:00  /srv/pay
  drwxrwxrwt 14 root root    4096  03:10:02  /tmp
  -rw-r--r--  1 pay  pay    48210  03:10:02  /tmp/payroll.csv
"""
CODE = """\
// payroll.go  매달 17일 03:10에 급여표를 만들어 급여 폴더에 넣는다. pay 계정으로 돈다
package main

import (
	"encoding/csv"
	"log"
	"os"
	"os/exec"

	"company.example/pay/sheet"
)

func main() {
	rows, err := sheet.ThisMonth()
	if err != nil {
		log.Fatal(err)
	}
	out, err := os.Create("/tmp/payroll.csv")
	if err != nil {
		log.Fatal(err)
	}
	if err := csv.NewWriter(out).WriteAll(rows); err != nil {
		log.Fatal(err)
	}
	out.Close()
	// 문서로 바꾸는 데 3분쯤 걸린다
	if err := exec.Command("/usr/bin/soffice", "--headless", "--convert-to", "pdf", "--outdir", "/srv/pay", "/tmp/payroll.csv").Run(); err != nil {
		log.Fatal(err)
	}
	os.Remove("/tmp/payroll.csv")
}
"""
SEEN = """\
# 1월 17일 새벽, 감사 기록에서 /tmp/payroll.csv가 나온 줄 (읽기 좋게 줄임)
03:10:02  uid=pay    payroll   만들기   /tmp/payroll.csv   성공
03:10:04  uid=pay    soffice   읽기     /tmp/payroll.csv   성공
03:10:31  uid=stats  cp        읽기     /tmp/payroll.csv   성공
03:12:47  uid=pay    payroll   지우기   /tmp/payroll.csv   성공

# stats 계정의 예약 작업 (crontab -l)
0  6 * * *   /home/stats/bin/daily-count
10 3 17 * *  sleep 30; cp /tmp/payroll.csv /home/stats/.cache/$(date +\\%m).csv
"""
CLUES = [
    ("단서 1. 두 사람의 말과 폴더의 권한", "급여 폴더에는 다른 사람이 들어간 흔적이 없습니다.", TALK, ""),
    ("단서 2. 급여표를 만드는 프로그램", "달마다 17일 새벽에 돕니다.", CODE, "code_checker"),
    ("단서 3. 감사 기록과 예약 작업", "그 파일의 이름이 나온 줄만 모았습니다.", SEEN, ""),
]
QUESTIONS = [
    ("급여표가 새어 나간 파일의 경로는 무엇인가요?", ["/tmp/payroll.csv"], "잠긴 급여 폴더 말고, 프로그램이 잠깐 쓰는 파일을 보세요.", "`/tmp/payroll.csv`입니다. 완성된 문서는 잠긴 폴더에 있었지만, 만드는 동안의 원본은 누구나 드나드는 `/tmp`에 있었습니다."),
    ("그 파일은 몇 초 동안 있었나요? 숫자만 적으세요.", ["165", "165초"], "단서 3에서 만든 시각과 지운 시각의 차이입니다.", "165초입니다. 2분 45초면 사람이 기다렸다가 복사하기에 충분하고, 예약 작업에게는 아주 깁니다. 짧게 있다가 지운다는 것은 막는 방법이 되지 않습니다."),
    ("`stats` 계정이 파일을 읽을 수 있게 한 것은 권한의 어느 부분인가요? 세 숫자로 된 권한(예: 700)을 적으세요.", ["644", "0644", "-rw-r--r--"], "단서 1의 마지막 줄에서 맨 뒤의 `r--`가 다른 사람의 자리입니다.", "`644`입니다. `os.Create`는 모두에게 여는 권한으로 만들고, 보통의 `umask`는 쓰기만 뺍니다. 폴더 `/tmp`의 끝에 붙은 `t`는 남의 파일을 지우지 못하게 할 뿐, 읽는 것은 막지 않습니다."),
    ("단서 2에서 고쳐야 할, 파일을 만드는 줄은 몇 번째 줄인가요? 숫자만 적으세요.", ["17", "17번째", "17행"], "도구에 넣으면 줄을 알려 줍니다.", "17번째 줄입니다. 이름이 늘 같아서 기다릴 수 있었고, 권한이 열려 있어서 읽을 수 있었습니다. `os.CreateTemp`는 짐작할 수 없는 이름을 쓰고 권한 600으로 만듭니다."),
    ("지난달 급여표도 같은 방법으로 나갔다고 볼 근거는 무엇인가요? 단서 3에서 그 일을 하는 명령의 이름을 적으세요.", ["cp", "crontab", "cron", "예약 작업"], "예약 작업의 두 번째 줄은 언제 도나요?", "`cp`입니다. 달마다 17일 03시 10분에 도는 예약 작업이고, 저장하는 이름에 달이 들어갑니다. 언제 등록했는지와 폴더에 남은 파일로 몇 달 치인지 확인합니다. 그 계정으로 누가 로그인했는지는 이 단서만으로 알 수 없습니다."),
]
STORY = [("그 전 어느 날", "누군가 `stats` 계정으로 `/tmp`에 잠깐 생기는 급여표를 보고, 시각에 맞춘 예약 작업을 등록합니다."), ("1월 17일 03:10:02", "급여 프로그램이 `/tmp/payroll.csv`를 권한 644로 만듭니다."),
         ("03:10:31", "예약 작업이 30초를 기다린 뒤 파일을 복사합니다."), ("03:12:47", "프로그램이 원본을 지웁니다. 급여 폴더에는 아무 흔적이 없습니다."), ("그날 낮", "급여표가 게시판에 올라옵니다.")]
TODO = ["`os.CreateTemp(\"/srv/pay\", \"payroll-*.csv\")`로 바꿔, 처음부터 잠긴 폴더 안에 나만 읽는 파일로 만듭니다.", "프로그램이 도중에 멈춰도 지워지도록 `defer os.Remove`를 씁니다. 지금은 문서로 바꾸다가 실패하면 급여표가 `/tmp`에 남습니다.", "systemd로 돌린다면 `PrivateTmp=yes`를 적어 그 프로그램만 보는 `/tmp`를 줍니다.",
        "`stats` 계정의 예약 작업과 파일을 증거로 남긴 뒤 지우고, 그 계정에 로그인한 기록을 찾습니다.", "급여가 나간 212명에게 알리고, 72시간 안에 신고가 필요한지 살펴봅니다."]
