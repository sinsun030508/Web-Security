"""사고 조사 연습의 백열두 번째 사건: 저장소는 아무도 고치지 않았는데, 배포할 때 내려받은 도구의 태그가 다른 커밋으로 옮겨져 있었다."""

from lab.git_log import numbered, written

OLD, FAKE = numbered(511), numbered(577)

TALK = """\
2029-03-09 08:50  마을 도서관의 행사 안내 사이트

글을 올리는 나래
  "행사 신청 단추를 누르면 모르는 결제 화면이 떠요. 어제저녁까지는 괜찮았어요."

서버를 돌보는 이룸
  "저장소부터 봤는데 3월 5일 뒤로 커밋이 하나도 없어요. 배포 설정 파일도 지난가을 그대로예요. 밤마다 저절로 도는 배포가 있고, 3월 7일 밤과 8일 밤 모두 초록불이었어요.
   그런데 웹 호스팅 화면에는 9일 새벽 2시 15분에 배포가 하나 더 있어요. 우리 열쇠로 한 배포인데, 저도 나래 님도 하지 않았어요."

이룸
  "사진을 줄이는 도구를 만든 분께 전화했더니, 3월에는 아무것도 올리지 않았대요. 그분 저장소를 작년에 받아 둔 것이 있어서 git fetch를 해 봤어요."
"""

WORKFLOW = """\
# .github/workflows/deploy.yml
name: 밤마다 배포
on:
  schedule:
    - cron: "0 14 * * *"
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: photo-tools/shrink@v2
        with:
          folder: public/photos
      - run: ./deploy.sh public
        env:
          HOST_TOKEN: ${{ secrets.HOST_TOKEN }}
"""

RUNS = f"""\
== 3월 7일 밤 배포 (성공, 1분 12초) ==
2029-03-07T14:00:21Z Getting action download info
2029-03-07T14:00:22Z Download action repository 'photo-tools/shrink@v2' (SHA:{OLD})
2029-03-07T14:00:41Z 사진 214장을 줄였습니다.
2029-03-07T14:01:30Z 배포했습니다.

== 3월 8일 밤 배포 (성공, 1분 19초) ==
2029-03-08T14:00:19Z Getting action download info
2029-03-08T14:00:20Z Download action repository 'photo-tools/shrink@v2' (SHA:{FAKE})
2029-03-08T14:00:40Z 사진 214장을 줄였습니다.
2029-03-08T14:00:47Z 다음 단계를 준비합니다.
2029-03-08T14:01:35Z 배포했습니다.
"""


def tool_log():
    """도구 저장소에서 `git fetch --tags`와 `git log`를 한 결과."""
    mail, sign = "ideun@photo-tools.example", "G SHA256:ideun-desktop"
    words = ["가로가 긴 사진을 바르게 줄임", "webp를 읽음", "폴더 안의 폴더도 찾음", "설명 글을 다듬음", "빈 폴더에서 멈추지 않음", "같은 사진은 건너뜀", "시험을 더함", "큰 사진의 기억 공간을 줄임", "판 번호를 올림", "png의 투명한 곳을 지킴", "느린 곳을 고침"]
    rows = [(numbered(500 + n), "강이든", mail, f"2028-{n // 2 + 4:02}-{n * 2 + 3:02}T20:{n * 5:02}:00+09:00", sign, word, ["M\tREADME.md" if "설명" in word else "M\tsrc/shrink.js"]) for n, word in enumerate(words)]
    rows += [(OLD, "강이든", mail, "2028-10-02T21:10:00+09:00", sign, "v2.3.0", ["M\tpackage.json", "M\tdist/index.js"]),
             (FAKE, "강이든", mail, "2028-05-11T21:10:00+09:00", "N ", "docs: fix typo", ["M\tREADME.md", "M\taction.yml", "A\tdist/setup.js"])]
    return f"From https://github.com/photo-tools/shrink\n ! [rejected]        v2         -> v2  (would clobber existing tag)\n" + written(rows, {OLD: "HEAD -> main, origin/main, tag: v2.3.0", FAKE: "tag: v2"})


CLUES = [("단서 1. 아침의 대화", "저장소에는 아무 일도 없었습니다.", TALK, ""),
         ("단서 2. 배포 설정", "지난가을부터 바뀌지 않은 파일입니다. 남이 만든 도구를 두 개 씁니다.", WORKFLOW, "code_checker"),
         ("단서 3. 이틀 밤의 배포 기록", "둘 다 성공했습니다. 두 기록에서 다른 곳을 찾아보세요.", RUNS, ""),
         ("단서 4. 사진 도구의 저장소", "이룸 님이 작년에 받아 둔 저장소에서 `git fetch --tags`와 `git log`를 한 결과입니다.", tool_log(), "git_log")]
QUESTIONS = [
    ("3월 7일과 8일의 배포에서 다른 코드를 내려받은 도구는 무엇인가요?", ["photo-tools/shrink", "shrink", "photo-tools/shrink@v2", "사진 줄이는 도구", "사진 도구"], "단서 3에서 `Download action repository`로 시작하는 두 줄을 견주세요.", "`photo-tools/shrink`입니다. 배포 설정에는 두 날 모두 `@v2`라고 적혀 있지만, 괄호 안의 커밋 번호가 다릅니다."),
    ("배포 설정을 고치지 않았는데 다른 코드가 돌았습니다. 무엇이 다른 커밋으로 옮겨졌나요?", ["태그", "v2", "v2 태그", "태그 v2", "tag"], "단서 4를 도구로 열고 `움직인 태그와 가지`를 보세요.", "태그 `v2`입니다. 태그는 커밋에 붙인 이름표라 올릴 수 있는 사람이 언제든 다시 붙입니다. 전에 받아 둔 저장소가 있어 `would clobber existing tag`라는 줄이 나왔습니다. 새로 받았다면 아무 표시도 없습니다."),
    ("8일 밤에 내려받은 커밋 번호의 앞 일곱 글자를 적으세요.", [FAKE[:7], FAKE[:10], FAKE], "단서 3의 두 번째 기록에 있습니다. 단서 4의 결과에도 같은 번호가 나옵니다.", f"`{FAKE[:7]}`입니다. 제목은 오타를 고쳤다고 하지만 `action.yml`을 바꾸고 `dist/setup.js`를 더했습니다."),
    ("그 커밋에도 이든 님의 이름과 메일이 적혀 있습니다. 다른 커밋에는 모두 있고 이 커밋에만 없는 것은 무엇인가요?", ["서명", "커밋 서명", "sign", "signature"], "도구의 결과에서 `늘`로 시작하는 줄을 보세요.", "서명입니다. 이름과 메일, 시각은 커밋하는 사람이 마음대로 적습니다. 이 커밋은 시각까지 열 달 전으로 적어 오래된 것처럼 꾸몄습니다. 서명은 열쇠가 있어야 만들 수 있습니다."),
    ("다시 이런 일을 겪지 않으려면 배포 설정의 `@v2` 자리에 무엇을 적어야 하나요?", ["커밋 번호", "커밋 해시", "해시", "SHA", "커밋 번호 40자", "커밋 SHA", "커밋"], "단서 2를 도구로 열면 고치는 법이 나옵니다.", "커밋 번호 40자입니다. 번호는 내용으로 계산되어 다른 코드에 옮겨 붙일 수 없습니다. 옆에 `# v2.3.0`이라고 적어 두면 읽기도 쉽습니다."),
]
STORY = [("2028년 10월 2일", "이든 님이 v2.3.0을 내고 `v2` 태그를 붙입니다."), ("3월 7일 밤", "마지막으로 진짜 도구가 돕니다."), ("3월 8일", "누군가 이든 님의 계정으로 `v2` 태그를 새 커밋으로 옮깁니다. 커밋에는 이든 님의 이름과 작년 날짜를 적습니다."), ("3월 8일 23:00", "도서관의 밤 배포가 바뀐 도구를 내려받습니다. 도구는 사진을 줄인 뒤, 다음 단계에서 쓸 `HOST_TOKEN`을 가로챌 준비를 합니다."),
         ("3월 9일 02:15", "가로챈 열쇠로 누군가 직접 배포합니다. 신청 단추가 가짜 결제 화면으로 이어집니다.")]
TODO = ["`HOST_TOKEN`을 곧바로 버리고 새로 만든 뒤, 3월 7일의 내용으로 다시 배포합니다. 열쇠를 바꾸기 전에 배포하면 다시 덮어써집니다.", "새벽 2시 15분부터 가짜 결제 화면을 본 사람이 있는지 접속 기록에서 찾아 알립니다.", "남이 만든 도구는 모두 커밋 번호 40자로 적습니다. 번호를 올리는 일은 Dependabot 같은 도구가 요청으로 올리게 하고 읽은 뒤 합칩니다.",
        "사진 줄이기와 배포를 다른 작업(job)으로 나눕니다. 같은 작업의 앞 단계는 뒤 단계의 환경을 바꿀 수 있습니다.", "이든 님은 계정의 비밀번호와 토큰을 모두 바꾸고, 태그를 옮기지 못하게 저장소 규칙을 둡니다. 이 도구를 쓰는 다른 곳에도 알려야 합니다."]
