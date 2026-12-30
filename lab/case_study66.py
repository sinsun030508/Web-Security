"""사고 조사 연습의 예순여섯 번째 사건: 한 사람의 승인을 받아야 합쳐지는 저장소에서, 아무도 보지 않은 PR이 규칙대로 합쳐졌다."""

REPORT = """\
2028-06-08 10:05  공연 예매 사이트의 고객센터
  "어제 저녁부터 표를 산 손님 세 분의 카드가 다른 곳에서 쓰였다고 합니다.
   세 분 모두 우리 사이트에서 결제한 지 한 시간 안에 일어난 일입니다."

개발팀장
  "결제 화면에 처음 보는 주소로 카드 번호를 보내는 코드가 있어서 지웠습니다. PR 318로 들어온 거예요.
   main은 한 사람이 승인해야 합쳐집니다. 기록에도 승인 한 명이 있고요.
   그런데 우리 팀 네 명 가운데 그 PR을 본 사람이 없습니다."

외주 개발자 박 (GitHub 계정 pine-park)
  "제 이름으로 되어 있지만 저는 그날 공연장에 있었습니다. 노트북은 집에 있었고요.
   아, 그 주에 새 노트북으로 옮기면서 설정 파일을 공개 저장소에 올려 두긴 했습니다."
"""
PULL = """\
PR 318  "안내 문구 오타 고침"      pine-park:  fix-typo -> main      (시각은 한국 시각)

2028-06-07 18:40:12  pine-park            가지 fix-typo를 만들고 커밋 1개를 올림
                                            public/js/checkout.js            +9  -1
                                            .github/workflows/label.yml      +14 -0
2028-06-07 18:40:55  pine-park            PR을 엶
2028-06-07 18:41:20  github-actions[bot]  Approved   "확인했습니다"
2028-06-07 18:41:48  pine-park            main에 합침 (필요한 승인 1 / 받은 승인 1)
2028-06-07 18:41:50  pine-park            가지 fix-typo를 지움
2028-06-07 18:44:31  github-actions[bot]  production에 배포함

pine-park의 다른 활동
2028-06-05 22:13  공개 저장소 dotfiles에 "새 노트북 설정"을 올림
                    .zshrc  .gitconfig  .config/gh/hosts.yml
2028-06-07 18:31  모르는 주소 203.0.113.87에서 토큰으로 저장소를 내려받음
"""
WORKFLOW = """\
name: label
on:
  pull_request:
    types: [opened]
permissions:
  contents: read
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr review --repo "$GITHUB_REPOSITORY" --approve --body "확인했습니다" 318
        env:
          GH_TOKEN: ${{ github.token }}
"""
SETTINGS = """\
{
  "full_name": "todaystage/ticket",
  "private": true,
  "owner": {"login": "todaystage", "type": "Organization"},
  "default_branch": "main"
}
{
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": false,
    "require_last_push_approval": false,
    "required_approving_review_count": 1
  },
  "enforce_admins": {"enabled": true},
  "allow_force_pushes": {"enabled": false},
  "allow_deletions": {"enabled": false}
}
{
  "enabled": true,
  "allowed_actions": "selected",
  "sha_pinning_required": true
}
{
  "default_workflow_permissions": "read",
  "can_approve_pull_request_reviews": true
}
[
  {"login": "seo-lead", "type": "User", "permissions": {"admin": true, "push": true, "pull": true}, "role_name": "admin"},
  {"login": "pine-park", "type": "User", "permissions": {"admin": false, "push": true, "pull": true}, "role_name": "write"}
]
"""
CLUES = [
    ("단서 1. 세 사람의 말", "고객센터, 개발팀장, 외주 개발자에게 들은 것입니다.", REPORT, ""),
    ("단서 2. PR 318의 기록", "PR에서 있었던 일을 시간 순서로 옮겼습니다. 아래에는 같은 계정의 다른 활동이 있습니다.", PULL, ""),
    ("단서 3. 함께 들어온 작업 파일", "PR 318의 `.github/workflows/label.yml`입니다. GitHub Actions는 `pull_request`에서 PR에 담긴 작업 파일을 그대로 실행합니다.", WORKFLOW, "code_checker"),
    ("단서 4. 저장소의 설정", "팀장이 `gh api`로 받은 저장소의 설정입니다. 차례로 저장소, main의 보호, Actions의 허락, 자동 토큰, 사람입니다.", SETTINGS, "ghrepo_tool"),
]
QUESTIONS = [
    ("PR 318을 승인한 계정의 이름은?", ["github-actions[bot]", "github-actions", "github-actions bot"], "단서 2에서 `Approved`가 있는 줄을 보세요.", "사람이 아니라 저장소의 자동 토큰입니다. 규칙은 '쓰기 권한이 있는, PR을 만들지 않은 누군가'의 승인 하나를 요구했고, 자동 토큰은 그 조건에 맞았습니다."),
    ("PR을 열고 합치기까지 몇 초 걸렸나요?", ["53", "53초"], "단서 2의 'PR을 엶'과 'main에 합침'의 시각을 빼세요.", "18:40:55에 열어 18:41:48에 합쳤습니다. 사람이 코드를 읽을 시간이 아닙니다. 이렇게 빠른 승인은 알림을 걸 만한 신호입니다."),
    ("승인을 실행한 파일의 이름은? (경로 없이)", ["label.yml", ".github/workflows/label.yml"], "PR에 담긴 파일 두 개 가운데 하나입니다. 단서 3을 읽어 보세요.", "이름은 꼬리표를 붙이는 작업이지만, 하는 일은 `gh pr review --approve` 하나입니다. main에 없던 파일인데도 돌았습니다. 같은 저장소의 가지에서 온 PR은 그 PR의 작업 파일로 실행하기 때문입니다."),
    ("자동 토큰의 처음 권한은 `read`였습니다. 그런데 승인할 수 있게 해 준, 작업 파일의 한 줄은?", ["pull-requests: write", "pull-requests:write"], "단서 3의 `permissions` 아래를 보세요.", "처음 권한은 적지 않았을 때의 값일 뿐입니다. 쓰기 권한이 있는 사람이 만든 작업은 파일에 적어서 더 받을 수 있습니다. 처음 권한을 읽기로 둔 것만으로는 막히지 않습니다."),
    ("단서 4에서, 껐다면 이 승인이 거절되었을 설정의 이름은?", ["can_approve_pull_request_reviews", "can_approve_pull_request_reviews: true", "can_approve_pull_request_reviews true"], "자동 토큰의 설정 두 개 가운데 하나입니다. 도구로 열어도 나옵니다.", "화면에서는 Settings > Actions > General의 'Allow GitHub Actions to create and approve pull requests'입니다. 이것을 끄면 작업 파일에 무엇을 적어도 승인하지 못합니다."),
    ("공격자는 pine-park의 토큰을 어느 저장소에서 얻었을까요? (저장소의 이름)", ["dotfiles"], "단서 2의 아래쪽에서 6월 5일에 올린 파일들을 보세요. `hosts.yml`은 `gh`가 로그인 정보를 두는 파일입니다.", "`gh`는 보통 컴퓨터의 열쇠고리에 토큰을 두지만, 열쇠고리가 없는 곳에서는 `~/.config/gh/hosts.yml`에 그대로 적습니다. 폴더를 통째로 올리면 토큰도 함께 올라갑니다."),
]
STORY = [("6월 5일 22:13", "박이 설정 파일을 공개 저장소에 올립니다. 그 안에 GitHub 토큰이 있었습니다."), ("6월 7일 18:31", "누군가 그 토큰으로 예매 사이트의 저장소를 내려받습니다."), ("18:40", "결제 화면을 고친 코드와, 스스로 승인하는 작업 파일을 한 PR에 담습니다."), ("18:41:20", "자동 토큰이 PR을 승인합니다."),
         ("18:41:48", "승인 한 명을 채운 PR이 main에 합쳐집니다."), ("18:44", "바뀐 결제 화면이 배포되고 카드 번호가 나가기 시작합니다."), ("6월 8일 10:05", "고객센터가 손님 세 명의 피해를 알립니다.")]
TODO = ["pine-park의 토큰을 모두 지우고, dotfiles에서 파일을 빼는 것과 별개로 그 토큰은 새어 나간 것으로 봅니다. 같은 토큰으로 닿는 다른 저장소도 봅니다.", "`can_approve_pull_request_reviews`를 끕니다. 조직의 설정에서 끄면 새 저장소에도 걸립니다.", "`.github/workflows`와 결제 화면은 CODEOWNERS에 적고 `require_code_owner_reviews`를 켭니다. 그러면 정한 사람의 승인만 셉니다.",
        "6월 7일 18:44부터 코드를 지울 때까지 결제한 손님을 모두 찾아 알리고, 카드사와 신고할 곳에 알립니다.", "production 환경에 확인하는 사람을 두어, 합쳐진 코드가 저절로 나가지 않게 합니다.", "그 저장소에서 `github-actions[bot]`이 승인한 다른 PR이 있는지 모두 찾아봅니다."]
