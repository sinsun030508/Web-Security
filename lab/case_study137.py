"""사고 조사 연습의 백서른일곱 번째 사건: 가려진 비밀번호는 화면에서만 가려져 있었다."""

import base64

from lab.key_tool import letters
from lab.tfstate_tool import made_state

WORD = letters(24, 1371)
TALK = """\
2029-09-27 08:50  태권도장 관리 서비스 '도장수첩'을 혼자 만들고 운영하는 백도윤

  "어젯밤에 데이터베이스의 표가 모두 지워지고, 돈을 보내면 돌려주겠다는 글만 남았습니다. 백업이 있어서 되살리기는 했습니다.

   그런데 어떻게 들어왔는지 모르겠어요. 비밀번호는 무작위 24자라 맞힐 수가 없습니다. 테라폼 코드에는 비밀번호가 적혀 있지 않고, 변수에 sensitive = true를 붙여서 빌드 화면에도 (sensitive value)라고만 나와요. .gitignore에 *.tfstate도 넣어서 저장소에 올라간 적이 없습니다.

   데이터베이스 회사의 서비스가 뚫린 것 아닐까요? 우선 비밀번호는 바꿨습니다."
"""

STATE = made_state([
    ("managed", "aws_db_instance", "main", {"identifier": "dojang-db", "engine": "postgres", "endpoint": "dojang-db.cx7ex.ap-northeast-2.rds.amazonaws.com:5432", "username": "dojang", "password": WORD, "publicly_accessible": True}, ["password"]),
    ("managed", "aws_security_group", "db", {"name": "dojang-db", "ingress": [{"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "description": "from home"}]}, []),
    ("managed", "aws_iam_access_key", "uploader", {"user": "photo-uploader", "status": "Active", "secret": letters(40, 1372)}, ["secret"]),
    ("managed", "aws_instance", "web", {"instance_type": "t3.small", "user_data_base64": base64.b64encode(b"#!/bin/bash\ndnf install -y dojang\nsystemctl enable --now dojang\n").decode()}, []),
])

FLOW = """\
공개 저장소 dojang-note의 .github/workflows/deploy.yml (9월 12일에 고친 부분)

  - run: terraform apply -auto-approve
    env:
      TF_VAR_db_password: ${{ secrets.DB_PASSWORD }}
  - name: 문제가 생기면 보려고 남김
    uses: actions/upload-artifact@v4
    with:
      name: terraform-debug
      path: infra/
      include-hidden-files: true
      retention-days: 30

빌드 화면의 기록

  # aws_db_instance.main will be updated in-place
    ~ password = (sensitive value)

  Artifact terraform-debug has been successfully uploaded!  (파일 14개, terraform.tfstate 포함)
"""

LOGS = """\
기록을 모은 것 (한국 시각)

  2029-09-12 21:05  GitHub    terraform-debug 결과물을 처음 올림. 그 뒤로 배포할 때마다 올림 (모두 9개)
  2029-09-26 23:14  DB        connection received: host=198.51.100.77
  2029-09-26 23:14  DB        connection authorized: user=dojang database=dojang   (틀린 시도 없음)
  2029-09-26 23:16  DB        표 11개를 읽음 (회원 1,940명의 이름, 보호자의 전화번호)
  2029-09-26 23:21  DB        표 11개를 지우고 read_me 표를 만듦
  2029-09-27 07:40  AWS       photo-uploader의 열쇠로 ListBuckets  198.51.100.77   성공
  2029-09-27 08:30  도윤      데이터베이스의 비밀번호를 바꿈

  GitHub은 누가 결과물을 받아 갔는지 저장소 주인에게 보여 주지 않음
"""

CLUES = [("단서 1. 만든 사람의 이야기", "막았다고 말한 것 세 가지가 각각 어디를 막는 것인지 적어 보세요.", TALK, ""),
         ("단서 2. 결과물에 들어 있던 terraform.tfstate", "저장소가 아니라 빌드의 결과물에서 나온 파일입니다. 도구로 열어 비밀번호 말고 무엇이 더 들어 있는지 보세요.", STATE, "tfstate_tool"),
         ("단서 3. 배포 설정과 빌드 화면", "화면에서 가려진 것과, 올라간 파일을 견주세요. 저장소는 공개입니다.", FLOW, ""),
         ("단서 4. 모은 기록", "같은 주소가 한 일을 끝까지 따라가세요. 비밀번호를 바꾸기 전에 일어난 일이 더 있습니다.", LOGS, "")]
QUESTIONS = [
    ("상태 파일이 밖으로 나간 결과물(artifact)의 이름은 무엇인가요?", ["terraform-debug"], "단서 3에서 `upload-artifact`를 보세요.", "`terraform-debug`입니다. `.gitignore`는 Git에 올리는 것만 막습니다. 빌드 서버에서 만들어진 `infra/` 폴더를 통째로 올리면서 상태 파일도 함께 나갔습니다. 공개 저장소의 결과물은 GitHub에 로그인한 누구나 받습니다."),
    ("화면에서는 비밀번호를 가렸지만 상태 파일에는 그대로 적히게 둔 테라폼의 설정은 무엇인가요?", ["sensitive", "sensitive = true", "sensitive=true"], "단서 1에서 도윤이 믿고 있던 설정입니다. 단서 2를 도구로 열어 보세요.", "`sensitive = true`입니다. 화면과 빌드 기록에서만 가립니다. 상태 파일과 `plan` 파일에는 글자 그대로 적힙니다."),
    ("데이터베이스에 접속한 주소는 무엇인가요?", ["198.51.100.77"], "단서 4의 connection received를 보세요.", "`198.51.100.77`입니다. 틀린 시도 없이 한 번에 들어왔습니다. 맞혀 본 것이 아니라 이미 알고 있었습니다."),
    ("데이터베이스의 비밀번호 말고, 아직 살아 있어 지금 끊어야 할 열쇠의 주인(user)은 누구인가요?", ["photo-uploader", "aws_iam_access_key.uploader", "uploader"], "단서 2의 결과에서 두 번째 비밀 값을 찾고, 단서 4에서 그 이름을 찾으세요.", "`photo-uploader`입니다. 같은 파일에 AWS 열쇠도 있었고, 아침 7시 40분에 이미 쓰였습니다. 비밀번호 하나만 바꾸면 사건은 끝나지 않습니다. 상태 파일이 새면 **그 안의 모든 값**을 바꿉니다."),
    ("비밀번호를 알아도 바깥에서 접속하지 못하게 막았어야 할 포트의 번호는 무엇인가요?", ["5432", "5432번"], "단서 2의 결과에서 '관리용 포트'를 보세요.", "`5432`입니다. 'from home'이라고 적어 두고 인터넷 전체(`0.0.0.0/0`)에 열어 두었습니다. 앱 서버에서만 열어 두었다면 비밀번호가 새어도 접속하지 못했습니다."),
]
STORY = [("9월 12일", "문제를 살펴보려고 `infra/` 폴더를 결과물로 올리게 고칩니다. 상태 파일이 함께 올라갑니다."), ("9월 12일부터", "공개 저장소의 결과물 9개를 누구나 받을 수 있습니다."), ("9월 26일 23:14", "비밀번호를 아는 사람이 열린 5432 포트로 한 번에 들어옵니다."), ("23:16~23:21", "회원 정보를 읽고, 표를 지우고, 협박 글을 남깁니다."), ("9월 27일 07:40", "같은 사람이 상태 파일의 AWS 열쇠도 써 봅니다.")]
TODO = ["`photo-uploader`의 열쇠를 바로 끕니다. 그 열쇠가 한 일을 CloudTrail에서 모두 찾습니다. 사진 저장소를 볼 수 있었다면 사진도 새어 나간 것으로 봅니다.", "결과물 9개를 지우고 `upload-artifact` 단계를 뺍니다. 꼭 필요하면 `infra/` 전체가 아니라 필요한 기록 파일만 올립니다.", "데이터베이스의 5432 포트를 앱 서버의 보안 그룹에서만 열고, 바깥 주소를 없앱니다.", "표를 지우기 전에 **읽었습니다.** 되살렸다고 끝난 것이 아니므로 회원과 보호자에게 알립니다. 1,000명이 넘으므로 72시간 안에 개인정보보호위원회나 한국인터넷진흥원에 신고합니다.", "돈을 보내지 않습니다. 이런 글을 남기는 사람은 자료를 갖고 있지 않은 때가 많고, 백업도 있습니다.", "상태 파일은 읽을 사람을 정한 저장소로 옮기고, 비밀번호는 `password_wo`나 `manage_master_user_password`로 상태 파일에 남지 않게 합니다."]
