"""사고 조사 연습의 아홉 번째 사건: 배포 역할이 어느 저장소의 작업인지 확인하지 않아, 남의 GitHub 저장소가 맡아 비싼 서버를 켰다."""

import json

ACCOUNT, ROLE, OURS, THEIRS = "111122223333", "shop-deploy", "my-shop/shop", "night-owl-31/hello-world"
HOME, FAR, SIZE, EACH = "ap-northeast-2", "us-east-1", "g5.12xlarge", 20
GITHUB = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"

TRUST = f"""\
{{
  "Version": "2012-10-17",
  "Statement": [
    {{
      "Effect": "Allow",
      "Principal": {{"Federated": "{GITHUB}"}},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {{
        "StringEquals": {{"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}
      }}
    }}
  ]
}}
"""
RIGHTS = """\
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::shop-site/*"
    },
    {
      "Effect": "Allow",
      "Action": ["ec2:RunInstances", "ec2:TerminateInstances"],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "*"
    }
  ]
}
"""


def _log() -> str:
    rows = []

    def add(at, identity, ip, region, source, name, asked, answer=None, error=""):
        rows.append({"eventTime": f"2027-01-{at}Z", "userIdentity": identity, "sourceIPAddress": ip, "awsRegion": region, "eventSource": f"{source}.amazonaws.com", "eventName": name,
                     **({"errorCode": error} if error else {}), "requestParameters": asked, "responseElements": answer})

    def enter(at, subject, ip, key):
        add(at, {"type": "WebIdentityUser", "userName": subject, "identityProvider": GITHUB}, ip, HOME, "sts", "AssumeRoleWithWebIdentity",
            {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/{ROLE}", "roleSessionName": "GitHubActions", "durationSeconds": 3600}, {"credentials": {"accessKeyId": key}, "subjectFromWebIdentityToken": subject})

    def act(at, ip, key, region, source, name, asked, error=""):
        add(at, {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/GitHubActions", "accessKeyId": key, "sessionContext": {"sessionIssuer": {"userName": ROLE}}},
            ip, region, source, name, asked, None, error)

    for n, at in enumerate(("12T05:10", "13T02:44", "14T07:31")):
        enter(f"{at}:08", f"repo:{OURS}:ref:refs/heads/main", f"198.51.100.{40 + n * 7}", f"ASIAEXAMPLEOURS000{n}0")
        act(f"{at}:20", f"198.51.100.{40 + n * 7}", f"ASIAEXAMPLEOURS000{n}0", HOME, "ec2", "RunInstances", {"instanceType": "t3.small", "instancesSet": {"items": [{"minCount": 1, "maxCount": 1}]}})
    thief, key = "203.0.113.140", "ASIAEXAMPLETHEIRS000"
    enter("14T16:02:11", f"repo:{THEIRS}:ref:refs/heads/main", thief, key)
    act("14T16:02:19", thief, key, FAR, "sts", "GetCallerIdentity", None)
    act("14T16:02:40", thief, key, FAR, "cloudtrail", "StopLogging", {"name": "shop-trail"}, "AccessDenied")
    for at in ("14T16:03:05", "14T16:03:31"):
        act(at, thief, key, FAR, "ec2", "RunInstances", {"instanceType": SIZE, "instancesSet": {"items": [{"minCount": 1, "maxCount": EACH}]}})
    return '{"Records": [\n' + ",\n".join(json.dumps(row) for row in rows) + "\n]}\n"


ACTIVITY = _log()
CLUES = [
    ("단서 1. 역할을 맡을 수 있는 사람", f"GitHub Actions가 배포할 때 맡는 역할(`{ROLE}`)의 신뢰 정책입니다. 쇼핑몰의 저장소는 `{OURS}`입니다.", TRUST, "code_checker"),
    ("단서 2. 역할이 할 수 있는 일", "같은 역할에 붙은 권한 정책입니다.", RIGHTS, "code_checker"),
    ("단서 3. 클라우드 활동 기록", f"1월 12일부터 14일까지의 CloudTrail 기록입니다. 시각은 UTC이고, 쇼핑몰은 서울 지역(`{HOME}`)만 씁니다.", ACTIVITY, "cloud_log"),
]
QUESTIONS = [
    ("신뢰 정책이 확인하지 않은 값의 이름은? (`aud`처럼 세 글자)", ["sub", "token.actions.githubusercontent.com:sub"],
     "`aud`는 누구에게 보내는 표인지 적은 값이라 어느 저장소에서나 같습니다. 누가 보낸 표인지 적은 값이 따로 있습니다.", "`sub`에는 저장소와 브랜치의 이름이 담깁니다. 이것을 보지 않으면 GitHub을 쓰는 누구의 작업이든 이 역할을 맡을 수 있습니다."),
    ("역할을 맡은 남의 저장소는? (주인/이름)", [THEIRS, f"repo:{THEIRS}", f"repo:{THEIRS}:ref:refs/heads/main"],
     f"`AssumeRoleWithWebIdentity`인 줄에서 `{OURS}`가 아닌 것을 찾으세요.", "비밀번호도 열쇠도 훔치지 않았습니다. 자기 저장소에서 평범한 작업을 돌리고, 역할의 번호만 적었습니다. 역할의 번호는 비밀이 아니라 로그나 공개된 설정 파일에서 알 수 있습니다."),
    ("그 저장소가 역할을 맡은 시각은 한국 시간으로? (월/일 시:분)", ["1/15 01:02", "01/15 01:02", "1월 15일 01:02", "1/15 1:02", "01:02", "1:02"],
     "기록의 시각에 아홉 시간을 더하세요. 날짜가 바뀝니다.", "한국의 새벽입니다. 배포는 늘 낮에 했으니 시각만 봐도 이상했습니다."),
    ("남의 저장소가 서버를 켠 지역은?", [FAR, "버지니아", "버지니아 북부"],
     "`RunInstances`의 `awsRegion`을 보세요.", "평소에 보지 않는 지역이라 콘솔의 서버 목록에는 아무것도 나오지 않았습니다. 요금이 나오고서야 알았습니다."),
    ("켜 달라고 한 비싼 서버는 모두 몇 대까지인가요?", [str(EACH * 2), f"{EACH * 2}대"],
     "`maxCount`를 더하세요. 두 번 요청했습니다.", f"`{SIZE}`는 그래픽 카드가 달린 서버입니다. 암호화폐를 캐는 데 많이 쓰입니다."),
    ("기록을 끄려던 시도를 막은 오류의 이름은?", ["AccessDenied", "접근 거부"],
     "`StopLogging`의 `errorCode`입니다.", "배포 역할에 기록을 끄는 권한이 없었던 덕분에 이 기록이 남았습니다. 권한을 좁혀 두면 뚫린 뒤에도 도움이 됩니다."),
    ("권한 정책에서, 켠 서버에 관리자 역할까지 붙일 수 있게 하는 동작은?", ["iam:PassRole", "PassRole"],
     "역할을 넘겨준다는 뜻의 이름입니다. 도구로 살펴보면 줄이 나옵니다.", "이번에는 쓰이지 않았지만, 관리자 역할을 붙인 서버를 켜고 그 안에서 계정 전체를 바꿀 수 있었습니다."),
]
STORY = [("1월 12~14일", f"`{OURS}`의 작업이 낮마다 역할을 맡아 배포합니다."), ("1월 15일 01:02:11", f"`{THEIRS}`의 작업이 같은 역할을 맡습니다. 신뢰 정책이 저장소를 확인하지 않아 그대로 허락됩니다."),
         ("01:02:40", "기록을 끄려다 권한이 없어 실패합니다."), ("01:03", f"쓰지 않는 지역({FAR})에 `{SIZE}`를 두 번에 걸쳐 {EACH * 2}대까지 켜 달라고 합니다."), ("아침", "요금 알림이 울립니다.")]
TODO = [f"`{FAR}`를 비롯한 모든 지역에서 모르는 서버를 끕니다. 역할의 '활성 세션 취소'를 눌러 이미 받아 간 임시 열쇠도 끊습니다. 임시 열쇠는 한 시간 동안 살아 있습니다.",
        f"신뢰 정책에 `token.actions.githubusercontent.com:sub`를 더해 `repo:{OURS}:ref:refs/heads/main`만 허락합니다. 새로 만든 저장소는 번호가 붙은 모양인지 확인합니다.",
        "`ec2:RunInstances`는 쓰는 지역과 서버 종류로 좁히고, `iam:PassRole`은 넘길 역할의 이름을 적습니다.", "쓰지 않는 지역을 계정 전체에서 막고, 요금 알림의 기준을 낮춥니다.",
        "내가 쓰지 않은 요금은 바로 클라우드 회사의 고객 지원에 알립니다.", "같은 신뢰 정책을 복사해 쓴 다른 역할이 있는지 모두 찾아 고칩니다."]
