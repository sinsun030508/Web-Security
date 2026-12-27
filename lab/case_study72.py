"""사고 조사 연습의 일흔두 번째 사건: 외주 업체 한 곳에 넘기려던 디스크 사본을 네 시간 동안 모두에게 공개했고, 그 사이에 모르는 계정이 복사해 갔다."""

import json

ACCOUNT, PARTNER, SNAP, REGION = "111122223333", "444455556666", "snap-0a1b2c3d4e5f60718", "ap-northeast-2"

TALK = f"""\
2028-07-24 10:30  자전거 대여 서비스 '두바퀴'

고객 지원
  "주말부터 회원들이 전화를 해요. 면허증 사진까지 가진 사람이 렌터카를 빌리려 했다고요. 우리 말고는 그 사진을 낸 곳이 없답니다."

서버를 맡은 민재
  "저장소도 데이터베이스도 바깥에서 들어온 기록이 없습니다. 비밀번호도 새지 않았고요.
   지난주 수요일 오후에 외주 업체에 서버의 디스크 사본을 하나 넘겼어요. 속도 시험을 해 준다고 해서요.
   업체가 불러 준 계정 번호를 넣으니 오류가 나서, 급한 대로 공유 범위를 넓게 잡았습니다. 업체가 받았다고 해서 퇴근 전에 되돌렸고요.
   번호는 아무도 모르는데 그 몇 시간에 누가 찾겠어요?"

외주 업체 지훈
  "네, 수요일 14시 41분에 저희 계정({PARTNER})으로 한 번 복사했습니다. 그 뒤로는 손대지 않았어요."
"""
SCRIPT = f"""\
#!/bin/sh
# 외주 업체에 디스크 사본 넘기기 (민재, 2028-07-19)
set -eu

copy={SNAP}

# 업체가 메일로 준 번호. 오류가 난다: InvalidUserID.Malformed
# aws ec2 modify-snapshot-attribute --snapshot-id "$copy" --attribute createVolumePermission \\
#   --operation-type add --user-ids 4444-5555-6666

aws ec2 disable-snapshot-block-public-access --region {REGION}
aws ec2 modify-snapshot-attribute --snapshot-id "$copy" --attribute createVolumePermission \\
  --operation-type add --group-names all
echo "업체에 번호 전달: $copy"
"""


def _log() -> str:
    rows = []

    def add(at, name, asked, error=""):
        rows.append({"eventTime": f"2028-07-19T{at}Z", "userIdentity": {"type": "IAMUser", "userName": "minjae", "accessKeyId": "ASIAEXAMPLE"}, "sourceIPAddress": "198.51.100.14", "awsRegion": REGION,
                     "eventSource": "ec2.amazonaws.com", "eventName": name, **({"errorCode": error} if error else {}), "requestParameters": asked, "eventType": "AwsApiCall"})

    def taken(at):  # 가져간 계정이 아니라 사본의 주인에게 남는 줄. 칸은 줄여 적었다
        rows.append({"eventTime": f"2028-07-19T{at}Z", "userIdentity": {"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}, "awsRegion": REGION,
                     "eventSource": "ec2.amazonaws.com", "eventName": "SharedSnapshotCopyInitiated", "requestParameters": {"snapshotId": SNAP}, "eventType": "AwsServiceEvent"})

    def share(at, way, who, error=""):
        add(at, "ModifySnapshotAttribute", {"snapshotId": SNAP, "attributeType": "CREATE_VOLUME_PERMISSION", "createVolumePermission": {way: {"items": [who]}}}, error)

    add("04:48:20", "CreateSnapshot", {"volumeId": "vol-0f1e2d3c4b5a69788"})
    share("05:03:11", "add", {"userId": "4444-5555-6666"}, "Client.InvalidUserID.Malformed")
    add("05:09:37", "DisableSnapshotBlockPublicAccess", {"DisableSnapshotBlockPublicAccessRequest": {}})
    share("05:12:05", "add", {"group": "all"})
    taken("05:34:50")
    taken("05:41:22")
    share("09:02:43", "remove", {"group": "all"})
    return "[\n" + ",\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n]\n"


LOG = _log()
DISK = """\
# 사본과 똑같은 디스크를 새로 붙여 살펴본 것
# 민재 님의 말: 앱은 6월부터 열쇠 대신 서버에 붙인 역할을 쓴다. 옛 열쇠는 끄는 것을 잊었다
$ ls -l --time-style=long-iso /mnt/copy/srv/bikes
-rw-r----- 1 bikes bikes  9120 2028-07-18 17:20 app.py
-rw------- 1 bikes bikes   412 2028-05-02 10:11 .env
drwxr-x--- 2 bikes bikes  4096 2028-07-19 03:00 export

$ cut -d= -f1 /mnt/copy/srv/bikes/.env        # 이름만. 값은 가림
DB_HOST
DB_PASSWORD
PHOTO_BUCKET
PHOTO_ACCESS_KEY
PHOTO_SECRET_KEY

$ ls /mnt/copy/srv/bikes/export
members-20280719.csv                           # 새벽마다 만드는 회원 목록

$ aws iam get-access-key-last-used (PHOTO_ACCESS_KEY의 열쇠)
마지막으로 쓴 때 2028-07-22 02:17 (한국 시각), 서비스 s3
"""
CLUES = [
    ("단서 1. 세 사람의 말", "고객 지원, 서버 담당자, 외주 업체에게 들은 것입니다. 모두 한국 시각입니다.", TALK, ""),
    ("단서 2. 사본을 넘길 때 쓴 스크립트", "민재 님의 컴퓨터에 남아 있던 것입니다. `#`으로 시작하는 줄은 돌지 않습니다.", SCRIPT, "code_checker"),
    ("단서 3. 클라우드의 활동 기록", "7월 19일의 기록 가운데 사본과 관련된 것입니다. 시각은 UTC라서 한국 시각보다 아홉 시간 늦게 보입니다. `SharedSnapshotCopyInitiated`는 공유한 사본을 다른 계정이 복사하기 시작했다는 뜻이며, 칸은 줄여 적었습니다.", LOG, "cloud_log"),
    ("단서 4. 사본에 들어 있던 것", "같은 디스크를 새 서버에 붙여 본 것입니다.", DISK, ""),
]
QUESTIONS = [
    ("사본을 모든 AWS 계정에 공개한 선택지는? `--`로 시작하는 이름과 값을 함께 적으세요.", ["--group-names all", "group-names all", "--group-names=all"], "단서 2의 마지막 `aws` 명령을 보세요.", "`all`은 '우리 회사 모두'가 아니라 세상의 모든 AWS 계정입니다. 번호를 넣은 앞의 명령이 실패한 까닭은 하이픈이었습니다. `444455556666`으로 적으면 되었습니다."),
    ("공개한 지 몇 분 만에 처음으로 복사되었나요? 숫자만 적으세요.", ["22", "22분"], "단서 3에서 `group`이 `all`인 줄과 첫 `SharedSnapshotCopyInitiated`의 시각을 견주세요.", "05:12에 열고 05:34에 가져갔습니다. 번호를 몰라도 됩니다. 공개된 사본은 누구나 목록으로 볼 수 있어, 새로 올라온 것을 계속 살피는 프로그램이 있습니다."),
    ("복사는 두 번 있었습니다. 외주 업체가 한 것이 아닌 쪽의 시각은? (단서 3에 적힌 UTC로, 예: 01:23)", ["05:34", "05:34:50", "5:34"], "지훈 님이 말한 14시 41분을 UTC로 바꾸면 몇 시인가요?", "14시 41분은 UTC로 05:41입니다. 05:34의 복사는 업체도 우리도 모르는 계정입니다. 다만 이 기록의 줄인 칸만으로는 그 계정이 누구인지 알 수 없습니다."),
    ("그 직전에 끈, 켜져 있었다면 공개 자체가 되지 않았을 설정은? (단서 3의 이벤트 이름)", ["DisableSnapshotBlockPublicAccess", "SnapshotBlockPublicAccess", "스냅숏 공개 막기", "공개 막기", "block public access"], "05:09의 줄을 보세요.", "이 설정은 모두에게 공개하는 것만 막습니다. 업체의 번호를 적어 넘기는 일은 켜 둔 채로도 됩니다. 끄라고 말하는 오류를 만나면, 하려는 일이 정말 공개인지부터 물어야 합니다."),
    ("면허증 사진은 디스크에 없었습니다. 사진을 꺼내 가는 데 쓴 것으로 보이는, 디스크에 든 파일의 이름은?", [".env", "env", "/srv/bikes/.env"], "단서 4에서 사진 저장소의 열쇠는 어디에 있나요? 마지막으로 쓴 때도 보세요.", "사본에는 서버의 비밀 값이 그대로 들어 있습니다. 앱은 6월부터 이 열쇠를 쓰지 않는데 7월 22일 새벽에 쓰였으니, 우리가 쓴 것이 아닙니다. 어느 사진을 꺼냈는지는 저장소의 접속 기록을 보아야 합니다."),
    ("퇴근 전에 공개를 취소한 것으로 새어 나가는 일이 멈추었나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "취소하기 전에 이미 끝난 일이 있습니다.", "복사된 것은 상대 계정의 것이 되어, 우리가 지울 수 없습니다. 그래서 되돌린 순간이 아니라 공개한 순간부터 모두 새어 나간 것으로 보고, 안에 든 열쇠를 모두 바꾸어야 했습니다."),
]
STORY = [("7월 19일 14:03", "업체의 번호를 하이픈째 넣어 공유가 실패합니다."), ("14:09", "공개 막기를 끕니다."), ("14:12", "사본을 모든 계정에 공개합니다. 암호화하지 않은 사본이라 그대로 됩니다."), ("14:34", "모르는 계정이 사본을 복사합니다."), ("14:41", "업체가 사본을 복사합니다."),
         ("18:02", "공개를 취소합니다. 공개 막기는 다시 켜지 않습니다."), ("7월 22일 새벽", "사본에 들어 있던 열쇠로 사진 저장소를 연 것으로 보입니다."), ("7월 24일", "면허증 사진이 쓰였다는 회원들의 전화가 옵니다.")]
TODO = ["잊고 있던 사진 저장소의 옛 열쇠를 지우고, 데이터베이스의 비밀번호를 바로 바꿉니다. 사본에 있던 회원 목록과 함께 모두 새어 나간 것으로 봅니다.", "저장소의 접속 기록에서 7월 19일 14:34 뒤에 그 열쇠를 쓴 주소를 찾아, 어느 회원의 사진이 나갔는지 추립니다.", "면허증과 회원 목록이 나갔으므로 회원에게 알리고, 개인정보 유출 신고의 기한을 확인합니다.",
        "쓰는 지역마다 스냅숏의 공개 막기를 '모두 막기'로 다시 켜고, 끄는 권한은 한두 사람에게만 줍니다. 공개로 남은 다른 사본과 서버 이미지가 없는지 찾습니다.", "디스크를 직접 만든 키로 암호화합니다. 암호화한 사본은 모두에게 공개할 수 없습니다.", "쓰지 않게 된 열쇠는 그날 지웁니다. 외주 업체에는 서버의 사본 대신 가짜 자료로 만든 시험용 서버를 줍니다.",
        "활동 기록에 `ModifySnapshotAttribute`와 `SharedSnapshotCopyInitiated`가 나오면 바로 알리게 합니다."]
