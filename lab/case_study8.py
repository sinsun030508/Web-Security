"""사고 조사 연습의 여덟 번째 사건: 상품 사진 저장소를 통째로 열어 두어 백업과 그 안의 열쇠까지 새어 나갔다."""

THIEF, SERVER, PHOTOS, PRIVATE = "203.0.113.88", "192.0.2.40", "shop-photos", "shop-private"
KEY_USER, BACKUP, CODE_ZIP, MEMBERS = "uploader", "backup/", "shop-code-backup-20270110.zip", "members-202612.csv"
OWNER, ACCOUNT = "7f3c1e9a0b5d", "111122223333"
_USER, _ROLE = f"arn:aws:iam::{ACCOUNT}:user/{KEY_USER}", f"arn:aws:sts::{ACCOUNT}:assumed-role/shop-web/i-0a1b2c3d4e5f"
_BROWSER, _TOOL = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X)", "python-requests/2.32.4"
_CLI = "aws-cli/2.31.0"


def _row(bucket, at, ip, who, action, target, status, size, agent):
    key = target.partition("?")[0].lstrip("/") or "-"
    error = {403: "AccessDenied"}.get(status, "-")
    return (f'{OWNER} {bucket} [{at} +0000] {ip} {who} {number(at + target):016X} {action} {key} '
            f'"{action.split(".")[1]} {target} HTTP/1.1" {status} {error} {size} {size} 21 20 "-" "{agent}" -\n')


def number(text):
    """실행할 때마다 같은 요청 번호를 만든다."""
    return sum((n + 7) * ord(c) * 1_000_003 ** (n % 3) for n, c in enumerate(text))


# 저장소의 기록은 UTC다. 한국 시간은 아홉 시간 뒤다.
PHOTO_LOG = "".join(_row(PHOTOS, "10/Jan/2027:" + at, *rest) for at, *rest in [
    ("17:00:02", SERVER, _ROLE, "REST.PUT.OBJECT", f"/{BACKUP}{CODE_ZIP}", 200, 1840221, "Boto3/1.42.0"),
    ("22:14:09", "198.51.100.23", "-", "REST.GET.OBJECT", "/photos/keyboard.jpg", 200, 48213, _BROWSER),
    ("22:14:10", "198.51.100.23", "-", "REST.GET.OBJECT", "/photos/mouse.jpg", 200, 39102, _BROWSER),
    ("23:02:41", THIEF, "-", "REST.GET.OBJECT", "/photos/keyboard.jpg", 200, 48213, _BROWSER),
    ("23:03:15", THIEF, "-", "REST.GET.BUCKET", "/?list-type=2", 200, 6120, _TOOL),
    ("23:03:52", THIEF, "-", "REST.GET.OBJECT", f"/{BACKUP}{CODE_ZIP}", 200, 1840221, _TOOL),
    ("23:20:30", "198.51.100.61", "-", "REST.GET.OBJECT", "/photos/desk.jpg", 200, 51877, _BROWSER),
])
TERRAFORM = f"""\
resource "aws_s3_bucket" "photos" {{
  bucket = "{PHOTOS}"
}}

resource "aws_s3_bucket_public_access_block" "photos" {{
  bucket                  = aws_s3_bucket.photos.id
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = false
}}

resource "aws_s3_bucket_policy" "photos" {{
  bucket = aws_s3_bucket.photos.id
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:ListBucket"]
      Resource  = [aws_s3_bucket.photos.arn, "${{aws_s3_bucket.photos.arn}}/*"]
    }}]
  }})
}}
"""
CODE = """\
import boto3

# 관리자가 올린 상품 사진과 거래 명세서를 저장소에 넣는다
storage = boto3.client("s3", aws_access_key_id="AKIAIOSFODNN7EXAMPLE", aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")


def save_photo(name, data):
    storage.put_object(Bucket="shop-photos", Key=f"photos/{name}", Body=data)


def save_invoice(number, data):
    storage.put_object(Bucket="shop-private", Key=f"invoices/{number}.pdf", Body=data)
"""
PRIVATE_LOG = "".join(_row(PRIVATE, "10/Jan/2027:" + at, *rest) for at, *rest in [
    ("01:12:44", SERVER, _USER, "REST.PUT.OBJECT", "/invoices/5121.pdf", 200, 80211, "Boto3/1.42.0"),
    ("04:40:03", SERVER, _USER, "REST.PUT.OBJECT", "/invoices/5122.pdf", 200, 79120, "Boto3/1.42.0"),
    ("08:25:37", SERVER, _USER, "REST.PUT.OBJECT", "/invoices/5123.pdf", 200, 80954, "Boto3/1.42.0"),
    ("23:31:20", THIEF, _USER, "REST.GET.BUCKET", "/?list-type=2", 200, 9312, _CLI),
    ("23:34:06", THIEF, _USER, "REST.GET.OBJECT", f"/exports/{MEMBERS}", 200, 7340032, _CLI),
    ("23:36:51", THIEF, _USER, "REST.DELETE.OBJECT", f"/exports/{MEMBERS}", 403, 243, _CLI),
])
CLUES = [
    ("단서 1. 상품 사진 저장소의 기록", f"누구나 볼 수 있는 상품 사진을 두는 저장소({PHOTOS})의 접속 기록입니다. 시각은 UTC라서 한국보다 아홉 시간 늦습니다. 주소 다음 칸이 요청한 계정이고, `-`는 로그인하지 않은 사람입니다.", PHOTO_LOG, "log_checker"),
    ("단서 2. 저장소를 만든 파일", "그 저장소를 만들 때 쓴 Terraform 파일입니다.", TERRAFORM, "code_checker"),
    ("단서 3. 백업에 들어 있던 코드", "쇼핑몰 코드의 백업을 풀면 나오는 파일 하나입니다.", CODE, "code_checker"),
    ("단서 4. 비공개 저장소의 기록", f"거래 명세서와 회원 목록을 두는 비공개 저장소({PRIVATE})의 접속 기록입니다. 쇼핑몰 서버의 주소는 {SERVER}입니다. 시각은 역시 UTC입니다.", PRIVATE_LOG, "log_checker"),
]
QUESTIONS = [
    ("로그인하지 않고 사진 저장소의 파일 목록을 받아 간 주소는?", [THIEF],
     "`REST.GET.BUCKET`은 파일 하나가 아니라 목록을 달라는 요청입니다.", "손님의 브라우저는 사진만 받습니다. 목록을 받은 요청은 사람이 아니라 프로그램(`python-requests`)이 보냈습니다."),
    ("그 주소가 목록을 본 다음에 받아 간 파일의 이름은?", [CODE_ZIP, BACKUP + CODE_ZIP, "/" + BACKUP + CODE_ZIP],
     "목록을 받은 줄의 바로 다음 줄을 보세요.", "사진만 둔다고 생각한 곳에 백업도 넣고 있었습니다. 저장소 전체가 공개라 백업도 함께 공개됐습니다."),
    ("단서 2에서, 누구에게나 목록을 보여 준 동작(Action)의 이름은?", ["s3:ListBucket", "ListBucket"],
     "`Principal = \"*\"` 아래에 허락한 동작이 두 개 있습니다.", "사진을 보여 주는 데는 `s3:GetObject`만 있으면 됩니다. 목록이 닫혀 있었다면 백업의 이름을 알아내기 어려웠을 것입니다. 그래도 백업을 공개 저장소에 두면 안 됩니다."),
    ("단서 3에서 저장소 열쇠가 그대로 적힌 줄은 몇 번째 줄인가요?", ["4", "4행", "4번째", "4번째 줄", "4줄"],
     "도구로 살펴보면 줄 번호가 나옵니다.", "코드에 적은 열쇠는 저장소, 백업, 개발자의 컴퓨터에 모두 복사됩니다. 환경 변수로 빼거나, 서버에 역할(role)을 주면 열쇠를 적을 일이 없습니다."),
    ("공격자가 비공개 저장소에 들어갈 때 쓴 계정의 이름은?", [KEY_USER, f"user/{KEY_USER}", _USER],
     f"단서 4에서 {SERVER}이 아닌 주소의 줄을 보세요. 계정은 `user/` 뒤에 있습니다.", "사진과 명세서를 올리는 계정입니다. 올리기만 하면 되는데 목록 보기와 내려받기까지 허락되어 있었습니다."),
    ("그 계정으로 받아 간 회원 목록 파일의 이름은?", [MEMBERS, f"exports/{MEMBERS}", f"/exports/{MEMBERS}"],
     "`REST.GET.OBJECT`이면서 200인 줄입니다.", "지우려던 요청은 403으로 막혔습니다. 지우기는 허락하지 않은 덕분에 원본은 남았습니다."),
    ("회원 목록이 나간 시각은 한국 시간으로? (시:분)", ["08:34", "8:34", "08:34:06", "1월 11일 08:34", "오전 8:34"],
     "기록의 `+0000`은 UTC라는 뜻입니다. 아홉 시간을 더하세요.", "날짜도 1월 11일로 넘어갑니다. 여러 기록을 맞춰 볼 때 시간대를 놓치면 순서가 뒤집힙니다."),
]
STORY = [("전부터", f"사진 저장소를 만들며 목록 보기까지 모두에게 허락합니다. 나중에 코드 백업도 같은 저장소의 `{BACKUP}` 폴더에 넣기 시작합니다."), ("1월 11일 02:00", "그날의 코드 백업이 공개 저장소에 올라갑니다."),
         ("08:02", f"공격자가 {THIEF}에서 상품 사진을 열어 보고 저장소의 주소를 알아냅니다."), ("08:03", "저장소의 목록을 받고, 거기서 본 코드 백업을 내려받습니다."),
         ("08:31", f"백업 속 코드에 적힌 `{KEY_USER}`의 열쇠로 비공개 저장소의 목록을 봅니다."), ("08:34", "회원 목록을 받아 갑니다."), ("08:36", "원본을 지우려다 권한이 없어 실패합니다.")]
TODO = [f"`{KEY_USER}`의 열쇠를 바로 끕니다. 새 열쇠를 만들기보다 서버에 역할(role)을 주어, 코드에 열쇠를 적지 않게 합니다.", "공개 막기 네 가지를 모두 켜고, 사진은 CloudFront 같은 앞단으로만 내보냅니다. 정책에서 `s3:ListBucket`을 지웁니다.",
        "백업을 비공개 저장소로 옮기고, 공개되어 있던 동안 누가 받았는지 기록을 끝까지 확인합니다. 백업에 들어 있던 다른 비밀번호와 키도 모두 바꿉니다.", f"`{KEY_USER}`에는 `s3:PutObject`만, 넣을 폴더에만 허락합니다.",
        "회원 목록이 나갔으니 개인정보 유출 신고와 알림의 기한을 사고 대응 순서(`/tools/respond`)에서 확인합니다. 내보낸 목록은 쓰고 나면 바로 지웁니다."]
