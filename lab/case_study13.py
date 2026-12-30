"""사고 조사 연습의 열세 번째 사건: 회원 문서를 통째로 고칠 수 있는 규칙 때문에, 회원이 스스로 관리자가 되어 응모자 목록을 받아 갔다."""

THIEF, UID, STAFF, STAFF_UID = "203.0.113.171", "k7Qm2VtR9xLpWz", "192.0.2.40", "a1Bc3DeF5gHiJk"
BASE = "/v1/projects/shop-event/databases/(default)/documents"

RULES = """\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin';
    }

    // 회원은 자기 문서만 읽고 고친다
    match /users/{userId} {
      allow read: if request.auth.uid == userId;
      allow write: if request.auth.uid == userId;
    }

    // 응모는 자기 이름으로만 하고, 목록은 관리자만 본다
    match /entries/{entryId} {
      allow create: if request.auth.uid == request.resource.data.uid;
      allow read: if isAdmin();
    }

    match /prizes/{prizeId} {
      allow read: if true;
      allow write: if isAdmin();
    }
  }
}
"""
SCREEN = """\
import { getAuth, onAuthStateChanged } from "firebase/auth";
import { collection, doc, getDoc, getDocs, getFirestore } from "firebase/firestore";

const db = getFirestore();
const table = document.querySelector("#entries");

onAuthStateChanged(getAuth(), async (user) => {
  const me = user && (await getDoc(doc(db, "users", user.uid))).data();
  if (!me || me.role !== "admin") {
    location.href = "/";
    return;
  }
  const entries = await getDocs(collection(db, "entries"));
  entries.forEach((entry) => {
    const { name, phone, address } = entry.data();
    table.innerHTML += `<tr><td>${name}</td><td>${phone}</td><td>${address}</td></tr>`;
  });
});
"""


def _log() -> str:
    phone, thief = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X) Safari/604.1", "Mozilla/5.0 (X11; Linux x86_64) Firefox/147.0"
    rows = [("13:02:10", "198.51.100.23", "GET /", 200, 6120, phone), ("13:02:41", "198.51.100.23", f"POST {BASE}/entries", 200, 402, phone), ("13:05:19", STAFF, f"GET {BASE}/users/{STAFF_UID}", 200, 318, thief), ("13:05:20", STAFF, f"GET {BASE}/entries?pageSize=300", 200, 118204, thief),
            ("13:11:02", THIEF, "GET /", 200, 6120, thief), ("13:11:05", THIEF, "GET /admin.js", 200, 811, thief), ("13:12:37", THIEF, f"PATCH {BASE}/users/{UID}", 200, 296, thief), ("13:14:50", THIEF, f"GET {BASE}/entries?pageSize=300", 403, 130, thief),
            ("13:16:08", THIEF, f"PATCH {BASE}/users/{UID}?updateMask.fieldPaths=role", 200, 311, thief), ("13:16:21", THIEF, f"GET {BASE}/entries?pageSize=300", 200, 118204, thief)]
    rows += [(f"13:16:{22 + i}", THIEF, f"GET {BASE}/entries?pageSize=300&pageToken=p{i + 2}", 200, 117000 + 311 * i, thief) for i in range(7)]
    rows += [("13:17:40", THIEF, f"PATCH {BASE}/users/{UID}?updateMask.fieldPaths=role", 200, 296, thief), ("13:20:15", "192.0.2.200", "GET /.env", 404, 162, "Mozilla/5.0 zgrab/0.x"), ("13:31:44", "198.51.100.61", f"POST {BASE}/entries", 200, 398, phone)]
    return "".join(f'{ip} - - [29/Jan/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


ACCESS = _log()
OPEN_LINE = RULES[:RULES.index("allow write: if request.auth.uid == userId")].count("\n") + 1
HTML_LINE = SCREEN[:SCREEN.index("table.innerHTML")].count("\n") + 1
CLUES = [
    ("단서 1. 데이터베이스의 규칙", "이벤트 사이트에는 따로 만든 서버가 없습니다. 웹 페이지가 Firestore를 바로 부르고, 이 규칙이 누가 무엇을 할 수 있는지 정합니다.", RULES, "code_checker"),
    ("단서 2. 관리자 화면의 코드", "`/admin.js`입니다. 관리자가 아니면 첫 화면으로 보냅니다. 누구나 받아 볼 수 있는 파일입니다.", SCREEN, "code_checker"),
    ("단서 3. 접속 기록", f"1월 29일 오후의 기록입니다. 데이터베이스를 부른 기록도 같은 모양으로 옮겨 적었습니다. 직원의 자리는 `{STAFF}`입니다. `PATCH`는 문서를 고치는 요청이고, `updateMask`는 고친 항목의 이름입니다.", ACCESS, "log_checker"),
]
QUESTIONS = [
    ("규칙은 관리자인지를 회원 문서의 어느 항목으로 아나요?", ["role"], "단서 1의 `isAdmin`이 마지막에 비교하는 것입니다.", "권한을 데이터베이스에 두는 것은 괜찮습니다. 누가 그 값을 바꿀 수 있는지가 문제입니다."),
    ("회원이 그 항목까지 스스로 고칠 수 있게 한 줄은 몇 번째인가요?", [str(OPEN_LINE), f"{OPEN_LINE}행", f"{OPEN_LINE}번째", f"{OPEN_LINE}줄"], "자기 문서인지만 보고, 어떤 항목을 고치는지는 보지 않는 줄입니다.",
     "남의 문서는 막았지만, 자기 문서의 `role`도 자기 것이라 고칠 수 있었습니다."),
    ("스스로 관리자가 된 회원의 번호(uid)는?", [UID], "단서 3에서 `role`을 고친 요청의 주소 끝에 있습니다.", "1시 12분에는 이름 같은 다른 항목을 고쳐 보며 될지 확인한 듯합니다."),
    ("권한을 올린 시각은? (시:분:초)", ["13:16:08"], "`updateMask.fieldPaths=role`이 처음 나오는 줄입니다.", "바로 앞에서는 403으로 막혔던 응모자 목록이, 13초 뒤에는 200으로 열립니다."),
    ("응모자 목록을 몇 번에 나눠 받아 갔나요?", ["8", "8번", "여덟 번"], "그 회원의 IP가 `/entries`를 불러 200이 나온 줄을 세어 보세요. 막힌 것은 빼세요.", "한 번에 300명씩입니다. 많으면 2,400명의 이름, 전화번호, 주소입니다."),
    ("그 회원은 목록을 받은 뒤 `role`을 다시 고쳤습니다. 몇 시였나요? (시:분:초)", ["13:17:40"], "`role`을 고친 요청은 두 번 있습니다.", "원래대로 돌려 놓아 관리자 목록만 봐서는 알 수 없게 했습니다. 지금의 값만 보지 말고 바뀐 기록을 봐야 합니다."),
    ("이번 사고와는 별개로, 관리자 화면의 코드에서 응모자가 적은 글이 그대로 실행될 수 있는 줄은 몇 번째인가요?", [str(HTML_LINE), f"{HTML_LINE}행", f"{HTML_LINE}번째", f"{HTML_LINE}줄"], "도구로 단서 2를 열면 줄 번호가 나옵니다.",
     "이름 칸에 태그를 적어 응모하면 관리자의 화면에서 실행됩니다. 조사할 때 함께 고칩니다."),
]
STORY = [("13:11", "회원이 이벤트 사이트에서 `admin.js`를 받아 읽고, 권한이 `users` 문서의 `role`에 있다는 것을 압니다."), ("13:12:37", "자기 문서를 고칠 수 있는지 확인합니다."), ("13:14:50", "응모자 목록은 403으로 막힙니다."),
         ("13:16:08", f"자기 문서 `{UID}`의 `role`을 고칩니다. 규칙은 자기 문서라서 허락합니다."), ("13:16:21~13:16:28", "관리자로 여겨져 응모자 목록을 여덟 번에 나눠 받습니다."), ("13:17:40", "흔적을 줄이려고 `role`을 되돌립니다.")]
TODO = ["회원이 고칠 수 있는 항목을 정합니다. `affectedKeys().hasOnly(['name', 'photo'])`를 붙이고, 처음 만들 때도 `role`을 적지 못하게 합니다.", "관리자인지는 서버에서만 넣을 수 있는 값(커스텀 클레임)에 두고, 규칙에서 `request.auth.token.admin`으로 봅니다.",
        "화면에서 첫 화면으로 돌려보내는 것은 안내일 뿐입니다. 막는 일은 늘 규칙이 합니다.", "규칙을 고칠 때마다 에뮬레이터로 '회원이 자기 권한을 올리지 못한다'는 시험을 돌립니다.", "`role`이 바뀐 기록을 모두 찾아 같은 일을 한 회원이 더 있는지 봅니다.",
        "관리자 화면의 `innerHTML`을 `textContent`로 바꿉니다.", "응모자의 정보가 나갔으니 기한 안에 신고하고 응모자에게 알립니다."]
