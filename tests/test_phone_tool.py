"""내 휴대전화의 앱 살펴보기, 비밀 값을 표시 없이 클립보드에 복사하는 코드 검사."""

import io

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study131 import DUMP
from lab.code_base import HELP
from lab.code_check import check_code
from lab.phone_read import read_phone
from lab.phone_tool import SAMPLES, STALKERS, block, is_phone, look_phone, table

# 실제 전화기의 출력에서 앱 하나를 줄인 것
REAL = """\
Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.MAIN:
        6e6b31 com.wifi0/.activities.WelcomeActivity filter c92c216
          Action: "android.intent.action.MAIN"
          Category: "android.intent.category.LAUNCHER"

Service Resolver Table:
  Non-Data Actions:
      android.accessibilityservice.AccessibilityService:
        3064f69 com.wifi0/.AccessibilityReceiver4 filter a17fdee permission android.permission.BIND_ACCESSIBILITY_SERVICE

Packages:
  Package [com.wifi0] (5de2c5f):
    userId=10155
    pkg=Package{19806ac com.wifi0}
    codePath=/data/app/~~V5jud4ex5-s8L3x2B4lvUA==/com.wifi0-q-C29yRZYy55N91XTD2EoA==
    versionCode=140 minSdk=19 targetSdk=30
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
    firstInstallTime=2021-12-15 17:51:52
    installerPackageName=com.android.packageinstaller
    requested permissions:
      android.permission.ACCESS_BACKGROUND_LOCATION: restricted=true
      android.permission.READ_SMS: restricted=true
      android.permission.RECORD_AUDIO
    install permissions:
      android.permission.INTERNET: granted=true
    User 0: ceDataInode=261852 installed=true hidden=false suspended=false distractionFlags=0 stopped=false notLaunched=false enabled=0 instant=false virtual=false
      gids=[3003]
      runtime permissions:
        android.permission.READ_SMS: granted=false, flags=[ USER_FIXED|USER_SENSITIVE_WHEN_GRANTED]
      enabledComponents:
        androidx.work.impl.background.systemalarm.RescheduleReceiver

Queries:
  system apps queryable: false
"""


def told(text):
    looked = look_phone(text)
    return [(f.severity, f.title) for f in looked.findings], looked


def test_reads_a_real_dump():
    app = read_phone(REAL).apps["com.wifi0"]
    assert app.dumped and not app.system and app.installer == "com.android.packageinstaller" and app.first == "2021-12-15 17:51:52"
    assert app.asked == {"android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.READ_SMS", "android.permission.RECORD_AUDIO"}
    assert app.granted == {"android.permission.INTERNET"} and app.offers == {"접근성"} and app.on == set() and app.doors == {"com.wifi0.activities.WelcomeActivity"}


def test_known_stalker_app_is_not_removed_first():
    found, looked = told(REAL)
    assert found == [("높음", "몰래 지켜보는 앱의 목록에 있는 이름")] and "SpyLive360" in looked.findings[0].proof[0] and "바로 지우지 마세요" in looked.findings[0].fix
    assert len(STALKERS) > 600


def test_same_app_under_another_name():
    other = REAL.replace("com.wifi0", "com.radio.example")
    assert told(other)[0] == [("중간", "스토어에서 오지 않은 앱이 큰 힘을 달라고 함")]
    for on in ("ACCESSIBILITY MANAGER (dumpsys accessibility)\n     Enabled services:{{com.radio.example/com.radio.example.A}}\n", "enabled_accessibility_services=com.a.b/.C:com.radio.example/.A\n"):
        assert ("높음", "스토어에서 오지 않은 앱에 큰 힘이 켜져 있음") in told(on + other)[0]


def test_samples():
    found, looked = told(SAMPLES["bad"][1])
    assert [s for s, _t in found] == ["높음", "높음", "높음", "중간", "낮음"]
    assert "com.system.update.example" == looked.rows[0][0] and "com.samsung.android.messaging" not in str(looked.rows)
    assert "여는 아이콘이 없거나 꺼져 있음" in str(looked.findings[0].proof)
    assert told(SAMPLES["good"][1])[0] == []
    assert [t for _s, t in told(SAMPLES["list"][1])[0]] == ["원격 조종 앱이 깔려 있음", "스토어에서 오지 않은 앱 2개"]


def test_icon_turned_off_after_install():
    asked = dict(granted=("RECORD_AUDIO", "ACCESS_FINE_LOCATION"))
    text = "enabled_accessibility_services=\n" + table(["a.b.example/.Main"]) + "Packages:\n"
    assert told(text + block("a.b.example", "", **asked))[0] == [("중간", "스토어에서 오지 않은 앱이 나를 보고 들을 수 있음")]
    assert told(text + block("a.b.example", "", off=("a.b.example.Main",), **asked))[0] == [("높음", "스토어에서 오지 않은 앱이 나를 보고 들을 수 있음")]


def test_store_name_written_by_hand():
    assert ("중간", "스토어에서 온 것처럼 적힌 앱") in told("Packages:\n" + block("a.b.example", "com.android.vending", asker="com.android.shell"))[0]
    assert told("Packages:\n" + block("a.b.example", "com.android.vending"))[0] == []


def test_maker_removed():
    found, looked = told(DUMP)
    assert found[0][0] == "높음" and ("높음", "이미 지운 앱이 깔아 둔 앱이 남아 있음") in found and "kr.obituary.card.example" in str(looked.rows)


def test_old_copy_and_removed_apps_are_skipped():
    text = "Packages:\n" + block("com.maps.example", "com.android.vending") + "\nHidden system packages:\n" + block("com.old.example", "", granted=("READ_SMS",))
    assert set(read_phone(text).apps) == {"com.maps.example"}
    gone = block("a.b.example", "", granted=("READ_SMS",)).replace("installed=true", "installed=false")
    assert told("Packages:\n" + gone)[0] == []


def test_admin_owner_and_settings():
    policy = "Device Owner: \n  admin=ComponentInfo{com.mdm.example/com.mdm.example.Admin}\n  package=com.mdm.example\n\nEnabled Device Admins (User 0, provisioningState: 3):\n  com.bad.example/.Admin:\n    uid=10200\n    policies:\n      wipe-data\n  mPasswordOwner=-1\n\n"
    found, looked = told(policy + "Packages:\n" + block("com.bad.example", ""))
    assert ("높음", "스토어에서 오지 않은 앱에 큰 힘이 켜져 있음") in found and "com.mdm.example" in str(looked.notes)
    found, looked = told("http_proxy=10.0.0.9:8080\nadb_wifi_enabled=1\npackage_verifier_user_consent=-1\nadb_enabled=1\n")
    assert [s for s, _t in found] == ["높음", "중간", "낮음"] and "USB 디버깅" in str(looked.notes)
    assert told("_id:12 name:package_verifier_user_consent pkg:com.google.android.gms value:-1 default:1 defaultSystemSet:false\n")[0][0][0] == "높음"
    assert told("http_proxy=:0\npackage_verifier_user_consent=1\n")[0] == []


def test_part_of_a_list():
    text = "package:/data/app/~~a==/com.x.example-b==/base.apk=com.x.example  installer=com.android.vending uid:10201\npackage:/system/app/Y/Y.apk=com.y.example\n"
    phone = read_phone(text)
    assert phone.apps["com.x.example"].installer == "com.android.vending" and phone.apps["com.y.example"].system
    # 내가 깐 앱의 목록에 없는 제조사 앱은 처음부터 있던 것으로 보고, 모르는 이름은 알린다
    assert told("enabled_accessibility_services=com.samsung.accessibility/.X\npackage:a.b.example  installer=com.android.vending\n")[0] == []
    assert told("enabled_accessibility_services=com.zz.example/.X\npackage:a.b.example  installer=com.android.vending\n")[0] == [("중간", "목록에 없는 앱의 큰 힘이 켜져 있음")]


def test_where_it_goes():
    for _name, text in SAMPLES.values():
        assert tool_for_text(text) == "phone_tool"
    assert tool_for_text(DUMP) == "phone_tool" and tool_for_file("phone.txt", DUMP.encode()) == "phone_tool"
    assert tool_for_file("phone.txt", b"\xff\xfe" + DUMP.encode("utf-16-le")) == "phone_tool"
    for text in ("package: my.app.example", "name: ci\npackage:\n  a.b: 1\n", "Package [x]"):
        assert not is_phone(text)


def test_page():
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/phone").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/phone", data={"csrf_token": token, "sample": "bad"}).get_data(as_text=True)
    assert "com.system.update.example" in page and "다른 전화기로" in page
    page = client.post("/tools/phone", data={"csrf_token": token, "file": (io.BytesIO(b"\xff\xfe" + REAL.encode("utf-16-le")), "phone.txt")}, content_type="multipart/form-data").get_data(as_text=True)
    assert "1366" in page
    assert "찾지 못했습니다" in client.post("/tools/phone", data={"csrf_token": token, "text": "안녕하세요"}).get_data(as_text=True)


BAD = {
    "kotlin": 'fun copy(context: Context, password: String) {\n    val clipboard = context.getSystemService(ClipboardManager::class.java)\n    clipboard.setPrimaryClip(ClipData.newPlainText("비밀번호", password))\n}\n',
    "java": 'class Copy {\n  void copy(ClipboardManager clipboard, Account account) {\n    ClipData clip = ClipData.newPlainText("코드", account.getOtpCode());\n    clipboard.setPrimaryClip(clip);\n  }\n}\n',
    "swift": 'import UIKit\nfunc copy(_ account: Account) {\n    UIPasteboard.general.string = account.password\n}\n',
}


def hits(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "clipsecret"]


def test_secret_on_the_clipboard():
    assert {lang: hits(code, lang) for lang, code in BAD.items()} == {"kotlin": [3], "java": [3], "swift": [3]}
    assert hits(BAD["kotlin"].replace('"비밀번호", password', '\n        "비밀번호",\n        password'), "kotlin") == [3]
    assert hits(BAD["kotlin"].replace('"비밀번호", password', '"메모", "비밀번호: $password"'), "kotlin") == [3]


@pytest.mark.parametrize("lang,code", [
    ("kotlin", BAD["kotlin"].replace("password))", "address))")), ("kotlin", BAD["kotlin"].replace('"비밀번호", password', '"password", orderNumber')), ("kotlin", BAD["kotlin"].replace('"비밀번호", password', '"힌트", passwordHint')),
    ("kotlin", "@Composable\nfun Title() {\n    Text(AnnotatedString(passwordTitle))\n}\n"), ("swift", BAD["swift"].replace("account.password", "account.inviteLink")), ("swift", "func paste() {\n    passwordField.text = UIPasteboard.general.string\n}\n"),
])
def test_ordinary_copies(lang, code):
    assert hits(code, lang) == []


def test_good_examples():
    for lang, good in HELP["clipsecret"][4].items():
        assert hits(good, lang) == []
