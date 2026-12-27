"""안드로이드 휴대전화에 깔린 앱의 목록에서, 스토어 밖에서 왔거나 큰 힘이 켜진 앱을 찾는다. 휴대전화에 접속하지 않는다."""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER
from lab.phone_read import MAKERS, NAME, read_phone
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
STALKERS = json.loads((Path(__file__).parent / "stalker_apps.json").read_text(encoding="utf-8"))["packages"]
STORES = {"com.android.vending": "Play 스토어", "com.sec.android.app.samsungapps": "갤럭시 스토어", "com.skt.skaf.A000Z00040": "원스토어", "com.amazon.venezia": "아마존 앱스토어",
          "com.huawei.appmarket": "화웨이 앱갤러리", "com.xiaomi.mipicks": "샤오미 앱 장터", "org.fdroid.fdroid": "F-Droid", "com.aurora.store": "Aurora Store"}
HANDS = {"com.android.packageinstaller", "com.google.android.packageinstaller", "com.samsung.android.packageinstaller", "com.miui.packageinstaller"}
SHELL = "com.android.shell"
MOVERS = {"com.sec.android.easyMover": "Smart Switch"}
REMOTE = {"com.teamviewer.quicksupport.market": "TeamViewer QuickSupport", "com.teamviewer.host.market": "TeamViewer Host", "com.anydesk.anydeskandroid": "AnyDesk"}
P = "android.permission."
BIG = {P + "RECEIVE_SMS": "문자 받기", P + "READ_SMS": "문자함 읽기", P + "SEND_SMS": "문자 보내기", P + "PROCESS_OUTGOING_CALLS": "거는 전화 가로채기",
       P + "ANSWER_PHONE_CALLS": "전화 대신 받기", P + "READ_CALL_LOG": "통화 기록 읽기", P + "WRITE_CALL_LOG": "통화 기록 고치기"}
SPY = {P + "RECORD_AUDIO": "마이크", P + "CAMERA": "카메라", P + "ACCESS_FINE_LOCATION": "정확한 위치", P + "ACCESS_BACKGROUND_LOCATION": "쓰지 않을 때의 위치", P + "READ_CONTACTS": "연락처"}
ORDER = ["접근성", "기기 관리자", "알림 읽기", "기본 문자 앱", "기본 전화 앱", "기본 키보드", *BIG.values(), *SPY.values()]
MAX_ROWS, MAX_EACH = 60, 12
LEAVE = "지우기 전에 **비행기 모드**를 켜고 와이파이도 끕니다. 은행과 112에는 **다른 전화기로** 알립니다. 이 전화기로 걸면 전화를 가로챌 수 있습니다. 화면을 찍어 둔 다음, 설정에서 접근성과 기기 관리자를 먼저 끄고 앱을 지웁니다."
BY_ADB = " 설정에서 지워지지 않으면 `adb shell pm uninstall {}`입니다."


@dataclass
class Looked:
    findings: list = field(default_factory=list)
    rows: list = field(default_factory=list)  # (앱, 어디서 왔는지, 처음 깐 때, 켜진 힘)
    facts: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def maker_gone(app, phone):
    """이 앱을 깔고 나서 지워진 앱의 이름. 깐 앱을 지우면 installer는 비지만 initiating은 남는다."""
    who = app.asker
    gone = not app.installer and re.fullmatch(NAME, who) and who not in (app.name, SHELL, *STORES, *HANDS, *MOVERS) and not who.startswith(MAKERS)
    return who if gone and not (who in phone.apps and phone.apps[who].dumped) else ""


def came(app, phone):
    """(스토어에서 왔는가, 보여 줄 말)"""
    who = app.installer
    if app.asker == SHELL and who in STORES:
        return False, f"컴퓨터에서 깔았는데 {STORES[who]}라고 적힘"
    if app.asker in HANDS and who in STORES:
        return False, f"파일로 깔았는데 {STORES[who]}라고 적힘"
    if who in STORES:
        return True, STORES[who]
    if who in MOVERS:
        return False, f"{MOVERS[who]}로 옛 전화기에서 옮겨 옴"
    if who in HANDS or app.asker in HANDS:
        giver = f" ({app.source}에서 받음)" if re.fullmatch(NAME, app.source) and app.source not in HANDS else ""
        return False, "파일을 눌러 깖" + giver
    if who == SHELL or app.asker == SHELL:
        return False, "컴퓨터에서 깖(adb)"
    if re.fullmatch(NAME, who):
        return False, f"다른 앱이 깖 ({who})"
    if gone := maker_gone(app, phone):
        return False, f"지금은 없는 앱이 깖 ({gone})"
    return False, "적혀 있지 않음" if app.dumped or app.listed else "목록에 없음"


def powers(app):
    held = set(app.on) | {word for name, word in {**BIG, **SPY}.items() if name in app.granted}
    return [word for word in ORDER if word in held]


def no_icon(app, phone):
    return app.dumped and phone.tables and not app.doors - app.off


def look_phone(text):
    if not text.strip():
        raise ValueError("휴대전화를 이은 컴퓨터에서 아래 명령을 실행하고, 만들어진 파일을 올리세요.")
    phone = read_phone(text)
    known = [a for a in phone.apps.values() if a.dumped or a.listed or a.on]
    mine = [a for a in known if not a.system and a.installed and a.name != "android"]
    if not known and not phone.settings:
        raise ValueError("앱의 목록을 찾지 못했습니다. `adb shell dumpsys package`나 `adb shell pm list packages -3 -i`의 출력을 넣어 주세요. 아이폰은 읽지 못합니다.")
    looked = Looked()

    def add(severity, title, proof, why, fix):
        looked.findings.append(Finding(severity, title, proof, why, fix))

    outside, plain_apps, store_on = [], [], []
    level = {}
    for app in mine:
        fine, where = came(app, phone)
        held = powers(app)
        big = [w for w in held if w not in SPY.values()]
        spy = [w for w in held if w in SPY.values()]
        hidden = no_icon(app, phone)
        proof = [app.name, f"온 곳: {where}"] + ([f"처음 깐 때: {app.first}"] if app.first else []) + ([f"켜진 힘: {', '.join(held)}"] if held else []) + (["여는 아이콘이 없거나 꺼져 있음"] if hidden else [])
        before = len(looked.findings)
        if app.name in STALKERS:
            add(HIGH, "몰래 지켜보는 앱의 목록에 있는 이름", [f"{app.name} ({STALKERS[app.name]})", *proof[1:]], "위치, 문자, 통화를 **다른 사람에게 보내는 앱**으로 알려진 이름입니다. 스토커웨어라고 하고, 전화기를 잠깐 손에 쥔 사람이 깔 수 있습니다. 이름만 같은 다른 앱일 수도 있습니다.",
                "**바로 지우지 마세요.** 지우면 깐 사람이 알게 되고 증거도 사라집니다. 가까운 사람이 의심되면 이 전화기가 아닌 **다른 전화로** 여성긴급전화 1366이나 112와 먼저 상의합니다. 안전해진 뒤에 화면을 찍어 두고 지우고, 다른 기기에서 비밀번호를 바꿉니다.")
        elif app.name in REMOTE:
            add(MIDDLE, "원격 조종 앱이 깔려 있음", [f"{app.name} ({REMOTE[app.name]})", *proof[1:]], "앱 자체는 정상이지만, 전화로 은행이나 검찰이라고 속이는 사람이 **깔게 하는 앱**입니다. 번호를 알려 주면 상대가 내 화면을 보고 누릅니다.", "내가 필요해서 깐 것이 아니면 지웁니다. 누가 전화로 깔라고 했다면 다른 전화로 은행에 먼저 알립니다.")
        elif not fine and big:
            title = "목록에 없는 앱의 큰 힘이 켜져 있음" if where == "목록에 없음" else "스토어에서 오지 않은 앱에 큰 힘이 켜져 있음"
            why = []
            if "접근성" in big:
                why.append("**접근성**이 켜진 앱은 화면의 글자를 읽고 대신 누릅니다. 은행 앱을 열어 송금 단추까지 누를 수 있습니다.")
            if set(big) & {"문자 받기", "문자함 읽기", "알림 읽기", "기본 문자 앱"}:
                why.append("문자와 알림으로 오는 **인증번호**를 먼저 봅니다.")
            if set(big) & {"거는 전화 가로채기", "전화 대신 받기", "기본 전화 앱"}:
                why.append("은행이나 경찰에 건 전화를 다른 곳으로 돌릴 수 있습니다.")
            if "기본 키보드" in big:
                why.append("키보드는 **누르는 글자를 모두** 봅니다.")
            if "기기 관리자" in big:
                why.append("기기 관리자는 지우기를 막습니다.")
            add(MIDDLE if where == "목록에 없음" else HIGH, title, proof, " ".join(why) or "통화의 상대와 시각을 모두 봅니다.", "어떤 앱인지 스스로 말할 수 없으면 악성 앱으로 봅니다. " + LEAVE + BY_ADB.format(app.name))
        elif not fine and (len(spy) > 1 or spy and hidden):
            add(HIGH if hidden else MIDDLE, "스토어에서 오지 않은 앱이 나를 보고 들을 수 있음", proof, "마이크, 카메라, 위치 같은 권한이 이미 허락되어 있습니다." + (" 게다가 **여는 아이콘이 없어서** 깔린 줄도 모르기 쉽습니다." if hidden else ""), "직접 깐 앱이 아니면 지웁니다. 필요한 앱이면 설정 → 앱 → 권한에서 쓰지 않는 것을 거둡니다." + BY_ADB.format(app.name))
        elif not fine and (wants := sorted({w for n, w in BIG.items() if n in app.asked}) + sorted(app.offers)):
            add(MIDDLE, "스토어에서 오지 않은 앱이 큰 힘을 달라고 함", [*proof, f"달라는 힘: {', '.join(wants)}"], "아직 켜지지는 않았습니다. 악성 앱은 깐 다음에 '설정에서 켜야 볼 수 있다'고 하며 하나씩 켜게 합니다.", "앱이 하는 일과 맞지 않는 힘이면 켜지 말고 지웁니다." + BY_ADB.format(app.name))
        elif not fine:
            plain_apps.append((app, where))
        elif "접근성" in big:
            add(MIDDLE, "스토어 앱에 접근성이 켜져 있음", proof, "비밀번호 관리 앱이나 화면 읽어 주는 앱은 이 힘이 있어야 일합니다. 하지만 화면을 읽고 대신 누르는 힘이라, 스토어에서 온 앱이라도 악용된 적이 있습니다.", "왜 켰는지 기억나지 않으면 **설정 → 접근성 → 설치된 앱**에서 끕니다. 꺼도 앱은 지워지지 않습니다.")
        elif strong := [w for w in big if w in ORDER[:6]]:
            store_on.append(f"{app.name}: {', '.join(strong)}")
        if not fine:
            outside.append(app)
        level[app.name] = looked.findings[before].severity if len(looked.findings) > before else ""
    names = {a.name for a in outside}
    for app in mine:
        if gone := maker_gone(app, phone):
            big = [w for w in powers(app) if w not in SPY.values()]
            add(HIGH if big else MIDDLE, "이미 지운 앱이 깔아 둔 앱이 남아 있음", [f"{gone} (지워짐) → {app.name}"] + ([f"처음 깐 때: {app.first}"] if app.first else []), "먼저 깔린 앱은 지워졌지만 **그 앱이 깐 앱은 그대로** 있습니다. 문자의 링크로 받은 앱을 지우고 안심하기 쉬운 까닭입니다.", "남은 앱도 지웁니다. " + LEAVE + BY_ADB.format(app.name))
        elif (app.installer in names or app.asker in names) and app.name not in (app.installer, app.asker):
            maker = app.installer if app.installer in names else app.asker
            add(HIGH, "스토어에서 오지 않은 앱이 또 다른 앱을 깖", [f"{maker} → {app.name}"] + ([f"처음 깐 때: {app.first}"] if app.first else []), "첫 앱은 의심받지 않게 만들고, '업데이트'라며 **진짜 악성 앱을 나중에 깔게** 하는 방식입니다. 회사의 앱 관리 프로그램도 이렇게 보일 수 있습니다.", "둘 다 지웁니다. 하나만 지우면 남은 앱이 다시 깔 수 있습니다. " + LEAVE)
    faked = [a for a in mine if a.installer in STORES and a.asker in (SHELL, *HANDS)]
    if faked:
        add(MIDDLE, "스토어에서 온 것처럼 적힌 앱", [f"{a.name}: installer={a.installer}, initiating={a.asker}" for a in faked[:MAX_EACH]], "앱을 깐 곳의 이름은 adb로 깔 때 **마음대로 적을 수 있습니다.** 실제로 설치를 시작한 쪽(`initiatingPackageName`)은 스토어가 아닙니다.", "직접 그렇게 깐 앱이 아니면 지우고 스토어에서 다시 받습니다.")
    if plain_apps:
        add(LOW, f"스토어에서 오지 않은 앱 {len(plain_apps)}개", [f"{a.name}: {where}" for a, where in plain_apps[:MAX_EACH]] + ([f"… 그 밖에 {len(plain_apps) - MAX_EACH}개"] if len(plain_apps) > MAX_EACH else []), "켜진 큰 힘은 보이지 않습니다. 회사 앱이나 통신사가 넣은 앱도 이렇게 적히고, 옛 전화기에서 옮긴 앱은 온 곳이 적혀 있지 않기도 합니다.", "이름을 하나씩 보고, 무엇인지 모르는 앱은 지웁니다. 스토어 밖의 앱은 새 판이 나와도 저절로 고쳐지지 않습니다.")
    if store_on:
        add(LOW, "스토어 앱에 켜 둔 큰 힘", store_on[:MAX_EACH], "시계나 문자 앱처럼 필요한 경우가 많습니다. 알림을 읽는 앱은 문자로 온 인증번호도 봅니다.", "이제 쓰지 않는 앱이면 힘을 끄거나 지웁니다.")
    s = phone.settings
    if s.get("package_verifier_user_consent") in ("-1", "0") or s.get("package_verifier_enable") == "0":
        add(HIGH, "Play 프로텍트의 검사가 꺼져 있음", [f"{k}={s[k]}" for k in ("package_verifier_user_consent", "package_verifier_enable") if s.get(k) in ("-1", "0")], "깔린 앱을 검사해 악성 앱을 지워 주는 기능입니다. 전화로 속이는 사람은 앱을 깔게 하기 전에 **이것부터 끄게** 합니다.", "Play 스토어 → 프로필 → Play 프로텍트 → 톱니바퀴에서 켜고 '검사'를 누릅니다. 내가 끈 기억이 없으면 아래 목록을 꼼꼼히 보세요.")
    proxy = s.get("http_proxy", "")
    if proxy not in ("", "null", ":0"):
        add(MIDDLE, "웹 통신이 거쳐 가는 곳이 정해져 있음", [f"http_proxy={proxy}" if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}", proxy) else "http_proxy=(이름으로 적힌 곳)"], "모든 앱의 웹 통신이 그 서버를 지납니다. 어느 사이트를 쓰는지 보이고, 암호화하지 않은 내용은 바뀔 수도 있습니다.", "회사나 개발용으로 정한 것이 아니면 `adb shell settings put global http_proxy :0`으로 비우고, 와이파이의 프록시 설정도 봅니다.")
    if s.get("adb_wifi_enabled") == "1":
        add(LOW, "무선 디버깅이 켜져 있음", ["adb_wifi_enabled=1"], "같은 와이파이에서, 한 번 짝지은 컴퓨터가 선 없이 앱을 깔고 지울 수 있습니다.", "**설정 → 개발자 옵션 → 무선 디버깅**을 끄고, 짝지은 기기의 목록도 지웁니다.")
    for name in sorted(phone.owners):
        looked.notes.append(f"이 전화기는 `{name}` 앱이 통째로 관리합니다. 회사나 학교가 준 전화기면 그럴 수 있습니다. 내가 산 전화기라면 정상이 아닙니다.")
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    rank = {sev: i for i, sev in enumerate((*SEVERITY_ORDER, ""))}
    mine.sort(key=lambda a: (rank.get(level[a.name], 9), came(a, phone)[0], a.name))
    looked.rows = [(a.name, came(a, phone)[1], a.first or "적혀 있지 않음", ", ".join(powers(a)) or "없음") for a in mine[:MAX_ROWS]]
    looked.facts = [("내가 깐 앱", f"{len(mine)}개"), ("그중 스토어에서 오지 않은 앱", f"{len(outside)}개"), ("처음부터 있던 앱", f"{sum(a.system for a in known)}개")]
    if len(mine) > MAX_ROWS:
        looked.notes.append(f"표에는 {MAX_ROWS}개만 보여 줍니다. 살필 것이 있는 앱이 먼저 나옵니다.")
    if not phone.services_known:
        looked.notes.append("**접근성이 켜진 앱은 이 글에 없습니다.** 악성 앱을 찾는 데 가장 중요한 것이라, 위의 명령을 모두 실행한 결과로 다시 보세요.")
    if not any(a.dumped for a in known):
        looked.notes.append("허락한 권한은 `dumpsys package`의 출력에만 있어서, 여기서는 보지 못했습니다.")
    if s.get("adb_enabled") == "1":
        looked.notes.append("다 살펴봤으면 **USB 디버깅을 끄세요.** 켜져 있으면 전화기를 꽂은 컴퓨터가 앱을 깔 수 있습니다.")
    return looked


def is_phone(text):
    """adb로 뽑은 앱의 목록인가."""
    head = text[:400_000]
    if re.search(rf"^[ \t]{{0,8}}Package \[{NAME}\] \([0-9a-f]{{1,8}}\):", text[:20_000_000], re.M):
        return True
    if len(re.findall(rf"^package:\S{{0,600}}{NAME}", head[:60_000], re.M)) > 1:
        return True
    return bool(re.search(rf"^enabled_accessibility_services={NAME}/|^Enabled Device Admins \(User|^ACCESSIBILITY MANAGER \(dumpsys", head, re.M))


def block(name, installer, asker="", source="", first="2026-12-01 10:00:00", asked=(), granted=(), system=False, off=()):
    """dumpsys package가 앱 하나를 적는 모양."""
    def rows(names, tail="", pad="      "):
        return "".join(f"{pad}{P if '.' not in n else ''}{n}{tail}\n" for n in names)
    path = f"/system/app/{name}" if system else f"/data/app/~~x1==/{name}-y2=="
    return (f"  Package [{name}] (5de2c5f):\n    userId=10155\n    codePath={path}\n    versionCode=140 minSdk=26 targetSdk=33\n    flags=[ {'SYSTEM ' if system else ''}HAS_CODE ALLOW_CLEAR_USER_DATA ]\n"
            f"    installerPackageName={installer or 'null'}\n    initiatingPackageName={asker or installer or 'null'}\n    originatingPackageName={source or 'null'}\n"
            f"    requested permissions:\n{rows(asked)}    install permissions:\n{rows(['INTERNET'], ': granted=true')}"
            f"    User 0: ceDataInode=261852 installed=true hidden=false suspended=false stopped=false notLaunched=false enabled=0 instant=false virtual=false\n      firstInstallTime={first}\n"
            f"      runtime permissions:\n{rows(granted, ': granted=true, flags=[ USER_SET]', '        ')}" + ("      disabledComponents:\n" + "".join(f"        {o}\n" for o in off) if off else ""))


def table(doors=(), services=()):
    """화면과 서비스의 표."""
    text = "Activity Resolver Table:\n  Non-Data Actions:\n      android.intent.action.MAIN:\n" + "".join(f"        6e6b31 {d} filter c92c216\n" for d in doors)
    return text + "\nService Resolver Table:\n  Non-Data Actions:\n" + "".join(f"      {action}:\n        3064f69 {name} filter a17fdee\n" for name, action in services) + "\n"


TALK = ("com.kakao.talk", "com.android.vending")
A11Y = "android.accessibilityservice.AccessibilityService"
SAMPLES = {
    "bad": ("문자의 링크로 깐 앱", "enabled_accessibility_services=com.system.update.example/.HelpService\nenabled_notification_listeners=com.system.update.example/.Ear:com.samsung.android.app.watch.example/.Listener\nsms_default_application=com.samsung.android.messaging\n"
            "adb_enabled=1\npackage_verifier_user_consent=-1\n\n" + table(["com.kakao.talk/.Main", "kr.invite.card.example/.Main", "com.samsung.android.app.watch.example/.Main"], [("com.system.update.example/.HelpService", A11Y)]) + "Packages:\n"
            + block("com.samsung.android.messaging", "", system=True, granted=("READ_SMS",)) + block(*TALK, granted=("CAMERA", "RECORD_AUDIO", "READ_CONTACTS")) + block("com.samsung.android.app.watch.example", "com.sec.android.app.samsungapps")
            + block("kr.invite.card.example", "com.google.android.packageinstaller", source="com.android.chrome", first="2026-12-20 19:04:11", asked=("REQUEST_INSTALL_PACKAGES", "RECEIVE_SMS"))
            + block("com.system.update.example", "kr.invite.card.example", first="2026-12-20 19:06:32", asked=("RECEIVE_SMS", "READ_SMS"), granted=("RECEIVE_SMS", "READ_SMS", "READ_CONTACTS"))),
    "list": ("앱의 이름과 온 곳만", "package:com.kakao.talk  installer=com.android.vending\npackage:com.anydesk.anydeskandroid  installer=com.android.vending\npackage:kr.company.work.example  installer=com.google.android.packageinstaller\npackage:net.tools.example  installer=null\n"),
    "good": ("별일 없는 전화기", "enabled_accessibility_services=null\nenabled_notification_listeners=null\npackage_verifier_user_consent=1\nadb_enabled=1\n\n" + table(["com.kakao.talk/.Main"]) + "Packages:\n" + block(*TALK, granted=("CAMERA", "RECORD_AUDIO", "READ_CONTACTS"))),
}
COMMAND = 'adb shell "settings list secure; settings list global; pm list packages -3 -i; dumpsys device_policy; dumpsys package" > phone.txt'
BY_HAND = [
    ("접근성", "**설정 → 접근성 → 설치된 앱**. 켜져 있는 앱을 모두 봅니다. 가장 먼저 볼 곳입니다."),
    ("기기 관리자", "설정에서 '기기 관리자 앱'을 찾습니다. 여기에 켜진 앱은 끄기 전까지 지워지지 않습니다."),
    ("알림 읽기", "설정에서 '알림 접근'이나 '기기 및 앱 알림'을 찾습니다."),
    ("다른 앱을 까는 힘", "설정에서 '출처를 알 수 없는 앱 설치'를 찾습니다. 인터넷 앱이나 메신저가 허락되어 있으면 끕니다."),
    ("기본 앱", "설정에서 '기본 앱'을 찾아 전화와 문자 앱이 원래 쓰던 것인지 봅니다."),
]


def register(app):
    @app.route("/tools/phone", methods=["GET", "POST"])
    def phone_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_phone(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("phone_tool.html", looked=looked, error=error, samples=SAMPLES, command=COMMAND, by_hand=BY_HAND, stalkers=len(STALKERS))
