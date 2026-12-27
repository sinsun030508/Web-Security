"""안드로이드 휴대전화의 adb 출력(dumpsys package, pm list packages, settings, dumpsys device_policy)을 읽는다. 휴대전화에 접속하지 않는다."""

import re
from dataclasses import dataclass, field

NAME = r"[A-Za-z]\w{0,80}(?:\.\w{1,80}){1,12}"
PACKAGE = re.compile(rf"[ \t]*Package \[({NAME}|android)\] \([0-9a-f]{{1,8}}\)")
LISTED = re.compile(rf"package:(?:(/\S{{0,600}})=)?({NAME}|android)(?:[ \t]+versionCode:\d+)?(?:[ \t]+stopped=\w+)?(?:[ \t]+installer=(\S{{1,120}}))?(?:[ \t]+uid:[\d,]+)?[ \t]*")
FIELD = re.compile(r"(\w{4,30})=(.*)")
PERMISSION = re.compile(r"([\w.]{4,160})(?::[ \t]*(?:\w+=\w+,[ \t]*)?granted=(true|false)|:[ \t]*restricted=\w+)?")
COMPONENT = re.compile(rf"({NAME})/[\w.$]{{1,200}}")
RESOLVED = re.compile(rf"[0-9a-f]{{1,8}} ({NAME})/([\w.$]{{1,200}})")
SETTING = re.compile(r"([a-z_]{8,50})=(.*)")
SETTING_DUMP = re.compile(r"_id:\d+ name:([a-z_]{8,50}) pkg:\S+ value:(.*?)(?: default:| defaultSystemSet:| tag:|\Z)")
WANTED = {"enabled_accessibility_services", "enabled_notification_listeners", "sms_default_application", "dialer_default_application", "default_input_method",
          "adb_enabled", "adb_wifi_enabled", "package_verifier_enable", "package_verifier_user_consent", "http_proxy"}
SERVICES = {"android.accessibilityservice.AccessibilityService": "접근성", "android.service.notification.NotificationListenerService": "알림 읽기", "android.app.action.DEVICE_ADMIN_ENABLED": "기기 관리자"}
SYSTEM_PATHS = ("/system", "/product", "/vendor", "/apex", "/odm", "/oem", "/prism", "/preload", "/cust")
MAKERS = ("com.android.", "com.google.android.", "com.samsung.", "com.sec.", "com.lge.")
MAX_LINES = 1_500_000


@dataclass
class App:
    name: str
    system: bool = False
    installer: str = ""
    asker: str = ""  # 설치를 시작한 앱(initiatingPackageName)
    source: str = ""  # 파일을 건넨 앱(originatingPackageName)
    first: str = ""
    installed: bool = True
    asked: set = field(default_factory=set)
    granted: set = field(default_factory=set)
    offers: set = field(default_factory=set)  # 켤 수 있게 만들어 둔 것
    on: set = field(default_factory=set)  # 실제로 켜져 있는 것
    off: set = field(default_factory=set)  # 앱이나 사용자가 끈 화면과 부품
    doors: set = field(default_factory=set)  # 처음 여는 화면(MAIN)
    hidden: bool = False
    dumped: bool = False
    listed: bool = False


@dataclass
class Phone:
    apps: dict = field(default_factory=dict)
    settings: dict = field(default_factory=dict)
    owners: set = field(default_factory=set)
    tables: bool = False  # 화면과 서비스의 표가 있는가
    listed: bool = False
    whole: bool = False  # 처음부터 있던 앱까지 든 목록
    services_known: bool = False

    def app(self, name):
        return self.apps.setdefault(name, App(name))


def plain(value):
    value = value.strip()
    return "" if value == "null" else value


def read_field(app, key, value):
    if key in ("flags", "pkgFlags"):
        app.system = app.system or "SYSTEM" in value.split()
    elif key == "codePath":
        app.system = app.system or value.startswith(SYSTEM_PATHS)
    elif key == "installerPackageName":
        app.installer = plain(value)
    elif key == "initiatingPackageName":
        app.asker = plain(value)
    elif key == "originatingPackageName":
        app.source = plain(value)
    elif key == "firstInstallTime" and re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", value.strip()):
        app.first = value.strip()


def read_phone(text):
    phone = Phone()
    app = block = action = table = None
    enabled, admins, owner, old = [], False, False, False
    users = {}
    for raw in text.splitlines()[:MAX_LINES]:
        row = raw.strip()
        if not row or len(row) > 20_000:
            continue
        if row == "Hidden system packages:":  # 새 판으로 바뀌기 전의 옛 앱이라 읽지 않는다
            old, app = True, None
            continue
        if old and not (raw[0].isupper() and row.endswith(":")):
            continue
        old = False
        if m := PACKAGE.match(raw):
            app, block, table = phone.app(m[1]), None, None
            app.dumped, admins = True, False
            users[app.name] = []
            continue
        if raw[0].isupper() and row.endswith(":"):
            app = block = action = None
            table = row if row.endswith("Resolver Table:") else None
            phone.tables = phone.tables or bool(table)
            admins = row.startswith("Enabled Device Admins")
            owner = row.startswith("Device Owner")
            if not table:
                continue
        if m := LISTED.fullmatch(row):
            one = phone.app(m[2])
            phone.listed = one.listed = True
            phone.whole = phone.whole or m[2] in ("android", "com.android.systemui")
            one.system = one.system or bool(m[1] and m[1].startswith(SYSTEM_PATHS))
            if m[3] and not one.dumped:
                one.installer = plain(m[3])
            continue
        if row.startswith("Enabled Device Admins"):
            admins, app = True, None
            continue
        if row.startswith("Device Owner:"):
            owner, app = True, None
            continue
        if table:
            if m := RESOLVED.match(row):
                one = phone.app(m[1])
                if action == "android.intent.action.MAIN" and table.startswith("Activity"):
                    one.doors.add(m[1] + m[2] if m[2].startswith(".") else m[2])
                elif action in SERVICES:
                    one.offers.add(SERVICES[action])
            elif row.endswith(":"):
                action = row[:-1]
            continue
        if admins:
            if row.startswith("mPasswordOwner"):
                admins = False
            elif row.endswith(":") and (m := COMPONENT.fullmatch(row[:-1])):
                phone.app(m[1]).on.add("기기 관리자")
            continue
        if owner:
            if m := re.search(rf"ComponentInfo\{{({NAME})/", row):
                phone.owners.add(m[1])
                phone.app(m[1]).on.add("기기 관리자")
                owner = False
            continue
        if app is None:
            m = SETTING.fullmatch(row) or SETTING_DUMP.match(row)
            if m and m[1] in WANTED:
                phone.settings.setdefault(m[1], m[2].strip())
            elif row.startswith("Enabled services:{") or row.startswith("enabled services:{"):
                phone.services_known = True
                enabled += COMPONENT.findall(row)
            continue
        if row.endswith(":"):
            block = row[:-1]
            continue
        if m := re.match(r"User \d{1,4}:(.*)", row):
            block = None
            users[app.name].append("installed=false" not in m[1])
            app.hidden = app.hidden or "hidden=true" in m[1]
            continue
        if m := FIELD.fullmatch(row):
            block = None
            read_field(app, m[1], m[2])
            continue
        if block in ("requested permissions", "install permissions", "runtime permissions") and (m := PERMISSION.match(row)):
            if block == "requested permissions":
                app.asked.add(m[1])
            elif m[2] == "true":
                app.granted.add(m[1])
        elif block == "disabledComponents" and re.fullmatch(r"[\w.$]{1,250}", row):
            app.off.add(row)
    for name, seen in users.items():
        if seen:
            phone.apps[name].installed = any(seen)
    finish(phone, enabled)
    return phone


def finish(phone, enabled):
    """설정에 적힌 켜진 서비스와 기본 앱을 앱에 잇는다."""
    s = phone.settings
    phone.services_known = phone.services_known or "enabled_accessibility_services" in s
    for name in [*enabled, *COMPONENT.findall(s.get("enabled_accessibility_services", ""))]:
        phone.app(name).on.add("접근성")
    for name in COMPONENT.findall(s.get("enabled_notification_listeners", "")):
        phone.app(name).on.add("알림 읽기")
    for name in COMPONENT.findall(s.get("default_input_method", "")):
        phone.app(name).on.add("기본 키보드")
    for key, word in (("sms_default_application", "기본 문자 앱"), ("dialer_default_application", "기본 전화 앱")):
        if re.fullmatch(NAME, s.get(key, "")):
            phone.app(s[key]).on.add(word)
    for app in phone.apps.values():
        # 내가 깐 앱의 목록(pm list packages -3)에 없는 제조사 이름의 앱은 처음부터 있던 앱이다
        if phone.listed and not phone.whole and not app.dumped and not app.listed and app.name.startswith(MAKERS):
            app.system = True
