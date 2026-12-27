"""받은 앱 살펴보기: 문자나 메신저로 받은 안드로이드 앱(.apk)을 설치하기 전에 무엇을 할 수 있는 앱인지 본다.

앱을 실행하거나 저장하지 않는다. 20MB가 넘는 앱은 명령으로 본다: python -m lab.apk_tool 앱.apk
"""

import base64
import datetime
import hashlib
import re
import struct
import sys
import warnings
from dataclasses import dataclass, field
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from flask import render_template, request

from lab.apk_read import App, is_apk, pack, read_apk
from lab.axml_read import write_axml
from lab.left_tool import from_base64
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.pdf_tool import safe
from lab.phone_tool import STALKERS
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
A = "android.permission."
SMS = {A + "RECEIVE_SMS": "온 문자를 받음", A + "READ_SMS": "문자함을 읽음", A + "SEND_SMS": "문자를 보냄", A + "RECEIVE_MMS": "온 그림 문자를 받음", A + "RECEIVE_WAP_PUSH": "온 그림 문자의 알림을 받음"}
CALL = {A + "PROCESS_OUTGOING_CALLS": "거는 전화의 번호를 보고 바꿈", A + "ANSWER_PHONE_CALLS": "전화를 대신 받음", A + "CALL_PHONE": "묻지 않고 전화를 검", A + "READ_CALL_LOG": "통화 기록을 읽음", A + "WRITE_CALL_LOG": "통화 기록을 고침"}
WORDS = {**SMS, **CALL, A + "READ_CONTACTS": "연락처를 읽음", A + "RECORD_AUDIO": "소리를 녹음함", A + "CAMERA": "사진을 찍음", A + "ACCESS_FINE_LOCATION": "정확한 위치를 앎", A + "ACCESS_BACKGROUND_LOCATION": "쓰지 않을 때도 위치를 앎",
         A + "READ_PHONE_STATE": "전화의 상태를 읽음", A + "READ_PHONE_NUMBERS": "내 전화번호를 읽음", A + "SYSTEM_ALERT_WINDOW": "다른 앱 위에 화면을 띄움", A + "REQUEST_INSTALL_PACKAGES": "다른 앱을 설치하게 함", A + "MANAGE_EXTERNAL_STORAGE": "모든 파일을 읽고 고침",
         A + "READ_EXTERNAL_STORAGE": "사진과 파일을 읽음", A + "READ_MEDIA_IMAGES": "사진을 읽음", A + "QUERY_ALL_PACKAGES": "설치된 앱의 목록을 봄", A + "RECEIVE_BOOT_COMPLETED": "전화기를 켜면 저절로 시작함", A + "INTERNET": "인터넷에 접속함",
         A + "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": "화면이 꺼져도 계속 돎", A + "REQUEST_DELETE_PACKAGES": "다른 앱을 지우게 함"}
BINDS = {A + "BIND_ACCESSIBILITY_SERVICE": "접근성", A + "BIND_NOTIFICATION_LISTENER_SERVICE": "알림 읽기", A + "BIND_DEVICE_ADMIN": "기기 관리자", A + "BIND_VPN_SERVICE": "VPN", A + "BIND_INCALL_SERVICE": "통화 화면", A + "BIND_CALL_REDIRECTION_SERVICE": "거는 번호 바꾸기", A + "BIND_SCREENING_SERVICE": "전화 거르기"}
LURE = re.compile(r"택배|배송|물류|우체국|청첩|결혼|초대장|돌잔치|부고|장례|과태료|범칙금|교통\s?민원|건강\s?검진|건강보험|민원|환급|지원금|소환|검찰|경찰|금융\s?감독|사건\s?조회|안심\s?대출|저금리|CJ대한통운|(?i:security\s?update|play\s?protect|chrome\s?update)")
TEST_KEYS = {  # 안드로이드 소스에 비밀 열쇠까지 함께 공개된 시험용 인증서(testkey)의 SHA-256
    "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc": "testkey"}
REMOVE = "설치하지 말고 파일을 지웁니다. 이미 설치했다면 비행기 모드를 켜고, 그 전화기가 아닌 다른 전화로 은행에 알린 뒤 앱을 지웁니다. 지워지지 않으면 **설정 → 보안 → 기기 관리자 앱**에서 먼저 끕니다. 상담은 118(한국인터넷진흥원)에서 받습니다."
STORE = "앱은 문자의 링크가 아니라 스토어에서 이름을 직접 찾아 설치합니다."


@dataclass
class Looked:
    facts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    permissions: list = field(default_factory=list)  # (이름, 할 수 있는 일, 버전)
    signers: list = field(default_factory=list)  # (방식, 적힌 이름, 기한, 지문)
    notes: list = field(default_factory=list)


def short(name):
    return name.rpartition(".")[2]


def owner(cert):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ", ".join(f"{a.rfc4514_attribute_name}={a.value}" for a in cert.subject)
    except ValueError:
        return "(읽지 못함)"


def look_app(data, name="") -> Looked:
    app = read_apk(data)
    return Look(app, name, data).out


class Look:
    def __init__(self, app: App, name, data):
        self.app, self.name, self.out = app, name, Looked()
        self.runs = [p for p in app.parts if p.enabled]
        self.asked = {BINDS[p.permission] for p in self.runs if p.permission in BINDS}
        self.sms = [p for p in app.permissions if p in SMS]
        self.online = A + "INTERNET" in app.permissions
        titles = " / ".join(dict.fromkeys(x for x in (app.label, app.label_ko) if x))
        self.out.facts = [("파일의 이름", clean(name, 200) or "(붙여 넣음)"), ("앱의 이름", safe(titles, 200) or "(적혀 있지 않음)"), ("패키지", safe(app.package, 200)), ("버전", safe(f"{app.version or '?'} ({app.code})", 100)),
                          ("쓸 수 있는 안드로이드", f"API {app.low}부터, API {app.target}에 맞춰 만듦"), ("크기", f"{len(data):,}바이트"), ("파일의 지문(SHA-256)", hashlib.sha256(data).hexdigest())]
        if app.splits:
            self.out.facts.append(("묶음", f"앱 조각 {app.splits}개 가운데 본체를 봄"))
        self.look_powers()
        self.look_hiding()
        self.look_signature()
        self.look_build()
        self.out.permissions = [(safe(p, 200), WORDS.get(p, ""), f"API {upto}까지만" if upto else "") for p, upto in sorted(app.permissions.items(), key=lambda kv: (kv[0] not in WORDS, kv[0]))[:200]]
        self.out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))

    def add(self, severity, title, proof, why, fix):
        self.out.findings.append(Finding(severity, title, [safe(p, 240) for p in proof][:8], why, fix))

    def parts(self, what):
        return [f"{what}: {short(p.name)}" for p in self.runs if BINDS.get(p.permission) == what]

    # ---- 무엇을 할 수 있나 ----

    def look_powers(self):
        app, sms = self.app, self.sms
        if app.package in STALKERS:
            self.add(HIGH, "몰래 지켜보는 앱의 목록에 있는 이름", [f"{app.package} ({STALKERS[app.package]})"], "위치, 문자, 통화를 다른 사람에게 보내는 앱으로 알려진 이름입니다. 이름만 같은 다른 앱일 수도 있습니다.",
                     "설치하지 않습니다. 누군가 내 전화기에 이미 깔았다면 **바로 지우지 말고**, 다른 전화로 여성긴급전화 1366이나 112와 먼저 상의합니다. 깔린 앱은 `/tools/phone`의 '내 휴대전화의 앱 살펴보기'에서 찾습니다.")
        reads = [p for p in sms if p != A + "SEND_SMS"]
        main_sms = any("android.provider.Telephony.SMS_DELIVER" in p.actions for p in self.runs)  # 문자 앱이 되려는 앱
        lure = LURE.search(" ".join((app.label, app.label_ko, self.name)))
        if "접근성" in self.asked:
            strong = lure or reads or A + "REQUEST_INSTALL_PACKAGES" in app.permissions
            self.add(HIGH if strong else MIDDLE, "화면을 읽고 대신 누를 수 있는 앱(접근성 서비스)", self.parts("접근성"), "접근성을 켜 주면 다른 앱의 화면에 나온 글과 입력을 읽고, 사람 대신 단추를 누를 수 있습니다. 화면 읽기나 자동 입력에 꼭 필요한 기능이지만, 은행 앱을 대신 조작하는 악성 앱이 가장 먼저 부탁하는 것이기도 합니다.",
                     "화면 읽기, 비밀번호 관리, 자동화처럼 까닭이 분명한 앱이 아니면 켜지 않습니다. " + (REMOVE if strong else STORE))
        if reads and self.online:
            if main_sms:
                self.add(LOW, "문자를 읽는 앱(문자 앱으로 쓰려는 앱)", [f"{short(p)}: {SMS[p]}" for p in sms], "문자 앱이라면 필요한 권한입니다. 인증 번호도 이 앱을 지나갑니다.", "문자 앱을 바꾸려던 것이 아니라면 설치하지 않습니다.")
            else:
                self.add(HIGH if A + "RECEIVE_SMS" in sms or lure else MIDDLE, "온 문자를 읽어 밖으로 보낼 수 있는 앱", [f"{short(p)}: {SMS[p]}" for p in sms] + ["INTERNET: 인터넷에 접속함"],
                         "은행과 결제의 인증 번호가 문자로 옵니다. 이 두 권한이 함께 있으면 그 번호를 남이 바로 볼 수 있습니다. 인증 번호를 대신 채워 주는 일에는 이 권한이 필요 없습니다.", REMOVE)
        elif A + "SEND_SMS" in sms and not main_sms:
            self.add(MIDDLE, "문자를 보낼 수 있는 앱", ["SEND_SMS: 문자를 보냄"], "연락처의 모든 사람에게 같은 문자를 보내거나 요금이 드는 번호로 보낼 수 있습니다. 문자로 퍼지는 악성 앱이 이렇게 합니다.", "문자를 보낼 까닭이 없는 앱이면 허용하지 않습니다. " + STORE)
        redirect = [p for p in (A + "PROCESS_OUTGOING_CALLS",) if p in app.permissions]
        dialer = any("android.intent.action.DIAL" in p.actions for p in self.runs)
        if redirect or "거는 번호 바꾸기" in self.asked:
            self.add(MIDDLE if dialer and not lure else HIGH, "거는 전화를 다른 번호로 돌릴 수 있는 앱", [f"{short(p)}: {CALL[p]}" for p in redirect] + self.parts("거는 번호 바꾸기") + [f"{short(p)}: {CALL[p]}" for p in app.permissions if p in CALL and p not in redirect],
                     "은행이나 경찰에 확인 전화를 걸어도 사기꾼에게 이어지게 할 수 있습니다. 화면에는 건 번호가 그대로 보입니다. 보이스피싱에 쓰인 앱이 쓰던 방법입니다.", REMOVE + " 확인 전화는 다른 사람의 전화기로 겁니다.")
        if "기기 관리자" in self.asked:
            self.add(HIGH if lure or reads else MIDDLE, "지우지 못하게 막을 수 있는 앱(기기 관리자)", self.parts("기기 관리자"), "기기 관리자로 켜 주면 끄기 전에는 앱을 지울 수 없고, 화면을 잠그거나 전화기를 처음 상태로 돌릴 수도 있습니다. 회사의 기기 관리와 잃어버린 전화 찾기에 쓰는 기능입니다.", "회사나 가족이 관리하는 전화기가 아니면 켜지 않습니다.")
        if "알림 읽기" in self.asked:
            self.add(HIGH if lure else MIDDLE, "모든 알림을 읽을 수 있는 앱", self.parts("알림 읽기"), "문자 권한이 없어도 알림에 뜬 인증 번호와 대화를 읽고 지울 수 있습니다.", "워치 연결처럼 까닭이 분명한 앱이 아니면 '알림 접근'을 허용하지 않습니다.")
        if A + "REQUEST_INSTALL_PACKAGES" in app.permissions:
            self.add(HIGH if app.inner and any(a for _n, a in app.inner) else MIDDLE if lure else LOW, "다른 앱을 설치하게 하는 앱", ["REQUEST_INSTALL_PACKAGES"], "처음 앱에는 위험한 권한을 넣지 않고, 켠 뒤에 '업데이트'라며 진짜 악성 앱을 받게 하는 방법이 있습니다. 파일 관리자와 브라우저, 스스로 업데이트하는 앱도 이 권한을 씁니다.", "앱이 '출처를 알 수 없는 앱'을 허용하라고 하면 거절합니다.")
        if A + "SYSTEM_ALERT_WINDOW" in app.permissions and lure:
            self.add(MIDDLE, "다른 앱 위에 화면을 띄울 수 있는 앱", ["SYSTEM_ALERT_WINDOW"], "은행 앱 위에 가짜 로그인 창을 덮을 수 있습니다.", "'다른 앱 위에 표시'를 허용하지 않습니다.")
        if lure:
            self.add(MIDDLE, "문자 사기에 자주 쓰이는 이름의 앱", [f"이름에 '{lure[0]}'"], "앱의 이름과 그림은 만든 사람이 마음대로 정합니다. 청첩장, 택배, 과태료를 보는 데에는 앱이 필요하지 않습니다. 이름만으로 가짜라고 할 수는 없지만, 문자로 받은 파일이라면 의심해야 합니다.", STORE)

    # ---- 숨기는 것 ----

    def look_hiding(self):
        app = self.app
        shown = any("android.intent.category.LAUNCHER" in p.categories or "android.intent.category.LEANBACK_LAUNCHER" in p.categories for p in self.runs)
        boots = [p for p in self.runs if "android.intent.action.BOOT_COMPLETED" in p.actions]
        if self.runs and not shown and boots and not app.split and (self.sms or self.asked):
            self.add(HIGH, "앱 목록에 보이지 않으면서 저절로 시작하는 앱", ["아이콘으로 여는 화면이 없음"] + [f"켜질 때 시작: {short(p.name)}" for p in boots], "설치한 뒤에 아이콘이 없으면 있는 줄도 모르고 지울 생각을 못 합니다.", "**설정 → 애플리케이션**의 전체 목록에서 찾아 지웁니다. " + REMOVE)
        for name, inner in app.inner[:5]:
            if inner:
                more = [short(p) for p in inner.permissions if p in WORDS and p not in app.permissions]
                self.add(HIGH if any(p in SMS or p in CALL for p in inner.permissions) or any(p.permission in BINDS for p in inner.parts) else MIDDLE, "앱 안에 다른 앱이 들어 있음", [f"{name}: {inner.label or '이름 없음'} ({inner.package})"] + (["안의 앱에만 있는 권한: " + ", ".join(more[:8])] if more else []),
                         "겉의 앱은 얌전한데 켜면 안의 앱을 설치하게 하는 방법(드로퍼)입니다. 겉의 권한만 보고 믿으면 놓칩니다. 개발 도구가 도우미 앱을 넣어 두는 때도 있습니다.", "왜 들어 있는지 만든 곳의 설명에서 찾지 못하면 설치하지 않습니다.")
        extra = [name for name, inner in app.inner if inner is None]
        if extra:
            self.add(MIDDLE, "코드가 다른 이름이나 자리에 들어 있음", extra, "앱의 코드는 보통 맨 위의 `classes.dex`에 있습니다. 다른 자리의 코드는 켠 뒤에 불러오며, 검사하는 프로그램이 놓치기 쉽습니다. 광고나 지도 라이브러리가 이렇게 할 때도 있습니다.", "모르는 곳에서 받은 앱이면 설치하지 않습니다.")
        if app.odd:
            self.add(HIGH, "검사하는 프로그램이 읽지 못하게 꾸민 파일", app.odd, "안드로이드는 그냥 설치하지만 백신이나 분석 도구는 멈추게 하는 방법입니다. 보통의 빌드 도구는 이런 파일을 만들지 않습니다.", REMOVE)

    # ---- 누가 만들었나 ----

    def look_signature(self):
        app, seen = self.app, {}
        for how, cert in app.signers:
            seen.setdefault(cert.fingerprint(hashes.SHA256()).hex(), [cert, []])[1].append(how)
        for mark, (cert, hows) in seen.items():
            self.out.signers.append((", ".join(dict.fromkeys(hows)), safe(owner(cert), 200), f"{cert.not_valid_before_utc:%Y-%m-%d} ~ {cert.not_valid_after_utc:%Y-%m-%d}", mark))
        if not seen:
            self.add(MIDDLE, "서명이 없거나 읽지 못함", ["서명한 인증서를 찾지 못함"], "서명이 없는 앱은 안드로이드에 설치되지 않습니다. 만들다 만 파일이거나, 받는 도중에 깨졌거나, 이 도구가 읽지 못하는 모양입니다.", "만든 곳에서 다시 받습니다.")
            return
        debug = [mark for mark, (cert, _h) in seen.items() if "Android Debug" in owner(cert)]
        known = [f"{TEST_KEYS[m]} ({m[:16]}…)" for m in seen if m in TEST_KEYS]
        if known:
            self.add(HIGH, "누구나 가진 열쇠로 서명한 앱", known, "안드로이드 소스에 비밀 열쇠까지 공개된 시험용 인증서입니다. 누구나 같은 서명으로 이 앱의 '업데이트'를 만들 수 있어서, 만든 사람을 알려 주지 못합니다. 앱을 고쳐서 다시 묶는 도구도 이 열쇠를 씁니다.", "정식으로 나온 앱이면 이 열쇠를 쓰지 않습니다. 설치하지 않습니다.")
        elif debug:
            self.add(MIDDLE, "시험용 열쇠로 서명한 앱", [owner(seen[debug[0]][0])], "개발 도구가 저절로 만드는 열쇠입니다. 스토어는 이런 앱을 받지 않습니다. 동료가 시험해 보라고 준 앱이라면 흔한 일입니다.", "은행이나 기관의 앱이라고 하면 가짜입니다. 내가 만든 앱이면 배포용 열쇠로 다시 서명합니다.")
        self.out.notes.append("서명에 적힌 이름은 만든 사람이 마음대로 적습니다. 믿을 수 있는 것은 지문뿐이라, 만든 곳의 누리집에 적힌 지문이나 스토어에서 받은 같은 앱의 지문과 견주세요. 서명이 파일의 내용과 맞는지는 안드로이드가 설치할 때 확인합니다.")

    # ---- 어떻게 만들었나 ----

    def look_build(self):
        app = self.app
        if app.target < 24:
            old = f"API {app.target}에 맞춰 만듦"
            if app.target < 23:
                self.add(MIDDLE, "권한을 묻지 않고 받아 가는 옛 방식의 앱", [old], "안드로이드 6보다 앞선 방식으로 만든 앱은 설치할 때 위험한 권한을 한꺼번에 받고, 쓸 때 다시 묻지 않습니다. 그래서 일부러 낮게 적는 악성 앱이 있습니다. 안드로이드 14부터는 이런 앱의 설치를 막습니다.", "새 판이 있는지 찾아보고, 없으면 설치하지 않습니다.")
            else:
                self.add(LOW, "새 안드로이드에는 설치되지 않는 앱", [old], "안드로이드 15부터는 API 24보다 낮게 맞춘 앱의 설치를 막습니다.", "내가 만든 앱이면 `targetSdkVersion`을 올립니다.")
        if app.flags.get("debuggable"):
            self.add(MIDDLE, "안을 들여다볼 수 있게 열어 둔 앱", ["android:debuggable=true"], "케이블로 이은 컴퓨터에서 앱의 자료를 꺼내고 실행을 바꿀 수 있습니다. 정식으로 나온 앱에는 없어야 합니다.", "내가 만든 앱이면 배포용(release)으로 다시 빌드합니다.")
        if app.flags.get("usesCleartextTraffic"):
            self.add(LOW, "암호화하지 않은 통신을 허락한 앱", ["android:usesCleartextTraffic=true"], "같은 와이파이에 있는 사람이 `http://`로 오가는 내용을 보고 바꿀 수 있습니다.", "내가 만든 앱이면 지우고, 꼭 필요한 주소만 `networkSecurityConfig`에 적습니다.")
        opened = [p for p in self.runs if p.exported and p.kind == "provider" and not p.permission]
        if opened:
            self.add(LOW, "다른 앱이 읽을 수 있는 자료 창구가 있음", [short(p.name) for p in opened], "같은 전화기의 다른 앱이 허락 없이 부를 수 있습니다. 무엇을 내주는지는 코드를 봐야 압니다.", "내가 만든 앱이면 `android:exported=\"false\"`로 닫거나 권한을 겁니다.")


# ---- 연습용 앱 ----


@lru_cache(maxsize=8)
def made_cert(name):
    """연습용 인증서와 열쇠. 부를 때 새로 만든다."""
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    day = datetime.datetime(2029, 4, 1, tzinfo=datetime.timezone.utc)
    return x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(1).not_valid_before(day).not_valid_after(day + datetime.timedelta(days=9000)).sign(key, hashes.SHA256()), key


def signed_block(cert) -> bytes:
    """인증서만 든 v2 서명 자리. 진짜 서명이 아니라서 설치되지 않는다."""
    def box(data):
        return struct.pack("<I", len(data)) + data
    der = cert.public_bytes(serialization.Encoding.DER)
    signer = box(box(b"") + box(box(der)) + box(b"")) + box(b"") + box(b"")
    value = box(box(signer))
    pair = struct.pack("<QI", len(value) + 4, 0x7109871A) + value
    size = struct.pack("<Q", len(pair) + 24)
    return size + pair + size + b"APK Sig Block 42"


def make_apk(package, label, permissions=(), parts=(), signer="CN", target=34, flags=None, files=None, version="1.0") -> bytes:
    """parts: (종류, 이름, 권한, [할 일], [묶음]). 코드가 없어 설치되지도 실행되지도 않는 연습용 앱."""
    kids = [(kind, {"name": name, "exported": True, **({"permission": need} if need else {})}, [("intent-filter", {}, [("action", {"name": a}, []) for a in actions] + [("category", {"name": c}, []) for c in groups])] if actions else []) for kind, name, need, actions, groups in parts]
    root = ("manifest", {"package": package, "versionCode": 1, "versionName": version}, [("uses-sdk", {"minSdkVersion": 24, "targetSdkVersion": target}, [])] + [("uses-permission", {"name": p if "." in p else A + p}, []) for p in permissions] + [("application", {"label": label, **(flags or {})}, kids)])
    data = pack({"AndroidManifest.xml": write_axml(root), "classes.dex": b"dex\n035\0" + b"\0" * 40, **(files or {})})
    if not signer:
        return data
    at = struct.unpack_from("<I", data, data.rindex(b"PK\x05\x06") + 16)[0]
    block = signed_block(made_cert(signer)[0])
    end = data.rindex(b"PK\x05\x06")
    return data[:at] + block + data[at:end + 16] + struct.pack("<I", at + len(block)) + data[end + 20:]


OPEN = ("activity", ".MainActivity", "", ["android.intent.action.MAIN"], ["android.intent.category.LAUNCHER"])
BOOT = ("receiver", ".StartReceiver", "", ["android.intent.action.BOOT_COMPLETED"], [])


def sample_bad() -> bytes:
    inner = make_apk("com.system.update.example", "시스템 업데이트", ("INTERNET", "RECEIVE_SMS", "READ_SMS", "READ_CONTACTS", "PROCESS_OUTGOING_CALLS", "RECEIVE_BOOT_COMPLETED"), (("service", ".HelpService", A + "BIND_ACCESSIBILITY_SERVICE", ["android.accessibilityservice.AccessibilityService"], []), BOOT), "Android Debug", 22)
    return make_apk("kr.invite.card.example", "모바일 청첩장", ("INTERNET", "REQUEST_INSTALL_PACKAGES", "RECEIVE_SMS"), (OPEN,), "Android Debug", 28, files={"assets/data.bin": inner})


def sample_good() -> bytes:
    return make_apk("example.library.books", "마을 도서관", ("INTERNET", "CAMERA", "POST_NOTIFICATIONS"), (OPEN,), "Village Library", 35, {"allowBackup": False}, version="3.2")


def is_apk_text(text: str) -> bool:
    return bool(re.match(r"\s{0,50}(?:data:application/[\w.+;=-]{1,100},)?UEsD", text[:300])) and is_apk(from_base64(text))


def register(app):
    @app.route("/tools/apk", methods=["GET", "POST"])
    def apk_tool():
        looked, error = None, None
        if request.method == "POST":
            sample, upload = request.form.get("sample", ""), request.files.get("file")
            try:
                if sample == "bad":
                    looked = look_app(sample_bad(), "청첩장.apk")
                elif sample == "good":
                    looked = look_app(sample_good(), "library-3.2.apk")
                elif upload and upload.filename:
                    looked = look_app(upload.read(), upload.filename)
                else:
                    text = request.form.get("text", "")
                    if not is_apk_text(text):
                        raise ValueError("안드로이드 앱 파일(.apk)을 고르거나, base64로 바꾼 앱을 붙여 넣어 주세요.")
                    looked = look_app(from_base64(text))
            except (struct.error, IndexError):
                error = "파일이 깨져 있어 읽지 못했습니다. 다 내려받았는지 확인해 주세요."
            except ValueError as exc:
                error = str(exc)
        return render_template("apk_tool.html", looked=looked, error=error)


def main(paths):
    for path in paths:
        print(f"== {path}")
        try:
            with open(path, "rb") as f:
                looked = look_app(f.read(), re.split(r"[\\/]", path)[-1])
        except (OSError, ValueError, struct.error, IndexError) as exc:
            print(f"읽지 못했습니다: {exc}")
            continue
        for name, value in looked.facts:
            print(f"{name}: {value}")
        for how, who, days, mark in looked.signers:
            print(f"서명({how}): {who}, {days}\n  지문 {mark}")
        for f in looked.findings:
            print(f"\n[{f.severity}] {f.title}\n  " + "\n  ".join(f.proof) + f"\n  {f.why}\n  할 일: {f.fix}")
    return 0 if paths else print("사용법: python -m lab.apk_tool 앱.apk") or 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
