"""아이폰 설정 파일 살펴보기: .mobileconfig를 설치하면 전화기의 무엇이 바뀌는지 본다.

파일을 저장하지 않고, 적힌 서버에 접속하지 않는다. 칸의 이름은 애플이 공개한 목록(apple/device-management)으로 확인했다.
"""

import plistlib
import re
import warnings
from dataclasses import dataclass, field
from xml.parsers.expat import ExpatError

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from flask import render_template, request

from lab.apk_tool import made_cert, owner
from lab.cms_read import is_cms, read_cms
from lab.left_tool import from_base64
from lab.mail_check import Mail, check_link, safe_link
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.pdf_tool import safe
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_FILE, MAX_PARTS = 20_000_000, 300
C = "com.apple."
KINDS = {
    C + "mdm": "원격 관리(MDM)", C + "security.root": "루트 인증서", C + "security.pem": "인증서", C + "security.pkcs1": "인증서", C + "security.pkcs12": "내 인증서와 비밀 열쇠", C + "security.scep": "인증서를 받아 오는 곳(SCEP)", C + "security.acme": "인증서를 받아 오는 곳(ACME)",
    C + "vpn.managed": "VPN", C + "vpn.managed.applayer": "앱마다 다른 VPN", C + "relay.managed": "중계 서버", C + "proxy.http.global": "모든 통신의 프록시", C + "dnsSettings.managed": "이름을 묻는 서버(DNS)", C + "dnsProxy.managed": "DNS를 대신 처리하는 앱",
    C + "wifi.managed": "와이파이", C + "cellular": "이동통신 접속 지점(APN)", C + "apn.managed": "이동통신 접속 지점(APN)", C + "webClip.managed": "홈 화면의 웹 바로가기", C + "webcontent-filter": "웹 거르개",
    C + "mail.managed": "메일 계정", C + "eas.account": "회사 메일 계정(Exchange)", C + "ews.account": "회사 메일 계정(Exchange)", C + "caldav.account": "달력 계정", C + "subscribedcalendar.account": "구독하는 달력", C + "carddav.account": "연락처 계정", C + "ldap.account": "주소록 서버", C + "google-oauth": "구글 계정",
    C + "applicationaccess": "기능 제한", C + "app.lock": "앱 하나만 쓰게 잠금", C + "mobiledevice.passwordpolicy": "암호 규칙", C + "profileRemovalPassword": "지울 때 묻는 암호", C + "notificationsettings": "알림 설정", C + "homescreenlayout": "홈 화면 배치", C + "font": "글꼴",
    C + "ManagedClient.preferences": "맥의 앱 설정", C + "TCC.configuration-profile-policy": "맥의 개인 정보 권한", C + "system-extension-policy": "맥의 시스템 확장", C + "syspolicy.kernel-extension-policy": "맥의 커널 확장", C + "loginwindow": "맥의 로그인 창", C + "MCX": "맥의 관리 설정", C + "SoftwareUpdate": "맥의 업데이트 설정", C + "extensiblesso": "한 번에 로그인(SSO)",
}
RIGHTS = {1: "설치된 프로파일 보기", 2: "프로파일 설치와 삭제", 4: "화면 잠그기와 암호 지우기", 8: "전화기 지우기", 16: "기기 정보 보기", 32: "전화번호와 통신 정보 보기", 256: "설치된 앱 보기", 512: "제한 보기", 1024: "보안 상태 보기", 2048: "설정 바꾸기", 4096: "앱 설치와 삭제"}
SECRETS = re.compile(r"(?i)password$|sharedsecret$|^challenge$|^PIRAuthenticationToken$")
CLAIMS = re.compile(r"(?i)\bapple\b|app\s?store|icloud|애플|아이폰|은행|뱅크|금융|경찰|검찰|통신사|SKT|\bKT\b|LG\s?U|보안\s?(?:인증|업데이트|강화)|security\s?update")
REMOVE = "**설정 → 일반 → VPN 및 기기 관리**에서 이 프로파일을 열어 삭제하고 다시 켭니다. 회사나 학교의 전화기라면 담당자에게 먼저 묻습니다."
SKIP = "설치하지 않습니다. 이미 설치했다면 " + REMOVE


@dataclass
class Looked:
    facts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    parts: list = field(default_factory=list)  # (종류, 이름, 요점)
    notes: list = field(default_factory=list)


def is_profile(data) -> bool:
    if not isinstance(data, bytes):
        return False
    head = data[:MAX_FILE]
    return (is_cms(head) or head.lstrip()[:5] == b"<?xml" or head.lstrip()[:6] == b"<plist") and b"PayloadType" in head and b"PayloadContent" in head


def is_profile_text(text: str) -> bool:
    if re.match(r"\s{0,50}(?:<\?xml|<!DOCTYPE plist|<plist)", text[:300]):
        return "<key>PayloadType</key>" in text and "<key>PayloadContent</key>" in text
    return bool(re.match(r"\s{0,50}(?:data:application/[\w.+;=-]{1,100},)?MI[A-Z]", text[:300])) and is_profile(from_base64(text))


def read_plist(data) -> dict:
    data = data.strip()
    if b"<!ENTITY" in data:
        raise ValueError("개체(ENTITY)를 만드는 XML은 읽지 않습니다.")
    try:
        got = plistlib.loads(data, fmt=plistlib.FMT_XML)
    except (ExpatError, ValueError, TypeError, AttributeError, LookupError, OverflowError) as exc:
        raise ValueError("설정 파일의 XML을 읽지 못했습니다. 파일이 깨졌거나 아이폰의 설정 파일이 아닙니다.") from exc
    if not isinstance(got, dict) or got.get("PayloadType") != "Configuration":
        raise ValueError("아이폰의 설정 파일(구성 프로파일)이 아닙니다.")
    return got


def words(value):
    return value if isinstance(value, str) else ""


def table(value):
    return value if isinstance(value, dict) else {}


def rows(value):
    return value if isinstance(value, list) else []


def host_of(url):
    m = re.match(r"(?i)[a-z][a-z0-9+.-]*://([^/\s]{1,253})", words(url))
    return m[1] if m else words(url)


def walk(value, depth=0):
    """(칸, 값)을 안쪽까지."""
    if depth > 12:
        return
    for key, inner in value.items() if isinstance(value, dict) else ():
        yield str(key), inner
        yield from walk(inner, depth + 1)
    for inner in rows(value):
        yield from walk(inner, depth + 1)


def read_cert(data):
    if not isinstance(data, bytes):
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return x509.load_pem_x509_certificate(data) if b"-----BEGIN" in data else x509.load_der_x509_certificate(data)
    except ValueError:
        return None


class Look:
    def __init__(self, data, name=""):
        self.out = Looked()
        signed = read_cms(data) if is_cms(data) else None
        self.top = top = read_plist(signed.content if signed else data)
        self.parts = [p for p in rows(top.get("PayloadContent"))[:MAX_PARTS] if isinstance(p, dict)]
        self.kinds = {words(p.get("PayloadType")) for p in self.parts}
        self.out.facts = [("파일의 이름", clean(name, 200) or "(붙여 넣음)"), ("설치할 때 보이는 이름", self.said(top, "PayloadDisplayName")), ("적힌 만든 곳", self.said(top, "PayloadOrganization")), ("설명", self.said(top, "PayloadDescription")), ("고유 이름", self.said(top, "PayloadIdentifier"))]
        self.look_signature(signed)
        if "EncryptedPayloadContent" in top or isinstance(top.get("PayloadContent"), bytes):
            self.out.notes.append("내용이 암호로 잠겨 있어 무엇을 바꾸는지 볼 수 없습니다. 특정 전화기만 열 수 있게 만든 파일입니다.")
        for part in self.parts:
            self.look_part(part)
        self.look_together()
        self.out.findings = self.joined()

    def said(self, part, key):
        return safe(words(part.get(key)), 300) or "(적혀 있지 않음)"

    def add(self, severity, title, proof, why, fix):
        self.out.findings.append(Finding(severity, title, [safe(p, 260) for p in proof if p], why, fix))

    def joined(self):
        """같은 문제는 하나로 묶는다."""
        out = {}
        for f in self.out.findings:
            if f.title in out:
                out[f.title].proof = list(dict.fromkeys(out[f.title].proof + f.proof))[:10]
            else:
                out[f.title] = f
        return sorted(out.values(), key=lambda f: SEVERITY_ORDER.index(f.severity))

    # ---- 누가 만들었나 ----

    def look_signature(self, signed):
        top = self.top
        claim = CLAIMS.search(" ".join(words(top.get(k)) for k in ("PayloadDisplayName", "PayloadOrganization", "PayloadDescription")))
        if signed is None:
            self.out.facts.append(("서명", "없음"))
            self.add(MIDDLE if claim and self.kinds & RISKY else LOW, "서명이 없는 설정 파일", [f"적힌 이름: {words(top.get('PayloadOrganization')) or words(top.get('PayloadDisplayName'))}"], "이름과 만든 곳은 누구나 마음대로 적을 수 있습니다. 서명이 없으면 누가 만들었는지, 중간에 바뀌지 않았는지 알 방법이 없습니다. 아이폰은 '서명되지 않음'이라고 보여 줍니다.", "회사나 학교에 직접 물어 확인합니다. 내가 나눠 주는 파일이면 인증서로 서명합니다.")
            return
        who = [owner(cert) if cert else "(인증서 없음)" for cert, _ok in signed.signers] or ["(서명한 사람 없음)"]
        self.out.facts.append(("서명한 인증서", safe(" / ".join(who), 300)))
        if any(ok is False for _c, ok in signed.signers) or not signed.signers:
            self.add(HIGH, "서명한 뒤에 바뀐 파일", who[:3], "서명한 때의 내용과 지금의 내용이 다릅니다. 누가 중간에서 고쳤거나 파일이 깨졌습니다.", "설치하지 않습니다. 만든 곳에서 다시 받습니다.")
            return
        for cert, ok in signed.signers:
            if cert is not None and cert.issuer == cert.subject:
                self.add(LOW, "스스로 만든 인증서로 서명한 파일", [owner(cert)], "서명은 있지만 아무도 이름을 확인해 주지 않았습니다. 이름은 마음대로 적을 수 있습니다. 아이폰은 '확인되지 않음'이라고 보여 줍니다.", "만든 곳에 직접 물어 확인합니다.")
        self.out.notes.append("서명이 내용과 맞는지는 확인했" + ("습니다." if all(ok for _c, ok in signed.signers) else "으나 아는 방식이 아니라 결과를 알 수 없습니다.") + " 그 인증서를 믿을 만한 곳이 발급했는지와 기한은 아이폰이 판단해 '확인됨'으로 보여 줍니다. 확인된 서명도 '누가 만들었는지'만 알려 줄 뿐 안전하다는 뜻은 아닙니다.")

    # ---- 무엇을 바꾸나 ----

    def look_part(self, part):
        kind = words(part.get("PayloadType"))
        gist = ""
        if kind == C + "mdm":
            gist = self.look_mdm(part)
        elif kind in (C + "security.root", C + "security.pem", C + "security.pkcs1"):
            gist = self.look_cert(part)
        elif kind in (C + "vpn.managed", C + "vpn.managed.applayer"):
            gist = self.look_vpn(part)
        elif kind == C + "dnsSettings.managed":
            gist = self.look_dns(part)
        elif kind == C + "webClip.managed":
            gist = self.look_clip(part)
        elif kind == C + "relay.managed":
            gist = ", ".join(host_of(r.get("HTTP3RelayURL") or r.get("HTTP2RelayURL")) for r in rows(part.get("Relays")) if isinstance(r, dict))
            self.add(MIDDLE, "통신을 남의 중계 서버로 보냄", [gist], "앱과 사파리의 통신이 이 서버를 거쳐 갑니다. 서버의 주인은 어디에 언제 접속했는지 볼 수 있습니다.", "아는 회사의 것이 아니면 " + SKIP)
        elif kind in (C + "proxy.http.global", C + "wifi.managed", C + "cellular", C + "apn.managed"):
            gist = self.look_proxy(part, kind)
        elif kind == C + "webcontent-filter":
            gist = words(part.get("UserDefinedName")) or words(part.get("ServerAddress")) or words(part.get("PluginBundleID"))
            if part.get("FilterType") == "Plugin":
                self.add(MIDDLE, "접속하는 곳을 모두 보는 거르개를 켬", [words(part.get("PluginBundleID")), words(part.get("ServerAddress"))], "거르는 앱이 사파리와 다른 앱이 접속하는 곳을 모두 봅니다. 회사와 학교, 자녀 보호에서 쓰는 기능입니다.", "그런 곳에서 받은 파일이 아니면 " + SKIP)
        elif kind in MAILS:
            gist = words(part.get("IncomingMailServerHostName")) or words(part.get("Host")) or words(part.get("SubCalAccountHostName")) or words(part.get("CalDAVHostName")) or words(part.get("CardDAVHostName"))
            self.add(MIDDLE if kind == C + "subscribedcalendar.account" else LOW, f"{KINDS[kind]}을 더함", [gist], "이 서버가 보내는 메일이나 일정, 연락처가 내 것과 섞여 보입니다. 구독 달력은 광고와 사기 알림을 계속 띄우는 데 자주 쓰입니다.", "내가 쓰는 곳의 서버인지 확인합니다. 모르는 곳이면 " + SKIP)
        elif kind == C + "applicationaccess":
            gist = self.look_limits(part)
        elif kind == C + "app.lock":
            self.add(MIDDLE, "전화기를 앱 하나에 가둠", [words(table(part.get("App")).get("Identifier"))], "다른 앱으로 나갈 수 없게 합니다. 회사가 관리하는(감독하는) 전화기에서만 됩니다.", "가게의 안내 화면처럼 쓰는 전화기가 아니면 설치하지 않습니다.")
        elif kind == C + "profileRemovalPassword":
            self.add(MIDDLE, "지울 때 암호를 묻게 함", ["지우는 암호가 들어 있음"], "암호를 모르면 이 프로파일을 지울 수 없습니다.", "암호를 알려 주지 않는 곳의 파일이면 설치하지 않습니다.")
        held = [key for key, value in walk(part) if SECRETS.search(key) and isinstance(value, (str, bytes)) and value and not re.fullmatch(r"\$\w{1,60}|%\w{1,60}%|\{\{.{1,60}\}\}", str(value))]
        if held:
            self.add(MIDDLE, "비밀번호가 파일에 적혀 있음", [f"{KINDS.get(kind, kind)}: {key}" for key in dict.fromkeys(held)], "설정 파일은 암호화되지 않은 글이라, 받은 사람은 누구나 이 값을 읽을 수 있습니다. 서명을 해도 가려지지 않습니다.", "내가 나눠 주는 파일이면 비밀번호를 빼서 설치할 때 묻게 하고, 이미 나간 비밀번호는 바꿉니다.")
        self.out.parts.append((KINDS.get(kind, clean(kind, 100) or "(적혀 있지 않음)"), self.said(part, "PayloadDisplayName"), safe(gist, 260)))

    def look_mdm(self, part):
        server, bits = host_of(part.get("ServerURL")), part.get("AccessRights")
        bits = bits if isinstance(bits, int) else 0
        can = [what for bit, what in RIGHTS.items() if bits & bit]
        self.add(HIGH, "전화기를 멀리서 관리하게 맡김(MDM)", [f"관리하는 서버: {server}"] + (["할 수 있는 일: " + ", ".join(can)] if can else []), "서버의 주인이 앱을 설치하고, 설정을 바꾸고, 전화기를 잠그거나 지울 수 있습니다. 회사와 학교가 쓰는 정상 기능이지만, 투자 앱이나 대출 앱을 깔게 하는 사기에서도 씁니다. 스토어를 거치지 않은 가짜 앱을 넣을 수 있기 때문입니다.",
                 "내 회사나 학교의 담당자가 직접 안내한 것이 아니면 " + SKIP)
        return server

    def look_cert(self, part):
        cert = read_cert(part.get("PayloadContent"))
        if cert is None:
            return "읽지 못한 인증서"
        self_made = cert.issuer == cert.subject
        try:
            is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except (x509.ExtensionNotFound, ValueError):
            is_ca = self_made
        name = owner(cert)
        if is_ca and self_made:
            watch = self.kinds & ROADS
            self.add(HIGH if watch or C + "mdm" in self.kinds else MIDDLE, "남의 루트 인증서를 넣음", [name, "SHA-256 " + cert.fingerprint(hashes.SHA256()).hex()], "이 인증서를 믿으면, 주인이 은행을 포함한 **모든 사이트의 가짜 인증서**를 만들 수 있습니다. 통신이 지나는 길까지 쥐면 자물쇠 표시가 뜬 채로 비밀번호를 읽습니다." + (" 이 파일은 통신이 지나는 길도 함께 바꿉니다." if watch else ""),
                     "손으로 설치한 루트 인증서는 **설정 → 일반 → 정보 → 인증서 신뢰 설정**에서 켜야 웹에 쓰입니다. 거기를 켜라고 하면 거절합니다. 원격 관리(MDM)로 들어온 것은 묻지 않고 믿습니다. " + SKIP)
        return name

    def look_vpn(self, part):
        inner = [table(part.get(k)) for k in ("IKEv2", "IPSec", "VPN", "PPP", "TransparentProxy")]
        server = next((words(d.get(k)) for d in inner for k in ("RemoteAddress", "CommRemoteAddress") if words(d.get(k))), "")
        always = part.get("VPNType") == "AlwaysOn"
        every = any(d.get("OnDemandEnabled") == 1 and any(table(r).get("Action") == "Connect" and not {"InterfaceTypeMatch", "SSIDMatch", "DNSDomainMatch", "URLStringProbe", "DNSServerAddressMatch"} & set(table(r)) for r in rows(d.get("OnDemandRules"))) for d in inner)
        self.add(MIDDLE, "통신을 남의 VPN 서버로 보냄", [f"서버: {server or '?'}", "늘 켜 둠" if always else "저절로 이어짐" if every else ""], "켜 두는 동안 전화기의 통신이 이 서버를 거칩니다. 서버의 주인은 접속하는 곳을 알 수 있고, 암호화하지 않은 내용은 읽을 수 있습니다.", "내가 가입한 VPN이나 회사의 서버인지 확인합니다. 아니면 " + SKIP)
        return server

    def look_dns(self, part):
        dns = table(part.get("DNSSettings"))
        server = host_of(dns.get("ServerURL")) or words(dns.get("ServerName")) or ", ".join(words(a) for a in rows(dns.get("ServerAddresses"))[:4])
        some = rows(dns.get("SupplementalMatchDomains"))
        self.add(LOW, "이름을 묻는 서버(DNS)를 바꿈", [f"서버: {server}", f"이 이름만: {', '.join(words(d) for d in some[:8])}" if some else ""], "접속하는 사이트의 이름을 모두 이 서버에 묻습니다. 광고를 막거나 통신사가 못 보게 하려고 일부러 쓰는 사람도 많습니다. 서버의 주인은 어떤 사이트를 찾는지 알고, 다른 곳으로 보낼 수도 있습니다. HTTPS라면 가짜 사이트에서 경고가 뜹니다.", "내가 고른 서버인지 이름을 확인합니다.")
        return server

    def look_clip(self, part):
        url, label = words(part.get("URL")), words(part.get("Label"))
        proof = [f"{label or '이름 없음'} → {safe_link(url)}"]
        if part.get("FullScreen") is True:
            self.add(MIDDLE, "앱처럼 보이는 웹 바로가기를 넣음", proof, "홈 화면에 아이콘이 생기고, 누르면 주소창 없이 꽉 찬 화면으로 웹 페이지가 열립니다. 스토어에서 받은 앱처럼 보여서 가짜 은행과 가짜 투자 화면에 쓰입니다.", "은행과 결제는 스토어에서 받은 앱으로만 합니다. " + SKIP)
        else:
            self.add(LOW, "홈 화면에 웹 바로가기를 넣음", proof, "아이콘의 그림과 이름은 만든 사람이 정합니다.", "주소가 아는 곳인지 확인합니다.")
        if part.get("IsRemovable") is False:
            self.add(MIDDLE, "아이콘을 지우지 못하게 함", proof, "홈 화면에서 지울 수 없고, 프로파일을 지워야 없어집니다.", SKIP)
        check_link(label, url, Mail(), lambda severity, title, line_, why, fix: self.add(severity, title, [line_], why, fix))
        return url

    def look_proxy(self, part, kind):
        found = [(words(d.get("ProxyServer")) or words(d.get("ProxyPACURL")) or words(d.get("proxy"))) for d in [part] + [table(a) for a in rows(part.get("APNs"))] + [table(a) for r in rows(part.get("PayloadContent")) for a in rows(table(table(r).get("DefaultsData")).get("apns"))]]
        found = [f for f in found if f]
        name = words(part.get("SSID_STR"))
        if found:
            where = {C + "proxy.http.global": "모든 통신", C + "wifi.managed": f"와이파이 '{name}'"}.get(kind, "이동통신")
            self.add(HIGH if kind == C + "proxy.http.global" else MIDDLE, "웹 통신을 남의 프록시로 보냄", [f"{where}: {f}" for f in found[:5]], "웹에 접속할 때마다 이 서버를 거칩니다. 암호화하지 않은 내용을 읽고 바꿀 수 있고, 루트 인증서까지 믿게 하면 HTTPS도 읽습니다.", "회사의 서버인지 확인합니다. 아니면 " + SKIP)
        if kind == C + "wifi.managed" and part.get("EncryptionType") in ("None", "WEP"):
            self.add(LOW, "암호화하지 않은 와이파이에 저절로 이어짐" if part.get("AutoJoin") is not False else "암호화하지 않은 와이파이를 더함", [f"{name}: {part.get('EncryptionType')}"], "같은 이름으로 만든 가짜 공유기에도 이어질 수 있습니다.", "카페나 호텔의 것이면 쓴 뒤에 프로파일을 지웁니다.")
        return ", ".join(found) or name

    def look_limits(self, part):
        off = [k for k, v in part.items() if v is False and str(k).startswith("allow")]
        if part.get("allowAppInstallation") is False or part.get("allowEraseContentAndSettings") is False:
            self.add(LOW, "앱 설치나 초기화를 막음", [k for k in ("allowAppInstallation", "allowEraseContentAndSettings") if part.get(k) is False], "사람이 스스로 고칠 방법을 줄입니다. 회사가 관리하는(감독하는) 전화기에서 주로 됩니다.", "회사나 학교의 전화기가 아니면 설치하지 않습니다.")
        return f"끄는 기능 {len(off)}가지" + (": " + ", ".join(str(k)[5:] for k in off[:8]) if off else "")

    def look_together(self):
        top = self.top
        if top.get("PayloadRemovalDisallowed") is True:
            self.add(MIDDLE if self.kinds & RISKY else LOW, "사람이 지우지 못하게 함", ["PayloadRemovalDisallowed"], "설정에서 '프로파일 삭제'가 나오지 않게 합니다. 아이폰에서는 회사가 관리하는(감독하는) 전화기에서만 되고, 맥에서는 관리자 암호를 묻습니다.", "회사나 학교의 전화기가 아니면 설치하지 않습니다.")
        if top.get("ConsentText"):
            self.out.notes.append("설치할 때 동의하라는 글이 나옵니다. 그 글도 만든 사람이 적은 것입니다.")
        claim = CLAIMS.search(" ".join(words(top.get(k)) for k in ("PayloadDisplayName", "PayloadOrganization", "PayloadDescription")))
        if claim and self.kinds & RISKY:
            self.add(MIDDLE, "믿을 만한 곳의 이름을 내세움", [words(top.get("PayloadDisplayName")), words(top.get("PayloadOrganization"))], "애플과 은행, 통신사, 경찰은 문자나 웹 페이지로 이런 파일을 설치하라고 하지 않습니다. 아이폰의 업데이트는 **설정 → 일반 → 소프트웨어 업데이트**에서만 합니다.", SKIP)


ROADS = {C + k for k in ("vpn.managed", "proxy.http.global", "dnsSettings.managed", "relay.managed", "cellular", "apn.managed", "wifi.managed")}
RISKY = ROADS | {C + "mdm", C + "security.root", C + "webClip.managed", C + "webcontent-filter"}
MAILS = {C + k for k in ("mail.managed", "eas.account", "ews.account", "caldav.account", "carddav.account", "subscribedcalendar.account", "ldap.account")}


def look_profile(data, name="") -> Looked:
    return Look(data, name).out


# ---- 연습용 파일 ----


def part(kind, name="", **values):
    return {"PayloadType": C + kind, "PayloadVersion": 1, "PayloadIdentifier": "example.lab." + kind, "PayloadUUID": f"00000000-0000-4000-8000-{sum(map(ord, kind)):012d}", "PayloadDisplayName": name or kind, **values}


def make_profile(parts, name, organization="", description="", **values) -> bytes:
    return plistlib.dumps({"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "example.lab.profile", "PayloadUUID": "00000000-0000-4000-8000-000000000001", "PayloadDisplayName": name, "PayloadOrganization": organization, "PayloadDescription": description, "PayloadContent": parts, **values})


def root_cert(name) -> bytes:
    return made_cert(name)[0].public_bytes(serialization.Encoding.DER)


def sample_bad() -> bytes:
    return make_profile([
        part("security.root", "보안 인증서", PayloadContent=root_cert("Mobile Security Root")),
        part("vpn.managed", "안전 연결", UserDefinedName="안전 연결", VPNType="IKEv2", IKEv2={"RemoteAddress": "vpn.safe-update.example", "OnDemandEnabled": 1, "OnDemandRules": [{"Action": "Connect"}]}),
        part("webClip.managed", "안심 은행", Label="안심 은행", URL="https://bank.safe-update.example/login", FullScreen=True, IsRemovable=False)], "아이폰 보안 업데이트", "Apple Inc.", "안전한 사용을 위해 반드시 설치해야 합니다.")


def sample_good() -> bytes:
    return make_profile([part("dnsSettings.managed", "암호화한 DNS", DNSSettings={"DNSProtocol": "HTTPS", "ServerURL": "https://dns.village.example/dns-query"})], "마을 도서관의 DNS", "마을 도서관")


def register(app):
    @app.route("/tools/profile", methods=["GET", "POST"])
    def profile_tool():
        looked, error = None, None
        if request.method == "POST":
            sample, upload = request.form.get("sample", ""), request.files.get("file")
            try:
                if sample == "bad":
                    looked = look_profile(sample_bad(), "security_update.mobileconfig")
                elif sample == "good":
                    looked = look_profile(sample_good(), "library-dns.mobileconfig")
                elif upload and upload.filename:
                    looked = look_profile(upload.read(), upload.filename)
                else:
                    text = request.form.get("text", "")
                    if not is_profile_text(text):
                        raise ValueError("설정 파일(.mobileconfig)을 고르거나, 그 내용을 붙여 넣어 주세요. 서명한 파일은 base64로 바꿔 넣습니다.")
                    looked = look_profile(text.encode() if text.lstrip().startswith("<") else from_base64(text))
            except ValueError as exc:
                error = str(exc)
        return render_template("profile_tool.html", looked=looked, error=error)
