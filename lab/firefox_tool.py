"""파이어폭스의 prefs.js와 user.js에서 끈 보호 기능, 바뀐 프록시와 DNS, 믿는 인증서 설정을 찾는다.

적힌 값만 본다. 적혀 있지 않은 것은 기본값이고, 기본값은 판마다 달라서 여기서 정하지 않는다.
확인한 기준: 파이어폭스 162 배포판의 설정 파일(omni.ja)과 arkenfox user.js의 권장값.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.url_tool import readable

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
LINE = re.compile(r'^[ \t]*user_pref\("([^"\n]{1,200})",[ \t]*(true|false|-?\d{1,12}|"(?:[^"\\\n]|\\.){0,2000}")[ \t]*\);', re.M)
# Mozilla와 잘 알려진 공개 DNS 서비스. 이 밖의 주소로 DoH를 보내면 알린다.
KNOWN_DOH = ("mozilla.cloudflare-dns.com", "cloudflare-dns.com", "dns.google", "dns.quad9.net", "dns.nextdns.io", "doh.opendns.com", "dns.adguard-dns.com")
MAX_LISTED = 15
STOP = "**설정 → 개인 정보 보호 및 보안**이나 주소창의 `about:config`에서 "


@dataclass
class Looked:
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def is_firefox(text):
    """파이어폭스의 prefs.js나 user.js 모양인가(줄마다 user_pref)."""
    return isinstance(text, str) and len(text) <= 20_000_000 and len(LINE.findall(text[:2_000_000])) >= 1


def read_prefs(text):
    """적힌 값만 모은 사전. 같은 이름이 여러 번 나오면 마지막 것이 이긴다(파이어폭스와 같다)."""
    prefs = {}
    for name, raw in LINE.findall(text[:2_000_000]):
        if raw in ("true", "false"):
            value = raw == "true"
        elif raw.lstrip("-").isdigit():
            value = int(raw)
        else:
            value = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        prefs[name] = value
    return prefs


def line(name, value):
    shown = "true" if value is True else "false" if value is False else str(value)
    return f'user_pref("{name}", {shown});'


def host_of(url):
    """주소에서 호스트 이름만. 경로와 질의(토큰이 들어 있을 수 있음)는 버린다."""
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return readable(host)[:253] if host else ""


def look_firefox(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("파이어폭스 프로필의 `prefs.js`나 `user.js` 파일을 올리세요. 찾는 곳은 아래에 적혀 있습니다.")
    if not is_firefox(text):
        raise ValueError("파이어폭스의 설정 파일이 아닌 것 같습니다. 줄마다 `user_pref(\"이름\", 값);`이 적힌 `prefs.js`나 `user.js`를 올려 주세요. 크롬의 `Preferences`는 **내 브라우저의 허락 살펴보기**에 올립니다.")
    prefs = read_prefs(text)
    out = Looked()

    def add(severity, title, proof, why, fix):
        proof = list(proof)
        out.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}가지"] if len(proof) > MAX_LISTED else []), why, fix))

    def off(names, value):
        return [line(n, prefs[n]) for n in names if n in prefs and prefs[n] == value]

    if shut := off(("browser.safebrowsing.malware.enabled", "browser.safebrowsing.phishing.enabled", "browser.safebrowsing.downloads.enabled", "browser.safebrowsing.downloads.remote.enabled"), False):
        add(HIGH, "위험한 사이트와 파일을 막는 검사를 끔", shut, "가짜 로그인 화면과 악성 파일을 알려 주는 빨간 경고가 나오지 않습니다.", STOP + "'세이프 브라우징'을 '표준 보호'로 되돌리고, user.js의 줄을 지웁니다.")

    kind = prefs.get("network.proxy.type")
    if kind in (1, 2, 4):
        if kind == 4:
            add(MIDDLE, "프록시를 자동으로 찾아 쓰도록 함", ['user_pref("network.proxy.type", 4);'], "같은 네트워크의 아무 서버나 프록시 역할을 하겠다고 나설 수 있습니다. 그 서버는 모든 접속을 볼 수 있습니다.", STOP + "'프록시 사용 안 함'을 고릅니다.")
        elif kind == 2:
            host = host_of(prefs.get("network.proxy.autoconfig_url", ""))
            if host:
                add(MIDDLE, "프록시 설정을 다른 주소에서 받음", [f"자동 설정 주소의 호스트: {host}"], "그 주소의 주인이 어느 사이트를 프록시로 보낼지 정합니다. 접속이 모두 그 곳을 거칠 수 있습니다.", STOP + "프록시를 끄고, 회사나 VPN이 준 주소가 아니면 user.js의 줄을 지웁니다.")
        else:
            servers = [f"{key}: {clean(str(prefs[key]), 80)}" for key in ("network.proxy.http", "network.proxy.ssl", "network.proxy.socks") if prefs.get(key)]
            if servers:
                add(MIDDLE, "모든 접속이 정해 둔 프록시 서버를 거침", servers, "그 서버의 주인은 어디에 접속하는지 모두 볼 수 있습니다. 회사나 VPN 프록시라면 정상입니다.", STOP + "'프록시 사용 안 함'을 고르고, 내가 넣지 않은 줄은 user.js에서 지웁니다.")
            if prefs.get("network.proxy.socks") and prefs.get("network.proxy.socks_remote_dns") is False:
                add(LOW, "프록시를 써도 이름 풀이는 내 컴퓨터에서 함", ['user_pref("network.proxy.socks_remote_dns", false);'], "접속하려는 사이트 이름(DNS 질의)이 프록시 밖으로 그대로 나갑니다.", "`network.proxy.socks_remote_dns`를 `true`로 바꿉니다.")

    mode = prefs.get("network.trr.mode")
    doh = [h for h in (host_of(prefs.get("network.trr.uri", "")), host_of(prefs.get("network.trr.custom_uri", ""))) if h]
    odd_doh = [h for h in dict.fromkeys(doh) if not any(h == k or h.endswith("." + k) for k in KNOWN_DOH)]
    if mode in (2, 3) and odd_doh:
        add(MIDDLE, "모든 사이트 이름 질의를 다른 DNS 서버로 보냄", [f"암호화 DNS 서버: {h}" for h in odd_doh], "어느 사이트에 가는지 이름 질의를 이 서버가 모두 봅니다. 회사나 집의 필터 서비스라면 정상입니다.", STOP + "`network.trr.mode`를 `5`로 두고 DNS 설정을 운영체제 기본값으로 되돌립니다.")

    if prefs.get("security.enterprise_roots.enabled") is True:
        add(MIDDLE, "운영체제에 들어 있는 인증서를 믿음", ['user_pref("security.enterprise_roots.enabled", true);'], "회사 보안 장비나 악성 프로그램이 넣은 인증서로 HTTPS를 가로채도 자물쇠가 보입니다. 회사 PC라면 정상입니다.", STOP + "`security.enterprise_roots.enabled`를 `false`로 두고, 내 PC라면 **설정 → 인증서 → 인증서 관리**에서 모르는 인증서를 지웁니다.")
    tls = prefs.get("security.tls.version.min")
    if isinstance(tls, int) and not isinstance(tls, bool) and tls < 3:
        add(HIGH, "옛 TLS(1.0, 1.1)를 허용함", [f'user_pref("security.tls.version.min", {tls});'], "이 버전은 암호가 약해 중간에서 내용을 풀 수 있습니다. 기본값은 TLS 1.2입니다.", STOP + "`security.tls.version.min`을 `3`으로 되돌립니다.")
    if prefs.get("security.tls.version.enable-deprecated") is True:
        add(MIDDLE, "사라진 TLS 버전을 다시 켬", ['user_pref("security.tls.version.enable-deprecated", true);'], "오래된 암호 방식이 다시 쓰일 수 있습니다. 옛 장비와 연결할 때만 잠깐 켭니다.", STOP + "`security.tls.version.enable-deprecated`를 `false`로 되돌립니다.")
    if prefs.get("security.OCSP.enabled") == 0 and "security.OCSP.enabled" in prefs:
        add(HIGH, "인증서가 폐기되었는지 확인하지 않음", ['user_pref("security.OCSP.enabled", 0);'], "훔친 인증서로 만든 가짜 사이트도 자물쇠가 정상으로 보입니다.", STOP + "`security.OCSP.enabled`를 `1`로 되돌립니다.")

    if shut := off(("security.mixed_content.block_active_content", "security.csp.enable"), False):
        add(HIGH, "보안 연결 안에서 스크립트와 정책 검사를 끔", shut, "자물쇠가 있는 사이트에 끼어든 스크립트가 실행될 수 있습니다.", STOP + "두 설정을 기본값(켬)으로 되돌립니다.")
    if off(("dom.security.https_only_mode",), False):
        add(LOW, "HTTPS로만 연결하는 기능을 끔", ['user_pref("dom.security.https_only_mode", false);'], "주소를 http://로 입력하면 암호화하지 않은 연결로 갑니다.", "`dom.security.https_only_mode`를 `true`로 바꿉니다.")

    if off(("extensions.blocklist.enabled",), False) or off(("xpinstall.signatures.required",), False):
        names = off(("extensions.blocklist.enabled", "xpinstall.signatures.required"), False)
        add(HIGH, "나쁜 확장 프로그램 목록과 서명 검사를 끔", names, "문제가 알려진 확장 프로그램을 막아 주지 않고, 서명이 없는 확장 프로그램을 설치할 수 있습니다.", STOP + "두 설정을 켜고, 모르는 확장 프로그램은 **부가 기능 관리자**에서 지웁니다.")
    if prefs.get("extensions.autoDisableScopes") == 0:
        add(MIDDLE, "바뀐 확장 프로그램을 자동으로 끄지 않음", ['user_pref("extensions.autoDisableScopes", 0);'], "다른 프로그램이 몰래 넣은 확장 프로그램이 그대로 켜져 있습니다.", "`extensions.autoDisableScopes`를 `15`로 되돌립니다.")

    if prefs.get("devtools.debugger.remote-enabled") is True:
        add(HIGH, "다른 컴퓨터가 브라우저의 개발자 도구로 붙을 수 있음", ['user_pref("devtools.debugger.remote-enabled", true);'], "원격 디버깅이 켜져 있으면 열린 포트로 들어와 브라우저를 조종할 수 있습니다.", STOP + "`devtools.debugger.remote-enabled`를 `false`로 둡니다. 개발 중이 아니라면 user.js의 줄을 지웁니다.")
    if prefs.get("marionette.enabled") is True:
        add(MIDDLE, "자동 조종 기능(Marionette)이 켜짐", ['user_pref("marionette.enabled", true);'], "테스트용 자동 조종 포트가 열려 있으면 같은 컴퓨터의 다른 프로그램이 브라우저를 움직일 수 있습니다.", "자동 테스트를 쓰지 않는다면 `marionette.enabled`를 `false`로 둡니다.")

    if prefs.get("network.cookie.cookieBehavior") == 0 and "network.cookie.cookieBehavior" in prefs:
        add(MIDDLE, "다른 사이트의 쿠키를 모두 허용함", ['user_pref("network.cookie.cookieBehavior", 0);'], "광고와 추적 쿠키가 사이트를 넘어 따라다닙니다.", "`network.cookie.cookieBehavior`를 `5`로 두면 사이트마다 쿠키가 나뉩니다.")
    if off(("privacy.trackingprotection.enabled",), False):
        add(LOW, "추적 차단을 끔", ['user_pref("privacy.trackingprotection.enabled", false);'], "사이트를 넘어 따라다니는 추적 코드가 그대로 실행됩니다.", "`privacy.trackingprotection.enabled`를 `true`로 바꿉니다.")

    if off(("app.update.auto",), False):
        add(MIDDLE, "브라우저 자동 업데이트를 끔", ['user_pref("app.update.auto", false);'], "보안 문제를 고친 판을 자동으로 받지 못합니다.", STOP + "'Firefox 업데이트'에서 '업데이트를 자동으로 설치'를 켭니다.")
    if off(("extensions.update.enabled",), False):
        add(LOW, "확장 프로그램 자동 업데이트를 끔", ['user_pref("extensions.update.enabled", false);'], "확장 프로그램의 보안 수정을 받지 못합니다.", "`extensions.update.enabled`를 `true`로 바꿉니다.")

    if "general.config.filename" in prefs:
        add(LOW, "시작할 때 읽는 설정 스크립트가 있음", [f'user_pref("general.config.filename", "{clean(str(prefs["general.config.filename"]), 60)}");'], "기업용 설정 파일(autoconfig)은 시작할 때 자바스크립트를 실행합니다. 회사 PC라면 정상입니다.", "내가 만들거나 넣은 기억이 없으면 프로필 폴더와 설치 폴더의 `.cfg` 파일을 확인합니다.")

    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    out.notes.append("이 도구는 **적힌 값만** 봅니다. 적혀 있지 않은 설정은 기본값이고, 파이어폭스는 버전마다 기본값을 바꿉니다. 확인한 기준은 파이어폭스 162와 arkenfox user.js입니다.")
    if not out.findings:
        out.notes.append("살펴본 항목 가운데 기본값보다 약해진 것은 없습니다.")
    return out


SAMPLES = {
    "weak": ("보호를 끈 파이어폭스", 'user_pref("browser.safebrowsing.malware.enabled", false);\n'
             'user_pref("browser.safebrowsing.phishing.enabled", false);\n'
             'user_pref("network.proxy.type", 4);\n'
             'user_pref("network.trr.mode", 3);\n'
             'user_pref("network.trr.uri", "https://doh.example.net/dns-query?token=SECRETVALUE");\n'
             'user_pref("security.enterprise_roots.enabled", true);\n'
             'user_pref("security.tls.version.min", 1);\n'
             'user_pref("security.OCSP.enabled", 0);\n'
             'user_pref("extensions.blocklist.enabled", false);\n'
             'user_pref("devtools.debugger.remote-enabled", true);\n'
             'user_pref("network.cookie.cookieBehavior", 0);\n'
             'user_pref("services.sync.username", "person@example.com");\n'),
    "good": ("설정을 손대지 않은 파이어폭스", 'user_pref("browser.startup.homepage", "about:home");\n'
             '// user_pref("security.tls.version.min", 1);\n'
             'user_pref("security.tls.version.min", 3);\n'
             'user_pref("network.trr.mode", 5);\n'),
}
PLACES = [
    ("파이어폭스 (윈도우)", r"%APPDATA%\Mozilla\Firefox\Profiles\<프로필 이름>"),
    ("파이어폭스 (맥)", "~/Library/Application Support/Firefox/Profiles/<프로필 이름>"),
    ("파이어폭스 (리눅스)", "~/.mozilla/firefox/<프로필 이름>"),
]


def register(app):
    @app.route("/tools/firefox", methods=["GET", "POST"])
    def firefox_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_firefox(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("firefox_tool.html", looked=looked, error=error, samples=SAMPLES, places=PLACES)
