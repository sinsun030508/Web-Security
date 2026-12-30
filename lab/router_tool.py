"""공유기와 와이파이 설정 살펴보기: OpenWrt의 설정, hostapd.conf, 윈도우가 저장한 와이파이에서 약한 암호와 바깥에 열린 문을 찾는다.

hostapd.conf에서 실제로 쓰이는 암호 방식은 진짜 hostapd 2.10에 물어본 답과 견주었다. OpenWrt는 공개된 기본 설정과 스크립트를 읽어 맞추었고,
진짜 공유기와 윈도우에서 받은 결과로 견주지는 못했다.
"""

import re
from dataclasses import dataclass, field
from ipaddress import ip_network

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_LINES, MAX_ITEMS = 300_000, 8000, 300
OPENWRT = "for f in wireless network firewall dropbear uhttpd upnpd; do uci -q show $f; done"
WINDOWS = """mkdir $env:TEMP\\wifi -Force
netsh wlan export profile folder=$env:TEMP\\wifi
Get-Content $env:TEMP\\wifi\\*.xml | Set-Clipboard
Remove-Item $env:TEMP\\wifi -Recurse"""
SHOW = re.compile(r"(wireless|network|firewall|dropbear|uhttpd|upnpd)\.([\w@\[\]-]{1,80})(?:\.([\w-]{1,60}))?=(.*)")
WORDS = re.compile(r"'([^']{0,500})'|\"([^\"]{0,500})\"|([^\s'\"]{1,500})")
SECTION = re.compile(r"config[ \t]{1,20}['\"]?([\w-]{1,40})['\"]?(?:[ \t]{1,20}['\"]?([\w-]{1,60})['\"]?)?")
OPTION = re.compile(r"(option|list)[ \t]{1,20}['\"]?([\w-]{1,60})['\"]?[ \t]{1,40}(.*)")
HEAD = re.compile(r"==> (?:/\S{0,200}/)?([\w.-]{1,60}) <==|package[ \t]{1,9}['\"]?(\w{1,30})['\"]?")
AIR = re.compile(r"([a-z][a-z0-9_]{1,40})=(.*)")
PROFILE = re.compile(r"<WLANProfile\b.*?(?:</WLANProfile>|\Z)", re.S)
TAG = {name: re.compile(rf"<{name}>([^<]{{0,500}})</{name}>") for name in ("name", "authentication", "encryption", "connectionMode", "nonBroadcast", "protected", "keyMaterial", "connectionType")}
KINDS = {"wifi-iface": "wireless", "wifi-device": "wireless", "zone": "firewall", "forwarding": "firewall", "redirect": "firewall", "rule": "firewall", "defaults": "firewall", "interface": "network", "dropbear": "dropbear", "uhttpd": "uhttpd", "upnpd": "upnpd", "perm_rule": "upnpd"}
AIR_NAMES = {"ssid", "wpa", "wpa_passphrase", "wpa_key_mgmt", "wpa_pairwise", "rsn_pairwise", "wps_state", "ap_pin", "hw_mode", "wep_key0", "ieee80211w", "ap_isolate", "wpa_psk", "sae_password", "auth_algs", "channel", "driver"}
COMMON = re.compile(r"(?i)(?:1234567890?|0123456789|12345678|123456789|87654321|11111111|00000000|88888888|password\d{0,4}|qwer(?:ty|1234)\w{0,6}|1q2w3e4r\w{0,4}|asdf1234|admin\d{0,4}|iptime\d{0,4}|welcome\d{0,4}|guest\d{0,6}|(.)\1{7,62}|(?:1234|abcd|0000|1111){2,8})")
PHONE = re.compile(r"0(?:10|2|[3-6]\d|70)-?\d{3,4}-?\d{4}")
HIDDEN = re.compile(r"[*x.?]{3,}|\(?(?:가림|hidden|masked)\)?", re.I)
GUEST = re.compile(r"(?i)guest|visitor|손님|방문|고객|customer|public|free")
RISKY = {21: "FTP", 22: "SSH", 23: "텔넷", 25: "메일", 53: "DNS", 80: "웹", 135: "윈도우", 139: "윈도우 공유", 443: "웹", 445: "윈도우 공유", 554: "카메라", 1433: "데이터베이스", 1883: "사물인터넷", 3306: "데이터베이스", 3389: "원격 데스크톱", 5432: "데이터베이스", 5900: "원격 화면", 6379: "데이터베이스", 7547: "공유기 관리", 8080: "웹", 8443: "웹", 9100: "프린터", 27017: "데이터베이스", 37777: "카메라"}
GRAVE = {21, 23, 135, 139, 445, 554, 1433, 1883, 3306, 3389, 5432, 5900, 6379, 9100, 27017, 37777}
ON = {"1", "yes", "on", "true", "enabled"}
OFF = {"0", "no", "off", "false", "disabled"}
GOOD = """\
config wifi-iface 'home'
    option device 'radio0'
    option network 'lan'
    option mode 'ap'
    option ssid 'our-home'
    option encryption 'sae-mixed'      # WPA3, 옛 기기는 WPA2
    option key '낱말 네 개를 이은 긴 암호'

config wifi-iface 'guest'
    option device 'radio0'
    option network 'guest'
    option mode 'ap'
    option ssid 'our-guest'
    option encryption 'psk2+ccmp'
    option isolate '1'                 # 손님끼리도 닿지 않게
    option key '손님에게 알려 줄 다른 암호'

config zone
    option name 'guest'
    list network 'guest'
    option input 'REJECT'              # 공유기의 관리 화면에 닿지 않게
    option output 'ACCEPT'
    option forward 'REJECT'

config forwarding                      # guest에서 lan으로 가는 줄은 없다
    option src 'guest'
    option dest 'wan'"""


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list


@dataclass
class Part:
    """설정의 한 묶음. values는 이름 → (줄, 값의 목록)."""
    package: str
    kind: str
    name: str
    line: int
    values: dict = field(default_factory=dict)

    def get(self, name, default=""):
        return " ".join(self.values[name][1]) if name in self.values else default

    def all(self, name):
        return [w for v in self.values.get(name, (0, []))[1] for w in v.split()]

    def at(self, name):
        return self.values[name][0] if name in self.values else self.line

    def on(self, name, default=False):
        value = self.get(name).lower()
        return value in ON if value in ON | OFF else default


@dataclass
class Wifi:
    """방식이 다른 설정들을 같은 말로 옮긴 것."""
    name: str
    line: int
    kind: str  # open, wep, owe, sae, mixed(SAE와 PSK), psk, eap
    old: bool = False  # WPA1을 받는가
    tkip: bool = False
    key: str = ""
    key_line: int = 0
    shown: str = ""


def words(value):
    return [a or b or c for a, b, c in WORDS.findall(value[:20_000])][:500]


def parts_of(text):
    """uci show와 /etc/config의 두 가지 모양을 읽는다."""
    parts, named, package, here = [], {}, "", None
    for no, line in enumerate(text.split("\n")[:MAX_LINES], 1):
        row = line[:20_000].strip()
        if m := HEAD.fullmatch(row):
            package, here = m[1] or m[2], None
        elif m := SHOW.fullmatch(row):
            key = (m[1], m[2])
            if key not in named:
                named[key] = Part(m[1], "", m[2], no)
                parts.append(named[key])
            if m[3]:
                named[key].values[m[3]] = (no, words(m[4]))
            else:
                named[key].kind, named[key].line = m[4].strip("'\""), no
        elif m := SECTION.fullmatch(re.sub(r"\s+#.*", "", row)):
            here = Part(package if package in ("wireless", "network", "firewall", "dropbear", "uhttpd", "upnpd") else KINDS.get(m[1], ""), m[1], m[2] or "", no)
            parts.append(here)
        elif here and (m := OPTION.fullmatch(row)):
            value = m[3] if m[3][:1] in "'\"" else re.sub(r"\s+#.*", "", m[3])
            value = (WORDS.match(value) or [""])[0].strip("'\"")
            if m[1] == "list" and m[2] in here.values:
                here.values[m[2]][1].append(value)
            else:
                here.values[m[2]] = (no, [value])
    return parts


def cipher(name):
    """OpenWrt의 encryption을 (종류, WPA1, TKIP)로. wifi-scripts의 netifd-wireless.sh와 같은 차례로 본다."""
    low = name.lower()
    kind = ("open" if low in ("", "none") else "owe" if low.startswith("owe") else "mixed" if low.startswith(("psk3-mixed", "sae-mixed")) else "sae" if low.startswith(("psk3", "sae")) else
            "psk" if "psk" in low else "eap" if "wpa" in low or "8021x" in low or low == "dpp" else "wep" if "wep" in low else "open")
    new = low.startswith(("wpa2", "wpa3", "psk3", "sae", "owe")) or "psk2" in low or low == "dpp"
    return kind, not new and kind in ("psk", "eap"), "tkip" in low


def ports(value):
    """`80 443 1000-1010`을 (처음, 끝)으로."""
    return [(int(m[1]), int(m[2] or m[1])) for m in re.finditer(r"(?<![\d!])(\d{1,5})(?:[-:](\d{1,5}))?", value)][:50]


def narrow(value):
    """정한 주소에서만 받는가."""
    for word in value.split():
        try:
            if ip_network(word, strict=False).prefixlen > 0:
                return True
        except ValueError:
            return bool(word)
    return False


class Look:
    def __init__(self):
        self.found, self.rows, self.notes = {}, [], []

    def tell(self, severity, title, line, shown, why, fix, good=""):
        found = self.found.get(title)
        if not found:
            found = self.found[title] = Finding(severity, title, [], why, fix, good)
        elif SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        proof = f"{line}번째 줄  {clean(covered(shown))[:240]}"
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    # ---- 와이파이 ----

    def look_wifi(self, wifi, mine=True):
        name = clean(wifi.name)[:40] or "(이름 없음)"
        label = {"open": "암호 없음", "wep": "WEP", "owe": "암호 없이 암호화(OWE)", "sae": "WPA3", "mixed": "WPA3와 WPA2", "psk": "WPA2", "eap": "계정으로 로그인"}[wifi.kind]
        if wifi.old:
            label = "WPA1을 받음"
        weak = self.weak(wifi)
        self.rows.append((name, label + (", TKIP" if wifi.tkip else ""), "살펴보기" if wifi.kind in ("open", "wep") or wifi.old or wifi.tkip or weak else "괜찮음"))
        shown = wifi.shown or name
        if wifi.kind == "open":
            self.tell(MIDDLE, "암호 없는 와이파이", wifi.line, shown, "주고받는 것이 암호화되지 않아 근처의 누구나 엿듣고, 안쪽 네트워크로 들어옵니다. 같은 이름의 가짜 와이파이를 만들기도 쉽습니다.", "WPA2나 WPA3로 바꿉니다. 손님용이라 암호를 두기 어려우면 OWE를 쓰고 안쪽과 나눕니다.", "option encryption 'sae-mixed'" if mine else "")
        elif wifi.kind == "wep":
            self.tell(HIGH, "몇 분이면 풀리는 와이파이(WEP)", wifi.line, shown, "암호가 아무리 길어도 오가는 것을 모으면 풀립니다. 2004년에 쓰지 말라고 한 방식입니다.", "WPA2나 WPA3로 바꿉니다. 이것만 되는 기기는 바꿔야 합니다.", "option encryption 'psk2+ccmp'" if mine else "")
        elif wifi.old or wifi.tkip:
            self.tell(MIDDLE, "옛 암호화 방식(WPA1, TKIP)을 받음", wifi.line, shown, "2012년에 내려놓은 방식입니다. 섞어 두면 옛 기기 하나 때문에 모두에게 보내는 글을 옛 방식으로 보냅니다. 속도도 54Mbps로 떨어집니다.", "WPA2의 CCMP만 받습니다.", "option encryption 'psk2+ccmp'" if mine else "")
        if weak and wifi.kind in ("psk", "mixed", "sae"):
            self.tell(LOW if wifi.kind == "sae" else weak[0], "짐작하기 쉬운 와이파이 암호", wifi.key_line or wifi.line, f"{name}  암호 (가림): {weak[1]}", "WPA2는 접속하는 순간을 한 번 엿들으면 집에 가져가서 끝없이 맞혀 볼 수 있습니다. 숫자 여덟 자리는 그림 카드 한 장으로 몇 분이면 모두 넣어 봅니다. WPA3만 받으면 가져가서 맞힐 수 없습니다.", "낱말 네 개를 이은 것처럼 길고 뜻 없는 암호로 바꿉니다. 바꾸면 모든 기기에서 다시 넣어야 합니다.")

    def weak(self, wifi):
        key = wifi.key
        if not key or HIDDEN.fullmatch(key) or re.fullmatch(r"[0-9a-fA-F]{64}", key) or wifi.kind not in ("psk", "mixed", "sae"):
            return None
        if COMMON.fullmatch(key):
            return HIGH, "누구나 먼저 넣어 보는 암호"
        if PHONE.fullmatch(key):
            return HIGH, "전화번호 모양"
        if len(wifi.name) > 3 and wifi.name.lower() in key.lower() and len(key) < len(wifi.name) + 6:
            return HIGH, "와이파이 이름이 들어 있음"
        if key.isdecimal() and len(key) < 14:
            return HIGH, f"숫자만 {len(key)}자리"
        return (MIDDLE, f"{len(key)}글자") if len(key) < 10 else None

    def look_air(self, text):
        """hostapd.conf. 이름 앞의 빈칸은 받지 않고, 같은 이름은 뒤의 것이 남는다."""
        groups = [{}]
        for no, line in enumerate(text.split("\n")[:MAX_LINES], 1):
            if m := AIR.fullmatch(line[:2000].rstrip("\r")):
                if m[1] == "bss":
                    groups.append({})
                groups[-1][m[1]] = (no, m[2])
        for group in groups[:MAX_ITEMS]:
            def value(name, default="", group=group):
                return group[name][1].strip() if name in group else default
            level = int((re.match(r"[0-3]", value("wpa", "0")) or ["0"])[0])
            line = group.get("wpa", next(iter(group.values()), (1, "")))[0]
            ways = value("wpa_key_mgmt", "WPA-PSK").upper()
            key_name = next((k for k in ("wpa_passphrase", "sae_password", "wpa_psk") if k in group), "")
            if not level:
                kind = "wep" if any(f"wep_key{i}" in group for i in range(4)) else "open"
            else:
                sae, psk = "SAE" in ways, "PSK" in ways
                kind = "mixed" if sae and psk else "sae" if sae else "owe" if "OWE" in ways else "eap" if "EAP" in ways else "psk"
            first = value("wpa_pairwise", "TKIP").upper()
            second = value("rsn_pairwise").upper() or first  # 적지 않으면 wpa_pairwise를, 그것도 없으면 TKIP를 쓴다
            tkip = bool(level) and ("TKIP" in second if level & 2 else False) or bool(level & 1 and "TKIP" in first)
            shown = " ".join(f"{k}={value(k)}" for k in ("ssid", "wpa", "wpa_key_mgmt", "wpa_pairwise", "rsn_pairwise") if k in group)
            wifi = Wifi(value("ssid"), line, kind, bool(level & 1), tkip, value(key_name).split("|")[0] if key_name else "", group[key_name][0] if key_name else 0, shown)
            if "ssid" not in group and not level:
                continue
            self.look_wifi(wifi)
            if tkip and "rsn_pairwise" not in group and level & 2 and "TKIP" in first and "wpa_pairwise" not in group:
                self.tell(MIDDLE, "적지 않아서 옛 방식이 됨", line, f"wpa={level} (rsn_pairwise 없음)", "`rsn_pairwise`와 `wpa_pairwise`를 모두 적지 않으면 hostapd는 TKIP를 씁니다. WPA2로 바꾼 줄 알지만 옛 방식입니다.", "한 줄을 더합니다.", "rsn_pairwise=CCMP")
            if kind == "open" and key_name:
                self.tell(HIGH, "암호를 적었지만 쓰지 않음", group[key_name][0], f"{key_name} (가림), wpa 없음", "`wpa=`를 적지 않으면 0이라 암호를 묻지 않는 와이파이가 됩니다. hostapd는 경고도 하지 않습니다.", "방식을 함께 적습니다.", "wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP")
            if value("wps_state", "0") in ("1", "2"):
                self.look_wps(group["wps_state"][0], "wps_state=" + value("wps_state"), "ap_pin" in group, "wps_state=0")

    def look_wps(self, line, shown, pin, good="option wps_pushbutton '0'"):
        self.rows.append(("간편 연결(WPS)", "PIN" if pin else "단추", "살펴보기"))
        self.tell(HIGH if pin else LOW, "간편 연결(WPS)을 켜 둠", line, shown + (" (PIN 있음)" if pin else " (단추)"), "PIN을 알면 공유기가 지금 쓰는 암호를 알려 줍니다. 암호를 아무리 길게, 몇 번을 바꿔도 소용없습니다. PIN은 대개 공유기의 스티커에 적혀 있고, 앞 네 자리와 뒤 세 자리를 따로 확인해서 만 천 번이면 모두 넣어 봅니다. hostapd는 거듭 틀리면 잠그지만 잠그지 않는 공유기도 많습니다." if pin else "단추를 누른 2분 동안은 근처의 누구나 붙을 수 있습니다. 공유기에 손이 닿는 사람은 언제든 누릅니다.", "끕니다. 암호는 QR 코드로 나누면 편합니다.", good)

    # ---- 윈도우가 저장한 와이파이 ----

    def look_profiles(self, text):
        for m in list(PROFILE.finditer(text))[:MAX_ITEMS]:
            line = text.count("\n", 0, m.start()) + 1
            def value(name, block=m[0]):
                found = TAG[name].search(block)
                return found[1].strip() if found else ""
            way, code = value("authentication").upper(), value("encryption").upper()
            kind = "wep" if code == "WEP" else "owe" if way == "OWE" else "open" if way in ("OPEN", "SHARED") else "sae" if way == "WPA3SAE" else "psk" if way.endswith("PSK") else "eap" if way.startswith("WPA") else ""
            if not kind:
                continue
            key = value("keyMaterial") if value("protected").lower() == "false" else ""
            name = value("name")
            at = line + (m[0].count("\n", 0, (TAG["authentication"].search(m[0])).start()))
            shown = f"{name}: authentication={value('authentication')} encryption={value('encryption')} connectionMode={value('connectionMode')}"
            self.look_wifi(Wifi(name, at, kind, way in ("WPA", "WPAPSK"), code == "TKIP", key, at, shown), mine=False)
            if kind == "open" and value("connectionMode").lower() == "auto":
                self.tell(HIGH, "암호 없는 와이파이에 저절로 붙음", at, shown, "컴퓨터는 이름만 보고 붙습니다. 같은 이름을 쓰는 가짜 와이파이를 켜 두면, 가방 속에서도 붙어서 공격자를 거쳐 인터넷을 씁니다.", "쓰지 않는 것은 지우고, 남길 것은 '자동으로 연결'을 끕니다.", 'netsh wlan delete profile name="카페 이름"')
            if value("nonBroadcast").lower() == "true":
                self.tell(LOW, "숨긴 와이파이를 찾아다님", at, shown, "이름을 숨기면 안전해지지 않습니다. 컴퓨터가 어디에 가든 그 이름이 있는지 묻고 다니게 됩니다.", "공유기에서 이름 숨기기를 끕니다.")

    # ---- OpenWrt ----

    def look_openwrt(self, parts):
        def of(package, kind):
            return [p for p in parts if p.package == package and p.kind == kind][:MAX_ITEMS]
        zones = {z.get("name"): z for z in of("firewall", "zone")}
        zone_of = {net: name for name, z in zones.items() for net in z.all("network")}
        outer = {name for name, z in zones.items() if name.startswith("wan") or z.on("masq")} or {"wan"}
        flows = {(f.get("src"), f.get("dest")): f for f in of("firewall", "forwarding") if f.on("enabled", True)}
        for air in of("wireless", "wifi-iface"):
            if air.on("disabled") or air.get("mode", "ap") != "ap":
                continue
            kind, old, tkip = cipher(air.get("encryption"))
            line = air.at("encryption")
            shown = f"ssid '{air.get('ssid')}' encryption '{air.get('encryption', '(없음)')}' network '{air.get('network')}'"
            self.look_wifi(Wifi(air.get("ssid"), line, kind, old, tkip, air.get("key") if kind in ("psk", "sae", "mixed") else "", air.at("key"), shown))
            if air.on("wps_pushbutton") or air.on("wps_label"):
                self.look_wps(air.at("wps_label" if air.on("wps_label") else "wps_pushbutton"), f"ssid '{air.get('ssid')}' WPS", air.on("wps_label"))
            nets = air.all("network")
            if GUEST.search(air.get("ssid")) or any(GUEST.search(n) for n in nets):
                self.look_guest(air, nets, zones, zone_of, outer, flows, shown)
        for name, zone in zones.items():
            if name in outer:
                for way, title, why in (("input", "바깥에서 공유기에 그대로 닿음", "인터넷에서 공유기의 관리 화면, SSH, DNS에 바로 닿습니다. 관리 비밀번호를 끝없이 넣어 봅니다."), ("forward", "바깥에서 안쪽 네트워크로 들어옴", "바깥에서 온 연결을 안쪽 기기로 넘깁니다. 옆집이나 IPv6로 바로 닿습니다.")):
                    if zone.get(way).upper() == "ACCEPT":
                        self.tell(HIGH, title, zone.at(way), f"zone '{name}' {way} '{zone.get(way)}'", why, "처음 값인 REJECT로 되돌립니다.", f"option {way} 'REJECT'")
        for (src, dest), flow in flows.items():
            if src in outer and dest not in outer:
                self.tell(HIGH, "바깥에서 안쪽 네트워크로 들어옴", flow.at("src"), f"forwarding src '{src}' dest '{dest}'", "바깥에서 온 연결을 안쪽 기기로 넘깁니다. 옆집이나 IPv6로 바로 닿습니다.", "이 묶음을 지웁니다. 처음 설정에는 안에서 바깥으로 가는 것만 있습니다.")
        for rule in of("firewall", "rule"):
            self.look_rule(rule, outer)
        for turn in of("firewall", "redirect"):
            self.look_redirect(turn, outer)
        self.look_admin(of, zones, outer)
        if zones:
            self.rows.append(("방화벽의 바깥쪽", ", ".join(f"{clean(n)[:20]}: {z.get('input', '?')}" for n, z in zones.items() if n in outer)[:80] or "없음", "살펴보기" if any(z.get("input").upper() == "ACCEPT" for n, z in zones.items() if n in outer) else "괜찮음"))

    def look_guest(self, air, nets, zones, zone_of, outer, flows, shown):
        for net in nets or ["lan"]:
            name = zone_of.get(net, net)
            line = air.at("network")
            if net == "lan" or name == "lan":
                self.tell(MIDDLE, "손님용 와이파이가 안쪽에 닿음", line, shown, "손님의 기기가 우리 컴퓨터, 저장 장치, 프린터와 같은 네트워크에 있습니다. 암호를 나누는 순간 안쪽을 여는 셈입니다.", "손님용 네트워크를 따로 만들고 인터넷으로만 보냅니다.", "option network 'guest'")
                continue
            for (src, dest), flow in flows.items():
                if src == name and dest not in outer:
                    self.tell(MIDDLE, "손님용 와이파이가 안쪽에 닿음", flow.at("src"), f"forwarding src '{src}' dest '{dest}'", "손님의 기기가 우리 컴퓨터, 저장 장치, 프린터와 같은 네트워크에 있습니다. 암호를 나누는 순간 안쪽을 여는 셈입니다.", "손님용 네트워크를 따로 만들고 인터넷으로만 보냅니다.", "option network 'guest'")
            zone = zones.get(name)
            if zone and zone.get("input").upper() == "ACCEPT":
                self.tell(MIDDLE, "손님이 공유기의 관리 화면에 닿음", zone.at("input"), f"zone '{name}' input 'ACCEPT'", "손님이 관리 비밀번호를 넣어 보거나, 공유기의 구멍을 바로 건드립니다.", "막고, DNS(53)와 DHCP(67)만 여는 규칙을 둡니다.", "option input 'REJECT'")
            if not air.on("isolate"):
                self.tell(LOW, "손님끼리 서로 닿음", air.at("isolate"), shown, "한 손님의 뚫린 기기가 다른 손님의 기기를 건드립니다.", "한 줄을 더합니다.", "option isolate '1'")

    def look_rule(self, rule, outer):
        if not rule.on("enabled", True) or rule.get("target").upper() != "ACCEPT" or rule.get("src") not in outer | {"*"} or narrow(rule.get("src_ip")):
            return
        proto = set(rule.all("proto")) or {"tcp", "udp"}
        if not proto & {"tcp", "udp", "tcpudp", "all", "any"}:
            return
        opened = ports(rule.get("dest_port"))
        shown = " ".join(f"{k}='{rule.get(k)}'" for k in ("name", "src", "dest", "dest_port", "target") if k in rule.values)
        line = rule.at("dest_port") if opened else rule.line
        if rule.get("dest"):
            if not opened and not rule.get("dest_ip"):
                self.tell(HIGH, "바깥에서 안쪽 네트워크로 들어옴", line, shown, "바깥에서 온 연결을 안쪽 기기로 넘깁니다. 옆집이나 IPv6로 바로 닿습니다.", "포트와 기기를 정하거나 규칙을 지웁니다.")
        elif not opened:
            self.tell(HIGH, "바깥에서 공유기에 그대로 닿음", line, shown, "인터넷에서 공유기의 관리 화면, SSH, DNS에 바로 닿습니다. 관리 비밀번호를 끝없이 넣어 봅니다.", "규칙을 지우거나 포트를 정합니다.")
        for low, high in opened if not rule.get("dest") else []:
            hit = [f"{n}({p})" for p, n in RISKY.items() if low <= p <= high]
            if hit:
                self.tell(HIGH, "공유기의 문을 바깥에 엶", line, f"{shown}  {', '.join(hit[:6])}", "관리 화면과 SSH는 인터넷 전체가 비밀번호를 넣어 보는 곳이고, DNS를 열면 남을 공격하는 데 쓰입니다.", "규칙을 지우고, 밖에서는 VPN(WireGuard)으로 들어와서 관리합니다.")

    def look_redirect(self, turn, outer):
        if not turn.on("enabled", True) or turn.get("src", "wan") not in outer or turn.get("target", "DNAT").upper() != "DNAT" or narrow(turn.get("src_ip")):
            return
        shown = " ".join(f"{k}='{turn.get(k)}'" for k in ("name", "src_dport", "dest_ip", "dest_port") if k in turn.values)
        opened, inner = ports(turn.get("src_dport")), ports(turn.get("dest_port"))
        line = turn.at("src_dport") if opened else turn.line
        if not opened:
            if not set(turn.all("proto")) or set(turn.all("proto")) & {"tcp", "udp", "tcpudp", "all"}:
                self.tell(HIGH, "한 기기를 통째로 바깥에 내놓음", line, shown, "모든 포트를 이 기기로 넘깁니다(DMZ). 이 기기에서 켜는 것은 무엇이든 인터넷에 열립니다.", "꼭 필요한 포트만 넘깁니다.")
            return
        if max(b - a for a, b in opened) >= 100:
            self.tell(MIDDLE, "포트를 넓게 넘김", line, shown, "나중에 켠 프로그램까지 저도 모르게 인터넷에 열립니다.", "쓰는 포트만 적습니다.")
        hit = [(p, n) for p, n in RISKY.items() for a, b in inner or opened if a <= p <= b and b - a < 100]
        if any(p in GRAVE for p, _n in hit):
            self.tell(HIGH, "안쪽 기기의 위험한 문을 바깥에 엶", line, f"{shown}  {', '.join(f'{n}({p})' for p, n in hit[:6])}", "인터넷 전체가 쉬지 않고 찾아다니는 문입니다. 바깥의 번호를 바꿔도 찾아냅니다.", "지우고, 밖에서는 VPN으로 들어와서 씁니다.")
        elif hit:
            self.tell(LOW, "안쪽 기기를 바깥에 엶", line, f"{shown}  {', '.join(f'{n}({p})' for p, n in hit[:6])}", "서버를 돌리려고 연 것이면 정상입니다. 카메라나 저장 장치의 관리 화면이면 구멍이 나올 때마다 뚫립니다.", "무엇인지 확인하고, 관리 화면이면 VPN으로 들어와서 씁니다.")

    def look_admin(self, of, zones, outer):
        for box in of("upnpd", "upnpd"):
            if box.on("enabled") or not box.values.get("enabled") and "enable_upnp" in box.values:
                loose = "secure_mode" in box.values and not box.on("secure_mode", True)
                self.rows.append(("저절로 문 열기(UPnP)", "켜짐", "살펴보기"))
                self.tell(MIDDLE if loose else LOW, "안쪽 프로그램이 저절로 문을 엶(UPnP)", box.at("secure_mode" if loose else "enabled"), "upnpd enabled '1'" + (" secure_mode '0'" if loose else ""), "안쪽의 어느 프로그램이든 묻지 않고 바깥으로 문을 냅니다. 나쁜 프로그램이나 카메라가 스스로 인터넷에 열립니다." + (" `secure_mode`를 끄면 다른 기기의 문까지 대신 엽니다." if loose else ""), "게임에 꼭 필요하지 않으면 끕니다. 켜 두면 지금 열린 문의 목록을 가끔 봅니다.", "option enabled '0'")
        for door in of("dropbear", "dropbear"):
            if door.on("enable", True) and door.on("PasswordAuth", True):
                self.tell(LOW, "공유기에 비밀번호로 SSH 로그인", door.at("PasswordAuth"), f"dropbear PasswordAuth '{door.get('PasswordAuth', '(처음 값 on)')}' Port '{door.get('Port', '22')}'", "안쪽의 뚫린 기기가 관리 비밀번호를 끝없이 넣어 봅니다.", "SSH 열쇠를 넣고 비밀번호를 끕니다. 열쇠로 들어와지는지 먼저 확인합니다.", "option PasswordAuth 'off'\noption RootPasswordAuth 'off'")
        for web in of("uhttpd", "uhttpd"):
            if "rfc1918_filter" in web.values and not web.on("rfc1918_filter", True):
                self.tell(MIDDLE, "바깥 사이트가 관리 화면을 건드림", web.at("rfc1918_filter"), "uhttpd rfc1918_filter '0'", "나쁜 사이트가 제 이름의 주소를 공유기로 바꿔(DNS 리바인딩), 방문한 사람의 브라우저로 관리 화면을 조작합니다.", "처음 값으로 되돌립니다.", "option rfc1918_filter '1'")
            if web.all("listen_http") and "redirect_https" in web.values and not web.on("redirect_https", True):
                self.tell(LOW, "관리 비밀번호를 암호화하지 않고 보냄", web.at("redirect_https"), "uhttpd redirect_https '0'", "같은 와이파이에 있는 사람이 관리 비밀번호를 엿봅니다.", "암호화한 주소로 넘깁니다. 처음 접속할 때 브라우저가 경고하는 것은 공유기가 스스로 만든 인증서라서입니다.", "option redirect_https '1'")


def kind_of(text):
    text = text[:120_000]
    if "<WLANProfile" in text and "<authentication>" in text:
        return "windows"
    if re.search(r"(?m)^[ \t]{0,20}(?:config[ \t]+['\"]?(?:wifi-iface|wifi-device|zone|forwarding|redirect|dropbear|uhttpd|upnpd)\b|(?:wireless|firewall|dropbear|uhttpd|upnpd)\.[\w@\[\]-]{1,80}(?:\.[\w-]{1,60})?=)", text):
        return "openwrt"
    names = {m[1] for line in text.split("\n")[:3000] if (m := AIR.fullmatch(line[:300].rstrip("\r")))}
    return "hostapd" if len(names & AIR_NAMES) >= 2 and ("ssid" in names or "wpa" in names or "wpa_passphrase" in names) else ""


def is_router(text):
    """OpenWrt의 설정, hostapd.conf, 윈도우가 내보낸 와이파이인가."""
    return bool(kind_of(text))


def look_router(text):
    text = text[:MAX_TEXT].replace("\0", "").replace("\r", "").replace("\ufeff", "")
    kind, look = kind_of(text), Look()
    if not kind:
        raise ValueError("공유기나 와이파이의 설정을 찾지 못했습니다. 아래 명령의 결과나 `/etc/config`의 파일, `hostapd.conf`를 그대로 넣어 주세요.")
    if kind == "windows":
        look.look_profiles(text)
        look.notes.append("컴퓨터가 기억하는 와이파이를 보았습니다. 공유기의 설정은 보이지 않습니다.")
    elif kind == "hostapd":
        look.look_air(text)
    else:
        parts = parts_of(text)
        look.look_openwrt(parts)
        have = {p.package for p in parts}
        if missing := [n for n in ("wireless", "firewall") if n not in have]:
            look.notes.append(f"{', '.join(missing)} 설정이 없습니다. 함께 넣으면 손님용 와이파이가 안쪽에 닿는지까지 봅니다.")
    look.notes.append("관리 비밀번호를 처음 것 그대로 쓰는지, 펌웨어가 새것인지는 설정만으로 알 수 없습니다. 이 두 가지가 가장 중요합니다.")
    return Looked(look.rows, sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), look.notes)


def sample_router():
    """보기. 암호는 지어낸 것이다."""
    return """\
wireless.home=wifi-iface
wireless.home.device='radio0'
wireless.home.network='lan'
wireless.home.mode='ap'
wireless.home.ssid='our-home'
wireless.home.encryption='psk-mixed'
wireless.home.key='01012345678'
wireless.guest=wifi-iface
wireless.guest.device='radio0'
wireless.guest.network='guest'
wireless.guest.mode='ap'
wireless.guest.ssid='our-guest'
wireless.guest.encryption='none'
firewall.@zone[0]=zone
firewall.@zone[0].name='lan'
firewall.@zone[0].network='lan'
firewall.@zone[0].input='ACCEPT'
firewall.@zone[1]=zone
firewall.@zone[1].name='wan'
firewall.@zone[1].network='wan' 'wan6'
firewall.@zone[1].input='REJECT'
firewall.@zone[1].forward='REJECT'
firewall.@zone[1].masq='1'
firewall.@zone[2]=zone
firewall.@zone[2].name='guest'
firewall.@zone[2].network='guest'
firewall.@zone[2].input='ACCEPT'
firewall.@forwarding[0]=forwarding
firewall.@forwarding[0].src='guest'
firewall.@forwarding[0].dest='lan'
firewall.@redirect[0]=redirect
firewall.@redirect[0].name='camera'
firewall.@redirect[0].src='wan'
firewall.@redirect[0].src_dport='50554'
firewall.@redirect[0].dest_ip='192.168.1.40'
firewall.@redirect[0].dest_port='554'
upnpd.config=upnpd
upnpd.config.enabled='1'
"""


def register(app):
    @app.route("/tools/router", methods=["GET", "POST"])
    def router_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_router(sample_router() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("router_tool.html", looked=looked, error=error, openwrt=OPENWRT, windows=WINDOWS, good=GOOD)
