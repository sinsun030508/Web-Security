"""윈도우 보안 설정 살펴보기: PowerShell에서 읽기만 하는 명령의 결과를 붙여 넣으면 꺼진 보호와 넓은 예외를 찾는다.

항목 이름과 처음 값은 Microsoft 문서로(2026-12-26), 글의 모양은 PowerShell 7.6으로 확인했다. 진짜 윈도우에서 돌려 견주지는 못했다.
"""

import re
from dataclasses import dataclass

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_LINES = 300_000, 6000
COMMAND = r"""$FormatEnumerationLimit = -1
& {
  Get-MpComputerStatus | Format-List AMRunningMode, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AntivirusSignatureAge
  Get-MpPreference | Format-List Exclusion*, Disable*, *DefaultAction, MAPSReporting, PUAProtection
  Get-NetFirewallProfile | Format-List Name, Enabled, DefaultInboundAction, LogBlocked
  Get-SmbServerConfiguration | Format-List EnableSMB1Protocol, RequireSecuritySignature, EncryptData, NullSession*
  Get-SmbClientConfiguration | Format-List EnableInsecureGuestLogons, RequireSecuritySignature
  Get-BitLockerVolume | Format-List MountPoint, VolumeType, VolumeStatus, ProtectionStatus
  Get-ExecutionPolicy -List | Format-List
  net accounts
  reg query 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  reg query 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server' /v fDenyTSConnections
  reg query 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' /v UserAuthentication
  reg query 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
  reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
  reg query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
} | Out-String -Width 4000 | Set-Clipboard"""
PAIR = re.compile(r"([A-Za-z][A-Za-z0-9_]{1,60}) {0,60}: ?(.*)")
REG = re.compile(r"[ \t]{1,8}(\S{1,80}|\(\S{1,20}\))[ \t]{1,8}(REG_[A-Z_]{2,20})[ \t]*(.*)")
HIVE = re.compile(r"(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU)\\\S.{0,300}", re.I)
SCOPE = re.compile(r"\s{0,10}(MachinePolicy|UserPolicy|Process|CurrentUser|LocalMachine)\s{1,40}(Undefined|Restricted|AllSigned|RemoteSigned|Unrestricted|Bypass)\s*", re.I)
ACCOUNT_ROW = re.compile(r"([^:：]{4,90})[:：]\s*(\S.{0,60})")
ROLES = {"WORKSTATION", "SERVER", "BACKUP", "PRIMARY"}
ACCOUNT_NAMES = ("logoff", "min_age", "max_age", "length", "history", "threshold", "duration", "window", "role")
NEVER = re.compile(r"(?i)never|none|없음|안\s?함|해당")
NAMES = {
    "status": {"RealTimeProtectionEnabled", "IsTamperProtected", "AntivirusSignatureAge", "AMRunningMode", "BehaviorMonitorEnabled", "IoavProtectionEnabled", "AntivirusEnabled", "AMServiceEnabled"},
    "prefer": {"ExclusionPath", "ExclusionExtension", "ExclusionProcess", "DisableRealtimeMonitoring", "MAPSReporting", "PUAProtection", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning", "HighThreatDefaultAction", "SevereThreatDefaultAction"},
    "server": {"EnableSMB1Protocol", "NullSessionShares", "NullSessionPipes", "RejectUnencryptedAccess", "EncryptData"},
    "client": {"EnableInsecureGuestLogons"},
    "wall": {"DefaultInboundAction", "AllowInboundRules", "LogBlocked"},
    "disk": {"ProtectionStatus", "VolumeStatus", "MountPoint", "EncryptionPercentage"},
    "policy": {"ExecutionPolicy"},
}
REG_NAMES = {"enablelua", "consentpromptbehavioradmin", "promptonsecuredesktop", "localaccounttokenfilterpolicy", "fdenytsconnections", "userauthentication", "securitylayer", "runasppl", "lmcompatibilitylevel", "nolmhash",
             "uselogoncredential", "autoadminlogon", "defaultpassword", "restrictanonymous", "disablerestrictedadmin", "limitblankpassworduse", "enablevirtualizationbasedsecurity", "disableantispyware", "disablerealtimemonitoring"}
ENV = [(re.compile(p, re.I), v) for p, v in ((r"%(?:systemdrive|homedrive)%", "C:"), (r"%userprofile%", r"C:\\Users\\*"), (r"%(?:temp|tmp)%", r"C:\\Users\\*\\AppData\\Local\\Temp"), (r"%(?:local)?appdata%", r"C:\\Users\\*\\AppData"), (r"%(?:programdata|allusersprofile)%", r"C:\\ProgramData"), (r"%(?:systemroot|windir)%", r"C:\\Windows"), (r"%public%", r"C:\\Users\\Public"))]
RUNS = {"exe", "dll", "ps1", "bat", "cmd", "js", "jse", "vbs", "vbe", "scr", "hta", "msi", "com", "wsf", "lnk", "jar", "py", "sys", "cpl", "psm1"}
HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "python.exe", "node.exe", "java.exe", "explorer.exe", "svchost.exe", "msbuild.exe", "curl.exe", "winword.exe", "excel.exe"}
OPEN_PLACES = [
    (re.compile(r"(?:[a-z*]:)?[\\/]*\**", re.I), HIGH, "드라이브 전체입니다. 백신이 없는 것과 같습니다."),
    (re.compile(r"[a-z]:\\users(?:\\(?:\*|[^\\]+))?(?:\\\**)?", re.I), HIGH, "사람마다 받은 파일이 모두 들어 있는 곳입니다."),
    (re.compile(r".*\\(?:appdata(?:\\(?:local|roaming|locallow))?(?:\\temp)?|temp|tmp|downloads|desktop|documents|다운로드)(?:\\\**)?", re.I), HIGH, "내려받은 파일과 프로그램이 푸는 파일이 놓이는 곳이라, 나쁜 프로그램도 여기서 시작합니다."),
    (re.compile(r"[a-z]:\\(?:users\\public|programdata|windows|windows\\(?:system32|temp)|program files(?: \(x86\))?)(?:\\\**)?", re.I), HIGH, "모든 프로그램이 쓰거나 숨기 좋은 곳입니다."),
]
GOOD = r"""# 관리자 PowerShell에서, 하나씩 확인하며
Set-MpPreference -DisableRealtimeMonitoring $false
Remove-MpPreference -ExclusionPath 'C:\Users\kim\Downloads'
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block
Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true
net accounts /minpwlen:12 /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15"""


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list


@dataclass
class Item:
    line: int
    name: str
    value: str


def items_of(value):
    """`{C:\\a, C:\\b}`를 하나씩. 폴더 이름에 쉼표가 있으면 드라이브 글자가 시작하는 곳에서 나눈다."""
    value = value.strip()
    if value.startswith("{"):
        value = value[1:].rstrip("}")
    return [v.strip() for v in re.split(r",\s+", value)[:500] if v.strip()]


def read(text):
    """(묶음들, 레지스트리 값들, net accounts의 값들, 실행 정책들)."""
    blocks, registry, accounts, scopes = [], {}, {}, []
    block, last, hive, rows = {}, None, "", []

    def close():
        nonlocal block, rows
        if block:
            blocks.append(block)
        named(rows, accounts)
        block, rows = {}, []

    for no, line in enumerate(text.split("\n")[:MAX_LINES], 1):
        line = line[:20_000].rstrip()
        if not line.strip():
            close()
            last = None
        elif HIVE.fullmatch(line.strip()):
            close()
            hive, last = line.strip().lower(), None
        elif m := REG.fullmatch(line):
            registry[m[1].lower()] = Item(no, m[1], m[3].strip())
            last = None
        elif m := SCOPE.fullmatch(line):
            scopes.append((no, m[1], m[2]))
        elif m := PAIR.fullmatch(line.strip() if not line[:12].isspace() else ""):
            if m[1] in block:
                close()
            last = block[m[1]] = Item(no, m[1], m[2].strip())
        elif last and line[:4].isspace():
            last.value = (last.value + " " + line.strip())[:50_000]
        elif m := ACCOUNT_ROW.fullmatch(line.strip()):
            rows.append((no, m[1].strip(), m[2].strip()))
            last = None
    close()
    for found in blocks:
        if "Scope" in found and "ExecutionPolicy" in found:
            scopes.append((found["ExecutionPolicy"].line, found["Scope"].value, found["ExecutionPolicy"].value))
    return blocks, registry, accounts, scopes


def named(rows, accounts):
    """net accounts는 윈도우의 말에 따라 이름이 다르지만 아홉 줄의 차례는 같다. 마지막 줄의 역할로 알아본다."""
    for at in range(len(rows) - 1, 7, -1):
        if rows[at][2].upper() in ROLES:
            for name, (no, label, value) in zip(ACCOUNT_NAMES, rows[at - 8:at + 1]):
                accounts[name] = Item(no, label, value)
            return


def number(item):
    m = re.match(r"(0x[0-9a-fA-F]{1,8}|\d{1,10})\b", item.value) if item else None
    return int(m[1], 0) if m else None


def yes(item):
    return bool(item) and item.value.lower() in ("true", "1", "yes")


def no(item):
    return bool(item) and item.value.lower() in ("false", "0", "no")


class Look:
    def __init__(self):
        self.found, self.rows, self.notes = {}, [], []

    def tell(self, severity, title, item, why, fix, good="", shown="", plain=False):
        found = self.found.get(title)
        if not found:
            found = self.found[title] = Finding(severity, title, [], why, fix, good)
        elif SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        proof = f"{item.line}번째 줄  {clean(shown if plain else covered(shown or f'{item.name} : {item.value}'))[:260]}"
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    def row(self, name, state, good):
        self.rows.append((name, clean(state)[:80], "괜찮음" if good else "살펴보기"))

    # ---- 백신 ----

    def look_defender(self, block):
        mode = block["AMRunningMode"].value.lower() if "AMRunningMode" in block else ""
        other = "passive" in mode or "not running" in mode
        off = next((block[n] for n in ("RealTimeProtectionEnabled", "AntivirusEnabled", "AMServiceEnabled") if no(block.get(n))), None) or next((block[n] for n in ("DisableRealtimeMonitoring",) if yes(block.get(n))), None)
        if "RealTimeProtectionEnabled" in block or "DisableRealtimeMonitoring" in block:
            self.row("백신의 실시간 검사", "다른 백신이 맡음" if other else "꺼짐" if off else "켜짐", other or not off)
        if other:
            self.notes.append("Defender가 물러나 있습니다. 다른 백신이 있으면 정상입니다. 그 백신이 켜져 있고 기한이 남았는지는 여기서 알 수 없습니다.")
        elif off:
            self.tell(HIGH, "백신의 실시간 검사가 꺼짐", off, "파일을 열거나 내려받을 때 검사하지 않습니다. 나쁜 프로그램이 들어오면 먼저 끄는 것이기도 합니다. 내가 끈 적이 없으면 이미 들어왔는지 봅니다.", "다시 켜고 전체 검사를 합니다. 켜지지 않거나 저절로 꺼지면 오프라인 검사를 합니다.", "Set-MpPreference -DisableRealtimeMonitoring $false\nStart-MpScan -ScanType FullScan")
        if not other:
            for name, is_off, what in (("BehaviorMonitorEnabled", no, "수상한 움직임을 보는 검사"), ("DisableBehaviorMonitoring", yes, "수상한 움직임을 보는 검사"), ("IoavProtectionEnabled", no, "내려받은 파일의 검사"), ("DisableIOAVProtection", yes, "내려받은 파일의 검사"), ("DisableBlockAtFirstSeen", yes, "처음 보는 파일을 클라우드에 묻는 검사")):
                if is_off(block.get(name)):
                    self.tell(MIDDLE, "백신의 일부 검사가 꺼짐", block[name], f"{what} 등을 꺼 두었습니다. 처음에는 모두 켜져 있습니다.", "끈 까닭이 없으면 다시 켭니다.", "Set-MpPreference -DisableBehaviorMonitoring $false -DisableIOAVProtection $false")
            if no(block.get("IsTamperProtected")):
                self.tell(MIDDLE, "백신을 끄지 못하게 막는 기능이 꺼짐", block["IsTamperProtected"], "관리자 권한을 얻은 프로그램이 명령 한 줄로 백신을 끕니다. 랜섬웨어가 맨 먼저 하는 일입니다.", "Windows 보안의 '바이러스 및 위협 방지 설정'에서 '변조 보호'를 켭니다. 명령으로는 켤 수 없습니다.")
            age = number(block.get("AntivirusSignatureAge"))
            if age is not None and age >= 7:
                self.tell(MIDDLE, "백신의 목록이 오래됨", block["AntivirusSignatureAge"], "새로 나온 나쁜 프로그램을 알아보지 못합니다. 하루에도 여러 번 새 목록이 나옵니다." + (" 이 숫자는 목록을 한 번도 받지 않았다는 뜻입니다." if age >= 65535 else ""), "새 목록을 받고, Windows 업데이트가 막혀 있는지 봅니다.", "Update-MpSignature")
        for name in ("HighThreatDefaultAction", "SevereThreatDefaultAction", "ModerateThreatDefaultAction"):
            if name in block and block[name].value.lower() in ("6", "9", "allow", "noaction"):
                self.tell(HIGH, "찾아낸 나쁜 프로그램을 그대로 둠", block[name], "백신이 찾아내도 막지 않게 바꾼 값입니다(6은 허용, 9는 아무것도 하지 않음). 화면에는 백신이 켜진 것으로 보입니다.", "처음 값으로 되돌립니다. 내가 바꾸지 않았으면 침입을 의심합니다.", "Set-MpPreference -HighThreatDefaultAction Quarantine -SevereThreatDefaultAction Quarantine")
        if "MAPSReporting" in block and block["MAPSReporting"].value.lower() in ("0", "disabled"):
            self.tell(LOW, "새로운 위협을 클라우드에 묻지 않음", block["MAPSReporting"], "방금 나온 나쁜 프로그램은 목록보다 클라우드가 먼저 압니다. '변조 보호'와 '처음 보는 파일 막기'도 이것에 기댑니다.", "파일 이름과 모양을 Microsoft에 보내는 기능이므로, 회사의 방침이 없으면 켭니다.", "Set-MpPreference -MAPSReporting Advanced")
        if "PUAProtection" in block and block["PUAProtection"].value.lower() in ("0", "disabled"):
            self.tell(LOW, "끼워 넣는 프로그램을 막지 않음", block["PUAProtection"], "무료 프로그램에 딸려 오는 광고, 채굴 프로그램을 그냥 둡니다.", "켭니다.", "Set-MpPreference -PUAProtection Enabled")
        self.look_exclusions(block)

    def look_exclusions(self, block):
        items = [(name, block[name], v) for name in ("ExclusionPath", "ExclusionExtension", "ExclusionProcess") if name in block for v in items_of(block[name].value)]
        if any("administrator" in i.value.lower() or i.value.startswith("N/A") for _n, i, _v in items):
            self.notes.append("백신의 예외 목록은 관리자만 볼 수 있습니다. PowerShell을 관리자로 열어 다시 받아 보세요.")
            return
        if "ExclusionPath" in block:
            self.row("백신의 예외", f"{len(items)}개" if items else "없음", not items)
        for name, item, value in items:
            if value.endswith(("...", "…")):
                self.notes.append("예외 목록이 `...`로 잘렸습니다. `$FormatEnumerationLimit = -1`을 먼저 실행하면 모두 나옵니다.")
                value = value.rstrip(".…")
            path = value
            for rule, put in ENV:
                path = rule.sub(put, path[:400])
            fix, good = "예외를 지우고, 꼭 필요하면 그 프로그램의 폴더 하나만 넣습니다. 내가 넣지 않은 예외면 그 안의 파일을 먼저 검사합니다.", f"Remove-MpPreference -{name} '...'"
            if name == "ExclusionPath" and (place := next(((s, w) for rule, s, w in OPEN_PLACES if rule.fullmatch(path)), None)):
                self.tell(place[0], "백신이 보지 않는 넓은 곳이 있음", item, "예외로 넣은 폴더는 그 아래까지 검사하지 않습니다. 나쁜 프로그램은 들어오자마자 제 자리를 예외로 넣습니다. " + place[1], fix, good, f"{name} : {value}")
            elif name == "ExclusionExtension" and value.lower().lstrip("*.") in RUNS:
                self.tell(HIGH, "백신이 보지 않는 실행 파일이 있음", item, "이 이름으로 끝나는 파일은 어디에 있든 검사하지 않습니다.", fix, good, f"{name} : {value}")
            elif name == "ExclusionProcess" and path.lower().rsplit("\\", 1)[-1] in HOSTS:
                self.tell(HIGH, "백신이 보지 않는 실행 파일이 있음", item, "이 프로그램이 여는 파일은 검사하지 않습니다. 스크립트를 실행하는 프로그램이라 나쁜 스크립트도 함께 지나갑니다.", fix, good, f"{name} : {value}")
            else:
                self.tell(LOW, "백신의 예외가 있음", item, "이곳은 검사하지 않습니다. 게임이나 개발 도구가 넣기도 하지만, 내가 모르는 것이면 나쁜 프로그램이 넣은 것일 수 있습니다.", "무엇인지 모르는 것은 지웁니다.", good, f"{name} : {value}")

    # ---- 네트워크 ----

    def look_wall(self, block):
        name = {"domain": "회사 네트워크", "private": "개인 네트워크", "public": "공용 네트워크"}.get(block["Name"].value.lower(), block["Name"].value) if "Name" in block else "방화벽"
        off = no(block.get("Enabled"))
        shown = f"{name}: " + " ".join(f"{k}={block[k].value}" for k in ("Enabled", "DefaultInboundAction") if k in block)
        line = block.get("Enabled") or next(iter(block.values()))
        if "Enabled" in block:
            self.row(f"방화벽 ({name})", "꺼짐" if off else "켜짐", not off)
        if off:
            self.tell(HIGH, "방화벽이 꺼짐", line, "같은 네트워크의 누구나 이 컴퓨터가 연 문에 닿습니다. 카페의 와이파이에서는 옆자리의 사람입니다.", "켭니다. 막히는 프로그램이 있으면 방화벽을 끄지 말고 그 프로그램만 허용합니다.", "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True", shown)
        elif "DefaultInboundAction" in block and block["DefaultInboundAction"].value.lower() == "allow":
            self.tell(HIGH, "방화벽이 들어오는 연결을 모두 받음", block["DefaultInboundAction"], "켜져 있지만 막는 규칙에 없는 것은 모두 들어옵니다. 처음 값은 막는 것입니다.", "처음 값으로 되돌립니다.", "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block", shown)

    def look_share(self, block):
        if "EnableSMB1Protocol" in block:
            on = yes(block["EnableSMB1Protocol"])
            self.row("옛 공유 방식(SMBv1)", "켜짐" if on else "꺼짐", not on)
            if on:
                self.tell(HIGH, "옛 공유 방식(SMBv1)을 받음", block["EnableSMB1Protocol"], "워너크라이가 퍼진 길입니다. 같은 네트워크의 뚫린 컴퓨터에서 비밀번호 없이 넘어옵니다. 새 윈도우에는 처음부터 들어 있지 않습니다.", "끕니다. 이것만 쓰는 옛 복합기는 다른 방법으로 받게 합니다.", "Set-SmbServerConfiguration -EnableSMB1Protocol $false")
        server = "EnableSMB1Protocol" in block or "EncryptData" in block
        if no(block.get("RequireSecuritySignature")):
            self.tell(LOW, "공유 폴더의 대화에 서명을 요구하지 않음", block["RequireSecuritySignature"], "같은 네트워크의 사람이 내 로그인을 가로채 다른 컴퓨터에 그대로 쓰는 공격(릴레이)을 막지 못합니다. Windows 11 24H2부터는 처음부터 요구합니다.", "켭니다. 서명을 모르는 옛 저장 장치에는 연결되지 않을 수 있습니다.", f"Set-Smb{'Server' if server else 'Client'}Configuration -RequireSecuritySignature $true", ("서버 쪽" if server else "손님 쪽") + "  RequireSecuritySignature : False")
        if yes(block.get("EnableInsecureGuestLogons")):
            self.tell(MIDDLE, "이름 없는 공유 서버에 그냥 붙음", block["EnableInsecureGuestLogons"], "비밀번호를 묻지 않는 서버에 손님으로 붙습니다. 가짜 서버가 끼어들어 준 파일을 진짜로 알고 엽니다.", "끄고, 저장 장치에 계정을 만듭니다.", "Set-SmbClientConfiguration -EnableInsecureGuestLogons $false")
        for name in ("NullSessionShares", "NullSessionPipes"):
            if name in block and block[name].value.strip("{} "):
                self.tell(MIDDLE, "로그인하지 않고 닿는 공유가 있음", block[name], "이름도 비밀번호도 없이 열 수 있게 적어 둔 것입니다.", "목록을 비웁니다.", f'Set-SmbServerConfiguration -{name} ""')

    # ---- 디스크와 로그인 ----

    def look_disk(self, block):
        if "MountPoint" not in block or not ("ProtectionStatus" in block or "VolumeStatus" in block):
            return
        drive, state = block["MountPoint"].value, block.get("VolumeStatus")
        plain = state and state.value.lower() == "fullydecrypted"
        off = "ProtectionStatus" in block and block["ProtectionStatus"].value.lower() in ("off", "0")
        data = "VolumeType" in block and block["VolumeType"].value.lower() == "data"
        self.row(f"디스크 암호화 ({clean(drive)[:10]})", "안 함" if plain else "멈춤" if off else "켜짐", not (plain or off))
        shown = " ".join(f"{k}={block[k].value}" for k in ("MountPoint", "VolumeStatus", "ProtectionStatus") if k in block)
        if plain or off and not state:
            self.tell(LOW if data else MIDDLE, "디스크를 암호화하지 않음", block["MountPoint"], "컴퓨터를 잃어버리면 디스크를 떼어 다른 컴퓨터에 꽂기만 해도 모두 읽습니다. 윈도우의 비밀번호는 이것을 막지 못합니다.", "BitLocker나 '디바이스 암호화'를 켭니다. 켜기 전에 복구 키를 이 컴퓨터가 아닌 곳에 적어 둡니다. 복구 키가 없으면 고장 났을 때 나도 열지 못합니다.", "", shown)
        elif off:
            self.tell(MIDDLE, "디스크 암호화를 멈춘 채로 둠", block["MountPoint"], "암호화는 되어 있지만 푸는 열쇠를 디스크에 그대로 적어 둔 상태입니다. 펌웨어를 바꾸느라 잠깐 멈춘 뒤 잊은 일이 많습니다.", "다시 켭니다.", f"Resume-BitLocker -MountPoint '{clean(drive)[:4]}'", shown)

    def look_accounts(self, accounts, remote):
        if not accounts:
            return
        length, limit = accounts["length"], accounts["threshold"]
        never = number(limit) in (None, 0) and bool(NEVER.search(limit.value) or number(limit) == 0)
        self.row("비밀번호를 여러 번 틀리면", "잠그지 않음" if never else f"{limit.value}번에 잠금", not never)
        if never:
            self.tell(HIGH if remote else MIDDLE, "비밀번호를 몇 번 틀려도 잠그지 않음", limit, "맞을 때까지 넣어 볼 수 있습니다." + (" 원격 데스크톱도 켜져 있어 멀리서 계속 시도합니다." if remote else ""), "10번쯤 틀리면 잠깐 잠급니다. Windows 11 22H2부터 새로 설치한 컴퓨터는 처음부터 그렇습니다.", "net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15")
        if (size := number(length)) is not None and size < 8:
            self.tell(LOW, "짧은 비밀번호를 받음", length, "0이면 비밀번호가 없는 계정도 만들 수 있습니다.", "새로 정하는 비밀번호부터 걸립니다.", "net accounts /minpwlen:12", f"{length.name} : {length.value}", True)

    def look_registry(self, registry):
        def value(name):
            return number(registry.get(name))
        def tell(name, *rest):
            self.tell(rest[0], rest[1], registry[name], *rest[2:], shown=f"{registry[name].name} = {registry[name].value}")
        if "enablelua" in registry:
            quiet = value("enablelua") == 0 or value("consentpromptbehavioradmin") == 0
            self.row("관리자 권한을 물어보기(UAC)", "묻지 않음" if quiet else "물어봄", not quiet)
        if value("enablelua") == 0:
            tell("enablelua", HIGH, "관리자 권한을 묻지 않고 줌", "모든 프로그램이 처음부터 관리자로 실행됩니다. 메일의 첨부 파일도 그렇습니다.", "켜고 다시 시작합니다.", "reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA /t REG_DWORD /d 1 /f")
        elif value("consentpromptbehavioradmin") == 0:
            tell("consentpromptbehavioradmin", HIGH, "관리자 권한을 묻지 않고 줌", "권한이 필요한 프로그램에 창을 띄우지 않고 바로 줍니다. 처음 값은 5입니다.", "'사용자 계정 컨트롤 설정'을 처음 자리(위에서 둘째)로 되돌립니다.")
        elif value("promptonsecuredesktop") == 0:
            tell("promptonsecuredesktop", LOW, "권한을 묻는 창을 다른 프로그램이 건드릴 수 있음", "묻는 동안 화면을 어둡게 하지 않으면, 떠 있는 프로그램이 창을 가리거나 대신 누르려 할 수 있습니다.", "'사용자 계정 컨트롤 설정'을 처음 자리(위에서 둘째)로 되돌립니다.")
        if value("localaccounttokenfilterpolicy") == 1:
            tell("localaccounttokenfilterpolicy", MIDDLE, "멀리서 온 로컬 관리자에게 모든 권한을 줌", "여러 컴퓨터의 관리자 비밀번호가 같으면, 한 대에서 얻은 것으로 모두 넘어갑니다. 원격 관리를 켜는 안내에 자주 나오는 값입니다.", "0으로 되돌리고, 컴퓨터마다 관리자 비밀번호를 다르게 둡니다(LAPS).")
        remote = value("fdenytsconnections") == 0
        if "fdenytsconnections" in registry:
            self.row("원격 데스크톱", "켜짐" if remote else "꺼짐", not remote)
        if remote and value("userauthentication") == 0:
            tell("userauthentication", HIGH, "원격 데스크톱이 로그인 전에 화면을 보여 줌", "누구인지 확인하기 전에 많은 일을 해서, 로그인 없이 뚫는 구멍(블루킵)이 여기서 나왔습니다.", "'네트워크 수준 인증'을 켭니다.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' UserAuthentication 1")
        if remote:
            self.notes.append("원격 데스크톱이 켜져 있습니다. 공유기에서 3389번을 바깥에 열지 말고, 밖에서 쓸 때는 VPN으로 들어옵니다. 쓰지 않으면 끕니다.")
        if value("uselogoncredential") == 1:
            tell("uselogoncredential", HIGH, "로그인한 비밀번호를 메모리에 그대로 둠", "관리자 권한을 얻은 프로그램이 메모리에서 비밀번호를 글자 그대로 꺼냅니다. Windows 8.1부터는 꺼져 있는 값이라, 누가 켰는지부터 찾아야 합니다.", "0으로 바꾸고, 그동안 로그인한 계정의 비밀번호를 모두 바꿉니다.", "reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f")
        if "lmcompatibilitylevel" in registry and (value("lmcompatibilitylevel") or 0) < 3:
            tell("lmcompatibilitylevel", MIDDLE, "옛 로그인 방식(LM, NTLMv1)을 씀", "주고받은 값을 가로채면 짧은 시간에 비밀번호로 되돌립니다.", "3보다 작으면 옛 방식으로 답합니다. 5로 올립니다. 옛 장치가 있으면 먼저 바꿉니다.")
        if value("nolmhash") == 0:
            tell("nolmhash", MIDDLE, "옛 로그인 방식(LM, NTLMv1)을 씀", "비밀번호를 쉽게 풀리는 옛 모양으로도 저장합니다.", "1로 바꾸고, 비밀번호를 한 번 바꿔야 옛 값이 사라집니다.")
        if value("limitblankpassworduse") == 0:
            tell("limitblankpassworduse", HIGH, "비밀번호 없는 계정으로 멀리서 들어올 수 있음", "처음 값(1)은 비밀번호가 빈 계정을 이 컴퓨터 앞에서만 쓰게 합니다.", "1로 되돌리고, 모든 계정에 비밀번호를 둡니다.")
        if value("runasppl") == 0:
            tell("runasppl", LOW, "비밀번호를 다루는 프로그램을 지키지 않음", "관리자 권한을 얻은 프로그램이 로그인 정보를 메모리에서 꺼내기 쉽습니다.", "Windows 보안의 '장치 보안'에서 '로컬 보안 기관 보호'를 켭니다.")
        if value("disableantispyware") == 1:
            tell("disableantispyware", MIDDLE, "백신을 끄려고 넣은 값이 있음", "지금의 윈도우는 무시하지만, 나쁜 프로그램이나 '윈도우 최적화' 도구가 백신을 끄려고 넣는 값입니다.", "누가 넣었는지 찾고 지웁니다.")
        if value("autoadminlogon") == 1 and registry.get("defaultpassword") and registry["defaultpassword"].value:
            item = registry["defaultpassword"]
            self.tell(HIGH, "비밀번호를 레지스트리에 그대로 적음", item, "켜면 저절로 로그인하려고 적어 둔 것입니다. 이 컴퓨터의 어느 계정이든 읽을 수 있습니다.", "값을 지우고 비밀번호를 바꿉니다. 꼭 필요하면 비밀번호를 숨겨 저장하는 Sysinternals의 Autologon을 쓰고, 권한이 적은 계정으로 합니다.", "", "DefaultPassword = (가림)")
        return remote

    def look_scopes(self, scopes):
        for line, scope, policy in scopes:
            if policy.lower() in ("bypass", "unrestricted") and scope.lower() != "process":
                self.tell(LOW, "내려받은 스크립트를 묻지 않고 실행함", Item(line, scope, policy), "실수로 실행하는 것을 막는 장치를 껐습니다. 마음먹은 사람을 막는 장치는 아닙니다.", "`RemoteSigned`로 두면 내가 만든 것은 되고 내려받은 것만 막습니다.", "Set-ExecutionPolicy RemoteSigned -Scope LocalMachine")


def kinds(block):
    return [kind for kind, names in NAMES.items() if names & set(block)]


def is_wall(block):
    return "Name" in block and "Enabled" in block and block["Name"].value.lower() in ("domain", "private", "public")


def is_windows(text):
    """윈도우의 보안 설정을 보여 주는 명령의 결과인가."""
    if not re.search(r"(?m)^[ \t]*(?:[A-Z][A-Za-z0-9]{2,60} {0,60}: |[A-Za-z]{3,60}[ \t]{1,8}REG_)|(?i:WORKSTATION|SERVER)\s*$|^\s{0,10}LocalMachine\s", text[:100_000]):
        return False
    blocks, registry, accounts, scopes = read(text[:100_000])
    seen = set().union(*(names & set(b) for b in blocks for names in NAMES.values())) if blocks else set()
    return len(seen) >= 2 or bool(set(registry) & REG_NAMES) or bool(accounts) or len(scopes) >= 3 or any(map(is_wall, blocks))


def look_windows(text):
    blocks, registry, accounts, scopes = read(text[:MAX_TEXT].replace("\0", "").replace("\r", "").replace("\ufeff", ""))
    if not (any(kinds(b) or is_wall(b) for b in blocks) or set(registry) & REG_NAMES or accounts or scopes):
        raise ValueError("읽을 수 있는 결과를 찾지 못했습니다. 아래의 명령을 PowerShell에서 실행하면 결과가 클립보드에 담깁니다. 그대로 붙여 넣어 주세요.")
    look = Look()
    merged = {}
    for block in blocks:
        found = kinds(block)
        if {"status", "prefer"} & set(found):
            merged.update(block)
    if merged:
        look.look_defender(merged)
    for block in blocks:
        found = kinds(block)
        if "wall" in found or is_wall(block):
            look.look_wall(block)
        if {"server", "client"} & set(found) or set(block) == {"RequireSecuritySignature"}:
            look.look_share(block)
        if "disk" in found:
            look.look_disk(block)
    remote = look.look_registry(registry)
    look.look_accounts(accounts, remote)
    look.look_scopes(scopes)
    if not merged:
        look.notes.append("백신의 상태가 없습니다. `Get-MpComputerStatus`와 `Get-MpPreference`의 결과도 함께 넣어 보세요.")
    look.notes.append("붙여 넣은 글만 보았습니다. 회사 컴퓨터는 회사의 방침으로 정한 값일 수 있으니, 바꾸기 전에 담당자에게 묻습니다.")
    return Looked(look.rows, sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), list(dict.fromkeys(look.notes)))


def sample_windows():
    return r"""
AMRunningMode             : Normal
RealTimeProtectionEnabled : True
BehaviorMonitorEnabled    : True
IoavProtectionEnabled     : True
IsTamperProtected         : False
AntivirusSignatureAge     : 0


ExclusionExtension         :
ExclusionPath              : {C:\Games\Launcher, C:\Users\Public}
ExclusionProcess           :
DisableRealtimeMonitoring  : False
HighThreatDefaultAction    : 6
MAPSReporting              : 2
PUAProtection              : 1


Name                 : Public
Enabled              : False
DefaultInboundAction : NotConfigured
LogBlocked           : False


EnableSMB1Protocol       : True
RequireSecuritySignature : False
EncryptData              : False
NullSessionPipes         :
NullSessionShares        :


MountPoint       : C:
VolumeType       : OperatingSystem
VolumeStatus     : FullyEncrypted
ProtectionStatus : Off


Force user logoff how long after time expires?:       Never
Minimum password age (days):                          0
Maximum password age (days):                          42
Minimum password length:                              0
Length of password history maintained:                None
Lockout threshold:                                    Never
Lockout duration (minutes):                           30
Lockout observation window (minutes):                 30
Computer role:                                        WORKSTATION
The command completed successfully.


HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server
    fDenyTSConnections    REG_DWORD    0x0

HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp
    UserAuthentication    REG_DWORD    0x1

HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest
    UseLogonCredential    REG_DWORD    0x1
"""


def register(app):
    @app.route("/tools/windows", methods=["GET", "POST"])
    def windows_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_windows(sample_windows() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("windows_tool.html", looked=looked, error=error, command=COMMAND, good=GOOD)
