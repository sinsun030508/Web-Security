"""윈도우 보안 설정 살펴보기."""

import re
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import windows_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.key_tool import letters
from lab.regex_check import LOOKS, judge
from lab.windows_tool import is_windows, items_of, look_windows, read, sample_windows

OFF, PART, TAMPER, AGE, ALLOW, CLOUD, PUA, WIDE, RUNS, SOME = "백신의 실시간 검사가 꺼짐", "백신의 일부 검사가 꺼짐", "백신을 끄지 못하게 막는 기능이 꺼짐", "백신의 목록이 오래됨", "찾아낸 나쁜 프로그램을 그대로 둠", "새로운 위협을 클라우드에 묻지 않음", "끼워 넣는 프로그램을 막지 않음", "백신이 보지 않는 넓은 곳이 있음", "백신이 보지 않는 실행 파일이 있음", "백신의 예외가 있음"
WALL, WALL_IN, SMB1, SIGN, GUEST, NULL, PLAIN, PAUSED, LOCK, SHORT = "방화벽이 꺼짐", "방화벽이 들어오는 연결을 모두 받음", "옛 공유 방식(SMBv1)을 받음", "공유 폴더의 대화에 서명을 요구하지 않음", "이름 없는 공유 서버에 그냥 붙음", "로그인하지 않고 닿는 공유가 있음", "디스크를 암호화하지 않음", "디스크 암호화를 멈춘 채로 둠", "비밀번호를 몇 번 틀려도 잠그지 않음", "짧은 비밀번호를 받음"
UAC, DESK, TOKEN, NLA, WDIGEST, NTLM, BLANK, LSA, SPY, AUTO, SCRIPT = "관리자 권한을 묻지 않고 줌", "권한을 묻는 창을 다른 프로그램이 건드릴 수 있음", "멀리서 온 로컬 관리자에게 모든 권한을 줌", "원격 데스크톱이 로그인 전에 화면을 보여 줌", "로그인한 비밀번호를 메모리에 그대로 둠", "옛 로그인 방식(LM, NTLMv1)을 씀", "비밀번호 없는 계정으로 멀리서 들어올 수 있음", "비밀번호를 다루는 프로그램을 지키지 않음", "백신을 끄려고 넣은 값이 있음", "비밀번호를 레지스트리에 그대로 적음", "내려받은 스크립트를 묻지 않고 실행함"
PASS = letters(14, 31)
KEY = "-".join(str(100000 + 111111 * i % 899999) for i in range(8))
ACCOUNTS = """\
%s:       Never
%s:                          0
%s:                          42
%s:                              %s
%s:                None
%s:                                    %s
%s:                           30
%s:                 30
%s:                                        WORKSTATION
"""
ENGLISH = ("Force user logoff how long after time expires?", "Minimum password age (days)", "Maximum password age (days)", "Minimum password length", "Length of password history maintained", "Lockout threshold", "Lockout duration (minutes)", "Lockout observation window (minutes)", "Computer role")
OTHER = tuple(f"항목 {i}번" for i in range(9))  # 말이 달라도 차례로 읽는다


def accounts(labels, length, limit):
    a = labels
    return ACCOUNTS % (a[0], a[1], a[2], a[3], length, a[4], a[5], limit, a[6], a[7], a[8])


def titles(text):
    return {f.title: f.severity for f in look_windows(text).findings}


def reg(name, value, kind="REG_DWORD"):
    return f"\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\n    {name}    {kind}    {value}\n"


@pytest.mark.parametrize("text, expected", [
    ("RealTimeProtectionEnabled : True\nIsTamperProtected : True\nAntivirusSignatureAge : 1", {}), ("RealTimeProtectionEnabled : False", {OFF: "높음"}), ("DisableRealtimeMonitoring : True", {OFF: "높음"}), ("AMRunningMode : Passive Mode\nRealTimeProtectionEnabled : False\nIsTamperProtected : False", {}),
    ("IoavProtectionEnabled : False", {PART: "중간"}), ("DisableBehaviorMonitoring : True", {PART: "중간"}), ("IsTamperProtected : False", {TAMPER: "중간"}), ("AntivirusSignatureAge : 30", {AGE: "중간"}), ("AntivirusSignatureAge : 65535", {AGE: "중간"}), ("HighThreatDefaultAction : 6", {ALLOW: "높음"}), ("SevereThreatDefaultAction : NoAction\nPUAProtection : 1", {ALLOW: "높음"}), ("HighThreatDefaultAction : 2", {}),
    ("MAPSReporting : 0", {CLOUD: "낮음"}), ("PUAProtection : 0", {PUA: "낮음"}), ("PUAProtection : 2", {}),
    ("ExclusionPath : {C:\\}", {WIDE: "높음"}), ("ExclusionPath : {D:}", {WIDE: "높음"}), ("ExclusionPath : {C:\\Users\\kim}", {WIDE: "높음"}), ("ExclusionPath : {%TEMP%}", {WIDE: "높음"}), ("ExclusionPath : {C:\\Users\\kim\\AppData\\Local\\Temp\\}", {WIDE: "높음"}), ("ExclusionPath : {C:\\Users\\kim\\Downloads\\*}", {WIDE: "높음"}), ("ExclusionPath : {C:\\ProgramData}", {WIDE: "높음"}),
    ("ExclusionPath : {C:\\Users\\kim\\source\\shop}", {SOME: "낮음"}), ("ExclusionPath : {C:\\ProgramData\\Docker}", {SOME: "낮음"}), ("ExclusionPath :", {}), ("ExclusionPath : {N/A: Must be an administrator to view exclusions}", {}),
    ("ExclusionExtension : {.exe}", {RUNS: "높음"}), ("ExclusionExtension : {*.PS1, log}", {RUNS: "높음", SOME: "낮음"}), ("ExclusionProcess : {C:\\Windows\\System32\\cmd.exe}", {RUNS: "높음"}), ("ExclusionProcess : {steam.exe}", {SOME: "낮음"}),
    ("Name : Public\nEnabled : False", {WALL: "높음"}), ("Name : Public\nEnabled : True\nDefaultInboundAction : Allow", {WALL_IN: "높음"}), ("Name : Domain\nEnabled : True\nDefaultInboundAction : NotConfigured", {}),
    ("EnableSMB1Protocol : True", {SMB1: "높음"}), ("EnableSMB1Protocol : False\nRequireSecuritySignature : False", {SIGN: "낮음"}), ("EnableInsecureGuestLogons : True\nRequireSecuritySignature : True", {GUEST: "중간"}), ("NullSessionShares : {public}\nEncryptData : False", {NULL: "중간"}), ("NullSessionShares : {}\nEncryptData : False", {}),
    ("MountPoint : C:\nVolumeStatus : FullyDecrypted\nProtectionStatus : Off", {PLAIN: "중간"}), ("MountPoint : D:\nVolumeType : Data\nVolumeStatus : FullyDecrypted\nProtectionStatus : Off", {PLAIN: "낮음"}), ("MountPoint : C:\nVolumeStatus : FullyEncrypted\nProtectionStatus : Off", {PAUSED: "중간"}), ("MountPoint : C:\nVolumeStatus : FullyEncrypted\nProtectionStatus : On", {}),
    (accounts(ENGLISH, 0, "Never"), {LOCK: "중간", SHORT: "낮음"}), (accounts(OTHER, 0, "없음"), {LOCK: "중간", SHORT: "낮음"}), (accounts(ENGLISH, 12, "10"), {}), (accounts(ENGLISH, 12, "Never") + reg("fDenyTSConnections", "0x0"), {LOCK: "높음"}),
    (reg("EnableLUA", "0x0"), {UAC: "높음"}), (reg("EnableLUA", "0x1") + reg("ConsentPromptBehaviorAdmin", "0x0"), {UAC: "높음"}), (reg("ConsentPromptBehaviorAdmin", "0x5"), {}), (reg("PromptOnSecureDesktop", "0x0"), {DESK: "낮음"}), (reg("LocalAccountTokenFilterPolicy", "0x1"), {TOKEN: "중간"}),
    (reg("fDenyTSConnections", "0x0") + reg("UserAuthentication", "0x0"), {NLA: "높음"}), (reg("fDenyTSConnections", "0x1") + reg("UserAuthentication", "0x0"), {}), (reg("UseLogonCredential", "0x1"), {WDIGEST: "높음"}), (reg("UseLogonCredential", "0x0"), {}), (reg("LmCompatibilityLevel", "0x1"), {NTLM: "중간"}), (reg("LmCompatibilityLevel", "0x5"), {}),
    (reg("LimitBlankPasswordUse", "0x0"), {BLANK: "높음"}), (reg("RunAsPPL", "0x0"), {LSA: "낮음"}), (reg("RunAsPPL", "0x2"), {}), (reg("DisableAntiSpyware", "0x1"), {SPY: "중간"}), (reg("AutoAdminLogon", "1", "REG_SZ") + reg("DefaultPassword", PASS, "REG_SZ"), {AUTO: "높음"}), (reg("AutoAdminLogon", "0", "REG_SZ"), {}),
    ("Scope           : LocalMachine\nExecutionPolicy : Bypass\n\nScope           : Process\nExecutionPolicy : Bypass\n\nScope : CurrentUser\nExecutionPolicy : RemoteSigned", {SCRIPT: "낮음"}), ("        Scope ExecutionPolicy\n        ----- ---------------\nMachinePolicy       Undefined\n  CurrentUser    Unrestricted\n LocalMachine    RemoteSigned", {SCRIPT: "낮음"}),
])
def test_findings(text, expected):
    assert titles(text + "\n") == expected


def test_reading():
    wrapped = "ExclusionPath : {C:\\Games, C:\\Users\\kim\\AppData\\Local\\Temp, \n                D:\\, C:\\a b\\c, C:\\e}\nMAPSReporting : 2\n"  # PowerShell이 좁은 화면에 맞춰 줄을 나눈 모양
    blocks, *_rest = read(wrapped)
    assert items_of(blocks[0]["ExclusionPath"].value) == ["C:\\Games", "C:\\Users\\kim\\AppData\\Local\\Temp", "D:\\", "C:\\a b\\c", "C:\\e"] and blocks[0]["MAPSReporting"].line == 3
    looked = look_windows("ExclusionPath : {C:\\a, C:\\b, C:\\c, C:\\d...}\n")
    assert any("잘렸습니다" in n for n in looked.notes) and "C:\\d..." not in looked.findings[0].proof[-1]
    assert any("관리자만" in n for n in look_windows("ExclusionPath : {N/A: Must be an administrator to view exclusions}\n").notes)
    two = look_windows("Name : Private\nEnabled : False\n\nName : Public\nEnabled : False\n").findings[0].proof
    assert [p[0] for p in two] == ["2", "5"] and "개인" in two[0] and "공용" in two[1]


def test_secrets_are_never_shown(client):  # noqa: F811
    text = f"MountPoint : C:\nVolumeStatus : FullyDecrypted\nRecoveryPassword : {KEY}\nKeyProtector : {{{KEY}}}\n" + reg("AutoAdminLogon", "1", "REG_SZ") + reg("DefaultPassword", PASS, "REG_SZ") + f"\nExclusionPath : {{https://kim:{PASS}@files.example/}}\n"
    page = send(client, "/tools/windows", text=text).get_data(as_text=True)
    assert AUTO in page and PLAIN in page and SOME in page and PASS not in page and KEY not in page


def test_routes(client):  # noqa: F811
    for text in (sample_windows(), accounts(ENGLISH, 0, "Never"), "RealTimeProtectionEnabled : True\nIsTamperProtected : True\n", reg("EnableLUA", "0x1")):
        assert is_windows(text) and tool_for_text(text) == "windows_tool"
    assert tool_for_file("result.txt", sample_windows().encode("utf-8-sig")) == tool_for_file("result.txt", sample_windows().encode("utf-16")) == "windows_tool"
    assert not any(is_windows(t) for t in ("name: web\nimage: nginx\n", "Host: a\nAccept: b\n", "Name : a\nEnabled : b\n", "server: WORKSTATION\n", reg("OneDrive", "C:\\a.exe", "REG_SZ")))
    page = send(client, "/tools/windows", sample="1").get_data(as_text=True)
    assert all(t in page for t in (ALLOW, WIDE, WALL, SMB1, WDIGEST, PAUSED, LOCK)) and "Format-List" in page
    assert "찾지 못했습니다" in send(client, "/tools/windows", text="안녕").get_data(as_text=True)


def test_command_only_reads():
    words = set(re.findall(r"\b[A-Z][a-z]+-[A-Z]\w+", windows_tool.COMMAND))
    assert {w.split("-")[0] for w in words} <= {"Get", "Format", "Out", "Set"} and [w for w in words if w.startswith("Set-")] == ["Set-Clipboard"]
    assert not re.search(r"reg (?!query)|net accounts /", windows_tool.COMMAND)


def test_rules_do_not_explode():
    for rule in [*vars(windows_tool).values(), *[r for r, _v in windows_tool.ENV], *[r for r, _s, _w in windows_tool.OPEN_PLACES]]:
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern


@pytest.mark.parametrize("text", [
    "ExclusionPath : {" + "C:\\a, " * 60_000 + "}", "ExclusionPath : {" + "C:\\a\\" * 60_000 + "}", "MAPSReporting : 2\n" * 6000, "a: b\n" * 6000 + "x: WORKSTATION\n", "ExclusionPath : a\n" + "    b\n" * 6000, " " * 300_000, "A" * 300_000, "    " + "a " * 100_000, reg("EnableLUA", "0x0") * 2000, "Name : " + " : " * 90_000,
])
def test_large_input_is_fast(text):
    start = time.time()
    is_windows(text)
    try:
        look_windows(text)
    except ValueError:
        pass
    assert time.time() - start < 4
