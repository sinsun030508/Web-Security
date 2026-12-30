"""받은 설정 파일 살펴보기, 비밀번호를 메일로 보내는 코드 검사."""

import io

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study134 import CONNECT, READY
from lab.code_base import HELP
from lab.code_check import check_code
from lab.setfile_tool import SAMPLES, is_setfile, look_setfile, read_reg

REG = "Windows Registry Editor Version 5.00\n\n"


def told(text):
    looked = look_setfile(text)
    return [(f.severity, f.title) for f in looked.findings], looked


def test_mailed_rdp():
    found, looked = told(SAMPLES["rdp"][1])
    assert [t for s, t in found if s == "높음"] == ["내 컴퓨터의 디스크를 모두 상대에게 넘김", "상대의 프로그램이 내 컴퓨터의 창처럼 보임", "접속하면서 내 컴퓨터의 정보를 보냄"]
    assert looked.facts[0] == ("접속하는 곳", "kr-1-storage.cloud-check.example") and any("서명이 있다고" in n for n in looked.notes)


def test_office_rdp_is_quiet():
    assert told(SAMPLES["good"][1])[0] == [("낮음", "접속하는 동안 함께 넘기는 것")]
    # 마이크로소프트의 클라우드 PC가 주는 모양
    cloud = "full address:s:rdgateway-r1.wvd.microsoft.com\nalternate full address:s:rdgateway-r1.wvd.microsoft.com\nauthentication level:i:1\ndrivestoredirect:s:*\nredirectclipboard:i:1\n"
    assert told(cloud)[0][0] == ("중간", "내 컴퓨터의 디스크를 모두 상대에게 넘김")


def test_two_addresses_and_secrets():
    found, looked = told("full address:s:pc.office.internal\nalternate full address:s:203.0.113.9:3390\nauthentication level:i:0\nenablecredsspsupport:i:0\npassword 51:b:01000000D08C9DDF0115\n")
    assert [t for _s, t in found] == ["적힌 주소가 둘이고 서로 다름", "상대가 진짜인지 확인하지 않고 접속함", "접속한 다음에 비밀번호를 치게 함", "비밀번호가 함께 들어 있음"]
    assert looked.facts[0][1] == "203.0.113.9" and "D08C9DDF" not in str(looked)


def test_reg_sample():
    assert [t for _s, t in told(SAMPLES["reg"][1])[0]] == ["백신이나 방화벽을 끄거나 예외를 둠", "'이 앱이 변경하도록 허용하시겠어요?' 창을 없앰", "값 속에 위험한 명령이 있음"]


@pytest.mark.parametrize("body, title", [
    (r'[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Client]' + '\n"RedirectionWarningDialogVersion"=dword:00000001', "원격 접속 파일을 열 때 나오는 새 경고를 없앰"),
    (r'[HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe]' + '\n"Debugger"="C:\\\\Windows\\\\System32\\\\cmd.exe"', "다른 프로그램을 켤 때 끼어들어 실행됨"),
    (r'[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths]' + '\n"C:\\\\Users\\\\Public"=dword:00000000', "백신이나 방화벽을 끄거나 예외를 둠"),
    (r'[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\0123456789ABCDEF]' + '\n"Blob"=hex:03,00,\\\n  00,00', "믿을 인증기관이나 제작자를 몰래 더함"),
    (r'[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest]' + '\n"UseLogonCredential"=dword:1', "로그인 비밀번호를 훔치기 쉽게 되돌림"),
    (r'[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings]' + '\n"ProxyServer"="203.0.113.4:8080"', "인터넷이 다른 서버를 거치게 함"),
    (r'[-HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot]', "안전 모드로 켤 수 없게 함"),
])
def test_each_rule(body, title):
    assert title in [t for _s, t in told(REG + body + "\n")[0]]


def test_plain_tweaks_are_quiet():
    # 옛 우클릭 메뉴를 되살리는 줄과 확장자 보이기, 값을 되돌리는 줄
    text = REG + r"""[HKEY_CURRENT_USER\Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32]
@=""

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced]
"HideFileExt"=dword:00000000

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender]
"DisableAntiSpyware"=-

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]
"Shell"="explorer.exe"
"""
    assert told(text)[0] == []


def test_reads_values():
    rows = read_reg(REG + '[HKCU\\A]\n"p"=hex(2):25,00,54,00,\\\n  45,00,4d,00,50,00,25,00,00,00\n@="a\\\\b \\"c\\""\n"n"=dword:000000ff\n"gone"=-\n"raw"=hex:01,02,03\n')
    assert [(c.name, c.data, c.kind) for c in rows] == [("p", "%TEMP%", "sz"), ("", 'a\\b "c"', "sz"), ("n", 255, "dword"), ("gone", None, "drop"), ("raw", 3, "hex")]
    assert rows[0].key == "HKEY_CURRENT_USER\\A"


def test_password_is_covered():
    looked = told(REG + '[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]\n"AutoAdminLogon"="1"\n"DefaultPassword"="my-pass-77"\n')[1]
    assert looked.findings[0].title.startswith("비밀번호를 적어 두고") and "my-pass-77" not in str(looked)


def test_routing_and_page():
    for text in (*(s[1] for s in SAMPLES.values()), CONNECT, READY):
        assert is_setfile(text) and tool_for_text(text) == "setfile_tool"
        assert tool_for_file("a.reg", b"\xff\xfe" + text.encode("utf-16-le")) == "setfile_tool"
    assert not is_setfile("full address: 서울시") and not is_setfile("")
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/setfile").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/setfile", data={"csrf_token": token, "file": (io.BytesIO(CONNECT.encode("utf-16")), "a.rdp")}, content_type="multipart/form-data").get_data(as_text=True)
    assert "kr-2.drawing-storage.example" in page and "디스크를 모두" in page


BAD = {
    "python": 'from django.core.mail import send_mail\n\ndef join(user, password):\n    body = f"아이디: {user.email}\\n비밀번호: {password}"\n    send_mail("가입", body, SENDER, [user.email])\n',
    "js": 'async function join(user, tempPassword) {\n  await mailer.sendMail({\n    to: user.email,\n    text: `임시 비밀번호: ${tempPassword}`,\n  });\n}\n',
    "php": "<?php\nmail($to, 'Welcome', 'Your password is ' . $password);\n",
    "java": 'class A {\n  void send(User user, String rawPassword) {\n    SimpleMailMessage m = new SimpleMailMessage();\n    m.setText("password: " + rawPassword);\n  }\n}\n',
    "kotlin": 'fun send(user: User, password: String) {\n  val m = SimpleMailMessage()\n  m.text = "비밀번호: $password"\n}\n',
    "ruby": 'def invite(user, password)\n  mail = UserMailer.plain(user.email, "비밀번호: #{password}")\n  mail.deliver_now\nend\n',
    "cs": 'class A {\n  void Send(User user, string password) {\n    var m = new MailMessage(from, user.Email, "가입", $"비밀번호: {password}");\n  }\n}\n',
    "go": 'package main\n\nfunc send(to, password string) error {\n\tbody := "Your password: " + password\n\treturn smtp.SendMail(addr, auth, from, []string{to}, []byte(body))\n}\n',
}


def hits(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "pwmail"]


def test_password_in_a_mail():
    assert {lang: hits(code, lang) for lang, code in BAD.items()} == {"python": [4], "js": [4], "php": [2], "java": [4], "kotlin": [3], "ruby": [2], "cs": [3], "go": [4]}


def test_links_and_settings_are_fine():
    assert hits(BAD["python"].replace("비밀번호: {password}", "비밀번호를 정하세요: {reset_link}"), "python") == []
    assert hits(BAD["js"].replace("mailer.sendMail", "form.render"), "js") == []
    assert hits("<?php\n$mail = new PHPMailer();\nLogin::check(['email' => $email, 'password' => $password]);\n$mail->Password = getenv('SMTP');\n", "php") == []
    for lang, good in HELP["pwmail"][4].items():
        assert hits(good, lang) == []
