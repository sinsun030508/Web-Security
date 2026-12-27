"""아이폰 설정 파일 살펴보기와, 로그인의 답이 가입한 사람인지 알려 주는 코드 찾기."""

import base64

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7

from lab.any_tool import tool_for_file, tool_for_text
from lab.apk_tool import made_cert
from lab.app import create_app
from lab.case_study122 import profile
from lab.code_base import HELP
from lab.code_check import check_code
from lab.profile_tool import look_profile, make_profile, part, root_cert, sample_bad, sample_good


def titles(data):
    return {f.title: f.severity for f in look_profile(data).findings}


def signed(data):
    cert, key = made_cert("Village Library")
    return pkcs7.PKCS7SignatureBuilder().set_data(data).add_signer(cert, key, hashes.SHA256()).sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])


def test_samples():
    bad = titles(sample_bad())
    assert bad["남의 루트 인증서를 넣음"] == "높음" and bad["서명이 없는 설정 파일"] == bad["믿을 만한 곳의 이름을 내세움"] == bad["통신을 남의 VPN 서버로 보냄"] == "중간"
    assert set(titles(sample_good()).values()) == {"낮음"}


def test_root_alone_and_mdm():
    root = part("security.root", PayloadContent=root_cert("A"))
    assert titles(make_profile([root], "a"))["남의 루트 인증서를 넣음"] == "중간"
    mdm = part("mdm", ServerURL="https://mdm.fast-invest.example/checkin", AccessRights=8191)
    looked = look_profile(make_profile([root, mdm], "a"))
    got = {f.title: f for f in looked.findings}
    assert got["남의 루트 인증서를 넣음"].severity == got["전화기를 멀리서 관리하게 맡김(MDM)"].severity == "높음"
    assert "mdm.fast-invest.example" in str(got["전화기를 멀리서 관리하게 맡김(MDM)"].proof)


def test_removal_depends_on_the_rest():
    assert titles(make_profile([part("dock")], "a", PayloadRemovalDisallowed=True))["사람이 지우지 못하게 함"] == "낮음"
    assert titles(make_profile([part("vpn.managed")], "a", PayloadRemovalDisallowed=True))["사람이 지우지 못하게 함"] == "중간"


def test_password_is_hidden():
    looked = look_profile(make_profile([part("wifi.managed", SSID_STR="home", Password="plum-tree-river")], "a"))
    assert "비밀번호가 파일에 적혀 있음" in {f.title for f in looked.findings} and "plum-tree-river" not in str(looked)
    assert "비밀번호가 파일에 적혀 있음" not in titles(make_profile([part("wifi.managed", SSID_STR="home", Password="$PASSWORD")], "a"))


def test_signature():
    data = signed(sample_good())
    assert "서명이 없는 설정 파일" not in titles(data) and "서명한 뒤에 바뀐 파일" not in titles(data) and "스스로 만든 인증서로 서명한 파일" in titles(data)
    assert "Village Library" in str(look_profile(data).facts)
    changed = data.replace(b"dns.village.example", b"dns.villain.example")
    assert changed != data and titles(changed)["서명한 뒤에 바뀐 파일"] == "높음"
    for cut in range(0, len(data), 97):
        try:
            look_profile(data[:cut])
        except ValueError:
            pass


def test_not_a_profile():
    for data in (b"", b"<?xml version='1.0'?><plist><dict/></plist>", sample_good().replace(b"<plist", b'<!ENTITY a "b"><plist', 1), b"0\x82\x01", b"hello"):
        with pytest.raises(ValueError):
            look_profile(data)


def test_guessing():
    for data in (sample_bad(), signed(sample_bad())):
        assert tool_for_file("a.mobileconfig", data) == tool_for_text(base64.b64encode(data).decode() if data[:1] == b"0" else data.decode()) == "profile_tool"
    assert tool_for_text(profile()) == "profile_tool"
    assert titles(profile().encode())["남의 루트 인증서를 넣음"] == "높음"


def test_page():
    app = create_app(progress_path=None)
    client = app.test_client()
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/profile", data={"csrf_token": "t", "sample": "bad"}).text
    assert "남의 루트 인증서를 넣음" in page and "vpn.safe-update.example" in page
    assert "설정 파일(.mobileconfig)을 고르거나" in client.post("/tools/profile", data={"csrf_token": "t", "text": "안녕"}).text


TELLS = {
    "python": 'def login():\n    row = find(email)\n    if row is None:\n        return "없는 아이디입니다."\n    if not check(row, password):\n        return "비밀번호가 틀렸습니다."\n',
    "js": "app.post('/login', async (req, res) => {\n  const user = await find(req.body.email);\n  if (!user) return res.status(401).json({ error: 'User not found' });\n  if (!ok(user, req.body.password)) return res.status(401).json({ error: 'Wrong password' });\n});\n",
    "php": "<?php\nfunction login($email, $password) {\n  $row = find($email);\n  if (!$row) {\n    return '등록되지 않은 이메일입니다.';\n  }\n  if (!password_verify($password, $row['hash'])) {\n    return '비밀번호가 다릅니다.';\n  }\n}\n",
    "ruby": "def create\n  user = find(params[:email])\n  return render plain: \"Account not found\" unless user\n  Mailer.reset(user).deliver_later\n  render plain: \"Reset link sent\"\nend\n",
    "go": "func login(w http.ResponseWriter, r *http.Request) {\n\tif user == nil {\n\t\thttp.Error(w, \"no such user\", 401)\n\t\treturn\n\t}\n\tif !same(user, password) {\n\t\thttp.Error(w, \"incorrect password\", 401)\n\t}\n}\n",
}


@pytest.mark.parametrize("lang", TELLS)
def test_code(lang):
    assert "tellwho" in [i.key for i in check_code(TELLS[lang], lang=lang).issues]


@pytest.mark.parametrize("code", [
    TELLS["python"].replace("없는 아이디입니다.", "아이디나 비밀번호가 맞지 않습니다.").replace("비밀번호가 틀렸습니다.", "아이디나 비밀번호가 맞지 않습니다."),
    TELLS["python"].replace('return "없는', 'logger.info("없는').replace('아이디입니다."', '아이디입니다.")'),  # 기록에만 남긴다
    TELLS["python"].replace('        return "비밀번호가 틀렸습니다."', "        return None"),
    TELLS["python"].replace("    if not check", "\n\ndef change():\n    if not check"),  # 다른 함수의 답
])
def test_code_quiet(code):
    assert "tellwho" not in [i.key for i in check_code(code, lang="python").issues]


def test_help_examples_are_quiet():
    for lang, good in HELP["tellwho"][4].items():
        assert "tellwho" not in [i.key for i in check_code(good, lang=lang).issues]
