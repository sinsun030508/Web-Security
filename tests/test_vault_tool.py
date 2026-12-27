"""내보낸 비밀번호 목록 살펴보기와, 긴 비밀번호나 붙여넣기를 막는 코드 찾기."""

import json
import zipfile
from io import BytesIO

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study123 import exported
from lab.code_base import HELP
from lab.code_check import check_code
from lab.key_tool import letters
from lab.vault_read import read_vault
from lab.vault_tool import look_vault, sample_vault

HEAD = "name,url,username,password,note\n"
STRONG = [letters(20, n) for n in range(5)]


def titles(data):
    return {f.title: f.severity for f in look_vault(data).findings}


def test_samples():
    bad = look_vault(sample_vault())
    got = {f.title: f.severity for f in bad.findings}
    assert got["여러 곳에서 같은 비밀번호를 씀"] == got["금방 맞힐 수 있는 비밀번호"] == "높음" and got["숫자나 기호만 바꾼 비밀번호"] == "중간"
    assert bad.turn[0][0] == "mail.village.example"
    assert titles(sample_vault(True)) == {"잠그지 않은 비밀번호 파일": "중간"} and look_vault(sample_vault(True)).turn == []


def test_nothing_secret_is_shown():
    shown = str(look_vault(exported())) + str(look_vault(sample_vault()))
    for item in read_vault(exported()).items + read_vault(sample_vault()).items:
        assert item.password not in shown and (not item.totp or item.totp not in shown) and item.password not in repr(item)
        assert "yuna@" not in shown and "mina@" not in shown


def test_same_site_twice_is_not_reuse():
    word = STRONG[0]
    assert "여러 곳에서 같은 비밀번호를 씀" not in titles(HEAD + f"a,https://www.shop.co.kr,a,{word},\nb,https://m.shop.co.kr,b,{word},\n")
    assert "여러 곳에서 같은 비밀번호를 씀" in titles(HEAD + f"a,https://www.shop.co.kr,a,{word},\nb,https://m.book.co.kr,b,{word},\n")


def test_http():
    assert "HTTP 주소로 저장한 로그인" in titles(HEAD + f"a,http://a.example,a,{STRONG[0]},\n")
    assert "HTTP 주소로 저장한 로그인" not in titles(HEAD + f"a,http://192.168.0.1,a,{STRONG[0]},\n")


BITWARDEN = {"encrypted": False, "folders": [], "items": [{"type": 1, "name": "책방", "notes": None, "login": {"username": "a", "password": STRONG[1], "totp": "JBSW", "uris": [{"uri": "https://a.example"}]}}, {"type": 2, "name": "글", "notes": "복구 코드"}]}
PROTON = {"encrypted": False, "vaults": {"A": {"items": [{"itemId": "1", "data": {"type": "login", "metadata": {"name": "책방"}, "content": {"itemUsername": "a", "password": STRONG[1], "urls": ["https://a.example"], "totpUri": "otpauth://totp/a"}}}]}}}
ONE = {"accounts": [{"vaults": [{"items": [{"overview": {"title": "책방", "urls": [{"url": "https://a.example"}]}, "details": {"loginFields": [{"designation": "username", "value": "a"}, {"designation": "password", "value": STRONG[1]}], "sections": [{"fields": [{"id": "x", "value": {"totp": "JBSW"}}]}]}}]}]}]}
KEEPASS = ("<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Meta><RecycleBinUUID>BIN</RecycleBinUUID></Meta><Root><Group><UUID>A</UUID>ENTRY<Group><UUID>BIN</UUID>ENTRY</Group></Group></Root></KeePassFile>").replace("ENTRY", "<Entry>" + "".join(
    f"<String><Key>{k}</Key><Value>{v}</Value></String>" for k, v in (("Title", "책방"), ("UserName", "a"), ("Password", STRONG[1]), ("URL", "https://a.example"), ("otp", "otpauth://totp/a"))) + "<History><Entry><String><Key>Password</Key><Value>old</Value></String></Entry></History></Entry>")


def one_file():
    box = BytesIO()
    with zipfile.ZipFile(box, "w") as out:
        out.writestr("export.attributes", "{}")
        out.writestr("export.data", json.dumps(ONE))
    return box.getvalue()


@pytest.mark.parametrize("name,data", [("a.json", json.dumps(BITWARDEN).encode()), ("a.json", json.dumps(PROTON).encode()), ("a.1pux", one_file()), ("a.xml", KEEPASS.encode()),
                                       ("a.csv", f"url,username,password,totp,extra,name,grouping,fav\nhttps://a.example,a,{STRONG[1]},JBSW,,책방,,0\n".encode()),
                                       ("a.csv", f"\ufeffTitle;URL;Username;Password;Notes;OTPAuth\r\n책방;https://a.example;a;{STRONG[1]};;otpauth://totp/a\r\n".encode())])
def test_kinds(name, data):
    first = [i for i in read_vault(data).items if i.password]
    assert [(i.name, i.user, i.password, i.urls) for i in first] == [("책방", "a", STRONG[1], ["https://a.example"])] and first[0].totp
    assert tool_for_file(name, data) == "vault_tool"
    assert titles(data)["2단계 인증의 열쇠도 파일에 들어 있음"] == "중간"


def test_locked_and_broken():
    with pytest.raises(ValueError, match="잠긴 파일"):
        look_vault('{"encrypted": true, "encKeyValidation_DO_NOT_EDIT": "2.a", "items": []}')
    for data in ("", "안녕", "{", '{"a": 1}', "<a/>", "<!DOCTYPE a><KeePassFile/>", "<KeePassFile>", HEAD, "name,price\na,1\n", '{"items": 3}', '{"vaults": [1]}', b"PK\x03\x04export.dataexport.attributes"):
        with pytest.raises(ValueError):
            look_vault(data)


def test_guessing():
    assert tool_for_text(exported()) == tool_for_text(sample_vault()) == "vault_tool"
    assert tool_for_text("id,email,password,created_at\n1,a@b.example," + "$2y$12$" + letters(53, 1) + ",2029-01-01\n" * 2) != "vault_tool"


def test_page():
    client = create_app(progress_path=None).test_client()
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/vault", data={"csrf_token": "t", "sample": "bad"}).text
    assert "바꿀 차례" in page and "mail.village.example" in page and "Minari" not in page
    assert "목록을 찾지 못했습니다" in client.post("/tools/vault", data={"csrf_token": "t", "text": "안녕"}).text


LIMITS = [
    ("html", '<input type="password" name="password" maxlength="16">'), ("html", '<input type="password" name="password"\n  onpaste="return false">'), ("js", "<input type=\"password\" onPaste={(e) => e.preventDefault()} />"),
    ("js", "if (password.length > 16) throw new Error('long');"), ("js", "const PASSWORD = /^(?=.*[A-Z]).{8,16}$/;"), ("python", "if len(password) > 20:\n    error = 'long'"),
    ("php", "<?php\n$request->validate(['password' => 'required|between:8,16']);"), ("java", "class Form {\n  @Size(min = 8, max = 16)\n  private String password;\n}"),
    ("java", "class A {\n  boolean ok(String password) {\n    return password.length() >= 4 && password.length() <= 20;\n  }\n}"),
    ("kotlin", "data class Form(\n  @field:Size(min = 8, max = 20) val password: String,\n)"), ("cs", "class Form {\n  [StringLength(20, MinimumLength = 8)]\n  public string Password { get; set; }\n}"),
    ("ruby", "class User < ApplicationRecord\n  validates :password, length: { in: 8..20 }\nend"), ("go", "type Form struct {\n\tPassword string `json:\"password\" binding:\"required,min=8,max=16\"`\n}"),
]


@pytest.mark.parametrize("lang,code", LIMITS)
def test_code(lang, code):
    assert "pwlimit" in [i.key for i in check_code(code, lang=lang).issues]


@pytest.mark.parametrize("lang,code", [("html", '<input type="password" name="pin" maxlength="6">'), ("html", '<input type="password" name="password" maxlength="128">'), ("js", "if (password.length < 12) throw new Error('short');"),
                                       ("js", "if (password.length > 72) throw new Error('long');"), ("java", "class Form {\n  @Size(max = 20)\n  private String nickname;\n  private String password;\n}")])
def test_code_quiet(lang, code):
    assert "pwlimit" not in [i.key for i in check_code(code, lang=lang).issues]


def test_help_examples_are_quiet():
    for lang, good in HELP["pwlimit"][4].items():
        assert "pwlimit" not in [i.key for i in check_code(good, lang=lang).issues]
