import base64
import hashlib

import pytest

from lab.app import create_app
from lab.any_tool import tool_for_text
from lab.code_base import HELP
from lab.code_check import check_code
from lab.hashes_tool import look_hashes, sample_hashes
from lab.key_tool import letters
from lab.password_tool import check_hash

B64 = base64.b64encode(b"practice only sixteen and thirty").decode().rstrip("=")


def bc(cost, seed):
    return f"$2b${cost:02}${letters(53, seed)}"


def v3(tool, turns):
    return base64.b64encode(b"\1" + tool.to_bytes(4, "big") + turns.to_bytes(4, "big") + (16).to_bytes(4, "big") + bytes(range(48))).decode()


@pytest.mark.parametrize("text, name, severity", [
    (v3(1, 600_000), "PBKDF2-SHA256 (ASP.NET Core Identity)", "안전"), (v3(2, 100_000), "PBKDF2-SHA512 (ASP.NET Core Identity)", "중간"), (base64.b64encode(b"\0" + bytes(range(48))).decode(), "PBKDF2-SHA1 (ASP.NET Identity 2판)", "중간"),
    (f"$pbkdf2-sha256$29000$abcd${B64}", "PBKDF2-SHA256", "중간"), (f"$pbkdf2$1500000$abcd${B64}", "PBKDF2-SHA1", "안전"), (f"$bcrypt-sha256$v=2,t=2b,r=12$abcd${B64}", "bcrypt-sha256", "안전"),
    (f"$scrypt$ln=17,r=8,p=1$abcd${B64}", "scrypt", "안전"), (f"scrypt$16384$abcd$8$5${B64}", "scrypt (Django)", "안전"), (f"SCRAM-SHA-256$4096:{B64}${B64}:{B64}", "PostgreSQL SCRAM-SHA-256", "안전"),
    ("md5" + "0a" * 16, "PostgreSQL md5", "높음"), ("sha1$abcd$" + "0a" * 20, "소금을 섞은 SHA1 (옛 Django, Werkzeug)", "높음"), ("$S$E" + letters(51, 3), "phpass SHA-512(옛 드루팔)", "중간"),
])
def test_more_hashes(text, name, severity):
    found = check_hash(text)
    assert (found.name, found.severity) == (name, severity)


def test_plain_words_are_not_identity():
    assert check_hash("A" * 84) is None and check_hash("AQ" + "a" * 82) is None


def found(text):
    return {f.title: f.severity for f in look_hashes(text).findings}


def test_bcrypt_only_is_fine():
    text = "id,password\n" + "".join(f"{n},{bc(12, n)}\n" for n in range(1, 6))
    looked = look_hashes(text)
    assert looked.total == 5 and not looked.findings and [(k.name, k.count) for k in looked.kinds] == [("bcrypt", 5)]


def test_insert_with_commas_quotes_and_null():
    text = f"INSERT INTO `users` (`id`, `name`, `password`) VALUES (1,'a, (b)','{bc(12, 1)}'),(2,'it''s','sunny-day'),(3,'c\\'d',NULL);\nINSERT INTO `users` (`id`, `name`, `password`) VALUES (4,'e','{bc(12, 4)}');"
    looked = look_hashes(text)
    assert looked.total == 3 and [f.title for f in looked.findings] == ["비밀번호를 그대로 저장함"] and "1개는 세지" in looked.notes[0]


def test_same_values():
    old = hashlib.md5(b"practice only").hexdigest()
    assert found(f"name,password\na,{old}\nb,{old}\n")["같은 비밀번호를 쓰는 사람이 드러남"] == "높음"
    assert found(f"name,password\na,{bc(12, 1)}\nb,{bc(12, 1)}\n") == {"소금까지 똑같은 해시가 되풀이됨": "중간"}
    assert found(f"name,password\na,{bc(12, 1)}\nb,{bc(12, 1)[:29]}{letters(31, 9)}\n") == {"여러 사람이 같은 소금을 씀": "높음"}


def test_shadow_and_htpasswd():
    text = f"root:*:19000:0:99999:7:::\nkim:$1$abcdefgh${letters(22, 1)}:19000:0:99999:7:::\nlee:$1$ijklmnop${letters(22, 2)}:19000:0:99999:7:::\n"
    assert look_hashes(text).total == 2 and found(text) == {"md5crypt로 저장함": "높음"}
    assert look_hashes(f"kim:{bc(5, 1)}\nlee:{bc(5, 2)}\n").total == 2


def test_unknown_long_value():
    assert found(f"id,password\n1,{letters(40, 1)}==\n") == {"아는 해시 모양이 아님": "중간"}


def test_nothing_is_an_error():
    with pytest.raises(ValueError):
        look_hashes("hello")


def test_page_hides_values_and_names():
    app = create_app(progress_path=None)
    client = app.test_client()
    page = client.get("/tools/hashes").get_data(as_text=True)
    token = page.split('name="csrf_token" value="')[1].split('"')[0]
    text = f"name,password\nminji,{bc(5, 1)}\nseojun,sunny-day-77\nhaneul,{bc(5, 3)}\n"
    assert tool_for_text(text) == tool_for_text(sample_hashes()) == "hashes_tool"
    page = client.post("/tools/hashes", data={"csrf_token": token, "text": text}).get_data(as_text=True)
    assert "비밀번호를 그대로 저장함" in page and not any(x in page for x in ("minji", "seojun", "sunny-day-77", bc(5, 1)[7:], bc(5, 3)[7:]))
    assert "MD5" in client.post("/tools/hashes", data={"csrf_token": token, "sample": "1"}).get_data(as_text=True)


def lines(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "slowhash"]


@pytest.mark.parametrize("lang, code", [
    ("python", "sealed = bcrypt.hashpw(password, bcrypt.gensalt(4))"), ("python", 'key = hashlib.pbkdf2_hmac("sha256", password, salt, 1000)'), ("js", "const sealed = await bcrypt.hash(password, 5);"),
    ("php", "<?php $sealed = password_hash($password, PASSWORD_BCRYPT, ['cost' => 6]);"), ("php", "<?php $sealed = hash_pbkdf2('sha256', $password, $salt, 1000, 64);"), ("java", "var encoder = new BCryptPasswordEncoder(4);"),
    ("go", "sealed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)"), ("ruby", "sealed = BCrypt::Password.create(password, cost: 4)"), ("cs", "var sealed = BCrypt.Net.BCrypt.HashPassword(password, 5);"),
])
def test_weak_setting(lang, code):
    assert lines(code, lang) == [1]


@pytest.mark.parametrize("lang, code", [
    ("python", "sealed = bcrypt.hashpw(password, bcrypt.gensalt())"), ("python", 'key = hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)'), ("js", "const sealed = await bcrypt.hash(password, 12);"), ("js", "// bcrypt.hash(password, 4)"),
    ("go", "sealed, err := bcrypt.GenerateFromPassword([]byte(password), 12)"), ("ruby", "sealed = BCrypt::Password.create(password)"), *HELP["slowhash"][4].items(),
])
def test_enough_setting(lang, code):
    assert lines(code, lang) == []
