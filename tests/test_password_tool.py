import hashlib
import re
import time

import pytest
from werkzeug.security import generate_password_hash

from lab.app import create_app
from lab.password_tool import check_hash, check_password, how_long, korean


@pytest.mark.parametrize("text, shape", [
    ("password1", "흔한 낱말"), ("P@ssw0rd!", "흔한 낱말"), ("19990312", "날짜"), ("dkssudgktpdy", "영문 자판으로 친 한글"),
    ("zxcvbn", "자판이나 숫자의 순서"), ("aaaaaaaaaaaa", "같은 글자 되풀이"), ("x7kx7kx7k", "같은 조각 되풀이"), ("01074829163", "휴대폰 번호 모양"),
])
def test_guessable_shapes_are_found(text, shape):
    result = check_password(text)
    assert shape in [name for name, _size in result.found]
    assert result.level != "낮음"


@pytest.mark.parametrize("text", ["gR7$kLm2Qz9@Wp4x", "v8Yp-3kQz-Lw6T-m1Xc", "correct pizza violin harbour glacier"])
def test_long_random_ones_are_strong(text):
    assert check_password(text).level == "낮음"


def test_adding_never_makes_a_big_drop_and_empty_is_fine():
    assert check_password("").guesses == 1
    assert check_password("dkssud9x!Kq").guesses > check_password("dkssud").guesses


def test_korean_typed_on_an_english_keyboard():
    assert korean("dkssud") == 2 and korean("gksrnr") == 2 and korean("qlalfqjsgh") == 4  # 안녕, 한국, 비밀번호
    assert korean("dkssudgktpdy") == 5
    assert korean("hello") == 0 and korean("zxcv") == 0


def test_long_input_is_quick():
    start = time.monotonic()
    for text in ("dkssud1234" * 13, "a" * 128, "ab" * 64, "rk" * 64):
        check_password(text)
    assert time.monotonic() - start < 2


def test_how_long():
    assert how_long(0.1) == "바로" and how_long(90) == "약 2분" and how_long(86400 * 400) == "약 2년" and how_long(1e30) == "1억 년 넘게"


@pytest.mark.parametrize("text, name, severity", [
    ("$2b$12$" + "a" * 53, "bcrypt", "안전"), ("$2y$08$" + "a" * 53, "bcrypt", "중간"),
    ("$argon2id$v=19$m=19456,t=2,p=1$abc$def", "Argon2id", "안전"), ("$argon2id$v=19$m=1024,t=2,p=1$abc$def", "Argon2id", "중간"),
    ("$argon2d$v=19$m=65536,t=3,p=4$abc$def", "Argon2d", "중간"),
    ("scrypt:32768:8:1$ab$12", "scrypt (Flask/Werkzeug)", "중간"), ("scrypt:32768:8:3$ab$12", "scrypt (Flask/Werkzeug)", "안전"),
    ("pbkdf2:sha256:1000$ab$12", "PBKDF2-SHA256", "중간"), ("pbkdf2_sha256$870000$salt$abc=", "PBKDF2-SHA256", "안전"),
    ("$6$ab$" + "a" * 86, "sha512crypt", "중간"), ("$y$j9T$ab$" + "a" * 43, "yescrypt", "안전"), ("$1$ab$" + "a" * 22, "md5crypt", "높음"),
    ("{SSHA}" + "a" * 28, "LDAP SSHA", "높음"), (hashlib.sha256(b"zq9!").hexdigest(), "SHA-256", "높음"),
])
def test_hash_kinds(text, name, severity):
    found = check_hash(text)
    assert (found.name, found.severity, found.common) == (name, severity, False)


def test_hash_of_a_common_password():
    assert check_hash("5F4DCC3B5AA765D61D8327DEB882CF99").common
    assert check_hash("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19").common
    assert check_hash("not a hash") is None and check_hash("abc123") is None


@pytest.fixture
def client():
    return create_app(progress_path=None).test_client()


def post(client, **data):
    page = client.get("/tools/password").get_data(as_text=True)
    return client.post("/tools/password", data={"csrf_token": re.search(r'name="csrf_token" value="([^"]+)"', page)[1], **data})


def test_page_never_shows_the_value(client):
    page = post(client, password="dkssud-Secret-77").get_data(as_text=True)
    assert "영문 자판으로 친 한글" in page and "Secret-77" not in page
    value = hashlib.md5(b"dragon").hexdigest()
    page = post(client, hash=value).get_data(as_text=True)
    assert "흔한 비밀번호의 해시와 똑같습니다" in page and value not in page and "PasswordHasher" in page


def test_page_errors_and_links(client):
    assert "넣어 주세요" in post(client).get_data(as_text=True)
    assert "128글자까지" in post(client, password="a" * 200).get_data(as_text=True)
    assert "아는 해시 모양이 아닙니다" in post(client, hash="hello").get_data(as_text=True)
    assert client.post("/tools/password", data={"password": "a"}).status_code in (400, 403)
    assert "/tools/password" in client.get("/tools").get_data(as_text=True)
    assert "/tools/password" in client.get("/tools/any").get_data(as_text=True)


def test_hashes_made_by_werkzeug_are_known():
    assert check_hash(generate_password_hash("a", "scrypt:32768:8:1")).name.startswith("scrypt")
    assert check_hash(generate_password_hash("a", "pbkdf2:sha256:1000")).name == "PBKDF2-SHA256"
