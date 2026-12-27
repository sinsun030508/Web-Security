"""암호문 살펴보기, 오류가 나면 통과시키는 코드, CSV의 역슬래시를 확인한다. 암호문은 시험할 때 시험용 열쇠로 만든다."""

import base64
import os
import time

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study108 import table
from lab.code_base import HELP
from lab.code_check import check_code
from lab.sealed_tool import as_text, look_sealed, made_samples

KEY = bytes(range(32))
TEXTS = [f"member {i} phone 010-{i * 37:04}-{i * 91:04} seoul" + "!" * (i % 5) for i in range(12)]
ECB, SAME, STREAM = "같은 조각이 되풀이됨(ECB)", "앞의 16바이트가 같은 값이 있음", "여러 값을 같은 열쇠와 논스로 잠근 것으로 보임"


def b64(data):
    return base64.b64encode(data).decode()


def cbc(text, iv):
    run = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
    text = text.encode()
    left = 16 - len(text) % 16
    return run.update(text + bytes([left]) * left) + run.finalize()


def titles(rows):
    return [f.title for f in look_sealed(rows if isinstance(rows, str) else "\n".join(rows)).findings]


def test_samples():
    made = made_samples()
    assert titles(made["ecb"]) == [ECB] and titles(made["nonce"]) == [STREAM] and titles(made["good"]) == []
    assert any(line.count("·") < len(line) for _, _, line in look_sealed(made["ecb"]).picture)
    assert "보고서" in as_text(look_sealed(made["ecb"]))


def test_fixed_starts():
    assert titles(b64(cbc("늘 같은 앞부분입니다 " + t, bytes(16))) for t in TEXTS) == [SAME]
    assert titles(b64(bytes(16) + cbc(t, bytes(16))) for t in TEXTS) == [SAME]
    assert titles("00" * 16 + ":" + cbc(t, bytes(16)).hex() for t in TEXTS) == ["논스(시작값)를 다시 씀"]
    assert titles(b64(AESGCM(KEY).encrypt(bytes(12), t[7:].encode(), None)) for t in TEXTS) == [STREAM]


def test_well_sealed_values_are_quiet():
    for _ in range(40):
        assert not titles([b64(os.urandom(48)) for _ in range(30)])
        fresh = [os.urandom(16) for _ in TEXTS]
        assert not titles([b64(iv + cbc(t, iv)) for iv, t in zip(fresh, TEXTS)])


def test_not_sealed_at_all():
    assert titles(b64(t.encode()) for t in TEXTS) == ["암호화하지 않은 값"]
    looked = look_sealed(b64("비밀번호는 바다거북 입니다".encode()))
    assert "바다거북" not in as_text(looked)


def test_known_shapes():
    lock = Fernet(Fernet.generate_key())
    looked = look_sealed("\n".join(lock.encrypt_at_time(t.encode(), 1866000000).decode() for t in TEXTS))
    assert looked.kinds == [("Fernet(파이썬 cryptography)", 12)] and looked.rows[0].made == "2029-02-17 05:20:00" and STREAM not in [f.title for f in looked.findings]
    laravel = b64(b'{"iv":"' + b64(os.urandom(16)).encode() + b'","value":"' + b64(os.urandom(32)).encode() + b'","mac":"","tag":""}')
    assert titles(laravel) == ["라라벨의 값에 확인값이 없음"]
    rails = f"{b64(os.urandom(17))}--{b64(os.urandom(12))}--{b64(os.urandom(16))}"
    assert look_sealed(rails).rows[0].kind == "rails"
    assert look_sealed(b64(b"Salted__" + os.urandom(24))).rows[0].kind == "salted"
    assert look_sealed("vault:v2:" + b64(os.urandom(40))).rows[0].more == "열쇠의 2번째 판"
    head = base64.urlsafe_b64encode(b'{"alg":"RSA1_5","enc":"A256GCM"}').decode().rstrip("=")
    assert titles(f"{head}.{'QUJD' * 20}.{b64(bytes(range(12)))}.{'QUJD' * 8}.{'QUJD' * 5}") == ["JWE의 열쇠를 옛 방식(RSA1_5)으로 감쌈"]


def test_known_by_any_tool():
    for text in (table(), made_samples()["ecb"], made_samples()["nonce"]):
        assert tool_for_text(text) == "sealed_tool"
    assert tool_for_text("\n".join(os.urandom(16).hex() for _ in range(20))) == "random_tool"


def test_long_input_is_quick():
    began = time.perf_counter()
    for text in ("a" * 1_900_000, ("A1b2" * 40 + "\n") * 10_000, "a:" * 900_000, b64(bytes(1_200_000)), "\n".join(b64(os.urandom(300)) for _ in range(4000))):
        try:
            look_sealed(text)
        except ValueError:
            pass
    assert time.perf_counter() - began < 10


def test_screen():
    client = create_app(progress_path=None).test_client()
    client.get("/tools/sealed")
    with client.session_transaction() as kept:
        token = kept["csrf_token"]
    assert "sev-높음" in client.post("/tools/sealed", data={"csrf_token": token, "sample": "ecb"}).get_data(as_text=True)
    assert 'role="alert"' in client.post("/tools/sealed", data={"csrf_token": token, "text": "안녕"}).get_data(as_text=True)


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues if i.key in ("failopen", "csvslash")]


@pytest.mark.parametrize("lang", HELP["failopen"][4])
def test_open_when_it_fails(lang):
    good = HELP["failopen"][4][lang]
    bad = good.replace("return False", "return True").replace("return false", "return true").replace("    false\n", "    true\n").replace("  false\nend", "  true\nend")
    assert bad != good and keys(good, lang) == [] and keys(bad, lang) == ["failopen"]
    if lang == "js":
        for name in ("isTokenExpired", "isAuthRequired", "loadTokens"):  # 참이 거절을 뜻하거나 확인이 아닌 이름
            assert keys(bad.replace("verifyCaptcha", name), lang) == []
        assert keys(bad.replace("    log.error", "    // fail open: 광고 화면이라 막지 않는다\n    log.error"), lang) == []


def test_create_error_before_true_is_fine():
    assert keys("async function checkRoleAccess(ids) {\n  try {\n    await ask(ids);\n  } catch (e) {\n    return this.createError(e);\n  }\n\n  return true;\n}\n", "js") == []


@pytest.mark.parametrize("code, found", [("$r = $file->fgetcsv();", True), ("$r = $file->fgetcsv(',', '\"');", True), ("$r = $file->fgetcsv(',', '\"', '');", False), ("$file->fputcsv($row);", True), ("$file->fputcsv($row, escape: '');", False), ("$file->setCsvControl(',', '\"', '');\n$r = $file->fgetcsv();", False), ("$r = fgetcsv($f, 0, ',', '\"', '');", False)])
def test_backslash_in_csv(code, found):
    assert (keys("<?php\n" + code + "\n", "php") == ["csvslash"]) is found
