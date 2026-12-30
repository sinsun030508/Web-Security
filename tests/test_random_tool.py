"""무작위 값 살펴보기, 아는 값으로 만든 토큰, 토큰을 바꿔 가며 넣어 본 요청."""

import base64
import hashlib
import random
import secrets
import uuid

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.code_check import check_code
from lab.log_check import analyze_log
from lab.random_tool import look_random, samples, signed

NOW = 1_829_500_000


def look(values):
    return look_random("\n".join(map(str, values)), NOW)


def titles(looked):
    return [f.title for f in looked.findings]


def java(seed, n):
    state, out = (seed ^ 0x5DEECE66D) & (1 << 48) - 1, []
    for _ in range(n):
        state = (state * 0x5DEECE66D + 0xB) & (1 << 48) - 1
        out.append(signed(state >> 16))
    return out


@pytest.mark.parametrize("values, picture, title", [
    ([f"sess-{n}" for n in range(995, 1005)], "==== = ++++", "다음 값을 짐작할 수 있음"),
    ([f"A{n}" for n in range(1000, 1100, 10)], "= ++++", "다음 값을 짐작할 수 있음"),
    ([f"SALE-27-{n:06d}" for n in (418, 419, 421)], "==== = == = ++++++", "다음 값을 짐작할 수 있음"),
    ([f"{0xabcd10 + n:06x}" for n in range(5)], "++++++", "다음 값을 짐작할 수 있음"),
    ([NOW * 1000 + n * 713 for n in range(5)], "T" * 13, "만든 시각으로 만든 값"),
    ([f"{NOW + n:08x}{n * 1717:05x}" for n in range(5)], "T" * 13, "만든 시각으로 만든 값"),
    ([f"{NOW + n:08x}a1b2c3d4e5{0xabcd10 + n:06x}" for n in range(5)], "TTTTTTTT ========== ++++++", "다음 값을 짐작할 수 있음"),
    ([base64.b64encode(b"user:%d" % n).decode() for n in range(1041, 1047)], "==== = ++++", "다음 값을 짐작할 수 있음"),
    ([hashlib.md5(b"%d" % n).hexdigest() for n in range(1041, 1049)], "++++", "해시로 감쌌을 뿐 안은 짧은 값"),
    ([hashlib.sha256(b"%d" % (NOW - n * 9)).hexdigest() for n in range(4)], "T" * 10, "해시로 감쌌을 뿐 안은 짧은 값"),
    (["same-value"] * 4, "==========", "같은 값이 또 나옴"),
])
def test_guessable(values, picture, title):
    looked = look(values)
    assert looked.picture == picture and titles(looked)[0] == title and looked.bits < 64


def test_uuid_versions():
    one = [uuid.UUID(fields=((0x9A3B0000 + n * 977), 0x1234, 0x11F2, 0x80, 0x11, 0x0242AC110002)) for n in range(4)]
    assert "만든 시각으로 만든 값" in titles(look(one))
    four = look([uuid.uuid4() for _ in range(4)])
    assert not four.findings and round(four.bits) == 122
    seven = look([f"{(hexed := f'{NOW * 1000 + n:012x}')[:8]}-{hexed[8:]}-7{secrets.token_hex(2)[1:]}-8{secrets.token_hex(2)[1:]}-{secrets.token_hex(6)}" for n in range(4)])
    assert [f.severity for f in seven.findings] == ["낮음"]


def test_java_random():
    assert titles(look(java(42, 5)))[0] == "앞의 값으로 다음 값이 계산됨"
    parts = java(7, 8)
    longs = [signed(((a << 32) + b) & (1 << 64) - 1, 64) for a, b in zip(parts[::2], parts[1::2])]
    assert titles(look(longs))[0] == "앞의 값으로 다음 값이 계산됨"
    changed = java(42, 5)
    changed[3] ^= 1
    assert "앞의 값으로 다음 값이 계산됨" not in titles(look(changed))


def test_short_and_repeated():
    dice = random.Random(3)
    short = look([f"{dice.randrange(10 ** 6):06d}" for _ in range(20)])
    assert titles(short) == ["바뀌는 자리가 짧음"] and round(short.bits) == 20
    halves = look([(half := f"{dice.getrandbits(32):08x}") + half for _ in range(12)])
    assert round(halves.bits) == 32 and "8자리는" in halves.parts[0].why


def test_random_values_are_not_called_safe():
    dice = random.Random(11)
    for _ in range(60):
        size = dice.choice([4, 6, 10, 30])
        looked = look([f"{dice.getrandbits(128):032x}" for _ in range(size)])
        assert not looked.findings and any("안전하다고 말할 수 없습니다" in n for n in looked.notes)


@pytest.mark.parametrize("text", ["", "abc", "a1b2c3\nd4e5f6", "<script>\n<script>\n<script>", "eyJh.eyJi.abc\neyJh.eyJi.abd\neyJh.eyJi.abe"])
def test_unreadable(text):
    with pytest.raises(ValueError):
        look_random(text)


def test_routing_and_page(client):  # noqa: F811
    assert all(tool_for_text(text) == "random_tool" for _name, text in samples().values())
    assert tool_for_text("\n".join(f"Set-Cookie: sid=10{n}7; Path=/" for n in range(4))) == "random_tool"
    assert tool_for_text("https://a.example/1\nhttps://a.example/2\nhttps://a.example/3") == "url_tool"
    page = send(client, "/tools/random", text="zq81canary01\nzq81canary02\nzq81canary03").text
    assert "다음 값을 짐작할 수 있음" in page and "canary" not in page
    for name in samples():
        assert "결과:" in send(client, "/tools/random", sample=name).text


@pytest.mark.parametrize("lang, line, bad", [
    ("python", "token = hashlib.md5(str(time.time()).encode()).hexdigest()", True), ("python", "reset_token = str(uuid.uuid1())", True), ("python", "user.reset_token = hashlib.sha256(user.email.encode()).hexdigest()", True),
    ("python", "token = hashlib.sha256((user.email + SECRET + str(time.time())).encode()).hexdigest()", False), ("python", "token = make_token(user, int(time.time()))", False), ("python", "token_made = time.time()", False), ("python", "token = secrets.token_hex(8) + str(time.time())", False),
    ("js", "const token = Date.now().toString(36);", True), ("js", "const resetToken = md5(email + Date.now());", True), ("js", "const token = Date.now();", False), ("js", "const token = jwt.sign({ at: Date.now() }, key);", False), ("js", "const token = expires > Date.now() ? a : b;", False),
    ("php", "<?php $token = md5(time() . $email);", True), ("php", "<?php $token = hash_hmac('sha256', time(), $key);", False), ("java", "String token = DigestUtils.md5Hex(email + System.currentTimeMillis());", True),
    ("go", 'token := fmt.Sprintf("%x", md5.Sum([]byte(time.Now().String())))', True), ("ruby", "token = Digest::MD5.hexdigest(Time.now.to_s)", True), ("cs", "var token = Convert.ToBase64String(BitConverter.GetBytes(DateTime.Now.Ticks));", False),
])
def test_token_from_the_clock(lang, line, bad):
    assert bool([i for i in check_code(line, lang=lang).issues if i.key == "clocktoken"]) is bad


def test_tokens_tried_one_by_one():
    row = '203.0.113.9 - - [10/Jan/2028:03:14:{:02d} +0900] "GET {} HTTP/1.1" {} 312 "-" "x"'
    tries = [row.format(n, f"/reset?token=6d23f1{n:03x}", 404) for n in range(14)]
    found = next(f for f in analyze_log("\n".join([*tries, row.format(20, "/reset?token=6d23f1fff", 200)])).findings if "맞혀" in f.title)
    assert found.verdict == "통했을 가능성 큼" and "15행" in found.why
    inside = [row.format(n, f"/invite/ab{n:03x}", 410) for n in range(14)]
    assert any("맞혀" in f.title and f.verdict == "막힌 것으로 보임" for f in analyze_log("\n".join(inside)).findings)
    same = [row.format(n, "/reset?token=6d23f1", 404) for n in range(14)]
    assert not any("맞혀" in f.title for f in analyze_log("\n".join(same)).findings)


@pytest.mark.parametrize("text, count", [
    ('SecRule REMOTE_ADDR "@ipMatch ::1" "id:1,pass,chain"\nSecRule REQUEST_LINE "@rx ^GET" "chain"\nSecRule ARGS "@rx x" "ctl:ruleRemoveByTag=OWASP_CRS"', 0),
    ('SecRule REMOTE_ADDR "@ipMatch ::1" "id:1,pass"\nSecRule REQUEST_URI "@beginsWith /a" "id:2,pass,ctl:ruleRemoveByTag=OWASP_CRS"', 1),
])
def test_waf_conditions_before(text, count):
    assert len(check_code(text, lang="conf").issues) == count
