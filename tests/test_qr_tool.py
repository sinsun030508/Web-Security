"""QR 코드 살펴보기와 인증 열쇠를 바깥 QR 서비스에 보내는 코드 검사를 확인한다. 칸의 표는 진짜 segno 1.6으로 만든 것이다."""

import random
import struct
import time
import zlib

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.code_base import HELP
from lab.code_check import check_code
from lab.qr_read import mend, read_grid, read_png, read_qr
from lab.qr_tool import DRAWN, SAMPLE_WIFI, crc16, draw, is_qr_text, look_image, look_text

DRAWN_BY_SEGNO = [
    ("https://a.example/", 2, 25, "1fcc57f824ea0dd36976eb60bb741c5d82a020ff555fc02e200c4ad6895a5a59fbcc7757b091343a612d75b1e74493477bb71fecdf200ac88ff0554609ae237407f3ba634b5d4ecee0a7ae1fc35c9"),
    ("0123456789012345678901234567890123456789", 2, 25, "1fcff7f8200a0dd23d76ebc4bb74e45d82ee20ff555fc03f400c4b96878b1c49187ca4b6ceadee5e09349ad46bcec20d0e2799701fb00ce887f03d5e083a3374e7feba1e365d6872e0aed8dfc35eb"),
    ("HELLO WORLD $1/2", 2, 25, "1fcfb7f82ce20dd32176e934bb74425d82c6a0ff555fc03a8001e4a62c5aebee3e6f5da26cbaed498bf400351ddeb8ca0e77d95adf500da8f7f48d5a0b722575fff0ba6c9cdd0c2ba08b707fcf859"),
    ("안녕하세요 " * 30, 17, 85, "1fdf0567c99f9f12626d7f820e99b955b5b40109320dd4d13970dc585ce4e7176e984a2d8b6363008694bb7456023f3abbbf766645d829870289ddcc8e4f4d20ff555555555555555555fc0066c823292f63197960"
     "146dc877fcecedf8d9db25b5926fbe27a629ccc4d85353393124a8a40bc7078fae5b25872da9c8096d6aa16dbc76a5eccee78999b9894f3ad116b6a77960e7b6b9529720e96129571b0af0672564a1b5b24d690952"
     "84ed826f64e4f548998486c85912d0a12011cf4ef0d17a04f8ede5e5bbb73bcb8830755531918ca9e986ec5f87f68a6e6cc38d8891105edf2aa3232e9cc4cf1125d10ecb1515229cdf7a7924b7deb892838b918633"
     "dd7b2a932ece4e3d8d9f5821b11aeb7a783eccce512f3834586a8a9b9c7c74be3a4f5d32fada51b69694a9ff490e7fcece5f98585f6e8b047f8b6b6a8e14748bf55f571d56969d71707d7aa2d53e235a4b229797a3"
     "85feb9b9fe4685f98d4ff9fd7a95d612127474d6d67418a5b0be5d5e23787873845c6b8179088f3e9612a9aef0a30ae62e3ed898b4c2c5f58c4a3273c46c6dc49b1356411172780ffffb91a522d35941391200006c"
     "c2c049ae6f64e79cd8db27d550fe8e31a3b78ceceac076e37374dbbbb7c7c77989534b050d252481696bb9def1a25ae4e4c885859888cca9b23f36b777474762fd2a2d21e1696f470709c334651f9a34b4fb597968"
     "9ce183b4c4786be7d4d76e343830998727346d6d6553b4a66a9dade5478787d5b37462241ea88d216162ca1f68759fa0e2df99899fea8b394c8e27278ec6c688bd461a9d77a72577bff570a2cb4fa355d3a2640123"
     "9dfb2c15f66f4ffd9d8bfb49bc6e7d63322346cee4a736f5139937fbd4387f2e920094ba2a525a10968c6d95e6b3ebfe7e9a49589259088f4408726f2cec77a26f4cd94e7616bff87070f8d40571aa4b4db59587a5"
     "e366e485ee86bc6c7c8e9ad8bf3f36a2632b4eccc4ed10a8689b1a1d9078581f0537a28492ebf65617926cb68687174e0adb999cbe5a1461f49262633c6c4c3d5b104f47ca7b45f370f6fb87d30f205d5cb64656ba"
     "5a444232bee6ed29d9999910e2d3a4d23270ec0e18e755b2bd887352df81b1579557d76dd53d3be9109149053f931fa7af7f94989f400973328927028ecced8cff6aabad41725547b7bd7209289fa3353d6358d8a2"
     "97423f3dfc64e5f7cbc9f2ba2272c0662224eccccb25d68a7e81a191a78585bbe09d42fc11af29b1797a59fd8f7127c8eced19d9cc9"),
    ("漢字点茗", 1, 21, "1fc57f825a0dd1976e92bb75d5d823a0ff55fc03e00678d0489d1852c3b94f29a5be5008297f4d1a0886174b93baae35d49e2083f3fc8af"),
]
PAY = "00020101021229300012D156000000000510A93FO3230Q31280012D15600000001030812345678520441115802CN5914BEST TRANSPORT6007BEIJING64200002ZH0104最佳运输0202北京540523.7253031565502016233030412340603***0708A60086670902ME91320016A0112233449988770708123456786304A13A"  # EMVCo 명세의 예


def grid_of(side, number):
    bits = f"{int(number, 16):0{side * side}b}"
    return [[int(b) for b in bits[r * side:(r + 1) * side]] for r in range(side)]


def png(pixels, wide, high, color=0, depth=8, kinds=(0,)):
    """줄마다 다른 거르개를 쓴 PNG."""
    step = max(1, {0: 1, 2: 3, 6: 4}[color] * depth // 8)
    size, raw, before = len(pixels) // high, b"", None
    for y in range(high):
        line, before = pixels[y * size:(y + 1) * size], before or bytes(size)
        kind = kinds[y % len(kinds)]
        done = bytearray()
        for i, v in enumerate(line):
            a, b, c = line[i - step] if i >= step else 0, before[i], before[i - step] if i >= step else 0
            p = min((abs(b - c), 0, a), (abs(a - c), 1, b), (abs(a + b - 2 * c), 2, c))[2]
            done.append(v - (0, a, b, (a + b) // 2, p)[kind] & 255)
        raw += bytes([kind]) + bytes(done)
        before = line

    def part(name, data):
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
    return b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", wide, high, depth, color, 0, 0, 0)) + part(b"IDAT", zlib.compress(raw)) + part(b"IEND", b"")


@pytest.mark.parametrize("text, version, side, number", DRAWN_BY_SEGNO)
def test_reads_what_segno_drew(text, version, side, number):
    grid = grid_of(side, number)
    code = read_grid(grid)
    assert (code.text, code.version, code.mended) == (text, version, 0)
    pick = random.Random(7)
    for _ in range(2):  # 몇 칸이 망가져도 읽는다
        r, c = pick.randrange(9, side - 9), pick.randrange(9, side)
        grid[r][c] ^= 1
    assert read_grid(grid).text == text


def test_mend():
    words = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17, 196, 35, 39, 119, 235, 215, 231, 226, 93, 23]  # 널리 알려진 HELLO WORLD의 예
    assert mend(words, 10) == (words[:16], 0)
    for wrong in ((0, 5, 9, 15, 25), (3,), (24, 25)):
        broken = [w ^ 85 if i in wrong else w for i, w in enumerate(words)]
        assert mend(broken, 10) == (words[:16], len(wrong))
    assert mend([w ^ 85 if i < 9 else w for i, w in enumerate(words)], 10) is None


@pytest.mark.parametrize("color, kinds", [(0, (0, 1, 2, 3, 4)), (2, (4, 1)), (6, (3, 2, 4))])
def test_png_kinds(color, kinds):
    wide, high, light = read_png(draw("login", 3))
    pixels = {0: light, 2: b"".join(bytes([v] * 3) for v in light), 6: b"".join(bytes([v, v, v, 255]) for v in light)}[color]
    data = png(pixels, wide, high, color, kinds=kinds)
    assert read_png(data) == (wide, high, light) and read_qr(data)[0].text.startswith("tg://login")


def test_turned_and_inverted():
    wide, high, light = read_png(draw("park", 4))
    turned = b"".join(light[x::wide][::-1] for x in range(wide))
    for pixels in (turned, bytes(255 - v for v in light), light[::-1]):
        assert read_qr(png(pixels, wide, high))[0].text.startswith("https://parking")


def test_two_in_one_picture():
    wide, high, a = read_png(draw("park", 3))
    b = read_png(draw("login", 3))[2]
    assert len(look_image(png(a + b, wide, high * 2))) == 2


@pytest.mark.parametrize("data", [b"", b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", draw("park")[:200], png(bytes([255]) * 10_000, 100, 100), b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sIIBBBBB", 13, b"IHDR", 60_000, 60_000, 8, 6, 0, 0, 0) + b"0000" + struct.pack(">I4s", 1, b"IDAT") + b"0" + b"0000"])
def test_wrong_picture(data):
    with pytest.raises(ValueError):
        look_image(data)


def test_noise_is_quick():
    pick = random.Random(3)
    start = time.perf_counter()
    assert read_qr(png(bytes(pick.choice((0, 255)) for _ in range(600 * 600)), 600, 600)) == []
    assert time.perf_counter() - start < 8


@pytest.mark.parametrize("text, kind, severity", [
    ("tg://login?token=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", "로그인을 허락하는 표", "높음"), ("https://discord.com/ra/AbCdEfGhIjKlMnOpQrStUvWx", "웹 주소", "중간"), ("https://a.example/x.apk", "웹 주소", "높음"), (SAMPLE_WIFI, "와이파이", "중간"),
    ("WIFI:S:free;;", "와이파이", "중간"), ("otpauth://totp/Shop:kim@a.example?secret=JBSWY3DPEHPK3PXP", "인증 앱의 열쇠", "높음"), ("FIDO:/" + "1234567" * 20, "패스키로 다른 컴퓨터에 로그인", "중간"), ("tel:*21*01012345678%23", "전화 걸기", "중간"),
    ("bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", "비트코인 보내기", "높음"), ("LPA:1$smdp.example$ABCD-1", "eSIM 설치", "중간"), ("BEGIN:VCARD\nFN:은행\nTEL:010\nEND:VCARD", "연락처나 일정", "낮음"), (PAY[:-1] + "B", "결제(EMVCo)", "중간"), ("글\u202e자", "글", "높음"),
])
def test_what_it_does(text, kind, severity):
    looked = look_text(text)
    assert looked.kind == kind and looked.findings[0].severity == severity


@pytest.mark.parametrize("text", ["https://shop.example/menu", "안녕하세요", PAY, "WIFI:T:WPA;S:a;;", "tel:02-123-4567", "https://a.example/articles/how-to-link-devices"])
def test_ordinary_text(text):
    assert not [f for f in look_text(text).findings if f.severity == "높음"] and (text.startswith("WIFI") or not look_text(text).findings)


def test_crc():
    assert crc16(PAY[:-4]) == "A13A" and crc16("123456789") == "29B1"


def test_secrets_are_covered():
    shown = "".join(str(look_text(t)) for t in ("tg://login?token=AQIDBAUGBwgJCgsMDQ4PEBES", "WIFI:T:WPA;S:a;P:latte12345;;", "otpauth://totp/kim@a.example?secret=JBSWY3DPEHPK3PXP", "LPA:1$smdp.example$ABCD-1"))
    assert not [s for s in ("AQIDBAUG", "latte12345", "JBSWY3DP", "ABCD-1", "kim@") if s in shown]


def test_known_by_any_tool():
    for text in ("tg://login?token=AQIDBAUGBwgJCgsMDQ4PEBES", SAMPLE_WIFI, "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP", PAY):
        assert tool_for_text(text) == "qr_tool"
    assert not is_qr_text("https://a.example/login?token=aaaaaaaaaaaaaaaaaaaa") and not is_qr_text("postgres://a:b@db.example/session")


def test_screen():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/qr").status_code == 200
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    for name in DRAWN:
        assert "sev-높음" in client.post("/tools/qr", data={"csrf_token": "t", "sample": name}).text
    assert "몇 분이면 풀리는" in client.post("/tools/qr", data={"csrf_token": "t", "sample": "wifi"}).text


def services(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.title == HELP["qrservice"][0]]


@pytest.mark.parametrize("lang, code, lines", [
    ("js", "const uri = `otpauth://totp/a?secret=${s}`;\nconst p = 'https://chart.googleapis.com/chart?cht=qr&chl=' + encodeURIComponent(uri);", [2]), ("php", "<?php\n$u = urlencode('otpauth://totp/'.$name.'?secret='.$secret);\nreturn \"https://api.qrserver.com/v1/create-qr-code/?data=$u\";", [3]),
    ("python", "url = totp.provisioning_uri(name)\npicture = 'https://quickchart.io/qr?text=' + quote(url)", [2]),
])
def test_key_to_other_server(lang, code, lines):
    assert services(code, lang) == lines


@pytest.mark.parametrize("lang, code", [*HELP["qrservice"][4].items(), ("js", "const p = 'https://api.qrserver.com/v1/create-qr-code/?data=' + encodeURIComponent(pageUrl);"), ("js", "// https://api.qrserver.com/v1/create-qr-code/ otpauth://")])
def test_drawn_inside(lang, code):
    assert services(code, lang) == []
