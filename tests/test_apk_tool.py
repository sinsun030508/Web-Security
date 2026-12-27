"""받은 앱 살펴보기와, 내려받은 프로그램을 확인하지 않고 실행하는 코드 찾기."""

import base64
import struct
from io import BytesIO

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.apk_read import Box, pack, read_apk
from lab.apk_tool import A, BOOT, OPEN, look_app, main, make_apk, sample_bad, sample_good
from lab.app import create_app
from lab.axml_read import NAMES, Ref, Table, read_axml, write_axml
from lab.case_study121 import funeral
from lab.code_base import HELP
from lab.code_check import check_code

EYES = ("service", ".Eyes", A + "BIND_ACCESSIBILITY_SERVICE", ["android.accessibilityservice.AccessibilityService"], [])


def titles(data, name="a.apk"):
    return {f.title: f.severity for f in look_app(data, name).findings}


def test_samples():
    got = titles(sample_bad())
    assert got["앱 안에 다른 앱이 들어 있음"] == got["온 문자를 읽어 밖으로 보낼 수 있는 앱"] == "높음" and got["시험용 열쇠로 서명한 앱"] == "중간"
    assert titles(sample_good()) == {}


def test_reading():
    app = read_apk(sample_good())
    assert (app.package, app.label, app.version, app.low, app.target) == ("example.library.books", "마을 도서관", "3.2", 24, 35)
    assert list(app.permissions) == [A + "INTERNET", A + "CAMERA", A + "POST_NOTIFICATIONS"]
    assert app.parts[0].name == "example.library.books.MainActivity" and app.parts[0].exported is True and app.flags["allowBackup"] is False
    assert [how for how, _cert in app.signers] == ["v2"]
    inner = read_apk(base64.b64decode(funeral())).inner
    assert inner[0][0] == "assets/notice.dat" and inner[0][1].package == "com.phone.manager.example"


def test_names_come_from_numbers():
    """글자를 바꿔 적어도 안드로이드처럼 번호로 읽는다."""
    data = write_axml(("manifest", {"package": "a.b"}, [("application", {"debuggable": True}, [])]))
    fake = data.replace("debuggable".encode("utf-16-le"), "xxxxxxxxxx".encode("utf-16-le"))
    assert fake != data and read_axml(fake).all("application")[0].get("debuggable") is True
    assert len(set(NAMES.values())) == len(NAMES)


def config(language=b""):
    return struct.pack("<I", 28) + (b"\0" * 4 + language).ljust(24, b"\0")


def table(rows):
    """앱의 이름 하나를 말마다 적은 resources.arsc."""
    texts = b"".join(struct.pack("<H", len(t)) + t.encode("utf-16-le") + b"\0\0" for _l, t in rows)
    where, at = [], 0
    for _l, t in rows:
        where.append(at)
        at += 4 + len(t) * 2
    texts += b"\0" * (-len(texts) % 4)
    pool = struct.pack("<HHIIIIII", 1, 28, 28 + 4 * len(rows) + len(texts), len(rows), 0, 0, 28 + 4 * len(rows), 0) + struct.pack(f"<{len(rows)}I", *where) + texts
    types = b""
    for i, (language, _t) in enumerate(rows):
        body = config(language) + struct.pack("<I", 0) + struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, 3, i)
        types += struct.pack("<HHIBBHII", 0x0201, 48, 20 + len(body), 1, 0, 0, 1, 52) + body
    package = struct.pack("<HHII", 0x0200, 288, 288 + len(types), 0x7F) + b"\0" * 276 + types
    return struct.pack("<HHII", 2, 12, 12 + len(pool) + len(package), 1) + pool + package


def test_label_in_two_languages():
    t = Table(table([(b"", "Library"), (b"ko", "도서관"), (b"fr", "Livres")]))
    assert t.find(Ref(0x7F010000)) == "Library" and t.find(Ref(0x7F010000), "ko") == "도서관" and t.find(Ref(0x7F010001)) is None
    assert Table(table([(b"fr", "Livres")])).find(Ref(0x7F010000)) == "Livres"


@pytest.mark.parametrize("data, title, severity", [
    (make_apk("a.b", "도우미", ("INTERNET", "READ_SMS"), (OPEN, EYES)), "화면을 읽고 대신 누를 수 있는 앱(접근성 서비스)", "높음"),
    (make_apk("a.b", "비밀번호 상자", (), (OPEN, EYES)), "화면을 읽고 대신 누를 수 있는 앱(접근성 서비스)", "중간"),
    (make_apk("a.b", "전화", ("PROCESS_OUTGOING_CALLS",), (OPEN,)), "거는 전화를 다른 번호로 돌릴 수 있는 앱", "높음"),
    (make_apk("a.b", "문자", ("INTERNET", "RECEIVE_SMS"), (OPEN, ("receiver", ".Sms", A + "BROADCAST_SMS", ["android.provider.Telephony.SMS_DELIVER"], []))), "문자를 읽는 앱(문자 앱으로 쓰려는 앱)", "낮음"),
    (make_apk("a.b", "관리", ("INTERNET", "RECEIVE_SMS"), (BOOT,)), "앱 목록에 보이지 않으면서 저절로 시작하는 앱", "높음"),
    (make_apk("a.b", "달력", (), (OPEN,), signer=""), "서명이 없거나 읽지 못함", "중간"),
    (make_apk("a.b", "달력", (), (OPEN,), target=22), "권한을 묻지 않고 받아 가는 옛 방식의 앱", "중간"),
    (make_apk("a.b", "달력", (), (OPEN,), flags={"debuggable": True}), "안을 들여다볼 수 있게 열어 둔 앱", "중간"),
    (make_apk("a.b", "달력", (), (OPEN,), files={"assets/x.bin": b"dex\n035\0"}), "코드가 다른 이름이나 자리에 들어 있음", "중간"),
])
def test_finds(data, title, severity):
    assert titles(data).get(title) == severity


def test_file_made_to_stop_scanners():
    data = bytearray(sample_good())
    at = data.rindex(b"AndroidManifest.xml") - 46
    data[at + 8] |= 1  # 암호를 건 것처럼
    assert "검사하는 프로그램이 읽지 못하게 꾸민 파일" in titles(bytes(data)) and read_apk(bytes(data)).package == "example.library.books"
    plain = pack({"AndroidManifest.xml": b"x"})
    assert Box(plain).read("AndroidManifest.xml") == b"x" and Box(plain).read("없음") == b""


def test_bundle_and_command(tmp_path, capsys):
    bundle = pack({"base.apk": sample_good(), "split_config.ko.apk": b"PK"})
    looked = look_app(bundle, "a.apks")
    assert ("묶음", "앱 조각 2개 가운데 본체를 봄") in looked.facts
    (tmp_path / "a.apk").write_bytes(sample_bad())
    (tmp_path / "b.apk").write_bytes(b"PK")
    assert main([str(tmp_path / "a.apk"), str(tmp_path / "b.apk"), str(tmp_path / "c.apk")]) == 0
    said = capsys.readouterr().out
    assert "[높음] 앱 안에 다른 앱이 들어 있음" in said and said.count("읽지 못했습니다") == 2


@pytest.mark.parametrize("data", [b"", b"PK\x03\x04", sample_good()[:600], pack({"a.txt": b"1"}), pack({"AndroidManifest.xml": b""}), pack({"AndroidManifest.xml": b"\x03\0\x08\0" + b"\xff" * 40}), pack({"base.apk": b"PK"})])
def test_broken(data):
    with pytest.raises(ValueError):
        look_app(data)


def test_routes():
    box = base64.b64encode(sample_bad()).decode()
    assert tool_for_text(box) == tool_for_text(funeral()) == "apk_tool" and tool_for_file("a.apk", sample_good()) == "apk_tool"
    client = create_app(progress_path=None).test_client()
    assert "python -m lab.apk_tool" in client.get("/tools/apk").text
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    assert "sev-높음" in client.post("/tools/apk", data={"csrf_token": "t", "file": (BytesIO(sample_bad()), "청첩장.apk")}).text
    assert "안전하다는 뜻은 아닙니다" in client.post("/tools/apk", data={"csrf_token": "t", "sample": "good"}).text
    assert "앱 파일(.apk)을 고르거나" in client.post("/tools/apk", data={"csrf_token": "t", "text": "안녕"}).text


RUNS = {
    "python": 'def up(url):\n    path = "/opt/a/new"\n    with open(path, "wb") as f:\n        f.write(requests.get(url).content)\n    subprocess.run([path, "--install"])\n',
    "js": "async function up(url) {\n  const res = await fetch(url);\n  fs.writeFileSync(target, Buffer.from(await res.arrayBuffer()));\n  execFile(target, ['/S']);\n}\n",
    "php": "<?php\nfunction up($url) {\n  file_put_contents($path, file_get_contents($url));\n  exec('php ' . escapeshellarg($path));\n}\n",
    "ruby": "def up(url)\n  File.binwrite(path, URI.open(url).read)\n  system(path, '--install')\nend\n",
    "go": "func up(url string) error {\n\tres, err := http.Get(url)\n\tf, err := os.Create(path)\n\tio.Copy(f, res.Body)\n\treturn exec.Command(path, \"--install\").Run()\n}\n",
    "java": "void up(URL url) throws IOException {\n    try (InputStream in = url.openStream()) {\n        Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);\n    }\n    new ProcessBuilder(target.toString()).start();\n}\n",
    "kotlin": "fun up(url: URL) {\n    target.writeBytes(url.readBytes())\n    ProcessBuilder(target.path).start()\n}\n",
    "cs": "async Task Up(string url)\n{\n    await File.WriteAllBytesAsync(path, await http.GetByteArrayAsync(url));\n    Process.Start(path);\n}\n",
    "rust": "fn up(url: &str) -> Result<()> {\n    let bytes = reqwest::blocking::get(url)?.bytes()?;\n    fs::write(&path, &bytes)?;\n    Command::new(&path).arg(\"--install\").spawn()?;\n    Ok(())\n}\n",
}


@pytest.mark.parametrize("lang", RUNS)
def test_code(lang):
    assert "fetchrun" in [i.key for i in check_code(RUNS[lang], lang=lang).issues]


@pytest.mark.parametrize("code", [
    RUNS["python"].replace("    subprocess", "    check_sha256(path)\n    subprocess"),
    RUNS["python"].replace('[path, "--install"]', '["unzip", "-o", path]'),  # 자료로 넘기는 것은 실행이 아니다
    RUNS["python"].replace("requests.get(url).content", "made"),
])
def test_code_quiet(code):
    assert "fetchrun" not in [i.key for i in check_code(code, lang="python").issues]


def test_help_examples_are_quiet():
    for lang, good in HELP["fetchrun"][4].items():
        assert "fetchrun" not in [i.key for i in check_code(good, lang=lang).issues]


def test_swift_host_name_is_not_a_check():
    code = 'func urlSession(_ s: URLSession, didReceive c: URLAuthenticationChallenge, completionHandler: Done) {\n    guard c.protectionSpace.host == "HOST" else { return }\n    completionHandler(.useCredential, URLCredential(trust: c.protectionSpace.serverTrust!))\n}\n'
    assert [i.line for i in check_code(code.replace("HOST", "api.shop.example"), lang="swift").issues if i.key == "tls"] == [3]
    assert not [i for i in check_code(code.replace("HOST", "localhost"), lang="swift").issues if i.key == "tls"]
