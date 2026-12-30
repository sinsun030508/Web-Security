"""로그인 없이 오간 파일(TFTP, 익명 FTP, rsync)과 정해진 이름의 임시 파일."""

import shutil
import struct
import subprocess

import pytest
from test_pcap_auto import A, B, pcap, udp
from test_pcap_db import FAR, names, talk

from lab.code_base import HELP
from lab.code_check import check_code
from lab.pcap_auto import analyze, read_packets
from lab.pcap_share import read_tftp

OUT, SECRET, PUT, GUESS = "TFTP로 파일이 로그인 없이 나감", "비밀 값이 들었을 만한 파일이 TFTP로 나감", "TFTP로 서버에 파일을 올림", "TFTP에서 파일 이름을 맞혀 봄"
FTP, FTP_UP, RSYNC, RSYNC_UP = "로그인 없이 열린 FTP", "아무나 파일을 올리는 익명 FTP", "비밀번호 없이 열린 rsync", "비밀번호 없이 열린 rsync에 파일을 올림"


def get(name, *sizes, port=5000, who=A, options=b"", kind=1):
    """진짜 dnsmasq처럼 새 포트에서 답하는 TFTP 대화."""
    rows = [udp(who, port, B, 69, struct.pack("!H", kind) + name.encode() + b"\0octet\0")]
    if options:
        rows.append(udp(B, 40000, who, port, b"\0\6" + options))
    for no, size in enumerate(sizes, 1):
        data, answer = struct.pack("!HH", 3, no) + b"s" * size, struct.pack("!HH", 4, no)
        there, back = ((who, port, B, 40000), (B, 40000, who, port)) if kind == 2 else ((B, 40000, who, port), (who, port, B, 40000))
        rows += [udp(*there, data), udp(*back, answer)]
    return rows


def refuse(name, port, who=A):
    return [udp(who, port, B, 69, b"\0\1" + name.encode() + b"\0octet\0"), udp(B, 40000, who, port, b"\0\5\0\1File not found\0")]


def look(rows):
    return {f.title: (f.severity, f.evidence) for f in analyze(pcap(rows)).findings}


def test_tftp_reads():
    assert look(get("pxelinux.0", 512, 512, 100)) == {OUT: ("낮음", ["pxelinux.0  1,124바이트"])}
    assert look(get("menu.pdf", 512)) == {OUT: ("중간", ["menu.pdf  512바이트 (끝나기 전에 캡처가 끝남)"])}
    assert look(get("sw1-running-config", 23)) == {SECRET: ("높음", ["sw1-running-config  23바이트"])}
    assert look(get("/etc/passwd", 23))[SECRET][0] == "높음" and look(get("grub/grub.cfg", 23))[OUT][0] == "낮음"
    assert look(get("pxelinux.0", 23, who=FAR))[OUT][0] == "높음"
    assert look(get("a.bin", 1428, 10, options=b"blksize\0001428\0"))[OUT][1] == ["a.bin  1,438바이트"]
    assert look(get("up.cfg", 187, kind=2)) == {PUT: ("중간", ["up.cfg  187바이트"])}


def test_tftp_details():
    again = get("a.bin", 512, 100)
    again.insert(4, again[1])  # 다시 보낸 덩어리는 두 번 세지 않는다
    assert look(again)[OUT][1] == ["a.bin  612바이트"]
    packets, _ = read_packets(pcap([again[0], again[0], *again[1:]]))
    assert [(i.name, i.size, i.ended) for i in read_tftp(packets)] == [("a.bin", 612, True)]
    for odd in (b"\0\1", b"\0\1\0\0\0", b"\0\1a", b"\0\1a\0b\0", b"\0\6", b"\0\6blksize\0", b"\0\3", b"\0\5"):
        assert look([udp(A, 5000, B, 69, odd), udp(B, 40000, A, 5000, odd)]) == {}


def test_guessing_names():
    rows = [r for n in range(9) for r in refuse(f"try{n}.cfg", 5000 + n)]
    assert look(rows)[GUESS][0] == "중간" and look(rows[:10]) == {}
    assert look([r for n in range(9) for r in refuse(f"pxelinux.cfg/{n:08X}", 5000 + n)]) == {}  # 부팅하는 기계의 보통 모습


HELLO, LOGIN, YES = b"220 (vsFTPd 3.0.5)\r\n", b"USER anonymous\r\n", b"331 Please specify the password.\r\n"


def ftp(*more, name=LOGIN, ok=b"230 Login successful.\r\n"):
    return [(b"", HELLO), (name, YES), (b"PASS ftp@example.com\r\n", ok), *more]


def test_ftp():
    down = (b"RETR menu.pdf\r\n", b"150 Opening\r\n226 Transfer complete.\r\n")
    assert names(ftp(), 21) == names(ftp(down), 21) == {FTP: "중간"} and names(ftp(down), 21, FAR) == {FTP: "높음"}
    assert names(ftp((b"STOR a.txt\r\n", b"150 Ok to send data.\r\n226 Transfer complete.\r\n")), 21) == {FTP_UP: "높음"}
    assert names(ftp((b"STOR a.txt\r\n", b"550 Permission denied.\r\n")), 21) == {FTP: "중간"}
    assert names(ftp(ok=b"530 Login incorrect.\r\n"), 21) == {}
    assert names(ftp(name=b"USER kim\r\n"), 21) == {"FTP 비밀번호가 암호화 없이 전송됨": "높음"}


def test_rsync():
    hello, ok = b"@RSYNCD: 31.0 sha512 md5\n", b"@RSYNCD: OK\n"
    down, up = b"--server\0--sender\0-lr\0.\0backup/\0\0", b"--server\0-lr\0.\0site/\0\0"
    assert names([(hello, hello), (b"backup\n", ok), (down, b"x" * 900)], 873) == {RSYNC: "중간"} and names([(hello, hello), (b"site\n", ok), (up, b"")], 873) == {RSYNC_UP: "높음"}
    assert names([(hello, hello), (b"locked\n", b"@RSYNCD: AUTHREQD abc\n"), (b"kim xyz\n", ok), (down, b"")], 873) == {} == names([(hello, hello), (b"\n", b"backup\n@RSYNCD: EXIT\n")], 873)


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark가 읽는 것과 견준다")
def test_tshark_reads_the_same(tmp_path):
    path = tmp_path / "a.pcap"
    path.write_bytes(pcap(get("menu.pdf", 512, 100)))
    out = subprocess.run(["tshark", "-r", path, "-T", "fields", "-e", "tftp.source_file", "-e", "tftp.block"], capture_output=True, text=True, timeout=60).stdout.split("\n")
    assert out[0].startswith("menu.pdf") and [r.split("\t")[1] for r in out[1:5]] == ["1", "1", "2", "2"]


def lines(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "tmpname"]


@pytest.mark.parametrize("lang, code", [
    ("python", 'with open("/tmp/a.csv", "w") as f:\n    f.write(x)'), ("python", 'Path("/tmp/a.csv").write_text(x)'), ("python", "name = tempfile.mktemp()"), ("js", 'fs.writeFileSync("/tmp/a.csv", x);'), ("php", "<?php file_put_contents('/tmp/a.csv', $x);"),
    ("php", "<?php file_put_contents(sys_get_temp_dir() . '/a.csv', $x);"), ("java", 'var w = new FileWriter("/tmp/a.csv");'), ("java", 'Files.writeString(Path.of("/tmp/a.csv"), x);'), ("kotlin", 'File("/tmp/a.csv").writeText(x)'), ("go", 'out, err := os.Create("/tmp/a.csv")'),
    ("ruby", 'File.write("/tmp/a.csv", x)'), ("c", 'FILE *f = fopen("/tmp/a.csv", "w");'), ("c", "char *p = tmpnam(NULL);"), ("rust", 'let f = File::create("/tmp/a.csv")?;'),
])
def test_fixed_names(lang, code):
    assert len(lines(code, lang)) == 1


@pytest.mark.parametrize("lang, code", [
    ("python", 'with open("/tmp/a.csv") as f:\n    x = f.read()'), ("python", 'with open(f"/tmp/{name}", "w") as f:\n    pass'), ("python", "# open('/tmp/a', 'w')"), ("python", "name = tempfile.mktemp(dir=mine)"), ("python", 'with open("/tmp/mine/a.csv", "w") as f:\n    pass'),
    ("js", "fs.writeFileSync(path.join(folder, 'a.csv'), x);"), ("c", 'FILE *f = fopen("/tmp/a.csv", "r");'), ("c", 'int f = mkstemp(path);'), ("c", 'FILE *f = fopen("/tmp/a.csv", "wx");'), *HELP["tmpname"][4].items(),
])
def test_made_by_the_system(lang, code):
    assert lines(code, lang) == []
