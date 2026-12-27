"""SMB, RDP, VNC. 같은 판정을 진짜 삼바, x11vnc, xrdp의 통신에서도 확인했다."""

import random

import pytest
from test_pcap_db import FAR, names, talk

from lab.pcap_auto import analyze, as_text

INSIDE = "10.0.0.5"


def smb2(kind, body, reply=False, status=0, number=1):
    message = b"\xfeSMB" + (64).to_bytes(2, "little") + bytes(2) + status.to_bytes(4, "little") + kind.to_bytes(2, "little") + bytes(2) + int(reply).to_bytes(4, "little") + bytes(4) + number.to_bytes(8, "little")
    message = message.ljust(64, b"\0") + body
    return len(message).to_bytes(4, "big") + message


def hello(mode, dialect=0x311):
    return smb2(0, (65).to_bytes(2, "little") + mode.to_bytes(2, "little") + dialect.to_bytes(2, "little") + bytes(60), True)


def login(size, user="kim"):
    name = user.encode("utf-16-le")
    head = b"NTLMSSP\0\3\0\0\0" + bytes(8) + size.to_bytes(2, "little") * 2 + bytes(4) + bytes(8) + len(name).to_bytes(2, "little") * 2 + (88).to_bytes(4, "little")
    return smb2(1, bytes(24) + head.ljust(88, b"\0") + name + b"\x5a" * size)


def joined(flags, share, status=0):
    path = f"\\\\nas\\{share}".encode("utf-16-le")
    asked = smb2(3, (9).to_bytes(2, "little") + bytes(2) + (72).to_bytes(2, "little") + len(path).to_bytes(2, "little") + path, number=3)
    return [(login(0, ""), smb2(1, (9).to_bytes(2, "little") + flags.to_bytes(2, "little") + bytes(4), True)), (asked, smb2(3, bytes(16), True, status, 3))]


OPEN, SIGN, V1, OUT, OLD = "비밀번호 없이 열린 공유 폴더", "파일 공유가 서명을 꼭 요구하지 않음", "옛 방식의 윈도우 로그인(NTLM 1판)", "윈도우 로그인이 인터넷으로 나감", "옛 파일 공유(SMB 1판)를 씀"


def test_smb():
    start = smb2(0, bytes(36))
    assert names([(start, hello(1))], 445, INSIDE) == {SIGN: "낮음"} and names([(start, hello(3))], 445, INSIDE) == names([(start, hello(1, 0x2FF))], 445, INSIDE) == {}
    assert names([(login(24), hello(3))], 445, INSIDE) == {V1: "높음"} and names([(login(300), hello(3))], 445, INSIDE) == {}
    assert names(joined(1, "scan"), 445, INSIDE) == {OPEN: "중간"} and names(joined(1, "scan"), 445, FAR) == names(joined(2, "C$"), 445, INSIDE) == {OPEN: "높음"}
    assert names(joined(0, "scan"), 445, INSIDE) == names(joined(1, "IPC$"), 445, INSIDE) == names(joined(1, "scan", 0xC0000022), 445, INSIDE) == {}
    old = b"\xffSMB\x72" + bytes(4) + b"\x88" + bytes(22) + b"\x11\x05\0" + bytes(40)
    asked = b"\xffSMB\x72" + bytes(40)
    assert names([(len(asked).to_bytes(4, "big") + asked, len(old).to_bytes(4, "big") + old)], 445, INSIDE) == {OLD: "높음"}


def test_login_leaves_the_office():
    from test_pcap_auto import pcap, tcp
    data = login(300)
    packets = [tcp(INSIDE, 50000, FAR, 445, 2, 99), tcp(FAR, 445, INSIDE, 50000, 18, 899), tcp(INSIDE, 50000, FAR, 445, 24, 100, data), tcp(FAR, 445, INSIDE, 50000, 24, 900, hello(3))]
    assert OUT in {f.title for f in analyze(pcap(packets)).findings}


def rdp(answer):
    ask = b"\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\3\0\0\0"
    return ask, answer


@pytest.mark.parametrize("answer,found", [
    (b"\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\1\x08\0\1\0\0\0", {"RDP가 로그인 전에 화면을 염": "낮음"}), (b"\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\1\x08\0\2\0\0\0", {}),
    (b"\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\1\x08\0\0\0\0\0", {"RDP가 옛 암호화를 씀": "중간"}), (b"\3\0\0\x0b\x06\xd0\0\0\x12\x34\0" + b"\3\0\0\x0bmore", {"RDP가 옛 암호화를 씀": "중간"}),
    (b"\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\3\1\x08\0\5\0\0\0", {}),
])
def test_rdp(answer, found):
    assert names([rdp(answer)], 3389, INSIDE) == found
    outside = names([rdp(answer)], 3389, FAR)
    assert ("인터넷에서 원격 데스크톱(RDP)에 연결됨" in outside) == (answer[11:19] != b"\3\1\x08\0\5\0\0\0")


def test_vnc():
    free, coded = "비밀번호 없이 열린 VNC", "VNC 화면이 암호화 없이 전송됨"
    def say(kinds, picked, result=b"\0\0\0\0"):
        return names([(b"RFB 003.008\n", b"RFB 003.008\n"), (b"", bytes([len(kinds), *kinds])), (bytes([picked]), result)], 5900, INSIDE)
    assert say([1], 1) == {free: "높음"} and say([2, 19], 2) == {coded: "중간"} and say([2, 19], 19) == say([1], 1, b"\0\0\0\1") == say([], 1) == say([2], 1) == {}
    assert names([(b"RFB 003.003\n", b"RFB 003.008\n\0\0\0\1"), (b"\1", b"screen")], 5900, INSIDE) == {free: "높음"}


def test_broken_and_hidden():
    dice = random.Random(5)
    whole = [joined(1, "secret-plans"), [(login(24, "hush-kim"), hello(1))], [rdp(b"\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\1\x08\0\1\0\0\0")]]
    for rounds in whole:
        assert "secret" not in as_text(analyze(talk(rounds, 445))).lower() and "hush" not in as_text(analyze(talk(rounds, 445)))
    for _ in range(600):
        rounds = [[bytearray(side) for side in pair] for pair in dice.choice(whole)]
        for pair in rounds:
            for side in pair:
                for _n in range(dice.randint(0, 3)):
                    side[dice.randrange(len(side))] = dice.randrange(256)
        analyze(talk([(bytes(a), bytes(b)) for a, b in rounds], 445))


def tried(users, last=None):
    from test_pcap_auto import B, pcap, tcp
    packets = []
    for n, (user, status) in enumerate([*[(u, 0xC000006D) for u in users], *([(last, 0)] if last else [])]):
        asked, told = login(300, user), smb2(1, (9).to_bytes(2, "little") + bytes(6), True, status)
        packets += [tcp(FAR, 50000 + n, B, 445, 2, 99), tcp(B, 445, FAR, 50000 + n, 18, 899), tcp(FAR, 50000 + n, B, 445, 24, 100, asked), tcp(B, 445, FAR, 50000 + n, 24, 900, told)]
    return {f.title: f for f in analyze(pcap(packets)).findings}


def test_guessing_windows_passwords():
    many, inside = "윈도우 로그인을 거듭 틀림", "윈도우 로그인을 맞히고 들어옴"
    assert not tried(["kim"] * 7) and "한 계정에" in tried(["kim"] * 9)[many].why
    spray = tried([f"user{n}" for n in range(9)])[many]
    assert "스프레이" in spray.why and "아이디 9가지" in spray.evidence[0]
    won = tried(["kim"] * 9, "kim")
    assert many not in won and "로그인 성공" in won[inside].evidence[0] and "kim" not in won[inside].evidence[0].lower()


def test_many_remote_desktops():
    from test_pcap_auto import B, pcap, tcp
    ask, answer = rdp(b"\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\1\x08\0\2\0\0\0")
    packets = [p for n in range(9) for p in (tcp(INSIDE, 50000 + n, B, 3389, 2, 99), tcp(B, 3389, INSIDE, 50000 + n, 18, 899), tcp(INSIDE, 50000 + n, B, 3389, 24, 100, ask), tcp(B, 3389, INSIDE, 50000 + n, 24, 900, answer))]
    assert "원격 데스크톱(RDP)에 거듭 연결함" in {f.title for f in analyze(pcap(packets)).findings} and "원격 데스크톱(RDP)에 거듭 연결함" not in {f.title for f in analyze(pcap(packets[:28])).findings}
