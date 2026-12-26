"""패킷 자동 분석: 윈도우 파일 공유(SMB), 원격 데스크톱(RDP), 화면 조종(VNC)에서 응답만으로 확실히 알 수 있는 약한 점을 찾는다.

아이디, 공유 폴더의 이름, 로그인에 쓴 값은 보여 주지 않는다.
"""

import re

from lab.pcap_db import far

NTLM = b"NTLMSSP\0\3\0\0\0"  # 로그인의 마지막 단계. 비밀번호로 만든 답이 들어 있다
LOOKED = 200_000


def find_remote(stream, chunks, out):
    if not chunks[True] or not chunks[False]:
        return
    (asked, sent), (told, got) = chunks[True][0], chunks[False][0]
    if told.startswith(b"RFB 0"):
        read_vnc(stream, asked, told, got, out)
    elif asked[:2] == b"\3\0" and asked[5:6] == b"\xe0" and told[:2] == b"\3\0" and told[5:6] == b"\xd0":
        read_rdp(stream, told, got, out)
    elif asked[4:8] in (b"\xffSMB", b"\xfeSMB"):
        read_smb(stream, asked[:LOOKED], sent, told[:LOOKED], got, out)


def packet(ends, at):
    return next((p.no for end, p in ends if end > at), ends[-1][1].no)


def add(stream, out, no, title, severity, proof, why, fix, actor=""):
    server = "%s:%d" % stream.server
    out.add(("remote", title, server), no, proof, severity=severity, title=title, where=f"{stream.client[0]} → {server}", why=why, fix=fix, filter=f"frame.number == {no}", actor=actor)


def read_vnc(stream, asked, told, got, out):
    version = re.match(rb"RFB (\d{3})\.(\d{3})\n", asked)  # 받는 쪽이 고른 판으로 말한다
    if not version or version[1] != b"003":
        return
    if version[2] < b"007":
        kind, at = int.from_bytes(told[12:16], "big"), 16
        if len(told) < 16:
            return
    else:
        count = told[12] if len(told) > 12 else 0
        if not count or len(asked) < 13 or asked[12] not in told[13:13 + count]:
            return
        kind, at = asked[12], 13 + count
    outside = far(stream.client[0])
    if kind == 1:
        if version[2] >= b"008" and told[at:at + 4] != b"\0\0\0\0" or len(told) <= at:
            return
        add(stream, out, packet(got, at), "비밀번호 없이 열린 VNC", "높음", "인증 없음(None)을 골랐는데 받아 줌", "주소만 알면 누구나 이 컴퓨터의 화면을 보고 마우스와 키보드를 움직일 수 있습니다. 화면도 암호화 없이 지나갑니다.",
            "`localhost`에서만 받게 하고 SSH 터널로 붙습니다. x11vnc라면 `-localhost`와 `-rfbauth`를 함께 씁니다.", stream.client[0] if outside else "")
    elif kind == 2:
        add(stream, out, packet(got, 12), "VNC 화면이 암호화 없이 전송됨", "높음" if outside else "중간", "VNC 비밀번호 방식을 고름", "화면과 누른 키가 그대로 지나갑니다. 비밀번호는 앞의 8글자만 쓰여, 지나간 값으로 원래 비밀번호를 찾아내기도 쉽습니다.",
            "SSH 터널이나 VPN 안에서만 쓰거나, TLS를 쓰는 방식(VeNCrypt)을 고릅니다.")


def read_rdp(stream, told, got, out):
    chosen, told = None, told[:int.from_bytes(told[2:4], "big")]  # 뒤에 이어지는 다른 응답은 뺀다
    if told[11:12] == b"\3":
        return  # 서버가 거절했다
    if told[11:12] == b"\2" and len(told) >= 19:
        chosen = int.from_bytes(told[15:19], "little")
    if chosen is None and len(told) != 11:
        return
    no = packet(got, 0)
    if far(stream.client[0]):
        add(stream, out, no, "인터넷에서 원격 데스크톱(RDP)에 연결됨", "높음", "서버가 연결을 받아 줌", "비밀번호를 맞히는 프로그램이 온종일 두드리는 문입니다. 랜섬웨어가 들어오는 가장 흔한 길 가운데 하나입니다.",
            "VPN이나 원격 데스크톱 게이트웨이를 거치게 하고, 인터넷에서는 3389번에 닿지 못하게 합니다. 2단계 인증을 켭니다.", stream.client[0])
    if not chosen:
        add(stream, out, no, "RDP가 옛 암호화를 씀", "중간", "TLS 없이 연결함", "서버가 진짜인지 확인하지 않는 옛 방식이라, 중간에 끼어든 사람이 비밀번호와 화면을 볼 수 있습니다.", "서버에서 '네트워크 수준 인증'을 꼭 쓰게 하고 보안 계층을 TLS로 정합니다.")
    elif chosen == 1:
        add(stream, out, no, "RDP가 로그인 전에 화면을 염", "낮음", "네트워크 수준 인증(NLA) 없이 연결함", "로그인하지 않은 사람에게도 화면을 만들어 줍니다. 로그인 전에 쓸 수 있는 취약점이 나오면 바로 뚫리고, 서버의 이름과 계정이 보이기도 합니다.",
            "시스템 속성의 원격 탭에서 '네트워크 수준 인증을 사용하여 원격 데스크톱을 실행하는 컴퓨터에서만 연결 허용'을 켭니다.")


def messages(data):
    """SMB 메시지마다 (시작 자리, 내용). 한 번에 여럿을 묶어 보낸 것은 나눈다."""
    at = 0
    for _ in range(2000):
        size = int.from_bytes(data[at + 1:at + 4], "big")
        if data[at:at + 1] != b"\0" or size < 32 or at + 4 >= len(data):
            return
        whole, inner = data[at + 4:at + 4 + size], 0
        for _part in range(20):
            yield at + 4 + inner, whole[inner:]
            step = int.from_bytes(whole[inner + 20:inner + 24], "little") if whole[inner:inner + 4] == b"\xfeSMB" else 0
            if not step or inner + step >= len(whole):
                break
            inner += step
        at += 4 + size


def number(data, at, size=2):
    return int.from_bytes(data[at:at + size], "little")


def read_smb(stream, asked, sent, told, got, out):
    outside = far(stream.client[0])
    shares, guest = {}, False
    for _at, m in messages(asked):
        if m[:4] == b"\xfeSMB" and number(m, 12) == 3:  # 공유 폴더에 붙기
            start, size = number(m, 68), number(m, 70)
            shares[m[24:32]] = m[start:start + size].decode("utf-16-le", "replace").rpartition("\\")[2].upper()
    for at, m in messages(told):
        no = packet(got, at)
        if m[:4] == b"\xffSMB" and m[4] == 0x72 and m[9] & 0x80 and m[32] == 17 and number(m, 33) != 0xFFFF:
            add(stream, out, no, "옛 파일 공유(SMB 1판)를 씀", "높음", "서버가 SMB 1판으로 답함", "2017년에 랜섬웨어 워너크라이가 퍼진 길입니다. 암호화가 없고, 마이크로소프트가 끄라고 권하는 판입니다.",
                "`Set-SmbServerConfiguration -EnableSMB1Protocol $false`로 끕니다. 이 판만 아는 옛 복합기나 저장 장치는 바꾸거나 따로 떼어 놓습니다.")
        if m[:4] != b"\xfeSMB" or not number(m, 16, 4) & 1 or number(m, 8, 4) or len(m) < 72:
            continue  # 답이 아니거나, 거절한 답
        kind = number(m, 12)
        if kind == 0 and not m[66] & 2 and number(m, 68) != 0x2FF:
            add(stream, out, no, "파일 공유가 서명을 꼭 요구하지 않음", "낮음", "서명은 선택이라고 답함", "안쪽 네트워크에 들어온 공격자가 남의 로그인을 가로채 이 서버에 그대로 넘기는 공격(릴레이)에 쓰입니다. 이 연결이 실제로 서명을 했는지는 응답만으로는 알 수 없음.",
                "`Set-SmbServerConfiguration -RequireSecuritySignature $true`로 서명을 꼭 쓰게 합니다. 삼바는 `server signing = mandatory`입니다.")
        elif kind == 1:
            guest = bool(number(m, 66) & 3)
        elif kind == 3 and guest and (name := shares.get(m[24:32])) and name != "IPC$":
            add(stream, out, no, "비밀번호 없이 열린 공유 폴더", "높음" if outside or name.endswith("$") else "중간", "손님이나 이름 없는 계정으로 공유 폴더에 붙음", "같은 네트워크에 있는 사람은 누구나 이 폴더를 볼 수 있습니다. 쓸 수도 있다면 랜섬웨어가 파일을 잠그기 쉽습니다.",
                "손님 계정을 끄고(삼바는 `map to guest = never`), 폴더마다 읽을 사람과 쓸 사람을 정합니다.", stream.client[0] if outside else "")
    find_ntlm(stream, asked, sent, out)


def find_ntlm(stream, asked, sent, out):
    at = asked.find(NTLM)
    if at < 0 or not number(asked, at + 36):  # 아이디가 비어 있으면 이름 없는 로그인
        return
    answer, no = number(asked, at + 20), packet(sent, at)
    if far(stream.server[0]) and not far(stream.client[0]) and answer:
        add(stream, out, no, "윈도우 로그인이 인터넷으로 나감", "높음", "비밀번호로 만든 답(값은 가림)", "바깥 서버의 파일을 열면 윈도우가 지금 로그인한 사람의 정보를 저절로 보냅니다. 메일이나 문서에 `\\\\서버\\그림`을 넣어 이것을 노립니다. 받은 쪽은 이 값으로 비밀번호를 맞혀 볼 수 있습니다.",
            "방화벽에서 인터넷으로 나가는 445번을 막습니다. 이 계정의 비밀번호를 바꾸고, 어떤 메일이나 파일을 열었는지 확인합니다.")
    if answer == 24:
        add(stream, out, no, "옛 방식의 윈도우 로그인(NTLM 1판)", "높음", "1판 길이의 답(값은 가림)", "지나간 값에서 비밀번호의 해시를 되찾을 수 있는 방식입니다. 그 해시만으로도 다른 서버에 로그인할 수 있습니다.",
            "그룹 정책의 'LAN Manager 인증 수준'을 'NTLMv2 응답만 보냄, LM 및 NTLM 거부'로 정합니다.")
