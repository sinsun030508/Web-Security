"""패킷 자동 분석: MQTT(사물 인터넷), LDAP(회사 계정), SNMP(장비 관리)에서 암호화 없이 지나간 비밀번호를 찾는다. 값은 보여 주지 않는다."""

from lab.pcap_db import far

DEFAULTS = {b"public", b"private", b"admin", b"cisco", b"snmp"}


def find_logins(stream, chunks, out):
    if not chunks[True]:
        return
    data, ends = chunks[True][0]
    told = chunks[False][0][0] if chunks[False] else b""
    read_mqtt(stream, data, ends, told, out) or read_ldap(stream, data, ends, out)


def add(stream, out, ends, title, severity, why, fix):
    server, no = "%s:%d" % stream.server, ends[0][1].no
    out.add(("login", title, server), no, "로그인(값은 가림)" if "전송됨" in title else "아이디를 보내지 않았는데 받아 줌", severity=severity, title=title, where=f"{stream.client[0]} → {server}",
            why=why, fix=fix, filter=f"frame.number == {no}")


def read_mqtt(stream, data, ends, told, out):
    if data[:1] != b"\x10":
        return False
    at = 1
    while at < 5 and at < len(data) and data[at] & 0x80:
        at += 1
    at += 1
    name = 6 if data[at:at + 6] == b"\0\4MQTT" else 8 if data[at:at + 8] == b"\0\6MQIsdp" else 0
    if not name or len(data) < at + name + 2:
        return False
    flags = data[at + name + 1]
    if flags & 0x40:
        add(stream, out, ends, "MQTT 비밀번호가 암호화 없이 전송됨", "높음", "기기가 서버(브로커)에 로그인하는 비밀번호가 그대로 지나갔습니다. 이 값이면 다른 기기인 척 값을 보내거나 명령을 내릴 수 있습니다.",
            "TLS(8883번 포트)로 연결하고, 기기마다 다른 계정을 주고 그 기기의 주제만 허락합니다.")
    elif not flags & 0x80 and told[:1] == b"\x20" and told[3:4] == b"\0":  # 5판도 길이가 127바이트까지는 같은 자리에 결과를 적는다
        add(stream, out, ends, "로그인 없이 열린 MQTT", "높음" if far(stream.client[0]) else "중간", "아이디와 비밀번호 없이 붙었는데 서버가 받아 주었습니다. 누구나 모든 기기의 값을 보고 명령을 보낼 수 있습니다.",
            "`allow_anonymous false`로 막고, 기기마다 계정을 만듭니다. 바깥에는 TLS 포트만 엽니다.")
    return True


def ber(data, at):
    """(종류, 내용의 시작, 끝). 읽지 못하면 None."""
    if at + 2 > len(data):
        return None
    kind, size, at = data[at], data[at + 1], at + 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or at + count > len(data):
            return None
        size, at = int.from_bytes(data[at:at + count], "big"), at + count
    return (kind, at, at + size) if at + size <= len(data) else None


def read_ldap(stream, data, ends, out):
    at, seen = 0, False
    for _ in range(200):
        message = ber(data, at)
        if not message or message[0] != 0x30:
            break
        number = ber(data, message[1])
        asked = ber(data, number[2]) if number and number[0] == 2 else None
        if not asked or not 0x40 <= asked[0] < 0x80:
            break
        seen = True
        if asked[0] == 0x60:  # 로그인(bind)
            version = ber(data, asked[1])
            name = ber(data, version[2]) if version and version[0] == 2 else None
            secret = ber(data, name[2]) if name and name[0] == 4 else None
            if secret and secret[0] == 0x80 and secret[2] > secret[1]:
                add(stream, out, ends, "LDAP 비밀번호가 암호화 없이 전송됨", "높음", "회사 계정을 확인하는 서버에 비밀번호를 그대로 보냈습니다. 같은 비밀번호로 메일과 다른 서비스까지 열리는 일이 많습니다.",
                    "LDAPS(636번 포트)나 StartTLS를 쓰고, 서버는 암호화하지 않은 로그인을 거절하게 합니다.")
        at = message[2]
    return seen


def find_snmp(packets, out):
    """1판과 2c판은 '커뮤니티'라는 이름이 비밀번호 노릇을 하는데, 늘 암호화 없이 보낸다."""
    answered = {(p.src, p.dst, p.sport, p.dport) for p in packets if p.proto == "UDP" and p.sport == 161}
    for p in packets:
        if p.proto != "UDP" or p.dport != 161 or not (whole := ber(p.payload, 0)) or whole[0] != 0x30:
            continue
        version = ber(p.payload, whole[1])
        name = ber(p.payload, version[2]) if version and version[0] == 2 else None
        if not name or name[0] != 4 or int.from_bytes(p.payload[version[1]:version[2]], "big") > 1:
            continue
        usual = p.payload[name[1]:name[2]].lower() in DEFAULTS
        writes = p.payload[name[2]:name[2] + 1] == b"\xa3"
        got = (p.dst, p.src, 161, p.sport) in answered
        out.add(("snmp", p.src, p.dst, usual, writes), p.no, ("누구나 아는 기본 이름을 씀" if usual else "이름(값은 가림)") + (", 답이 옴" if got else ", 답이 없음") + (", 설정을 바꾸는 요청" if writes else ""),
                severity="높음" if got and (usual or writes) else "중간" if got or usual else "낮음", title="SNMP 이름이 암호화 없이 전송됨", where=f"{p.src} → {p.dst}:161", actor=p.src if usual else "",
                why="SNMP의 옛 판(1, 2c)은 `커뮤니티`라는 이름만 맞으면 장비의 정보를 알려 줍니다. 이름이 그대로 지나가고, 처음에 정해진 이름을 그대로 쓰는 장비가 많습니다. 네트워크의 모양과 접속한 장비의 목록이 드러납니다.",
                fix="암호화하는 SNMPv3를 쓰거나, 쓰지 않으면 끕니다. 꼭 써야 하면 기본 이름을 바꾸고 관리하는 컴퓨터의 주소에서만 받습니다.", filter=f"frame.number == {p.no}")
