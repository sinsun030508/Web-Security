"""패킷 자동 분석: 로그인 없이 오간 파일. TFTP(네트워크 부팅, 장비 설정), 익명 FTP, 비밀번호 없는 rsync를 본다.

파일의 이름과 크기만 보여 주고 내용은 보여 주지 않는다. 진짜 dnsmasq의 TFTP, vsftpd, rsync가 주고받은 캡처로 확인했다.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field

from lab.pcap_base import clean
from lab.pcap_db import far

BOOT = re.compile(r"pxelinux|syslinux|grub|ipxe|\.(?:0|efi|kpxe|c32|ipxe|wim|sdi)$|vmlinuz|initrd|bootmgr|(?:^|[\\/])boot(?:[\\/.]|$)", re.I)
SECRET = re.compile(r"passwd|shadow|(?:running|startup)-?conf|backup|\.(?:key|pem|pfx|kdbx|sql|bak|conf|cfg|env)(?:\.\w{1,4})?$|id_(?:rsa|ed25519|ecdsa)|\.cnf\.xml$|(?:^|[\\/])config\.(?:text|boot|xml)$", re.I)
GUESSES = 8
OPENED = "로그인이 없는 통신입니다. 이 서버에 닿는 사람은 누구나 같은 파일을 받을 수 있고, 지나가는 길에서 내용도 그대로 보입니다."


@dataclass
class Moved:
    """TFTP로 오간 파일 하나"""
    no: int
    client: str
    server: str
    name: str
    write: bool
    blocks: dict = field(default_factory=dict)  # 덩어리의 차례 → 크기
    last: int = 0
    limit: int = 512
    turned: int = 0  # 번호가 65535를 넘어 처음으로 돌아간 횟수
    refused: str = ""
    ended: bool = False

    @property
    def size(self):
        return sum(self.blocks.values())


def words(data):
    return [w.decode("utf-8", "replace") for w in data.split(b"\0")]


def read_tftp(packets):
    """요청마다 하나씩. 서버는 새 포트에서 답하므로 묻는 쪽의 주소와 포트로 잇는다."""
    found, live = [], {}
    for p in packets:
        if p.proto != "UDP" or len(p.payload) < 4:
            continue
        kind, body = int.from_bytes(p.payload[:2], "big"), p.payload[2:]
        if p.dport == 69 and kind in (1, 2):
            parts = words(body[:1000])
            if len(parts) < 3 or not parts[0] or parts[1].lower() not in ("octet", "netascii", "mail"):
                continue
            old = live.get((p.src, p.sport))
            if old and old.name == parts[0] and not old.blocks and not old.refused:
                continue  # 답이 늦어 다시 보낸 같은 요청
            live[p.src, p.sport] = item = Moved(p.no, p.src, p.dst, parts[0], kind == 2)
            found.append(item)
            continue
        item = live.get((p.dst, p.dport))
        told = bool(item and item.server == p.src)  # 서버가 한 말인가
        item = item if told else live.get((p.src, p.sport))
        if not item or not told and item.server != p.dst or item.ended:
            continue
        if kind == 6:
            options = words(body[:500])
            for name, value in zip(options[::2], options[1::2]):
                if name.lower() == "blksize" and value.isdecimal() and 8 <= int(value[:6]) <= 65464:
                    item.limit = int(value[:6])
        elif kind == 5:
            item.refused, item.ended = clean(words(body[2:400])[0], 80) or "까닭을 적지 않음", True
        elif kind == 3 and told != item.write:
            no, size = int.from_bytes(body[:2], "big"), len(body) - 2
            if no < 100 and item.last > 65000:
                item.turned += 1
            item.last = no if no or not item.blocks else item.last
            if len(item.blocks) < 400_000:
                item.blocks[no + item.turned * 65536] = size
            if size < item.limit:
                item.ended = True
    return found


def told_size(size):
    return f"{size:,}바이트"


def find_tftp(packets, out):
    asked = read_tftp(packets)
    guessed = defaultdict(dict)
    for item in asked:
        name, where = clean(item.name, 90), f"{item.client} → {item.server}:69"
        if item.refused and not item.blocks:
            if not re.search(r"pxelinux\.cfg|grub\.cfg", item.name, re.I):  # 부팅하는 기계는 제 주소로 여러 이름을 차례로 물어본다
                guessed[item.client, item.server].setdefault(item.name, item)
            continue
        if not item.blocks:
            continue
        boot = bool(BOOT.search(item.name))
        secret = not boot and bool(SECRET.search(item.name))
        seen = f"{name}  {told_size(item.size)}{'' if item.ended else ' (끝나기 전에 캡처가 끝남)'}"
        if item.write:
            out.add(("tftpput", item.client, item.server), item.no, seen, severity="높음" if far(item.client) else "중간", title="TFTP로 서버에 파일을 올림", where=where, actor=item.client,
                    why="TFTP는 올리는 사람을 확인하지 않습니다. 부팅 파일이나 장비의 설정을 바꿔치기하면, 그 파일을 받아 켜지는 기계가 모두 공격자의 것이 됩니다. 장비가 설정을 백업하는 모습일 수도 있습니다.",
                    fix="서버에서 올리기를 끕니다. 장비의 백업은 SFTP나 SCP로 옮깁니다.", filter=f"tftp.opcode == 2 && ip.addr == {item.client}" if ":" not in item.client else f"frame.number == {item.no}")
        else:
            out.add(("tftpget", item.client, item.server, secret), item.no, seen, severity="높음" if secret or far(item.client) else "낮음" if boot else "중간",
                    title="비밀 값이 들었을 만한 파일이 TFTP로 나감" if secret else "TFTP로 파일이 로그인 없이 나감", where=where, actor=item.client if secret or far(item.client) else "",
                    why=OPENED + (" 이름으로 보아 계정이나 장비의 설정이 들었을 만합니다." if secret else " 네트워크로 켜는 기계의 부팅 파일이라면 보통 있는 일입니다." if boot else ""),
                    fix="나눠 줄 폴더를 하나로 정하고(dnsmasq는 `tftp-root`), 그 안에 부팅 파일만 둡니다. 부팅하는 기계의 네트워크에서만 닿게 막습니다." + (" 나간 파일에 적힌 비밀번호는 모두 바꿉니다." if secret else ""),
                    filter=f"tftp.opcode == 1 && ip.addr == {item.client}" if ":" not in item.client else f"frame.number == {item.no}")
    for (who, server), items in guessed.items():
        if len(items) >= GUESSES:
            for item in items.values():
                out.add(("tftpguess", who, server), item.no, f"{clean(item.name, 80)}  거절됨: {item.refused}", severity="중간", title="TFTP에서 파일 이름을 맞혀 봄", where=f"{who} → {server}:69", actor=who,
                        why=f"없는 파일이나 읽을 수 없는 파일 {len(items)}개를 달라고 했습니다. TFTP는 목록을 보여 주지 않으므로, 흔한 이름을 차례로 넣어 보는 모습입니다.", fix="그 기계가 무엇인지 확인하고, 그 뒤에 성공한 요청이 있는지 봅니다.",
                        filter=f"tftp && ip.addr == {who}" if ":" not in who else f"frame.number == {item.no}")


def at(ends, position):
    return next((p.no for end, p in ends if end > position), ends[-1][1].no)


def find_shares(stream, chunks, out):
    asked, told = (chunks[side][0] if chunks[side] else (b"", []) for side in (True, False))
    if asked[0] and told[0]:
        read_ftp(stream, asked, told, out) or read_rsync(stream, asked, told, out)


ANONYMOUS = re.compile(rb"(?:^|\r\n)USER (?:anonymous|ftp)\r\n", re.I)


def read_ftp(stream, asked, told, out):
    if told[0][:3] != b"220" or not (m := ANONYMOUS.search(asked[0])):
        return False
    if not re.search(rb"(?:^|\r\n)230[ -]", told[0]):
        return True  # 물어보기만 하고 거절당함
    server, who = "%s:%d" % stream.server, stream.client[0]
    replies = [r for r in told[0].split(b"\r\n") if re.match(rb"\d{3}(?: |$)", r)][1:]  # 첫 줄은 인사
    # 명령마다 답이 하나씩 온다. 파일이 오가는 명령은 150과 226, 두 번 답한다.
    rows, step = [], 0
    for command in re.finditer(rb"([A-Za-z]{3,4})(?: ([^\r\n]{0,500}))?\r\n", asked[0]):
        if step >= len(replies):
            break
        reply = replies[step]
        step += 1
        if reply[:1] == b"1" and step < len(replies):
            reply = replies[step]
            step += 1
        verb = command[1].upper().decode("ascii")
        if verb in ("RETR", "STOR", "APPE", "STOU", "DELE") and reply[:1] == b"2":
            rows.append((verb, clean((command[2] or b"").decode("utf-8", "replace"), 90), at(asked[1], command.start())))
    wrote = [r for r in rows if r[0] != "RETR"]
    names = {"RETR": "받음", "DELE": "지움"}
    for verb, name, no in (rows or [("", "", at(asked[1], m.start()))])[:200]:
        out.add(("ftp", who, server, bool(wrote)), no, f"{names.get(verb, '올림')}: {name}" if verb else "이름 anonymous로 로그인함", severity="높음" if wrote or far(who) or any(SECRET.search(r[1]) for r in rows) else "중간",
                title="아무나 파일을 올리는 익명 FTP" if wrote else "로그인 없이 열린 FTP", where=f"{who} → {server}", actor=who if wrote or far(who) else "",
                why="이름을 `anonymous`로 적으면 비밀번호를 보지 않고 받아 주는 서버입니다. " + ("올리는 것까지 되면, 낯선 사람이 악성 파일을 나눠 주는 창고로 쓰거나 남의 파일을 바꿔 놓습니다." if wrote else OPENED.split(". ", 1)[1]),
                fix="익명 로그인을 끕니다(vsftpd는 `anonymous_enable=NO`). 누구나 받아야 하는 파일은 HTTPS로 나눠 주고, 올리는 일은 SFTP로 합니다.", filter=f"ftp && ip.addr == {who}" if ":" not in who else f"frame.number == {no}")
    return True


def read_rsync(stream, asked, told, out):
    if not re.match(rb"@RSYNCD: \d", told[0]) or not (m := re.match(rb"@RSYNCD: \d[^\n]{0,200}\n([^\n]{0,300})\n", asked[0])):
        return False
    module = clean(m[1].decode("utf-8", "replace").strip("\r"), 80)
    if module in ("", "#list") or not re.search(rb"(?:^|\n)@RSYNCD: OK\n", told[0][:100_000]) or b"@RSYNCD: AUTHREQD" in told[0][:100_000]:
        return True
    server, who = "%s:%d" % stream.server, stream.client[0]
    options = asked[0][m.end():m.end() + 3000].replace(b"\0", b"\n").split(b"\n")
    sends = b"--sender" not in options  # 서버에게 보내는 쪽이 되라는 말이 없으면 올리는 것이다
    moved = sum(end for end, _p in (asked if sends else told)[1][-1:])
    out.add(("rsync", who, server, sends), at(asked[1], m.start(1)), f"{module}  {'올린 쪽' if sends else '받은 쪽'}이 옮긴 양 약 {told_size(moved)}", severity="높음" if sends or far(who) else "중간", title="비밀번호 없이 열린 rsync에 파일을 올림" if sends else "비밀번호 없이 열린 rsync", where=f"{who} → {server}", actor=who if far(who) else "",
            why="비밀번호를 묻지 않고 폴더를 통째로 내주었습니다. " + ("올리기까지 되면 사이트의 파일을 바꾸거나 뒷문을 넣을 수 있습니다." if sends else "백업 폴더라면 회원 자료와 설정이 모두 들어 있을 수 있습니다.") + " 내용도 암호화되지 않습니다.",
            fix="rsyncd.conf에 `auth users`와 `secrets file`, `hosts allow`를 적고 `read only = yes`로 둡니다. 되도록 데몬을 끄고 SSH를 거쳐(`rsync -e ssh`) 옮깁니다.", filter=f"tcp.port == {stream.server[1]} && ip.addr == {who}" if ":" not in who else f"frame.number == {ends_first(asked)}")
    return True


def ends_first(asked):
    return asked[1][0][1].no
