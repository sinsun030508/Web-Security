"""윈도우 바로가기(.lnk)를 읽는다(MS-SHLLINK). 가리키는 것을 열거나 실행하지 않는다."""

import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

MAGIC = bytes.fromhex("4c0000000114020000000000c000000000000046")
DRIVES = {2: "이동식 디스크(USB)", 3: "하드디스크", 4: "네트워크 드라이브", 5: "CD", 6: "메모리 디스크"}
PLACES = {"20d04fe0-3aea-1069-a2d8-08002b30309d": "내 PC", "208d2c60-3aea-1069-a2d7-08002b30309d": "네트워크", "871c5380-42a0-1069-a2ea-08002b30309d": "인터넷", "645ff040-5081-101b-9f08-00aa002f954e": "휴지통",
          "21ec2020-3aea-1069-a2dd-08002b30309d": "제어판", "26ee0668-a00a-44d7-9371-beb064c98683": "제어판", "59031a47-3f72-44a7-89c5-5595fe6b30ee": "사용자 폴더", "4234d49b-0245-4df3-b780-3893943456e1": "설치된 앱"}


@dataclass
class Link:
    target: str = ""  # 자리 정보(LinkInfo)에 적힌 경로
    items: str = ""  # 탐색기의 번호표(IDList)를 이어 붙인 경로. 윈도우는 이것을 먼저 쓴다
    env: str = ""  # %변수%로 적은 경로
    name: str = ""
    relative: str = ""
    folder: str = ""
    args: str = ""
    icon: str = ""
    icon_env: str = ""
    icon_number: int = 0
    window: int = 1
    key: int = 0
    size: int = 0
    times: dict = field(default_factory=dict)
    drive: str = ""
    label: str = ""
    machine: str = ""
    mac: str = ""
    installer: bool = False
    extra: bytes = b""  # 바로가기가 끝난 뒤에 붙은 것


def when(number):
    if not number:
        return ""
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=number // 10)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except OverflowError:
        return ""


def guid(raw):
    a, b, c = struct.unpack_from("<IHH", raw)
    return f"{a:08x}-{b:04x}-{c:04x}-{raw[8:10].hex()}-{raw[10:16].hex()}"


def text_at(data, at, wide=False):
    """0으로 끝나는 글."""
    if at < 0 or at >= len(data):
        return ""
    if wide:
        end = at
        while end + 1 < len(data) and (data[end] or data[end + 1]):
            end += 2
        return data[at:end].decode("utf-16-le", "replace")
    return narrow(data[at:].split(b"\0", 1)[0])


def narrow(raw):
    """유니코드가 아닌 글. 어느 나라 윈도우인지 적혀 있지 않아 한국어로 먼저 읽는다."""
    for page in ("ascii", "cp949", "cp1252"):
        try:
            return raw.decode(page)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1")


def read_items(data):
    """탐색기의 번호표들을 경로로 잇는다. 모르는 종류는 건너뛴다."""
    out, at = "", 0
    while at + 2 <= len(data):
        size = data[at] | data[at + 1] << 8
        if size < 3 or at + size > len(data):
            break
        item, at = data[at + 2:at + size], at + size
        kind = item[0]
        if kind == 0x1F and len(item) >= 18:
            place = PLACES.get(guid(item[2:18]), "")
            out = f"[{place}]" if place else f"{{{guid(item[2:18])}}}"
        elif kind & 0x70 == 0x20 and kind != 0x2E:
            drive = text_at(item, 1)
            out = drive if len(drive) >= 2 and drive[1] == ":" else out
        elif kind & 0x70 == 0x30 and len(item) > 12:
            name = text_at(item, 12, bool(kind & 4))
            spot = item.find(b"\x04\0\xef\xbe")
            if spot >= 2:  # 긴 이름은 뒤에 붙은 조각에 있다
                version = item[spot - 2] | item[spot - 1] << 8
                start = spot + 4 + (4 + 4 + 2) + (18 if version >= 7 else 0) + (2 if version >= 3 else 0) + (4 if version >= 9 else 0) + (4 if version >= 8 else 0)
                name = text_at(item, start, True) or name
            out = (out.rstrip("\\") + "\\" if out else "") + name
        elif kind & 0x70 == 0x40 and len(item) > 3:
            out = text_at(item, 3)
        elif kind == 0x61 and len(item) > 6:
            wide = item[1] & 0x80
            url = text_at(item, 6, bool(wide)) if not item[2] | item[3] << 8 else next((t for t in find_urls(item)), "")
            out = url or out
    return out


def find_urls(item):
    for wide, mark in ((False, b"://"), (True, "://".encode("utf-16-le"))):
        spot = item.find(mark)
        if spot > 0:
            step, start = 2 if wide else 1, spot
            while start - step >= 0 and chr(item[start - step]).isalnum():
                start -= step
            yield text_at(item, start, wide)


def read_place(data, link):
    """LinkInfo: 어느 디스크의 어느 경로인지."""
    size, head, flags, volume, base, network, rest = struct.unpack_from("<7I", data)
    wide_base, wide_rest = struct.unpack_from("<2I", data, 28) if head >= 0x24 else (0, 0)
    ending = text_at(data, wide_rest, True) if wide_rest else text_at(data, rest)
    if flags & 1:
        link.target = (text_at(data, wide_base, True) if wide_base else text_at(data, base)) + ending
        _size, kind, _serial, label = struct.unpack_from("<4I", data, volume)
        link.drive = DRIVES.get(kind, "")
        link.label = text_at(data, volume + struct.unpack_from("<I", data, volume + 16)[0], True) if label == 0x14 else text_at(data, volume + label)
    if flags & 2 and not link.target:
        _size, _flags, share = struct.unpack_from("<3I", data, network)
        share = text_at(data, network + struct.unpack_from("<I", data, network + 20)[0], True) if share > 0x14 else text_at(data, network + share)
        link.target = share.rstrip("\\") + "\\" + ending if ending else share


def read_link(data: bytes) -> Link:
    """바로가기가 아니거나 앞부분이 깨졌으면 ValueError."""
    if not data.startswith(MAGIC) or len(data) < 76:
        raise ValueError("윈도우 바로가기(.lnk)가 아닙니다.")
    link = Link()
    flags, _attributes, made, seen, changed, link.size, link.icon_number, link.window, link.key = struct.unpack_from("<II3QIiIH", data, 20)
    link.times = {k: v for k, v in (("만든 때", when(made)), ("고친 때", when(changed)), ("읽은 때", when(seen))) if v}
    link.installer = bool(flags & 0x1000)
    at = 76
    try:
        if flags & 1:
            size = struct.unpack_from("<H", data, at)[0]
            link.items = read_items(data[at + 2:at + 2 + size])
            at += 2 + size
        if flags & 2:
            size = struct.unpack_from("<I", data, at)[0]
            if size >= 0x1C and not flags & 0x100:
                try:
                    read_place(data[at:at + size], link)
                except struct.error:
                    pass
            at += max(size, 4)
        for bit, name in ((4, "name"), (8, "relative"), (16, "folder"), (32, "args"), (64, "icon")):
            if flags & bit:
                size = struct.unpack_from("<H", data, at)[0]
                wide = flags & 0x80
                raw = data[at + 2:at + 2 + size * (2 if wide else 1)]
                setattr(link, name, raw.decode("utf-16-le", "replace") if wide else narrow(raw))
                at += 2 + size * (2 if wide else 1)
        while at + 4 <= len(data):
            size = struct.unpack_from("<I", data, at)[0]
            if size < 4:
                at += 4
                break
            if size < 8 or at + size > len(data):
                break
            kind, body = struct.unpack_from("<I", data, at + 4)[0], data[at + 8:at + size]
            if kind == 0xA0000001 and len(body) >= 780:
                link.env = text_at(body[260:780], 0, True) or text_at(body[:260], 0)
            elif kind == 0xA0000007 and len(body) >= 780:
                link.icon_env = text_at(body[260:780], 0, True) or text_at(body[:260], 0)
            elif kind == 0xA0000003 and len(body) >= 88:
                link.machine = text_at(body[8:24], 0)
                if body[47] >> 4 == 1:  # 시각과 랜카드로 만든 번호. 뒤의 여섯 바이트가 랜카드의 주소다
                    link.mac = body[50:56].hex(":")
            at += size
    except struct.error:
        return link
    link.extra = data[at:]
    return link
