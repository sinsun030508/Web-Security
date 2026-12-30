"""옛 오피스 파일과 매크로 상자가 쓰는 묶음 형식(MS-CFB)을 읽는다. 파일 하나 안에 폴더와 파일이 들어 있다. 고치거나 실행하지 않는다."""

import struct

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
END = 0xFFFFFFFA  # 이보다 크면 자리 번호가 아니라 표시다
MAX_ENTRIES = 5000


class Ole:
    """entries: {("폴더", "이름"): (첫 자리, 크기)}, folders: 폴더 이름들. 잘못된 파일이면 ValueError."""

    def __init__(self, data: bytes):
        if not data.startswith(MAGIC) or len(data) < 512:
            raise ValueError("묶음 파일이 아닙니다.")
        self.data = data
        shift, small = struct.unpack_from("<HH", data, 30)
        if shift not in (9, 12) or small != 6:
            raise ValueError("묶음 파일의 머리말이 깨졌습니다.")
        self.size = 1 << shift
        root, self.cut, small_start, _n, more, more_count = struct.unpack_from("<I4xIIIII", data, 48)
        spots = [s for s in struct.unpack_from("<109I", data, 76) if s < END]
        for _ in range(min(more_count, len(data) // self.size)):
            block = self.block(more)
            if len(block) < self.size:
                break
            *found, more = struct.unpack(f"<{self.size // 4}I", block)
            spots += [s for s in found if s < END]
            if more >= END:
                break
        table = b"".join(self.block(s) for s in spots[:len(data) // self.size + 1])
        self.next = struct.unpack(f"<{len(table) // 4}I", table[:len(table) // 4 * 4])
        table = self.chain(small_start)
        self.small_next = struct.unpack(f"<{len(table) // 4}I", table[:len(table) // 4 * 4])
        self.entries, self.folders, self.small = {}, [], b""
        self.walk(self.chain(root))

    def block(self, spot):
        at = (spot + 1) * self.size
        return self.data[at:at + self.size]

    def chain(self, spot, size=None):
        out, seen, total = [], set(), 0
        while spot < END and spot not in seen and (size is None or total < size):
            seen.add(spot)
            out.append(self.block(spot))
            total += len(out[-1])
            spot = self.next[spot] if spot < len(self.next) else END
        return b"".join(out)[:size]

    def walk(self, folder):
        rows = []
        for at in range(0, min(len(folder), MAX_ENTRIES * 128) - 127, 128):
            size, kind = struct.unpack_from("<HB", folder, at + 64)
            left, right, child = struct.unpack_from("<III", folder, at + 68)
            start, long = struct.unpack_from("<IQ", folder, at + 116)
            rows.append((folder[at:at + max(0, min(size, 64) - 2)].decode("utf-16-le", "replace"), kind, left, right, child, start, long & 0xFFFFFFFF if self.size == 512 else long))
        if not rows:
            raise ValueError("묶음 파일의 목록이 없습니다.")
        self.small = self.chain(rows[0][5], rows[0][6])
        todo, seen = [(rows[0][4], ())], {0}
        while todo:
            number, path = todo.pop()
            if number >= len(rows) or number in seen:
                continue
            seen.add(number)
            name, kind, left, right, child, start, size = rows[number]
            todo += [(left, path), (right, path)]
            if kind == 1:
                self.folders.append(path + (name,))
                todo.append((child, path + (name,)))
            elif kind == 2:
                self.entries[path + (name,)] = (start, size)

    def read(self, path) -> bytes:
        start, size = self.entries[path]
        if size >= self.cut:
            return self.chain(start, size)
        out, seen = [], set()
        while start < END and start not in seen and len(out) * 64 < size:
            seen.add(start)
            out.append(self.small[start * 64:start * 64 + 64])
            start = self.small_next[start] if start < len(self.small_next) else END
        return b"".join(out)[:size]
