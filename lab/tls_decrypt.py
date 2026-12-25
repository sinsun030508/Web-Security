"""TLS 키 기록(SSLKEYLOGFILE)으로 내 브라우저의 HTTPS 통신을 풀어 본다.

암호를 깨는 것이 아니다. 브라우저가 스스로 남긴 연결별 키가 있어야만 풀리며, 키가 없으면
서버의 비밀키를 알아도 TLS 1.3 통신은 풀 수 없다. Wireshark의 'Pre-Master-Secret log' 설정과 같은 일을 한다.
"""

import re
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

KEY_LINE = re.compile(r"([A-Z0-9_]{5,50}) ([0-9a-fA-F]{64}) ([0-9a-fA-F]{32,128})")

# 암호 번호 → (키 길이, 해시, ChaCha20 여부)
TLS13 = {0x1301: (16, hashes.SHA256(), False), 0x1302: (32, hashes.SHA384(), False),
         0x1303: (32, hashes.SHA256(), True)}
TLS12 = {
    **dict.fromkeys((0x009C, 0x009E, 0xC02B, 0xC02F), (16, hashes.SHA256(), False)),
    **dict.fromkeys((0x009D, 0x009F, 0xC02C, 0xC030), (32, hashes.SHA384(), False)),
    **dict.fromkeys((0xCCA8, 0xCCA9, 0xCCAA), (32, hashes.SHA256(), True)),
}


def parse_keylog(text: str) -> dict[tuple[str, str], bytes]:
    """{(이름, 클라이언트 난수): 비밀 값}"""
    return {(m.group(1), m.group(2).lower()): bytes.fromhex(m.group(3)[:len(m.group(3)) // 2 * 2])
            for line in text.splitlines() if (m := KEY_LINE.fullmatch(line.strip()))}


def records(data):
    """(종류, 머리 5바이트, 내용, 끝 위치)"""
    pos = 0
    while pos + 5 <= len(data):
        size = struct.unpack_from("!H", data, pos + 3)[0]
        if data[pos] not in (20, 21, 22, 23) or data[pos + 1] != 3 or pos + 5 + size > len(data):
            return
        yield data[pos], data[pos:pos + 5], data[pos + 5:pos + 5 + size], pos + 5 + size
        pos += 5 + size


def expand_label(secret, label, size, algorithm):
    name = b"tls13 " + label
    info = struct.pack("!HB", size, len(name)) + name + b"\0"
    return HKDFExpand(algorithm, size, info).derive(secret)


def prf(master, seed, size, algorithm):
    """TLS 1.2의 키 늘리기 함수."""
    def sign(data):
        mac = hmac.HMAC(master, algorithm)
        mac.update(data)
        return mac.finalize()
    out, step = b"", seed
    while len(out) < size:
        step = sign(step)
        out += sign(step + seed)
    return out[:size]


class Opener:
    """한 방향의 키와 기록 번호를 들고 차례로 푼다."""

    def __init__(self, key, iv, chacha):
        self.cipher = (ChaCha20Poly1305 if chacha else AESGCM)(key)
        self.iv, self.number = iv, 0

    def nonce(self):
        value = int.from_bytes(self.iv, "big") ^ self.number
        self.number += 1
        return value.to_bytes(12, "big")


def _server_choice(data):
    """ServerHello에서 (난수, 암호 번호, TLS 1.3 여부)."""
    for kind, _head, body, _end in records(data):
        if kind == 22 and body[:1] == b"\x02" and len(body) > 40:
            pos = 39 + body[38]
            cipher = struct.unpack_from("!H", body, pos)[0]
            return body[6:38], cipher, cipher in TLS13
        return None
    return None


def decrypt(client, server, keys):
    """두 방향의 바이트를 풀어 {클라이언트 쪽인가: [(글, 원래 기록의 끝 위치)]}로 돌려준다.
    키가 없거나 지원하지 않는 암호면 None."""
    first = next(records(client), None)
    if not first or first[0] != 22 or first[2][:1] != b"\x01" or len(first[2]) < 38:
        return None
    try:
        choice = _server_choice(server)
    except (struct.error, IndexError):
        return None
    if not choice:
        return None
    random = first[2][6:38]
    server_random, cipher, modern = choice
    if modern:
        size, algorithm, chacha = TLS13[cipher]
        out = {}
        for mine, side in ((True, "CLIENT"), (False, "SERVER")):
            early = keys.get((f"{side}_HANDSHAKE_TRAFFIC_SECRET", random.hex()))
            late = keys.get((f"{side}_TRAFFIC_SECRET_0", random.hex()))
            if not early or not late:
                return None
            out[mine] = _open13(client if mine else server, early, late, size, algorithm, chacha)
        return out
    master = keys.get(("CLIENT_RANDOM", random.hex()))
    if not master or cipher not in TLS12:
        return None
    size, algorithm, chacha = TLS12[cipher]
    iv = 12 if chacha else 4
    block = prf(master, b"key expansion" + server_random + random, 2 * (size + iv), algorithm)
    ck, sk = block[:size], block[size:2 * size]
    ci, si = block[2 * size:2 * size + iv], block[2 * size + iv:]
    return {True: _open12(client, Opener(ck, ci.rjust(12, b"\0"), chacha), ci, chacha),
            False: _open12(server, Opener(sk, si.rjust(12, b"\0"), chacha), si, chacha)}


def _open13(data, early, late, size, algorithm, chacha):
    def opener(secret):
        return Opener(expand_label(secret, b"key", size, algorithm),
                      expand_label(secret, b"iv", 12, algorithm), chacha)
    current, secret, out, handshake = opener(early), None, [], b""
    for kind, head, body, end in records(data):
        if kind != 23:
            continue  # 처음의 Hello와 모양만 남은 ChangeCipherSpec은 암호화되지 않았다
        try:
            text = current.cipher.decrypt(current.nonce(), body, head)
        except (InvalidTag, ValueError):
            break
        text = text.rstrip(b"\0")
        kind, text = text[-1:], text[:-1]
        if kind == b"\x17":
            out.append((text, end))
        elif kind == b"\x16":
            handshake += text
            while len(handshake) >= 4:
                length = 4 + int.from_bytes(handshake[1:4], "big")
                if len(handshake) < length:
                    break
                step, handshake = handshake[0], handshake[length:]
                if step == 20 and secret is None:  # Finished: 이제부터 본문용 키를 쓴다
                    secret = late
                    current = opener(secret)
                elif step == 24 and secret:  # KeyUpdate: 다음 키로 바꾼다
                    secret = expand_label(secret, b"traffic upd", algorithm.digest_size, algorithm)
                    current = opener(secret)
    return out


def _open12(data, opener, salt, chacha):
    out, started = [], False
    for kind, head, body, end in records(data):
        if kind == 20:
            started = True
            continue
        if not started:
            continue
        number = opener.number
        nonce = opener.nonce()
        if not chacha:
            nonce, body = salt + body[:8], body[8:]
        aad = struct.pack("!Q", number) + head[:3] + struct.pack("!H", max(len(body) - 16, 0))
        try:
            text = opener.cipher.decrypt(nonce, body, aad)
        except (InvalidTag, ValueError):
            break
        if kind == 23:
            out.append((text, end))
    return out
