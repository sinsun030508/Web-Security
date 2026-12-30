"""이더리움 지갑이 서명하는 글과 거래를 읽는다: keccak, EIP-712 해시, 거래 자료(calldata) 풀기. 서명하거나 접속하지 않는다."""

import re

MASK = (1 << 64) - 1
ROUNDS = [0x1, 0x8082, 0x800000000000808A, 0x8000000080008000, 0x808B, 0x80000001, 0x8000000080008081, 0x8000000000008009, 0x8A, 0x88, 0x80008009, 0x8000000A,
          0x8000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008]
MOVES = [(10, 1), (7, 3), (11, 6), (17, 10), (18, 15), (3, 21), (5, 28), (16, 36), (8, 45), (21, 55), (24, 2), (4, 14), (15, 27), (23, 41), (19, 56), (13, 8), (12, 25), (2, 43), (20, 62), (14, 18), (22, 39), (9, 61), (6, 20), (1, 44)]
MAX_DEPTH = 12


def _mix(s):
    for constant in ROUNDS:
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ ((c[(x + 1) % 5] << 1 | c[(x + 1) % 5] >> 63) & MASK) for x in range(5)]
        s = [s[i] ^ d[i % 5] for i in range(25)]
        held = s[1]
        for to, by in MOVES:
            held, s[to] = s[to], (held << by | held >> (64 - by)) & MASK
        s = [s[y + x] ^ (~s[y + (x + 1) % 5] & MASK & s[y + (x + 2) % 5]) for y in range(0, 25, 5) for x in range(5)]
        s[0] ^= constant
    return s


def keccak(data):
    """이더리움의 해시. hashlib의 sha3_256과는 채우는 값이 달라 결과도 다르다."""
    data = data + b"\x01" + b"\0" * (135 - len(data) % 136)
    data = data[:-1] + bytes([data[-1] | 0x80])
    state = [0] * 25
    for start in range(0, len(data), 136):
        for i in range(17):
            state[i] ^= int.from_bytes(data[start + i * 8:start + i * 8 + 8], "little")
        state = _mix(state)
    return b"".join(word.to_bytes(8, "little") for word in state[:4])


ADDRESS = re.compile(r"0[xX][0-9a-fA-F]{40}")


def checksum(address):
    """대소문자로 오타를 알아보게 적은 주소(EIP-55)."""
    low = address[2:].lower()
    marks = keccak(low.encode()).hex()
    return "0x" + "".join(c.upper() if int(mark, 16) >= 8 else c for c, mark in zip(low, marks))


def odd_case(address):
    """대문자와 소문자가 섞였는데 규칙과 맞지 않는 주소."""
    body = address[2:]
    return body != body.lower() and body != body.upper() and checksum(address)[2:] != body


def number(value):
    if isinstance(value, bool):
        raise ValueError("숫자 자리에 참이나 거짓이 있습니다.")
    if isinstance(value, float):
        if value != int(value):
            raise ValueError("소수는 넣을 수 없습니다.")
        return int(value)
    if isinstance(value, str) and len(value) < 100 and re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|[0-9]+)", value.strip()):
        return int(value.strip(), 16 if "x" in value.lower() else 10)
    if isinstance(value, int) and abs(value) < 1 << 300:
        return value
    raise ValueError("숫자를 읽지 못했습니다.")


def raw(value):
    if isinstance(value, str) and re.fullmatch(r"0[xX](?:[0-9a-fA-F]{2})*", value):
        return bytes.fromhex(value[2:])
    raise ValueError("0x로 시작하는 값을 읽지 못했습니다.")


# --- EIP-712 -----------------------------------------------------------------------------------------
KINDS = re.compile(r"(\w{1,200})((?:\[\d{0,6}\]){0,6})")


def _fields(types, name):
    fields = types.get(name)
    if not isinstance(fields, list) or not all(isinstance(f, dict) and isinstance(f.get("name"), str) and isinstance(f.get("type"), str) for f in fields) or len(fields) > 200:
        raise ValueError(f"`types`에서 필요한 모양을 찾지 못했습니다.")
    return fields


def _needs(types, name, found):
    if name in found or name not in types or len(found) > 100:
        return found
    found.add(name)
    for field in _fields(types, name):
        if m := KINDS.fullmatch(field["type"]):
            _needs(types, m[1], found)
    return found


def type_text(types, name):
    others = sorted(_needs(types, name, set()) - {name})
    return "".join(f"{one}({','.join(f['type'] + ' ' + f['name'] for f in _fields(types, one))})" for one in [name, *others])


def _encode(types, kind, value, depth, seen):
    if depth > MAX_DEPTH:
        raise ValueError("너무 깊게 겹친 글입니다.")
    seen[0] += 1
    if seen[0] > 5000:
        raise ValueError("칸이 너무 많습니다.")
    if kind.endswith("]"):
        inner, size = kind[:-1].rsplit("[", 1)
        if not isinstance(value, list) or size and len(value) != int(size):
            raise ValueError("목록의 길이가 맞지 않습니다.")
        return keccak(b"".join(_encode(types, inner, one, depth + 1, seen) for one in value))
    if kind in types:
        return _struct(types, kind, value, depth + 1, seen)
    if kind == "string":
        if not isinstance(value, str):
            raise ValueError("글 자리에 다른 값이 있습니다.")
        return keccak(value.encode("utf-8", "replace"))
    if kind == "bytes":
        return keccak(raw(value))
    if kind == "bool":
        if not isinstance(value, bool):
            raise ValueError("참이나 거짓을 읽지 못했습니다.")
        return int(value).to_bytes(32, "big")
    if kind == "address":
        if not isinstance(value, str) or not ADDRESS.fullmatch(value):
            raise ValueError("주소를 읽지 못했습니다.")
        return bytes(12) + bytes.fromhex(value[2:])
    if m := re.fullmatch(r"bytes(\d{1,2})", kind):
        data = raw(value)
        if len(data) != int(m[1]) or not 0 < int(m[1]) <= 32:
            raise ValueError("값의 길이가 맞지 않습니다.")
        return data.ljust(32, b"\0")
    if m := re.fullmatch(r"(u?)int(\d{0,3})", kind):
        bits, given = int(m[2] or 256), number(value)
        low, high = (0, 1 << bits) if m[1] else (-(1 << bits - 1), 1 << bits - 1)
        if not 0 < bits <= 256 or not low <= given < high:
            raise ValueError("숫자가 칸에 들어가지 않습니다.")
        return (given % (1 << 256)).to_bytes(32, "big")
    raise ValueError("모르는 자료 모양이 있습니다.")


def _struct(types, name, value, depth, seen):
    if not isinstance(value, dict):
        raise ValueError("묶음 자리에 다른 값이 있습니다.")
    out = keccak(type_text(types, name).encode())
    for field in _fields(types, name):
        if field["name"] not in value:
            raise ValueError("서명할 글에 빠진 칸이 있습니다.")
        out += _encode(types, field["type"], value[field["name"]], depth, seen)
    return keccak(out)


DOMAIN = [("name", "string"), ("version", "string"), ("chainId", "uint256"), ("verifyingContract", "address"), ("salt", "bytes32")]


def typed_hashes(data):
    """(도메인 해시, 메시지 해시, 서명하는 해시). 하드웨어 지갑의 작은 화면에 뜨는 값이다."""
    types, domain, primary = data.get("types"), data.get("domain"), data.get("primaryType")
    if not isinstance(types, dict) or not isinstance(domain, dict) or not isinstance(primary, str):
        raise ValueError("`types`, `domain`, `primaryType`이 있어야 합니다.")
    if "EIP712Domain" not in types:
        types = {**types, "EIP712Domain": [{"name": n, "type": t} for n, t in DOMAIN if n in domain]}
    seen = [0]
    first = _struct(types, "EIP712Domain", domain, 0, seen)
    if primary == "EIP712Domain":
        return first.hex(), "", keccak(b"\x19\x01" + first).hex()
    second = _struct(types, primary, data.get("message"), 0, seen)
    return first.hex(), second.hex(), keccak(b"\x19\x01" + first + second).hex()


# --- 거래 자료 ---------------------------------------------------------------------------------------
def split_types(text):
    parts, depth, start = [], 0, 0
    for i, c in enumerate(text):
        depth += (c == "(") - (c == ")")
        if c == "," and not depth:
            parts.append(text[start:i])
            start = i + 1
    return parts + [text[start:]] if text else []


def _moving(kind):
    """길이가 정해지지 않은 자료인가."""
    if kind.endswith("[]") or kind in ("bytes", "string"):
        return True
    return kind.startswith("(") and any(_moving(k) for k in split_types(kind[1:-1]))


def _size(kind):
    if _moving(kind) or not kind.startswith("("):
        return 32
    return sum(_size(k) for k in split_types(kind[1:-1]))


def _word(data, at):
    if at < 0 or at + 32 > len(data):
        raise ValueError("자료가 중간에서 끊겼습니다.")
    return int.from_bytes(data[at:at + 32], "big")


def _tuple(kinds, data, base, depth, left):
    out, at = [], base
    for kind in kinds:
        out.append(_value(kind, data, base + _word(data, at) if _moving(kind) else at, depth, left))
        at += _size(kind)
    return out


def _value(kind, data, at, depth, left):
    left[0] -= 1
    if depth > MAX_DEPTH or left[0] < 0:
        raise ValueError("자료가 너무 큽니다.")
    if kind.endswith("[]"):
        count = _word(data, at)
        if count > 1000:
            raise ValueError("목록이 너무 깁니다.")
        return _tuple([kind[:-2]] * count, data, at + 32, depth + 1, left)
    if kind.startswith("("):
        return _tuple(split_types(kind[1:-1]), data, at, depth + 1, left)
    if kind in ("bytes", "string"):
        size = _word(data, at)
        if at + 32 + size > len(data):
            raise ValueError("자료가 중간에서 끊겼습니다.")
        return data[at + 32:at + 32 + size]
    word = _word(data, at)
    if kind == "address":
        if word >> 160:
            raise ValueError("주소의 앞이 0이 아닙니다.")
        return checksum("0x" + word.to_bytes(20, "big").hex())
    if kind == "bool":
        if word > 1:
            raise ValueError("참이나 거짓이 아닙니다.")
        return bool(word)
    if kind.startswith("uint"):
        if word >> int(kind[4:]):
            raise ValueError("숫자가 칸에 들어가지 않습니다.")
        return word
    return data[at:at + int(kind[5:])]


def decode(kinds, data):
    return _tuple(split_types(kinds), data, 0, 0, [5000])


CALLS = [
    "approve(address,uint256)", "increaseAllowance(address,uint256)", "increaseApproval(address,uint256)", "decreaseAllowance(address,uint256)", "setApprovalForAll(address,bool)", "transfer(address,uint256)", "transferFrom(address,address,uint256)",
    "safeTransferFrom(address,address,uint256)", "safeTransferFrom(address,address,uint256,bytes)", "safeTransferFrom(address,address,uint256,uint256,bytes)", "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)", "permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)", "approve(address,address,uint160,uint48)", "lockdown((address,address)[])", "invalidateNonces(address,address,uint48)",
    "multicall(bytes[])", "multicall(uint256,bytes[])", "aggregate3((address,bool,bytes)[])", "executeBatch((address,uint256,bytes)[])", "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
    "transferOwnership(address)", "upgradeTo(address)", "upgradeToAndCall(address,bytes)", "grantRole(bytes32,address)", "deposit()", "withdraw(uint256)", "swap()", "mint()",
    "claim()", "Claim()", "claimRewards()", "claimReward()", "ClaimReward()", "ClaimRewards()", "claim(address)", "Claim(address)", "SecurityUpdate()", "securityUpdate()", "Connect()", "connect()", "networkMerge()", "NetworkMerge()",
]
SELECTORS = {keccak(call.encode())[:4]: call for call in CALLS}


def read_call(data):
    """(함수의 이름, 값의 목록). 모르는 함수면 이름이 빈 글."""
    call = SELECTORS.get(bytes(data[:4]))
    if not call:
        return "", []
    name, kinds = call[:-1].split("(", 1)
    return name, decode(kinds, bytes(data[4:]))
