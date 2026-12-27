"""서명한 꾸러미(CMS SignedData, PKCS #7)에서 안에 든 글과 서명한 사람을 꺼내고, 서명 뒤에 바뀌지 않았는지 확인한다."""

import warnings
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

SIGNED = bytes.fromhex("2a864886f70d010702")
DIGEST = bytes.fromhex("2a864886f70d010904")
PSS = bytes.fromhex("2a864886f70d01010a")
HASHES = {"2b0e03021a": hashes.SHA1, "608648016503040201": hashes.SHA256, "608648016503040202": hashes.SHA384, "608648016503040203": hashes.SHA512}


@dataclass
class Node:
    tag: int
    raw: bytes  # 머리까지 모두
    body: bytes
    end: int

    def kids(self):
        out, at = [], 0
        while at < len(self.body):
            node = read_node(self.body, at)
            if node.raw[:2] == b"\0\0":
                break
            out.append(node)
            at = node.end
        return out

    def text(self):
        """나눠 적은 바이트열도 하나로 잇는다."""
        return b"".join(k.text() for k in self.kids()) if self.tag & 0x20 else self.body


def read_node(data, at, depth=0) -> Node:
    if at + 2 > len(data) or depth > 30:
        raise ValueError("서명한 꾸러미가 중간에 끊겼습니다.")
    tag, size, start = data[at], data[at + 1], at + 2
    if size == 0x80:  # 길이를 적지 않은 모양. 빈 칸 두 개(00 00)가 나올 때까지
        where = start
        while data[where:where + 2] != b"\0\0":
            where = read_node(data, where, depth + 1).end
        return Node(tag, data[at:where + 2], data[start:where], where + 2)
    if size & 0x80:
        n = size & 0x7F
        size, start = int.from_bytes(data[start:start + n], "big"), start + n
    if start + size > len(data):
        raise ValueError("서명한 꾸러미가 중간에 끊겼습니다.")
    return Node(tag, data[at:start + size], data[start:start + size], start + size)


@dataclass
class Signed:
    content: bytes
    certs: list = field(default_factory=list)
    signers: list = field(default_factory=list)  # (인증서 또는 None, 맞는지: True, False, None은 모름)


def is_cms(data) -> bool:
    return data[:1] == b"\x30" and SIGNED in data[:40]


def read_cms(data: bytes) -> Signed:
    outer = read_node(data, 0).kids()
    if len(outer) < 2 or outer[0].body != SIGNED:
        raise ValueError("서명한 꾸러미가 아닙니다.")
    try:
        parts = outer[1].kids()[0].kids()
        content = parts[2].kids()[1].kids()[0].text()
    except IndexError:
        raise ValueError("서명만 있고 내용이 없습니다.") from None
    out = Signed(content)
    for box in parts[3:]:
        for node in box.kids() if box.tag == 0xA0 else []:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    out.certs.append(x509.load_der_x509_certificate(node.raw))
            except ValueError:  # 읽지 못하는 인증서. 없어도 내용은 보여 준다
                continue
    for signer in parts[-1].kids() if parts[-1].tag == 0x31 else []:
        try:
            out.signers.append(check(signer.kids(), content, out.certs))
        except (ValueError, IndexError, UnsupportedAlgorithm):
            out.signers.append((None, None))
    return out


def find_cert(who, certs):
    for cert in certs:
        try:
            if who.tag == 0x30:
                name, number = who.kids()
                if cert.issuer.public_bytes() == name.raw and cert.serial_number == int.from_bytes(number.body, "big", signed=True):
                    return cert
            elif cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest == who.text():
                return cert
        except (ValueError, x509.ExtensionNotFound):
            continue
    return None


def check(parts, content, certs):
    cert = find_cert(parts[1], certs)
    how = HASHES.get(parts[2].kids()[0].body.hex())
    attrs = parts[3] if parts[3].tag == 0xA0 else None
    algorithm, value = parts[4 if attrs else 3], parts[5 if attrs else 4].body
    if cert is None or how is None:
        return cert, None
    signed = content
    if attrs:
        said = [a.kids()[1].kids()[0].body for a in attrs.kids() if a.kids()[0].body == DIGEST]
        mark = hashes.Hash(how())
        mark.update(content)
        if not said or said[0] != mark.finalize():
            return cert, False
        signed = b"\x31" + attrs.raw[1:]  # 서명할 때는 SET으로 적은 것을 쓴다
    key = cert.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            name = algorithm.kids()[0].body
            key.verify(value, signed, padding.PSS(padding.MGF1(how()), padding.PSS.AUTO) if name == PSS else padding.PKCS1v15(), how())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(value, signed, ec.ECDSA(how()))
        else:
            return cert, None
    except InvalidSignature:
        return cert, False
    except UnsupportedAlgorithm:
        return cert, None
    return cert, True
