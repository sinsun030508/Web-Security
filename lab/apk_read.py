"""안드로이드 앱 파일(.apk, .apks, .xapk)을 풀지도 실행하지도 않고 읽는다: 매니페스트, 이름, 권한, 서명, 안에 든 파일."""

import io
import re
import struct
import warnings
import zipfile
import zlib
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7

from lab.axml_read import Ref, Table, read_axml

MAX_PART, MAX_NAMES = 60_000_000, 200_000
BLOCKS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
KINDS = ("activity", "activity-alias", "service", "receiver", "provider")


@dataclass
class Entry:
    name: str
    flags: int
    method: int
    packed: int
    size: int
    at: int


@dataclass
class Part:
    kind: str
    name: str
    permission: str
    exported: object  # True, False, 적지 않았으면 None
    enabled: bool
    actions: list
    categories: list


@dataclass
class App:
    package: str = ""
    label: str = ""
    label_ko: str = ""
    version: str = ""
    code: int = 0
    low: int = 1
    target: int = 1
    permissions: dict = field(default_factory=dict)  # 이름 → 이 버전까지만(없으면 0)
    parts: list = field(default_factory=list)
    flags: dict = field(default_factory=dict)
    signers: list = field(default_factory=list)  # (서명 방식, 인증서)
    names: list = field(default_factory=list)
    inner: list = field(default_factory=list)  # 안에 든 다른 앱: (파일 이름, App 또는 None)
    odd: list = field(default_factory=list)
    split: str = ""
    splits: int = 0


class Box:
    """ZIP의 목록만 보고 읽는다. 안드로이드가 넘어가는 이상한 값에서 멈추지 않도록 직접 읽는다."""

    def __init__(self, data):
        self.data, self.entries = data, {}
        end = data.rfind(b"PK\x05\x06", max(0, len(data) - 66_000))
        if end < 0 or end + 22 > len(data):
            raise ValueError("파일이 끝까지 있지 않습니다. 다 내려받았는지 확인해 주세요.")
        count, _size, self.start = struct.unpack_from("<HII", data, end + 10)
        at = self.start
        self.twice = set()
        for _ in range(min(count, MAX_NAMES)):
            if data[at:at + 4] != b"PK\x01\x02":
                break
            flags, method, _t, _d, _crc, packed, size, n, extra, note, _a, _b, _c, where = struct.unpack_from("<HHHHIIIHHHHHII", data, at + 8)
            name = data[at + 46:at + 46 + n].decode("utf-8", "replace")
            if name in self.entries:
                self.twice.add(name)
            self.entries[name] = Entry(name, flags, method, packed, size, where)
            at += 46 + n + extra + note
        if not self.entries:
            raise ValueError("ZIP의 목록을 읽지 못했습니다.")

    def read(self, name, limit=MAX_PART):
        """(내용, 이상한 점). 모르는 압축 방식은 안드로이드처럼 압축하지 않은 것으로 읽는다."""
        e = self.entries.get(name)
        if e is None or self.data[e.at:e.at + 4] != b"PK\x03\x04":
            return b""
        n, extra = struct.unpack_from("<HH", self.data, e.at + 26)
        at = e.at + 30 + n + extra
        if e.method != 8:
            return self.data[at:at + min(e.size or e.packed, limit)]
        body = self.data[at:at + min(e.packed, limit * 2 + 1000)]
        try:
            return zlib.decompressobj(-15).decompress(body, limit)
        except zlib.error:
            return b""


def said(value, table, language=""):
    if isinstance(value, Ref):
        got = table.find(value, language) if table else None
        return "" if got is None else str(got)
    return "" if value is None or language else str(value)


def number(value, table, default):
    if isinstance(value, Ref):
        value = table.find(value) if table else None
    if isinstance(value, bool) or value in (None, ""):
        return default
    try:
        return int(value)
    except ValueError:
        return 10_000 if isinstance(value, str) else default  # 아직 나오지 않은 판의 이름


def truth(value, table):
    if isinstance(value, Ref):
        value = table.find(value) if table else None
    if isinstance(value, str):
        return {"true": True, "false": False}.get(value.lower())
    return None if value is None else bool(value)


def full_name(name, package):
    return package + name if name.startswith(".") else f"{package}.{name}" if name and "." not in name else name


def fill(app, root, table):
    app.package, app.split = str(root.get("package", "")), str(root.get("split", ""))
    app.version, app.code = said(root.get("versionName"), table), number(root.get("versionCode"), table, 0)
    app.flags["sharedUserId"] = said(root.get("sharedUserId"), table)
    for tag in root.kids:
        if tag.name == "uses-sdk":
            app.low = number(tag.get("minSdkVersion"), table, 1)
            app.target = number(tag.get("targetSdkVersion"), table, app.low)
        elif tag.name in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m") and (name := said(tag.get("name"), table)):
            app.permissions.setdefault(name, number(tag.get("maxSdkVersion"), table, 0))
        elif tag.name == "application":
            app.label, app.label_ko = said(tag.get("label"), table), said(tag.get("label"), table, "ko")
            for flag in ("debuggable", "allowBackup", "usesCleartextTraffic", "testOnly"):
                app.flags[flag] = truth(tag.get(flag), table)
            app.flags["networkSecurityConfig"] = tag.get("networkSecurityConfig") is not None
            app.flags["enabled"] = truth(tag.get("enabled"), table)
            for part in tag.kids:
                if part.name in KINDS:
                    filters = part.all("intent-filter")
                    app.parts.append(Part(part.name, full_name(said(part.get("name"), table), app.package), said(part.get("permission"), table) or said(tag.get("permission"), table), truth(part.get("exported"), table),
                                          truth(part.get("enabled"), table) is not False, [said(a.get("name"), table) for f in filters for a in f.all("action")], [said(c.get("name"), table) for f in filters for c in f.all("category")]))
                    if not app.label and "android.intent.category.LAUNCHER" in app.parts[-1].categories:
                        app.label = said(part.get("label"), table)


# ---- 서명 ----


def pieces(data):
    """길이를 앞에 적은 조각들."""
    at = 0
    while at + 4 <= len(data):
        n = struct.unpack_from("<I", data, at)[0]
        if n > len(data) - at - 4:
            return
        yield data[at + 4:at + 4 + n]
        at += 4 + n


def first(data):
    return next(pieces(data), b"")


def block_signers(data, start):
    """ZIP의 목록 바로 앞에 적은 서명(v2, v3)."""
    if data[max(0, start - 16):start] != b"APK Sig Block 42" or start < 32:
        return
    size = struct.unpack_from("<Q", data, start - 24)[0]
    at, end = start - size, start - 24
    if size > start - 8 or at < 0:
        return
    while at + 12 <= end:
        n, number_ = struct.unpack_from("<QI", data, at)
        if n < 4 or n > end - at - 8:
            return
        if number_ in BLOCKS:
            for signer in pieces(first(data[at + 12:at + 8 + n])):
                signed = list(pieces(first(signer)))
                if len(signed) > 1 and (cert := first(signed[1])):
                    yield BLOCKS[number_], cert
        at += 8 + n


def signers(data, box):
    out = []
    for name in box.entries:
        if re.fullmatch(r"(?i)META-INF/[^/]{1,200}\.(?:RSA|DSA|EC)", name):
            body = box.read(name, 1_000_000)
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")  # 옛 앱의 서명은 규격에서 조금씩 벗어난다
                    out += [("v1", c) for c in leaf(pkcs7.load_der_pkcs7_certificates(body))]
            except Exception:  # 깨진 서명. 라이브러리가 여러 종류의 오류를 낸다
                continue
    for how, der in block_signers(data, box.start):
        try:
            out.append((how, x509.load_der_x509_certificate(der)))
        except ValueError:
            continue
    return out


def leaf(certs):
    """묶음에서 서명한 사람의 것만(다른 인증서를 발급한 쪽은 뺀다)."""
    issuers = {c.issuer for c in certs if c.issuer != c.subject}
    return [c for c in certs if c.subject not in issuers] or certs[:1]


# ---- 파일 ----


def read_apk(data: bytes, depth=0) -> App:
    box = Box(data)
    if "AndroidManifest.xml" not in box.entries:
        return read_bundle(box, depth)
    app = App(names=list(box.entries))
    table = None
    try:
        table = Table(box.read("resources.arsc"))
    except (ValueError, struct.error, IndexError):
        pass
    fill(app, read_axml(box.read("AndroidManifest.xml")), table)
    app.signers = signers(data, box)
    for name in ("AndroidManifest.xml", "classes.dex", "resources.arsc"):
        e = box.entries.get(name)
        if e and e.flags & 1:
            app.odd.append(f"{name}: 암호를 건 것처럼 표시함")
        if e and e.method not in (0, 8):
            app.odd.append(f"{name}: 없는 압축 방식({e.method})")
        if name in box.twice:
            app.odd.append(f"{name}: 같은 이름이 두 번")
    if data[:4] == b"dex\n":
        app.odd.append("파일의 맨 앞에 다른 코드(DEX)가 붙어 있음")
    for name, e in list(box.entries.items())[:20_000]:
        if depth or name.startswith("META-INF/") or e.size > MAX_PART:
            continue
        head = box.read(name, 64)
        if name.lower().endswith((".apk", ".xapk")) or head[:4] == b"PK\x03\x04" and b"AndroidManifest.xml" in box.read(name)[-200_000:]:
            app.inner.append((name, inner_app(box.read(name))))
        elif head[:4] == b"dex\n" and not re.fullmatch(r"classes\d*\.dex", name):
            app.inner.append((name, None))
    return app


def inner_app(data):
    try:
        return read_apk(data, 1)
    except (ValueError, struct.error, IndexError):
        return None


def read_bundle(box, depth):
    """.apks와 .xapk는 앱을 여러 조각으로 나눠 ZIP으로 묶은 것."""
    names = [n for n in box.entries if n.lower().endswith(".apk")]
    if depth or not names:
        raise ValueError("안드로이드 앱 파일이 아닙니다. 안에 AndroidManifest.xml이 없습니다.")
    for name in sorted(names, key=lambda n: ("base" not in n.lower(), -box.entries[n].size))[:20]:
        app = inner_app(box.read(name))
        if app and not app.split:
            app.splits = len(names)
            return app
    raise ValueError("묶음 안에서 앱의 본체를 찾지 못했습니다.")


def is_apk(data) -> bool:
    if not isinstance(data, bytes) or data[:4] not in (b"PK\x03\x04", b"dex\n") and data[:2] != b"PK":
        return False
    tail = data[-3_000_000:]
    return b"AndroidManifest.xml" in tail and (b"classes.dex" in tail or b"resources.arsc" in tail or b"AndroidManifest.xml" in data[:300]) or b"base.apk" in tail


def pack(files) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as box:
        for name, data in files.items():
            box.writestr(name, data)
    return out.getvalue()
