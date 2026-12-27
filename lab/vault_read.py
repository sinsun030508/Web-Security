"""비밀번호를 저장하는 앱에서 내보낸 파일을 읽는다: 크롬·파이어폭스·사파리 같은 CSV, 비트워든·프로톤의 JSON, KeePass의 XML, 1Password의 .1pux.

읽은 값은 판정하는 동안만 들고 있고, 화면에 비밀번호를 내보내는 것은 어디에도 없다.
"""

import csv
import io
import json
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from xml.etree import ElementTree

from lab.cookie_rules import site_of, split_url

MAX_TEXT, MAX_ITEMS = 5_000_000, 20_000
LOCKED = "암호로 잠긴 파일입니다. 비밀번호를 모르는 사람은 읽을 수 없으니 잘 내보낸 것입니다. 이 도구도 안을 볼 수 없습니다."
NAMES = {  # 칸의 이름에서 글자와 숫자만 남겨 견준다
    "name": "name title account sitename 이름 제목", "url": "url loginuri uri website websites websiteaddress webaddress website주소 hostname matchurl 주소 웹사이트",
    "user": "username loginusername login loginname user email 사용자이름 아이디", "password": "password loginpassword pwd 비밀번호 암호",
    "totp": "totp logintotp otpauth otpsecret otpurl twofasecret onetimepassword 확인코드", "note": "note notes extra comments additionalinfo description 메모",
}
COLUMNS = {word: kind for kind, words in NAMES.items() for word in words.split()}


@dataclass
class Item:
    name: str = ""
    user: str = ""
    password: str = field(default="", repr=False)
    urls: list = field(default_factory=list)
    totp: str = field(default="", repr=False)
    note: str = field(default="", repr=False)
    more: bool = False  # 카드나 신분증, 통째로 적어 둔 글처럼 로그인이 아닌 것
    passkey: bool = False

    def hosts(self):
        out = []
        for url in self.urls:
            url = url if "://" in url else "https://" + url
            host = split_url(url)[1]
            if host and "." in host:
                out.append(host)
        return out

    def site(self):
        hosts = self.hosts()
        return site_of(hosts[0]) if hosts else self.name.strip().lower()


@dataclass
class Vault:
    kind: str
    items: list


def word(value) -> str:
    return value if isinstance(value, str) else ""


def table(value) -> dict:
    return value if isinstance(value, dict) else {}


def rows(value) -> list:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


# ---- CSV ----


def head_of(text):
    """첫 줄의 칸 이름과 나눈 글자. 비밀번호 목록이 아니면 None"""
    first = text.lstrip("\ufeff \r\n")[:3000].split("\n")[0].rstrip("\r")
    for mark in ",;\t":
        try:
            cells = next(csv.reader([first], delimiter=mark), [])
        except csv.Error:
            continue
        kinds = [COLUMNS.get(re.sub(r"[\W_]+", "", c.lower())) for c in cells]
        if "password" in kinds and len(kinds) > 2 and ("url" in kinds or {"name", "user"} <= set(kinds) and "totp" in kinds):
            return cells, kinds, mark
    return None


def maker(cells):
    names = {c.strip().lower() for c in cells}
    for need, kind in (({"login_uri", "login_password"}, "비트워든"), ({"httprealm", "guid"}, "파이어폭스"), ({"grouping", "extra"}, "라스트패스"), ({"title", "otpauth"}, "사파리 또는 1Password"), ({"group", "title", "icon"}, "KeePassXC"),
                       ({"otpsecret"}, "대시레인"), ({"otpurl"}, "대시레인"), ({"cardnumber", "cvc"}, "노드패스"), ({"rffieldsv2"}, "로보폼"), ({"web site", "login name"}, "KeePass")):
        if need <= names:
            return kind
    return "크롬 계열" if [c.strip().lower() for c in cells][:4] == ["name", "url", "username", "password"] else "CSV"


def read_csv(text) -> Vault:
    cells, kinds, mark = head_of(text)
    out = []
    try:
        for n, row in enumerate(csv.reader(io.StringIO(text.lstrip("\ufeff \r\n"), newline=""), delimiter=mark)):
            if not n or not any(row) or "chrome://FirefoxAccounts" in row:  # 파이어폭스 계정의 세션 값
                continue
            item = Item()
            for kind, value in zip(kinds, row):
                if kind == "url" and value.strip():
                    item.urls += [u for u in re.split(r",(?=\w{2,12}://)|\s+", value.strip()) if u]
                elif kind and kind != "url" and not getattr(item, kind):
                    setattr(item, kind, value)
            out.append(item)
            if len(out) >= MAX_ITEMS:
                break
    except csv.Error as exc:
        raise ValueError("CSV의 칸을 나누지 못했습니다. 따옴표가 깨졌는지 확인해 주세요.") from exc
    return Vault(maker(cells), out)


# ---- JSON ----


def from_bitwarden(data):
    for item in rows(data.get("items")):
        login = table(item.get("login"))
        secret = [f for f in rows(item.get("fields")) if f.get("type") == 1 and word(f.get("value"))]
        yield Item(word(item.get("name")), word(login.get("username")), word(login.get("password")), [word(u.get("uri")) for u in rows(login.get("uris")) if word(u.get("uri"))],
                   word(login.get("totp")), "\n".join([word(item.get("notes")), *(f"{word(f.get('name'))}: {f['value']}" for f in secret)]), item.get("type") in (2, 3, 4, 5), bool(login.get("fido2Credentials")))


def from_proton(data):
    for vault in table(data.get("vaults")).values():
        for item in rows(table(vault).get("items")):
            inner = table(item.get("data"))
            got, about = table(inner.get("content")), table(inner.get("metadata"))
            codes = [word(table(f.get("data")).get("totpUri")) for f in rows(inner.get("extraFields"))]
            urls = got.get("urls") if isinstance(got.get("urls"), list) else []
            yield Item(word(about.get("name")), word(got.get("itemUsername")) or word(got.get("username")) or word(got.get("itemEmail")), word(got.get("password")), [u for u in urls if word(u)],
                       word(got.get("totpUri")) or next((c for c in codes if c), ""), word(about.get("note")), inner.get("type") != "login", bool(got.get("passkeys")))


def from_1password(data):
    for account in rows(data.get("accounts")):
        for vault in rows(account.get("vaults")):
            for item in rows(vault.get("items")):
                about, got = table(item.get("overview")), table(item.get("details"))
                fields = {word(f.get("designation")): word(f.get("value")) for f in rows(got.get("loginFields"))}
                inner = [table(f.get("value")) for s in rows(got.get("sections")) for f in rows(s.get("fields"))]
                hidden = [word(table(f.get("value")).get("concealed")) for s in rows(got.get("sections")) for f in rows(s.get("fields")) if f.get("id") == "password"]
                password = fields.get("password", "") or word(got.get("password")) or (hidden[0] if hidden else "")
                urls = [word(u.get("url")) for u in rows(about.get("urls")) if word(u.get("url"))] or [u for u in [word(about.get("url"))] if u]
                yield Item(word(about.get("title")), fields.get("username", ""), password, urls, next((word(v["totp"]) for v in inner if word(v.get("totp"))), ""), word(got.get("notesPlain")), not password, bool(got.get("passkey")))


def is_locked(data) -> bool:
    return data.get("encrypted") is True and bool({"encKeyValidation_DO_NOT_EDIT", "data", "items"} & set(data))


def read_json(text) -> Vault:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValueError("JSON을 읽지 못했습니다. 파일이 중간에 잘렸는지 확인해 주세요.") from exc
    data = table(data)
    if is_locked(data):
        raise ValueError(LOCKED)
    for key, kind, read in (("vaults", "프로톤 패스", from_proton), ("accounts", "1Password", from_1password), ("items", "비트워든", from_bitwarden)):
        if key in data:
            return Vault(kind, list(read(data))[:MAX_ITEMS])
    raise ValueError("비밀번호 앱에서 내보낸 JSON이 아닙니다.")


# ---- XML과 1pux ----


def read_xml(text) -> Vault:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("개체(ENTITY)를 만드는 XML은 읽지 않습니다.")
    try:
        root = ElementTree.fromstring(re.sub(r"\A\s*<\?xml[^>]{0,200}\?>", "", text.lstrip("\ufeff")))
    except (ElementTree.ParseError, ValueError, LookupError) as exc:
        raise ValueError("XML을 읽지 못했습니다. 파일이 중간에 잘렸는지 확인해 주세요.") from exc
    if root.tag != "KeePassFile":
        raise ValueError("KeePass에서 내보낸 XML이 아닙니다.")
    trash = (root.findtext("Meta/RecycleBinUUID") or "").strip()
    out, todo = [], root.findall("Root/Group")
    while todo and len(out) < MAX_ITEMS:
        group = todo.pop()
        if trash and (group.findtext("UUID") or "").strip() == trash:
            continue
        todo += group.findall("Group")
        for entry in group.findall("Entry"):  # History 안의 옛 값은 세지 않는다
            got = {(s.findtext("Key") or ""): (s.findtext("Value") or "") for s in entry.findall("String")}
            out.append(Item(got.get("Title", ""), got.get("UserName", ""), got.get("Password", ""), [u for u in [got.get("URL", ""), *(v for k, v in got.items() if k.startswith("KP2A_URL"))] if u.strip()],
                            next((got[k] for k in ("otp", "TOTP Seed", "TimeOtp-Secret-Base32", "TimeOtp-Secret") if got.get(k)), ""), got.get("Notes", ""), False, any(k.startswith("KPEX_PASSKEY") for k in got)))
    return Vault("KeePass", out)


def is_1pux(data) -> bool:
    return isinstance(data, bytes) and data[:2] == b"PK" and b"export.data" in data and b"export.attributes" in data


def read_1pux(data) -> Vault:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box, box.open("export.data") as inner:
            text = inner.read(MAX_TEXT + 1)
    except (zipfile.BadZipFile, zlib.error, KeyError, OSError, RuntimeError, NotImplementedError, EOFError, ValueError) as exc:
        raise ValueError("1Password의 파일(.1pux)을 풀지 못했습니다.") from exc
    if len(text) > MAX_TEXT:
        raise ValueError("파일이 너무 큽니다. 5MB까지 봅니다.")
    return read_json(text.decode("utf-8", "replace"))


def is_vault(text) -> bool:
    if not isinstance(text, str):
        return False
    head = text[:20_000].lstrip("\ufeff \r\n\t")
    if head[:1] == "{":
        return '"items"' in text and ('"login"' in text and bool(re.search(r'"(?:folders|collections)"\s{0,20}:\s{0,20}[\[{]', head)) or '"vaults"' in text and '"itemId"' in text) or '"encKeyValidation_DO_NOT_EDIT"' in head
    if head[:1] == "<":
        return "<KeePassFile" in head[:500]
    return "\n" in head and head_of(head) is not None


def read_vault(data) -> Vault:
    if isinstance(data, bytes):
        if is_1pux(data):
            return read_1pux(data)
        data = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    if len(data) > MAX_TEXT:
        raise ValueError("파일이 너무 큽니다. 5MB까지 봅니다.")
    head = data.lstrip("\ufeff \r\n\t")[:1]
    if head == "{":
        return read_json(data.lstrip("\ufeff"))
    if head == "<":
        return read_xml(data)
    if head_of(data) is None:
        raise ValueError("비밀번호 앱에서 내보낸 목록을 찾지 못했습니다. 첫 줄에 칸의 이름(url, username, password)이 있는 CSV나 JSON, XML을 넣어 주세요.")
    return read_csv(data)
