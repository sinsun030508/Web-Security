"""security.txt 만들기와 살펴보기: 취약점을 찾은 사람이 연락할 곳을 적는 파일(RFC 9116)을 만들고 검사한다.

사이트에 접속하지 않고, 넣은 글을 저장하지 않는다. 항목 이름은 IANA의 security.txt Fields 등록부에서 2026년 12월에 확인했다.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from flask import render_template, request

from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean

MAX_TEXT, MAX_ROWS, MAX_LINKS = 32_000, 200, 5
PLACE = "/.well-known/security.txt"
KOREA = timezone(timedelta(hours=9))
# 소문자 이름: (바른 이름, 뜻)
FIELDS = {name.lower(): (name, why) for name, why in {
    "Contact": "취약점을 알릴 곳입니다. 앞에 적은 것부터 먼저 씁니다.", "Expires": "이 날이 지나면 파일을 믿지 말라는 뜻입니다.",
    "Canonical": "이 파일의 진짜 주소입니다.", "Encryption": "내용을 암호화할 공개 키가 있는 곳입니다.", "Policy": "어디까지 시험해도 되는지 적은 문서입니다.",
    "Preferred-Languages": "읽을 수 있는 언어입니다.", "Acknowledgments": "알려 준 사람에게 고마움을 전하는 페이지입니다.", "Hiring": "보안 일자리 안내입니다.",
    "CSAF": "보안 공지를 기계가 읽는 모양으로 모은 곳입니다.", "Bug-Bounty": "보상을 주는지 알리는 항목입니다."}.items()}
ONCE = ("expires", "preferred-languages", "bug-bounty")
WEB = ("canonical", "encryption", "policy", "acknowledgments", "hiring", "csaf")  # 주소를 적는 항목
MAIL = re.compile(r"[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}", re.A)
PHONE = re.compile(r"\+?[0-9][0-9 ()-]{4,24}")
LANGUAGE = re.compile(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,3}")
WHEN = re.compile(r"(\d{4}-\d\d-\d\d)[Tt](\d\d:\d\d:\d\d)(?:\.\d{1,9})?([Zz]|[+-]\d\d:\d\d)", re.A)
ROW = re.compile(r"([A-Za-z][\w-]{0,60})[ \t]*:(.*)", re.A)
KNOWN = re.compile(rf"^(?:{'|'.join(FIELDS)})[ \t]*:", re.I | re.M)


@dataclass
class Issue:
    severity: str
    title: str
    line: int  # 0이면 파일 전체의 일
    source: str
    why: str
    fix: str
    good: str = ""


@dataclass
class Looked:
    rows: list = field(default_factory=list)  # (줄 번호, 이름, 값, 뜻)
    issues: list = field(default_factory=list)
    left: int | None = None  # 끝나는 날까지 남은 날
    signed: bool = False
    cut: bool = False


def is_security_txt(text: str) -> bool:
    """메일이나 응답 헤더에도 같은 이름이 있으므로, 이 파일에만 있는 모양을 본다."""
    names = {m.group().rstrip(" \t:").lower() for m in KNOWN.finditer(text[:MAX_TEXT])}
    return "contact" in names and (len(names) > 1 or bool(re.search(r"^contact[ \t]*:[ \t]*(?:mailto:|https?:|tel:)", text[:MAX_TEXT], re.I | re.M)))


def read_time(value: str) -> datetime | None:
    m = WHEN.fullmatch(value)
    try:
        return datetime.fromisoformat(f"{m[1]}T{m[2]}" + ("+00:00" if m[3] in "Zz" else m[3])) if m else None
    except ValueError:
        return None


def good_link(value: str) -> bool:
    try:
        parts = urlsplit(value)
        return parts.scheme.lower() == "https" and bool(parts.hostname) and not re.search(r"\s", value)
    except ValueError:
        return False


def look_file(text: str, now: datetime | None = None) -> Looked | None:
    now = now or datetime.now(timezone.utc)
    text = text.replace("\r\n", "\n").lstrip("\ufeff")
    looked, seen = Looked(cut=len(text) > MAX_TEXT or text.count("\n") >= MAX_ROWS), {}
    sample_end = f"Expires: {ending(now)}"

    def add(severity, title, line, source, why, fix, good=""):
        looked.issues.append(Issue(severity, title, line, hide(clean(source, 300)), why, fix, good))

    rows = text[:MAX_TEXT].split("\n")[:MAX_ROWS]
    looked.signed = rows[0].strip() == "-----BEGIN PGP SIGNED MESSAGE-----"
    in_head = looked.signed
    for number, row in enumerate(rows, 1):
        if looked.signed:
            if row.startswith("-----BEGIN PGP SIGNATURE-----"):
                break
            if in_head:  # 서명한 글은 빈 줄 뒤에서 시작한다
                in_head = bool(row.strip())
                continue
            row = row.removeprefix("- ")
        if not row.strip() or row.startswith("#"):
            continue
        m = ROW.fullmatch(row)
        if not m:
            add("중간", "읽을 수 없는 줄", number, row, "`이름: 값` 모양도 아니고 `#`으로 시작하는 설명도 아닙니다. 읽는 프로그램이 파일 전체를 버릴 수 있습니다.", "설명이라면 앞에 `#`을 붙이고, 아니면 지웁니다.")
            continue
        key, value = m[1].lower(), m[2].strip()
        name, why = FIELDS.get(key, (m[1], "표준에 없는 이름입니다."))
        shown = hide(clean(row, 400)).partition(":")[2].strip()  # 이름까지 함께 보아야 비밀 값인지 안다
        looked.rows.append((number, clean(name, 60), shown, why))
        if key not in FIELDS:
            near = {"acknowledgements": "Acknowledgments", "acknowledgement": "Acknowledgments", "acknowledgment": "Acknowledgments", "contacts": "Contact", "expire": "Expires", "expiry": "Expires", "language": "Preferred-Languages",
                    "languages": "Preferred-Languages", "preferred-language": "Preferred-Languages"}.get(key)
            add("낮음", "표준에 없는 이름", number, row, "읽는 쪽이 이 줄을 무시합니다.", f"`{near}`로 고칩니다." if near else "철자를 확인하고, 필요 없으면 지웁니다.", f"{near}: {hide(clean(value, 300))}" if near else "")
            continue
        seen.setdefault(key, []).append((number, value))
        if key in ONCE and len(seen[key]) > 1:
            add("중간", f"{name}가 두 번 나옴", number, row, "한 번만 적을 수 있는 항목입니다. 어느 줄을 믿을지 정할 수 없습니다.", "하나만 남깁니다.")
            continue
        if not value:
            add("중간", "값이 비어 있음", number, row, "이름만 있고 내용이 없습니다.", "값을 적거나 줄을 지웁니다.")
        elif not m[2].startswith(" "):
            add("낮음", "콜론 뒤에 빈칸이 없음", number, row, "표준은 콜론 뒤에 빈칸 하나를 두게 합니다. 엄격한 프로그램은 읽지 못합니다.", "빈칸을 넣습니다.", f"{name}: {hide(clean(value, 300))}")
        if value and key == "contact":
            check_contact(number, row, value, add)
        elif value and key in WEB:
            check_web(key, name, number, row, value, add)
        elif value and key == "preferred-languages" and not all(LANGUAGE.fullmatch(v.strip()) for v in value.split(",")):
            add("낮음", "언어 표시가 잘못됨", number, row, "언어는 `ko`, `en`처럼 정해진 짧은 표시로 적고 쉼표로 나눕니다.", "표시를 고칩니다.", "Preferred-Languages: ko, en")
        elif value and key == "expires":
            looked.left = check_expires(number, row, value, now, sample_end, add)
    if not looked.rows:
        return None
    if "contact" not in seen:
        add("높음", "연락할 곳이 없음", 0, "Contact 없음", "이 파일의 목적인 연락처가 없습니다. 표준에서 꼭 있어야 하는 항목입니다.", "늘 읽는 메일 주소나 신고 화면의 주소를 적습니다.", "Contact: mailto:security@shop.example")
    if "expires" not in seen:
        add("중간", "끝나는 날이 없음", 0, "Expires 없음", "표준에서 꼭 있어야 하는 항목입니다. 없으면 몇 년 전에 버려진 연락처인지 알 수 없습니다.", "1년이 안 되는 날을 적고, 그 전에 새로 고칩니다.", sample_end)
    looked.issues.sort(key=lambda i: (SEVERITY_ORDER.index(i.severity), i.line))
    return looked


def check_contact(number, row, value, add):
    scheme = value.partition(":")[0].lower()
    if value.lower().startswith("http://"):
        add("중간", "암호화하지 않는 신고 주소", number, row, "취약점의 내용이 중간에서 보입니다. 표준도 웹 주소는 `https://`만 허락합니다.", "HTTPS 주소로 바꿉니다.", f"Contact: https://{hide(clean(value[7:], 300))}")
    elif scheme == "https":
        if not good_link(value):
            add("중간", "잘못된 주소", number, row, "사이트 이름이 없거나 빈칸이 들어 있어 열 수 없습니다.", "주소를 확인합니다.")
    elif scheme == "mailto":
        if not MAIL.fullmatch(value[7:].partition("?")[0]):
            add("중간", "잘못된 메일 주소", number, row, "이 주소로는 메일을 보낼 수 없습니다.", "주소 하나를 한 줄에 적습니다. 여러 개면 `Contact` 줄을 나눕니다.")
    elif scheme == "tel":
        if not PHONE.fullmatch(value[4:]):
            add("중간", "잘못된 전화번호", number, row, "전화번호로 읽을 수 없습니다.", "나라 번호부터 적습니다.", "Contact: tel:+82-2-000-0000")
    elif MAIL.fullmatch(value) or PHONE.fullmatch(value):
        good = as_contact(value)
        add("중간", "연락처 앞의 종류가 빠짐", number, row, "연락처는 주소 모양으로 적어야 합니다. 메일은 `mailto:`, 전화는 `tel:`로 시작합니다.", "앞에 종류를 붙입니다.", f"Contact: {good}")
    else:
        add("중간", "연락처로 읽을 수 없음", number, row, "`https://`, `mailto:`, `tel:` 가운데 하나로 시작해야 합니다.", "모양을 고칩니다.", "Contact: mailto:security@shop.example")


def check_web(key, name, number, row, value, add):
    if value.lower().startswith("http://"):
        add("중간" if key in ("encryption", "canonical") else "낮음", "암호화하지 않는 주소", number, row,
            "중간에서 공개 키를 바꿔치기하면, 암호화한 신고를 공격자가 읽습니다." if key == "encryption" else "중간에서 내용을 바꿀 수 있습니다. 표준도 웹 주소는 `https://`만 허락합니다.",
            "HTTPS 주소로 바꿉니다.", f"{name}: https://{hide(clean(value[7:], 300))}")
    elif key == "encryption" and re.match(r"-----BEGIN|openpgp4fpr:|dns:", value, re.I):
        if value.startswith("-----"):
            add("중간", "키를 파일에 직접 적음", number, row, "이 항목에는 키가 아니라 키가 있는 주소를 적습니다.", "키를 따로 올리고 그 주소를 적습니다.", "Encryption: https://shop.example/pgp-key.txt")
    elif not good_link(value):
        add("낮음", "잘못된 주소", number, row, "`https://`로 시작하는 주소가 아니거나 빈칸이 들어 있습니다.", "주소를 확인합니다.")
    elif key == "canonical" and urlsplit(value).path not in (PLACE, "/security.txt"):
        add("낮음", "진짜 주소가 이 파일을 가리키지 않음", number, row, f"`Canonical`에는 첫 화면이 아니라 이 파일의 주소를 적습니다. 정해진 자리는 `{PLACE}`입니다.", "파일의 주소로 고칩니다.", f"Canonical: https://{clean(urlsplit(value).hostname, 200)}{PLACE}")


def check_expires(number, row, value, now, good, add) -> int | None:
    end = read_time(value)
    if not end:
        add("중간", "끝나는 날을 읽을 수 없음", number, row, "`2027-06-30T23:59:59+09:00`처럼 날짜, 시각, 시간대를 모두 적어야 합니다.", "모양을 고칩니다.", good)
        return None
    left = (end - now).total_seconds() / 86400
    if left < 0:
        add("높음", "끝나는 날이 지남", number, row, "표준은 날짜가 지난 파일을 쓰지 말라고 합니다. 찾아낸 사람이 연락을 포기할 수 있습니다.", "연락처가 아직 맞는지 확인하고 날짜를 새로 적습니다.", good)
    elif left < 30:
        add("낮음", "곧 끝남", number, row, f"{int(left)}일 뒤에 끝납니다.", "연락처가 맞는지 확인하고 날짜를 늘립니다.", good)
    elif left > 366:
        add("낮음", "끝나는 날이 너무 멂", number, row, "표준은 1년이 안 되게 적기를 권합니다. 멀리 적으면 바뀐 연락처가 오래 남습니다.", "1년 안으로 줄이고 해마다 확인합니다.", good)
    return int(left // 1)


# ---- 만들기 ----


def ending(now: datetime) -> str:
    """1년이 안 되는, 열한 달쯤 뒤의 날."""
    return (now.astimezone(KOREA) + timedelta(days=330)).strftime("%Y-%m-%dT23:59:59+09:00")


def as_contact(value: str) -> str:
    """사람이 적은 연락처를 파일에 적는 모양으로. 알 수 없으면 빈 글."""
    value = value.strip()
    if good_link(value):
        return value
    bare = re.sub(r"\A(?:mailto|tel):", "", value, flags=re.I)
    if MAIL.fullmatch(bare):
        return f"mailto:{bare}"
    return "tel:" + re.sub(r"[ ()]+", "-", bare).strip("-") if PHONE.fullmatch(bare) else ""


def make_file(form, now: datetime | None = None) -> tuple[str, list[str]]:
    """(파일 내용, 고칠 것). 고칠 것이 있으면 파일은 비어 있다."""
    now, rows, wrong = now or datetime.now(timezone.utc), [], []
    given = [v.strip() for v in form.get("contact", "")[:2000].split("\n") if v.strip()]
    if not given:
        wrong.append("연락할 곳을 하나 이상 적어 주세요.")
    for value in given[:MAX_LINKS]:
        made = as_contact(value)
        if made:
            rows.append(f"Contact: {made}")
        else:
            wrong.append(f"연락할 곳 `{clean(value, 80).replace('`', '')}`은 메일 주소, 전화번호, `https://` 주소가 아닙니다.")
    if len(given) > MAX_LINKS:
        wrong.append(f"연락할 곳은 {MAX_LINKS}개까지 적을 수 있습니다.")
    day = form.get("until", "").strip()
    end = read_time(f"{day}T23:59:59+09:00") if day else read_time(ending(now))
    if not end or end <= now:
        wrong.append("끝나는 날은 오늘보다 뒤의 날짜로 적어 주세요.")
    elif end - now > timedelta(days=366):
        wrong.append("끝나는 날은 1년 안으로 적어 주세요. 해마다 연락처를 확인하라는 뜻입니다.")
    else:
        rows.append(f"Expires: {end:%Y-%m-%dT%H:%M:%S}+09:00")
    languages = [v.strip() for v in form.get("languages", "")[:200].split(",") if v.strip()]
    if all(LANGUAGE.fullmatch(v) for v in languages):
        rows += [f"Preferred-Languages: {', '.join(languages)}"] if languages else []
    else:
        wrong.append("언어는 `ko, en`처럼 짧은 표시로 적어 주세요.")
    site = re.sub(r"\Ahttps://", "", form.get("site", "").strip(), flags=re.I).rstrip("/")
    if site and re.fullmatch(r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}", site):
        rows.append(f"Canonical: https://{site.lower()}{PLACE}")
    elif site:
        wrong.append("사이트 이름은 `shop.example`처럼 적어 주세요.")
    for key, label in (("policy", "신고 규칙"), ("encryption", "공개 키")):
        value = form.get(key, "").strip()
        if value and good_link(value) and len(value) <= 500 and value.isprintable():
            rows.append(f"{FIELDS[key][0]}: {value}")
        elif value:
            wrong.append(f"{label}의 주소는 `https://`로 시작해야 합니다.")
    return ("" if wrong else "\n".join(rows) + "\n"), wrong


SAMPLES = {
    "old": ("버려진 파일", "# 보안 문제를 알려 주세요\nContact: security@shop.example\nContact: http://shop.example/report\nExpires: 2024-12-31T23:59:59Z\nEncryption: http://shop.example/key.txt\nAcknowledgements: https://shop.example/thanks\n취약점을 찾으면 연락 주세요"),
    "good": ("잘된 파일", None),  # 날짜가 지나지 않도록 열 때 만든다
}
SERVERS = [
    ("nginx", "location = /.well-known/security.txt {\n    alias /srv/shop/security.txt;\n    default_type text/plain;\n    charset utf-8;\n}"),
    ("Flask", '@app.get("/.well-known/security.txt")\ndef security_txt():\n    return send_file("security.txt", mimetype="text/plain")'),
]


def sample_text(key: str) -> str:
    if key != "good":
        return SAMPLES[key][1]
    return make_file({"contact": "security@shop.example\nhttps://shop.example/report", "languages": "ko, en", "site": "shop.example", "policy": "https://shop.example/security-policy"})[0]


def register(app):
    @app.route("/tools/securitytxt", methods=["GET", "POST"])
    def securitytxt_tool():
        looked = error = None
        made, wrong, given, form = "", [], "", {}
        if request.method == "POST" and request.form.get("make"):
            form = request.form
            made, wrong = make_file(form)
        elif request.method == "POST":
            key = request.form.get("sample", "")
            text = given = sample_text(key) if key in SAMPLES else request.form.get("text", "")
            given = given if key in SAMPLES else ""
            looked = look_file(text)
            if not looked:
                error = "`Contact: mailto:...`처럼 `이름: 값` 모양의 줄을 찾지 못했습니다."
        return render_template("securitytxt_tool.html", looked=looked, error=error, made=made, wrong=wrong, form=form, given=given, samples=SAMPLES,
                               servers=SERVERS, place=PLACE, until=ending(datetime.now(timezone.utc))[:10])
