"""의심스러운 메일 살펴보기: 메일 원본(.eml)에서 피싱에 흔한 흔적을 찾는다.

링크를 열거나 첨부 파일을 실행하지 않고 글자만 읽는다. 저장하지도 않는다.
"""

import hashlib
import ipaddress
import re
import urllib.parse
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from flask import render_template, request

from lab.host_name import one_apart
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.pcap_files import DOUBLE_NAME, EXE, HARMLESS_NAME, sniff
from lab.pcap_leak import site

MAX_MAIL, MAX_LINKS, MAX_FILES = 20_000_000, 300, 50
MAX_HEAD, MAX_PARTS = 200_000, 5_000
HOST_IN_TEXT = re.compile(r"(?:https?://)?((?:[\w-]{1,63}\.)+[a-z]{2,24})(?=[/:?\s]|$)", re.I)
MAIL_IN_NAME = re.compile(r"[\w.+-]{1,64}@((?:[\w-]{1,63}\.)+[a-z]{2,24})", re.I)
SHORT = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "han.gl", "me2.do", "vo.la", "buly.kr", "url.kr", "cutt.ly", "rb.gy"}
RUNS = re.compile(r"\.(exe|scr|com|bat|cmd|ps1|vbs?|jse?|wsf|hta|msi|lnk|jar|iso|img|vhdx?|chm|reg|apk|one)$", re.I)
MACRO = re.compile(r"\.(docm|xlsm|pptm|dotm|xlsb|xll)$", re.I)
HURRY = re.compile(r"(24|48|72)\s*시간|즉시|긴급|정지(됩|될|되)|차단(됩|될|되)|만료|미납|압수|출석|urgent|immediately|suspend|verify your|expire", re.I)
NEW_ACCOUNT = re.compile(r"계좌\S{0,3}\s{1,3}(?:\S{1,8}\s{1,3}){0,3}(?:변경|바뀌|바뀐|바뀔|바꾸|바꿔)|(?:변경된|바뀐|새로운|새)\s{1,3}(?:\S{1,6}\s{1,3}){0,2}계좌"
                         r"|\b(?:new|changed|updated)\s{1,3}(?:bank\s{1,3})?(?:account|wire)\b", re.I)
# 자주 사칭되는 곳: (부르는 이름, 진짜 주소)
BRANDS = [
    (r"네이버|naver", ("naver.com", "navercorp.com", "naver.me", "naver.net")), (r"카카오|kakao", ("kakao.com", "kakaocorp.com", "kakaobank.com", "kakaopay.com")),
    (r"구글|google|gmail", ("google.com", "youtube.com")), (r"애플|apple|icloud", ("apple.com", "icloud.com")),
    (r"마이크로소프트|microsoft|office ?365|outlook", ("microsoft.com", "microsoftonline.com", "outlook.com", "live.com", "office.com")),
    (r"쿠팡|coupang", ("coupang.com",)), (r"토스|toss", ("toss.im", "tossbank.com")),
    (r"국세청|홈택스|hometax", ("hometax.go.kr", "nts.go.kr")), (r"정부24", ("gov.kr",)), (r"경찰청", ("police.go.kr",)),
    (r"페이팔|paypal", ("paypal.com", "paypal.me")), (r"아마존|amazon", ("amazon.com", "amazonaws.com")),
    (r"넷플릭스|netflix", ("netflix.com",)), (r"우체국", ("epost.go.kr", "epost.kr", "koreapost.go.kr")),
]
BRANDS = [(re.compile(name, re.I), real) for name, real in BRANDS]
COUNTRY = re.compile(r"(?:\A|\.)(google|amazon)\.(?:co\.|com\.)?[a-z]{2}\Z", re.I)  # google.co.kr, amazon.de처럼 회사가 가진 나라별 주소
OWN_NAME = re.compile(r"\.google\Z|\A[a-z]+\.github\.io\Z", re.I)  # 구글만 쓰는 끝 이름과, 계정 이름이 곧 주소인 GitHub 페이지
SAME_LOOK = str.maketrans("0135@", "olesa")


@dataclass
class Issue:
    severity: str
    title: str
    source: str
    why: str
    fix: str


@dataclass
class Mail:
    sender: str = ""
    address: str = ""
    subject: str = ""
    checks: list[tuple[str, str]] = field(default_factory=list)  # (SPF 등, 결과)
    path: list[str] = field(default_factory=list)  # 거쳐 온 서버, 처음 보낸 곳부터
    links: list[tuple[str, str, bool]] = field(default_factory=list)  # (보이는 글, 진짜 주소, 서로 다른지)
    files: list[tuple[str, str, int, str]] = field(default_factory=list)  # (이름, 진짜 종류, 크기, SHA-256)
    issues: list[Issue] = field(default_factory=list)


SHARE = re.compile(r"\s{0,20}(?:file:[\\/]{2,5}(?!localhost|127\.|[A-Za-z]:|[\\/])[\w.-]|\\\\[\w.-]{1,250}(?:@[\w@]{1,20})?\\)", re.I)  # 남의 파일 서버를 가리키는 주소


class Body(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.open, self.text, self.forms, self.pixels, self.skip, self.shares = [], None, [], [], 0, False, []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag != "a":  # 열기만 해도 가져오는 것. a의 주소는 눌러야 열린다
            self.shares += [v.strip() for name in ("src", "background", "href", "data") if (v := attrs.get(name) or "") and SHARE.match(v)]
        if tag == "a" and attrs.get("href"):
            self.close_link()
            self.open = [attrs["href"].strip(), []]
        elif tag == "form":
            self.forms.append(attrs.get("action") or "")
        elif tag in ("style", "script"):
            self.skip = True
        elif tag == "img" and (attrs.get("src") or "").startswith("http") and "1" in (attrs.get("width"), attrs.get("height")):
            self.pixels += 1

    def handle_data(self, data):
        if not self.skip:
            self.text.append(data)
            if self.open:
                self.open[1].append(data)

    def handle_endtag(self, tag):
        if tag == "a":
            self.close_link()
        elif tag in ("style", "script"):
            self.skip = False

    def close_link(self):
        if self.open:
            self.links.append(("".join(self.open[1]).strip(), self.open[0]))
            self.open = None


def host_of(url) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


def safe_link(url) -> str:
    """실수로 누르거나 복사해 열지 않게 주소를 망가뜨려 보여 준다."""
    return clean(re.sub(r"^http", "hxxp", url, flags=re.I), 200).replace(".", "[.]", 3)


def is_real(host, real) -> bool:
    if COUNTRY.search(host) and any(r.split(".")[0] == COUNTRY.search(host)[1].lower() for r in real):
        return True
    return any(host == r or host.endswith("." + r) for r in real)


def fake_brand(host) -> str:
    """naver-login.com이나 paypa1.com처럼 유명한 곳을 흉내 낸 주소면 진짜 주소."""
    if OWN_NAME.search(host) or not host or any(is_real(host, real) for _n, real in BRANDS):
        return ""
    plain = host.lower().translate(SAME_LOOK).replace("rn", "m").replace("vv", "w")
    for _name, real in BRANDS:
        for name in real:
            word = name.split(".")[0]
            if len(word) >= 5 and word != "office" and re.search(rf"(^|[.-]){word}([.-]|$)", plain):
                return name
    return ""


def results(message) -> list[tuple[str, str]]:
    """받은 메일 서버가 맨 위에 적은 확인 결과. 아래쪽에 있는 것은 보낸 사람이 꾸며 넣었을 수 있다."""
    top = header(message, "Authentication-Results")[:5000]
    found = []
    for name in ("spf", "dkim", "dmarc"):
        hit = re.search(rf"\b{name}\s*=\s*([a-z]{{2,20}})", top, re.I)
        found.append((name.upper(), hit.group(1).lower() if hit else ""))
    return found


def headers(message, name) -> list[str]:
    try:
        return [str(value) for value in message.get_all(name, [])]
    except (ValueError, IndexError, AttributeError, TypeError):  # 표준 파서도 깨진 헤더에서는 오류를 낸다
        return []


def header(message, name) -> str:
    return next(iter(headers(message, name)), "")


def read_mail(data: bytes) -> Mail:
    data = data[:MAX_MAIL]
    head = re.split(rb"\r?\n\r?\n", data, maxsplit=1)[0]
    if len(head) > MAX_HEAD or data.count(b"\n--") > MAX_PARTS:  # 표준 파서가 아주 오래 걸리는 모양
        raise ValueError("헤더가 너무 길거나 조각이 너무 많아 읽지 않았습니다.")
    message = BytesParser(policy=policy.default).parsebytes(data)
    mail = Mail()
    name, address = parseaddr(header(message, "From"))
    mail.sender, mail.address, mail.subject = clean(name), clean(address), clean(header(message, "Subject"), 200)
    received = headers(message, "Received")
    if not (address or mail.subject or received):
        raise ValueError("메일 원본이 아닙니다. 본문이 아니라 헤더까지 있는 원본을 넣어 주세요.")
    mail.checks = results(message)
    mail.path = [hop for value in reversed(received[:30])
                 if (hop := clean(" ".join(str(value).split(";")[0].split()), 200))]

    def add(*parts):
        mail.issues.append(Issue(*parts))

    text = check_parts(message, mail, add)
    check_sender(message, mail, name, address, add)
    check_talk(text[:50_000], address, add)
    if HURRY.search(mail.subject) or len({h.group().lower() for h in HURRY.finditer(text[:50_000])}) >= 2:
        add("낮음", "서두르게 만드는 말", mail.subject or "본문", "생각할 틈을 주지 않으려고 기한이나 정지를 앞세웁니다. 진짜 안내에도 있을 수 있습니다.",
            "메일 속 링크 대신, 평소 쓰는 앱이나 직접 친 주소로 들어가 확인하세요.")
    mail.issues.sort(key=lambda i: SEVERITY_ORDER.index(i.severity))
    return mail


def check_talk(text, address, add):
    """본문에 인용된 앞의 메일과 견주어, 이야기 도중에 상대가 바뀌지 않았는지 본다."""
    ours = site(address.rpartition("@")[2].lower())
    for other in dict.fromkeys(site(m[1].lower()) for m in list(MAIL_IN_NAME.finditer(text))[:200]):
        if ours and other != ours and look_same(ours, other):
            add("높음", "이야기하던 상대와 비슷하지만 다른 주소", f"보낸 곳 {clean(ours)}, 본문에 있는 곳 {clean(other)}",
                "앞에서 주고받던 주소와 거의 같지만 다른 곳입니다. 거래처의 메일을 훔쳐본 사람이 비슷한 주소를 만들어 이야기 중간에 끼어들 때 이렇게 합니다.",
                "이 메일에 답하지 말고, 전부터 알던 전화번호로 상대에게 확인하세요.")
            break
    if (m := NEW_ACCOUNT.search(text)):
        add("중간", "입금할 계좌가 바뀌었다는 말", clean(m[0]), "거래처나 상사인 척하고 돈을 다른 계좌로 받는 사기에서 꼭 나오는 말입니다. 정말로 바뀐 것일 수도 있습니다.",
            "메일에 적힌 번호 말고, 전부터 알던 전화번호로 걸어 확인한 뒤에 보내세요.")


def look_same(a, b) -> bool:
    (x, _, end_x), (y, _, end_y) = a.partition("."), b.partition(".")
    if x == y:
        return end_x != end_y and len(x) >= 5
    if min(len(x), len(y)) < 5:
        return False
    plain = [t.translate(SAME_LOOK).replace("rn", "m").replace("vv", "w") for t in (x, y)]
    return plain[0] == plain[1] or one_apart(x, y)


def check_sender(message, mail, name, address, add):
    host = address.rpartition("@")[2].lower()
    shown = MAIL_IN_NAME.search(name)
    if shown and site(shown.group(1)) != site(host):
        add("높음", "보낸 사람 이름에 다른 메일 주소가 적혀 있음", f"{clean(name)} <{clean(address)}>",
            "메일 앱은 이름만 크게 보여 주기도 합니다. 이름 칸은 보내는 사람이 마음대로 적을 수 있습니다.",
            "이름이 아니라 꺾쇠(< >) 안의 주소를 확인하세요.")
    for pattern, real in BRANDS:
        if pattern.search(name) and host and not is_real(host, real):
            add("높음", "이름은 유명한 곳인데 주소가 다름", f"{clean(name)} <{clean(address)}>",
                f"이 이름이라면 보통 {real[0]}에서 보냅니다.", f"답하거나 누르지 말고 {real[0]}에 직접 들어가 확인하세요.")
            break
    if (real := fake_brand(host)):
        add("높음", "유명한 주소를 흉내 낸 보낸 곳", clean(host), f"진짜 주소인 {real}과 비슷해 보이지만 다른 곳입니다.",
            "주소 끝부분(마지막 점 앞뒤)을 읽어 진짜인지 확인하세요.")
    reply = parseaddr(header(message, "Reply-To"))[1].rpartition("@")[2].lower()
    if reply and host and site(reply) != site(host):
        add("중간", "답장이 다른 곳으로 감", f"보낸 곳 {clean(host)}, 답장 받는 곳 {clean(reply)}",
            "답장하면 보낸 사람이 아닌 다른 주소로 갑니다. 안내 메일을 대신 보내 주는 회사를 쓸 때도 이렇습니다.",
            "답장하기 전에 받는 주소를 확인하세요.")
    bad = [f"{n}={r}" for n, r in mail.checks if r in ("fail", "softfail", "permerror", "none")]
    failed = any(r == "fail" for _n, r in mail.checks)
    if bad:
        add("높음" if ("DMARC", "fail") in mail.checks else "중간" if failed else "낮음", "보낸 곳 확인에 실패함", ", ".join(bad),
            "SPF는 보낸 서버, DKIM은 서명, DMARC는 그 둘이 보낸 주소와 맞는지 확인한 결과입니다. 실패했다면 주소를 속였을 수 있습니다.",
            "받은 메일 서버가 적은 결과입니다. 중요한 내용이면 다른 방법으로 보낸 사람에게 확인하세요.")


def check_parts(message, mail, add) -> str:
    texts, body = [], Body()
    for part in list(message.walk())[:500]:
        if part.is_multipart():
            continue
        try:
            name = part.get_filename() or ""
            content = part.get_payload(decode=True) or b""
        except (ValueError, LookupError, AttributeError, TypeError):
            continue
        kind = part.get_content_type()
        if kind == "text/calendar" or name.lower().endswith(".ics"):
            add("낮음", "달력 초대가 들어 있음", clean(name) or kind, "초대는 수락하지 않아도 달력에 올라가고, 메일을 지워도 일정은 남을 수 있습니다. 초대 안의 '부른 사람'은 메일의 보낸 사람과 따로 적습니다.",
                "이 메일 원본을 그대로 '달력 초대 살펴보기'에 넣어 부른 사람과 링크를 확인하세요.")
        if name or part.get_content_disposition() == "attachment":
            check_file(name, kind, content, mail, add)
        elif kind in ("text/html", "text/plain"):
            try:
                text = content.decode(part.get_content_charset() or "utf-8", "replace")[:1_000_000]
            except LookupError:  # 모르는 글자표
                text = content.decode("utf-8", "replace")[:1_000_000]
            if kind == "text/html":
                body.feed(text)
            else:
                texts.append(text)
                body.links += [(url, url) for url in re.findall(r"https?://[^\s<>\"']{3,2000}", text)]
    body.close()
    body.close_link()
    for shown, url in dict.fromkeys(body.links[:MAX_LINKS]):
        check_link(shown, url, mail, add)
    if body.forms:
        add("높음", "메일 안에 입력 폼이 있음", f"보내는 곳: {safe_link(body.forms[0]) or '(적혀 있지 않음)'}",
            "제대로 된 서비스는 메일 안에서 비밀번호나 카드 번호를 받지 않습니다.", "아무것도 입력하지 마세요.")
    if body.shares:
        add("높음", "열기만 해도 윈도우 로그인이 나가는 그림", safe_link(body.shares[0]), "그림을 웹이 아니라 남의 파일 서버에서 가져옵니다. 윈도우는 그 서버에 접속하면서 지금 로그인한 사람의 정보를 저절로 보내고, 받은 쪽은 그것으로 비밀번호를 맞혀 볼 수 있습니다.",
            "열지 말고 지웁니다. 이미 열었다면 비밀번호를 바꾸고, 방화벽에서 인터넷으로 나가는 445번을 막습니다.")
    if body.pixels:
        add("낮음", "읽었는지 알아내는 그림이 있음", f"크기가 1인 바깥 그림 {body.pixels}개",
            "메일을 열면 그림을 불러오면서 열어 본 때와 IP 주소가 보낸 쪽에 전달됩니다. 광고 메일에도 흔합니다.",
            "메일 앱에서 바깥 그림을 자동으로 불러오지 않게 설정하세요.")
    return "\n".join([*texts, "".join(body.text)])


def check_link(shown, url, mail, add):
    scheme = url.partition(":")[0].lower()
    if scheme in ("mailto", "tel", "cid") or url.startswith("#"):
        return
    host = host_of(url)
    label = HOST_IN_TEXT.match(shown)
    differs = bool(label and host and site(label.group(1).lower()) != site(host))
    line = f"{clean(shown, 100) or '(그림)'} → {safe_link(url)}"
    mail.links.append((clean(shown, 100) or "(그림)", safe_link(url), differs))
    if scheme in ("javascript", "data", "file"):
        add("높음", "웹 주소가 아닌 링크", line, "누르면 웹 페이지 대신 코드나 파일이 열립니다.", "누르지 마세요.")
        return
    if differs:
        add("높음", "보이는 주소와 진짜 주소가 다름", line, "링크의 글자는 마음대로 적을 수 있고, 누르면 뒤의 주소로 갑니다.",
            "링크에 마우스를 올려(휴대폰은 길게 눌러) 진짜 주소를 확인하세요.")
    try:
        ipaddress.ip_address(host)
        add("높음", "이름 없이 숫자로 된 주소", line, "제대로 된 서비스가 숫자 주소를 보내는 일은 드뭅니다.", "누르지 마세요.")
    except ValueError:
        pass
    if "@" in url.partition("://")[2].partition("/")[0]:
        add("높음", "주소 앞부분으로 속이는 링크", line, "골뱅이(@) 앞은 주소가 아니라 아이디 자리입니다. 실제로는 @ 뒤의 곳으로 갑니다.",
            "@ 뒤부터 첫 빗금(/)까지가 진짜 주소입니다.")
    if "xn--" in host or not host.isascii():
        add("중간", "다른 나라 글자가 섞인 주소", line, "영어와 똑같이 생긴 다른 글자로 진짜 주소를 흉내 낼 수 있습니다. 한글 주소도 이렇게 적힙니다.",
            "주소를 직접 쳐서 들어가세요.")
    if (real := fake_brand(host)):
        add("높음", "유명한 주소를 흉내 낸 링크", line, f"진짜 주소인 {real}과 비슷해 보이지만 다른 곳입니다.",
            f"{real}을 직접 쳐서 들어가세요.")
    sender = mail.address.rpartition("@")[2].lower()
    if "." in sender and f".{sender}." in f".{host}" and site(host) != site(sender):
        add("높음", "보낸 곳의 이름을 앞에 붙인 남의 주소", line, f"{sender} 뒤에 다른 이름이 더 붙어 있습니다. 주소의 주인은 맨 끝의 {site(host)}입니다. 보낸 사람이 진짜여도 링크가 바뀌었을 수 있습니다.",
            "누르지 말고, 평소 쓰는 주소로 직접 들어가 확인하세요.")
    if site(host) in SHORT or host in SHORT:
        add("낮음", "줄인 주소", line, "어디로 가는지 눌러 보기 전에는 알 수 없습니다.", "보낸 사람을 확실히 알 때만 여세요.")


def check_file(name, kind, content, mail, add):
    real = sniff(content)
    mail.files.append((clean(name) or "(이름 없음)", real or clean(kind, 60), len(content), hashlib.sha256(content).hexdigest()))
    if len(mail.files) > MAX_FILES:
        return
    line = f"{clean(name)} (실제 종류: {real or clean(kind, 60)})"
    if DOUBLE_NAME.search(name) or real == EXE and HARMLESS_NAME.search(name) or "\u202e" in name:
        add("높음", "문서로 위장한 실행 파일", line, "이름은 문서나 그림이지만 열면 프로그램이 실행됩니다.",
            "열지 말고 지우세요. 이미 열었다면 인터넷을 끊고 백신으로 검사하세요.")
    elif real == EXE or RUNS.search(name):
        add("높음", "열면 실행되는 첨부 파일", line, "이런 종류는 여는 순간 프로그램이나 명령이 실행됩니다.", "열지 마세요. 보낸 사람에게 다른 방법으로 확인하세요.")
    elif MACRO.search(name):
        add("중간", "매크로가 들어갈 수 있는 문서", line, "'콘텐츠 사용'을 누르면 문서 속 명령이 실행됩니다.", "'콘텐츠 사용'이나 '편집 사용'을 누르지 마세요.")
    elif re.search(r"\.(s?html?|svg)$", name, re.I):
        add("중간", "웹 페이지 첨부 파일", line, "가짜 로그인 화면을 파일로 보내 주소 검사를 피하는 방법입니다.", "열더라도 비밀번호를 입력하지 마세요.")


SAMPLE = """\
Received: from mail.example.org (mail.example.org [198.51.100.7]) by mx.example.com; Thu, 24 Dec 2026 09:00:03 +0900
Received: from pc (unknown [203.0.113.50]) by mail.example.org; Thu, 24 Dec 2026 09:00:01 +0900
Authentication-Results: mx.example.com; spf=softfail; dkim=none; dmarc=fail
From: "네이버 고객센터" <help@naver-security.example>
Reply-To: center@mail.example.org
To: me@example.com
Subject: [긴급] 24시간 안에 확인하지 않으면 계정이 정지됩니다
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b"

--b
Content-Type: text/html; charset=utf-8

<p>해외에서 로그인을 시도했습니다. 즉시 확인해 주세요.</p>
<p><a href="http://203.0.113.50/login">https://nid.naver.com/login</a></p>
<img src="http://203.0.113.50/open.gif" width="1" height="1">

--b
Content-Type: application/octet-stream; name="안내문.pdf.exe"
Content-Disposition: attachment; filename="안내문.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA

--b--
"""


def register(app):
    @app.route("/tools/mail", methods=["GET", "POST"])
    def mail_check():
        mail = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            data = (SAMPLE.encode() if request.form.get("sample") else upload.read() if upload and upload.filename
                    else request.form.get("text", "").strip().encode())
            try:
                if not data:
                    raise ValueError("메일 원본을 넣거나 .eml 파일을 골라 주세요.")
                mail = read_mail(data)
            except ValueError as exc:
                error = str(exc)
        return render_template("mail_check.html", mail=mail, error=error), 400 if error else 200
