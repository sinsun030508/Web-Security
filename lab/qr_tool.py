"""QR 코드 살펴보기: 그림에 담긴 글을 읽고, 찍으면 어디로 가고 무엇이 일어나는지 보여 준다.

주소를 열지 않고, 앱을 부르지 않고, 그림과 글을 저장하지 않는다. 비밀 값은 가린다.
"""

import re
import struct
import zlib
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.qr_read import read_qr
from lab.run_log import say
from lab.ssh_tool import Finding
from lab.url_tool import find_addresses, look_address

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_CODES = 20_000, 8
ASK = "누가 붙였는지 모르는 QR은 찍지 않습니다. 가게나 기관의 것이라면 그곳의 앱이나 주소로 직접 들어갑니다."
LOGIN = re.compile(r"(?:^|[/?&.])(?:qr-?)?(?:login|signin|auth|authorize|session|link|pair|ra|device)(?:[/?&=._-]|$)", re.I)
TICKET = re.compile(r"(?:token|code|ticket|session|sid|uuid|key|challenge|nonce|qr)[\w-]{0,20}", re.I)
COINS = {"bitcoin": "비트코인", "ethereum": "이더리움", "tron": "트론", "solana": "솔라나", "litecoin": "라이트코인", "monero": "모네로", "lightning": "비트코인 라이트닝", "ripple": "리플"}
MONEY = {"410": "원", "840": "달러", "392": "엔", "156": "위안", "702": "싱가포르 달러", "764": "밧", "360": "루피아", "458": "링깃", "356": "루피", "704": "동", "986": "헤알", "978": "유로"}
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f]")


@dataclass
class Looked:
    kind: str
    does: str  # 찍으면 일어나는 일
    parts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    how: str = ""  # QR의 크기와 고친 칸


def hidden(value):
    return f"**** ({len(value)}자)" if value else "비어 있음"


def wifi_parts(text):
    """`WIFI:T:WPA;S:이름;P:비밀번호;;`를 칸으로. 역슬래시 뒤의 글자는 그대로 읽는다."""
    out = {}
    for m in re.finditer(r"([A-Za-z0-9]{1,3}):((?:\\.|[^\\;]){0,300});", text[5:3000]):
        out.setdefault(m[1].upper(), re.sub(r"\\(.)", r"\1", m[2]))
    return out


def look_wifi(text):
    p = wifi_parts(text)
    kind, key = p.get("T", "nopass").upper(), p.get("P", "")
    looked = Looked("와이파이", "휴대전화가 이 와이파이에 접속할지 묻습니다. 한 번 접속하면 다음부터 저절로 붙습니다.", [("이름", say(p.get("S", ""), 80)), ("방식", clean(kind, 20)), ("비밀번호", hidden(key))])
    if p.get("H", "").lower() == "true":
        looked.parts.append(("숨긴 와이파이", "예"))
    if kind in ("NOPASS", "") or not key and kind in ("WPA", "WEP", "SAE"):
        looked.findings.append(Finding(MIDDLE, "비밀번호가 없는 와이파이", [f"이름: {say(p.get('S', ''), 80)}"], "암호화하지 않는 와이파이입니다. 같은 이름의 가짜를 누구나 세울 수 있고, 휴대전화는 둘을 가르지 못합니다. 붙은 뒤에는 접속하는 이름과 평문 통신이 보입니다.",
                                       "가게의 와이파이가 맞는지 직원에게 이름을 확인합니다. 쓰고 나면 휴대전화에서 이 이름을 지웁니다.", ""))
    elif kind == "WEP":
        looked.findings.append(Finding(MIDDLE, "몇 분이면 풀리는 옛 암호 방식", ["방식: WEP"], "WEP는 지나가는 통신을 조금만 모으면 비밀번호를 알아낼 수 있습니다.", "공유기를 WPA2나 WPA3로 바꾸고 QR을 다시 만듭니다.", "WIFI:T:WPA;S:이름;P:비밀번호;;"))
    if key:
        looked.findings.append(Finding(LOW, "와이파이 비밀번호가 글자로 들어 있음", [f"비밀번호 {hidden(key)}"], "QR은 암호가 아니라 글입니다. 사진에 찍히면 누구나 비밀번호를 읽습니다.", "손님용 와이파이를 따로 두고, 이 QR에는 그것만 넣습니다. 가끔 비밀번호를 바꿉니다.", ""))
    return looked


def look_otp(text):
    try:
        u = urlsplit(text)
        values = {k.lower(): v for k, v in parse_qsl(u.query)}
    except ValueError:
        return look_plain(text)
    label = unquote(u.path.lstrip("/"))
    secret = values.get("secret", "")
    looked = Looked("인증 앱의 열쇠", "인증 앱에 계정이 하나 더해지고, 30초마다 여섯 자리 숫자를 만들기 시작합니다.", [("계정", mail_covered(label)), ("서비스", say(values.get("issuer", ""), 80) or "적혀 있지 않음"), ("열쇠", hidden(secret))])
    several = u.scheme.lower() == "otpauth-migration"
    looked.findings.append(Finding(HIGH, "2단계 인증의 열쇠가 여러 개 들어 있음" if several else "2단계 인증의 열쇠가 들어 있음", ["인증 앱의 계정을 옮길 때 쓰는 QR" if several else f"열쇠 {hidden(secret)}"],
                                   "이 QR을 찍거나 사진으로 가진 사람은 누구나 같은 숫자를 만듭니다. 비밀번호가 새었을 때 막아 줄 마지막 문이 함께 열립니다. 남이 찍으라고 보낸 것이라면 그 사람의 계정에 묶입니다.",
                                   "설정 화면에서 한 번만 찍고, 화면을 캡처하거나 대화방에 올리지 않습니다. 이미 보냈다면 그 서비스에서 2단계 인증을 끄고 새로 켭니다. 만드는 쪽이라면 이 글을 바깥의 QR 그림 서비스에 보내지 않고 서버 안에서 그립니다.", ""))
    if secret and len(secret.rstrip("=")) < 26 and not several:
        looked.findings.append(Finding(LOW, "열쇠가 짧음", [f"{len(secret.rstrip('='))}자 (128비트는 26자)"], "RFC 4226은 128비트가 넘는 열쇠를 쓰라고 합니다. 80비트(16자)로 만드는 곳이 아직 많습니다.", "만드는 쪽이라면 160비트(32자)로 올립니다.", "pyotp.random_base32()  # 32자"))
    return looked


def mail_covered(text):
    return say(re.sub(r"([\w.+-])[\w.+-]{0,100}@", r"\1****@", text[:300]), 100)


def look_login(text, scheme, host):
    looked = Looked("로그인을 허락하는 표", "앱에서 찍고 확인을 누르면, **이 QR을 띄운 컴퓨터**가 내 계정으로 로그인됩니다. 내 휴대전화가 로그인되는 것이 아닙니다.", [("여는 앱이나 사이트", say(f"{scheme}://{host}" if host else scheme, 100)), ("표", hidden(text.split("?", 1)[-1] if "?" in text else text.split(":", 1)[-1]))])
    looked.findings.append(Finding(HIGH, "내 계정을 상대의 컴퓨터에 열어 주는 QR", [f"{say(scheme, 30)}: 로그인을 허락하는 표가 들어 있음"], "메신저의 PC판 로그인 화면을 그대로 떠서 보여 주고, 투표나 이벤트라며 찍게 하는 공격이 있습니다. 비밀번호도 인증번호도 묻지 않아 눈치채기 어렵습니다. 표는 1분쯤이면 새것으로 바뀌므로, 공격자는 그림을 계속 바꿔 띄웁니다.",
                                   "**지금 내가 앉아 있는 컴퓨터의 로그인 화면**에 뜬 것이 아니면 찍지 않습니다. 이미 찍었다면 앱의 설정에서 연결된 기기를 보고 모르는 것을 끊습니다.", ""))
    return looked


def crc16(text):
    out = 0xFFFF
    for b in text.encode():
        out ^= b << 8
        for _ in range(8):
            out = (out << 1 ^ 0x1021 if out & 0x8000 else out << 1) & 0xFFFF
    return f"{out:04X}"


def fields(text):
    """EMVCo의 `번호 두 자리, 길이 두 자리, 값`의 되풀이."""
    out, at = {}, 0
    while at + 4 <= len(text):
        if not text[at:at + 4].isascii() or not text[at:at + 4].isdigit():
            return {}
        size = int(text[at + 2:at + 4])
        value = text[at + 4:at + 4 + size]
        if len(value) < size:
            return {}
        out.setdefault(text[at:at + 2], value)
        at += 4 + size
    return out if at == len(text) else {}


def look_pay(text, p):
    fixed, coin = p.get("01") != "12", MONEY.get(p.get("53", ""), clean(p.get("53", "모름"), 5))
    looked = Looked("결제(EMVCo)", "결제 앱이 이 가맹점에 보낼 돈을 묻습니다.", [("받는 곳", say(p.get("59", "적혀 있지 않음"), 60)), ("도시와 나라", say(f"{p.get('60', '')} {p.get('58', '')}", 60)), ("금액", f"{say(p['54'], 20)} {coin}" if p.get("54") else f"찍은 사람이 적음 ({coin})"), ("쓰는 법", "여러 번 쓰는 고정된 QR" if fixed else "한 번만 쓰는 QR")])
    if text[-4:].upper() != crc16(text[:-4]):
        looked.findings.append(Finding(MIDDLE, "확인 숫자가 맞지 않음", [f"적힌 값 {clean(text[-4:], 4)}, 셈한 값 {crc16(text[:-4])}"], "누군가 글을 고치고 끝의 확인 숫자를 다시 셈하지 않았거나, 잘못 옮겨 적은 것입니다. 숫자가 맞다고 해서 진짜라는 뜻은 아닙니다. 누구나 셈할 수 있습니다.", "이 QR로 돈을 보내지 않습니다.", ""))
    if fixed:
        looked.findings.append(Finding(LOW, "바꿔 붙이기 쉬운 고정된 결제 QR", [f"받는 곳: {say(p.get('59', '적혀 있지 않음'), 60)}"], "종이에 인쇄해 두고 계속 쓰는 QR입니다. 위에 다른 스티커를 붙이면 돈이 다른 사람에게 갑니다. 받는 곳의 이름도 만든 사람이 적은 글입니다.", "결제 앱에 뜨는 받는 사람을 가게 이름과 견주고, 보낸 뒤에는 가게가 받았는지 그 자리에서 확인합니다. 가게라면 날마다 스티커가 덧붙었는지 봅니다.", ""))
    return looked


def look_web(text):
    a = look_address(text)
    looked = Looked("웹 주소", f"브라우저가 `{say(a.host, 120)}`에 접속합니다." if a.host else "열 수 없는 주소입니다.", [(name, value) for name, value, _ in a.parts[:8]])
    path = unquote(a.path)
    if re.search(r"\.(?:apk|xapk|apks|ipa|mobileconfig|exe|msi|dmg)$", path, re.I):
        looked.findings.append(Finding(HIGH, "찍으면 앱이나 설정 파일을 받는 주소", [say(path, 200)], "공식 앱 장터를 거치지 않은 설치 파일입니다. 택배나 모바일 초대장이라며 이런 파일을 받게 해 문자와 인증번호를 훔치는 일이 많습니다.", "받지 않습니다. 이미 설치했다면 비행기 모드로 바꾸고, 다른 휴대전화로 은행과 통신사에 알립니다.", ""))
    looked.findings += [Finding(i.severity, i.title, [i.evidence], i.why, i.fix, "") for i in a.issues]
    if LOGIN.search(a.path) and (any(TICKET.fullmatch(k) and len(v) >= 16 for k, v in parse_qsl(a.query)) or re.fullmatch(r"(?=.{0,200}\d|.{0,200}[A-Z])[\w-]{16,200}", a.path.rsplit("/", 1)[-1])):
        looked.findings.append(Finding(MIDDLE, "로그인을 대신 허락하는 주소일 수 있음", [say(a.host + a.path, 200)], "로그인이나 기기 연결을 뜻하는 경로에 긴 표가 붙어 있습니다. 내 계정으로 확인을 누르면 QR을 띄운 쪽이 로그인될 수 있습니다.", "지금 내가 앉아 있는 컴퓨터의 로그인 화면에 뜬 것이 아니면 확인을 누르지 않습니다.", ""))
    return looked


def look_plain(text):
    return Looked("글", "글을 보여 줄 뿐입니다. 복사해서 다른 곳에 붙여 넣으라고 한다면 그때 조심하세요.", [("내용", say(text, 400))])


def look_text(text):
    """QR에 담긴 글 하나."""
    bare = HIDDEN.sub("", text).strip()
    scheme, _, rest = bare.partition(":")
    low = scheme.lower() if re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]{0,40}", scheme) and rest else ""
    if low == "wifi":
        looked = look_wifi(bare + (";" if not bare.endswith(";") else ""))
    elif low in ("otpauth", "otpauth-migration"):
        looked = look_otp(bare)
    elif low == "fido" and re.fullmatch(r"/\d{20,2000}", rest):
        looked = look_login(bare, "FIDO", "")
        looked.kind = "패스키로 다른 컴퓨터에 로그인"
        looked.findings[0].severity = MIDDLE
        looked.findings[0].why = "휴대전화의 패스키로 이 QR을 띄운 컴퓨터를 로그인시킵니다. 두 기기가 블루투스로 닿을 만큼 가까워야 해서 멀리 있는 사람이 보낸 것은 대개 되지 않습니다. 옆자리의 컴퓨터라면 됩니다."
    elif low in ("http", "https"):
        looked = look_web(bare)
    elif text[:6] == "000201" and (p := fields(text.strip())):
        looked = look_pay(text.strip(), p)
    elif low in ("tel", "sms", "smsto", "mms", "mmsto"):
        looked = look_call(low, rest)
    elif low in ("mailto", "matmsg"):
        looked = Looked("메일 쓰기", "메일 앱이 받는 사람과 내용을 채운 새 메일을 엽니다. 보내기를 눌러야 나갑니다.", [("내용", mail_covered(unquote(rest)))])
    elif low in COINS:
        looked = Looked(f"{COINS[low]} 보내기", "지갑 앱이 이 주소로 보낼 금액을 묻습니다.", [("받는 주소", clean(rest.partition("?")[0][:6], 6) + "…" + clean(rest.partition("?")[0][-4:], 4)), ("금액", say(dict(parse_qsl(rest.partition("?")[2])).get("amount", "찍은 사람이 적음"), 30))],
                        [Finding(HIGH, "되돌릴 수 없는 송금", [f"{low}:{clean(rest[:6], 6)}…"], "가상 자산은 한 번 보내면 은행처럼 멈추거나 돌려받을 수 없습니다. 주차 요금, 벌금, 채용 과제라며 이런 QR을 내미는 것은 사기입니다.", "받는 사람을 다른 길로 확인하기 전에는 보내지 않습니다. 주소의 앞뒤 몇 글자만 견주면 닮은 주소에 속습니다.", "")])
    elif low == "lpa" and rest.startswith("1$"):
        looked = Looked("eSIM 설치", "휴대전화에 새 통신 회선을 넣습니다.", [("통신사 서버", say(rest.split("$")[1], 100)), ("활성화 코드", hidden("$".join(rest.split("$")[2:])))],
                        [Finding(MIDDLE, "한 번만 쓰는 회선의 열쇠가 들어 있음", ["LPA:1$…"], "먼저 찍은 사람의 휴대전화에 회선이 들어갑니다. 회선을 가진 사람은 인증 문자도 받습니다.", "통신사에서 직접 받은 것만 쓰고, 이 그림을 남에게 보내지 않습니다.", "")])
    elif re.match(r"BEGIN:(?:VCARD|VEVENT|VCALENDAR)|MECARD:", bare, re.I):
        looked = look_card(bare)
    elif low in ("intent", "market", "itms-apps", "itms-services", "javascript", "data", "file", "vbscript") or low and re.match(r"//|[^\s]{1,300}\?", rest):
        looked = look_app(bare, low, rest)
    elif found := find_addresses(bare)[:1]:
        looked = look_web(found[0]) if re.fullmatch(r"\S{4,2000}", bare) else look_plain(text)
        if looked.kind == "글":
            looked.findings.append(Finding(LOW, "글 속에 주소가 들어 있음", [say(found[0], 200)], "카메라 앱에 따라 글 대신 주소만 눌리게 보여 주기도 합니다.", "주소만 따로 넣어 다시 봅니다.", ""))
    else:
        looked = look_plain(text)
    if HIDDEN.search(text) and not any("보이지 않는" in f.title for f in looked.findings):
        looked.findings.append(Finding(HIGH, "보이지 않는 글자가 들어 있음", [f"{len(HIDDEN.findall(text))}개"], "화면에는 보이지 않거나 글자의 방향을 뒤집는 글자입니다. 카메라에 보이는 글과 진짜 내용이 다를 수 있습니다.", ASK, ""))
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def look_call(low, rest):
    number, _, body = rest.replace("?body=", ":").partition(":")
    digits = re.sub(r"\D", "", number)
    looked = Looked("전화 걸기" if low == "tel" else "문자 보내기", "전화 앱이 번호를 채워 엽니다. 통화를 눌러야 걸립니다." if low == "tel" else "문자 앱이 받는 번호와 내용을 채워 엽니다. 보내기를 눌러야 나갑니다.", [("번호", clean(number, 40))] + ([("내용", say(unquote(body), 200))] if body else []))
    if digits.startswith("060"):
        looked.findings.append(Finding(MIDDLE, "통화하는 동안 돈이 나가는 번호", [clean(number, 40)], "060은 통화료와 별도로 정보 이용료를 받는 번호입니다.", "걸지 않습니다.", ""))
    elif re.match(r"\+(?!82)|00[1-9]", number.strip()):
        looked.findings.append(Finding(LOW, "다른 나라의 번호", [clean(number, 40)], "국제 요금이 나오고, 어느 나라인지 앱이 크게 알려 주지 않습니다.", "나라 번호를 확인하고 겁니다.", ""))
    if re.search(r"[*#]", unquote(number)):
        looked.findings.append(Finding(MIDDLE, "통신사나 휴대전화의 설정을 바꾸는 번호", [clean(unquote(number), 40)], "`*`나 `#`이 든 번호는 전화를 거는 것이 아니라 착신 전환 같은 기능을 켭니다. 내게 오는 전화와 음성 인증번호가 남에게 갈 수 있습니다.", "걸지 않습니다. 이미 걸었다면 통신사 고객센터에서 착신 전환이 켜졌는지 확인합니다.", ""))
    return looked


def look_card(text):
    looked = Looked("연락처나 일정", "주소록이나 달력에 더할지 묻습니다.", [])
    for m in list(re.finditer(r"(?:^|[\n;:])(FN|N|ORG|TEL|EMAIL|URL|SUMMARY|LOCATION|DTSTART)(?:;[^:\n]{0,80})?:([^\r\n;]{1,300}(?:;[^\r\n;:]{0,60})?)", text[:5000], re.I))[:10]:
        looked.parts.append((clean(m[1].upper(), 12), mail_covered(m[2]) if m[1].upper() != "URL" else say(m[2], 200)))
    looked.findings.append(Finding(LOW, "이름은 만든 사람이 적은 글", [say(next((v for k, v in looked.parts if k in ("FN", "N", "ORG", "SUMMARY")), "이름 없음"), 100)], "주소록에 `은행 고객센터` 같은 이름으로 저장되면, 그 번호로 전화가 올 때 그 이름이 뜹니다.", "이름과 번호를 그 기관의 홈페이지와 견준 뒤 저장합니다.", ""))
    return looked


def look_app(text, low, rest):
    host = re.split(r"[/?#]", rest.lstrip("/"), maxsplit=1)[0]
    if low in ("javascript", "data", "file", "vbscript"):
        return Looked("코드나 파일", "대부분의 카메라 앱은 열지 않습니다.", [("종류", low)], [Finding(HIGH, "웹 주소가 아닌 코드나 파일", [f"{low}: {say(rest, 100)}"], "주소창에 붙여 넣으면 지금 보던 사이트의 권한으로 코드가 실행될 수 있습니다.", "복사해서 붙여 넣지 않습니다.", "")])
    if low == "itms-services" or low == "intent" and re.search(r"\.apk\b", rest, re.I):
        return Looked("앱 설치", "앱 장터를 거치지 않고 앱을 설치하려 합니다.", [("종류", low)], [Finding(HIGH, "앱 장터를 거치지 않는 설치", [say(text, 200)], "회사 안에서만 쓰는 앱을 나눌 때 쓰는 길입니다. 바깥에서 받은 것이라면 검사를 거치지 않은 앱입니다.", "설치하지 않습니다.", "")])
    if low not in ("intent", "market", "itms-apps") and (LOGIN.search(rest) and re.search(r"[\w+/=%-]{16,}", rest)):
        return look_login(text, low, host)
    return Looked("앱 열기", "설치된 앱이 이 글을 받아 열립니다. 무엇을 할지는 앱이 정합니다.", [("앱의 이름", clean(low, 40)), ("넘기는 글", say(rest, 200))],
                  [Finding(LOW, "앱에 명령을 넘기는 주소", [say(text, 200)], "송금 앱이라면 받는 사람과 금액이 채워진 화면이, 메신저라면 대화방이 열립니다. 채워진 값은 QR을 만든 사람이 정한 것입니다.", "열린 화면의 받는 사람과 금액을 처음부터 다시 확인합니다.", "")])


def look_image(data):
    codes = read_qr(data)
    if not codes:
        raise ValueError("그림에서 QR을 찾지 못했습니다. QR이 크게 나오게 잘라 다시 넣거나, 휴대전화 카메라에 나온 글을 붙여 넣어 주세요. 가운데 그림이 크거나 비스듬히 찍힌 것은 놓칠 수 있습니다.")
    out = []
    for c in codes[:MAX_CODES]:
        looked = look_text(c.text[:MAX_TEXT])
        looked.how = f"버전 {c.version}({c.version * 4 + 17}칸), 고치는 세기 {c.level}, 망가져서 고친 글자 {c.mended}개"
        if "여러 장 가운데 하나" in c.kinds:
            looked.findings.append(Finding(LOW, "여러 장으로 나눈 QR 가운데 하나", [looked.how], "이 그림만으로는 전체 글을 알 수 없습니다.", "나머지도 모두 찍어 이어 읽습니다.", ""))
        out.append(looked)
    return out


def is_qr_text(text):
    """QR에 담기는 글 가운데, 다른 도구가 읽지 않는 것."""
    text = text.strip()
    if "\n" in text or len(text) > 4000:
        return False
    if re.match(r"WIFI:(?:[A-Z]{1,2}:[^;]{0,300};){1,6}", text, re.I) or re.match(r"otpauth(?:-migration)?://", text, re.I) or re.fullmatch(r"FIDO:/\d{20,2000}", text) or text.startswith("LPA:1$") or text.startswith("000201") and bool(fields(text)):
        return True
    m = re.match(r"([a-z][a-z0-9+.-]{1,40})://(\S{16,2000})$", text)
    return bool(m and m[1] not in ("http", "https", "ftp", "ws", "wss", "file", "redis", "postgres", "postgresql", "mysql", "mongodb", "amqp", "ssh", "git", "s3") and LOGIN.search(m[2]) and re.search(r"[\w+/=%-]{16,}", m[2]))


# 연습용 QR: 칸을 한 줄로 이은 수. 진짜 로그인 표가 아니라 1부터 32까지의 바이트다
DRAWN = {
    "login": (33, "1fdc35a7f82da0fa0dd06cdd76eb801cbb7454ab5d82605ea0ff55555fc02214c016e75484b916ded26279e639dd31844bc0a56624ab705ad1b0237e080c1758c5b99469addd3294d3ffb1be0f628904f723f42c54bb16e8f089"
        "43954933c0da5baaa255e9911fb00a3c28b7f5a4fd720bc89a2f748057ffba861c84dd6de791208a3ace3fded4268"),
    "park": (33, "1fd3ccc7f82e6bc20dd7b4a576e96ab6bb75ab005d8231d520ff55555fc01fe84013ff59397d527730e6d32c2975b630a24fb6c890422cc23bd445198854334fa235a17ee93f820b9fa6ae579b9cb4e67067b92485642a982a0d"
        "1e47493591eb5edc82b859431f300e3c58b7f7baad520b43a63f757ba3f3badef0d5dd21baefe0960e8fffd5fb130"),
}


def draw(name, scale=6):
    """연습용 QR의 PNG."""
    side, number = DRAWN[name]
    bits = f"{int(number, 16):0{side * side}b}"
    wide, rows = (side + 8) * scale, []
    blank = b"\0" + b"\xff" * ((wide + 7) // 8)
    for r in range(side):
        line = "1" * (4 * scale) + "".join(("0" if b == "1" else "1") * scale for b in bits[r * side:(r + 1) * side]) + "1" * (4 * scale)
        line += "1" * (-len(line) % 8)
        rows.append((b"\0" + int(line, 2).to_bytes(len(line) // 8, "big")) * scale)
    body = zlib.compress(blank * (4 * scale) + b"".join(rows) + blank * (4 * scale))

    def part(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", wide, wide, 1, 0, 0, 0, 0)) + part(b"IDAT", body) + part(b"IEND", b"")


SAMPLE_WIFI = r"WIFI:T:WEP;S:cafe\;guest;P:latte12345;;"


def register(app):
    @app.route("/tools/qr", methods=["GET", "POST"])
    def qr_tool():
        looked, error = [], None
        if request.method == "POST":
            sample, upload = request.form.get("sample", ""), request.files.get("file")
            try:
                if sample in DRAWN:
                    looked = look_image(draw(sample))
                elif upload and upload.filename:
                    looked = look_image(upload.read())
                else:
                    text = SAMPLE_WIFI if sample == "wifi" else request.form.get("text", "").strip("\r\n")
                    if not text.strip():
                        raise ValueError("QR이 있는 그림을 고르거나, 카메라에 나온 글을 붙여 넣어 주세요.")
                    if len(text) > MAX_TEXT:
                        raise ValueError("글이 너무 깁니다. QR 하나에는 7,000자까지만 담깁니다.")
                    looked = [look_text(text)]
            except ValueError as exc:
                error = str(exc)
        return render_template("qr_tool.html", looked=looked, error=error)
