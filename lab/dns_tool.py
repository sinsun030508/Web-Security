"""도메인 설정 살펴보기: SPF, DKIM, DMARC, CAA 레코드의 뜻과, 남이 내 이름으로 메일을 보내거나 버려진 이름을 차지할 수 있는지 보여 준다.

붙여 넣은 글만 읽는다. DNS를 조회하지 않으므로 include로 이어진 다른 곳의 내용은 알 수 없다고 적는다.
"""

import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean

MAX_TEXT, MAX_RECORDS = 100_000, 40
QUOTED = re.compile(r'\\.|"((?:[^"\\]|\\.)*)"')  # 따옴표 밖의 \"는 건너뛴다
START = re.compile(r"v\s*=\s*(?:spf1|DMARC1|DKIM1)\b|[kp]\s*=\s*\S", re.I)
NEW = re.compile(r'\s*"?\s*(?:v\s*=\s*(?:spf1|DMARC1|DKIM1)\b|(?!redirect=)[\w.-]{6,60}=[^=\s"])', re.I)  # 조각이 아니라 새 레코드의 시작
HOST = re.compile(r"\s*((?:[\w-]{1,63}\.){0,10}[\w-]{1,63}\.?)[ \t]")
CAA = re.compile(r'(?<!\d)(\d{1,3})\s+(issue|issuewild|issuemail|iodef)\s+(?:"([^"]*)"|(\S+))', re.I)
CNAME = re.compile(r"(?:^|(?<=\n))[ \t]*((?:[\w*-]{1,63}\.){1,10}[\w-]{1,63})\.?[ \t]+(?:\d{1,10}[ \t]+)?(?:IN[ \t]+)?(?:CNAME[ \t]+|canonical name[ \t]*=[ \t]*)((?:[\w-]{1,63}\.){1,10}[\w-]{1,63})\.?(?=\s|$)", re.I)
# 내가 지운 뒤에 다른 사람이 같은 이름으로 다시 만들 수 있다고 알려진 서비스 (github.com/EdOverflow/can-i-take-over-xyz, 2026-12-26에 확인)
SHARED = {"github.io": "GitHub Pages", "amazonaws.com": "아마존 웹 서비스", "elasticbeanstalk.com": "AWS Elastic Beanstalk", "azurewebsites.net": "Azure 앱 서비스", "cloudapp.net": "Azure", "cloudapp.azure.com": "Azure",
          "blob.core.windows.net": "Azure 저장소", "azureedge.net": "Azure CDN", "azurecontainer.io": "Azure 컨테이너", "azure-api.net": "Azure API", "bitbucket.io": "Bitbucket", "ghost.io": "Ghost", "surge.sh": "Surge", "ngrok.io": "ngrok",
          "wordpress.com": "WordPress.com", "readme.io": "ReadMe", "helpscoutdocs.com": "Help Scout", "strikinglydns.com": "Strikingly"}
TERM = re.compile(r"([+?~-]?)([a-z][a-z0-9_.-]*)(?:([:=/])(.*))?", re.I)
LOOKUPS = {"include", "a", "mx", "ptr", "exists", "redirect"}
SENDERS = {"_spf.google.com": "구글 워크스페이스", "spf.protection.outlook.com": "마이크로소프트 365", "amazonses.com": "아마존 SES", "sendgrid.net": "SendGrid", "mailgun.org": "Mailgun",
           "servers.mcsv.net": "Mailchimp", "spf.worksmobile.com": "네이버웍스", "_spf.salesforce.com": "Salesforce", "zoho.com": "Zoho", "_spf.daum.net": "다음"}
ALL = {"-": "나머지는 거부하라고 합니다.", "~": "나머지는 의심스럽다고 표시하라고 합니다.", "?": "나머지에 대해서는 아무 말도 하지 않습니다.", "+": "나머지도 모두 허락합니다."}
POLICY = {"none": "받는 쪽에 아무것도 막지 말라고 합니다. 보고서만 받습니다.", "quarantine": "확인에 실패한 메일을 스팸함으로 보내라고 합니다.", "reject": "확인에 실패한 메일을 거부하라고 합니다."}


@dataclass
class Issue:
    severity: str
    title: str
    why: str
    bad: str = ""
    good: str = ""


@dataclass
class Record:
    kind: str
    name: str
    text: str
    facts: list[tuple[str, str]] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)

    def add(self, severity, title, why, bad="", good=""):
        self.issues.append(Issue(severity, title, why, clean(bad, 600), clean(good, 600)))


def read_records(text: str) -> list[tuple[str, str]]:
    """dig, nslookup, DNS 관리 화면의 글에서 (이름, 내용)을 뽑는다. 255글자마다 나뉜 조각은 이어 붙인다."""
    found, name, open_record = [], "", False
    for line in text[:MAX_TEXT].replace("(", " ").replace(")", " ").split("\n"):
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        pieces = [re.sub(r"\\(.)", r"\1", p) for p in (m[1] for m in QUOTED.finditer(line)) if p is not None]
        only_quotes = bool(pieces) and line.startswith('"')
        host = HOST.match(line + " ")
        if CAA.search(line):
            found.append((host[1].rstrip(".") if host and not host[1].isdigit() else "", line))
            open_record = False
        elif re.search(r"\btext\s*=\s*$", line, re.I):  # nslookup은 이름과 내용을 다른 줄에 적는다
            name, open_record = host[1].rstrip(".") if host else "", False
        elif only_quotes and open_record and not NEW.match(line):
            found[-1] = (found[-1][0], found[-1][1] + "".join(pieces))
        else:
            value = "".join(pieces) if pieces else (re.split(r"\bTXT\s+", line, maxsplit=1)[-1] if re.search(r"\bTXT\s", line) else line)
            if START.match(value.strip()):
                own = host[1].rstrip(".") if host and not START.match(line.strip('" ')) else ""
                found.append((own or name, value.lstrip()))  # 끝의 빈칸은 다음 조각과 이을 때 필요하다
                open_record = bool(pieces)
            else:
                open_record = False
    return [(name, value.rstrip()) for name, value in found[:MAX_RECORDS]]


def tags_of(text: str) -> dict[str, str]:
    pairs = (part.partition("=") for part in text.split(";"))
    return {name.strip().lower(): value.strip() for name, equal, value in pairs if equal}


def look_spf(name, text) -> Record:
    r = Record("SPF", name, text)
    terms, lookups, end = text.split()[1:], 0, None
    for i, term in enumerate(terms):
        m = TERM.fullmatch(term)
        sign, what, mark, value = (m[1] or "+", m[2].lower(), m[3] or "", m[4] or "") if m else ("", "", "", "")
        if mark == "=" and what not in ("redirect", "exp") and m:
            r.facts.append((term, "이 도구가 모르는 값입니다. 받는 쪽도 건너뜁니다."))
            continue
        lookups += what in LOOKUPS
        if what == "all" and not mark:
            end = sign
            r.facts.append((term, "위에 없는 서버: " + ALL[sign]))
            if terms[i + 1:]:
                r.add("낮음", "all 뒤에 적은 것은 쓰이지 않음", "앞에서부터 읽다가 `all`에서 끝납니다.", " ".join(terms[i:]), " ".join(terms[i + 1:] + [term]))
            break
        if what in ("ip4", "ip6") and mark == ":":
            check_range(r, text, term, what, value)
        elif what == "include" and value:
            who = next((label for host, label in SENDERS.items() if value.lower().rstrip(".").endswith(host)), "")
            r.facts.append((term, f"{who + '에서' if who else value + '이 정한 서버에서'} 보내는 것을 허락합니다."))
        elif what in ("a", "mx"):
            r.facts.append((term, "이 도메인의 " + ("웹 서버 주소" if what == "a" else "메일 받는 서버") + "에서 보내는 것을 허락합니다."))
        elif what == "ptr":
            r.facts.append((term, "IP의 이름을 거꾸로 찾아 허락합니다."))
            r.add("낮음", "쓰지 말라고 하는 ptr", "느리고 믿을 수 없어 표준(RFC 7208)이 쓰지 말라고 합니다. 무시하는 곳도 있습니다.", text, without(text, term))
        elif what in ("exists", "redirect", "exp") and value:
            r.facts.append((term, {"exists": "이 이름이 DNS에 있으면 허락합니다.", "redirect": f"{value}의 SPF를 대신 씁니다.", "exp": "거부할 때 보여 줄 설명이 있는 곳입니다."}[what]))
            end = end or ("redirect" if what == "redirect" else None)
        else:
            r.facts.append((term, "SPF에 없는 표현입니다."))
            r.add("높음", "잘못 적은 부분", "모르는 표현이 하나라도 있으면 받는 쪽은 SPF 전체를 오류로 보고 쓰지 않습니다.", term)
    if end == "+":
        r.add("높음", "누구나 보낼 수 있음", "`+all`은 세상의 모든 서버를 허락합니다. SPF가 없는 것보다 나쁩니다.", text, re.sub(r"\s\+?all\b", " -all", text, flags=re.I))
    elif end == "?":
        r.add("중간", "막지 않는 설정", "`?all`이면 목록에 없는 서버가 보내도 실패가 아닙니다.", text, re.sub(r"\?all\b", "~all", text, flags=re.I))
    elif end is None:
        r.add("중간", "끝이 없는 설정", "`all`이 없으면 목록에 없는 서버가 보내도 실패가 아닙니다.", text, text + " ~all")
    if lookups > 10:
        r.add("높음", "조회가 너무 많음", f"DNS를 {lookups}번 찾아야 합니다. 10번을 넘으면 받는 쪽이 오류로 보고 SPF를 쓰지 않습니다.", text)
    elif lookups:
        r.facts.append((f"DNS 조회 {lookups}번", "10번까지만 됩니다. `include`가 가리키는 곳에서 더 찾는 횟수도 합치는데, 그 횟수는 이 글만으로는 알 수 없습니다."))
    return r


def without(text, term) -> str:
    return " ".join(x for x in text.split() if x != term)


def check_range(r, text, term, what, value):
    try:
        network = ipaddress.ip_network(value, strict=False)
        if network.version != int(what[-1]):
            raise ValueError
    except ValueError:
        r.facts.append((term, "IP 주소의 모양이 틀렸습니다."))
        r.add("높음", "잘못 적은 부분", "주소 하나가 틀려도 받는 쪽은 SPF 전체를 오류로 보고 쓰지 않습니다.", term)
        return
    few = network.num_addresses
    r.facts.append((term, f"이 주소{'' if few == 1 else ' 범위(' + format(few, ',') + '개)' if network.version == 4 else ' 범위'}에서 보내는 것을 허락합니다."))
    if network.prefixlen < (16 if network.version == 4 else 32):
        r.add("높음" if network.prefixlen < 8 else "중간", "너무 넓은 범위", "남의 서버까지 허락합니다. 그 안에서 보낸 가짜 메일이 통과합니다.", term, "내 메일 서버의 주소만 적습니다. 예: ip4:203.0.113.5")
    elif not network.is_global and not network.is_multicast:
        r.add("낮음", "내부망 주소", "바깥에서 보이는 주소가 아니어서 효과가 없습니다. 내부 구조만 드러납니다.", term, without(text, term))


def look_dmarc(name, text) -> Record:
    r, tags = Record("DMARC", name, text), tags_of(text)
    policy, sub = tags.get("p", "").lower(), tags.get("sp", "").lower()
    meanings = {"p": POLICY.get(policy, "모르는 값입니다."), "sp": "하위 도메인의 메일: " + POLICY.get(sub, "모르는 값입니다."), "np": "없는 하위 도메인의 메일: " + POLICY.get(tags.get("np", "").lower(), "모르는 값입니다."),
                "rua": "매일 모아서 보내 주는 결과를 받을 곳입니다. 누가 내 이름으로 보내는지 알 수 있습니다.", "ruf": "실패한 메일마다 알림을 받을 곳입니다. 보내 주지 않는 곳이 많습니다.",
                "pct": "예전 표준에서 정책을 적용할 비율입니다. 2026년에 나온 RFC 9989에서는 빠졌습니다.", "t": "`y`면 시험 중이라 정책을 한 단계 약하게 적용합니다.",
                "adkim": "DKIM의 도메인이 `s`면 똑같아야, `r`이면 같은 회사의 하위 도메인이어도 됩니다.", "aspf": "SPF의 도메인이 `s`면 똑같아야, `r`이면 같은 회사의 하위 도메인이어도 됩니다."}
    r.facts = [(f"{k}={v}", meanings[k]) for k, v in tags.items() if k in meanings]
    order = list(POLICY)
    if policy not in POLICY:
        r.add("높음", "정책이 없거나 틀림", "`p`가 없거나 모르는 값이면 받는 쪽은 레코드를 버리거나 `none`처럼 다룹니다.", text, re.sub(r";\s*p\s*=[^;]*", "", text).rstrip("; ") + "; p=quarantine")
    elif policy == "none":
        r.add("중간", "지켜보기만 하는 정책", "가짜 메일도 그대로 배달됩니다. 처음에 보고서를 모을 때는 맞는 값이지만, 그대로 두면 막아 주지 않습니다.", text, re.sub(r"(;\s*p\s*=\s*)none", r"\1quarantine", text, flags=re.I))
    if policy in POLICY and sub in POLICY and order.index(sub) < order.index(policy):
        r.add("중간", "하위 도메인이 더 약함", "`mail.`이나 없는 이름을 앞에 붙인 주소로 보낸 가짜 메일이 통과합니다.", f"sp={sub}", f"sp={policy}")
    share = tags.get("pct", "")
    if share.isdecimal() and int(share[:4]) < 100 and policy in ("quarantine", "reject"):
        r.add("낮음", "일부에만 적용", f"가짜 메일 가운데 {share[:4]}%에만 적용하라는 뜻입니다. 새 표준은 이 값을 무시합니다.", f"pct={share[:4]}", without_tag(text, "pct"))
    if tags.get("t", "").lower() == "y":
        r.add("낮음", "시험 중", "정책이 한 단계 약하게 적용됩니다.", "t=y", without_tag(text, "t"))
    if not tags.get("rua"):
        r.add("낮음", "보고서를 받지 않음", "누가 내 이름으로 보내는지, 정책을 올려도 정상 메일이 막히지 않는지 알 길이 없습니다.", text, text.rstrip("; ") + f"; rua=mailto:dmarc@{name.removeprefix('_dmarc.') or 'example.com'}")
    return r


def without_tag(text, tag) -> str:
    return "; ".join(p.strip() for p in text.split(";") if p.strip() and p.partition("=")[0].strip().lower() != tag)


def look_dkim(name, text) -> Record:
    r, tags = Record("DKIM", name, text), tags_of(text)
    kind, value = tags.get("k", "rsa").lower(), re.sub(r"\s", "", tags.get("p", ""))
    if not value:
        r.facts.append(("p=", "비어 있으면 이 키를 더 쓰지 않는다는 뜻입니다."))
        return r
    try:
        raw = base64.b64decode(value, validate=True)
        size = 256 if kind == "ed25519" and len(raw) == 32 else serialization.load_der_public_key(raw).key_size
    except Exception:  # 남이 만든 바이트라 라이브러리가 어떤 오류든 낼 수 있다
        r.add("높음", "읽을 수 없는 키", "키가 잘렸거나 글자가 섞였습니다. 이 키로 서명한 메일은 모두 확인에 실패합니다. DNS에는 255글자씩 따옴표로 나눠 넣어야 합니다.", clean(value, 60))
        return r
    r.facts.append((f"{kind.upper()} {size}비트", "메일의 서명을 확인하는 공개 키입니다. 누구나 봐도 됩니다."))
    if kind == "rsa" and size < 2048:
        r.add("높음" if size < 1024 else "중간", "짧은 키", "키를 계산해 내면 누구나 내 서명을 만들 수 있습니다." + (" 1024비트는 아직 받아 주지만 새로 만들 때는 2048비트를 씁니다." if size >= 1024 else " 받는 쪽도 이 길이는 무시합니다."),
              f"RSA {size}비트", "RSA 2048비트 키를 새 이름(selector)으로 만들고, 메일 서버를 바꾼 뒤 옛 키를 지웁니다.")
    if tags.get("h", "").lower() == "sha1":
        r.add("중간", "SHA-1만 허락", "낡은 방식이라 받는 쪽이 서명을 인정하지 않습니다.", "h=sha1", "h=sha256")
    if "y" in tags.get("t", "").lower().split(":"):
        r.add("낮음", "시험 중 표시", "받는 쪽이 서명이 틀린 메일도 서명이 없는 메일처럼 다룹니다.", "t=y", without_tag(text, "t"))
    return r


def look_caa(rows) -> list[Record]:
    """CAA는 여러 줄이 한 묶음이므로 이름마다 모아서 본다."""
    groups = {}
    for name, line in rows:
        r = groups.setdefault(name, Record("CAA", name, ""))
        for _flag, tag, quoted, plain in CAA.findall(line):
            value, tag = (quoted or plain).strip(), tag.lower()
            maker = value.partition(";")[0].strip()
            meaning = {"issue": "만 인증서를 발급할 수 있습니다.", "issuewild": "만 별표(*) 인증서를 발급할 수 있습니다.", "issuemail": "만 메일 서명용 인증서를 발급할 수 있습니다."}.get(tag)
            r.text += f'{tag} "{value}"\n'
            r.facts.append((f"{tag} {value}", (maker + meaning if maker else "아무도 발급하지 못합니다.") if meaning else "허락하지 않은 발급 신청이 오면 알릴 곳입니다."))
    return list(groups.values())


def look_cname(text) -> list[Record]:
    """남의 서비스를 가리키는 이름. 지금 누구 것인지는 접속해 봐야 알 수 있다."""
    found = {}
    for name, target in CNAME.findall(text[:MAX_TEXT])[:MAX_RECORDS]:
        service = next((label for host, label in SHARED.items() if target.lower().endswith("." + host)), "")
        r = found[name.lower()] = Record("CNAME", name, f"{name} CNAME {target}", [(target, f"{service}에 올린 곳을 가리킵니다." if service else "이 이름을 대신 찾아갑니다.")])
        if service:
            r.add("중간", "비어 있으면 남이 차지할 수 있는 이름", f"{service}에서 이 사이트를 지웠는데 이름만 남아 있으면, 다른 사람이 자기 사이트에 이 이름을 붙일 수 있습니다. 그러면 우리 도메인으로 가짜 페이지를 띄우고, "
                  "모든 하위 도메인에 보내지는 쿠키도 읽습니다. 지금 우리 것인지는 이 글만으로는 알 수 없습니다.", r.text, f"쓰지 않으면 {name} 줄을 지운다. 쓰고 있으면 그 서비스에서 도메인을 인증해 둔다.")
    return list(found.values())


def look_dns(text: str) -> tuple[list[Record], list[tuple[str, str, str]]]:
    """(레코드, 도메인마다 내린 판정: (이름, 심각도, 설명))"""
    rows, records = read_records(text), []
    for name, value in rows:
        if re.match(r"v\s*=\s*spf1(?:\s|\Z)", value, re.I):
            records.append(look_spf(name, value))
        elif re.match(r"v\s*=\s*DMARC1\b", value, re.I):
            records.append(look_dmarc(name, value))
        elif not CAA.search(value) and ("p" in tags_of(value)) and ("_domainkey" in name or re.match(r"[vk]\s*=\s*(?:DKIM1|rsa|ed25519)", value, re.I)):
            records.append(look_dkim(name, value))
    for kind in ("SPF", "DMARC"):
        for name in {r.name for r in records if r.kind == kind}:
            same = [r for r in records if r.kind == kind and r.name == name]
            if name and len(same) > 1:
                same[0].add("높음", f"{kind}가 {len(same)}개", "한 이름에 하나만 있어야 합니다. 둘 이상이면 받는 쪽이 모두 쓰지 않습니다.", "\n".join(r.text for r in same), "하나로 합칩니다." if kind == "DMARC" else "v=spf1 include:... include:... ~all처럼 한 줄에 모읍니다.")
    records += look_cname(text)
    records += look_caa([(n, v) for n, v in rows if CAA.search(v)])
    for r in records:
        r.issues.sort(key=lambda i: SEVERITY_ORDER.index(i.severity))
    return records, verdicts(records)


def verdicts(records) -> list[tuple[str, str, str]]:
    out = []
    mail = [r for r in records if r.kind in ("SPF", "DKIM", "DMARC")]
    domains = dict.fromkeys(re.sub(r"\A(?:_dmarc\.|[\w.-]*\._domainkey\.)", "", r.name) for r in mail)
    for domain in domains:
        mine = [r for r in mail if re.sub(r"\A(?:_dmarc\.|[\w.-]*\._domainkey\.)", "", r.name) == domain]
        dmarc = [r for r in mine if r.kind == "DMARC"]
        policy = tags_of(dmarc[0].text).get("p", "").lower() if len(dmarc) == 1 else ""
        label = domain or "이 도메인"
        if not dmarc:
            out.append((label, "", f"DMARC가 없는 글이라 알 수 없습니다. `_dmarc.{domain or '도메인'}`의 TXT도 붙여 넣어 주세요. SPF와 DKIM만으로는 받는 사람 눈에 보이는 보낸 사람 주소를 지키지 못합니다."))
        elif policy == "reject":
            out.append((label, "낮음", "받는 쪽이 DMARC를 따르면 이 주소를 그대로 쓴 가짜 메일은 거부됩니다. 비슷하게 생긴 다른 도메인으로 보내는 것은 막지 못합니다."))
        elif policy == "quarantine":
            out.append((label, "중간", "이 주소를 그대로 쓴 가짜 메일은 스팸함으로 갑니다. 거부되지는 않습니다."))
        else:
            out.append((label, "높음", "남이 이 주소를 보낸 사람으로 적어 보내도 막지 않습니다."))
    return out


SAMPLES = {
    "weak": ("허술한 설정", 'shop.example.  300 IN TXT "v=spf1 include:_spf.google.com ip4:203.0.113.0/8 ?all"\n_dmarc.shop.example.  300 IN TXT "v=DMARC1; p=none"\n'
             'old._domainkey.shop.example. 300 IN TXT "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ"'),
    "good": ("잘된 설정", 'shop.example.  300 IN TXT "v=spf1 include:_spf.google.com ip4:203.0.114.5 -all"\n_dmarc.shop.example.  300 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@shop.example"\nshop.example. 300 IN CAA 0 issue "letsencrypt.org"'),
}


def register(app):
    @app.route("/tools/dns", methods=["GET", "POST"])
    def dns_tool():
        records, results, error = [], [], None
        sample = SAMPLES.get(request.form.get("sample", ""))
        text = sample[1] if sample else request.form.get("text", "")
        if request.method == "POST":
            records, results = look_dns(text)
            if not records:
                error = "SPF, DKIM, DMARC, CAA, CNAME 레코드를 찾지 못했습니다. `v=spf1`이나 `v=DMARC1`로 시작하는 글을 붙여 넣어 주세요."
        return render_template("dns_tool.html", records=records, results=results, error=error, samples=SAMPLES, given=text if sample else "")
