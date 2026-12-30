"""달력 초대(.ics) 살펴보기: 누가 부르는지, 링크가 어디로 가는지, 열거나 등록하면 무엇이 일어나는지 본다.

파일은 저장하지 않고, 적힌 주소에 접속하지도 않는다. 링크와 보낸 사람은 의심스러운 메일 도구와 같은 규칙으로 본다.
"""

import base64
import binascii
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import timedelta, timezone
from email import message_from_bytes, policy
from email.message import Message
from email.utils import parseaddr

from flask import render_template, request

from lab.ics_read import plain, read_ics, read_length, rule_of, when_of, zones_of
from lab.mail_check import BRANDS, SHARE, Body, Issue, Mail, check_file, check_link, check_sender, header, host_of, is_real, safe_link
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.pcap_leak import site
from lab.pdf_tool import safe
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.url_tool import is_secret

MAX_TEXT, MAX_EVENTS, MAX_PEOPLE, MAX_LINKS = 8_000_000, 300, 200, 200
KOREA = timezone(timedelta(hours=9))
METHODS = {
    "REQUEST": "부르는 초대. 달력 프로그램에 따라 답하지 않아도 달력에 '임시'로 올라갑니다.",
    "PUBLISH": "알리는 일정. 답을 받지 않습니다.",
    "CANCEL": "취소. 같은 번호(UID)의 일정을 지우라는 뜻입니다.",
    "REPLY": "초대에 보낸 답.",
    "COUNTER": "다른 때를 바라는 답.",
    "ADD": "있던 일정에 더하기.",
    "REFRESH": "새 내용을 달라는 부탁.",
    "DECLINECOUNTER": "바꾸자는 말을 받아들이지 않음.",
}
URL = re.compile(r"(?i)\b(?:https?|ftp|file)://[^\s<>\"'\\]{3,2000}")
MEETINGS = [("Zoom", re.compile(r"(?i)(?<![a-z])zoom(?![a-z])|(?<![가-힣])줌(?= ?(?:회의|미팅|링크|으로|에서|입장))"), ("zoom.us", "zoom.com", "zoomgov.com", "zoom.com.cn")),
            ("Microsoft Teams", re.compile(r"(?i)microsoft teams|teams (?:meeting|회의|미팅)|팀즈 ?(?:회의|미팅)"), ("microsoft.com", "live.com", "aka.ms", "office.com", "microsoftonline.com", "office365.us")),
            ("Google Meet", re.compile(r"(?i)google meet|구글 ?(?:미트|밋)"), ("google.com", "goo.gl", "g.co")),
            ("Webex", re.compile(r"(?i)(?<![a-z])webex(?![a-z])|웹엑스"), ("webex.com", "cisco.com"))]
JOIN = re.compile(r"(?i)\bjoin\b|참여|참가|입장|접속|들어오")
PAY = re.compile(r"(?i)결제(?:가|되|완료|됩|했)|자동 ?(?:갱신|결제|연장)|청구(?:되|서|됩)|환불|구독료|\b(?:invoice|refund|charged|auto-?renew\w{0,4}|renewal|subscription|billing|payment)\b")
CALL = re.compile(r"(?i)전화|고객 ?센터|상담|문의|\bcall\b|\bphone\b|helpline|support|toll")
PHONE = re.compile(r"(?<![\d./=-])(?:\+?\d{1,3}[ .-]?)?(?:\(?0?\d{2,4}\)?[ .-])\d{3,4}[ .-]?\d{4}(?![\d/-])|(?<!\d)(?:15|16|18)\d\d[ -]?\d{4}(?!\d)")
ALARM = re.compile(r"(?i)해킹|바이러스|감염|정지(?:됩|될|되)|차단(?:됩|될|되)|만료|긴급|마지막 (?:경고|안내)|24시간|virus|infected|hacked|suspend|expire|urgent|final notice|immediate(?:ly)?|failed")
SECRET_FEED = re.compile(r"(?i)/calendar/ical/[^/\s]{1,200}/private-[0-9a-f]{8,64}/|/owa/calendar/[^/\s]{1,200}/[0-9a-f]{16,}/|/published/\d/[\w-]{20,}")
ONCE = ("ORGANIZER", "SUMMARY", "DTSTART", "DTEND", "UID", "URL", "STATUS", "LOCATION", "DESCRIPTION")
SAFE_CODE = """from icalendar import Calendar, Event  # 줄을 직접 이어 붙이지 않는다

event = Event()
event.add("summary", request.form["title"])  # 줄바꿈과 쉼표를 알아서 바꿔 적는다
event.add("dtstart", starts_at)
calendar = Calendar()
calendar.add_component(event)
data = calendar.to_ical()"""


@dataclass
class Looked:
    findings: list = field(default_factory=list)
    events: list = field(default_factory=list)  # [(칸, 내용), …]의 목록
    links: list = field(default_factory=list)
    people: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def hide_url(url):
    """주소에 붙은 회의 비밀번호나 토큰을 가린다."""
    url = SECRET_FEED.sub(lambda m: m[0][:m[0].rfind("/", 0, -1) + 1] + "●●●●/", url)
    head, mark, query = url.partition("?")
    if not mark:
        return url
    return head + "?" + "&".join(k + ("=" + ("●●●●" if is_secret(k, urllib.parse.unquote(v)) else v) if eq else "") for k, eq, v in (x.partition("=") for x in query[:4000].split("&")))


def unwrap(url):
    """구글 달력과 아웃룩이 감싼 주소에서 진짜 주소를 꺼낸다."""
    host = host_of(url)
    if host in ("www.google.com", "google.com") and "/url?" in url or host.endswith(".safelinks.protection.outlook.com"):
        inner = dict(urllib.parse.parse_qsl(url.partition("?")[2][:4000]))
        real = inner.get("q") or inner.get("url") or ""
        return real if re.match(r"(?i)https?://", real) else url
    return url


def person(line):
    """(이름, 메일 주소)"""
    if not line:
        return "", ""
    value = urllib.parse.unquote(line.value).strip(" \"'")
    address = re.sub(r"(?i)\Amailto:", "", value)
    address = address if re.fullmatch(r"[^\s@<>]{1,200}@[^\s@<>]{1,250}", address) else line.params.get("EMAIL", "")
    return re.sub(r"(?i)\Amailto:", "", line.params.get("CN", "")), re.sub(r"(?i)\Amailto:", "", address)


def say_when(at):
    if not at:
        return "알 수 없음"
    if at.day:
        return f"{at.written:%Y-%m-%d} 하루 종일"
    text = f"{at.written:%Y-%m-%d %H:%M}"
    if at.utc is None:
        return text + (f" ({clean(at.zone, 60)}, 모르는 시간대)" if at.zone else " (어느 나라 시각인지 없음)")
    try:
        here = at.utc.astimezone(KOREA)
    except OverflowError:
        return text
    return f"{here:%Y-%m-%d %H:%M} 한국 시각" + (f" (적힌 때 {text}, {clean(at.zone, 60) or '세계 표준시'})" if at.offset != timedelta(hours=9) else "")


def say_gap(gap):
    minutes = round(gap.total_seconds() / 60)
    return f"{'-' if minutes < 0 else '+'}{abs(minutes) // 60}:{abs(minutes) % 60:02}"


def read_body(event):
    """일정 안의 링크와 글. ([(보이는 글, 주소)], 글, 숨은 HTML 칸의 링크)"""
    links, texts, other = [], [], []
    for name in ("SUMMARY", "LOCATION", "DESCRIPTION", "COMMENT", "CONTACT"):
        for line in event.all(name)[:5]:
            text = plain(line.value)[:100_000]
            if re.search(r"(?i)<(?:a|img|form|br|p|div|span|html)\b", text):
                body = open_html(text)
                links += body.links
                text = "".join(body.text)
            texts.append(text)
            links += [(url.rstrip(".,;:!?)]}…。"), url.rstrip(".,;:!?)]}…。")) for url in URL.findall(text)]
        for line in event.all(name)[:5]:  # 다른 모양의 같은 내용
            if (alt := line.params.get("ALTREP", "")).lower().startswith("data:text/html"):
                other += open_html(urllib.parse.unquote(alt.partition(",")[2])[:100_000]).links
    for line in event.all("X-ALT-DESC")[:5]:
        other += open_html(plain(line.value)[:200_000]).links
    for name in ("URL", "CONFERENCE", "X-GOOGLE-CONFERENCE", "X-MICROSOFT-SKYPETEAMSMEETINGURL", "X-MICROSOFT-ONLINEMEETINGEXTERNALLINK", "ATTACH", "SOURCE"):
        for line in event.all(name)[:20]:
            if "BASE64" != line.params.get("ENCODING", "").upper() and re.match(r"(?i)\s{0,5}[a-z][a-z0-9+.-]{1,20}:|\\\\", line.value):
                links.append((line.params.get("LABEL") or line.value.strip(), line.value.strip()))
    return links, "\n".join(texts), other


def open_html(text):
    body = Body()
    body.feed(text)
    body.close()
    body.close_link()
    return body


class Look:
    def __init__(self, text, sender=("", "")):
        self.sender, self.out, self.found = sender, Looked(), {}
        self.cals, self.bad = read_ics(text)
        if not self.cals:
            raise ValueError("달력 파일이 아닙니다. `BEGIN:VCALENDAR`로 시작하는 글이나 .ics 파일을 넣어 주세요.")
        self.mail = Mail()
        self.events = [(cal, e) for cal in self.cals for e in cal.parts if e.kind in ("VEVENT", "VTODO", "VJOURNAL")]

    def add(self, severity, title, proof, why, fix, good=""):
        """같은 제목은 하나로 묶고 근거만 더한다."""
        f = self.found.get(title)
        if f is None:
            self.found[title] = Finding(severity, title, [safe(proof)] if proof else [], why, fix, good)
        elif proof and (line := safe(proof)) not in f.proof and len(f.proof) < 6:
            f.proof.append(line)

    def run(self):
        for cal, event in self.events[:MAX_EVENTS]:
            self.look_event(cal, event)
        for shown, url, differs in self.mail.links[:60]:
            row = (safe(shown, 100), safe(url, 200), differs)
            if row not in self.out.links:
                self.out.links.append(row)
        self.look_whole()
        out = self.out
        out.findings = sorted(self.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity))
        if self.bad:
            out.notes.append(f"모양이 맞지 않아 읽지 못한 줄이 {self.bad:,}개 있습니다.")
        if len(self.events) > MAX_EVENTS:
            out.notes.append(f"일정 {len(self.events):,}개 가운데 앞의 {MAX_EVENTS}개만 자세히 보았습니다.")
        return out

    def look_event(self, cal, event):
        organizer = event.get("ORGANIZER")
        name, address = person(organizer)
        title = event.text("SUMMARY")
        self.look_organizer(event, organizer, name, address)
        links, text, other = read_body(event)
        self.look_links(name, address, links, other)
        self.look_text(title, text, links)
        self.look_alarms(event)
        self.look_files(event)
        self.look_twice(event)
        start, end = when_of(event.get("DTSTART") or event.get("DUE"), self.zones(cal)), when_of(event.get("DTEND"), self.zones(cal))
        self.look_time(event, start)
        people = event.all("ATTENDEE")
        for line in people[:MAX_PEOPLE]:
            who, mail = person(line)
            row = (safe(who, 60) or "(이름 없음)", clean(re.sub(r"\A(.{1,2})[^@]*(?=@)", r"\1●●●", mail), 80), {"ACCEPTED": "참석", "DECLINED": "불참", "TENTATIVE": "미정", "NEEDS-ACTION": "답 없음"}.get(line.params.get("PARTSTAT", "").upper(), "적혀 있지 않음"))
            if row not in self.out.people and len(self.out.people) < 40:
                self.out.people.append(row)
        if len(self.out.events) < 20:
            rows = [("제목", safe(title, 200) or "(없음)"), ("부른 사람", safe(f"{name} <{address}>" if address else name, 200) or "적혀 있지 않음"), ("때", say_when(start) + (f" ~ {say_when(end)}" if end and not (start and start.day) else ""))]
            if place := event.text("LOCATION"):
                rows.append(("곳", safe(URL.sub(lambda m: safe_link(hide_url(m[0])), place), 200)))
            if rule := event.value("RRULE"):
                rows.append(("반복", say_rule(rule)))
            if alarms := [p for p in event.parts if p.kind == "VALARM"]:
                rows.append(("알림", f"{len(alarms)}개"))
            if people:
                rows.append(("함께 부른 사람", f"{len(people):,}명"))
            self.out.events.append(rows)

    def zones(self, cal):
        if not hasattr(self, "_zones"):
            self._zones = {}
        if id(cal) not in self._zones:
            self._zones[id(cal)] = zones_of(cal)
        return self._zones[id(cal)]

    def look_organizer(self, event, organizer, name, address):
        if not organizer:
            return
        fake = Mail(address=address)
        check_sender(Message(), fake, name, address, lambda *parts: fake.issues.append(Issue(*parts)))
        for issue in fake.issues:
            title = {"보낸 사람 이름에 다른 메일 주소가 적혀 있음": "부른 사람의 이름에 다른 메일 주소가 적혀 있음", "이름은 유명한 곳인데 주소가 다름": "부른 사람의 이름은 유명한 곳인데 주소가 다름", "유명한 주소를 흉내 낸 보낸 곳": "유명한 주소를 흉내 낸 부른 사람"}.get(issue.title, issue.title)
            self.add(issue.severity, title, issue.source, "달력은 이름만 크게 보여 줍니다. 파일에 적힌 이름과 주소는 만든 사람이 마음대로 적을 수 있습니다. " + issue.why, "'수락'도 '거절'도 누르지 마세요. 답을 보내면 이 주소를 쓰는 사람이 있다고 알려 주게 됩니다. 달력에서 지우고 스팸으로 신고합니다.")
        by = re.sub(r"(?i)\Amailto:", "", organizer.params.get("SENT-BY", ""))
        ours, theirs = site(address.rpartition("@")[2].lower()), site(by.rpartition("@")[2].lower())
        if "@" in by and "@" in address and ours != theirs:
            self.add("중간", "부른 사람과 실제로 보낸 사람이 다름", f"{name} <{address}>, 보낸 사람 {by}", "비서나 예약 서비스가 대신 보낼 때도 이렇게 적습니다. 하지만 '…을 대신하여'라는 표시는 남의 이름을 앞세울 때도 씁니다.", "모르는 곳이 대신 보냈다면, 부른 사람에게 알던 연락처로 물어보세요.")
        mine = self.sender[1]
        if "@" in mine and "@" in address and site(mine.rpartition("@")[2].lower()) != ours:
            self.add("중간", "메일을 보낸 곳과 부른 사람이 다름", f"메일 {self.sender[0]} <{mine}>, 초대 {name} <{address}>", "초대 안의 '부른 사람'은 메일의 보낸 사람과 따로 적습니다. 메일 서버의 보낸 곳 확인(SPF, DKIM)은 초대 안까지 보지 않습니다. 예약 서비스가 대신 보낸 초대도 이렇습니다.", "초대에 적힌 사람이 아니라 메일을 보낸 주소를 믿을 수 있는지 봅니다.")

    def look_links(self, name, address, links, other):
        self.mail.address = address
        links, other = [[(s, unwrap(u)) for s, u in some] for some in (links, other)]
        for shown, url in list(dict.fromkeys(links + other))[:MAX_LINKS]:
            if SECRET_FEED.search(url):
                self.add("중간", "아는 사람은 누구나 보는 달력 주소가 들어 있음", safe_link(hide_url(url)), "비밀 주소로 나누는 달력은 로그인 없이 열립니다. 이 파일을 받은 사람은 앞으로 생길 일정까지 계속 봅니다.", "달력 설정에서 비밀 주소를 새로 만들어 옛 주소를 못 쓰게 합니다. 보여 줄 사람은 계정으로 초대합니다.")
            if SHARE.match(url):
                self.add("높음", "열면 윈도우 로그인이 나가는 주소", safe_link(url), "웹이 아니라 남의 파일 서버를 가리킵니다. 윈도우는 그 서버에 접속하면서 지금 로그인한 사람의 정보를 저절로 보냅니다.", "누르지 말고 지웁니다. 방화벽에서 인터넷으로 나가는 445번을 막습니다.")
            url = hide_url(url)
            shown = hide_url(shown) if URL.match(shown) else shown
            check_link(shown, url, self.mail, lambda severity, title, line, why, fix: self.add(severity, title, line, why, fix))
        seen, hid = {site(host_of(u)) for _s, u in links}, list(dict.fromkeys(u for _s, u in other if u.startswith("http")))
        if new := [u for u in hid if site(host_of(u)) not in seen]:
            if seen - {""}:
                self.add("중간", "프로그램마다 다른 링크를 보여 줌", "HTML에만 있는 주소 " + ", ".join(safe_link(hide_url(u)) for u in new[:3]), "같은 설명을 글과 HTML로 두 번 적을 수 있고, 아웃룩은 HTML을 보여 줍니다. 둘이 다르면 글만 보는 검사를 지나가면서 사람에게는 다른 링크를 보여 줍니다.", "두 곳의 링크가 왜 다른지 모르면 누르지 마세요.")

    def look_text(self, title, text, links):
        for row in text.split("\n")[:3000]:
            url = URL.search(row)
            if not url or not JOIN.search(row[:url.start()]):
                continue
            host = host_of(unwrap(url[0]))
            for called, pattern, real in MEETINGS:
                if host and pattern.search(row[:url.start()]) and not is_real(host, real):
                    self.add("높음", "회의 프로그램의 이름을 내세운 다른 주소", f"{clean(row[:url.start()].strip(), 80)} → {safe_link(hide_url(url[0]))}", f"{called} 회의라면 {real[0]}(으)로 갑니다. 가짜 회의 화면은 '업데이트가 필요합니다'라며 프로그램을 받게 하거나 회사 계정으로 로그인하게 합니다. 회사가 링크를 자기 주소로 바꿔 보내는 때도 있습니다.", f"누르지 말고, {called} 앱을 직접 열어 회의 번호로 들어갑니다. 부른 사람에게 다른 방법으로 물어보세요.")
        pay, phone = PAY.search(text), next((m for m in PHONE.finditer(text[:50_000]) if CALL.search(text[max(0, m.start() - 80):m.end() + 40])), None)
        if pay and phone:
            self.add("높음", "전화를 걸게 하는 결제 안내", f"'{pay[0]}'(이)라는 말과 전화번호 {phone[0][:3]}●●●●", "일정에 '결제되었다, 아니면 전화하라'고 적는 사기입니다. 링크가 없어 검사를 지나가고, 전화를 받은 사람이 원격 조종 프로그램을 깔게 합니다. 결제 영수증은 달력 초대로 오지 않습니다.", "적힌 번호로 걸지 마세요. 카드 앱이나 그 회사의 앱을 직접 열어 결제가 있었는지 봅니다.")
        words = list(ALARM.finditer(text[:50_000]))
        m = words[0] if words and (ALARM.search(title) or len({w[0].lower() for w in words}) > 1) else None
        if m and any(u.startswith("http") for _s, u in links):
            self.add("중간", "겁을 주는 말과 링크가 함께 있음", text[max(0, m.start() - 20):m.end() + 40], "계정이나 도메인이 곧 멈춘다는 알림인 척하는 일정입니다. 메일을 지워도 달력에 남아 때가 되면 또 울립니다. 진짜 만료 안내일 수도 있습니다.", "일정의 링크 대신, 그 서비스에 직접 들어가 확인하세요.")

    def look_alarms(self, event):
        for alarm in [p for p in event.parts if p.kind == "VALARM"][:50]:
            action = alarm.value("ACTION").strip().upper()
            target = next((x.value for x in alarm.all("ATTACH")), "")
            if action == "PROCEDURE":
                self.add("높음", "알림 때 프로그램을 실행하라고 적혀 있음", "ACTION:PROCEDURE, " + (safe_link(target) or "실행할 것은 적혀 있지 않음"), "옛 표준(RFC 2445)에 있던 기능으로, 2009년의 새 표준(RFC 5545)에서 빠졌습니다. 요즘 프로그램은 무시하지만 아주 오래된 프로그램은 따를 수 있습니다.", "등록하지 말고 지웁니다. 달력을 읽는 프로그램을 만든다면 DISPLAY 말고는 버립니다.")
            elif action == "EMAIL" and (to := [person(x)[1] for x in alarm.all("ATTENDEE")]):
                self.add("중간" if len(to) > 1 else "낮음", "알림 때 메일을 보냄", f"받는 사람 {len(to)}명", "때가 되면 내 달력이 적힌 사람에게 메일을 보내라는 뜻입니다. 구글 달력은 나에게 보내는 알림도 이렇게 적습니다. 일정의 제목과 설명이 함께 나갈 수 있습니다. 달력 서버는 대부분 이 기능을 막아 두었습니다.", "등록할 때 알림을 지우고, 내가 쓰는 알림을 새로 답니다.")
            if SHARE.match(target):
                self.add("높음", "알림 소리를 남의 파일 서버에서 가져옴", safe_link(target), "때가 되면 저절로 그 서버에 접속하면서 윈도우 로그인 정보를 보냅니다. 2023년 아웃룩의 구멍(CVE-2023-23397)도 알림 소리의 위치를 이렇게 적었습니다.", "등록하지 말고 지웁니다. 아웃룩을 업데이트하고, 인터넷으로 나가는 445번을 막습니다.")
            repeat = alarm.value("REPEAT").strip()
            if repeat.isdigit() and int(repeat[:9]) > 20:
                self.add("낮음", "알림이 여러 번 거듭 울림", f"REPEAT:{repeat[:9]}, 사이 {clean(alarm.value('DURATION'), 20)}", "끌 때까지 거듭 울려 링크를 누르게 만들 때도 이렇게 합니다.", "일정을 지우면 알림도 사라집니다.")

    def look_files(self, event):
        for line in event.all("ATTACH")[:30]:
            name = line.params.get("X-FILENAME") or line.params.get("FILENAME") or line.params.get("X-APPLE-FILENAME") or ""
            if re.search(r"\.\.[/\\]|\A[/\\]|\A[A-Za-z]:", name):
                self.add("높음", "첨부 파일의 이름이 다른 폴더를 가리킴", f"이름 {name}", "이름에 `../`가 있으면 달력 프로그램이 정한 폴더 밖에 파일이 놓일 수 있습니다. 2022년 맥의 달력에 있던 구멍(CVE-2022-46723)이 이것이었습니다.", "등록하지 말고 지웁니다. 맥을 업데이트합니다.")
            data = b""
            if line.params.get("ENCODING", "").upper() == "BASE64":
                try:
                    data = base64.b64decode(re.sub(r"\s", "", line.value), validate=False)
                except (binascii.Error, ValueError):
                    self.out.notes.append("풀지 못한 첨부 파일이 있습니다.")
                    continue
                check_file(name or "(이름 없음)", line.params.get("FMTTYPE", ""), data, self.mail, self.add)

    def look_twice(self, event):
        for name in ONCE:
            lines = event.all(name)
            if len(lines) > 1 and len({x.value.strip() for x in lines}) > 1:
                self.add("중간", "한 번만 적어야 하는 칸이 두 번 있음", f"{name}: {len(lines)}번 ({', '.join(str(x.no) for x in lines[:5])}번째 줄)", "프로그램마다 앞의 것을 쓰기도 하고 뒤의 것을 쓰기도 해서, 검사와 사람이 다른 내용을 봅니다. 제목에 줄바꿈을 넣어 새 칸을 끼워 넣은 흔적일 수도 있고, 만든 프로그램의 실수일 수도 있습니다.",
                         "부른 사람과 링크를 두 가지 모두 확인하세요. 초대를 만드는 쪽이라면 값의 줄바꿈을 `\\n`으로 바꿔 적습니다.", SAFE_CODE)

    def look_time(self, event, start):
        if not start or start.day:
            return
        if start.told is not None and start.offset is not None and start.told != start.offset:
            self.add("낮음", "시간대의 이름과 설명이 다름", f"{start.zone}: 이름대로면 {say_gap(start.offset)}, 파일의 설명은 {say_gap(start.told)}", "이름을 따르는 프로그램과 설명을 따르는 프로그램이 서로 다른 때를 보여 줍니다. 오래된 서머타임 규칙을 적은 파일에서도 생깁니다.", "부른 사람과 우리 시각으로 몇 시인지 말로 확인하세요.")
        elif start.utc is None and event.get("ATTENDEE") and not start.zone:
            self.add("낮음", "어느 나라 시각인지 적혀 있지 않음", f"{start.written:%Y-%m-%d %H:%M}", "받는 사람의 컴퓨터 시각으로 읽습니다. 다른 나라에 있는 사람은 다른 때에 모입니다.", "초대를 만드는 쪽이라면 `TZID`를 적거나 세계 표준시(`Z`)로 적습니다.")
        rule = rule_of(event.value("RRULE"))
        if rule.get("FREQ") in ("SECONDLY", "MINUTELY", "HOURLY") and "COUNT" not in rule and "UNTIL" not in rule:
            self.add("중간", "쉬지 않고 되풀이되는 일정", say_rule(event.value("RRULE")), "끝이 없는 아주 짧은 반복은 달력을 뒤덮거나 프로그램을 멈추게 합니다.", "등록하지 마세요. 달력을 읽는 프로그램을 만든다면 펼칠 횟수와 기간을 정해 둡니다.")

    def look_whole(self):
        methods = [m for cal in self.cals if (m := cal.value("METHOD").strip().upper())]
        out = self.out
        out.facts = [("달력", f"일정 {len(self.events):,}개" + (f", 달력 묶음 {len(self.cals)}개" if len(self.cals) > 1 else "")),
                     ("종류", " ".join(dict.fromkeys(f"{clean(m, 30)}: {METHODS.get(m, '모르는 종류')}" for m in methods)) or "적혀 있지 않음(내보낸 달력이나 받아 보는 달력)"),
                     ("만든 프로그램", safe(self.cals[0].text("PRODID"), 150) or "적혀 있지 않음")]
        if self.sender[1]:
            out.facts.append(("메일을 보낸 사람", safe(f"{self.sender[0]} <{self.sender[1]}>", 200)))
        for gap in (g for cal in self.cals for name in ("REFRESH-INTERVAL", "X-PUBLISHED-TTL") if (g := read_length(cal.value(name)))):
            out.facts.append(("다시 받아 오는 사이", f"{gap.total_seconds() / 3600:g}시간"))
            break
        if "CANCEL" in methods:
            self.add("낮음", "있던 일정을 지우는 파일", f"일정 {len(self.events)}개", "같은 번호(UID)의 일정을 달력에서 지우거나 '취소됨'으로 바꿉니다. 진짜 취소 안내와 모양이 같습니다.", "정말로 취소되었는지 부른 사람에게 물어본 뒤 받아들입니다.")
        most = max((len(e.all("ATTENDEE")) for _c, e in self.events), default=0)
        if most >= 10:
            self.add("낮음", "함께 부른 사람의 주소가 모두 보임", f"한 일정에 {most:,}명", "초대를 받은 사람은 다른 사람의 이름과 메일 주소를 다 봅니다. 파일을 넘기면 함께 넘어갑니다.", "초대하는 쪽이라면 '참석자 목록 보기'를 끄거나, 모임의 메일 주소 하나로 부릅니다.")


def say_rule(value):
    rule = rule_of(value)
    unit = {"SECONDLY": "초", "MINUTELY": "분", "HOURLY": "시간", "DAILY": "일", "WEEKLY": "주", "MONTHLY": "달", "YEARLY": "해"}.get(rule.get("FREQ", ""), "")
    every = rule.get("INTERVAL", "1")
    end = f", {rule['COUNT'][:9]}번" if "COUNT" in rule else f", {clean(rule['UNTIL'][:8], 8)}까지" if "UNTIL" in rule else ", 끝이 없음"
    return clean((f"{every[:5]}{unit}마다" if unit else "읽지 못한 규칙") + end, 80)


def read_bytes(data, charset):
    try:
        return data.decode(charset or "utf-8", "replace")
    except LookupError:
        return data.decode("utf-8", "replace")


def from_mail(text):
    """메일 원본이면 (달력 글, 보낸 사람). 아니면 None."""
    head = text[:20_000]
    if re.match(r"(?i)\s{0,50}BEGIN:V", head) or not re.search(r"(?im)^(?:From|Received|Subject):", head) or not re.search(r"(?i)text/calendar|application/ics|\.ics\b", text[:MAX_TEXT]):
        return None
    if len(re.split(r"\r?\n\r?\n", text, maxsplit=1)[0]) > 200_000 or text.count("\n--") > 5000:
        raise ValueError("메일의 머리글이 너무 길거나 조각이 너무 많아 읽지 않았습니다.")
    message = message_from_bytes(text.encode("utf-8", "replace"), policy=policy.default)
    found = []
    for part in list(message.walk())[:500]:
        if part.is_multipart():
            continue
        if part.get_content_type() in ("text/calendar", "application/ics") or str(part.get_filename() or "").lower().endswith(".ics"):
            data = part.get_payload(decode=True) or b""
            found.append(read_bytes(data, part.get_content_charset()))
    if not found:
        return None
    # 같은 초대를 본문과 첨부로 두 번 넣는 메일이 많다
    return "\r\n".join(dict.fromkeys(found)), parseaddr(header(message, "From"))


def look_invite(text):
    text = text[:MAX_TEXT]
    if got := from_mail(text):
        return Look(got[0], got[1]).run()
    at = re.search(r"(?i)BEGIN:V(?:CALENDAR|EVENT|TODO)", text[:5000])
    if not at:
        raise ValueError("달력 파일이 아닙니다. `BEGIN:VCALENDAR`로 시작하는 글이나 .ics 파일, 초대가 든 메일 원본을 넣어 주세요.")
    return Look(text[at.start():]).run()


def is_ics(text):
    return bool(re.match(r"(?i)\ufeff?\s{0,50}BEGIN:VCALENDAR\s", text[:200]))


SAMPLE_PAY = """\
BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Google Inc//Google Calendar 70.9054//EN
METHOD:REQUEST
BEGIN:VEVENT
DTSTART:20290413T000000Z
DTEND:20290413T010000Z
DTSTAMP:20290412T221500Z
UID:inv-88231@pay-desk.example
ORGANIZER;CN="PayPal 고객센터":mailto:billing@pay-desk.example
ATTENDEE;CUTYPE=INDIVIDUAL;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:me@example.com
SUMMARY:결제 완료: 백신 1년 구독 489\\,000원
DESCRIPTION:백신 구독이 자동 갱신되어 489\\,000원이 결제되었습니다.\\n결제하지
  않았다면 24시간 안에 고객센터 050-0000-0199로 전화해 환불을 받으세요.
BEGIN:VALARM
ACTION:DISPLAY
DESCRIPTION:결제 완료
TRIGGER:-PT10M
END:VALARM
END:VEVENT
END:VCALENDAR
"""
SAMPLE_MEET = """\
From: "총무팀" <notice@booking-mail.example>
To: me@example.com
Subject: =?utf-8?b?67aE6riwIO2ajOydmA==?=
Content-Type: text/calendar; method=REQUEST; charset=utf-8

BEGIN:VCALENDAR
VERSION:2.0
PRODID:Microsoft Exchange Server 2010
METHOD:REQUEST
BEGIN:VTIMEZONE
TZID:Korea Standard Time
BEGIN:STANDARD
DTSTART:16010101T000000
TZOFFSETFROM:+0900
TZOFFSETTO:+0900
END:STANDARD
END:VTIMEZONE
BEGIN:VEVENT
UID:7f0c@company.example
ORGANIZER;CN="총무팀 다온":mailto:daon@company.example
ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN="나":mailto:me@example.com
SUMMARY:분기 회의
DTSTART;TZID=Korea Standard Time:20290413T140000
DTEND;TZID=Korea Standard Time:20290413T150000
DTSTAMP:20290412T230000Z
LOCATION:Zoom 회의
DESCRIPTION:Zoom 회의 참여: https://zoom.us.join-room.example/j/8812?pwd=abc123\\n회의 번호 881 2000 1199
X-ALT-DESC;FMTTYPE=text/html:<html><body><a href="https://login.join-room.example/sso">https://zoom.us/j/88120001199</a></body></html>
END:VEVENT
END:VCALENDAR
"""


def register(app):
    @app.route("/tools/invite", methods=["GET", "POST"])
    def ics_tool():
        looked, error, text = None, None, ""
        if request.method == "POST":
            text = {"pay": SAMPLE_PAY, "meet": SAMPLE_MEET}.get(request.form.get("sample", "")) or sent_text()
            try:
                looked = look_invite(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("ics_tool.html", looked=looked, error=error, text=text if request.form.get("sample") else "")
