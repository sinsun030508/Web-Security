"""메일 규칙 살펴보기: 뺏긴 메일 계정에 남아, 비밀번호를 바꾼 뒤에도 메일을 빼내거나 숨기는 규칙을 찾는다.

Gmail이 내보낸 필터(XML, API의 JSON), Exchange의 규칙과 전달 설정(PowerShell의 목록·JSON·CSV, Graph, 감사 기록), Sieve를 읽는다.
모양은 Microsoft의 문서, gmailctl과 라운드큐브의 시험 파일, 공개된 연구용 기록으로 2026-12-27에 확인했다. 메일함에는 접속하지 않는다.
"""

import csv
import html
import io
import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.run_log import say
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_RULES, MAX_WORDS = 4_000_000, 3000, 60
MAIL = re.compile(r"[\w.+'-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,6}")
# 돈과 계정에 관한 낱말. 이런 메일이 안 보이면 주인은 뺏긴 것을 모른다
MONEY = re.compile(r"invoice|payment|remit|wire\b|\bbank|\biban\b|\bswift\b|payroll|purchase order|deposit|송장|청구|입금|송금|계좌|급여|결제|세금계산서|견적", re.I)
SAFETY = re.compile(r"passw|\bmfa\b|\b2fa\b|verif|security|sign-?in|log-?in|suspicious|unusual|hack|phish|fraud|scam|compromis|undeliver|비밀번호|보안|로그인|인증|해킹|피싱|사기|도용|의심", re.I)
# 아무도 열어 보지 않는 폴더
ODD = re.compile(r"(?:^|[\\/:.])\s?(?:rss(?: feeds?| subscriptions?)?|rss 피드|rss 구독|conversation history|대화 기록|deleted items|deleteditems|trash|지운 편지함|휴지통|junk(?: e-?mail)?|junkemail|정크 메일|spam|notes|메모|sync issues|동기화 문제)\s?$", re.I)
ARCHIVE = re.compile(r"(?:^|[\\/:.])\s?(?:archive|보관)\s?$", re.I)
COMMON = {"gmail.com", "googlemail.com", "naver.com", "daum.net", "hanmail.net", "kakao.com", "nate.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "proton.me", "protonmail.com"}

SENDS = {"forwardto", "redirectto", "forwardasattachmentto", "forwardasattachment", "blindcopyto", "copyto", "addtorecipients", "redirectmessageto", "forwardingsmtpaddress", "forwardingaddress"}
TESTS = {"subjectcontainswords": "제목", "subjectorbodycontainswords": "제목이나 본문", "bodycontainswords": "본문", "fromaddresscontainswords": "보낸 주소", "from": "보낸 사람", "headercontainswords": "머리글", "sentto": "받는 사람", "recipientaddresscontainswords": "받는 주소",
         "subjectmatchespatterns": "제목", "subjectorbodymatchespatterns": "제목이나 본문", "senderdomainis": "보낸 도메인", "fromaddressmatchespatterns": "보낸 주소", "fromscope": "보낸 곳", "recipientdomainis": "받는 도메인", "frommemberof": "보낸 모임", "senderipranges": "보낸 서버", "hasattachment": "첨부 파일", "sentonlytome": "나에게만 온 것",
         "subjectcontains": "제목", "bodycontains": "본문", "bodyorsubjectcontains": "제목이나 본문", "sendercontains": "보낸 사람", "fromaddresses": "보낸 사람", "headercontains": "머리글", "recipientcontains": "받는 사람", "senttoaddresses": "받는 사람", "hasattachments": "첨부 파일",
         "mynameintobox": "내가 받는 사람", "mynameinccbox": "내가 참조", "mynamenotintobox": "내가 받는 사람이 아님", "withimportance": "중요도", "importance": "중요도", "messagetypematches": "종류", "receivedafterdate": "받은 날", "receivedbeforedate": "받은 날", "flaggedforaction": "표시",
         "withinsizerangeminimum": "크기", "withinsizerangemaximum": "크기", "withsensitivity": "민감도", "hasclassification": "분류", "isautomaticforward": "자동 전달", "isautomaticreply": "자동 회신", "sentcome": "내가 참조", "sentccme": "내가 참조", "senttome": "나에게 온 것", "notsenttome": "나에게 온 것이 아님", "sentto": "받는 사람",
         "anyofrecipientaddresscontainswords": "받는 주소", "attachmentnamematchespatterns": "첨부 이름", "senttoscope": "받는 곳", "iscalendar": "종류"}
GMAIL = {"from": "보낸 사람", "to": "받는 사람", "subject": "제목", "hasTheWord": "낱말", "doesNotHaveTheWord": "없는 낱말", "hasAttachment": "첨부 파일", "query": "낱말", "negatedQuery": "없는 낱말", "size": "크기"}
KNOWN = SENDS | TESTS.keys() | {"deletemessage", "movetofolder", "markasread", "stopprocessingrules", "permanentdelete", "softdeletemessage", "setscl", "delivertomailboxandforward", "copytofolder"}
SIEVE = re.compile(r'(?P<note>\#[^\n]*|/\*(?:[^*]|\*(?!/))*\*/)|(?P<long>text:[ \t]*(?:\#[^\n]*)?\r?\n(?:(?!\.\r?\n)[^\n]*\n)*\.\r?\n)|"(?P<text>(?:[^"\\]|\\.)*)"|(?P<word>:?[A-Za-z_]\w*)|(?P<mark>[{}()\[\];,])|\S', re.S)

COMMANDS = """\
# 사람마다의 규칙(감춰진 것까지)
Get-Mailbox -ResultSize Unlimited | ForEach-Object { Get-InboxRule -Mailbox $_.UserPrincipalName -IncludeHidden } |
  Select-Object MailboxOwnerId, Name, Enabled, From, SubjectContainsWords, BodyContainsWords, SubjectOrBodyContainsWords, FromAddressContainsWords, ForwardTo, RedirectTo, ForwardAsAttachmentTo, MoveToFolder, DeleteMessage, SoftDeleteMessage, MarkAsRead, StopProcessingRules |
  ConvertTo-Json -Depth 4 | Out-File rules.json

# 메일함 전체를 넘기는 설정
Get-Mailbox -ResultSize Unlimited | Select-Object UserPrincipalName, ForwardingAddress, ForwardingSmtpAddress, DeliverToMailboxAndForward |
  ConvertTo-Json | Out-File forward.json

# 회사 전체에 걸리는 규칙
Get-TransportRule | Format-List | Out-File transport.txt"""


@dataclass
class Rule:
    no: int
    kind: str  # gmail, inbox, flow(회사 전체), box(메일함 전달), sieve
    name: str = ""
    who: str = ""
    on: bool = True
    tests: list = field(default_factory=list)  # (무엇을, 낱말들)
    sends: list = field(default_factory=list)
    copy: bool = True  # 넘긴 뒤 원래 메일함에도 남는지
    trash: bool = False
    gone: bool = False  # 되찾을 수 없게 지움
    folder: str = ""
    archive: bool = False
    read: bool = False
    trusted: bool = False  # 스팸 검사를 건너뜀
    label: str = ""
    when: str = ""

    @property
    def words(self):
        return " ".join(w for what, words in self.tests for w in words if not what.startswith("없는"))

    @property
    def everything(self):
        """거의 모든 메일에 맞는 조건인지. 조건이 없거나, 어디에나 있는 글자 하나뿐일 때."""
        words = [w for _, ws in self.tests for w in ws]
        return not self.tests or bool(words) and all(re.fullmatch(r"(?a:[\w@.;,*\s][@.;,*\s]?|true)", w, re.I) for w in words) and any(what in ("제목", "본문", "제목이나 본문", "보낸 주소", "보낸 사람", "낱말", "받는 주소") for what, _ in self.tests)

    @property
    def said(self):
        when = " 그리고 ".join(f"{what} {', '.join(clean(w, 60) for w in ws[:6])}{' …' if len(ws) > 6 else ''}" for what, ws in self.tests[:5]) or "모든 메일"
        return f"{self.place}  {clean(self.name, 60) or '(이름 없음)'}  |  {when}  →  {', '.join(self.does) or '(하는 일 없음)'}{'' if self.on else '  (꺼 둠)'}"

    @property
    def place(self):
        who = clean(self.who.partition("@")[0], 40)
        return f"{self.no}번째{' ' + self.when if self.when else ''}{' ' + who if who else ''}"

    @property
    def does(self):
        out = [f"{clean(a, 80)}(으)로 보냄" for a in self.sends[:5]]
        out += ["되찾을 수 없게 지움"] if self.gone else ["지움"] if self.trash else []
        out += [f"폴더 {clean(self.folder, 60)}"] if self.folder else []
        return out + ["받은편지함에서 뺌"] * self.archive + ["읽음으로 바꿈"] * self.read + ["스팸 검사를 건너뜀"] * self.trusted + ([f"라벨 {clean(self.label, 40)}"] if self.label else [])

    @property
    def hides(self):
        """주인의 눈에 띄지 않게 하는지."""
        junk = self.kind in ("sieve", "flow") and re.search(r"(?:junk|spam|정크)[\w -]{0,6}$", self.folder, re.I)  # 스팸 검사의 결과를 옮기는 흔한 줄
        if self.trash or self.gone or ODD.search(self.folder) and not junk:
            return True
        return self.read and bool(self.archive and not self.label or ARCHIVE.search(self.folder))


@dataclass
class Looked:
    rules: list
    findings: list
    notes: list
    domains: list


def flat(value):
    """PowerShell, Graph, 감사 기록에서 값 하나나 여럿을 글의 목록으로."""
    if value in (None, "", False, [], {}):
        return []
    if isinstance(value, dict):
        inner = value.get("emailAddress")
        if isinstance(inner, dict):
            value = inner
        return flat(value.get("address") or value.get("Address") or value.get("SmtpAddress") or value.get("RawIdentity") or value.get("value") or value.get("DisplayName"))
    if isinstance(value, list):
        return [s for v in value[:MAX_WORDS] for s in flat(v)][:MAX_WORDS]
    text = str(value).strip()
    if text[:1] == "{" and text[-1:] == "}":  # Format-List가 여러 값을 적는 모양
        return [s.strip() for s in text[1:-1].split(", ") if s.strip()][:MAX_WORDS]
    return [] if text in ("$null", "False", "false") else [text]


def words_of(value):
    return [w.strip() for s in flat(value) for w in re.split(r";|\r?\n", s) if w.strip()][:MAX_WORDS]


def address_of(text):
    """`"Kim" [SMTP:kim@a.example]`, `smtp:kim@a.example`, 회사 안의 `[EX:/o=…]`."""
    m = MAIL.search(text)
    return m[0].lower() if m else "회사 안 " + clean(re.sub(r"\s?\[EX:[^\]]{0,300}\]?", "", text).strip('" '), 50)


def true(value):
    return str(value).strip().lower() in ("true", "$true", "enabled", "1")


def exchange(no, item, kind="", when=""):
    """Exchange의 규칙 하나. 이름의 대소문자와 나온 곳(PowerShell, Graph, 감사 기록)은 달라도 뜻은 같다."""
    got = {re.sub(r"[^a-z]", "", str(k).lower()): v for k, v in item.items()}
    for inner in ("conditions", "actions"):  # Graph는 조건과 할 일을 안쪽에 둔다
        if isinstance(got.get(inner), dict):
            got |= {re.sub(r"[^a-z]", "", str(k).lower()): v for k, v in got[inner].items()}
    if not kind:
        kind = "box" if {"forwardingsmtpaddress", "forwardingaddress"} & got.keys() else "flow" if {"setscl", "blindcopyto", "redirectmessageto", "rulemode", "setauditseverity", "senderaddresslocation"} & got.keys() else "inbox"
    r = Rule(no, kind, clean(str(got.get("name") or got.get("rulename") or got.get("displayname") or "").strip(), 100), when=when)
    r.who = clean((words_of(got.get("mailboxownerid") or got.get("userprincipalname") or got.get("primarysmtpaddress") or got.get("userid")) or [""])[0], 100)
    state = next((got[k] for k in ("enabled", "isenabled", "ruleenabled", "state") if k in got), True)
    r.on = true(state) if str(state).strip() else True
    r.sends = list(dict.fromkeys(address_of(a) for key in SENDS & got.keys() for a in words_of(got[key]) if a.lower() not in ("true", "0")))
    r.copy = kind != "box" or true(got.get("delivertomailboxandforward", True))
    r.trash, r.gone = true(got.get("deletemessage")) or true(got.get("delete")), true(got.get("permanentdelete")) or true(got.get("softdeletemessage")) or kind == "flow" and true(got.get("deletemessage"))
    r.folder, r.read = clean((flat(got.get("movetofolder")) or [""])[0], 100), true(got.get("markasread"))
    r.trusted = str(got.get("setscl", "")).strip() == "-1"
    if kind != "box":
        r.tests = [(what, words) for key, what in TESTS.items() if (words := words_of(got.get(key)))]
    return r


def is_exchange(item):
    names = {re.sub(r"[^a-z]", "", str(k).lower()) for k in item}
    if isinstance(item.get("actions"), dict) and ("conditions" in item or "displayName" in item):
        return True
    return len(names & KNOWN) >= 2 and bool(names & {"name", "rulename", "ruleidentity", "identity", "forwardingsmtpaddress"})


def gmail_json(no, item):
    action, asked = item["action"], item.get("criteria") if isinstance(item.get("criteria"), dict) else {}
    adds, drops = flat(action.get("addLabelIds")), flat(action.get("removeLabelIds"))
    r = Rule(no, "gmail", tests=[(GMAIL[k], words) for k in GMAIL if k != "size" and (words := flat(asked.get(k)))], sends=[address_of(a) for a in flat(action.get("forward"))])
    r.trash, r.archive, r.read, r.trusted = "TRASH" in adds, "INBOX" in drops, "UNREAD" in drops, "SPAM" in drops
    r.label = clean(next((a for a in adds if a not in ("TRASH", "STARRED", "IMPORTANT", "UNREAD") and not a.startswith("CATEGORY_")), ""), 60)
    return r


def read_items(data):
    """JSON의 어느 깊이에 있든 규칙을 찾는다."""
    rules, left = [], deque([data])
    seen = 0
    while left and len(rules) < MAX_RULES and seen < 200_000:
        item = left.popleft()
        seen += 1
        if isinstance(item, list):
            left.extendleft(reversed(item[:20_000]))
            continue
        if not isinstance(item, dict):
            continue
        no = len(rules) + 1
        name = str(item.get("Operation") or "")
        if isinstance(item.get("AuditData"), str):
            try:
                left.appendleft(json.loads(item["AuditData"]))
            except ValueError:
                pass
        elif re.fullmatch(r"(?:New|Set)-(?:InboxRule|TransportRule|Mailbox)", name) and isinstance(item.get("Parameters"), list):
            said = {str(p.get("Name")): p.get("Value") for p in item["Parameters"][:100] if isinstance(p, dict)}
            if name.endswith("Mailbox") and not {"ForwardingSmtpAddress", "ForwardingAddress"} & said.keys():
                continue
            r = exchange(no, said, "flow" if "Transport" in name else "box" if name.endswith("Mailbox") else "inbox", clean(str(item.get("CreationTime") or ""), 30))
            r.who = clean(str(item.get("UserId") or ""), 100)
            rules.append(r)
        elif isinstance(item.get("action"), dict) and ("criteria" in item or {"addLabelIds", "removeLabelIds", "forward"} & item["action"].keys()):
            rules.append(gmail_json(no, item))
        elif is_exchange(item):
            rules.append(exchange(no, item))
        else:
            left.extendleft(reversed([v for v in item.values() if isinstance(v, (list, dict))]))
    return rules


def read_json(text):
    try:
        return read_items(json.loads(text))
    except (ValueError, RecursionError):
        rows = []
        for row in text.split("\n"):  # 한 줄에 하나씩 적은 감사 기록
            try:
                rows.append(json.loads(row)) if row.strip()[:1] == "{" else None
            except (ValueError, RecursionError):
                continue
        return read_items(rows)


PROPERTY = re.compile(r"<apps:property\s([^<>]{0,8000})/?>")
PAIR = re.compile(r"\b(name|value)\s?=\s?(?:'([^']*)'|\"([^\"]*)\")")


def read_gmail(text):
    rules = []
    for piece in text.split("<entry")[1:]:
        got = defaultdict(list)
        for p in PROPERTY.finditer(piece.partition("</entry>")[0]):
            pair = {k: html.unescape(a or b) for k, a, b in PAIR.findall(p[1])}
            if pair.get("value"):
                got[pair.get("name", "")].append(pair["value"][:3000])
        yes = {k for k in got if got[k][0].lower() == "true"}
        r = Rule(len(rules) + 1, "gmail", tests=[(GMAIL[k], got[k]) for k in GMAIL if k in got], sends=[address_of(a) for a in got["forwardTo"]], label=clean((got["label"] or [""])[0], 60))
        r.trash, r.archive, r.read, r.trusted = "shouldTrash" in yes, "shouldArchive" in yes, "shouldMarkAsRead" in yes, "shouldNeverSpam" in yes
        rules.append(r)
        if len(rules) >= MAX_RULES:
            break
    who = re.search(r"<email>([^<]{3,200})</email>", text[:3000])
    for r in rules:
        r.who = html.unescape(who[1]) if who else ""
    return rules


def read_list(text):
    """Format-List의 결과. `이름 : 값`이 이어지고, 규칙 사이는 비어 있다."""
    rules, item, last = [], {}, ""
    for row in [*text.split("\n"), ""]:
        row = row.rstrip()
        m = re.match(r"([A-Za-z]\w{1,60})\s{0,60}:(?: (.*))?$", row)
        if m:
            if m[1] in item:
                rules.append(item)
                item = {}
            last = m[1]
            item[last] = m[2] or ""
        elif not row.strip():
            if item:
                rules.append(item)
            item, last = {}, ""
        elif last and row[0] in " \t" and len(item[last]) < 5000:  # 긴 값은 다음 줄에 들여 쓴다
            item[last] += " " * (item[last][-1:] == ",") + row.strip()
    return [exchange(n, i) for n, i in enumerate((i for i in rules if is_exchange(i)), 1)][:MAX_RULES]


def read_csv(text):
    rows = csv.DictReader(io.StringIO(re.sub(r"^#TYPE[^\n]*\n", "", text)))
    out = []
    try:
        for row in rows:
            item = {k: v for k, v in row.items() if k and isinstance(v, str)}
            if is_exchange(item):
                out.append(exchange(len(out) + 1, item))
            if len(out) >= MAX_RULES:
                break
    except csv.Error:
        pass
    return out


def read_sieve(text):
    """Sieve의 규칙. 조건과 그 안의 할 일을 하나로 묶는다."""
    bits, notes, no = [], {}, 0
    for m in SIEVE.finditer(text):
        if m["note"]:
            named = re.match(r"#\s?rule:\[([^\]\n]{0,100})\]", m["note"]) or re.match(r"#\s{0,3}([^\n]{1,80})", m["note"])
            if named:
                notes[len(bits)] = named[1].strip()
        else:
            said = m["text"] if m["text"] is not None else m["long"]
            bits.append(("text", re.sub(r"\\(.)", r"\1", said)) if said is not None else ("mark" if m["mark"] else "word" if m["word"] else "else", m[0]))
    rules, opened, at, name = [], [], 0, ""
    while at < len(bits) and len(rules) < MAX_RULES:
        kind, value = bits[at]
        name = notes.get(at, name) if not opened else name
        if (kind, value) == ("mark", "}"):
            if opened:
                r = opened.pop()
                if r.does or r.sends:
                    no += 1
                    r.no = no
                    rules.append(r)
            at += 1
            continue
        start, end = at, at
        while end < len(bits) and not (bits[end][0] == "mark" and bits[end][1] in ";{}"):
            end += 1
        part, close = bits[start:end], bits[end][1] if end < len(bits) else ";"
        word = value.lower() if kind == "word" else ""
        said = [v for k, v in part if k == "text"]
        if close == "{":
            parent = opened[-1].tests if opened else []
            r = Rule(0, "sieve", clean(name, 100), tests=[*parent, *sieve_tests(said)])
            if word == "else" or any(v == "false" for k, v in part if k == "word"):
                r.tests, r.on = [*parent, ("앞의 조건이 아닌 것" if word == "else" else "조건", ["나머지" if word == "else" else "false"])], word == "else"
            opened.append(r)
            name = ""
        else:
            top = not opened
            r = Rule(0, "sieve", clean(name, 100)) if top else opened[-1]
            act(r, word, said, {v.lower() for k, v in part if k == "word"})
            if top and r.does:
                no += 1
                r.no = no
                rules.append(r)
        at = end + (close != "}")
    for r in rules:
        if any(what == "조건" for what, _ in r.tests):
            r.on = False
    return rules


HEADERS = {"subject": "제목", "from": "보낸 사람", "to": "받는 사람", "cc": "받는 사람", "sender": "보낸 사람", "resent-to": "받는 사람", "resent-from": "보낸 사람"}


def sieve_tests(said):
    """머리글의 이름과 찾을 낱말을 나눈다. 비교 방법(`i;octet`)과 크기 비교(`ge`)는 뺀다."""
    said = [s for s in said if not re.fullmatch(r"i;[\w-]{1,40}|g[te]|l[te]|eq|ne", s)][:MAX_WORDS]
    names = [s for s in said if s.lower() in HEADERS or re.fullmatch(r"(?:X|List|Return|Reply|Content|Message)-[\w-]{1,40}", s, re.I)]
    words = [s for s in said if s not in names]
    what = {HEADERS.get(s.lower(), "머리글") for s in names}
    if not said:
        return []
    return [(what.pop() if len(what) == 1 else "낱말", words)] if words else [("머리글", names)]


def act(r, word, said, tags):
    if word in ("redirect", "notify", "enotify") and said:
        to = [address_of(s) for s in said if MAIL.search(s)][:5]
        r.sends += to
        r.copy = r.copy and (word != "redirect" or ":copy" in tags)
    elif word == "discard":
        r.gone = True
    elif word == "keep":
        r.copy = True
    elif word == "fileinto" and said:
        r.folder = clean(said[-1], 100)
    if word in ("setflag", "addflag") or ":flags" in tags:
        r.read = r.read or any(s.lower().lstrip("\\") == "seen" for s in said)
        r.trash = r.trash or any(s.lower().lstrip("\\") == "deleted" for s in said)


def is_mailrules(text):
    head = text.lstrip("\ufeff \t\r\n")[:20_000]
    if "<feed" in head[:500] and "schemas.google.com/apps/2006" in head[:1500]:
        return True
    if head[:1] in "{[" and re.search(r'"(?:MoveToFolder|ForwardTo|RedirectTo|ForwardingSmtpAddress|StopProcessingRules|BlindCopyTo|SetSCL|forwardAsAttachmentTo|moveToFolder|stopProcessingRules)"|"(?:New|Set)-(?:InboxRule|TransportRule)"|"(?:addLabelIds|removeLabelIds)"\s{0,5}:\s{0,5}\[', head):
        return True
    if re.search(r"(?m)^(?:ForwardTo|RedirectTo|MoveToFolder|ForwardingSmtpAddress|StopProcessingRules|BlindCopyTo|SetSCL)[ \t]{0,60}:", head):
        return True
    if "," in head.split("\n", 1)[0] and len(set(re.findall(r"\b(?:ForwardTo|RedirectTo|MoveToFolder|MarkAsRead|DeleteMessage|StopProcessingRules|ForwardingSmtpAddress|DeliverToMailboxAndForward|ForwardAsAttachment)\b", head.split("\n", 1)[0]))) >= 2:
        return True
    return bool(re.search(r"(?m)^[ \t]*require[ \t]{1,10}(?:\[[^\]\n]{0,300}\"|\")(?:fileinto|copy|imap4flags|envelope|reject|vacation|body|variables|mailbox|include|editheader|enotify)\"|^[ \t]*(?:redirect|fileinto)[ \t]{1,10}(?::\w{1,10}[ \t]{1,5}){0,3}\"[^\"\n]{1,200}\"[ \t]{0,5};", head))


def read_rules(text):
    if len(text) > MAX_TEXT:
        raise ValueError(f"{say(MAX_TEXT)}글자까지만 살펴봅니다.")
    text = text.lstrip("\ufeff \t\r\n").replace("\r\n", "\n")
    if not text:
        raise ValueError("메일 규칙을 붙여 넣거나 파일을 올리세요.")
    if text[0] == "<":
        return read_gmail(text)
    if text[0] in "{[":
        return read_json(text)
    first = text.split("\n", 2)[text.startswith("#TYPE")] if "\n" in text else text
    if first.count(",") >= 2 and re.search(r"Rule|Name|Forward", first):
        return read_csv(text)
    return read_list(text) or read_sieve(text)


def look_mailrules(text, mine=""):
    rules = read_rules(text)
    if not rules:
        raise ValueError("메일 규칙을 찾지 못했습니다. Gmail의 필터 파일(XML), Exchange의 규칙(JSON, CSV, Format-List), Sieve를 읽습니다.")
    domains = {d.lower().lstrip("@.") for d in re.split(r"[\s,;]+", mine[:500]) if "." in d} or {m[0].rpartition("@")[2].lower() for r in rules if r.kind != "gmail" and (m := MAIL.fullmatch(r.who))} - COMMON
    out = []

    def tell(rows, severity, title, why, fix, good=""):
        if rows:
            level = severity if any(r.on for r in rows) else LOW
            out.append(Finding(level, title, [r.said for r in rows[:8]] + ([f"외 {len(rows) - 8:,}개"] if len(rows) > 8 else []), why, fix, good))

    def outside(address):
        return "@" in address and not any(address.endswith(("@" + d, "." + d)) for d in domains)

    def telling(r):
        return MONEY.search(r.words) or SAFETY.search(r.words)

    away = [r for r in rules if any(outside(a) for a in r.sends)]
    secret = [r for r in rules if r.hides and telling(r)]
    swept = [r for r in rules if (r.hides or r.read and r.folder) and r not in secret and r.everything]
    whole = [r for r in away if r.kind == "box" or r.everything]
    sharp = [r for r in away if r not in whole and (telling(r) or r.hides or r.read)]
    rest = [r for r in away if r not in whole and r not in sharp]
    own = "" if domains else " 어디까지가 우리 도메인인지 몰라 모두 적었습니다. 내 다른 주소라면 괜찮습니다."
    then = "규칙을 지우기 전에 화면과 만든 시각을 남기고, 지운 뒤 비밀번호를 바꾸고 다른 로그인을 모두 끊습니다. 규칙은 비밀번호를 바꿔도 남습니다."
    stop = "받는 주소를 아는 사람이 없으면 " + then
    tell(whole, HIGH if domains else MIDDLE, "모든 메일을 바깥으로 보냄", "오는 메일마다 다른 곳으로 한 통이 더 갑니다. 비밀번호 재설정 메일도 함께 갑니다. 주인의 화면에는 아무것도 달라지지 않습니다." + own, stop)
    tell([r for r in sharp if not telling(r)], MIDDLE, "바깥으로 보내고 읽음으로 바꾸거나 숨김", "메일이 바깥으로 나가고, 주인의 화면에서는 새 메일로 보이지 않습니다. 모임의 메일을 다른 주소로 모으려고 만든 것일 수도 있습니다." + own, stop)
    tell([r for r in sharp if telling(r)], HIGH, "돈이나 계정에 관한 메일을 골라 바깥으로 보냄", "고른 메일만 보내면 양이 적어 눈에 띄지 않습니다. 송장을 먼저 읽고 계좌만 바꾼 메일을 보내는 데 씁니다." + own, stop)
    tell(rest, MIDDLE if domains else LOW, "메일 일부를 바깥으로 보냄", "조건에 맞는 메일이 바깥으로 나갑니다. 회계 프로그램이나 외주 업체로 보내려고 일부러 만든 것일 수도 있습니다." + own, "받는 주소가 누구의 것인지 확인하고, 이제 쓰지 않으면 지웁니다.")
    tell([r for r in rules if r.sends and not r.copy], MIDDLE, "보낸 뒤 원래 메일함에는 남기지 않음", "주인은 그런 메일이 왔다는 것도 모릅니다. 지운 기록도 메일함에는 남지 않습니다.", "꼭 넘겨야 하면 메일함에도 남깁니다.", "Set-Mailbox 사용자 -DeliverToMailboxAndForward $true" if any(r.kind == "box" for r in rules) else 'redirect :copy "받을 주소";  # require ["copy"]' if any(r.kind == "sieve" for r in rules) else "")
    tell(secret, HIGH, "돈이나 계정에 관한 메일을 숨김", "뺏은 사람은 거래처의 답장, 은행의 알림, 로그인 경고를 주인이 못 보게 합니다. 지우거나, 아무도 열지 않는 폴더로 옮기고 읽음으로 바꿉니다.", "본인이 만든 규칙인지 묻습니다. 아니라면 숨긴 폴더와 휴지통에서 메일을 되찾아, 그사이에 오간 돈 이야기를 거래처와 전화로 맞춥니다. " + then)
    tell(swept, HIGH, "거의 모든 메일을 숨김", "조건이 없거나 어디에나 있는 글자 하나뿐이라, 오는 메일이 모두 주인의 눈앞에서 사라집니다. 훔친 계정으로 메일을 뿌린 뒤 되돌아오는 답장을 감출 때 이렇게 합니다.", "규칙을 끄고 옮겨진 폴더를 봅니다. 보낸편지함과 지운 항목에 모르는 메일이 있는지도 봅니다. " + then)
    tell([r for r in rules if r.hides and r not in secret and r not in swept and ODD.search(r.folder) and r.read], MIDDLE, "읽음으로 바꿔 잘 보지 않는 폴더로 옮김", "RSS나 대화 기록 같은 폴더는 거의 열어 보지 않습니다. 읽음으로 바꾸면 새 메일이 왔다는 숫자도 뜨지 않습니다. 광고를 치우려고 만든 규칙일 수도 있습니다.", "누가 왜 만들었는지 묻고, 그 폴더를 열어 봅니다.")
    tell([r for r in rules if r.kind in ("inbox", "flow", "sieve") and strange(r.name) and (r.does or r.sends)], MIDDLE, "이름이 알아볼 수 없는 규칙", "규칙의 목록에서 눈에 띄지 않으려고 점이나 쉼표 하나를 이름으로 씁니다. 사람이 만든 규칙에는 대개 뜻이 있는 이름이 있습니다.", "하는 일을 보고, 만든 사람이 없으면 위와 같이 다룹니다.")
    tell([r for r in rules if r.kind == "flow" and (r.gone or r.trash) and r not in secret and r not in swept], MIDDLE, "회사 전체의 메일을 말없이 지움", "이 규칙이 지운 메일은 보낸 사람에게도 받는 사람에게도 알리지 않습니다.", "규칙을 만든 까닭을 확인합니다. 막아야 할 메일이라면 지우지 말고 격리해, 잘못 막은 것을 되찾을 수 있게 합니다.")
    skips = [r for r in rules if r.trusted and (r.kind == "flow" or r.everything or re.search(r"^@|(?<![\w.])\*@|^[\w-]+(?:\.[\w-]+)+$", r.words))]
    tell([r for r in skips if not any(what == "보낸 서버" for what, _ in r.tests)], MIDDLE, "보낸 주소만 보고 스팸 검사를 건너뜀", "보낸 사람의 주소는 누구나 꾸며 적을 수 있습니다. 그 도메인인 척하는 가짜 메일이 검사 없이 받은편지함으로 들어옵니다.", "믿을 곳이라면 규칙으로 건너뛰지 말고, 그쪽이 SPF와 DKIM, DMARC를 갖추게 합니다. 꼭 필요하면 보낸 서버의 주소나 인증 결과도 함께 봅니다.")
    out.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    shared = defaultdict(set)
    for r in away:
        for a in r.sends:
            if r.who and outside(a):
                shared[a].add(r.who)
    notes = [f"`{clean(a, 80)}`(으)로 보내는 사람이 {len(who)}명입니다. 한 사람이 여러 계정을 뺏었을 수 있습니다." for a, who in sorted(shared.items(), key=lambda x: -len(x[1]))[:3] if len(who) > 1]
    if any(r.kind == "gmail" for r in rules):
        notes.append("Gmail에서 메일 전체를 넘기는 설정은 필터 파일에 들어 있지 않습니다. 설정의 **전달 및 POP/IMAP**에서 전달 주소를, **계정**에서 권한을 준 사람을 따로 보세요.")
    if any(r.kind == "inbox" for r in rules) and not any(r.kind == "box" for r in rules):
        notes.append("메일함 전체를 넘기는 설정(`ForwardingSmtpAddress`)은 규칙과 다른 곳에 있습니다. 아래의 명령으로 함께 보세요.")
    return Looked(rules, out, notes, sorted(domains))


def strange(name):
    return bool(name) and not re.search(r"\w", name.replace("_", "")) or bool(re.fullmatch(r"(?a:(.)\1{0,9}|\W?\w\W?|\W{1,3}\w)", name) and name.isascii())


def as_text(looked):
    lines = ["메일 규칙 살펴보기 보고서", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", *(f"   {p}" for p in f.proof), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join(lines + looked.notes).replace("`", "").replace("**", "") + "\n"


def sample_exchange():
    """지어낸 회사. 사람과 주소는 모두 예시용이다."""
    rows = [{"MailboxOwnerId": who, "Name": name, "Enabled": True} | more for who, name, more in [
        ("haru@office.example", "소식지", {"FromAddressContainsWords": ["news@shop.example"], "MoveToFolder": "소식지"}),
        ("haru@office.example", ".", {"SubjectOrBodyContainsWords": ["invoice", "송장", "입금", "계좌"], "MoveToFolder": "RSS Feeds", "MarkAsRead": True, "StopProcessingRules": True}),
        ("haru@office.example", "..", {"SubjectContainsWords": ["송장"], "ForwardTo": ['"backup" [SMTP:office.backup@mailbox.example.net]'], "StopProcessingRules": True}),
        ("sol@office.example", "회의실 예약", {"SubjectContainsWords": ["회의실"], "ForwardTo": ['"총무" [EX:/o=ExchangeLabs/cn=Recipients/cn=desk]']}),
    ]]
    return json.dumps([*rows, {"UserPrincipalName": "raon@office.example", "ForwardingAddress": None, "ForwardingSmtpAddress": "smtp:office.backup@mailbox.example.net", "DeliverToMailboxAndForward": False}], ensure_ascii=False, indent=1)


SAMPLE_GMAIL = """\
<?xml version='1.0' encoding='UTF-8'?>
<feed xmlns='http://www.w3.org/2005/Atom' xmlns:apps='http://schemas.google.com/apps/2006'>
  <title>Mail Filters</title>
  <author><name>하루</name><email>haru@mail.example</email></author>
  <entry>
    <category term='filter'></category>
    <title>Mail Filter</title>
    <content></content>
    <apps:property name='from' value='no-reply@shop.example'/>
    <apps:property name='label' value='장보기'/>
    <apps:property name='shouldArchive' value='true'/>
  </entry>
  <entry>
    <category term='filter'></category>
    <title>Mail Filter</title>
    <content></content>
    <apps:property name='subject' value='보안 알림 OR 새 기기에서 로그인 OR 비밀번호'/>
    <apps:property name='shouldTrash' value='true'/>
    <apps:property name='shouldMarkAsRead' value='true'/>
  </entry>
  <entry>
    <category term='filter'></category>
    <title>Mail Filter</title>
    <content></content>
    <apps:property name='hasTheWord' value='인증번호 OR 재설정'/>
    <apps:property name='forwardTo' value='haru.keep@another.example.net'/>
  </entry>
</feed>
"""
SAMPLE_SIEVE = """\
require ["fileinto", "copy", "imap4flags"];

# rule:[모임]
if header :contains "Subject" "[동네 모임]"
{
	fileinto "모임";
}
# rule:[,]
if anyof (header :contains "Subject" ["입금", "계좌", "송장"], header :contains "From" "bank")
{
	redirect "keep@another.example.net";
	stop;
}
# rule:[정리]
if true
{
	addflag "\\\\Seen";
	fileinto "Trash";
}
"""


def register(app):
    @app.route("/tools/mailrules", methods=["GET", "POST"])
    def mailrules_tool():
        looked = error = None
        if request.method == "POST":
            text = {"exchange": sample_exchange(), "gmail": SAMPLE_GMAIL, "sieve": SAMPLE_SIEVE}.get(request.form.get("sample")) or sent_text()
            try:
                looked = look_mailrules(text, request.form.get("mine", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("mailrules_tool.html", looked=looked, error=error, commands=COMMANDS)
