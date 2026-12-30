"""인증서 발급 기록 살펴보기: 인증서 투명성 기록(crt.sh의 JSON)에서 처음 보는 발급 기관, 멈춘 갱신, 짧아진 기간, 드러난 이름을 찾는다.

칸의 이름과 뜻은 crt.sh가 공개한 소스(certwatch_db의 web_apis.fnc)로, 기간의 일정은 Let's Encrypt의 글(2026-10-07)과 CA/Browser Forum의 규칙으로 확인했다(2026-12-26).
crt.sh에는 접속하지 않는다. 사용자가 받은 것을 읽기만 한다.
"""

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from statistics import median

from flask import render_template, request

from lab.ghrepo_tool import docs_of
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_CERTS, MAX_NAMES, SHOWN = 8_000_000, 20_000, 5_000, 200
COMMAND = """\
curl -sG "https://crt.sh/" --data-urlencode "q=내도메인.kr" -d output=json -d deduplicate=Y > certs.json"""
NAME = re.compile(r"(?=.{1,253}\Z)(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", re.I)
SECOND = {"co", "or", "go", "ac", "ne", "re", "pe", "hs", "ms", "es", "sc", "kg", "com", "org", "net", "gov", "edu", "seoul", "busan"}
STAFF = re.compile(r"(?:^|[.-])(admin|adm|manage|vpn|git(?:lab|ea)?|jenkins|grafana|kibana|prometheus|phpmyadmin|pma|db|mysql|redis|elastic|portainer|jira|wiki|backup|bak|ssh|rdp|remote|nas|erp|groupware|intra)\d{0,3}(?=[.-])", re.I)
TRIAL = re.compile(r"(?:^|[.-])(dev|develop|test|testing|stg|stage|staging|qa|uat|beta|demo|sandbox|old|legacy|tmp|temp)\d{0,3}(?=[.-])", re.I)
INSIDE = re.compile(r"(?:^|\.)(?:internal|intranet|corp|local|lan|private|inside|in-house)\.|(?:^|[.-])(?:10|172|192)-\d{1,3}-\d{1,3}(?:-\d{1,3})?[.-]", re.I)
# 발급 기관이 CAA에서 쓰는 이름
CAA = {"let's encrypt": "letsencrypt.org", "google trust services": "pki.goog", "digicert": "digicert.com", "sectigo": "sectigo.com", "zerossl": "sectigo.com", "amazon": "amazon.com", "globalsign": "globalsign.com", "godaddy": "godaddy.com", "ssl.com": "ssl.com", "ssl corp": "ssl.com"}


@dataclass
class Cert:
    names: tuple
    maker: str
    start: datetime
    end: datetime | None
    seen: datetime
    serial: str = ""

    @property
    def days(self):
        return round((self.end - self.start).total_seconds() / 86400) if self.end else 0


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list
    caa: str = ""
    more: int = 0


@dataclass
class Name:
    name: str
    certs: list = field(default_factory=list)


def when(value):
    """crt.sh의 시각은 UTC인데 그렇다고 적혀 있지 않다."""
    try:
        got = datetime.fromisoformat(str(value)[:19])
    except ValueError:
        return None
    return got.replace(tzinfo=timezone.utc)


def maker_of(text):
    """`C=US, O=Let's Encrypt, CN=R12`에서 회사 이름."""
    text = str(text)[:500]
    found = re.search(r'(?:^|,\s{0,3})O=(?:"([^"]*)"|([^,]*))', text) or re.search(r'(?:^|,\s{0,3})CN=(?:"([^"]*)"|([^,]*))', text)
    return clean(((found[1] or found[2]) if found else text).strip())[:60] or "모름"


def items_of(text):
    for doc in docs_of(text):
        yield from (doc if isinstance(doc, list) else [doc])


def certs_of(text):
    """(인증서들, 겹쳐서 뺀 수). 한 인증서는 미리 올린 것과 진짜 것, 두 번 실린다."""
    found, seen, twice = [], set(), 0
    for each in items_of(text):
        if not isinstance(each, dict) or not (start := when(each.get("not_before"))) or len(found) >= MAX_CERTS:
            continue
        issuer = each.get("issuer")
        maker = issuer.get("friendly_name") or maker_of(issuer.get("name")) if isinstance(issuer, dict) else maker_of(each.get("issuer_name"))
        names = each.get("dns_names") if isinstance(each.get("dns_names"), list) else str(each.get("name_value") or "").split("\n") + [str(each.get("common_name") or "")]
        names = tuple(sorted({str(n).strip().lower().rstrip(".") for n in names[:500] if NAME.fullmatch(str(n).strip().rstrip("."))}))
        if not names:
            continue
        mark = (each.get("issuer_name") or maker, str(each.get("serial_number") or (names, start)))
        if mark in seen:
            twice += 1
            continue
        seen.add(mark)
        found.append(Cert(names, clean(str(maker))[:60], start, when(each.get("not_after")), when(each.get("entry_timestamp")) or start))
    return sorted(found, key=lambda c: c.start), twice


def root_of(name):
    """남에게서 산 이름까지. `www.shop.co.kr`이면 `shop.co.kr`."""
    parts = name.removeprefix("*.").split(".")
    return ".".join(parts[-3:] if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND else parts[-2:])


def day(value):
    return f"{value + timedelta(hours=9):%Y-%m-%d}"


class Look:
    def __init__(self, certs, now):
        self.certs, self.now, self.found, self.notes, self.odd = certs, now, {}, [], set()
        self.names = {}
        for cert in certs:
            for name in cert.names:
                if name in self.names or len(self.names) < MAX_NAMES:
                    self.names.setdefault(name, Name(name)).certs.append(cert)
        self.span = (certs[-1].start - certs[0].start).days

    def tell(self, severity, title, shown, why, fix, good=""):
        found = self.found.setdefault(title, Finding(severity, title, [], why, fix, good))
        if len(found.proof) < 12 and (shown := clean(shown)[:240]) not in found.proof:
            found.proof.append(shown)

    def alive(self, name):
        return any(c.end and c.end > self.now for c in self.names[name].certs)

    def covered(self, name):
        """그 이름의 인증서는 끝났어도 `*.` 인증서가 대신하고 있는가."""
        star = "*." + name.partition(".")[2]
        return not name.startswith("*.") and star in self.names and self.alive(star)

    def look(self):
        self.look_makers()
        for name in self.names.values():
            self.look_name(name)
        self.look_days()
        if not any(c.end for c in self.certs):
            self.notes.append("끝나는 날(`not_after`)이 없는 옛 모양이라 갱신이 멈췄는지는 보지 못했습니다.")
        if self.now - self.certs[-1].seen > timedelta(days=100):
            self.notes.append(f"마지막 발급이 {day(self.certs[-1].start)}입니다. 받은 지 오래된 파일이면 새로 받아서 보세요.")
        self.notes.append("발급 기록에는 인증서를 받은 이름만 남습니다. 지금 그 이름에 서버가 있는지, 누가 신청했는지는 알 수 없습니다.")

    def look_makers(self):
        count = Counter(c.maker for c in self.certs)
        usual, most = count.most_common(1)[0]
        first = {}
        for cert in self.certs:
            first.setdefault(cert.maker, cert)
        for maker, cert in first.items():
            if maker != usual and most >= 5 and count[maker] <= 2 and most >= len(self.certs) * 0.8 and (cert.start - self.certs[0].start).days >= 60 and self.now - cert.start < timedelta(days=400):
                self.odd.add(maker)
                self.tell(MIDDLE, "평소와 다른 곳이 발급함", f"{day(cert.start)}  {maker}  {', '.join(cert.names[:4])}  (평소에는 {usual})", "CDN이나 새 서비스를 붙였다면 정상입니다. 아무도 신청하지 않았다면, 누군가 이 이름의 DNS나 웹 서버를 잠깐이라도 차지해 우리 이름의 진짜 인증서를 받은 것입니다. 그것으로 가짜 사이트에 자물쇠를 답니다.",
                          "그날 신청한 사람이 있는지 묻습니다. 없으면 발급 기관에 취소를 요청하고, 그 이름의 DNS가 바뀐 적이 있는지 봅니다. CAA로 발급할 곳을 정해 두면 다른 곳은 거절합니다.")

    def look_name(self, item):
        name, certs = item.name, item.certs
        ends = [c for c in certs if c.end]
        alive = self.alive(name)
        if name.startswith("*."):
            if alive:
                self.tell(LOW, "모든 이름에 통하는 인증서", f"{name}  {day(max(c.end for c in ends))}까지", "편하지만, 열쇠를 가진 서버 하나가 뚫리면 결제나 로그인 이름으로도 가짜 서버를 세울 수 있습니다.", "중요한 이름은 따로 받고, 이 열쇠를 어느 서버들이 나눠 가졌는지 적어 둡니다.")
        elif alive:
            if INSIDE.search(name):
                self.tell(LOW, "안에서만 쓰는 이름이 공개됨", name, "발급 기록은 누구나 봅니다. 회사 안의 서버 이름과 주소 짜임새가 드러납니다.", "안에서만 쓰는 이름은 회사 안의 인증 기관으로 발급하거나, `*.` 인증서로 이름을 감춥니다. 이미 실린 기록은 지울 수 없습니다.")
            elif STAFF.search(name + "."):
                self.tell(LOW, "관리자용 이름이 누구에게나 보임", name, "공격자는 도메인 하나로 이 목록을 받아 관리 화면부터 두드립니다. 새 이름은 인증서를 받은 지 몇 분 안에 접속이 옵니다.", "이름을 숨기는 것으로 지키지 말고, VPN이나 회사 주소에서만 열리게 하고 두 단계 인증을 겁니다.")
            elif TRIAL.search(name + "."):
                self.tell(LOW, "시험용 서버가 누구에게나 보임", name, "시험용 서버는 오류를 자세히 보여 주고, 진짜 데이터의 사본이 든 채로 고치지 않는 일이 많습니다.", "쓰지 않으면 서버와 DNS를 함께 지웁니다. 쓰면 로그인을 앞에 둡니다.")
        if not ends:
            return
        last = max(ends, key=lambda c: c.end)
        starts = sorted({c.start for c in ends})
        gaps = [(b - a).total_seconds() / 86400 for a, b in zip(starts, starts[1:]) if b - a > timedelta(days=5)]
        usual = median(gaps[-6:]) if len(gaps) >= 2 else 0
        shown = f"{name}  마지막 인증서 {day(last.start)} ~ {day(last.end)}"
        if last.end <= self.now:
            if len(starts) >= 3 and not self.covered(name):
                if self.now - last.end < timedelta(days=45):
                    self.tell(MIDDLE, "받아 오던 인증서를 더 받지 않음", shown, "지금까지 때마다 새로 받다가 멈췄습니다. 쓰는 사이트라면 브라우저가 경고를 띄우고 있습니다. 경고를 무시하는 버릇이 들면 가짜 사이트에서도 누릅니다.", "서버에서 갱신하는 작업의 기록을 봅니다. 이미 없앤 이름이면 DNS도 지웁니다.", "sudo certbot renew --dry-run\nsystemctl list-timers | grep -i certbot")
                else:
                    self.tell(LOW, "잊고 있을지 모르는 이름", shown, "한때 계속 쓰다가 그만둔 이름입니다. DNS가 남아 있으면, 가리키던 서비스를 남이 차지해 우리 이름으로 글을 올립니다.", "DNS에 아직 있는지 보고 지웁니다. 가리키는 곳은 '도메인 설정'에서 봅니다.")
            return
        left = (last.end - self.now).total_seconds() / 86400
        if usual and usual > last.days * 0.95:
            self.tell(MIDDLE, "끝나기 전에 새로 받지 못할 간격", f"{shown} ({last.days}일)  그동안 {round(usual)}일마다 받음", "인증서의 기간이 짧아졌는데 받는 간격은 그대로입니다. 이대로면 다음에 받기 전에 끝나서 사이트가 열리지 않습니다. Let's Encrypt는 2027년 2월 10일부터 64일짜리를 주고, 2028년에는 45일로 줄일 계획입니다.",
                      "날짜를 정해 두고 받지 말고, 하루에 두 번 물어보게 합니다. 때가 되었을 때만 새로 받습니다.", "# 하루 두 번 확인하고, 받았을 때만 웹 서버에 알린다\n17 3,15 * * *  root  certbot renew --quiet --deploy-hook 'systemctl reload nginx'")
        elif left < min(last.days * 0.15, 14) and not self.covered(name) and last.days > 14:
            self.tell(MIDDLE, "곧 끝나는데 새로 받지 않음", f"{shown}  {max(int(left), 0)}일 남음", "저절로 새로 받는 곳이면 기간의 3분의 1쯤 남았을 때 이미 받았을 것입니다.", "갱신하는 작업이 도는지 봅니다. 손으로 넣는 인증서면 지금 바꿉니다.", "sudo certbot renew --dry-run")

    def look_days(self):
        born = defaultdict(set)
        for name, item in self.names.items():
            born[day(item.certs[0].start)].add(name)
        for date, names in sorted(born.items()):
            if len(names) >= 8 and self.span >= 60 and date != day(self.certs[0].start) and date >= day(self.now - timedelta(days=400)):
                self.tell(MIDDLE, "하루에 처음 보는 이름이 많이 생김", f"{date}  {len(names)}개: {', '.join(sorted(names)[:5])}", "새 서비스를 여럿 연 날이면 정상입니다. 아니라면 누군가 DNS 계정에 들어와 우리 도메인 아래에 이름을 마음대로 만든 것일 수 있습니다.", "그날 DNS를 고친 사람을 찾습니다. 모르는 이름은 어디를 가리키는지 보고 지웁니다.")
        same = defaultdict(list)
        for cert in self.certs:
            same[cert.names].append(cert.start)
        for names, starts in same.items():
            for a, b in zip(starts, starts[4:]):
                if b - a <= timedelta(days=7) and self.now - b < timedelta(days=400):
                    self.tell(LOW, "같은 인증서를 자꾸 새로 받음", f"{day(a)}부터 이레 안에 다섯 번 넘게: {', '.join(names[:3])}", "받은 인증서를 저장하지 못하고 켤 때마다 새로 받는 모양입니다. Let's Encrypt는 같은 이름 묶음을 이레에 다섯 번까지만 주므로, 정작 필요할 때 거절당합니다.", "컨테이너라면 인증서를 두는 폴더를 볼륨으로 빼고, 시험할 때는 시험용 서버(staging)를 씁니다.")
                    break

    def table(self):
        rows = []
        for name, item in self.names.items():
            ends = [c.end for c in item.certs if c.end]
            last = item.certs[-1]
            state = "모름" if not ends else "쓰는 중" if max(ends) > self.now else "끝남"
            rows.append((name, f"{len(item.certs)}번", last.maker, day(max(ends)) if ends else "", state))
        return sorted(rows, key=lambda r: (r[4] != "쓰는 중", r[0].removeprefix("*.").split(".")[::-1]))

    def caa(self):
        """지금 살아 있는 인증서를 준 곳만 허락하는 CAA의 예. 처음 보는 곳은 확인한 다음에 넣도록 뺀다."""
        makers = {c.maker for c in self.certs if c.end and c.end > self.now} - self.odd
        allowed = {site for maker in makers for word, site in CAA.items() if word in maker.lower()}
        if not allowed:
            return ""
        root = Counter(root_of(n) for n in self.names).most_common(1)[0][0]
        star = any(n.startswith("*.") and self.alive(n) for n in self.names)
        rows = [f'{root}.  IN CAA 0 issue "{site}"' for site in sorted(allowed)] + ([] if star else [f'{root}.  IN CAA 0 issuewild ";"  ; *. 인증서는 아무도 발급하지 못하게'])
        return "\n".join([*rows, f'{root}.  IN CAA 0 iodef "mailto:security@{root}"  ; 거절한 신청을 알려 줄 곳(알리지 않는 기관도 있음)'])


def is_ctlog(text):
    head = text[:400_000]
    if '"not_before"' not in head or not re.search(r'"(?:issuer_name|issuer_ca_id|dns_names)"', head):
        return False
    return bool(certs_of(head)[0]) if head.rstrip().endswith(("]", "}")) else bool(re.search(r'"name_value"\s*:\s*"', head))


def look_ctlog(text, now=None):
    text = text[:MAX_TEXT].replace("\0", "")
    certs, twice = certs_of(text)
    if not certs:
        raise ValueError("발급 기록을 찾지 못했습니다. crt.sh에서 `output=json`으로 받은 것을 그대로 넣어 주세요. crt.sh는 바쁠 때 JSON 대신 오류 화면을 보냅니다. 그러면 잠시 뒤에 다시 받으세요.")
    now = max(now or datetime.now(timezone.utc), certs[-1].seen)
    look = Look(certs, now)
    look.look()
    if sum(e.get("result_count") if isinstance(e.get("result_count"), int) else 1 for e in items_of(text) if isinstance(e, dict)) >= 10_000:
        look.notes.append("crt.sh는 한 번에 10,000줄까지만 주고, JSON에는 잘렸다고 알려 주지 않습니다. `-d exclude=expired`를 붙이거나 하위 도메인으로 나누어 받으세요.")
    if twice:
        look.notes.insert(0, f"번호가 같은 {twice}건은 뺐습니다. 인증서 하나가 기록에 두 번(미리 올린 것과 진짜 것) 실리기 때문입니다.")
    rows = look.table()
    return Looked(rows[:SHOWN], sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), look.notes, look.caa(), max(0, len(rows) - SHOWN))


def entry(number, names, start, days, maker="Let's Encrypt", cn="R12"):
    """보기와 사건에 쓰는 한 건. start는 UTC."""
    begin = datetime.fromisoformat(start)
    return {"issuer_ca_id": 295810 if cn == "R12" else 180753, "issuer_name": f"C=US, O={maker}, CN={cn}", "common_name": names[0], "name_value": "\n".join(names), "id": 21000000000 + number * 7919, "entry_timestamp": (begin + timedelta(minutes=58, seconds=31)).isoformat() + ".214",
            "not_before": begin.isoformat(), "not_after": (begin + timedelta(days=days, seconds=-1)).isoformat(), "serial_number": f"{0x05c1a7 + number * 104729:036x}", "result_count": len(names) + 1}


def write(entries):
    return "[" + ",\n ".join(json.dumps(e, ensure_ascii=False) for e in entries) + "]\n"


def sample_ctlog(now=None):
    """보기. 이름은 지어냈고 칸은 crt.sh의 것이다."""
    now = (now or datetime.now(timezone.utc)).replace(tzinfo=None, microsecond=0)
    ago = lambda days: (now - timedelta(days=days)).isoformat()
    main = [entry(i, ["dalbit.example", "www.dalbit.example"], ago(d), 90 if d > 60 else 64) for i, d in enumerate((370, 308, 246, 184, 122, 60, 3))]
    blog = [entry(20 + i, ["blog.dalbit.example"], ago(d), 90) for i, d in enumerate((340, 280, 220, 160, 100))]
    return write([*main, *blog, entry(40, ["admin.dalbit.example"], ago(20), 64), entry(41, ["db.internal.dalbit.example"], ago(31), 64), entry(42, ["pay.dalbit.example"], ago(6), 90, "Google Trust Services", "WR1")])


def register(app):
    @app.route("/tools/ctlog", methods=["GET", "POST"])
    def ctlog_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_ctlog(sample_ctlog() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("ctlog_tool.html", looked=looked, error=error, command=COMMAND)
