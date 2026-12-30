"""백업 살펴보기: 백업 스크립트와 예약 작업, 백업 목록을 읽어 막상 필요할 때 되돌리지 못할 까닭을 찾는다.

붙여 넣은 명령을 실행하지 않고 저장하지 않는다. 정말 되돌려지는지는 되돌려 보아야만 알 수 있다.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from statistics import median

from flask import render_template, request

from lab.code_base import cover
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_ROWS = 1_000_000, 20_000
MONTHS = {m: n for n, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
UNIT = {"": 1, "B": 1, "BYTES": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}

# ---- 목록 ----
LS = re.compile(r"(?P<mode>[-l][-rwxsStT]{9})[.+@]?\s+\d+\s+\S+\s+\S+\s+(?P<size>[\d,.]{1,20}[KMGT]?)\s+(?:(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?:(?P<year>\d{4})|(?P<hm>\d{1,2}:\d{2}))|(?P<kmon>\d{1,2})월\s+(?P<kday>\d{1,2})\s+(?:(?P<kyear>\d{4})|(?P<khm>\d{1,2}:\d{2}))|(?P<iso>\d{4}-\d{2}-\d{2} \d{2}:\d{2})(?::\d{2}(?:\.\d{1,9})?(?: [+-]\d{4})?)?)\s+(?P<name>\S.{0,400})")
S3 = re.compile(r"\s*(?P<iso>\d{4}-\d{2}-\d{2} \d{2}:\d{2}):\d{2}\s+(?P<size>\d[\d,.]{0,20})(?: (?P<unit>Bytes|[KMGT])(?:iB)?)?\s+(?P<name>\S.{0,400})")
RESTIC = re.compile(r"[0-9a-f]{8}\s+(?P<iso>\d{4}-\d{2}-\d{2} \d{2}:\d{2}):\d{2}\s+(?P<name>\S{1,100})(?:.{0,500}?\s(?P<size>\d[\d.]{0,12})\s?(?P<unit>[KMGT])?i?B\s*\Z)?")
BORG = re.compile(r"(?P<name>\S{1,200})\s+(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (?P<iso>\d{4}-\d{2}-\d{2} \d{2}:\d{2}):\d{2}\b")
DIR = re.compile(r"(?P<iso>\d{4}-\d{2}-\d{2})\s+(?P<ap>오전|오후|AM|PM)?\s*(?P<h>\d{1,2}):(?P<m>\d{2})\s*(?P<ap2>AM|PM)?\s+(?P<size>\d[\d,]{0,20})\s+(?P<name>\S.{0,300})")
NAMED_DAY = re.compile(r"(?<!\d)(20\d\d)[-_.]?(0[1-9]|1[0-2])[-_.]?(0[1-9]|[12]\d|3[01])(?!\d)")
DUMP = re.compile(r"\.(?:sql|dump|bak|tar|tgz|zip|gz|xz|zst|bz2|7z|rdb|archive|gpg|age|enc|bson|vhdx?|img|qcow2)\b|backup|백업|dump", re.I)
LOCKED = re.compile(r"\.(?:locked|encrypted|crypt(?:ed)?|enc_\w{2,20}|lockbit|wncry)\Z", re.I)
SEALED = re.compile(r"\.(?:gpg|age|enc|asc)\b", re.I)


@dataclass
class Copy:
    at: datetime
    size: int  # 모르면 -1
    name: str
    mode: str = ""
    line: int = 0


@dataclass
class Finding:
    severity: str
    title: str
    proof: str
    why: str
    fix: str


@dataclass
class Looked:
    findings: list = field(default_factory=list)
    groups: list = field(default_factory=list)  # (이름의 모양, 개수, 가장 오래된 날, 가장 새 날, 크기)
    commands: list = field(default_factory=list)  # (줄, 명령, 어디에 두나)
    notes: list = field(default_factory=list)

    def add(self, *what):
        found = Finding(*what)
        if found not in self.findings and len(self.findings) < 150:
            self.findings.append(found)


def size_of(number, unit=""):
    number = number.replace(",", "")
    if number[-1:] in "KMGT":
        number, unit = number[:-1], number[-1]
    try:
        return int(float(number) * UNIT[(unit or "").upper()])
    except (ValueError, KeyError, OverflowError):
        return -1


def when(iso, day=None):
    try:
        return datetime.strptime(iso, "%Y-%m-%d %H:%M")
    except ValueError:
        return day


def read_row(row, no, today):
    row = row.rstrip()[:900]
    if m := LS.match(row):
        if m["iso"]:
            at = when(m["iso"])
        else:
            month, day = MONTHS.get(m["mon"]) if m["mon"] else int(m["kmon"]), m["day"] or m["kday"]
            clock, year = m["hm"] or m["khm"] or "0:00", m["year"] or m["kyear"]
            named = NAMED_DAY.search(m["name"])
            years = [int(year)] if year else [int(named[1])] if named else [today.year, today.year - 1]  # ls는 최근 여섯 달의 해를 적지 않는다
            found = [when(f"{y}-{month or 0:02}-{int(day):02} {int(clock.split(':')[0]):02}:{clock.split(':')[1]}") for y in years]
            at = next((f for f in found if f and (len(years) == 1 or f <= today + timedelta(days=1))), None)
        return at and Copy(at, size_of(m["size"]), m["name"], m["mode"], no)
    if m := RESTIC.match(row):
        at = when(m["iso"])
        return at and Copy(at, size_of(m["size"], m["unit"]) if m["size"] else -1, f"restic {m['name']}", "", no)
    if m := S3.match(row):
        at = when(m["iso"])
        return at and Copy(at, size_of(m["size"], m["unit"]), m["name"], "", no)
    if m := BORG.match(row):
        at = when(m["iso"])
        return at and Copy(at, -1, f"borg {m['name']}", "", no)
    if m := DIR.match(row):
        hour, half = int(m["h"]), m["ap"] or m["ap2"] or ""
        hour = hour % 12 + 12 * (half in ("오후", "PM")) if half else hour
        at = when(f"{m['iso']} {hour:02}:{m['m']}")
        return at and Copy(at, size_of(m["size"]), m["name"], "", no)
    return None


def read_json(text):
    """restic snapshots --json."""
    if not re.match(r"\s*\[\s*\{", text):
        return []
    try:
        rows = json.loads(text)
    except (ValueError, RecursionError):
        return []
    out = []
    for no, row in enumerate(rows[:MAX_ROWS], 1):
        if isinstance(row, dict) and isinstance(row.get("time"), str) and "hostname" in row and (at := when(row["time"][:16].replace("T", " "))):
            summary = row.get("summary")
            size = summary.get("total_bytes_processed") if isinstance(summary, dict) else None
            out.append(Copy(at, size if isinstance(size, int) else -1, f"restic {row['hostname']}", "", no))
    return out


def series(copies):
    """이름에서 숫자만 다른 것을 한 묶음으로."""
    groups = {}
    for copy in copies:
        groups.setdefault(re.sub(r"\d+", "#", copy.name.rsplit("/", 1)[-1])[:120], []).append(copy)
    return {k: sorted(v, key=lambda c: day_of(c)) for k, v in groups.items()}


def day_of(copy):
    """백업한 때. 이름에 날짜가 있으면 그것을 믿는다. 파일을 옮기면 고친 때가 바뀐다."""
    m = NAMED_DAY.search(copy.name)
    try:
        return datetime(int(m[1]), int(m[2]), int(m[3]), copy.at.hour, copy.at.minute) if m else copy.at
    except ValueError:
        return copy.at


def human(size):
    if size < 0:
        return "알 수 없음"
    for unit in ("바이트", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:,.0f}{unit}" if unit == "바이트" or size >= 100 else f"{size:,.1f}{unit}"
        size /= 1024


def told(copy):
    return f"{clean(cover(copy.name), 120)}  {day_of(copy):%Y-%m-%d}  {human(copy.size)}"


def look_group(looked, name, copies, today):
    days = [day_of(c) for c in copies]
    sizes = [c.size for c in copies if c.size >= 0]
    looked.groups.append((clean(cover(name), 100), len(copies), f"{days[0]:%Y-%m-%d}", f"{days[-1]:%Y-%m-%d}", f"{human(min(sizes))} ~ {human(max(sizes))}" if sizes else "알 수 없음"))
    look_sizes(looked, copies)
    for copy in copies:
        if LOCKED.search(copy.name):
            looked.add(HIGH, "백업까지 잠김", told(copy), "랜섬웨어가 붙이는 이름입니다. 서버에서 쓸 수 있는 곳에 둔 백업은 서버와 함께 잠깁니다.", "이 저장소를 떼어 놓고, 서버가 손댈 수 없는 다른 사본을 찾습니다.")
        if len(copy.mode) == 10 and copy.mode[7] == "r" and not SEALED.search(copy.name):
            looked.add(LOW, "같은 서버의 누구나 읽을 수 있음", f"{copy.mode}  {clean(cover(copy.name), 120)}", "백업에는 회원 정보와 비밀번호 해시가 모두 들어 있습니다. 웹 서버의 계정만 빼앗겨도 이 파일을 읽습니다.", "스크립트의 앞에 `umask 077`을 넣고, 있던 파일은 소유자만 읽게 바꿉니다.")
            break
    for copy in copies:
        if NAMED_DAY.search(copy.name) and copy.at - day_of(copy) > timedelta(days=3):
            looked.add(MIDDLE, "만든 뒤에 바뀐 백업", f"{told(copy)}, 고친 때 {copy.at:%Y-%m-%d %H:%M}", "이름의 날짜보다 며칠 뒤에 파일이 바뀌었습니다. 옮기거나 복사해서 그럴 수도 있고, 누가 내용을 바꾼 것일 수도 있습니다.", "다른 곳에 둔 사본과 `sha256sum`을 견줍니다.")
            break
    if len(copies) < 3:
        return
    steps = [(b - a).total_seconds() / 86400 for a, b in zip(days, days[1:])]
    usual = median(steps)
    gaps = [(a, b) for (a, b), step in zip(zip(days, days[1:]), steps) if usual and step > max(usual * 1.9, usual + 0.9)] if len(copies) >= 5 else []
    if gaps and len(gaps) <= len(steps) / 4:
        a, b = max(gaps, key=lambda g: g[1] - g[0])
        looked.add(MIDDLE, "빠진 백업이 있음", f"{a:%Y-%m-%d} 다음이 {b:%Y-%m-%d}" + (f", 이런 곳이 {len(gaps)}군데" if len(gaps) > 1 else ""), f"보통 {usual:.0f}일마다 하던 것이 끊겼습니다. 실패했는데 아무도 몰랐거나, 누가 지운 것입니다." if usual >= 1 else "자주 하던 것이 끊겼습니다. 실패했는데 아무도 몰랐거나, 누가 지운 것입니다.",
                   "그날의 기록을 보고 까닭을 찾습니다. 백업이 끝나면 알림을 보내고, 알림이 오지 않으면 알려 주는 서비스를 씁니다.")
    late = (today - days[-1]).total_seconds() / 86400
    if 0 < late < 3650 and late > max(usual * 3, 3):
        looked.add(HIGH, "백업이 멈춤", f"마지막 백업 {days[-1]:%Y-%m-%d}, 오늘 {today:%Y-%m-%d}", "마지막 백업 뒤에 생긴 자료는 되돌릴 수 없습니다. 오래전에 뽑은 목록이라면 새로 뽑아 보세요.", "예약 작업이 도는지, 디스크가 찼는지, 비밀번호가 바뀌었는지 봅니다.")
    if len(copies) >= 4 and (days[-1] - days[0]).days < 14 and usual >= 0.9:
        looked.add(MIDDLE, "오래된 백업이 없음", f"가장 오래된 것 {days[0]:%Y-%m-%d}, 가장 새것 {days[-1]:%Y-%m-%d}", "침입이나 잘못 지운 것을 두 주 뒤에 알아차리면, 남은 백업은 모두 이미 망가진 뒤의 것입니다. 목록의 일부만 넣었다면 상관없습니다.",
                   "날마다 7개, 주마다 4개, 달마다 6개처럼 오래된 것도 남깁니다.")


def look_sizes(looked, copies):
    known = [c for c in copies if c.size >= 0]
    largest = max((c.size for c in known), default=0)
    small = [c for c in known if c.size <= 1024 and DUMP.search(c.name) and (len(known) < 3 or largest > 4096)]
    if small:
        looked.add(HIGH, "비어 있는 백업", f"{told(small[0])}" + (f" 부터 {len(small)}개" if len(small) > 1 else ""), "내용이 없습니다. `gzip`은 아무것도 받지 못해도 20바이트짜리 파일을 만들어서, 파일이 있다는 것만으로는 알 수 없습니다. 비밀번호가 바뀌어 덤프가 실패했을 때 흔한 모양입니다.",
                   "덤프를 손으로 돌려 오류를 봅니다. 스크립트에 `set -o pipefail`을 넣고, 파일이 너무 작으면 실패로 알립니다.")
    dropped = grown = None
    for no, copy in enumerate(known):
        before = [c.size for c in known[max(0, no - 5):no] if c.size > 1024]
        if len(before) < 2 or copy.size <= 1024:
            continue
        usual = median(before)
        if copy.size < usual * 0.5:
            dropped = dropped or (copy, usual)
        elif copy.size > usual * 2.5:
            grown = grown or (copy, usual)
    if dropped:
        looked.add(HIGH, "백업이 갑자기 작아짐", f"{told(dropped[0])}, 그전에는 {human(int(dropped[1]))}쯤", "중간에 끊겼거나, 표가 빠졌거나, 자료가 이미 지워진 뒤의 백업입니다.", "이 백업과 바로 앞의 것을 풀어 표와 파일의 수를 견줍니다. 까닭을 알 때까지 앞의 것을 지우지 않습니다.")
    if grown:
        looked.add(MIDDLE, "백업이 갑자기 커짐", f"{told(grown[0])}, 그전에는 {human(int(grown[1]))}쯤", "자료가 정말 늘었을 수도 있습니다. 랜섬웨어가 파일을 잠그면 압축이 되지 않아 백업이 몇 배로 커지기도 합니다.", "늘어난 파일이 무엇인지 봅니다. 모르는 확장자가 있으면 서버부터 확인합니다.")
    if len(known) >= 6 and len({c.size for c in known[-6:]}) == 1 and known[-1].size > 1024:
        looked.add(LOW, "크기가 늘 똑같음", f"{told(known[-1])}, 마지막 6개가 같은 크기", "자료가 바뀌는데 크기가 그대로라면 옛 파일을 다시 복사하고 있는 것일 수 있습니다.", "가장 새 백업에 어제의 자료가 있는지 풀어 봅니다.")


# ---- 스크립트 ----
MAKES = re.compile(r"\b(?:mysqldump|mariadb-dump|pg_dump(?:all)?|pg_basebackup|mongodump|xtrabackup|mariabackup|redis-cli\b.{0,200}--rdb|etcdctl\b.{0,200}snapshot\s+save|sqlite3\b.{0,200}\.backup|restic\b.{0,300}\bbackup|borg\b.{0,300}\bcreate|duplicity|tar\s+(?:-{0,2}[a-zA-Z]{0,8}c[a-zA-Z]{0,8}\b|.{0,80}--create\b)|zip\s+-\w{0,6}r)\b", re.I)
DATABASE = re.compile(r"\b(?:mysqldump|mariadb-dump|pg_dump(?:all)?|mongodump)\b")
AWAY = re.compile(r"\b(?:aws\s+(?:\S{1,60}\s+){0,6}?s3(?:api)?|gsutil|gcloud\s+storage|azcopy|az\s+storage|rclone|b2\s|s3cmd|mc\s+(?:cp|mirror)|sftp|lftp|scp|ssh|curl\b.{0,200}(?:-T\b|--upload-file))\b|\brsync\b.{0,300}(?:\s[\w.@$\{\}-]{1,80}:(?!//)|rsync://)|\b(?:RESTIC_REPOSITORY|BORG_REPO)\s*=\s*[\"']?(?:s3|sftp|rest|b2|azure|gs|rclone|swift|ssh)?[:\w.@-]*:|(?:-r|--repo)[ =][\"']?(?:s3|sftp|rest|b2|azure|gs|rclone|swift):|\bborg\b.{0,300}(?:ssh://|\s[\w.-]{1,60}@[\w.-]{1,80}:)", re.I)
SEALS = re.compile(r"\b(?:gpg2?|age\s+-|openssl\s+(?:enc|smime|cms)|restic|borg|duplicity|kopia|7z\b.{0,80}\s-p|rclone\b.{0,200}crypt|--sse-c|cryptsetup|encrypt)", re.I)
WEB = re.compile(r"(?:/var/www/|/usr/share/nginx/|/srv/http/|/public_html/|/htdocs/|\\wwwroot\\|/wwwroot/|/public/)[^\s\"';|&]{0,200}", re.I)
MOUNT = re.compile(r"/(?:mnt|media|Volumes|net|nas)/|[D-Z]:\\", re.I)
PASSWORDS = [
    re.compile(r"(\b(?:mysqldump|mariadb-dump|mysqladmin)\b[^\n|;]{0,300}?\s-p)(?![\s$\"']*\$)[\"']?([^\s\"'|;$]{3,100})"),
    re.compile(r"(--password[= ])[\"']?(?!\$)([^\s\"'|;$]{3,100})"),
    re.compile(r"(\b(?:PGPASSWORD|MYSQL_PWD|RESTIC_PASSWORD|BORG_PASSPHRASE|MONGO_PASSWORD|DB_PASS(?:WORD)?|PASSPHRASE)\s?=\s?)[\"']?(?![$`<])([^\s\"'|;$`]{3,100})"),
    re.compile(r"(\bpass:)(?!\$)([^\s\"'|;$]{3,100})"), re.compile(r"(\bzip\b[^\n|;]{0,100}?\s-P\s?)[\"']?(?!\$)([^\s\"'|;$]{3,100})"), re.compile(r"(://[^\s:/@\"']{1,80}:)(?!\$)([^\s@\"'$]{3,100})(?=@)"),
]
GONE = "덤프가 실패해도 성공한 것으로 남음"


def commands(text):
    """`\\`로 이은 줄을 붙이고 주석을 뺀 (줄 번호, 명령)."""
    out, held, first = [], "", 0
    for no, row in enumerate(text.split("\n")[:MAX_ROWS], 1):
        row = row[:3000]
        if not held:
            first = no
            if re.match(r"\s*#", row):
                continue
        row = re.sub(r"\s#\s[^'\"]*\Z", "", row)
        if row.rstrip().endswith("\\") and len(held) < 6000:
            held += row.rstrip()[:-1] + " "
            continue
        if (held + row).strip():
            out.append((first, (held + row).strip()))
        held = ""
    return out + ([(first, held.strip())] if held.strip() else [])


CRON = re.compile(r"(?:@(?:daily|weekly|monthly|hourly|midnight|reboot)|(?:[\d*/,-]{1,40}\s+){4}(?:[\d*/,-]{1,40}|[A-Za-z]{3}))\s+(?=\S)")


def hide(text):
    for rule in PASSWORDS:
        text = rule.sub(r"\1****", text)
    return cover(text)


def look_script(looked, text):
    rows = commands(text)
    makers = [(no, row) for no, row in rows if MAKES.search(row)]
    if not makers:
        return False
    whole = "\n".join(row for _, row in rows)
    names = {m[1]: m[2] for no, row in rows if (m := re.match(r"(?:export\s+|readonly\s+|local\s+)?([A-Za-z_]\w{0,60})=[\"']?([^\"'\n]{0,300})[\"']?\s*\Z", row))}
    away, sealed = AWAY.search(whole), SEALS.search(whole)
    safe_pipe = re.search(r"\bset\s+-\w*o\s*pipefail|\bset\b.{0,40}\bpipefail|PIPESTATUS", whole)
    for no, row in rows:
        shown = clean(hide(row), 220)
        for rule in PASSWORDS:
            if m := rule.search(row):
                if not re.fullmatch(r"\*+|x{3,}|password|<.*", m[2], re.I):
                    looked.add(HIGH, "비밀번호를 명령에 적음", f"{no}행: {shown}", "명령에 적은 비밀번호는 `ps`로 같은 서버의 누구나 볼 수 있고, 스크립트를 읽는 사람에게도 보입니다. 백업용 계정은 자료를 모두 읽을 수 있는 계정입니다.",
                               "소유자만 읽는 파일에 둡니다. MySQL은 `--defaults-extra-file`, PostgreSQL은 `~/.pgpass`, restic은 `RESTIC_PASSWORD_FILE`을 씁니다. 이미 적은 비밀번호는 바꿉니다.")
                break
        if (cron := CRON.match(row)) and MAKES.search(row) and re.search(r"(?<!\\)%", row[cron.end():]):
            looked.add(HIGH, "크론이 명령을 중간에서 끊음", f"{no}행: {shown}", "크론 표에서 `%`는 줄바꿈으로 바뀝니다. `date +%F`의 `%`부터 뒤가 잘려서, 손으로 돌리면 되는 명령이 밤에는 실패합니다.", "`\\%`로 적거나, 명령을 스크립트 파일로 옮기고 크론에는 그 파일만 적습니다.")
        if re.search(r"\b(?:rsync\b.{0,300}--delete|aws\b.{0,100}\bs3\s+sync\b.{0,400}--delete|rclone\b.{0,60}\bsync|mc\s+mirror\b.{0,200}--remove)\b", row):
            looked.add(MIDDLE, "지워진 것까지 따라 지움", f"{no}행: {shown}", "원본과 똑같이 맞추는 복사입니다. 원본이 지워지거나 랜섬웨어에 잠기면, 다음에 돌 때 백업도 똑같이 됩니다. 이것만으로는 백업이 아니라 거울입니다.",
                       "받는 쪽에 판을 남깁니다(S3는 버전 관리와 Object Lock, rsync는 `--backup-dir`이나 `--link-dest`). 또는 restic처럼 때마다 따로 남기는 도구를 씁니다.")
        if re.search(r"\bborg\b.{0,200}\binit\b.{0,200}(?:-e|--encryption)[ =]none\b", row):
            looked.add(MIDDLE, "암호화하지 않고 둠", f"{no}행: {shown}", "저장소를 가진 사람은 누구나 내용을 읽습니다.", "`--encryption=repokey-blake2`로 새로 만들고, 열쇠를 다른 곳에도 적어 둡니다.")
        if m := MAKES.search(row):
            place = target_of(row, names)
            looked.commands.append((no, clean(m[0].split()[0], 40), clean(hide(place), 160) or ("바깥" if AWAY.search(row) else "알 수 없음")))
            look_maker(looked, no, row, shown, place, safe_pipe)
    kept = [c for _, c, _ in looked.commands]
    if not away and kept and all(c in ("restic", "borg") for c in kept) and not re.search(r"\b(?:restic|borg)\b.{0,200}\s(?:-r|--repo)[ =]\s*[\"']?[/~.\w]|(?:RESTIC_REPOSITORY|BORG_REPO)=[\"']?[/~.\w]|\bborg\s.{0,200}\s/\S+::", whole):
        looked.notes.append("백업을 **어디에 두는지**가 이 글에 없습니다. 저장소가 이 서버의 디스크라면 서버와 함께 사라지니, 다른 곳인지 확인하세요.")
    elif not away:
        where = " ".join(p for _, _, p in looked.commands)
        looked.add(MIDDLE, "백업이 같은 컴퓨터에만 있음", "; ".join(f"{no}행: {p}" for no, _, p in looked.commands[:4]), "서버의 디스크가 고장 나거나, 침입자가 서버를 지우거나 잠그면 백업도 함께 사라집니다." + (" 다른 디스크를 붙여 둔 자리로 보이지만, 늘 붙어 있으면 랜섬웨어는 그것도 잠급니다." if MOUNT.search(where) else " 다른 스크립트가 옮기고 있다면 상관없습니다."),
                   "사본을 다른 곳에 하나 더 둡니다. 서버의 열쇠로는 더하기만 되고 지울 수 없게 합니다(S3 Object Lock, restic의 `rest-server --append-only`, borg의 `--append-only`).")
    elif not sealed:
        looked.add(LOW, "암호화하지 않고 밖으로 보냄", clean(hide(away[0]), 160), "저장소의 설정을 한 번 잘못 열면 회원 자료가 통째로 보입니다. 저장소 쪽의 암호화는 열쇠를 빼앗긴 때에는 막아 주지 못합니다.", "보내기 전에 `age`나 `gpg`의 공개 열쇠로 잠급니다. 푸는 열쇠는 서버에 두지 않습니다.")
    if away:
        looked.notes.append("서버의 열쇠로 바깥의 백업을 **지울 수도 있는지**는 이 글만으로는 알 수 없습니다. 서버가 뚫리면 공격자도 같은 열쇠를 쓰니, 쓰기만 되는 권한인지와 Object Lock이 켜져 있는지 저장소에서 확인하세요.")
    if not re.search(r"\b(?:gzip|gunzip|zstd|xz)\s+(?:-\w*t|--test)|\b(?:restic|borg|kopia)\b.{0,200}\b(?:check|verify|restore|extract)\b|pg_restore|\btar\s+-?\w*t|unzip\s+-t|sha256sum|\bstat\b|-s\s+[\"']?\$|\bwc\s+-c", whole):
        looked.add(LOW, "잘 되었는지 확인하지 않음", "확인하는 명령이 보이지 않음", "만들기만 하고 열어 보지 않습니다. 비었거나 끊긴 파일이어도 되돌려야 하는 날에야 알게 됩니다.", "`gzip -t`나 `restic check`로 끝날 때마다 확인하고, 석 달에 한 번은 빈 서버에 정말 되돌려 봅니다.")
    return True


def target_of(row, names):
    """만든 것을 어디에 두는가."""
    m = re.search(r"(?:\d?>{1,2}\s*(?!&|/dev/)|\s(?:-f|--file=?|-o|--out=?|--output=?|--result-file=?|--archive=?|--rdb)\s*|\btar\s+-{0,2}[a-zA-Z]{1,9}\s+)[\"']?((?:\$\([^()]{0,100}\)|`[^`]{0,100}`|[^\s\"';|&]){1,300})", row)
    place = m[1] if m else ""
    for _ in range(3):
        place = re.sub(r"\$\{?([A-Za-z_]\w{0,60})\}?", lambda v: names.get(v[1], v[0]), place)[:600]
    return place


def look_maker(looked, no, row, shown, place, safe_pipe):
    if m := WEB.search(place) or WEB.search(re.sub(r"\btar\b.{0,2000}", "", row)):
        looked.add(HIGH, "웹에서 받을 수 있는 폴더에 둠", f"{no}행: {clean(m[0], 160)}", "주소만 맞히면 누구나 내려받습니다. `backup.sql`, `db.zip` 같은 이름은 공격자의 프로그램이 가장 먼저 찔러 보는 것입니다.", "웹 폴더 밖에 두고, 이미 받아 간 기록이 있는지 접속 기록에서 찾습니다.")
    if DATABASE.search(row) and re.search(r"\|\s*(?:sudo\s+)?(?:gzip|pigz|zstd|xz|bzip2|gpg|age|openssl|aws|ssh|tee|split)\b", row) and not safe_pipe:
        looked.add(MIDDLE, GONE, f"{no}행: {shown}", "`|`로 이으면 마지막 명령의 결과만 남습니다. 덤프가 로그인에 실패해도 `gzip`은 성공해서, 빈 파일이 어제와 같은 이름의 백업이 됩니다.",
                   "스크립트의 앞에 `set -euo pipefail`을 넣습니다(bash). 크론의 한 줄에서는 `bash -c`로 감싸거나 스크립트로 옮깁니다.")
    if DATABASE.search(row) and re.search(r"2>\s*/dev/null|&>\s*/dev/null", row):
        looked.add(MIDDLE, "오류를 버림", f"{no}행: {shown}", "덤프가 왜 실패했는지 적은 글이 사라집니다.", "`2>>/var/log/backup.log`처럼 남기고, 실패하면 알림을 보냅니다.")
    if place and DATABASE.search(row) and not re.search(r"\$|`|%|\d{4}", place) and not re.search(r"\b(?:mv|cp|aws|rclone|restic|borg|logrotate|savelog)\b", row):
        looked.add(LOW, "늘 같은 이름에 덮어씀", f"{no}행: {clean(hide(place), 160)}", "남는 것은 마지막 한 번뿐입니다. 자료가 망가진 다음 날 밤에 망가진 자료로 덮어씁니다. 뒤에 다른 곳으로 옮겨 담는다면 상관없습니다.", "이름에 날짜를 넣고(`$(date +%F)`) 며칠 치를 남깁니다.")


def look_backup(text, today=None):
    if not text.strip():
        raise ValueError("백업 스크립트나 백업 목록을 붙여 넣어 주세요.")
    today = today or datetime.now()
    text, looked = text[:MAX_TEXT].replace("\r\n", "\n"), Looked()
    copies = read_json(text) or [c for no, row in enumerate(text.split("\n")[:MAX_ROWS], 1) if row[:1000].strip() and (c := read_row(row, no, today))]
    groups = {k: v for k, v in series(copies).items() if len(v) >= 3 or DUMP.search(k) or k.startswith(("restic ", "borg "))}
    for name, found in sorted(groups.items(), key=lambda g: -len(g[1]))[:30]:
        look_group(looked, name, found, today)
    script = look_script(looked, text)
    if not groups and not script:
        raise ValueError("백업 명령도 백업 목록도 찾지 못했습니다. `mysqldump`나 `restic`을 쓰는 스크립트, 또는 `ls -l`이나 `aws s3 ls`의 출력을 통째로 넣어 주세요.")
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    looked.notes.append("정말 되돌릴 수 있는지는 **되돌려 보아야만** 압니다. 빈 서버에 풀어 보고, 걸린 시간과 빠진 것을 적어 두세요.")
    return looked


WORK = re.compile(r"\s*(?:(?:[\d*/,-]{1,40}\s+){5}(?:[\w-]{1,30}\s+)?)?(?:\w{1,40}=\S{0,100}\s+){0,3}(?:sudo\s+)?(?:mysqldump|mariadb-dump|pg_dump(?:all)?|mongodump|restic|borg)\b")


def is_backup(text):
    """백업 이야기가 분명한 글만. 다른 코드에 섞인 덤프 명령은 코드 검사에 맡긴다."""
    text = text[:300_000]
    if re.match(r"\s*(?:FROM\s|<|import\s|from\s|\w{1,30}:\s*$)", text, re.M) and not text.startswith("#!"):
        return False
    rows = [row for row in text.split("\n")[:3000] if row.strip()]
    work = [row for row in rows if not re.match(r"\s*(?:#|set\s|umask\s|(?:export\s+)?\w{1,60}=\S*\s*\Z)", row)]
    if work and len(rows) < 400 and re.search(r"backup|백업|restic|borg|\bdate\b|^\s*(?:[\d*/,-]{1,40}\s+){5}", text, re.I | re.M) and sum(bool(WORK.match(row)) for row in work) * 4 >= len(work):
        return True
    today = datetime.now()
    copies = read_json(text) or [c for no, row in enumerate(rows, 1) if (c := read_row(row, no, today))]
    return len(copies) >= 3 and len(copies) >= len(rows) * 0.5 and (sum(bool(DUMP.search(c.name)) for c in copies) >= len(copies) * 0.6 or copies[0].name.startswith(("restic ", "borg ")))


SAMPLES = {
    "script": ("스크립트", '''#!/bin/sh
# 매일 새벽 3시에 크론이 부른다
DIR=/var/www/html/backup
mysqldump -u root -pBread7Oven shop 2>/dev/null | gzip > $DIR/shop-$(date +%F).sql.gz
rsync -a --delete /srv/uploads/ /mnt/disk2/uploads/
'''),
    "list": ("목록", '''total 412M
-rw-r--r-- 1 root root  58M 2026-12-14 03:00 shop-2026-12-14.sql.gz
-rw-r--r-- 1 root root  58M 2026-12-15 03:00 shop-2026-12-15.sql.gz
-rw-r--r-- 1 root root  59M 2026-12-16 03:00 shop-2026-12-16.sql.gz
-rw-r--r-- 1 root root  59M 2026-12-17 03:00 shop-2026-12-17.sql.gz
-rw-r--r-- 1 root root  21M 2026-12-20 03:00 shop-2026-12-20.sql.gz
-rw-r--r-- 1 root root   20 2026-12-21 03:00 shop-2026-12-21.sql.gz
-rw-r--r-- 1 root root   20 2026-12-22 03:00 shop-2026-12-22.sql.gz
'''),
}


def register(app):
    @app.route("/tools/backup", methods=["GET", "POST"])
    def backup_tool():
        looked = error = None
        if request.method == "POST":
            sample = request.form.get("sample")
            try:
                looked = look_backup(SAMPLES[sample][1] if sample in SAMPLES else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("backup_tool.html", looked=looked, error=error, samples=SAMPLES)
