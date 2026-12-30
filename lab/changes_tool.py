"""달라진 것 살펴보기: 멀쩡할 때 뽑아 둔 목록과 지금 목록을 비교해 새로 생긴 것, 바뀐 것, 사라진 것을 보여 준다.

열린 포트, 저절로 실행되는 것, 서버 권한과 계정, 파일 지문(sha256sum), 브라우저 확장 프로그램의 manifest.json을 읽는다. 읽고 판단하는 일은 각 도구에 맡기고 여기서는 비교만 한다.
"""

import hashlib
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab import account_tool, extension_tool, firewall_tool, perm_tool, port_tool, startup_tool
from lab.command_tool import shown
from lab.pcap_base import SEVERITY_ORDER, clean

PORTS, STARTUP, PERM, HASH, EXTENSION = "열린 포트", "저절로 실행되는 것", "서버 권한과 계정", "파일 지문", "브라우저 확장 프로그램"
ACCOUNTS, FIREWALL = "계정 목록", "방화벽 규칙"
TOOL = {PORTS: "port_tool", STARTUP: "startup_tool", PERM: "perm_tool", HASH: "", EXTENSION: "extension_tool", ACCOUNTS: "account_tool", FIREWALL: "firewall_tool"}
GUARD = re.compile(r"defend|firewall|ufw\b|fail2ban|auditd|syslog|journald|clamav|apparmor|crowdsec|wazuh|backup|백업|windefend|mpssvc|eventlog|sysmon", re.I)
MAX_SHOWN = 200
MAX_HASHES = 10_000
DIGEST = re.compile(r"\\?([0-9a-f]{64}|[0-9a-f]{128}|[0-9a-f]{40}|[0-9a-f]{32})[ \t][ \t*](.{1,1000})", re.I)
RUNS = re.compile(r"\.(?:php\d?|phtml|phar|py|js|mjs|jsp|aspx?|rb|pl|cgi|sh|so|dll|exe|conf|htaccess|service)$|(?:^|/)(?:\.htaccess|\.user\.ini|authorized_keys)$", re.I)
UPLOADED = re.compile(r"(?:^|/)(?:uploads?|files|images?|img|media|static|tmp|cache)/", re.I)
SERVED = re.compile(r"\.(?:php\d?|phtml|phar|jsp|aspx?|cgi)$|(?:^|/)(?:\.htaccess|\.user\.ini)$", re.I)


@dataclass
class Entry:
    name: str
    detail: str
    issues: list = field(default_factory=list)  # (심각도, 제목, 까닭)


@dataclass
class Change:
    severity: str
    title: str
    before: str
    now: str
    issues: list


@dataclass
class Looked:
    kind: str
    tool: str
    new: list
    changed: list
    gone: list
    same: int
    notes: list = field(default_factory=list)


def found(issues):
    return [(i.severity, i.title, i.why) for i in issues]


def port_entries(text):
    entries, wide = {}, {port_tool.EVERYWHERE: 2, port_tool.NEARBY: 1, port_tool.MINE: 0}
    looked = port_tool.look_ports(text)
    for row in sorted(looked.rows, key=lambda r: -wide.get(r.scope, 0)) if looked else []:
        if row.shown in entries:  # IPv4와 IPv6 줄이 따로 있으면 더 넓게 열린 쪽만 본다
            continue
        issue = port_tool.judge(row)
        # PID는 켤 때마다 바뀌니 비교하지 않는다
        program = "" if row.program.startswith("PID ") else f", {clean(row.program, 80)}" if row.program else ""
        entries[row.shown] = Entry(f"{row.shown} ({row.known.name})", f"받는 곳: {row.scope}{program}", found([issue] if issue else []))
    return entries


def startup_entries(text):
    entries, looked = {}, startup_tool.look_startup(text)
    for item in looked.items if looked else []:
        cron = item.kind == "cron"
        key = (item.kind, item.command if cron else item.name)
        detail = f"{item.when} " * cron + shown(item.command) + (f" (권한 {clean(item.user, 40)})" if item.user else "")
        issues = found(startup_tool.judge(item))
        if key in entries:  # 한 유닛이나 작업이 여러 명령을 실행하기도 한다
            if detail not in entries[key].detail.split("\n"):
                entries[key].detail += "\n" + detail
                entries[key].issues += issues
        else:
            entries[key] = Entry(f"{item.kind}: {shown(item.command)[:80] if cron else clean(item.name, 100)}", detail, issues)
    return entries


def perm_entries(text):
    entries, folder = {}, ""
    for row in text[:perm_tool.MAX_TEXT].replace("\0", "").splitlines()[:perm_tool.MAX_ROWS]:
        row = row.strip()
        if not row or row.startswith("#"):
            continue
        if f := perm_tool.read_file(row, folder):
            if f.path.rsplit("/", 1)[-1] not in (".", ".."):
                entries["file", f.path] = Entry(clean(f.path, 200), f"{f.octal} {clean(f.owner, 40)}:{clean(f.group, 40)}", found(perm_tool.judge_file(f)))
        elif m := perm_tool.FOLDER.fullmatch(row):
            folder = m[1]
        elif m := perm_tool.ACCOUNT.fullmatch(row):
            secret = m[2] if m[2] in ("x", "*", "!", "") else "해시"
            entries["account", m[1]] = Entry(f"계정 {clean(m[1], 60)}", f"UID {m[3]}, 셸 {clean(m[7], 60) or '없음'}, 비밀번호 칸 {secret or '비어 있음'}", found(perm_tool.judge_account(m[1], m[2], m[3], m[6], m[7])))
        elif m := perm_tool.SHADOW.fullmatch(row):
            continue  # 비밀번호 해시는 비교하지 않는다
        elif m := perm_tool.GROUP.fullmatch(row):
            members = sorted(filter(None, m[3].split(",")))
            issues = [i for name in members for i in perm_tool.judge_groups(name, [m[1]], row)]
            entries["group", m[1]] = Entry(f"그룹 {clean(m[1], 60)}", f"사람: {clean(', '.join(members), 200) or '없음'}", found(issues))
        elif perm_tool.is_perm_list(row) or perm_tool.DEFAULTS.fullmatch(row):
            looked = perm_tool.look_perm(row)
            entries["rule", " ".join(row.split())] = Entry("규칙: " + clean(row, 200), clean(row, 200), found(looked.issues if looked else []))
    return entries


def extension_entries(text):
    looked = extension_tool.look_text(text)
    entries = {"name": Entry("이름과 판", f"{looked.name} {looked.version}".strip() or "적지 않음")}
    for name, meaning, warning, later in looked.permissions:
        entries["permission", name] = Entry(f"권한 {name}" + " (나중에 물음)" * later, f"{meaning} 설치할 때 크롬이 알리는 것: {warning or '아무것도 알리지 않음'}")
    for site in looked.sites:
        entries["site", site] = Entry(f"사이트 {site}", "이 사이트의 화면에 손댈 수 있음")
    for host in looked.hosts:
        entries["host", host] = Entry(f"코드에 적힌 주소 {host}", "확장 프로그램의 코드에 나오는 주소")
    for issue in looked.issues:
        entries["issue", issue.title] = Entry(issue.title, issue.source, [(issue.severity, issue.title, issue.why)])
    return entries


def hash_entries(text):
    entries = {}
    for row in text.splitlines()[:MAX_HASHES]:
        if m := DIGEST.fullmatch(row.strip()):
            entries[m[2]] = Entry(clean(m[2], 200), f"{m[1][:12].lower()}… ({len(m[1]) * 4}비트)")
    return entries


def judge_hash(path, is_new):
    """내용은 모르고 이름과 자리만 보므로, 바뀐 까닭을 직접 확인하라고 알려 준다."""
    if is_new and SERVED.search(path) and UPLOADED.search(path):
        return [("높음", "올린 파일 폴더에 실행되는 파일이 생김", "그림이나 첨부 파일을 두는 자리에 서버가 실행하는 파일이 있을 까닭이 없습니다. 웹셸일 수 있으니 열지 말고 코드로 읽어 보세요.")]
    if RUNS.search(path):
        what = "코드나 설정이 새로 생김" if is_new else "코드나 설정의 내용이 바뀜"
        return [("중간", what, "직접 배포한 날과 맞는지 확인하세요. 아니라면 저장소에 있는 원본과 비교해 무엇이 다른지 봅니다.")]
    return []


def is_hash_list(text):
    rows = [row.strip() for row in text[:20_000].splitlines() if row.strip()][:30]
    return bool(rows) and sum(bool(DIGEST.fullmatch(row)) for row in rows) * 2 >= len(rows)


def account_entries(text):
    """열쇠는 가리지 않은 메일이지만, 화면에는 가린 이름만 나간다."""
    entries, looked = {}, account_tool.look_accounts(text)
    if not looked:
        return entries
    found_at = {}
    for issue in looked.issues:
        for line, _who, _note in issue.who:
            found_at.setdefault(line, []).append(issue)
    for a in looked.accounts:
        key = a.cells.get("mail") or a.cells.get("id") or a.cells.get("name") or str(a.line)
        words = ["관리자" if a.admin else "보통 권한", *([] if a.mfa is None else ["2단계 인증 켬" if a.mfa else "2단계 인증 끔"]), *(["멈춤"] if a.closed else [])]
        issues = found(found_at.get(a.line, []))
        entries["account", key.lower()] = Entry(f"계정 {a.who} ({a.line}번째 줄)", ", ".join(words), issues)
    return entries


def judge_account(before, after):
    """달라진 것 자체가 문제인 것. before가 없으면 새 계정."""
    issues = []
    if "관리자" in after and "관리자" not in (before or ""):
        issues.append(("높음", "관리자가 새로 생김" if before is None else "관리자로 바뀜", "공격자는 다시 들어오려고 관리자를 하나 더 만들거나, 눈에 띄지 않는 계정의 권한을 올립니다. 누가 왜 했는지 확인하세요."))
    if before and "2단계 인증 켬" in before and "2단계 인증 끔" in after:
        issues.append(("높음", "2단계 인증이 꺼짐", "주인이 휴대전화를 바꾸다 끈 것일 수도 있지만, 계정을 빼앗은 사람이 가장 먼저 하는 일이기도 합니다. 주인에게 다른 방법으로 물어보세요."))
    if before and "멈춤" in before and "멈춤" not in after:
        issues.append(("중간", "멈춘 계정이 다시 켜짐", "퇴사한 사람의 계정을 되살려 쓰는 일이 있습니다. 필요한 일이었는지 확인하세요."))
    return issues


def firewall_entries(text):
    entries, looked = {}, firewall_tool.look_firewall(text)
    if not looked:
        return entries
    for port, name in looked.open:
        issues = [i for i in looked.issues if i.severity in ("높음", "중간") and ("모든 포트" in i.title if not port else i.title.startswith(name.partition(" ")[2]))]
        entries["open", name] = Entry(f"인터넷에서 닿는 곳: {name}", "열림", found(issues))
    for way, action, _ports, who, _sure, rule in looked.rules:
        entries["rule", way, " ".join(rule.split())] = Entry(f"규칙: {rule}", f"{way}, {action}, {who}")
    return entries


READ = [(FIREWALL, firewall_tool.is_firewall, firewall_entries), (EXTENSION, extension_tool.is_manifest, extension_entries), (HASH, is_hash_list, hash_entries), (STARTUP, startup_tool.is_startup_list, startup_entries), (PERM, perm_tool.is_perm_list, perm_entries), (PORTS, port_tool.is_port_list, port_entries), (ACCOUNTS, account_tool.is_account_list, account_entries)]


def kind_of(text):
    return next((kind for kind, is_mine, _read in READ if is_mine(text)), "")


def worst(issues):
    return min((s for s, _t, _w in issues), key=SEVERITY_ORDER.index) if issues else ""


def look_changes(before: str, now: str):
    before, now = before.strip().lstrip("\ufeff"), now.strip().lstrip("\ufeff")
    if not before or not now:
        raise ValueError("예전 목록과 지금 목록을 모두 붙여 넣어 주세요.")
    kinds = kind_of(before), kind_of(now)
    for kind, name in zip(kinds, ("예전", "지금")):
        if not kind:
            raise ValueError(f"{name} 목록이 무엇인지 알아보지 못했습니다. 명령의 결과를 첫 줄까지 그대로 붙여 넣어 주세요.")
    if kinds[0] != kinds[1]:
        raise ValueError(f"서로 다른 목록입니다. 예전 것은 '{kinds[0]}', 지금 것은 '{kinds[1]}'입니다.")
    read = next(read for kind, _is_mine, read in READ if kind == kinds[0])
    old, new = read(before), read(now)
    if kinds[0] == HASH:
        for key, e in new.items():
            if key not in old or old[key].detail != e.detail:
                e.issues = judge_hash(key, key not in old)
    if kinds[0] == ACCOUNTS:
        for key, e in new.items():
            e.issues = judge_account(old[key].detail if key in old else None, e.detail) + e.issues
    added = [Change(worst(e.issues), e.name, "", e.detail, e.issues) for key, e in new.items() if key not in old]
    changed = []
    for key, e in new.items():
        if key in old and old[key].detail != e.detail:
            fresh = [i for i in e.issues if i[:2] not in {j[:2] for j in old[key].issues}]
            changed.append(Change(worst(fresh), e.name, old[key].detail, e.detail, fresh))
    gone = []
    for key, e in old.items():
        if key not in new:
            why = [("중간", "지켜 주던 것이 사라짐", "백신, 방화벽, 기록, 백업에 쓰이는 이름입니다. 직접 지우거나 끈 것이 아니라면 누가 왜 껐는지 확인하세요.")] if kinds[0] in (PORTS, STARTUP) and GUARD.search(f"{e.name} {e.detail}") else []
            gone.append(Change(worst(why), e.name, e.detail, "", why))
    order = [*SEVERITY_ORDER, ""]
    for changes in (added, changed, gone):
        changes.sort(key=lambda c: order.index(c.severity))
    notes = []
    limit = {HASH: MAX_HASHES, STARTUP: startup_tool.MAX_ITEMS, PERM: perm_tool.MAX_ROWS, PORTS: port_tool.MAX_ROWS, EXTENSION: 10**9, ACCOUNTS: account_tool.MAX_ROWS, FIREWALL: 300}[kinds[0]]
    longest = {STARTUP: startup_tool.MAX_TEXT, PERM: perm_tool.MAX_TEXT, PORTS: port_tool.MAX_TEXT, EXTENSION: extension_tool.MAX_TEXT, ACCOUNTS: account_tool.MAX_TEXT}.get(kinds[0], 10**9)
    if any(text.count("\n") >= limit or len(text) > longest for text in (before, now)):
        notes.append(f"목록이 길어 앞부분만 비교했습니다(많아야 {limit:,}줄). 뒤의 것은 빠졌으니 폴더별로 나눠 넣으세요.")
    if max(map(len, (added, changed, gone))) > MAX_SHOWN:
        notes.append(f"묶음마다 급한 것부터 {MAX_SHOWN}개만 보여 줍니다.")
    if kinds[0] == EXTENSION and any(key[0] in ("permission", "site") for key in new.keys() - old.keys()):
        notes.append("새 판이 권한을 더 받습니다. 크롬은 새 권한에 경고가 딸려 있을 때만 다시 물어보고, 그렇지 않으면 조용히 바꿉니다. 만든 사람이 바뀌지 않았는지, 새 기능에 정말 필요한 권한인지 확인하세요.")
    if len(gone) > 5 and len(gone) * 2 > len(old):
        notes.append("예전 것의 절반 넘게 사라졌습니다. 다른 컴퓨터의 목록이거나, 한쪽을 `sudo` 없이 뽑아 덜 나온 것일 수 있습니다.")
    same = sum(key in old and old[key].detail == e.detail for key, e in new.items())
    return Looked(kinds[0], TOOL[kinds[0]], added, changed, gone, same, notes)


SAMPLES = {
    "startup": ("자동 실행", "\n".join(row for row in startup_tool.SAMPLES["windows"][1].splitlines() if "svchost" not in row and "human-check" not in row)
                + '\n"Service","WinDefend","""C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe""","LocalSystem"\n', startup_tool.SAMPLES["windows"][1]),
    "ports": ("열린 포트", port_tool.SAMPLES["ss"][1].replace("0.0.0.0:6379", "127.0.0.1:6379"),
              port_tool.SAMPLES["ss"][1] + 'tcp   LISTEN 0      5            0.0.0.0:4444      0.0.0.0:*     users:(("python3",pid=2210,fd=3))\n'),
    "perm": ("계정과 파일", """\
root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
deploy:x:1000:1000::/home/deploy:/bin/bash
sudo:x:27:deploy
-rw-r----- 1 root     www-data  318 Dec 20 11:04 /srv/shop/.env
-rwxr-xr-x 1 root     root      412 Dec 12 15:41 /srv/shop/backup.sh
""", """\
root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/bin/bash
deploy:x:1000:1000::/home/deploy:/bin/bash
support:x:0:0::/home/support:/bin/bash
sudo:x:27:deploy
-rw-r----- 1 root     www-data  318 Dec 20 11:04 /srv/shop/.env
-rwxrwxrwx 1 root     root      530 Dec 28 09:05 /srv/shop/backup.sh
"""),
    "extension": ("확장 프로그램", '{\n  "manifest_version": 3,\n  "name": "쿠폰 찾기 도우미",\n  "version": "2.3.1",\n  "permissions": ["alarms", "storage"],\n  "host_permissions": ["https://*.coupon-helper.example/*"]\n}\n', extension_tool.SAMPLES["coupon"][1]),
    "accounts": ("계정 목록", "메일,권한,2단계 인증,상태\nminsu@shop.example,관리자,켬,사용 중\nbora@shop.example,상담,켬,사용 중\nsky@shop.example,상담,켬,퇴사\n",
                 "메일,권한,2단계 인증,상태\nminsu@shop.example,관리자,끔,사용 중\nbora@shop.example,관리자,켬,사용 중\nsky@shop.example,상담,켬,퇴사\nhelp-desk@shop.example,관리자,끔,사용 중\n"),
    "firewall": ("방화벽 규칙", "\n".join(row for row in firewall_tool.SAMPLES["ufw"][1].splitlines() if "9200" not in row), firewall_tool.SAMPLES["ufw"][1]),
    "hash": ("파일 지문", "".join(f"{hashlib.sha256(body).hexdigest()}  {path}\n" for path, body in (("./index.php", b"1"), ("./config.php", b"2"), ("./uploads/cat.jpg", b"3"))),
             "".join(f"{hashlib.sha256(body).hexdigest()}  {path}\n" for path, body in (("./index.php", b"1 changed"), ("./config.php", b"2"), ("./uploads/cat.jpg", b"3"), ("./uploads/dog.jpg", b"4"), ("./uploads/thumb.php", b"5")))),
}


def register(app):
    @app.route("/tools/changes", methods=["GET", "POST"])
    def changes_tool():
        looked = error = None
        sample = SAMPLES.get(request.form.get("sample", ""))
        before, now = sample[1:] if sample else (request.form.get("before", ""), request.form.get("now", ""))
        if request.method == "POST":
            try:
                looked = look_changes(before, now)
            except ValueError as exc:
                error = str(exc)
        return render_template("changes_tool.html", looked=looked, error=error, samples=SAMPLES, before=before if sample else "", now=now if sample else "", most=MAX_SHOWN)
