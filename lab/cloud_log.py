"""클라우드 활동 기록 살펴보기: AWS CloudTrail 기록에서 뺏긴 계정과 그 계정이 한 일을 찾는다.

기록에는 요청에 담긴 내용이 그대로 들어 있어, 화면에는 이름과 포트처럼 정해 둔 값만 꺼내 보인다.
고치는 명령은 보여 주기만 하고 실행하지 않는다.
"""

import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from flask import Response, render_template, request

from lab.code_cloud import PORTS
from lab.deep import TOPICS
from lab.log_check import line_list, unpack
from lab.pcap_base import Findings, burst, clean

MAX_TEXT, MAX_EVENTS = 20_000_000, 100_000
GUESSES, PROBES, SECRETS, SOON = 5, 5, 5, 600  # 10분 안에 이만큼 몰리면 알린다
DENIED = re.compile(r"AccessDenied|UnauthorizedOperation|Forbidden", re.I)
LOOKS = re.compile(r'\\?"eventSource\\?"\s*:\s*\\?"[\w.-]{1,80}\.amazonaws\.com')
SAFE_NAME = re.compile(r"[\w+=,.@-]{1,64}")
OFF = re.compile(r"StopLogging|DeleteTrail|DeleteEventDataStore|StopEventDataStoreIngestion|DeleteDetector|StopMonitoringMembers|DeleteFlowLogs|"
                 r"StopConfigurationRecorder|DeleteConfigurationRecorder|DisableSecurityHub|DeleteAlarms|DisableAlarmActions")
UNBLOCK = re.compile(r"(?:Put|Delete)(?:Bucket|Account)?PublicAccessBlock")
ADMIN_POLICY = re.compile(r"policy/(?:AdministratorAccess|PowerUserAccess|IAMFullAccess)$")
ADMIN_GROUP = re.compile(r"admin|root|power", re.I)
COSTLY = re.compile(r"(?:p|g|inf|trn|dl|gr)\d\w*\.|.*\.(?:\d{2,}xlarge|metal)", re.I)
WHO = "본인에게 직접 한 일인지 물어봅니다. 아니라면 "


@dataclass
class Event:
    no: int
    ts: float
    at: str
    name: str
    kind: str  # Root, IAMUser, AssumedRole …
    who: str
    ip: str
    region: str
    key: str
    error: str
    asked: dict
    answer: dict
    extra: dict
    robot: bool  # AWS의 서비스가 대신 부른 일
    server: str = ""  # 서버(EC2)에 붙인 역할로 한 일이면 그 서버의 이름


@dataclass
class Looked:
    name: str
    total: int
    period: str
    findings: list
    story: list  # (시각, 누가, 어디서, 한 일)
    people: list  # (이름, 활동 수, 주소 수, 막힌 수)
    rules: list
    skipped: int = 0
    truncated: bool = False
    counts: list = field(default_factory=list)
    events: list = field(default_factory=list, repr=False)


# ---- 읽기 ----

def part(value, *names):
    """값이 어떤 모양이든 안전하게 안쪽을 꺼낸다."""
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value


def word(value, *names) -> str:
    found = part(value, *names)
    return found if isinstance(found, str) else str(found) if isinstance(found, (int, float)) else ""


def table(value) -> dict:
    return value if isinstance(value, dict) else {}


def inside(value, limit=5000):
    """안에 든 (이름, 값)을 모두. 되부르지 않아 깊게 겹친 기록도 괜찮다."""
    todo = [("", value)]
    while todo and limit:
        limit -= 1
        name, now = todo.pop()
        if isinstance(now, dict):
            todo += [(str(k), v) for k, v in now.items()]
        elif isinstance(now, list):
            todo += [(name, v) for v in now]
        else:
            yield name, now


def records(text):
    """기록 파일, 콘솔에서 받은 JSON, `aws cloudtrail lookup-events`의 결과, 한 줄에 하나씩 적은 JSON."""
    try:
        whole = json.loads(text)
        piles = [whole]
    except (ValueError, RecursionError):
        piles = []
        for row in text.splitlines():
            if row.strip():
                try:
                    piles.append(json.loads(row))
                except (ValueError, RecursionError):
                    piles.append(None)
    for pile in piles:
        found = next((pile[name] for name in ("Records", "Events", "records") if isinstance(pile.get(name), list)), [pile]) if isinstance(pile, dict) else pile if isinstance(pile, list) else [None]
        for item in found:
            if isinstance(packed := part(item, "CloudTrailEvent"), str):
                try:
                    item = json.loads(packed)
                except (ValueError, RecursionError):
                    item = None
            yield item


def person(identity) -> str:
    kind, arn = word(identity, "type"), word(identity, "arn")
    if kind == "Root":
        return "루트"
    name = word(identity, "userName")
    if kind == "WebIdentityUser" and name:
        return clean(name, 120)  # GitHub Actions라면 repo:주인/저장소:ref:refs/heads/브랜치
    if kind == "AssumedRole":
        name = word(identity, "sessionContext", "sessionIssuer", "userName") or arn.split("/")[1] if arn.count("/") else name
    if name.startswith("HIDDEN_DUE"):
        return "없는 이름"  # 아이디 칸에 비밀번호를 적었을 수 있어 AWS가 가린다
    return clean(name or arn.rpartition("/")[2] or word(identity, "invokedBy") or word(identity, "principalId") or "알 수 없음", 64)


def read_event(no, item) -> Event:
    at, name = word(item, "eventTime"), word(item, "eventName")
    if not name or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", at, re.A):
        raise ValueError
    when = datetime.fromisoformat(at[:-1] + "+00:00")
    who = part(item, "userIdentity")
    ip = word(item, "sourceIPAddress")
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        ip = ""
    error = word(item, "errorCode") or word(item, "errorMessage")
    robot = word(who, "type") == "AWSService" or word(item, "eventType") == "AwsServiceEvent" or (not ip and word(item, "sourceIPAddress").endswith(".amazonaws.com"))
    return Event(no, when.timestamp(), when.strftime("%Y-%m-%d %H:%M:%S"), clean(name, 80), word(who, "type"), person(who), ip, clean(word(item, "awsRegion"), 30),
                 word(who, "accessKeyId"), clean(error, 80), table(part(item, "requestParameters")), table(part(item, "responseElements")), table(part(item, "additionalEventData")), robot,
                 m[1] if (m := re.search(r":assumed-role/[^/]{1,64}/(i-[0-9a-f]{8,17})$", word(who, "arn"))) else "")


# ---- 무엇을 했는지 ----

def target(e) -> str:
    """요청에서 화면에 보여도 되는 이름만 꺼낸다."""
    for name in ("userName", "roleName", "groupName", "bucketName", "groupId", "snapshotId", "dBSnapshotIdentifier", "dBInstanceIdentifier", "name", "keyId"):
        if value := word(e.asked, name):
            return clean(value.rpartition("/")[2] if value.startswith("arn:") else value, 80)
    return ""


def most(e) -> int:
    """켜 달라고 한 서버의 수."""
    return max([v for n, v in inside(e.asked) if n == "maxCount" and isinstance(v, int)] or [0])


def what(e) -> str:
    about = target(e)
    if e.name.startswith("AssumeRole") and (role := word(e.asked, "roleArn")):
        about = clean(role.rpartition("/")[2], 80)
    elif e.name == "RunInstances":
        about = clean(" ".join(filter(None, (word(e.asked, "instanceType"), f"{most(e)}대까지" if most(e) else "", e.region))), 100)
    return e.name + (f" ({about})" if about else "") + (f" → 막힘: {e.error}" if e.error else "")


def open_policy(value) -> tuple[bool, bool]:
    """(누구에게나 허락하는지, 모든 것을 허락하는지). 정책은 글이나 JSON으로 들어 있다."""
    if isinstance(value, str):
        try:
            value = json.loads(value[:200_000])
        except (ValueError, RecursionError):
            return False, False
    rows = part(value, "Statement")
    anyone = everything = False
    for row in rows if isinstance(rows, list) else [rows]:
        if word(row, "Effect") != "Allow":
            continue
        def has_star(name, row=row):
            found = part(row, name)
            found = found.get("AWS") if name == "Principal" and isinstance(found, dict) else found
            return "*" in (found if isinstance(found, list) else [found])
        anyone |= has_star("Principal") and not part(row, "Condition")
        everything |= has_star("Action") and has_star("Resource")
    return anyone, everything


def open_ports(e) -> list[str]:
    """누구나 들어오게 연 포트. 웹(80, 443)은 뺀다."""
    found = []
    items = part(e.asked, "ipPermissions", "items")
    for rule in items if isinstance(items, list) else []:
        if not any(name in ("cidrIp", "cidrIpv6") and value in ("0.0.0.0/0", "::/0") for name, value in inside(rule)):
            continue
        low, high = part(rule, "fromPort"), part(rule, "toPort")
        if word(rule, "ipProtocol") == "-1" or not isinstance(low, int) or not isinstance(high, int):
            if word(rule, "ipProtocol") not in ("icmp", "icmpv6", "1", "58"):
                found.append("모든 포트")
        elif word(rule, "ipProtocol") not in ("icmp", "icmpv6", "1", "58") and (low, high) not in ((80, 80), (443, 443)):
            name = next((PORTS[p] for p in PORTS if low <= p <= high), "")
            found.append(f"{low}" + (f"~{high}" if high != low else "") + (f"({name})" if name and high - low < 1000 else ""))
    return found


def judge(e):
    """한 줄만 보고 알 수 있는 위험한 일: (심각도, 제목, 까닭, 막는 법, 심화)."""
    name, about = e.name, target(e)
    if OFF.fullmatch(name) or name == "UpdateTrail" and part(e.asked, "isMultiRegionTrail") is False or name == "UpdateDetector" and part(e.asked, "enable") is False:
        return ("높음", "기록이나 감시를 끔", "이 뒤로 한 일은 남지 않습니다. 들어온 사람이 흔적을 감추려고 가장 먼저 하는 일 가운데 하나입니다.",
                "바로 다시 켭니다. 기록은 다른 계정의 저장소에 쌓아 두면 지우지 못합니다.", "logforge")
    if name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy") and ADMIN_POLICY.search(word(e.asked, "policyArn")) or \
            name in ("PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "CreatePolicy", "CreatePolicyVersion") and open_policy(part(e.asked, "policyDocument"))[1]:
        return ("높음", "관리자 권한을 붙임", "이 권한을 받으면 계정의 모든 것을 바꿀 수 있습니다.", WHO + "권한을 떼고, 붙인 계정과 받은 계정의 열쇠를 모두 끕니다.", "mass")
    if name == "AddUserToGroup" and ADMIN_GROUP.search(word(e.asked, "groupName")):
        return ("중간", "관리자처럼 보이는 그룹에 넣음", f"{clean(word(e.asked, 'groupName'), 60)} 그룹의 권한을 모두 갖게 됩니다.", WHO + "그룹에서 빼고, 넣은 계정의 열쇠를 끕니다.", "mass")
    if name == "UpdateAssumeRolePolicy" and open_policy(part(e.asked, "policyDocument"))[0]:
        return ("높음", "역할을 누구나 맡을 수 있게 함", "다른 AWS 계정에서도 이 역할의 권한을 쓸 수 있습니다.", "믿는 계정만 적습니다.", "access")
    if name in ("CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile"):
        if name == "UpdateLoginProfile" and word(e.asked, "userName") == e.who:
            return None
        return ("중간", "들어올 길을 새로 만듦", "새 계정, 새 열쇠, 새 비밀번호는 처음에 뺏긴 열쇠를 꺼도 그대로 남습니다. 들어온 사람이 다시 오려고 만들어 두는 뒷문이 되기도 합니다.",
                WHO + "새로 만든 것까지 모두 끕니다.", "brute")
    if name == "DeactivateMFADevice":
        return ("중간", "2단계 인증을 뗌", "비밀번호만으로 들어올 수 있게 됩니다.", WHO + "비밀번호를 바꾸고 2단계 인증을 다시 붙입니다.", "twofa")
    acl = " ".join(value for _n, value in inside(e.asked) if isinstance(value, str) and len(value) < 200) if name in ("PutBucketAcl", "CreateBucket", "PutObjectAcl") else ""
    if name == "PutBucketPolicy" and open_policy(part(e.asked, "bucketPolicy"))[0] or re.search(r"\bpublic-read|groups/global/(?:AllUsers|AuthenticatedUsers)", acl):
        return ("높음", "저장소를 누구나 보게 함", "주소만 알면 안의 파일을 내려받을 수 있습니다.", "정책에서 `\"Principal\": \"*\"`를 지우고 공개 막기를 켭니다. 열려 있던 동안의 접속 기록을 확인합니다.", "access")
    if UNBLOCK.fullmatch(name) and (name.startswith("Delete") or any(value in (False, "false") for _n, value in inside(e.asked))):
        return ("중간", "저장소의 공개 막기를 끔", "이것만으로 열리지는 않지만, 이어서 정책을 바꾸면 누구나 볼 수 있게 됩니다.", "공개할 까닭이 없으면 네 가지를 모두 켭니다.", "access")
    if name in ("DisableSnapshotBlockPublicAccess", "DisableImageBlockPublicAccess"):
        return ("중간", "사본의 공개 막기를 끔", "이것만으로 열리지는 않지만, 이제 이 지역의 디스크 사본이나 서버 이미지를 모두에게 공개할 수 있습니다. 전에 공개로 적어 둔 사본은 바로 다시 공개됩니다.",
                "다시 켭니다. 지역마다 따로 켜야 합니다. 다른 회사에 넘길 때는 그 계정의 번호만 적으면 되므로 끌 까닭이 없습니다.", "access")
    if name in ("ModifySnapshotAttribute", "ModifyImageAttribute", "ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute"):
        added = [(n, v) for top in ("createVolumePermission", "launchPermission") for n, v in inside(part(e.asked, top, "add"))] + [("valuesToAdd", v) for _n, v in inside(part(e.asked, "valuesToAdd"))]
        if any(v == "all" for _n, v in added):
            return ("높음", "디스크나 DB의 사본을 모두에게 공개함", "누구나 사본을 자기 계정으로 복사해 안의 자료를 읽을 수 있습니다.", "공개를 바로 취소하고, 들어 있던 비밀 값을 모두 바꿉니다.", "access")
        if any(isinstance(v, str) and re.fullmatch(r"\d{12}", v) for _n, v in added):
            return ("중간", "디스크나 DB의 사본을 다른 계정에 넘김", "받은 계정은 사본을 복사해 자료를 읽을 수 있습니다. 백업용 계정이 아니라면 빼돌린 것일 수 있습니다.", WHO + "공유를 취소합니다.", "access")
    if name == "AuthorizeSecurityGroupIngress" and (opened := open_ports(e)):
        return ("높음", "방화벽을 모든 곳에 엶", f"인터넷의 누구나 {', '.join(dict.fromkeys(opened[:10]))}에 접속할 수 있습니다.", "규칙을 지우고, 내 주소나 앱 서버의 보안 그룹만 적습니다.", "access")
    if name == "RunInstances":
        if most(e) >= 10 or COSTLY.match(word(e.asked, "instanceType")):
            return ("중간", "비싼 서버나 많은 서버를 켬", f"{e.region} 지역에 켰습니다. 훔친 열쇠로 암호화폐를 캐면 며칠 만에 큰 요금이 나옵니다.", WHO + "서버를 끄고, 쓰지 않는 지역을 막고, 요금 알림을 켭니다.", "")
    if name in ("ScheduleKeyDeletion", "DisableKey") or name in ("DeleteDBInstance", "DeleteDBCluster") and part(e.asked, "skipFinalSnapshot") is True:
        return ("중간", "되돌리기 어려운 지우기", "암호화 키나 마지막 사본 없는 데이터베이스는 지우고 나면 자료를 되살릴 수 없습니다.", WHO + "키 삭제는 기다리는 기간 안에 취소하고, 백업이 남았는지 확인합니다.", "")
    return None


def find_single(events, out):
    for e in events:
        if not e.robot and (found := judge(e)):
            level, title, why, fix, deep = found
            if e.error:
                level, title, why = "낮음", title + " (막힘)", "하려고 했지만 오류로 끝났습니다. " + why
            add(out, (title, e.who), e, level, title, why, fix, deep)


def add(out, key, e, level, title, why, fix, deep):
    return out.add(key, e.no, f"{e.at} {what(e)}", severity=level, title=title, where=f"계정 {e.who}", why=why, fix=fix, filter="", deep=deep, actor=e.ip)


def find_shared(events, out):
    """남의 계정이 공유한 사본을 가져간 일. AWS가 사본의 주인에게 남겨 주며, 하는 쪽이 우리가 아니라 서비스의 이름으로 적힌다."""
    for e in events:
        if e.name in ("SharedSnapshotCopyInitiated", "SharedSnapshotVolumeCreated"):
            did = "복사해 갔습니다" if e.name.endswith("CopyInitiated") else "디스크로 만들었습니다"
            add(out, "taken", e, "높음", "공유한 디스크 사본을 다른 계정이 가져감", f"공유하거나 공개한 스냅숏을 다른 계정이 {did}. 공개를 취소해도 이미 가져간 것은 지울 수 없습니다. 백업용이나 거래처의 계정이라면 괜찮습니다.",
                "사본에 들어 있던 비밀번호와 키를 모두 바꾸고, 개인정보가 있었다면 유출로 보고 신고 기한을 확인합니다. 블록을 직접 읽어 간 것은 이 기록에도 남지 않습니다.", "access")


def find_root(events, out):
    for e in events:
        if e.kind != "Root" or e.robot:
            continue
        if e.key.startswith("AKIA") or e.name == "CreateAccessKey" and not e.error:
            add(out, "rootkey", e, "높음", "루트 계정의 열쇠를 씀", "루트의 열쇠는 권한을 줄일 수 없어, 새면 계정 전체를 뺏깁니다.", "루트의 열쇠를 지우고, 사람과 프로그램마다 필요한 권한만 가진 역할을 씁니다.", "storage")
        elif not e.error:
            add(out, "root", e, "중간", "루트 계정을 씀", "루트는 권한을 줄이거나 막을 수 없는 계정입니다. 평소의 일에 쓰면 누가 했는지도 알기 어렵습니다.",
                "루트에는 2단계 인증을 걸어 두고, 결제나 계정 닫기처럼 루트만 할 수 있는 일에만 씁니다.", "access")


def find_logins(events, out):
    fails = defaultdict(list)
    for e in events:
        if e.name != "ConsoleLogin":
            continue
        if word(e.answer, "ConsoleLogin") == "Failure" or e.error:
            fails[e.ip].append(e)
            continue
        before = [f for f in fails[e.ip] if e.ip and e.ts - f.ts <= 86400]
        if len(before) >= GUESSES:
            for f in [e, *before]:
                add(out, ("guessed", e.ip), f, "높음", "비밀번호를 맞혔을 수 있음", f"같은 주소에서 {len(before)}번 틀린 뒤 {e.who} 계정으로 들어왔습니다.",
                    "비밀번호를 바꾸고, 2단계 인증을 걸고, 들어온 뒤에 만든 계정과 열쇠를 끕니다.", "brute")
        if word(e.extra, "MFAUsed") == "No" and e.kind in ("Root", "IAMUser"):
            add(out, ("mfa", e.who), e, "높음" if e.kind == "Root" else "중간", "2단계 인증 없이 콘솔에 들어옴", "비밀번호 하나만 새면 누구나 들어올 수 있습니다.",
                "2단계 인증을 겁니다. 사람의 로그인은 IAM Identity Center로 모으면 한꺼번에 걸 수 있습니다.", "twofa")
    for ip, group in fails.items():
        if ip and ("guessed", ip) not in out.items and burst([(e.ts, e.no) for e in group], GUESSES, SOON):
            asked = any(word(e.extra, "MFAUsed") == "Yes" for e in group)
            for e in group:
                add(out, ("guess", ip), e, "중간", "콘솔 비밀번호 대입", f"한 주소에서 {len(group)}번 틀렸습니다. 이 기록 안에서는 들어오지 못했습니다." + (
                    " 2단계 인증까지 간 적이 있어, 비밀번호는 이미 알고 있을 수도 있습니다. 비밀번호부터 바꾸세요." if asked else ""), "2단계 인증을 걸면 비밀번호를 맞혀도 들어오지 못합니다.", "brute")


def near(ip):
    address = ipaddress.ip_address(ip)
    return ipaddress.ip_network((address, 24 if address.version == 4 else 48), strict=False)


def find_keys(events, out):
    """오래 쓰는 열쇠(AKIA)를 처음 보는 주소에서 쓴 일. 역할의 짧은 열쇠는 주소가 자주 바뀌어 보지 않는다."""
    homes = defaultdict(Counter)
    for e in events:
        if not e.key.startswith("AKIA") or not e.ip or e.robot:
            continue
        seen, here = homes[e.key], near(e.ip)
        if here not in seen and seen and seen.most_common(1)[0][1] >= 3:
            add(out, ("key", e.key, here), e, "중간", "열쇠를 처음 보는 주소에서 씀", f"끝이 {clean(e.key[-4:], 4)}인 열쇠입니다. 그때까지는 {seen.most_common(1)[0][0].network_address} 근처에서 주로 쓰였습니다. 새어 나갔을 수도 있고, 일하는 곳이 바뀐 것일 수도 있습니다.",
                "쓴 사람이 없다면 열쇠를 바로 끄고, 코드 저장소에 적힌 곳이 있는지 찾습니다.", "storage")
        else:
            seen[here] += 1


def find_server_keys(events, out):
    """서버에 붙인 역할의 열쇠는 그 서버에서만 써야 한다. 다른 곳에서 쓰면 꺼내 간 것이다."""
    homes = defaultdict(Counter)
    for e in events:
        if not e.server or not e.ip or e.robot or not ipaddress.ip_address(e.ip).is_global and not re.match(r"192\.0\.2\.|198\.51\.100\.|203\.0\.113\.", e.ip):
            continue
        seen, here = homes[e.server], near(e.ip)
        if here not in seen and seen and seen.most_common(1)[0][1] >= 3:
            add(out, ("server", e.server, here), e, "높음", "서버의 열쇠를 다른 곳에서 씀", f"서버 {e.server}에 붙인 역할의 임시 열쇠입니다. 그때까지는 {seen.most_common(1)[0][0].network_address} 근처에서만 쓰였습니다. 서버 안에서만 열리는 주소(169.254.169.254)에서 꺼내 갔을 수 있습니다.",
                "역할의 지금 세션을 모두 끊고, 서버가 남이 정한 주소를 대신 여는 기능이 있는지 봅니다. IMDSv2만 받게 합니다.", "ssrf")
        else:
            seen[here] += 1


def find_visitors(events, out):
    """늘 한 주인의 저장소가 맡던 역할을 다른 주인의 저장소가 맡은 일. 받아 간 임시 열쇠로 한 일까지 묶는다."""
    owners, taken = defaultdict(Counter), {}
    for e in events:
        if e.key in taken and e.key:
            taken[e.key].append(e)
        m = re.match(r"repo:([^/@:]{1,60})(?:@\d+)?/([^/@:]{1,120})", word(e.answer, "subjectFromWebIdentityToken") or e.who)
        if e.name != "AssumeRoleWithWebIdentity" or e.error or not m:
            continue
        seen, owner = owners[word(e.asked, "roleArn")], m[1].lower()
        if owner in seen or not seen or seen.most_common(1)[0][1] < 3:
            seen[owner] += 1
            continue
        group = [e]
        if key := word(e.answer, "credentials", "accessKeyId"):
            taken[key] = group
        out_key = ("visitor", word(e.asked, "roleArn"), owner)
        add(out, out_key, e, "높음", "처음 보는 주인의 GitHub 저장소가 역할을 맡음", f"그때까지는 {clean(seen.most_common(1)[0][0], 60)}의 저장소만 맡던 역할입니다. 신뢰 정책이 저장소를 확인하지 않으면 누구의 작업이든 맡을 수 있습니다.",
            "역할의 활성 세션을 취소하고, 신뢰 정책에 `token.actions.githubusercontent.com:sub`로 내 저장소와 브랜치를 적습니다.", "access")
        taken.setdefault(out_key, group)
    for out_key, group in taken.items():
        if isinstance(out_key, tuple):
            for e in group[1:]:
                out.items[out_key].frames.append(e.no)


def find_bursts(events, out):
    denied, opened = defaultdict(list), defaultdict(list)
    for e in events:
        if e.robot:
            continue
        if DENIED.search(e.error):
            denied[e.who, e.ip].append(e)
        elif e.name in ("GetSecretValue", "GetParameter", "GetParameters", "GetPasswordData") and not e.error:
            opened[e.who, e.ip].append(e)
    for key, group in denied.items():
        if burst([(e.ts, e.name) for e in group], PROBES, SOON):
            for e in group:
                add(out, ("probe", *key), e, "중간", "무엇을 할 수 있는지 더듬어 봄", f"권한이 없는 일 {len({e.name for e in group})}가지를 짧은 시간에 해 봤습니다. 훔친 열쇠로 처음 하는 일과 비슷합니다. 새로 만든 프로그램의 권한이 모자란 것일 수도 있습니다.",
                    WHO + "열쇠를 끄고, 막히지 않은 요청이 무엇이었는지 확인합니다.", "access")
    for key, group in opened.items():
        names = [(e.ts, word(e.asked, "secretId") or word(e.asked, "name") or str(e.no)) for e in group]
        if burst(names, SECRETS, SOON):
            for e in group:
                add(out, ("secrets", *key), e, "중간", "비밀 값을 한꺼번에 읽음", f"짧은 시간에 비밀 값 {len({n for _t, n in names})}개를 읽었습니다. 배포할 때도 이렇게 보일 수 있습니다.",
                    WHO + "읽은 비밀 값을 모두 새로 바꿉니다.", "storage")


def commands(events, findings) -> list[tuple[str, str]]:
    titles = {f.title for f in findings}
    if not titles:
        return []
    frames = {no for f in findings if f.severity != "낮음" for no in f.frames}
    names = dict.fromkeys(name for e in events if e.no in frames for name in ([e.who] if e.kind == "IAMUser" else []) + ([word(e.asked, "userName")] if e.name in ("CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "AttachUserPolicy") else []))
    names = [name for name in names if SAFE_NAME.fullmatch(name)][:10]
    rules = []
    if names:
        rows = []
        for name in names:
            rows += [f"aws iam list-access-keys --user-name={name}", f"aws iam update-access-key --user-name={name} --status Inactive --access-key-id 위에서_본_열쇠_번호"]
        rules.append(("열쇠 끄기", "\n".join(rows)))
    if "기록이나 감시를 끔" in titles:
        rules.append(("기록 다시 켜기", "aws cloudtrail describe-trails\naws cloudtrail start-logging --name 기록_이름"))
    if titles & {"저장소를 누구나 보게 함", "저장소의 공개 막기를 끔"}:
        rules.append(("계정의 모든 저장소에 공개 막기 (홈페이지로 쓰는 저장소도 닫힙니다)", "aws s3control put-public-access-block --account-id 계정_번호 --public-access-block-configuration "
                      "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"))
    return rules


def look_cloud(text: str, name="붙여 넣은 기록") -> Looked:
    events, skipped, truncated = [], 0, len(text) > MAX_TEXT
    for no, item in enumerate(records(text.lstrip("\ufeff")[:MAX_TEXT]), 1):
        if no > MAX_EVENTS:
            truncated = True
            break
        try:
            events.append(read_event(no, item))
        except (ValueError, OverflowError):
            skipped += 1
    if not events:
        raise ValueError("CloudTrail 기록을 찾지 못했습니다. `eventTime`과 `eventName`이 들어 있는 JSON을 넣어 주세요.")
    events.sort(key=lambda e: e.ts)
    out = Findings()
    for find in (find_logins, find_root, find_keys, find_server_keys, find_visitors, find_single, find_shared, find_bursts):
        find(events, out)
    findings = out.sorted()[:200]
    marked = {no for f in findings for no in f.frames}
    story = [(e.at, e.who, e.ip, what(e)) for e in events if e.no in marked][:100]
    count, places, stopped = Counter(), defaultdict(set), Counter()
    for e in events:
        if not e.robot:
            count[e.who] += 1
            places[e.who].add(e.ip)
            stopped[e.who] += bool(e.error)
    people = [(who, n, len(places[who] - {""}), stopped[who]) for who, n in count.most_common(20)]
    levels = Counter(f.severity for f in findings)
    return Looked(name, len(events), f"{events[0].at} ~ {events[-1].at} (UTC)", findings, story, people, commands(events, findings), skipped, truncated,
                  [(level, levels[level]) for level in ("높음", "중간", "낮음")], events)


def is_cloud_log(text: str) -> bool:
    return bool(re.match(r"\ufeff?\s*[\[{]", text)) and bool(LOOKS.search(text[:50_000]))


def as_text(looked) -> str:
    lines = [f"클라우드 활동 기록 보고서: {looked.name}", f"활동 {looked.total}개, {looked.period}", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}" + (f", 주소 {f.actor}" if f.actor else ""), f"   몇 번째 활동: {line_list(f.frames)}",
                  *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   막는 법: {f.fix}", ""]
    if not looked.findings:
        lines += ["알려진 위험한 활동을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    if looked.story:
        lines += ["시간순으로 본 일", *(f"   {at} {who} {ip} {did}" for at, who, ip, did in looked.story), ""]
    for title, rule in looked.rules:
        lines += [f"[{title}]", rule, ""]
    return "\n".join(lines).replace("`", "")


def sample_cloud_log() -> str:
    """연습용 가짜 기록. 새어 나간 열쇠로 들어와 관리자가 되고 기록을 끈다."""
    rows, start = [], datetime(2027, 1, 12, 0, 10, 0, tzinfo=timezone.utc)
    office, thief, key = "192.0.2.15", "203.0.113.88", "AKIAIOSFODNN7EXAMPLE"

    def say(minute, who, ip, source, name, asked=None, answer=None, error="", **more):
        kind = "Root" if who == "root" else "IAMUser"
        identity = {"type": kind, "principalId": "AIDAEXAMPLE", "arn": f"arn:aws:iam::111122223333:{'root' if kind == 'Root' else 'user/' + who}", "accountId": "111122223333"}
        if kind == "IAMUser":
            identity["userName"] = who
        if source != "signin":
            identity["accessKeyId"] = key if who == "uploader" else "ASIAEXAMPLEEXAMPLE00"
        row = {"eventVersion": "1.11", "userIdentity": identity, "eventTime": (start + timedelta(seconds=minute * 60)).strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": f"{source}.amazonaws.com",
               "eventName": name, "awsRegion": "ap-northeast-2", "sourceIPAddress": ip, "userAgent": "aws-cli/2.31.0", **({"errorCode": error} if error else {}),
               "requestParameters": asked, "responseElements": answer, "readOnly": name.startswith(("Get", "List", "Describe")), "eventType": "AwsConsoleSignIn" if source == "signin" else "AwsApiCall", **more}
        rows.append(row)

    say(0, "mina", office, "signin", "ConsoleLogin", None, {"ConsoleLogin": "Success"}, additionalEventData={"MFAUsed": "Yes"})
    for n in range(4):
        say(5 + n * 20, "uploader", "192.0.2.40", "s3", "ListBuckets")
    say(90, "uploader", thief, "sts", "GetCallerIdentity")
    for n, (source, name) in enumerate([("ec2", "DescribeInstances"), ("rds", "DescribeDBInstances"), ("secretsmanager", "ListSecrets"), ("lambda", "ListFunctions20150331"), ("kms", "ListKeys"), ("dynamodb", "ListTables")]):
        say(91 + n * 0.2, "uploader", thief, source, name, error="AccessDenied")
    say(94, "uploader", thief, "iam", "CreateUser", {"userName": "support"}, {"user": {"userName": "support"}})
    say(95, "uploader", thief, "iam", "AttachUserPolicy", {"userName": "support", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
    say(96, "uploader", thief, "iam", "CreateAccessKey", {"userName": "support"}, {"accessKey": {"userName": "support", "accessKeyId": "AKIAI44QH8DHBEXAMPLE", "status": "Active"}})
    say(99, "support", thief, "cloudtrail", "StopLogging", {"name": "shop-trail"})
    say(103, "support", thief, "ec2", "AuthorizeSecurityGroupIngress", {"groupId": "sg-0a1b2c3d", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}})
    say(105, "support", thief, "ec2", "RunInstances", {"instanceType": "g5.12xlarge", "instancesSet": {"items": [{"minCount": 1, "maxCount": 20}]}})
    return json.dumps({"Records": rows}, ensure_ascii=False, indent=1) + "\n"


def register(app):
    @app.route("/logs/cloud", methods=["GET", "POST"])
    def cloud_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_cloud(sample_cloud_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_cloud(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_cloud(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=cloud-report.txt"})
        return render_template("cloud_log.html", looked=looked, error=error, topics=TOPICS, line_list=line_list)

    @app.get("/logs/sample-cloudtrail.json")
    def sample_cloud_file():
        return Response(sample_cloud_log(), content_type="application/json; charset=utf-8", headers={"Content-Disposition": "attachment; filename=sample-cloudtrail.json"})
