"""GitHub와 쿠버네티스의 감사 기록 살펴보기: 누가 저장소를 공개로 바꾸고, 빗장을 풀고, 비밀을 읽고, 컨테이너 안에서 명령을 실행했는지 찾는다.

요청에 담긴 값은 화면에 옮기지 않고, 이름과 권한처럼 정해 둔 것만 꺼내 보인다.
"""

import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

from flask import Response, render_template, request

from lab.cloud_log import part, table, word
from lab.fire_log import within
from lab.log_check import line_list, unpack
from lab.login_log import Reader
from lab.pcap_base import Findings, clean

MAX_TEXT, MAX_EVENTS = 20_000_000, 100_000
SOON, HOUR = 600, 3600
COPIES, DELETED, SECRETS, PROBES, LOCKS = 10, 3, 5, 5, 3
GITHUB = re.compile(r'"action"\s*:\s*"[a-z_]{2,60}\.[a-z_.]{2,90}"')
KUBE = re.compile(r'\\?"apiVersion\\?"\s*:\s*\\?"audit\.k8s\.io/v\d')
ASK = "본인에게 직접 한 일인지 물어봅니다. "

# GitHub: 끄거나 지우면 막아 주던 것이 사라지는 일 → (무엇, 심각도)
LOCK = {
    "protected_branch.destroy": ("브랜치 보호 규칙을 지움", "높음"), "repository_ruleset.destroy": ("저장소 규칙을 지움", "높음"),
    "org.disable_two_factor_requirement": ("2단계 인증을 꼭 쓰게 하던 설정을 끔", "높음"), "org.disable_saml": ("회사 계정 로그인(SAML)을 끔", "높음"),
    "org.disable_oauth_app_restrictions": ("바깥 앱을 승인받게 하던 설정을 끔", "중간"), "environment.remove_protection_rule": ("배포 승인 규칙을 지움", "중간"),
    "personal_access_token.access_restriction_disabled": ("개인 토큰을 막던 설정을 끔", "중간"),
    "secret_scanning.disable": ("비밀 값 찾기를 끔", "중간"), "repository_secret_scanning.disable": ("비밀 값 찾기를 끔", "중간"),
    "repository_secret_scanning_push_protection.disable": ("비밀 값이 든 푸시를 막던 설정을 끔", "중간"),
    "dependabot_alerts.disable": ("취약한 라이브러리 알림을 끔", "낮음"), "repository_vulnerability_alerts.disable": ("취약한 라이브러리 알림을 끔", "낮음"),
}
WORKLOADS = {"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs", "replicationcontrollers"}
OPEN_PATHS = re.compile(r"/(?:healthz|livez|readyz|version|openid/|\.well-known/)|/api/v1/namespaces/kube-public/configmaps/cluster-info(?:$|\?)")
EVERYONE = {"system:anonymous", "system:unauthenticated", "system:authenticated"}
RISKY_PATH = re.compile(r"/|/(?:etc|root|proc|home|var|var/run|run|var/lib|var/lib/(?:kubelet|docker|containerd)(?:/.*)?|(?:var/)?run/(?:docker|containerd|crio)(?:/.*|\.sock))/?|/etc/kubernetes(?:/.*)?")
STRONG = {"cluster-admin", "admin", "edit"}


@dataclass
class Event:
    no: int
    ts: float
    at: str
    who: str
    ip: str
    action: str  # GitHub는 repo.access, 쿠버네티스는 create pods/exec
    place: str  # 저장소나 네임스페이스
    failed: bool
    raw: dict = field(repr=False)


@dataclass
class Looked:
    name: str
    place: str
    period: str
    findings: list
    counts: list
    people: list  # (누가, 일, 주소, 거절)
    story: list
    events: list = field(default_factory=list, repr=False)
    skipped: int = 0
    truncated: bool = False
    notes: list = field(default_factory=list)
    dated: bool = True


def records(text):
    """JSON 한 덩어리(배열, EventList, `aws logs filter-log-events`의 결과)나 줄마다 하나인 JSON."""
    try:
        piles = [json.loads(text)]
    except (ValueError, RecursionError):
        piles = (load(row) for row in text.splitlines() if row.strip())
    for pile in piles:
        rows = pile if isinstance(pile, list) else next((pile[name] for name in ("items", "events") if isinstance(part(pile, name), list)), [pile])
        for row in rows:
            yield load(row["message"]) if isinstance(part(row, "message"), str) else row


def load(text):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def tables(value):
    """목록 안의 표만. 모양이 틀린 기록에서는 빈 목록."""
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def stamp(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def read_github(no, item):
    action, when = word(item, "action"), part(item, "@timestamp") or part(item, "created_at")
    if not re.fullmatch(r"[a-z_]{2,60}\.[a-z_.]{2,90}", action):
        raise ValueError
    ts = when / 1000 if isinstance(when, (int, float)) else Reader().time(str(when or "x"))
    return Event(no, ts, stamp(ts), clean(word(item, "actor") or "알 수 없음", 64), address(word(item, "actor_ip")), action, clean(word(item, "repo") or word(item, "org"), 120), False, item)


def read_kube(no, item):
    if not word(item, "auditID") or not word(item, "verb"):
        raise ValueError
    ts = Reader().time(word(item, "requestReceivedTimestamp") or word(item, "stageTimestamp") or "x")
    target = table(part(item, "objectRef"))
    kind = word(target, "resource") + ("/" + word(target, "subresource") if word(target, "subresource") else "")
    ips = part(item, "sourceIPs")
    code = part(item, "responseStatus", "code")
    return Event(no, ts, stamp(ts), clean(word(item, "user", "username") or "알 수 없음", 120), address(str(ips[0])) if isinstance(ips, list) and ips else "",
                 clean(f"{word(item, 'verb')} {kind or urlsplit(word(item, 'requestURI')).path}", 100), clean(word(target, "namespace"), 63), isinstance(code, int) and code >= 400, item)


def what(e):
    """시간순 표에 적을 한 줄. 요청에 담긴 값은 넣지 않는다."""
    name = word(e.raw, "objectRef", "name")
    return " ".join(filter(None, (e.action, clean(name, 80), f"({e.place})" if e.place else "", "거절됨" if e.failed else "")))


def add(out, key, e, level, title, why, fix, proof="", spread=False):
    return out.add(key, e.no, f"{e.at} {proof or what(e)}", severity=level, title=title, where=e.who + (f" · {e.place}" if e.place and not spread else ""), why=why, fix=fix, filter="", deep="", actor=e.ip)


def many(events, need, value, window=SOON):
    """window초 안에 서로 다른 값이 need개 이상 몰린 자리의 일들."""
    start, seen, best = 0, Counter(), []
    for n, e in enumerate(events):
        seen[value(e)] += 1
        while e.ts - events[start].ts > window:
            old = value(events[start])
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            start += 1
        if len(seen) >= need and n + 1 - start > len(best):
            best = events[start:n + 1]
    return best


def by_person(events):
    groups = defaultdict(list)
    for e in events:
        groups[e.who].append(e)
    return groups.items()


# ---- GitHub ----

def look_github(events, out):
    unlocked = defaultdict(list)
    for e in events:
        done = one_github(e, out)
        if done:
            unlocked[e.who].append((e, done))
    for who, rows in unlocked.items():
        kinds = {id(e): done for e, done in rows}
        close = many([e for e, _done in rows], LOCKS, lambda e: kinds[id(e)], HOUR)
        for e in close:
            add(out, ("chain", who), e, "높음", "한 계정이 짧은 시간에 여러 빗장을 풂", f"한 시간 안에 서로 다른 위험한 일 {len({kinds[id(x)] for x in close})}가지를 했습니다. 하나씩은 평소에도 하는 일이지만, 뺏긴 계정은 이렇게 몰아서 합니다.",
                ASK + "아니라면 그 계정의 세션과 토큰을 모두 끊고 비밀번호와 2단계 인증을 새로 한 뒤, 아래의 일을 하나씩 되돌립니다.", f"{kinds[id(e)]} ({e.place})", spread=True)
    for who, rows in by_person([e for e in events if e.action in ("git.clone", "repo.download_zip")]):
        for e in many(rows, COPIES, lambda e: e.place):
            add(out, ("copies", who), e, "높음", "저장소를 한꺼번에 내려받음", f"10분 안에 서로 다른 저장소 {COPIES}개 이상을 가져갔습니다. 백업 프로그램도 이렇게 보이므로 그 계정이 무엇인지 먼저 확인합니다.",
                "모르는 일이면 그 계정의 토큰을 끊고, 내려받은 저장소에 적힌 비밀 값을 모두 새로 만듭니다. 코드가 나간 것은 되돌릴 수 없습니다.", spread=True)
    for who, rows in by_person([e for e in events if e.action == "repo.destroy"]):
        for e in many(rows, DELETED, lambda e: e.place, HOUR):
            add(out, ("destroyed", who), e, "높음", "저장소를 여럿 지움", "한 시간 안에 저장소를 세 개 이상 지웠습니다.", ASK + "지운 저장소는 90일 안에 조직 설정의 Deleted repositories에서 되살릴 수 있습니다. 포크가 있던 저장소는 안 될 수도 있습니다.", spread=True)


def one_github(e, out):
    """활동 하나로 알 수 있는 것. 빗장을 푸는 일이면 그 이름을 돌려준다."""
    raw, act = e.raw, e.action
    yes = lambda name: str(part(raw, name)).lower() == "true"  # noqa: E731
    if act in ("repo.access", "repo.create") and word(raw, "visibility") == "public":
        opened = act == "repo.access"
        add(out, ("public", e.who, e.place), e, "높음" if opened else "낮음", "저장소를 공개로 바꿈" if opened else "공개 저장소를 새로 만듦", "공개된 순간부터 누구나 지금까지의 커밋을 모두 볼 수 있습니다. 새 공개 저장소에서 비밀 값을 찾는 프로그램이 늘 돌고 있습니다.",
            "뜻한 일이 아니면 비공개로 되돌리고, 커밋 기록 어디에든 있던 비밀 값은 이미 나간 것으로 보고 새로 만듭니다. 조직 설정에서 공개로 바꾸는 권한을 소유자에게만 줍니다.")
        return "저장소를 공개로 바꿈" if opened else ""
    if act in LOCK:
        title, level = LOCK[act]
        add(out, ("lock", act, e.who, e.place), e, level, title, "실수나 뺏긴 계정을 막아 주던 것이 사라졌습니다. 이 뒤에 올라간 코드와 새로 들어온 사람을 함께 봐야 합니다.", ASK + "설정을 되돌리고, 꺼져 있던 동안 들어온 커밋을 확인합니다.")
        return title
    if act == "protected_branch.policy_override":
        add(out, ("override", e.who, e.place), e, "중간", "보호 규칙을 건너뛰고 올림", "관리자 권한으로 검토나 검사를 거치지 않고 올렸습니다. 급한 수정일 수도 있습니다.", "그때 올라간 커밋을 읽어 봅니다. 관리자도 규칙을 지키게 하려면 규칙의 예외 목록을 비웁니다.")
        return "보호 규칙을 건너뜀"
    if act == "public_key.create" and word(raw, "repo"):
        writes = str(part(raw, "read_only")).lower() == "false"
        add(out, ("key", e.who, e.place), e, "중간" if writes else "낮음", "저장소에 새 배포 키를 넣음", ("쓰기까지 되는 키입니다. " if writes else "") + "배포 키는 사람 계정과 따로 살아 있어, 계정을 되찾아도 이 키로 계속 들어올 수 있습니다.",
            "저장소 설정의 Deploy keys에서 모르는 키를 지웁니다. 읽기만 필요하면 쓰기를 끕니다.", f"배포 키 추가, {'쓰기 가능' if writes else '읽기 전용이거나 적혀 있지 않음'} ({e.place})")
        return "배포 키를 넣음"
    if act in ("org.update_member", "org.add_member", "org.invite_member") and word(raw, "permission") in ("admin", "owner"):
        add(out, ("owner", e.who, word(raw, "user")), e, "높음", "조직의 소유자를 늘림", "소유자는 저장소를 모두 보고 지울 수 있으며 기록과 결제도 다룹니다.", ASK + "아니라면 권한을 내리고, 그 사람이 한 일을 이 기록에서 다시 찾습니다.",
            f"{clean(word(raw, 'user') or '누군가', 64)} 계정이 소유자가 됨")
        return "소유자를 늘림"
    if act in ("repo.add_member", "org.add_outside_collaborator"):
        strong = word(raw, "permission") in ("admin", "maintain")
        add(out, ("guest", e.who, e.place), e, "중간" if strong else "낮음", "저장소에 사람을 넣음", "바깥 사람이나 다른 계정이 이 저장소를 보고 고칠 수 있게 됐습니다.", "아는 사람인지, 그만한 권한이 필요한지 확인합니다.", f"{clean(word(raw, 'user') or '누군가', 64)} 계정 추가 ({e.place})")
        return "사람을 넣음"
    if act in ("org.register_self_hosted_runner", "repo.register_self_hosted_runner", "repo.configure_self_hosted_jit_runner"):
        shared = yes("public_repo")
        add(out, ("runner", e.who, e.place), e, "높음" if shared else "낮음", "자기 컴퓨터를 실행기로 붙임", ("공개 저장소에 붙이면 모르는 사람의 풀 리퀘스트가 그 컴퓨터에서 코드를 실행할 수 있습니다. " if shared else "") + "실행기가 된 컴퓨터는 워크플로에 적힌 명령을 그대로 실행하고, 그때 건네는 비밀 값도 봅니다.",
            "아는 컴퓨터인지 확인하고, 공개 저장소에서는 GitHub가 빌려주는 실행기를 씁니다.")
        return "실행기를 붙임"
    if act in ("hook.create", "hook.config_changed"):
        add(out, ("hook", e.who, e.place), e, "낮음", "웹훅을 넣거나 바꿈", "저장소에서 일어난 일이 정한 주소로 계속 나갑니다.", "받는 주소가 우리 것인지 확인합니다.")
        return "웹훅을 넣음"
    if act in ("personal_access_token.access_granted", "integration_installation.create", "org.oauth_app_access_approved"):
        everything = word(raw, "repository_selection") == "all"
        token = act.startswith("personal")
        add(out, ("app", act, e.who), e, "중간" if everything else "낮음", "새 토큰이 조직에 들어옴" if token else "새 앱이 조직에 들어옴", ("모든 저장소에 닿습니다. " if everything else "") + "비밀번호를 바꿔도 이것은 그대로 남습니다.", "모르는 것이면 끊고, 필요한 저장소만 고르게 합니다.")
        return "토큰이나 앱을 들임"
    if act == "secret_scanning_push_protection.bypass":
        add(out, ("bypass", e.who, e.place), e, "중간", "비밀 값이라는 경고를 넘기고 올림", "GitHub가 비밀 값을 알아보고 막았지만 그대로 올렸습니다.", "그 값을 새로 만들고, 코드에서는 환경 변수나 비밀 값 저장소를 씁니다. 커밋을 지우는 것만으로는 되돌릴 수 없습니다.")
        return "비밀 값을 올림"
    if act in ("org.recovery_codes_viewed", "org.recovery_codes_downloaded", "org.recovery_codes_printed", "org.recovery_code_used"):
        add(out, ("recovery", e.who), e, "중간", "조직의 복구 코드를 꺼내 봄", "복구 코드가 있으면 회사 계정 로그인을 거치지 않고 들어올 수 있습니다.", ASK + "아니라면 복구 코드를 새로 만듭니다.")
        return "복구 코드를 봄"
    if act == "workflows.delete_workflow_run":
        add(out, ("erased", e.who, e.place), e, "낮음", "워크플로를 실행한 기록을 지움", "무엇을 실행했는지 볼 수 없게 됐습니다. 정리일 수도, 흔적을 지운 것일 수도 있습니다.", ASK + "감사 기록에 남은 시각으로 그때의 커밋을 찾습니다.")
        return "실행 기록을 지움"
    return ""


# ---- 쿠버네티스 ----

def robot(e):
    """클러스터가 스스로 하는 일. kube-system의 일꾼은 비밀과 파드를 늘 다루지만, 바깥 주소에서 했다면 그 열쇠를 가져간 사람이다."""
    if e.who.startswith("system:serviceaccount:kube-system:"):
        return within(e.ip) is not False
    return e.who.startswith(("system:node:", "system:kube-", "system:apiserver", "system:bootstrap"))


def look_kube(events, out):
    mine = [e for e in events if not robot(e)]
    for e in mine:
        if e.who == "system:anonymous" or not e.who:
            find_nameless(e, out)
        if not e.failed:
            one_kube(e, out)
        elif e.action.endswith(("/exec", "/attach")) and part(e.raw, "responseStatus", "code") == 403:
            add(out, ("noexec", e.who), e, "낮음", "컨테이너 안으로 들어가려다 막힘", "권한이 없어 거절됐습니다.", "누가 왜 하려 했는지 확인합니다.")
    for who, rows in by_person(mine):
        bot = who.startswith("system:serviceaccount:")
        for e in many([e for e in rows if e.failed and part(e.raw, "responseStatus", "code") == 403], PROBES, lambda e: e.action):
            add(out, ("probe", who), e, "중간", "할 수 있는 일을 더듬어 봄", f"10분 안에 서로 다른 일 {PROBES}가지 이상을 하려다 거절당했습니다. 훔친 열쇠를 손에 넣은 사람이 가장 먼저 하는 일입니다.", "그 열쇠가 어디에 있었는지 찾고, 새로 만듭니다.", spread=True)
        for e in many([e for e in rows if not e.failed and e.action == "get secrets"], SECRETS, lambda e: (e.place, word(e.raw, "objectRef", "name"))):
            add(out, ("secrets", who), e, "높음" if bot else "중간", "비밀을 여럿 읽음", f"10분 안에 서로 다른 비밀 {SECRETS}개 이상을 읽었습니다.", "읽힌 비밀은 모두 새로 만듭니다. 앱마다 쓰는 비밀 하나만 `resourceNames`로 허락합니다.", spread=True)
        outside = [e for e in rows if bot and e.ip and within(e.ip) is False]
        for e in outside:
            add(out, ("carried", who, e.ip), e, "높음" if any(not x.failed for x in outside) else "중간", "파드의 열쇠를 클러스터 바깥에서 씀", "서비스 계정의 토큰은 파드 안의 파일로 놓입니다. 바깥 주소에서 쓰였다면 누군가 꺼내 갔거나, 배포 프로그램이 이 계정을 쓰는 것입니다.",
                "배포 프로그램의 주소가 아니면 서비스 계정을 지웠다 다시 만들어 토큰을 못 쓰게 하고, 그 파드에 어떻게 들어왔는지 조사합니다. API가 필요 없는 파드는 `automountServiceAccountToken: false`로 둡니다.", spread=True)


def find_nameless(e, out):
    path = word(e.raw, "requestURI")
    if OPEN_PATHS.match(path):
        return
    if e.failed:
        add(out, ("knock", e.ip), e, "낮음", "이름을 밝히지 않은 요청이 막힘", "클러스터의 API에 누구인지 밝히지 않고 말을 걸었습니다. 인터넷에 열려 있으면 늘 찾아옵니다.", "API 서버에 닿을 수 있는 주소를 회사와 배포 서버로 좁힙니다.")
        return
    add(out, ("nameless", e.ip), e, "높음", "이름을 밝히지 않은 요청이 통과함", "로그인 없이 클러스터를 다룰 수 있습니다. `system:anonymous`나 `system:unauthenticated`에 권한을 준 연결이 있습니다.",
        "`kubectl get clusterrolebindings,rolebindings -A -o wide`에서 두 이름을 찾아 연결을 지우고, API 서버의 주소를 좁힙니다. 그동안 만들어진 파드, 계정, 비밀을 모두 확인합니다.")


def one_kube(e, out):
    raw, (verb, _, kind) = e.raw, e.action.partition(" ")
    body, bot = table(part(raw, "requestObject")), e.who.startswith("system:serviceaccount:")
    name = clean(word(raw, "objectRef", "name") or word(body, "metadata", "name"), 80)
    if kind == "secrets" and verb in ("list", "watch"):
        level = ("높음" if bot or e.who == "system:anonymous" else "중간") if not e.place else "중간" if bot else "낮음"
        add(out, ("list", e.who), e, level, "클러스터의 비밀을 모두 읽음" if not e.place else "네임스페이스의 비밀을 모두 읽음", "비밀의 목록을 얻으면 값도 함께 옵니다. 데이터베이스 비밀번호와 다른 서비스 계정의 토큰이 들어 있습니다.",
            "앱이라면 `secrets`의 `list`와 `watch` 권한을 빼고 쓰는 비밀 하나만 허락합니다. 모르는 일이면 비밀을 모두 새로 만듭니다. 헬름이나 배포 프로그램은 원래 이렇게 합니다.")
    if kind in ("pods/exec", "pods/attach"):
        run = parse_qs(urlsplit(word(raw, "requestURI")).query).get("command", [])
        proof = f"{name} ({e.place})" + (f"에서 {clean(run[0], 60)} 실행" + (f", 인자 {len(run) - 1}개(가림)" if len(run) > 1 else "") if run else "")
        add(out, ("exec", e.who, e.place), e, "높음" if bot or e.who == "system:anonymous" else "중간", "컨테이너 안에서 명령을 실행함", ("프로그램이 쓰는 계정이 했습니다. 앱이 다른 파드에 들어갈 까닭은 거의 없습니다. " if bot else "사람이 고치러 들어간 것일 수 있습니다. ") + "들어간 뒤에 친 글자는 이 기록에 남지 않습니다.",
            ASK * (not bot) + "`pods/exec` 권한을 꼭 필요한 사람에게만 줍니다. 모르는 일이면 그 파드를 남겨 둔 채 네트워크에서 떼고 조사합니다.", proof)
    if kind == "nodes/proxy":
        add(out, ("node", e.who), e, "중간", "노드의 창구를 직접 부름", "`nodes/proxy`로는 그 노드의 모든 파드에 명령을 내릴 수 있고, 그 명령은 이 기록에 `exec`로 남지 않습니다.", "감시 프로그램에 준 것이면 `nodes/metrics`만 허락합니다.")
    if verb in ("create", "update", "patch") and kind in WORKLOADS and (why := escapes(body)):
        add(out, ("escape", e.who, e.place, name), e, "높음", "노드를 차지할 수 있는 파드를 만듦", f"{', '.join(why)}. 컨테이너를 벗어나 그 노드와 노드에 있는 다른 파드까지 다룰 수 있습니다.",
            "네트워크나 저장 장치 프로그램이 아니면 지우고, 그 노드를 새로 만듭니다. 네임스페이스에 `pod-security.kubernetes.io/enforce: baseline`을 붙이면 이런 파드가 만들어지지 않습니다.", f"{kind} {name} ({e.place})")
    if verb in ("create", "update", "patch") and kind in ("clusterrolebindings", "rolebindings"):
        find_binding(e, kind, body, name, out)
    if verb in ("create", "update", "patch") and kind in ("clusterroles", "roles") and any("*" in str(rule.get("verbs")) and "*" in str(rule.get("resources")).replace("/*", "") for rule in tables(part(body, "rules"))):
        add(out, ("star", e.who, name), e, "중간", "무엇이든 할 수 있는 역할을 만듦", "`*`로 모든 자원에 모든 일을 허락했습니다. 이름만 다른 관리자입니다.", "쓰는 자원과 동작만 적습니다.", f"{kind} {name}")
    if verb == "create" and kind == "serviceaccounts/token":
        add(out, ("token", e.who), e, "중간", "서비스 계정의 토큰을 손으로 만듦", "만든 토큰은 정한 시간이 지날 때까지 클러스터 어디서나 쓸 수 있습니다.", ASK * (not bot) + "모르는 일이면 그 서비스 계정을 지웠다 다시 만듭니다.", f"{name} ({e.place})")
    if verb in ("delete", "deletecollection") and kind == "events":
        add(out, ("erased", e.who), e, "중간", "클러스터에서 일어난 일의 목록을 지움", "`events`는 저절로 사라지므로 손으로 지울 일이 거의 없습니다. 흔적을 지우는 사람이 합니다.", "이 감사 기록에서 같은 계정이 앞서 한 일을 봅니다.")
    if part(raw, "impersonatedUser"):
        other, groups = word(raw, "impersonatedUser", "username"), part(raw, "impersonatedUser", "groups")
        add(out, ("mask", e.who, other), e, "높음" if isinstance(groups, list) and "system:masters" in groups else "낮음", "다른 계정인 것처럼 일함", "`--as`로 다른 계정의 권한을 빌렸습니다. 기록을 읽을 때 진짜로 한 사람은 앞의 계정입니다.", "`impersonate` 권한을 관리 도구에만 줍니다.", f"{clean(other, 80)} 계정으로 {e.action}")


def find_binding(e, kind, body, name, out):
    role = clean(word(body, "roleRef", "name"), 80)
    people = [clean(word(who, "name"), 80) for who in tables(part(body, "subjects"))]
    everyone = [who for who in people if who in EVERYONE or who == "system:serviceaccounts"]
    if everyone:
        add(out, ("everyone", e.who, name), e, "높음", "모두에게 권한을 줌", "로그인하지 않은 사람이나 모든 계정에게 권한을 주는 연결입니다. API에 닿기만 하면 쓸 수 있습니다.", "연결을 지우고 필요한 계정 하나에만 줍니다.", f"{', '.join(everyone)} → {role}")
    elif role == "cluster-admin" or role in STRONG and kind == "clusterrolebindings":
        add(out, ("admin", e.who, name), e, "높음" if role == "cluster-admin" else "중간", "클러스터 전체를 다루는 권한을 줌" if kind == "clusterrolebindings" else "네임스페이스의 모든 권한을 줌", "이 계정의 열쇠 하나가 새면 비밀까지 모두 넘어갑니다. 침입한 사람이 다시 들어올 길로 만들기도 합니다.",
            ASK + "필요한 네임스페이스와 자원만 적은 역할로 바꿉니다.", f"{', '.join(people[:3]) or '적혀 있지 않음'} → {role}")


def escapes(body):
    """컨테이너를 벗어나게 하는 설정. 파드의 모양은 요청의 깊은 곳에 있다."""
    spec = table(part(body, "spec"))
    for _ in range(3):
        inner = part(spec, "jobTemplate", "spec") or part(spec, "template", "spec")
        spec = inner if isinstance(inner, dict) else spec
    found = [text for key, text in (("hostPID", "노드의 프로세스를 봄(hostPID)"), ("hostNetwork", "노드의 네트워크를 씀(hostNetwork)"), ("hostIPC", "노드의 메모리를 나눠 씀(hostIPC)")) if spec.get(key) is True]
    boxes = [box for key in ("containers", "initContainers", "ephemeralContainers") for box in tables(spec.get(key))]
    if any(part(box, "securityContext", "privileged") is True for box in boxes):
        found.insert(0, "특권 컨테이너(privileged)")
    paths = [word(volume, "hostPath", "path") for volume in tables(spec.get("volumes")) if part(volume, "hostPath")]
    found += [f"노드의 폴더를 붙임({clean(path, 60)})" for path in paths if RISKY_PATH.fullmatch(path)]
    return found if found != ["노드의 네트워크를 씀(hostNetwork)"] else []


# ---- 모으기 ----

def is_audit_log(text):
    head = text[:60_000]
    if not re.match(r"\ufeff?\s*[\[{]", head):
        return False
    return bool(KUBE.search(head) and "auditID" in head or GITHUB.search(head) and '"actor"' in head and re.search(r'"(?:@timestamp|created_at)"', head))


def look_audit(text, name="붙여 넣은 기록"):
    text = text.lstrip("\ufeff")
    truncated, events, skipped, seen = len(text) > MAX_TEXT, [], 0, set()
    kube = bool(KUBE.search(text[:200_000]))
    for no, item in enumerate(records(text[:MAX_TEXT]), 1):
        if no > MAX_EVENTS:
            truncated = True
            break
        try:
            e = (read_kube if kube else read_github)(no, item)
        except (ValueError, OverflowError, OSError, TypeError, IndexError):
            skipped += 1
            continue
        same = word(item, "auditID") if kube else word(item, "_document_id")
        if same and same in seen:
            continue  # 쿠버네티스는 요청 하나를 시작과 끝에 한 번씩 적기도 한다
        seen.add(same)
        events.append(e)
    if not events:
        raise ValueError("감사 기록을 찾지 못했습니다. GitHub 조직의 Audit log에서 JSON으로 내려받은 파일이나, 쿠버네티스 API 서버가 `--audit-log-path`에 남긴 파일을 넣어 주세요.")
    events.sort(key=lambda e: (e.ts, e.no))
    out = Findings()
    (look_kube if kube else look_github)(events, out)
    findings = out.sorted()[:200]
    marked = {no for f in findings for no in f.frames}
    busy, places, denied = Counter(), defaultdict(set), Counter()
    for e in events:
        busy[e.who] += 1
        places[e.who].add(e.ip)
        denied[e.who] += e.failed
    looked = Looked(name, "쿠버네티스" if kube else "GitHub", f"{events[0].at} ~ {events[-1].at} (UTC)", findings, [("활동", len(events)), ("계정", len(busy)), *([("거절", sum(denied.values()))] if kube else [])],
                    [(who, n, len(places[who] - {""}), denied[who]) for who, n in busy.most_common(20)], [(e.at, e.who, e.ip, what(e)) for e in events if e.no in marked][:100], events, skipped, truncated)
    if kube:
        if not any(part(e.raw, "requestObject") for e in events):
            looked.notes.append("요청의 내용이 없는 기록(`Metadata` 단계)이라, 특권 파드를 만들었는지와 누구에게 어떤 권한을 줬는지는 알 수 없습니다. `pods`와 권한 연결은 `Request` 단계로 남기면 보입니다. 비밀은 값이 기록에 남으므로 `Metadata`로 둡니다.")
        if not any(e.action.endswith("secrets") for e in events):
            looked.notes.append("비밀을 다룬 기록이 하나도 없습니다. 아무도 읽지 않았을 수도, 감사 정책이 적지 않는 것일 수도 있습니다.")
    else:
        if not any(e.ip for e in events):
            looked.notes.append("주소가 적혀 있지 않습니다. 조직 설정에서 감사 기록에 주소를 보이게 켜야 어디서 한 일인지 알 수 있습니다.")
        if not any(e.action.startswith("git.") for e in events):
            looked.notes.append("코드를 내려받거나 올린 일(`git.clone`, `git.push`)이 없습니다. 이 일은 웹 화면에 보이지 않고 7일만 남으므로, 필요하면 Git events를 따로 내려받습니다.")
    return looked


def as_text(looked):
    lines = [f"감사 기록 보고서: {looked.name}", f"{looked.place}, {looked.period}", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}" + (f", 주소 {f.actor}" if f.actor else ""), f"   몇 번째 활동: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    if not looked.findings:
        lines += ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    if looked.story:
        lines += ["시간순으로 본 일", *(f"   {at} {who} {ip} {did}" for at, who, ip, did in looked.story), ""]
    return "\n".join([*lines, *looked.notes]).replace("`", "")


# ---- 연습용 기록 ----

def github_row(at, who, ip, action, repo="", **more):
    ms = int(datetime.fromisoformat(at + "+00:00").timestamp() * 1000)
    return json.dumps({"@timestamp": ms, "action": action, "actor": who, "actor_ip": ip, "created_at": ms, "org": "shop-example", **({"repo": f"shop-example/{repo}"} if repo else {}), **more}, ensure_ascii=False)


def kube_row(at, who, ip, verb, resource, namespace="", name="", code=200, body=None, command=(), **more):
    kind, _, sub = resource.partition("/")
    number = sum(map(ord, at + who + verb + resource + name + namespace)) * 7919 % 0xffffffff
    query = "?" + "&".join(f"command={c}" for c in command) if command else ""
    path = "/api/v1" + (f"/namespaces/{namespace}" if namespace else "") + f"/{kind}" + (f"/{name}" if name else "") + (f"/{sub}" if sub else "") + query
    return json.dumps({"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Request" if body else "Metadata", "auditID": f"{number:08x}-0000-4000-8000-{len(at + who + name):012x}", "stage": "ResponseComplete", "requestURI": path, "verb": verb,
                       "user": {"username": who}, "sourceIPs": [ip], "userAgent": "kubectl/v1.38.0", "objectRef": {"resource": kind, **({"namespace": namespace} if namespace else {}), **({"name": name} if name else {}), "apiVersion": "v1", **({"subresource": sub} if sub else {})},
                       "responseStatus": {"code": code}, **({"requestObject": body} if body else {}), "requestReceivedTimestamp": f"{at}.000000Z", "stageTimestamp": f"{at}.004000Z", **more}, ensure_ascii=False)


def sample_github_log():
    office, thief = "192.0.2.15", "203.0.113.88"
    rows = [github_row("2027-01-12T01:10:00", "mina", office, "repo.create", "notes", visibility="private"), github_row("2027-01-12T02:00:00", "jun", office, "team.add_member", user="hana"),
            github_row("2027-01-13T17:02:11", "jun", thief, "personal_access_token.access_granted", repository_selection="all")]
    rows += [github_row(f"2027-01-13T17:0{4 + n // 6}:{n % 6}5", "jun", thief, "git.clone", f"app-{n + 1}", transport_protocol_name="http") for n in range(12)]
    rows += [github_row("2027-01-13T17:09:40", "jun", thief, "protected_branch.destroy", "shop", name="main"), github_row("2027-01-13T17:11:02", "jun", thief, "public_key.create", "shop", read_only="false", title="deploy"),
             github_row("2027-01-13T17:15:30", "jun", thief, "repo.access", "shop-config", visibility="public", previous_visibility="private")]
    return "\n".join(rows) + "\n"


def sample_kube_log():
    web, thief, day = "system:serviceaccount:shop:web", "203.0.113.88", "2027-01-14T16"
    pod = {"metadata": {"name": "node-shell"}, "spec": {"hostPID": True, "containers": [{"name": "a", "image": "alpine", "securityContext": {"privileged": True}}], "volumes": [{"name": "r", "hostPath": {"path": "/"}}]}}
    bind = {"metadata": {"name": "metrics-reader"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": [{"kind": "ServiceAccount", "name": "backup", "namespace": "kube-system"}]}
    rows = [kube_row("2027-01-14T01:05:00", "mina", "192.0.2.15", "patch", "deployments", "shop", "web", body={"spec": {"template": {"spec": {"containers": [{"name": "web", "image": "shop:41"}]}}}}),
            kube_row("2027-01-14T01:06:00", "system:serviceaccount:kube-system:deployment-controller", "10.0.0.5", "create", "replicasets", "shop", "web-41")]
    rows += [kube_row(f"{day}:20:{n * 4:02d}", web, thief, "list", kind, "", code=403) for n, kind in enumerate(("nodes", "namespaces", "deployments", "configmaps", "services", "daemonsets"))]
    rows += [kube_row(f"{day}:22:10", web, thief, "list", "secrets", "shop"), kube_row(f"{day}:24:30", web, thief, "create", "pods/exec", "shop", "db-0", 101, command=("sh", "-c", "id")),
             kube_row(f"{day}:29:00", web, thief, "create", "pods", "shop", "node-shell", 201, pod), kube_row(f"{day}:35:12", "system:serviceaccount:kube-system:backup", thief, "create", "clusterrolebindings", "", "metrics-reader", 201, bind),
             kube_row(f"{day}:41:00", web, thief, "deletecollection", "events", "shop")]
    return "\n".join(rows) + "\n"


def register(app):
    @app.route("/logs/audit", methods=["GET", "POST"])
    def audit_log():
        looked = error = None
        if request.method == "POST":
            upload, sample = request.files.get("file"), request.form.get("sample")
            try:
                if sample:
                    looked = look_audit(sample_kube_log() if sample == "kube" else sample_github_log(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_audit(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_audit(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=audit-report.txt"})
        return render_template("audit_log.html", looked=looked, error=error, line_list=line_list)
