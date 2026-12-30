"""GitHub 저장소 설정 살펴보기: `gh api`로 받은 JSON에서 지키지 않는 가지, 넓은 자동 토큰, 쓰기 되는 배포 열쇠, 약한 웹훅을 찾는다.

모양은 GitHub이 공개한 REST API 설명서(2026-12-26)의 예와 이 실습 저장소에서 받은 일부 답으로 맞추었다. 열쇠, 웹훅, Actions 설정은 진짜 저장소의 답으로 확인하지 못했다.
"""

import json
import re
from dataclasses import dataclass
from datetime import date

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.unit_tool import covered

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
MAX_TEXT, MAX_DOCS, MAX_ITEMS = 2_000_000, 400, 300
COMMAND = """\
R=내아이디/저장소
B=$(gh api repos/$R --jq .default_branch)
{
  for p in "" /branches/$B/protection /rules/branches/$B /actions/permissions /actions/permissions/workflow \\
    /actions/permissions/fork-pr-contributor-approval /actions/runners "/actions/secrets?per_page=100" \\
    "/keys?per_page=100" "/hooks?per_page=100" "/collaborators?affiliation=direct&per_page=100" /environments
  do gh api "repos/$R$p"; echo; done
  gh api "repos/$R/rulesets" --jq '.[].id' | while read -r i; do gh api "repos/$R/rulesets/$i"; echo; done
} > settings.txt"""
GOOD = """\
# 합치기 전에 한 사람이 보고, 강제 푸시와 지우기를 막는 규칙 (저장소의 Settings > Rules)
gh api -X POST repos/내아이디/저장소/rulesets --input - <<'JSON'
{
  "name": "main 지키기", "target": "branch", "enforcement": "active",
  "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "pull_request", "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": true,
      "require_code_owner_review": false, "require_last_push_approval": true, "required_review_thread_resolution": false}}
  ]
}
JSON

# 자동 토큰은 읽기만
gh api -X PUT repos/내아이디/저장소/actions/permissions/workflow \\
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false"""
COLOR = re.compile(r"\x1b\[[0-9;]{0,20}m")
LONG_KEYS = re.compile(r"(?i)aws_(?:secret_)?access_key\w*|azure_(?:credentials|client_secret)\w*|gcp_\w*(?:key|credentials)\w*|google_(?:application_)?credentials\w*|(?:npm|pypi|rubygems|nuget)_\w*(?:token|key|password)\w*")
REAL = re.compile(r"(?i)prod|live|release|운영|배포")


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list


def docs_of(text):
    """이어 붙은 JSON을 하나씩. 사이에 낀 글(`gh: Not Found (HTTP 404)`)은 건너뛴다."""
    reader, at, found, tries = json.JSONDecoder(), 0, [], 0
    while len(found) < MAX_DOCS and tries < 2000 and (m := re.compile(r"[\[{]").search(text, at)):
        tries += 1
        try:
            doc, at = reader.raw_decode(text, m.start())
        except (ValueError, RecursionError):
            line = text.find("\n", m.start())
            if line < 0:
                break
            at = line + 1
            continue
        found.append(doc)
    return found


def kind_of(doc):
    """어느 주소의 답인지 모양으로 안다."""
    if isinstance(doc, list):
        first = next((d for d in doc if isinstance(d, dict)), None)
        if first is None:
            return ""
        return ("keys" if {"read_only", "key"} <= first.keys() else "hooks" if {"config", "events"} <= first.keys() else "people" if "permissions" in first and "login" in first else "rules" if "type" in first and "ruleset_id" in first else
                "rulesets" if "enforcement" in first else "branches" if "protected" in first else "")
    if not isinstance(doc, dict):
        return ""
    return ("repo" if {"full_name", "default_branch"} <= doc.keys() else "error" if "message" in doc and "documentation_url" in doc else "ruleset" if "enforcement" in doc and "target" in doc else
            "protection" if {"enforce_admins", "allow_force_pushes", "required_pull_request_reviews"} & doc.keys() else "actions" if "allowed_actions" in doc or doc.keys() == {"enabled"} and doc["enabled"] is False else "token" if "default_workflow_permissions" in doc else
            "fork" if "approval_policy" in doc else "runners" if "runners" in doc else "secrets" if "secrets" in doc else "environments" if "environments" in doc else "")


def table(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return [v for v in value if isinstance(v, dict)][:MAX_ITEMS] if isinstance(value, list) else []


def on(value):
    return table(value).get("enabled") is True if isinstance(value, dict) else value is True


def number(value):
    return value if isinstance(value, int) else 0


def days_since(value):
    try:
        return (date.today() - date.fromisoformat(str(value)[:10])).days
    except ValueError:
        return None


def hide_url(url):
    """웹훅의 주소는 그 자체가 열쇠일 때가 많다(슬랙, 디스코드). 이름과 비밀번호, 긴 조각, `?` 뒤를 가린다."""
    url = re.sub(r"//[^/@]*@", "//(가림)@", re.sub(r"[?#].*", "?(가림)", url[:2000], flags=re.S))
    host, slash, path = url.partition("//")[2].partition("/")
    return url.partition("//")[0] + "//" + host + slash + "/".join("(가림)" if len(p) >= 16 or re.search(r"\d", p) and len(p) >= 8 else p for p in path.split("/"))


class Look:
    def __init__(self, docs):
        self.found, self.rows, self.notes, self.by = {}, [], [], {}
        for doc in docs:
            if kind := kind_of(doc):
                self.by.setdefault(kind, []).append(doc)

    def tell(self, severity, title, shown, why, fix, good=""):
        found = self.found.get(title)
        if not found:
            found = self.found[title] = Finding(severity, title, [], why, fix, good)
        elif SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(found.severity):
            found.severity = severity
        proof = clean(covered(str(shown)))[:240]
        if len(found.proof) < 12 and proof not in found.proof:
            found.proof.append(proof)

    def every(self, kind, name=""):
        """목록으로 온 답을 모두 이어서."""
        return [i for doc in self.by.get(kind, []) for i in items(table(doc).get(name) if name else doc)]

    def look(self):
        self.repo = table(next(iter(self.by.get("repo", [])), {}))
        self.public = self.repo.get("private") is False
        self.branch = str(self.repo.get("default_branch") or "기본 가지")
        self.look_branch()
        self.look_actions()
        self.look_doors()
        self.look_repo()
        refused = sum(1 for d in self.by.get("error", []) if str(d.get("message")) != "Branch not protected")
        if refused:
            self.notes.append(f"{refused}가지는 볼 권한이 없거나 이 저장소에 없는 기능이라 답을 받지 못했습니다. 저장소의 관리자로 로그인한 `gh`로 받으면 더 보입니다.")
        if not self.repo:
            self.notes.append("저장소의 정보(`repos/내아이디/저장소`)가 없어서 공개 저장소인지 모릅니다.")
        self.notes.append("작업 파일(`.github/workflows`)은 '서버 코드 검사'에, 누가 무엇을 바꿨는지는 '감사 기록'에 넣으면 봅니다.")

    # ---- 가지 ----

    def look_branch(self):
        guards = self.by.get("protection", [])
        rules = [r for r in self.every("rules")] + [r | {"ruleset_id": s.get("id")} for s in self.by.get("ruleset", []) if s.get("enforcement") == "active" and s.get("target") == "branch" and self.covers(s) for r in items(s.get("rules"))]
        bare = any(str(d.get("message")) == "Branch not protected" for d in self.by.get("error", []))
        asked = [d for d in self.by.get("branches", []) for b in items(d) if b.get("name") == self.repo.get("default_branch") and b.get("protected") is False]
        kinds = {str(r.get("type")) for r in rules}
        if not guards and not rules:
            if bare or asked:
                self.rows.append((f"가지 {self.branch}", "지키지 않음", "살펴보기"))
                self.tell(MIDDLE, "기본 가지를 지키지 않음", f"{self.branch}: 보호도 규칙도 없음", "쓰기 권한이 있는 사람이나 토큰 하나면 검토 없이 코드를 넣고, 강제 푸시로 지난 기록까지 바꿉니다. 혼자 쓰는 저장소라도 토큰이 새어 나갔을 때 강제 푸시는 막아 줍니다.", "규칙을 만듭니다. 아래의 고친 예를 보세요.")
            return
        reviews = [table(g.get("required_pull_request_reviews")) for g in guards if g.get("required_pull_request_reviews")]
        asks = [table(r.get("parameters")) for r in rules if r.get("type") == "pull_request"]
        count = max([number(r.get("required_approving_review_count")) for r in reviews + asks], default=0)
        self.rows.append((f"가지 {self.branch}", f"승인 {count}명" if count else "PR만 요구함" if reviews or asks else "검토 없이 올림", "괜찮음" if count else "살펴보기"))
        if not reviews and not asks:
            self.tell(MIDDLE, "검토 없이 코드를 넣음", f"{self.branch}: PR을 요구하는 규칙이 없음", "계정이나 토큰 하나가 뚫리면 바로 제품에 들어갑니다. 아무도 보지 못한 채로요.", "PR로만 바꾸게 하고, 한 사람의 승인을 받게 합니다.")
        elif not count:
            self.tell(LOW, "승인 없이 합칠 수 있음", f"{self.branch}: required_approving_review_count 0", "PR은 만들어야 하지만, 만든 사람이 곧바로 합칩니다. 혼자 쓰는 저장소라면 정상입니다.", "함께 쓰는 저장소면 1로 올립니다.")
        elif not any(r.get("dismiss_stale_reviews") or r.get("dismiss_stale_reviews_on_push") or r.get("require_last_push_approval") for r in reviews + asks):
            self.tell(LOW, "승인받은 뒤에 바꾼 코드도 합침", f"{self.branch}: 새로 올려도 승인이 남음", "멀쩡한 코드로 승인을 받고, 그다음에 다른 코드를 올려 합칠 수 있습니다.", "'새 커밋이 오면 승인을 지움'이나 '마지막 푸시를 다른 사람이 승인'을 켭니다.")
        shut = {"non_fast_forward", "deletion"} & kinds
        for name, rule, said, severity in (("allow_force_pushes", "non_fast_forward", "강제 푸시", MIDDLE), ("allow_deletions", "deletion", "가지 지우기", LOW)):
            if rule not in shut and (not guards or all(on(g.get(name)) for g in guards)):
                self.tell(severity, "지난 기록을 바꿀 수 있음", f"{self.branch}: {said}를 허락함", "공격자가 넣은 코드를 옛 커밋인 것처럼 끼워 넣거나, 한 일을 지울 수 있습니다.", "강제 푸시와 가지 지우기를 막습니다.")
        if guards and not rules and any(table(g.get("enforce_admins")).get("enabled") is False for g in guards):
            self.tell(LOW, "관리자는 규칙을 건너뜀", f"{self.branch}: enforce_admins false", "가장 센 계정이 뚫렸을 때 막아 주는 것이 없습니다.", "'관리자에게도 적용'을 켭니다.")

    def covers(self, ruleset):
        """이 규칙이 기본 가지에 걸리는가."""
        names = table(table(ruleset.get("conditions")).get("ref_name"))
        full = f"refs/heads/{self.branch}"
        def match(rows):
            return any(r in ("~ALL", "~DEFAULT_BRANCH", full) or "*" in str(r) and re.fullmatch(re.escape(str(r)[:200]).replace(r"\*\*", ".{0,200}").replace(r"\*", "[^/]{0,200}"), full) for r in (rows if isinstance(rows, list) else [])[:50])
        return match(names.get("include")) and not match(names.get("exclude"))

    # ---- Actions ----

    def look_actions(self):
        runners = self.every("runners", "runners")
        for doc in self.by.get("actions", []):
            if doc.get("enabled") and doc.get("allowed_actions") == "all":
                self.tell(LOW, "누가 만든 액션이든 실행함", "allowed_actions all" + (", sha_pinning_required false" if doc.get("sha_pinning_required") is False else ""), "PR 하나로 처음 보는 사람의 액션을 끌어들일 수 있습니다. 액션의 저장소가 뚫리면 그 코드가 우리 비밀 값과 함께 돕니다.", "GitHub이 만든 것과 확인한 곳만 허락하고, 커밋 번호로 고정하게 합니다.", "gh api -X PUT repos/내아이디/저장소/actions/permissions -F enabled=true -f allowed_actions=selected -F sha_pinning_required=true")
        reviewed = any(g.get("required_pull_request_reviews") for g in self.by.get("protection", [])) or any(r.get("type") == "pull_request" for r in self.every("rules"))
        for doc in self.by.get("token", []):
            write = doc.get("default_workflow_permissions") == "write"
            self.rows.append(("자동 토큰의 처음 권한", "쓰기" if write else "읽기", "살펴보기" if write else "괜찮음"))
            if write:
                self.tell(MIDDLE, "자동 토큰이 처음부터 쓰기 권한을 가짐", "default_workflow_permissions write", "작업 파일에 `permissions`를 적지 않으면 모든 단계가 코드, 배포, 패키지를 바꿀 수 있습니다. 끌어 쓰는 액션 하나가 뚫리면 저장소가 뚫립니다. 2023년 2월보다 먼저 만든 계정은 이것이 처음 값입니다.", "읽기로 두고, 쓰기가 필요한 작업에만 적습니다.", "gh api -X PUT repos/내아이디/저장소/actions/permissions/workflow -f default_workflow_permissions=read")
            if doc.get("can_approve_pull_request_reviews"):
                self.tell(MIDDLE if reviewed else LOW, "작업이 스스로 PR을 승인할 수 있음", "can_approve_pull_request_reviews true", "작업 파일을 고칠 수 있는 사람은 토큰으로 제 PR을 승인합니다. 한 사람의 승인을 요구하는 규칙이 뜻을 잃습니다.", "끕니다.", "gh api -X PUT repos/내아이디/저장소/actions/permissions/workflow -F can_approve_pull_request_reviews=false")
        for doc in self.by.get("fork", []):
            if doc.get("approval_policy") == "first_time_contributors_new_to_github":
                self.tell(MIDDLE if runners else LOW, "처음 보는 사람의 PR을 묻지 않고 실행함", "approval_policy first_time_contributors_new_to_github", "GitHub에 막 가입한 사람만 아니면 누구의 PR이든 작업이 바로 돕니다. 암호화폐를 캐거나, 이어 둔 컴퓨터에 들어옵니다.", "바깥 사람의 PR은 모두 확인하고 돌립니다.", "gh api -X PUT repos/내아이디/저장소/actions/permissions/fork-pr-contributor-approval -f approval_policy=all_external_contributors")
        if runners:
            names = ", ".join(str(r.get("name")) for r in runners[:5])
            stays = any(r.get("ephemeral") is False for r in runners)
            self.rows.append(("이어 둔 컴퓨터", f"{len(runners)}대", "살펴보기" if self.public else "괜찮음"))
            if self.public:
                self.tell(HIGH, "공개 저장소에 내 컴퓨터를 이어 둠", names + (" (한 번 쓰고 지우지 않음)" if stays else ""), "누구나 PR을 보내 작업 파일을 바꿀 수 있습니다. 승인을 한 번 받으면 그 컴퓨터와 안쪽 네트워크에서 명령이 돌고, 다음 작업의 비밀 값까지 기다렸다 훔칩니다.", "공개 저장소는 GitHub이 빌려주는 컴퓨터를 씁니다. 꼭 필요하면 한 번 쓰고 지우는 컴퓨터를 따로 떼어 둡니다.")
        for env in self.every("environments", "environments"):
            guards = {str(r.get("type")) for r in items(env.get("protection_rules"))}
            name = str(env.get("name"))
            if REAL.search(name) and "required_reviewers" not in guards and not env.get("deployment_branch_policy"):
                self.tell(MIDDLE, "어느 가지에서나 제품에 배포함", f"환경 {name}: 확인하는 사람도, 정한 가지도 없음", "검토받지 않은 가지의 작업도 이 환경의 비밀 값을 꺼내 쓰고 배포합니다. 기본 가지를 지켜도 돌아갈 수 있습니다.", "배포할 가지를 정하고, 한 사람의 확인을 받게 합니다.")
        for secret in self.every("secrets", "secrets"):
            name, age = str(secret.get("name")), days_since(secret.get("updated_at"))
            if LONG_KEYS.fullmatch(name):
                self.tell(LOW, "오래 쓰는 열쇠를 넣어 둠", f"{str(secret.get('updated_at'))[:10]}에 바꿈: {name}", "한 번 새어 나가면 바꿀 때까지 쓰입니다. 어느 단계에서 새었는지도 알기 어렵습니다.", "클라우드와 패키지 저장소는 대부분 작업마다 잠깐 쓰는 열쇠(OIDC, trusted publishing)를 줍니다. 그것으로 바꾸고 이 값을 지웁니다.")
            elif age is not None and age > 365:
                self.tell(LOW, "한 해 넘게 바꾸지 않은 비밀 값", f"{str(secret.get('updated_at'))[:10]}에 바꿈: {name}", "그사이에 나간 사람과, 이미 지운 작업이 알고 있을 수 있습니다.", "쓰는 곳이 없으면 지우고, 있으면 새로 바꿉니다.")

    # ---- 바깥과 이어진 곳 ----

    def look_doors(self):
        passes = any(a.get("actor_type") == "DeployKey" for s in self.by.get("ruleset", []) for a in items(s.get("bypass_actors")))
        keys = self.every("keys")
        for key in keys:
            shown = f"배포 열쇠 '{key.get('title')}'  넣은 사람 {key.get('added_by') or '모름'}, 마지막으로 쓴 날 {str(key.get('last_used') or '없음')[:10]}"
            if key.get("enabled") is False:
                continue
            if key.get("read_only") is False:
                self.tell(HIGH if passes else MIDDLE, "코드를 바꿀 수 있는 배포 열쇠", shown + (", 규칙을 건너뜀" if passes else ""), "이 열쇠가 든 서버 하나가 뚫리면 저장소의 코드를 바꿉니다. 사람의 계정이 아니라서 두 단계 인증도 없고, 넣은 사람이 나가도 남습니다.", "읽기만 되는 열쇠로 바꿉니다. 올리는 일은 작업의 자동 토큰으로 합니다.")
            age = days_since(key.get("last_used"))
            if (age is None and (days_since(key.get("created_at")) or 0) > 90) or (age or 0) > 365:
                self.tell(LOW, "쓰지 않는 배포 열쇠", shown, "아무도 보지 않는 열쇠라 새어 나가도 모릅니다.", "지웁니다. 필요하면 새로 만드는 데 1분이면 됩니다.")
        for hook in self.every("hooks"):
            config = table(hook.get("config"))
            if hook.get("active") is False:
                continue
            url = str(config.get("url") or "")
            shown = "웹훅 " + hide_url(url)
            if url.lower().startswith("http://") and not re.match(r"(?i)http://(?:localhost|127\.)", url):
                self.tell(MIDDLE, "웹훅을 암호화하지 않고 보냄", shown, "커밋과 이슈의 내용이 그대로 지나가고, 중간에서 바꿔도 모릅니다.", "`https://` 주소로 바꿉니다.")
            elif str(config.get("insecure_ssl")) == "1":
                self.tell(MIDDLE, "웹훅이 받는 곳의 인증서를 확인하지 않음", shown + "  insecure_ssl 1", "가짜 서버가 받아도 그대로 보냅니다.", "인증서 확인을 켭니다. 받는 서버에는 무료 인증서를 답니다.")
            if not config.get("secret"):
                self.tell(MIDDLE, "서명하지 않는 웹훅", shown + "  서명에 쓸 값을 정하지 않음", "받는 쪽은 GitHub이 보낸 것인지 알 수 없습니다. 주소를 아는 사람은 누구나 '배포하라'는 알림을 꾸며 보냅니다.", "비밀 값을 정하고, 받는 쪽에서 `X-Hub-Signature-256`을 확인합니다.")
            code = table(hook.get("last_response")).get("code")
            if isinstance(code, int) and code in (404, 410):
                self.tell(LOW, "받는 곳이 없어진 웹훅", f"{shown}  마지막 답 {code}", "받던 서비스를 그만 쓰는 것이라면, 남이 그 이름을 가져가 우리 저장소의 소식을 받을 수 있습니다.", "쓰지 않으면 지웁니다.")
        for rule in self.by.get("ruleset", []):
            always = [str(a.get("actor_type")) for a in items(rule.get("bypass_actors")) if a.get("bypass_mode") in ("always", "exempt")]
            if rule.get("enforcement") != "active":
                self.tell(LOW, "만들어 놓고 켜지 않은 규칙", f"규칙 '{rule.get('name')}': {rule.get('enforcement')}", "목록에 보여서 지켜지는 줄 알지만 아무것도 막지 않습니다.", "켜거나 지웁니다.")
            elif always:
                self.tell(MIDDLE if passes and "DeployKey" in always else LOW, "규칙을 늘 건너뛰는 쪽이 있음", f"규칙 '{rule.get('name')}': {', '.join(sorted(set(always)))}", "건너뛰는 쪽이 뚫리면 규칙이 없는 것과 같습니다.", "비우거나, 급할 때만 PR로 건너뛰게(`pull_request`) 바꿉니다.")
        owner = str(table(self.repo.get("owner")).get("login", ""))
        people = [p for p in self.every("people") if p.get("login") != owner]
        bosses = [str(p.get("login")) for p in people if p.get("role_name") == "admin" or table(p.get("permissions")).get("admin")]
        if self.by.get("people"):
            self.rows.append(("주인 말고 이 저장소에 닿는 사람", f"{len(people)}명, 관리자 {len(bosses)}명", "살펴보기" if bosses else "괜찮음"))
        if bosses:
            self.tell(LOW, "관리자 권한을 가진 사람이 더 있음", ", ".join(bosses[:20]), "관리자는 규칙을 끄고, 저장소를 공개로 바꾸거나 지울 수 있습니다. 이미 떠난 사람이 있는지도 보세요.", "코드를 올리는 사람은 `write`, 이슈를 돌보는 사람은 `triage`면 됩니다.")
        if keys:
            self.rows.append(("배포 열쇠", f"{len(keys)}개, 쓰기 {sum(k.get('read_only') is False for k in keys)}개", "살펴보기" if any(k.get("read_only") is False for k in keys) else "괜찮음"))

    def look_repo(self):
        if not self.repo:
            return
        self.rows.insert(0, (clean(str(self.repo.get("full_name")))[:80], "공개" if self.public else "비공개", "괜찮음"))
        guard = self.repo.get("security_and_analysis")
        if not isinstance(guard, dict):
            return self.notes.append("비밀 값 검사를 켰는지는 저장소의 관리자에게만 보입니다.")
        def off(name):
            return table(guard.get(name)).get("status") == "disabled"
        if off("secret_scanning") or off("secret_scanning_push_protection"):
            self.tell(MIDDLE if self.public and off("secret_scanning") else LOW, "비밀 값이 올라가도 막지 않음", ", ".join(n for n in ("secret_scanning", "secret_scanning_push_protection") if off(n)) + " disabled", "실수로 올린 열쇠는 공개 저장소에서 몇 분 안에 남이 씁니다. 공개 저장소에서는 두 기능이 모두 무료입니다.", "Settings > Advanced Security에서 켭니다.")
        if off("dependabot_security_updates"):
            self.tell(LOW, "취약한 라이브러리를 알려 주지 않음", "dependabot_security_updates disabled", "쓰는 라이브러리에 구멍이 나와도 스스로 찾아보기 전에는 모릅니다.", "Settings > Advanced Security에서 켭니다.")


def is_ghrepo(text):
    """`gh api`로 받은 저장소의 설정인가. 글자가 있는지 먼저 보고, 있을 때만 읽는다."""
    head = text[:400_000]
    if not re.search(r'"(?:default_branch|enforce_admins|allowed_actions|default_workflow_permissions|approval_policy|read_only|insecure_ssl|role_name|enforcement|protection_rules|runners)"', head):
        return False
    return bool({kind_of(d) for d in docs_of(COLOR.sub("", head))} & {"repo", "protection", "actions", "token", "fork", "keys", "hooks", "people", "ruleset", "rulesets", "rules", "runners", "environments"})


def look_ghrepo(text):
    text = COLOR.sub("", text[:MAX_TEXT].replace("\0", "").replace("\ufeff", ""))
    look = Look(docs_of(text))
    if not look.by.keys() - {"error"}:
        raise ValueError("저장소의 설정을 찾지 못했습니다. 아래 명령으로 받은 JSON을 그대로 넣어 주세요.")
    look.look()
    return Looked(look.rows, sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), look.notes)


def sample_ghrepo():
    """보기. 이름은 지어냈고 모양은 GitHub의 공개 문서에 있는 것이다."""
    return "\n".join(json.dumps(d, ensure_ascii=False) for d in (
        {"full_name": "dalbit/shop", "private": False, "owner": {"login": "dalbit"}, "default_branch": "main", "security_and_analysis": {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "disabled"}, "dependabot_security_updates": {"status": "enabled"}}},
        [{"type": "pull_request", "ruleset_id": 42, "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": False}}, {"type": "deletion", "ruleset_id": 42}, {"type": "non_fast_forward", "ruleset_id": 42}],
        {"id": 42, "name": "main 지키기", "target": "branch", "enforcement": "active", "bypass_actors": [{"actor_id": None, "actor_type": "DeployKey", "bypass_mode": "always"}], "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}}, "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]},
        {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False}, {"default_workflow_permissions": "write", "can_approve_pull_request_reviews": True},
        [{"id": 1, "key": "ssh-ed25519 AAAA", "title": "old-build-server", "read_only": False, "created_at": "2024-03-02T01:00:00Z", "last_used": "2026-12-01T03:00:00Z", "added_by": "minsu", "enabled": True}],
        [{"type": "Repository", "id": 7, "name": "web", "active": True, "events": ["push"], "config": {"content_type": "json", "insecure_ssl": "0", "url": "http://deploy.dalbit.example/hook"}, "last_response": {"code": 200, "status": "active", "message": "OK"}}],
    )) + "\n"


def register(app):
    @app.route("/tools/ghrepo", methods=["GET", "POST"])
    def ghrepo_tool():
        looked = error = None
        if request.method == "POST":
            try:
                looked = look_ghrepo(sample_ghrepo() if request.form.get("sample") else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("ghrepo_tool.html", looked=looked, error=error, command=COMMAND, good=GOOD)
