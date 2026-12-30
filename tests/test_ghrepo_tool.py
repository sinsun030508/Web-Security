"""GitHub 저장소 설정 살펴보기, 그리고 함께 넓힌 작업 파일과 C# 웹훅 검사."""

import json
import re
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import code_deploy, code_hook, ghrepo_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code
from lab.ghrepo_tool import docs_of, hide_url, is_ghrepo, look_ghrepo, sample_ghrepo
from lab.key_tool import letters
from lab.regex_check import LOOKS, judge

BARE, UNSEEN, ALONE, STALE, REWRITE, BOSS_SKIPS = "기본 가지를 지키지 않음", "검토 없이 코드를 넣음", "승인 없이 합칠 수 있음", "승인받은 뒤에 바꾼 코드도 합침", "지난 기록을 바꿀 수 있음", "관리자는 규칙을 건너뜀"
WRITE, SELF, KEY, OLD_KEY, HTTP, NO_TLS, NO_SIGN, GONE = "자동 토큰이 처음부터 쓰기 권한을 가짐", "작업이 스스로 PR을 승인할 수 있음", "코드를 바꿀 수 있는 배포 열쇠", "쓰지 않는 배포 열쇠", "웹훅을 암호화하지 않고 보냄", "웹훅이 받는 곳의 인증서를 확인하지 않음", "서명하지 않는 웹훅", "받는 곳이 없어진 웹훅"
RUNNER, ANY, FORK, DEPLOY, LONG, AGED, OFF, SKIP, BOSSES, LEAK, DEPENDS = "공개 저장소에 내 컴퓨터를 이어 둠", "누가 만든 액션이든 실행함", "처음 보는 사람의 PR을 묻지 않고 실행함", "어느 가지에서나 제품에 배포함", "오래 쓰는 열쇠를 넣어 둠", "한 해 넘게 바꾸지 않은 비밀 값", "만들어 놓고 켜지 않은 규칙", "규칙을 늘 건너뛰는 쪽이 있음", "관리자 권한을 가진 사람이 더 있음", "비밀 값이 올라가도 막지 않음", "취약한 라이브러리를 알려 주지 않음"
REPO = {"full_name": "kim/shop", "private": False, "owner": {"login": "kim"}, "default_branch": "main"}
NONE = {"message": "Branch not protected", "documentation_url": "https://docs.github.com/rest", "status": "404"}
GUARD = {"required_pull_request_reviews": {"dismiss_stale_reviews": True, "required_approving_review_count": 1}, "enforce_admins": {"enabled": True}, "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False}}
RULES = [{"type": "pull_request", "ruleset_id": 1, "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": True}}, {"type": "deletion", "ruleset_id": 1}, {"type": "non_fast_forward", "ruleset_id": 1}]


def found(*docs):
    return {f.title: f for f in look_ghrepo("\n".join(json.dumps(d, indent=1) for d in docs)).findings}


def ruleset(**more):
    return {"id": 1, "name": "지키기", "target": "branch", "enforcement": "active", "bypass_actors": [], "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}}, "rules": [{k: v for k, v in r.items() if k != "ruleset_id"} for r in RULES]} | more


def key(**more):
    return [{"id": 1, "key": "ssh-ed25519 AAAA", "title": "build", "read_only": True, "created_at": "2026-12-01T00:00:00Z", "last_used": "2999-01-01T00:00:00Z", "added_by": "kim", "enabled": True} | more]


def hook(**config):
    return [{"type": "Repository", "active": True, "events": ["push"], "config": {"url": "https://ci.example/hook", "insecure_ssl": "0", "secret": "********"} | config, "last_response": {"code": 200}}]


@pytest.mark.parametrize("docs, titles", [
    ([NONE], {BARE}), ([[{"name": "main", "protected": False}]], {BARE}), ([[{"name": "main", "protected": True}]], set()), ([GUARD], set()), ([RULES], set()), ([NONE, RULES], set()), ([NONE, ruleset()], set()),
    ([GUARD | {"required_pull_request_reviews": None}], {UNSEEN}), ([GUARD | {"required_pull_request_reviews": {"required_approving_review_count": 0}}], {ALONE}),
    ([GUARD | {"required_pull_request_reviews": {"required_approving_review_count": 1}}], {STALE}), ([GUARD | {"allow_force_pushes": {"enabled": True}}], {REWRITE}), ([GUARD | {"allow_force_pushes": {"enabled": True}}, RULES], set()),
    ([GUARD | {"enforce_admins": {"enabled": False}}], {BOSS_SKIPS}), ([RULES[:1]], {REWRITE}), ([RULES[1:]], {UNSEEN}),
])
def test_branch(docs, titles):
    assert set(found(REPO, *docs)) == titles


@pytest.mark.parametrize("include, exclude, covered", [(["~ALL"], [], True), (["refs/heads/main"], [], True), (["refs/heads/m*"], [], True), (["refs/heads/release/**"], [], False), (["~ALL"], ["refs/heads/main"], False), ([], [], False)])
def test_ruleset_covers_the_branch(include, exclude, covered):
    assert (BARE in found(REPO, NONE, ruleset(conditions={"ref_name": {"include": include, "exclude": exclude}}))) != covered


@pytest.mark.parametrize("doc, title, severity", [
    ({"default_workflow_permissions": "write", "can_approve_pull_request_reviews": False}, WRITE, "중간"), ({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": True}, SELF, "낮음"),
    ({"enabled": True, "allowed_actions": "all"}, ANY, "낮음"), ({"approval_policy": "first_time_contributors_new_to_github"}, FORK, "낮음"), ({"total_count": 1, "runners": [{"name": "office", "ephemeral": False}]}, RUNNER, "높음"),
    ({"total_count": 1, "environments": [{"name": "production", "protection_rules": [], "deployment_branch_policy": None}]}, DEPLOY, "중간"), ({"total_count": 1, "secrets": [{"name": "AWS_SECRET_ACCESS_KEY", "updated_at": "2026-12-01T00:00:00Z"}]}, LONG, "낮음"),
    ({"total_count": 1, "secrets": [{"name": "SLACK", "updated_at": "2020-01-01T00:00:00Z"}]}, AGED, "낮음"), (key(read_only=False), KEY, "중간"), (key(last_used="2020-01-01T00:00:00Z"), OLD_KEY, "낮음"), (hook(url="http://ci.example/hook"), HTTP, "중간"),
    (hook(insecure_ssl="1"), NO_TLS, "중간"), (hook(secret=None), NO_SIGN, "중간"), ([hook()[0] | {"last_response": {"code": 404}}], GONE, "낮음"), (ruleset(enforcement="disabled"), OFF, "낮음"),
    (ruleset(bypass_actors=[{"actor_type": "Team", "bypass_mode": "always"}]), SKIP, "낮음"), ([{"login": "lee", "permissions": {"admin": True}, "role_name": "admin"}], BOSSES, "낮음"),
    (REPO | {"security_and_analysis": {"secret_scanning": {"status": "disabled"}}}, LEAK, "중간"), (REPO | {"security_and_analysis": {"dependabot_security_updates": {"status": "disabled"}}}, DEPENDS, "낮음"),
])
def test_each_setting(doc, title, severity):
    result = found(*([] if isinstance(doc, dict) and "full_name" in doc else [REPO]), doc)
    assert list(result) == [title] and result[title].severity == severity and result[title].proof


@pytest.mark.parametrize("doc", [
    {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False}, {"enabled": True, "allowed_actions": "selected"}, {"enabled": False}, {"approval_policy": "all_external_contributors"}, {"total_count": 0, "runners": []}, key(), key(read_only=False, enabled=False), hook(),
    [hook(url="http://ci.example/")[0] | {"active": False}], ruleset(bypass_actors=[{"actor_type": "Team", "bypass_mode": "pull_request"}]), [{"login": "kim", "permissions": {"admin": True}, "role_name": "admin"}], [{"login": "lee", "permissions": {"admin": False}, "role_name": "write"}],
    {"total_count": 1, "environments": [{"name": "production", "protection_rules": [{"type": "required_reviewers"}], "deployment_branch_policy": None}]}, {"total_count": 1, "environments": [{"name": "preview", "protection_rules": []}]}, REPO | {"security_and_analysis": None},
])
def test_quiet(doc):
    assert not found(REPO, doc)


def test_things_that_make_it_worse():
    assert found(REPO, GUARD, {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": True})[SELF].severity == "중간"
    bypass = ruleset(bypass_actors=[{"actor_type": "DeployKey", "bypass_mode": "always"}])
    assert found(REPO, bypass, key(read_only=False))[KEY].severity == "높음" and found(REPO, bypass)[SKIP].severity == "중간"
    assert not found(REPO | {"private": True}, {"total_count": 1, "runners": [{"name": "office"}]})


def test_reads_what_gh_prints():
    text = json.dumps(REPO) + "\ngh: Branch not protected (HTTP 404)\n" + json.dumps(NONE) + "\n\x1b[1;38m{\x1b[m\n" + '"default_workflow_permissions": "write"}\n[빈 줄]\n' + json.dumps(hook(secret=None))
    assert {f.title for f in look_ghrepo(text).findings} == {BARE, WRITE, NO_SIGN}
    assert len(docs_of(json.dumps(REPO) + json.dumps(NONE))) == 2 and any("답을 받지 못했습니다" in n for n in look_ghrepo(json.dumps(REPO) + '{"message": "Not Found", "documentation_url": "x"}').notes)


def test_hides_webhook_address():
    made = letters(24, 66)
    assert hide_url(f"https://hooks.example/services/T0AB12CD/{made}?key={made}#{made}") == "https://hooks.example/services/(가림)/(가림)" and hide_url(f"http://kim:{made}@ci.example/hook") == "http://(가림)@ci.example/hook"


def test_page(client):  # noqa: F811
    page = send(client, "/tools/ghrepo", sample="1").get_data(as_text=True)
    assert KEY in page and NO_SIGN in page and "gh api" in client.get("/tools/ghrepo").get_data(as_text=True) and "찾지 못했습니다" in send(client, "/tools/ghrepo", text="{}").get_data(as_text=True)
    assert tool_for_text(sample_ghrepo()) == "ghrepo_tool" == tool_for_file("settings.txt", sample_ghrepo().encode())


@pytest.mark.parametrize("text", ["", "안녕", "{}", "[1, 2]", '{"enforcement": "x"}', '{"name": "shop", "runners": 3', '{"default_branch": "main"}', '[{"read_only": true}]'])
def test_other_text(text):
    assert not is_ghrepo(text)


@pytest.mark.parametrize("doc", [{"full_name": 3, "default_branch": None, "owner": [], "security_and_analysis": {"secret_scanning": 3}}, {"runners": [3, {"name": None}]}, {"runners": 3}, {"secrets": [{"name": None, "updated_at": 5}]}, [{"config": 3, "events": 3}], [{"key": 1, "read_only": False}], [{"login": None, "permissions": 3}], {"enforcement": "active", "target": "branch", "rules": 3, "conditions": 5, "bypass_actors": 7},
                                 {"enforce_admins": 3, "required_pull_request_reviews": 7, "allow_force_pushes": None}, {"environments": [{"name": None, "protection_rules": 3}]}, [{"type": "pull_request", "ruleset_id": 1, "parameters": {"required_approving_review_count": "많이"}}]])
def test_odd_shapes(doc):
    look_ghrepo(json.dumps(REPO) + json.dumps(doc))


def test_nothing_explodes():
    for module in (ghrepo_tool, code_deploy, code_hook):
        for name, rule in vars(module).items():
            if isinstance(rule, re.Pattern):
                risk = judge(rule.pattern, search=False)
                assert risk.level != "높음" or LOOKS in risk.notes, name
    start = time.time()
    many = json.dumps(key(read_only=False) * 9000)
    for text in ("[" * 90000, "{" * 90000, '{"a":' * 50000, "{\n" * 90000, '"read_only"' + "[1" * 60000, many, json.dumps(ruleset(conditions={"ref_name": {"include": ["*" * 5000] * 900}})) * 300, json.dumps(hook(url="http://" + "a/" * 90000))):
        if is_ghrepo(text):
            look_ghrepo(json.dumps(REPO) + text)
    assert time.time() - start < 8


# ---- 작업 파일 ----

ENV, CALLED, APPROVES, ALL, TARGET = "남이 쓴 글로 다음 단계의 환경 변수를 정함", "남이 부른 작업이 남의 코드를 받음", "작업이 PR을 스스로 승인함", "비밀 값을 모두 한꺼번에 넘김", "남이 보낸 코드를 비밀 값과 함께 실행함"


def flow(on, *steps, cond=""):
    text = f"on: {on}\npermissions:\n  contents: read\njobs:\n  a:\n" + (f"    if: {cond}\n" if cond else "") + "    runs-on: ubuntu-latest\n    steps:\n" + "".join(steps)
    return {i.title for i in check_code(text, name=".github/workflows/a.yml").issues}


FETCH = "      - uses: actions/download-artifact@v4\n        with:\n          run-id: ${{ github.event.workflow_run.id }}\n"
TAKE = "      - uses: actions/checkout@v5\n        with:\n          ref: ${{ github.event.workflow_run.head_sha }}\n"


@pytest.mark.parametrize("on, steps, cond, want", [
    ("workflow_run", [FETCH, "      - run: cat pr.txt >> $GITHUB_ENV\n"], "", {ENV}), ("workflow_run", [FETCH, '      - run: echo "PR=$(cat pr.txt)" >> "$GITHUB_ENV"\n'], "", {ENV}), ("workflow_run", [FETCH, '      - run: echo "DEBUG=1" >> "$GITHUB_ENV"\n'], "", set()), ("push", ["      - run: cat version.txt >> $GITHUB_ENV\n"], "", set()),
    ("issues", ['      - run: echo "T=$TITLE" >> $GITHUB_ENV\n        env:\n          TITLE: ${{ github.event.issue.title }}\n'], "", {ENV}), ("issues", ['      - run: echo "$TITLE"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n'], "", set()),
    ("workflow_run", [TAKE], "", {CALLED}), ("workflow_run", [TAKE], "github.event.workflow_run.event == 'push'", set()),
    ("issue_comment", ["      - run: gh pr checkout 3\n"], "", {CALLED}), ("issue_comment", ["      - run: gh pr checkout 3\n"], "github.event.comment.author_association == 'OWNER'", set()), ("issue_comment", ["      - run: ./label.sh\n"], "", set()), ("pull_request", ["      - run: gh pr checkout 3\n"], "", set()),
    ("issue_comment", ["      - uses: actions/checkout@v5\n        with:\n          ref: refs/pull/${{ github.event.issue.number }}/merge\n"], "", {CALLED}), ("pull_request_target", ["      - run: git fetch origin pull/3/head\n"], "", {TARGET}),
    ("pull_request", ["      - run: gh pr review --approve 3\n"], "", {APPROVES}), ("pull_request", ["      - run: gh pr review --approve 3\n"], "github.actor == 'dependabot[bot]'", set()), ("pull_request", ["      - run: gh pr review --comment -b hi 3\n"], "", set()),
    ("push", ["      - run: ./x\n        env:\n          A: ${{ toJSON(secrets) }}\n"], "", {ALL}), ("push", ["      - run: ./x\n        env:\n          A: ${{ toJSON(github) }}\n"], "", set()),
])
def test_workflow(on, steps, cond, want):
    assert flow(on, *steps, cond=cond) == want


# ---- C#의 웹훅 ----

HOOK = 'app.MapPost("/{0}", async (HttpRequest request) =>\n{{\n    var body = await new StreamReader(request.Body).ReadToEndAsync();\n    {1}\n    await db.SaveChangesAsync();\n    return Results.Ok();\n}});\n'


@pytest.mark.parametrize("path, row, want", [
    ("webhook", "", {"webhook"}), ("hooks/github", "", {"webhook"}), ("orders", "", set()), ("webhook", "if (!Verify(body, request)) return Results.Unauthorized();", set()),
    ("webhook", 'var expected = Hex(HMACSHA256.HashData(key, Bytes(body)));\n    if (request.Headers["X-Signature"] != expected) return Results.Unauthorized();', {"sigcompare"}),
    ("webhook", "var expected = HMACSHA256.HashData(key, Bytes(body));\n    if (!CryptographicOperations.FixedTimeEquals(expected, sent)) return Results.Unauthorized();", set()),
])
def test_cs_webhook(path, row, want):
    assert {i.key for i in check_code(HOOK.format(path, row), lang="cs").issues} == want


@pytest.mark.parametrize("extra, want", [("", {"webhook"}), ('        if (!Signed(paid)) return Unauthorized();\n', set())])
def test_cs_webhook_in_controller(extra, want):
    code = '    [HttpPost("webhook")]\n    [AllowAnonymous]\n    public async Task<IActionResult> Paid([FromBody] PaidEvent paid)\n    {\n' + extra + '        order.Status = "paid";\n        await db.SaveChangesAsync();\n        return Ok();\n    }\n'
    assert {i.key for i in check_code(code, lang="cs").issues} == want


def test_cs_raw_body_is_from_outside():
    assert {i.key for i in check_code('app.MapPost("/a", async (HttpRequest request) =>\n{\n    var name = await new StreamReader(request.Body).ReadToEndAsync();\n    db.Execute($"DELETE FROM a WHERE name = \'{name}\'");\n});\n', lang="cs").issues} == {"sqli"}
