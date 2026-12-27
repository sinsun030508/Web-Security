"""GitHub·쿠버네티스 감사 기록과 기록 준비 안내"""

import json
import re

import pytest

from lab import audit_log, log_ready
from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.audit_log import github_row, kube_row, look_audit
from lab.together import look_together

OUT, IN = "203.0.113.9", "10.0.0.7"
WEB = "system:serviceaccount:shop:web"


@pytest.fixture()
def client():
    return create_app(progress_path=None).test_client()


def names(looked):
    return {f.title: f.severity for f in looked.findings}


def git(action, at="2027-01-12T01:00:00", repo="shop", who="mina", **more):
    return github_row(at, who, OUT, action, repo, **more)


def kube(verb, kind, who=WEB, ip=IN, at="2027-01-12T01:00:00", **more):
    return kube_row(at, who, ip, verb, kind, more.pop("namespace", "shop"), more.pop("name", "x"), **more)


def test_github_sample():
    looked = look_audit(audit_log.sample_github_log())
    assert looked.place == "GitHub" and looked.skipped == 0
    assert {"저장소를 공개로 바꿈", "브랜치 보호 규칙을 지움", "저장소를 한꺼번에 내려받음", "한 계정이 짧은 시간에 여러 빗장을 풂", "새 토큰이 조직에 들어옴", "저장소에 새 배포 키를 넣음"} == set(names(looked))
    assert {f.actor for f in looked.findings} == {"203.0.113.88"}


@pytest.mark.parametrize("row, title, level", [
    (git("repo.access", visibility="public"), "저장소를 공개로 바꿈", "높음"),
    (git("repo.access", visibility="private"), None, ""),
    (git("org.disable_two_factor_requirement", repo=""), "2단계 인증을 꼭 쓰게 하던 설정을 끔", "높음"),
    (git("public_key.create", read_only="true"), "저장소에 새 배포 키를 넣음", "낮음"),
    (git("public_key.create", read_only=False), "저장소에 새 배포 키를 넣음", "중간"),
    (git("public_key.create", repo=""), None, ""),
    (git("org.update_member", repo="", permission="admin", user="jun"), "조직의 소유자를 늘림", "높음"),
    (git("org.update_member", repo="", permission="read", user="jun"), None, ""),
    (git("org.register_self_hosted_runner", public_repo="true"), "자기 컴퓨터를 실행기로 붙임", "높음"),
    (git("secret_scanning_push_protection.bypass"), "비밀 값이라는 경고를 넘기고 올림", "중간"),
    (git("protected_branch.create"), None, ""),
])
def test_one_github_event(row, title, level):
    assert names(look_audit(row)) == ({title: level} if title else {})


def test_many_repositories():
    def clones(n, gap):
        return "\n".join(git("git.clone", f"2027-01-12T{1 + i * gap // 60:02d}:{i * gap % 60:02d}:00", f"r{i}") for i in range(n))
    assert "저장소를 한꺼번에 내려받음" in names(look_audit(clones(10, 1)))
    assert not look_audit(clones(9, 1)).findings and not look_audit(clones(12, 5)).findings
    assert not look_audit("\n".join(git("git.clone", f"2027-01-12T01:00:{i:02d}") for i in range(30))).findings  # 같은 저장소
    gone = "\n".join(git("repo.destroy", f"2027-01-12T01:0{i}:00", f"r{i}") for i in range(3))
    assert "저장소를 여럿 지움" in names(look_audit(gone))


def test_array_and_text_time():
    rows = [json.loads(git("repo.access", visibility="public"))]
    rows[0]["@timestamp"] = "2027-01-12T01:00:00.123Z"
    assert look_audit(json.dumps(rows)).period.startswith("2027-01-12 01:00:00")


def test_kube_sample():
    looked = look_audit(audit_log.sample_kube_log())
    assert looked.place == "쿠버네티스"
    assert set(names(looked)) == {"파드의 열쇠를 클러스터 바깥에서 씀", "컨테이너 안에서 명령을 실행함", "노드를 차지할 수 있는 파드를 만듦", "클러스터 전체를 다루는 권한을 줌", "할 수 있는 일을 더듬어 봄",
                                  "네임스페이스의 비밀을 모두 읽음", "클러스터에서 일어난 일의 목록을 지움"}


def spec(**more):
    return {"metadata": {"name": "x"}, "spec": {"containers": [{"name": "a"}], **more}}


@pytest.mark.parametrize("row, title, level", [
    (kube("list", "secrets", "mina", namespace="", name=""), "클러스터의 비밀을 모두 읽음", "중간"),
    (kube("list", "secrets", namespace="", name=""), "클러스터의 비밀을 모두 읽음", "높음"),
    (kube("list", "secrets", "system:serviceaccount:kube-system:generic-garbage-collector", namespace="", name=""), None, ""),
    (kube("list", "secrets", code=403), None, ""),
    (kube("get", "pods/exec", "mina", code=101, command=("ls",)), "컨테이너 안에서 명령을 실행함", "중간"),
    (kube("get", "pods/exec", "mina", code=403), "컨테이너 안으로 들어가려다 막힘", "낮음"),
    (kube("list", "pods", "system:anonymous"), "이름을 밝히지 않은 요청이 통과함", "높음"),
    (kube("list", "pods", "system:anonymous", code=403), "이름을 밝히지 않은 요청이 막힘", "낮음"),
    (kube("get", "configmaps", "system:anonymous", namespace="kube-public", name="cluster-info"), None, ""),
    (kube("create", "pods", body=spec(hostPID=True)), "노드를 차지할 수 있는 파드를 만듦", "높음"),
    (kube("create", "pods", body=spec(hostNetwork=True)), None, ""),
    (kube("create", "pods", body=spec(volumes=[{"hostPath": {"path": "/var/run/docker.sock"}}])), "노드를 차지할 수 있는 파드를 만듦", "높음"),
    (kube("create", "pods", body=spec(volumes=[{"hostPath": {"path": "/data/shop"}}])), None, ""),
    (kube("create", "cronjobs", body={"spec": {"jobTemplate": {"spec": {"template": spec(hostPID=True)}}}}), "노드를 차지할 수 있는 파드를 만듦", "높음"),
    (kube("create", "daemonsets", body={"spec": {"template": spec(hostPID=True)}}), "노드를 차지할 수 있는 파드를 만듦", "높음"),
    (kube("create", "rolebindings", "mina", body={"roleRef": {"name": "view"}, "subjects": [{"name": "system:anonymous"}]}), "모두에게 권한을 줌", "높음"),
    (kube("create", "rolebindings", "mina", body={"roleRef": {"name": "view"}, "subjects": [{"name": "jun"}]}), None, ""),
    (kube("create", "clusterroles", "mina", namespace="", body={"rules": [{"verbs": ["*"], "resources": ["*"]}]}), "무엇이든 할 수 있는 역할을 만듦", "중간"),
    (kube("get", "nodes/proxy", namespace=""), "노드의 창구를 직접 부름", "중간"),
    (kube("get", "pods", ip=OUT), "파드의 열쇠를 클러스터 바깥에서 씀", "높음"),
    (kube("get", "pods", "system:serviceaccount:kube-system:backup", ip=OUT), "파드의 열쇠를 클러스터 바깥에서 씀", "높음"),
])
def test_one_kube_event(row, title, level):
    assert names(look_audit(row)) == ({title: level} if title else {})


def test_same_request_is_counted_once():
    row = json.loads(kube("create", "pods/exec", "mina"))
    looked = look_audit("\n".join(json.dumps({**row, "stage": stage}) for stage in ("ResponseStarted", "ResponseComplete")))
    assert looked.counts[0] == ("활동", 1)


def test_wrapped_logs():
    row = kube("list", "pods", "system:anonymous")
    for text in (json.dumps({"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": [json.loads(row)]}, indent=2), json.dumps({"events": [{"timestamp": 1, "message": row}]})):
        assert "이름을 밝히지 않은 요청이 통과함" in names(look_audit(text))


def test_command_arguments_are_hidden():
    text = audit_log.as_text(look_audit(kube("create", "pods/exec", "mina", command=("mysql", "-pTOPSECRET1", "shop"))))
    assert "mysql 실행, 인자 2개(가림)" in text and "TOPSECRET1" not in text


def test_notes_say_what_is_missing():
    assert any("Metadata" in n for n in look_audit(kube("get", "pods")).notes) and any("주소" in n for n in look_audit(github_row("2027-01-12T01:00:00", "a", "", "repo.create", "x")).notes)


@pytest.mark.parametrize("text", ["", "{}", "[]", "[1, null]", '{"items": 3}', '{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"a"}', '{"action":"repo.access","actor":"a","@timestamp":1e300}', '{"action":"repo.access","actor":"a","@timestamp":"x"}'])
def test_unreadable(text):
    with pytest.raises(ValueError):
        look_audit(text)


def test_odd_shapes_do_not_break():
    base = json.loads(kube("create", "clusterrolebindings", "mina", body={"a": 1}))
    for body in (3, [], {"subjects": 3}, {"subjects": "ab", "roleRef": []}, {"rules": 5}, {"spec": {"containers": 7, "volumes": "x"}}, {"rules": [{"verbs": None, "resources": 3}]}):
        for kind in ("clusterrolebindings", "clusterroles", "pods"):
            look_audit(json.dumps({**base, "requestObject": body, "objectRef": {"resource": kind}, "sourceIPs": [None], "responseStatus": {"code": "x"}}))


def test_right_tool():
    for text in (audit_log.sample_github_log(), audit_log.sample_kube_log(), json.dumps(json.loads(kube("get", "pods")), indent=2)):
        assert tool_for_text(text) == tool_for_file("audit.json", text.encode()) == tool_for_file("audit.log", text.encode()) == "audit_log"
    assert tool_for_text('{"action": "repo.access"}') != "audit_log"


def test_together():
    web = '203.0.113.88 - - [13/Jan/2027:17:00:00 +0000] "GET /?q=<script>alert(1)</script> HTTP/1.1" 200 12 "-" "x"\n' * 3
    looked = look_together([("audit.json", audit_log.sample_github_log().encode()), ("k.log", audit_log.sample_kube_log().encode()), ("access.log", web.encode())])
    assert not looked.problems and looked.people[0].ip == "203.0.113.88" and set(looked.people[0].kinds) == {"웹", "GitHub", "쿠버네티스"}


def test_screens(client):
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/logs/audit").get_data(as_text=True))[1]
    for sample, words in (("github", "저장소를 공개로 바꿈"), ("kube", "파드의 열쇠를")):
        assert words in client.post("/logs/audit", data={"csrf_token": token, "sample": sample}).get_data(as_text=True)
        assert words in client.post("/logs/audit", data={"csrf_token": token, "sample": sample, "format": "txt"}).get_data(as_text=True)


def test_ready(client):
    empty = client.get("/logs/ready?h=nothing").get_data(as_text=True)
    assert "켜는 방법" not in empty and "법으로 정한 기간" in empty
    page = client.get("/logs/ready?h=web&h=kube").get_data(as_text=True)
    assert "audit-policy.yaml" in page and "log_format watch" in page and "postgresql.conf" not in page and "/logs/audit" in page
    text = client.get("/logs/ready?h=dns&format=txt")
    assert text.mimetype == "text/plain" and "어떤 자료를 봤나? 답해 줄 기록이 없습니다." in text.get_data(as_text=True)


def test_every_question_can_be_answered():
    assert all(set(found) <= log_ready.KEYS and found for _q, found in log_ready.QUESTIONS)
    assert set().union(*(found for _q, found in log_ready.QUESTIONS)) == log_ready.KEYS
