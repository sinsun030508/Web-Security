import gzip
import io
import json

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_file, tool_for_text
from lab.cloud_log import as_text, look_cloud, sample_cloud_log


def event(name, asked=None, at="10:00:00", who="mina", ip="192.0.2.15", kind="IAMUser", key="ASIAEXAMPLE", answer=None, **more):
    return {"eventTime": f"2026-12-25T{at}Z", "eventName": name, "eventSource": "x.amazonaws.com", "sourceIPAddress": ip, "awsRegion": "ap-northeast-2",
            "userIdentity": {"type": kind, "userName": who, "accessKeyId": key}, "requestParameters": asked, "responseElements": answer, **more}


def look(*events):
    return look_cloud(json.dumps({"Records": events}))


def titles(*events):
    return [(f.severity, f.title) for f in look(*events).findings]


def policy(**row):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", **row}]}


def opened(low, high, cidr="0.0.0.0/0", protocol="tcp"):
    return {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": protocol, "fromPort": low, "toPort": high, "ipRanges": {"items": [{"cidrIp": cidr}]}}]}}


def test_sample_tells_the_whole_story():
    looked = look_cloud(sample_cloud_log())
    assert {f.title for f in looked.findings} == {"관리자 권한을 붙임", "기록이나 감시를 끔", "방화벽을 모든 곳에 엶", "열쇠를 처음 보는 주소에서 씀", "무엇을 할 수 있는지 더듬어 봄",
                                                 "들어올 길을 새로 만듦", "비싼 서버나 많은 서버를 켬"}
    assert {f.actor for f in looked.findings} == {"203.0.113.88"} and looked.story == sorted(looked.story)
    text = as_text(looked)
    assert "start-logging" in text and "--user-name=support" in text and "AKIA" not in text


@pytest.mark.parametrize("name,asked,title", [
    ("StopLogging", {"name": "t"}, "기록이나 감시를 끔"), ("DeleteFlowLogs", {}, "기록이나 감시를 끔"), ("UpdateDetector", {"enable": False}, "기록이나 감시를 끔"),
    ("AttachRolePolicy", {"roleName": "a", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, "관리자 권한을 붙임"),
    ("PutUserPolicy", {"userName": "a", "policyDocument": json.dumps(policy(Action="*"))}, "관리자 권한을 붙임"),
    ("AddUserToGroup", {"userName": "a", "groupName": "Admins"}, "관리자처럼 보이는 그룹에 넣음"),
    ("UpdateAssumeRolePolicy", {"roleName": "a", "policyDocument": json.dumps(policy(Principal={"AWS": "*"}))}, "역할을 누구나 맡을 수 있게 함"),
    ("UpdateLoginProfile", {"userName": "other"}, "들어올 길을 새로 만듦"), ("DeactivateMFADevice", {"userName": "a"}, "2단계 인증을 뗌"),
    ("PutBucketPolicy", {"bucketName": "a", "bucketPolicy": policy(Principal="*")}, "저장소를 누구나 보게 함"),
    ("PutBucketAcl", {"bucketName": "a", "accessControlList": {"x-amz-grant-read": "uri=http://acs.amazonaws.com/groups/global/AllUsers"}}, "저장소를 누구나 보게 함"),
    ("PutBucketPublicAccessBlock", {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": False}}, "저장소의 공개 막기를 끔"),
    ("DeleteBucketPublicAccessBlock", {"bucketName": "a"}, "저장소의 공개 막기를 끔"),
    ("ModifySnapshotAttribute", {"snapshotId": "s", "createVolumePermission": {"add": {"items": [{"group": "all"}]}}}, "디스크나 DB의 사본을 모두에게 공개함"),
    ("ModifyDBSnapshotAttribute", {"valuesToAdd": ["210987654321"]}, "디스크나 DB의 사본을 다른 계정에 넘김"),
    ("AuthorizeSecurityGroupIngress", opened(5432, 5432), "방화벽을 모든 곳에 엶"), ("AuthorizeSecurityGroupIngress", opened(None, None, protocol="-1"), "방화벽을 모든 곳에 엶"),
    ("RunInstances", {"instanceType": "p4d.24xlarge"}, "비싼 서버나 많은 서버를 켬"), ("DeleteDBInstance", {"skipFinalSnapshot": True}, "되돌리기 어려운 지우기"),
])
def test_dangerous_actions(name, asked, title):
    (level, found), = titles(event(name, asked))
    assert found == title and level != "낮음"
    assert titles(event(name, asked, errorCode="AccessDenied")) == [("낮음", title + " (막힘)")]


@pytest.mark.parametrize("name,asked", [
    ("DescribeInstances", {}), ("UpdateDetector", {"enable": True}), ("UpdateTrail", {"name": "t"}), ("AttachRolePolicy", {"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
    ("PutRolePolicy", {"policyDocument": json.dumps(policy())}), ("PutRolePolicy", {"policyDocument": "{"}), ("PutRolePolicy", {"policyDocument": json.dumps(policy(Effect="Deny", Action="*"))}),
    ("UpdateLoginProfile", {"userName": "mina"}), ("PutBucketPolicy", {"bucketPolicy": policy(Principal={"AWS": "arn:aws:iam::111122223333:root"})}),
    ("PutBucketPolicy", {"bucketPolicy": policy(Principal="*", Condition={"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}})}),
    ("PutBucketPublicAccessBlock", {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}), ("AuthorizeSecurityGroupIngress", opened(443, 443)),
    ("AuthorizeSecurityGroupIngress", opened(22, 22, "192.0.2.15/32")), ("AuthorizeSecurityGroupIngress", opened(-1, -1, protocol="icmp")), ("RunInstances", {"instanceType": "t3.micro"}),
    ("ModifySnapshotAttribute", {"createVolumePermission": {"remove": {"items": [{"group": "all"}]}}}), ("DeleteDBInstance", {"skipFinalSnapshot": False}),
])
def test_ordinary_actions_are_quiet(name, asked):
    assert titles(event(name, asked)) == []


def test_console_logins():
    def login(at, ok, mfa="Yes", **more):
        return event("ConsoleLogin", None, at, answer={"ConsoleLogin": "Success" if ok else "Failure"}, additionalEventData={"MFAUsed": mfa}, **more)
    wrong = [login(f"10:00:{n:02}", False, "No", ip="203.0.113.9") for n in range(6)]
    assert titles(login("09:00:00", True)) == [] and titles(login("09:00:00", True, "No")) == [("중간", "2단계 인증 없이 콘솔에 들어옴")]
    assert titles(login("09:00:00", True, "No", kind="AssumedRole")) == []
    assert titles(*wrong) == [("중간", "콘솔 비밀번호 대입")] and titles(*wrong[:3]) == []
    assert titles(*wrong, login("10:01:00", True, ip="203.0.113.9")) == [("높음", "비밀번호를 맞혔을 수 있음")]
    assert titles(*wrong, login("10:01:00", True)) == [("중간", "콘솔 비밀번호 대입")]
    assert "이미 알고" in look(*wrong, login("10:01:00", False, ip="203.0.113.9")).findings[0].why


def test_root_and_keys():
    assert titles(event("ListBuckets", kind="Root")) == [("중간", "루트 계정을 씀")] and titles(event("ListBuckets", kind="Root", key="AKIAEXAMPLE")) == [("높음", "루트 계정의 열쇠를 씀")]
    home = [event("ListBuckets", at=f"09:00:0{n}", key="AKIAEXAMPLE", ip=f"192.0.2.{n}") for n in range(4)]
    assert titles(*home, event("ListBuckets", key="AKIAEXAMPLE", ip="203.0.113.9")) == [("중간", "열쇠를 처음 보는 주소에서 씀")]
    assert titles(*home, event("ListBuckets", key="ASIAEXAMPLE", ip="203.0.113.9")) == [] == titles(*home)
    assert titles(*home, event("ListBuckets", key="AKIAEXAMPLE", ip="athena.amazonaws.com")) == []


def test_bursts():
    names = [f"Describe{n}" for n in range(6)]
    assert titles(*[event(n, at=f"10:00:0{i}", errorCode="Client.UnauthorizedOperation") for i, n in enumerate(names)]) == [("중간", "무엇을 할 수 있는지 더듬어 봄")]
    assert titles(*[event("DescribeX", at=f"10:00:0{i}", errorCode="AccessDenied") for i in range(6)]) == []
    assert titles(*[event("GetSecretValue", {"secretId": f"s{i}"}, f"10:00:0{i}") for i in range(6)]) == [("중간", "비밀 값을 한꺼번에 읽음")]
    assert titles(*[event("GetSecretValue", {"secretId": "one"}, f"10:00:0{i}") for i in range(6)]) == []


def test_shapes():
    row = event("StopLogging")
    for text in (json.dumps(row), json.dumps([row]), json.dumps({"Events": [{"CloudTrailEvent": json.dumps(row)}]}), "\ufeff" + json.dumps(row) + "\n{broken\n" + json.dumps(row)):
        assert [f.title for f in look_cloud(text).findings] == ["기록이나 감시를 끔"]
    for text in ("", "{}", "[]", "null", "[" * 100_000, '{"Records": [1, null, {"eventName": "a", "eventTime": "9999"}]}', "hello"):
        with pytest.raises(ValueError):
            look_cloud(text)
    odd = look_cloud(json.dumps([row, {**row, "userIdentity": [1], "requestParameters": "x", "sourceIPAddress": None, "eventName": "RunInstances"}, {**row, "userIdentity": {"type": "AssumedRole", "arn": "a/b/c"}}]))
    assert odd.total == 3 and odd.skipped == 0


def test_names_cannot_add_commands():
    text = as_text(look(event("CreateUser", {"userName": "a; rm -rf /"}, who="b$(id)")))
    assert "aws iam" not in text


def test_page(client):  # noqa: F811
    page = send(client, "/logs/cloud", sample="1").text
    assert "시간순으로 본 일" in page and "되돌리는 명령" in page
    packed = gzip.compress(sample_cloud_log().encode())
    page = send(client, "/logs/cloud", file=(io.BytesIO(packed), "111122223333_CloudTrail_ap-northeast-2.json.gz")).text
    assert "확인할 문제 7가지" in page
    assert "attachment" in send(client, "/logs/cloud", sample="1", format="txt").headers["Content-Disposition"]
    assert "찾지 못했습니다" in send(client, "/logs/cloud", text="hello").text and "넣어 주세요" in send(client, "/logs/cloud").text
    assert client.get("/logs/sample-cloudtrail.json").json["Records"]


def test_any_tool_knows_it():
    text = sample_cloud_log()
    assert tool_for_text(text) == tool_for_file("a.json", text.encode()) == tool_for_file("1_CloudTrail_x.json.gz", gzip.compress(text.encode())) == "cloud_log"
    assert tool_for_text(json.dumps({"Events": [{"CloudTrailEvent": json.dumps({"eventSource": "iam.amazonaws.com"})}]})) == "cloud_log"


def test_visitors_from_other_repositories():
    def enter(second, repo, **more):
        return event("AssumeRoleWithWebIdentity", {"roleArn": "arn:aws:iam::111122223333:role/ci"}, f"10:00:{second:02}", who=f"repo:{repo}:ref:refs/heads/main", kind="WebIdentityUser", key="",
                     answer={"subjectFromWebIdentityToken": f"repo:{repo}:ref:refs/heads/main", "credentials": {"accessKeyId": f"ASIA{second}"}}, **more)
    ours = [enter(n, "shop/web") for n in range(3)]
    assert titles(*ours, enter(5, "shop/other")) == titles(*ours, enter(5, "shop@12/web@34")) == titles(*ours[:2], enter(5, "else/web")) == []
    assert titles(*ours, enter(5, "else/web", errorCode="AccessDenied")) == []
    found, = look(*ours, enter(5, "else/web"), event("PutObject", at="10:01:00", key="ASIA5", kind="AssumedRole"), event("PutObject", at="10:01:00", key="ASIA1", kind="AssumedRole")).findings
    assert found.severity == "높음" and found.frames == [4, 5] and "shop의 저장소" in found.why
