import json
import random
import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code, suffix
from lab.code_policy import read

GITHUB = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"


def look(*rows, wrap=None):
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", **row} for row in rows]}
    return check_code(json.dumps(wrap(policy) if wrap else policy, indent=1)).issues


def titles(*rows, **more):
    return [(i.severity, i.title) for i in look(*rows, **more)]


@pytest.mark.parametrize("row, title", [
    ({"Action": "*", "Resource": "*"}, "모든 것을 할 수 있는 권한"), ({"Action": ["s3:GetObject", "*"], "Resource": ["*"]}, "모든 것을 할 수 있는 권한"),
    ({"Action": "s3:*", "Resource": "*"}, "s3 서비스의 모든 동작을 허락함"), ({"Action": "S3:*", "Resource": "arn:aws:s3:::*"}, "s3 서비스의 모든 동작을 허락함"),
    ({"NotAction": "iam:*", "Resource": "*"}, "몇 가지만 빼고 모두 허락함"), ({"Action": "s3:GetObject", "NotResource": "arn:aws:s3:::a/*"}, "몇 군데만 빼고 모두 허락함"),
    ({"Action": "s3:GetObject", "NotPrincipal": {"AWS": "111122223333"}, "Resource": "*"}, "몇 명만 빼고 모두에게 허락함"),
    ({"Action": "iam:CreateAccessKey", "Resource": "*"}, "스스로 관리자가 될 수 있는 권한"), ({"Action": "iam:Attach*", "Resource": "arn:aws:iam::111122223333:role/*"}, "스스로 관리자가 될 수 있는 권한"),
    ({"Action": "iam:*", "Resource": "*"}, "스스로 관리자가 될 수 있는 권한"), ({"Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "*"}, "아무 역할이나 넘겨줄 수 있음"),
    ({"Action": "s3:*", "Principal": "*", "Resource": "arn:aws:s3:::a/*"}, "아무 계정에나 권한을 줌"), ({"Action": "sqs:SendMessage", "Principal": {"AWS": ["*"]}, "Resource": "*"}, "아무 계정에나 권한을 줌"),
    ({"Action": "s3:ListBucket", "Principal": "*", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "true"}}}, "아무 계정에나 권한을 줌"),
    ({"Action": "s3:ListBucket", "Principal": "*", "Resource": "*", "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}}, "아무 계정에나 권한을 줌"),
])
def test_too_wide(row, title):
    assert titles(row) == [("높음" if title.endswith(("권한", "줌", "모두에게 허락함", "넘겨줄 수 있음")) else "중간", title)]
    assert titles({**row, "Effect": "Deny"}) == []


@pytest.mark.parametrize("row", [
    {"Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::a/*"}, {"Action": "s3:*", "Resource": ["arn:aws:s3:::a", "arn:aws:s3:::a/*"]}, {"Action": "ec2:Describe*", "Resource": "*"},
    {"Action": "logs:*", "Resource": "*"}, {"Action": "iam:CreateAccessKey", "Resource": "arn:aws:iam::*:user/${aws:username}"}, {"Action": "iam:Get*", "Resource": "*"},
    {"Action": "iam:PassRole", "Resource": "arn:aws:iam::111122223333:role/shop"}, {"Action": "iam:PassRole", "Resource": "*", "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}},
    {"Action": "s3:ListBucket", "Principal": "*", "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}, {"Action": "kms:*", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Resource": "*"},
    {"Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}}, {"Action": "sts:AssumeRole", "Principal": {"AWS": "arn:aws:iam::111122223333:role/ci"}},
])
def test_narrow_policies_are_quiet(row):
    assert titles(row) == []


def test_pass_role_depends_on_the_rest():
    assert titles({"Action": "iam:PassRole", "Resource": "*"}) == [("중간", "아무 역할이나 넘겨줄 수 있음")]
    assert titles({"Action": "iam:PassRole", "Resource": "*"}, {"Action": "ec2:RunInstances", "Resource": "*"}) == [("높음", "아무 역할이나 넘겨줄 수 있음")]
    assert titles({"Action": "s3:GetObject", "Principal": "*", "Resource": "arn:aws:s3:::a/*"}) == [("중간", "저장소의 파일을 누구나 보게 함")]


@pytest.mark.parametrize("subject, level", [
    (None, "높음"), ("*", "높음"), ("repo:*", "높음"), ("repo:my-shop*/shop:*", "높음"), ("repo:*/shop:ref:refs/heads/main", "높음"),
    ("repo:my-shop/shop:ref:refs/heads/main", ""), ("repo:my-shop/shop:*", ""), ("repo:my-shop/*", ""), ("repo:my-shop@123456/shop@456789:ref:refs/heads/main", ""),
    (["repo:my-shop/*", "repo:my-shop@123/*"], ""), (["repo:my-shop/*", "repo:other*/x:*"], "높음"),
])
def test_github_actions_trust(subject, level):
    tests = {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}
    if subject:
        tests["StringLike"] = {"token.actions.githubusercontent.com:sub": subject}
    found = look({"Action": "sts:AssumeRoleWithWebIdentity", "Principal": {"Federated": GITHUB}, "Condition": tests})
    assert [i.severity for i in found] == ([level] if level else []) and all("githubusercontent.com:sub" in i.good for i in found)


def test_other_accounts():
    row = {"Action": "sts:AssumeRole", "Principal": {"AWS": "arn:aws:iam::210987654321:root"}}
    assert titles(row) == [("낮음", "다른 계정이 역할을 맡게 함")] and titles({**row, "Condition": {"StringEquals": {"sts:ExternalId": "a"}}}) == []


def test_same_verdict_in_terraform():
    encoded = '''resource "aws_iam_role" "ci" {
  # 배포

  assume_role_policy = jsonencode({
    Statement = [{
      # 깃허브
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = { StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" } }
    }]
  })
}
'''
    issue, = check_code(encoded, "a.tf").issues
    assert issue.line == 9 and "아무 GitHub Actions" in issue.title and "StringLike = {" in issue.good
    document = '''data "aws_iam_policy_document" "a" {
  statement {
    actions   = ["iam:PassRole", "ec2:RunInstances"]
    resources = ["*"]
  }
  statement {
    actions = ["s3:ListBucket"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    %s
  }
}
'''
    limit = 'condition {\n test = "StringEquals"\n variable = "aws:PrincipalOrgID"\n values = ["o-1"]\n }'
    assert [(i.line, i.severity) for i in check_code(document % "", "a.tf").issues] == [(3, "높음"), (10, "높음")]
    assert [i.line for i in check_code(document % limit, "a.tf").issues] == [3]


def test_lines_and_wrapping():
    issue, = look({"Action": ["s3:GetObject", "ec2:*"], "Resource": "*"}, wrap=lambda p: {"PolicyVersion": {"Document": p}})
    assert issue.source == '"ec2:*"' and issue.line == 10
    one = check_code('{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}').issues
    assert [i.line for i in one] == [1]


def test_reading_is_found_and_safe():
    text = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}, indent=1)
    assert suffix("trust-policy.json") == ".policy.json" and suffix("data.json") == ".json"
    assert tool_for_text(text) == tool_for_file("a.json", text.encode()) == "code_checker" and check_code(text, "a.json").lang == "deploy"
    assert check_code(text[:-3]).error
    dice, began = random.Random(3), time.perf_counter()
    for _ in range(300):
        rows = list(text)
        for _ in range(dice.randint(1, 10)):
            rows[dice.randrange(len(rows))] = dice.choice("{}[]\"':,\\*\n ")
        check_code("".join(rows), "policy.json")
    for part in ("[", "{", '{"a":', '"', " ", "\n", "a", '{"Statement":[', "\\", ","):
        check_code(part * (390_000 // len(part)), "policy.json")
        if part not in ("a", '"', "\\"):  # 따옴표 없는 낱말 하나로 읽힌다
            with pytest.raises(ValueError):
                read(part * 1000)
    assert time.perf_counter() - began < 10
