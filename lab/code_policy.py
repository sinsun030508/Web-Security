"""AWS 권한 정책 검사: 권한 정책, 역할을 맡을 사람을 정하는 신뢰 정책, 저장소 같은 자원의 정책에서 너무 넓은 곳을 찾는다.

JSON으로 적은 정책과 Terraform에 적은 정책을 같은 기준으로 본다. 규칙은 2026-12-26에 AWS IAM과 GitHub Actions 문서에서 확인했다.
정책 하나만 보므로, 다른 정책의 거부(Deny)나 권한 경계로 막혀 있는지는 알 수 없다.
"""

import re
from fnmatch import fnmatchcase

MAX_DEPTH = 40
TOKEN = re.compile(r'\s*(?:("(?:[^"\\\n]|\\.)*")|([\[\]{},:=])|((?:"|[^\s\[\]{},:="])[^\s\[\]{},:=]*))')
# 이 가운데 하나만 있어도 관리자 권한을 가진 정책이나 열쇠를 스스로 만들 수 있다.
CLIMB = {name.lower(): how for name, how in {
    "iam:CreatePolicyVersion": "지금 쓰는 정책을 관리자 권한으로 고쳐 쓸 수 있습니다", "iam:SetDefaultPolicyVersion": "더 넓던 옛 정책으로 되돌릴 수 있습니다",
    "iam:AttachUserPolicy": "자기 계정에 관리자 정책을 붙일 수 있습니다", "iam:AttachGroupPolicy": "자기 그룹에 관리자 정책을 붙일 수 있습니다", "iam:AttachRolePolicy": "자기가 맡은 역할에 관리자 정책을 붙일 수 있습니다",
    "iam:PutUserPolicy": "자기 계정에 새 권한을 적어 넣을 수 있습니다", "iam:PutGroupPolicy": "자기 그룹에 새 권한을 적어 넣을 수 있습니다", "iam:PutRolePolicy": "자기가 맡은 역할에 새 권한을 적어 넣을 수 있습니다",
    "iam:AddUserToGroup": "자기를 관리자 그룹에 넣을 수 있습니다", "iam:UpdateAssumeRolePolicy": "관리자 역할을 자기도 맡을 수 있게 고칠 수 있습니다",
    "iam:CreateAccessKey": "관리자의 열쇠를 새로 만들어 쓸 수 있습니다", "iam:CreateLoginProfile": "관리자의 콘솔 비밀번호를 만들 수 있습니다", "iam:UpdateLoginProfile": "관리자의 콘솔 비밀번호를 바꿀 수 있습니다",
}.items()}
# 넘겨받은 역할의 권한으로 내 코드를 돌리는 일
RUNS = {name.lower() for name in ("ec2:RunInstances", "lambda:CreateFunction", "ecs:RunTask", "ecs:RegisterTaskDefinition", "glue:CreateJob", "glue:CreateDevEndpoint", "cloudformation:CreateStack",
                                  "sagemaker:CreateNotebookInstance", "sagemaker:CreateTrainingJob", "codebuild:CreateProject", "datapipeline:CreatePipeline", "states:CreateStateMachine")}
# 누구나 가입해 쓰는 곳이라, 내 저장소인지까지 확인해야 하는 발급자
ISSUERS = {"token.actions.githubusercontent.com": ("GitHub Actions", "repo:my-shop/shop:ref:refs/heads/main"), "gitlab.com": ("GitLab", "project_path:my-shop/shop:ref_type:branch:ref:main"),
           "app.terraform.io": ("Terraform Cloud", "organization:my-shop:project:shop:workspace:prod:run_phase:apply")}
WEAK = {"aws:securetransport", "aws:referer", "aws:useragent", "s3:x-amz-acl", "s3:x-amz-server-side-encryption"}  # 누구나 맞출 수 있는 조건


class Node:
    """줄 번호가 붙은 JSON 한 조각."""

    def __init__(self, line, value=""):
        self.line, self.value, self.items, self.rows = line, value, {}, []

    def get(self, name):
        return self.items.get(name.lower(), Node(self.line))

    def words(self):
        """글자 값들: (값, 줄)"""
        todo, found = [self], []
        while todo:
            node = todo.pop()
            if node.value:
                found.append((node.value, node.line))
            todo += [*reversed(node.rows), *reversed(node.items.values())]
        return found

    def has(self, name):
        return name.lower() in self.items


def read(text, line=1) -> Node:
    """JSON과 Terraform의 `{ 이름 = 값 }`을 함께 읽는다. 읽지 못하면 ValueError."""
    tokens, at = [], 0
    for m in TOKEN.finditer(text):
        if m.start() != at:
            raise ValueError
        line += text.count("\n", at, m.start(m.lastindex))
        at = m.end()
        tokens.append((m[1] or m[2] or m[3], line, bool(m[2])))
    if text[at:].strip() or not tokens:
        raise ValueError
    spot = 0

    def value(depth):
        nonlocal spot
        if depth > MAX_DEPTH or spot >= len(tokens):
            raise ValueError
        word, no, sign = tokens[spot]
        node = Node(no)
        spot += 1
        if not sign:
            node.value = re.sub(r"\\(.)", r"\1", word[1:-1]) if word[0] == word[-1] == '"' and len(word) > 1 else word
            return node
        if word not in "[{":
            raise ValueError
        close = {"[": "]", "{": "}"}[word]
        while True:
            if spot >= len(tokens):
                raise ValueError
            word, no, sign = tokens[spot]
            if word == close and sign:
                spot += 1
                return node
            if word == "," and sign:
                spot += 1
            elif close == "]":
                node.rows.append(value(depth + 1))
            else:
                if sign or spot + 1 >= len(tokens) or tokens[spot + 1][0] not in (":", "=") or not tokens[spot + 1][2]:
                    raise ValueError
                spot += 2
                node.items[word.strip('"').lower()] = value(depth + 1)
                node.items[word.strip('"').lower()].line = no

    top = value(0)
    if spot != len(tokens):
        raise ValueError
    return top


def is_policy(text) -> bool:
    return bool(re.match(r"\s*[\[{]", text)) and bool(re.search(r'"Statement"\s*:\s*[\[{]', text)) and bool(re.search(r'"Effect"\s*:\s*"(?:Allow|Deny)"', text))


def find_statements(top):
    """정책이 다른 JSON 안에 들어 있어도 찾는다(`aws iam get-policy-version`의 결과, CloudFormation)."""
    todo, found = [top], []
    while todo:
        node = todo.pop()
        if node.has("Statement"):
            inner = node.get("Statement")
            found.append(inner.rows or [inner])
        todo += [*node.rows, *(child for name, child in node.items.items() if name != "statement")]
    return found


# ---- 판정 ----

class Rule:
    """허락하는 문장 하나."""

    def __init__(self, node):
        self.node = node
        self.actions = [(word.lower(), no) for word, no in node.get("Action").words()]
        self.resources = [word for word, _no in node.get("Resource").words()]
        who = node.get("Principal")
        self.anyone = next((no for word, no in (who.words() if not who.items else who.get("AWS").words()) if word == "*"), 0)
        self.accounts = who.get("AWS").words()
        self.issuers = who.get("Federated").words()
        self.owned = node.has("Principal") or node.has("NotPrincipal")
        self.tests = {}  # 조건 이름 → 값들
        for kind in node.get("Condition").items.values():
            for name, values in kind.items.items():
                self.tests.setdefault(name, []).extend(values.words())

    @property
    def wide(self):
        """자원을 좁히지 않았는지. 자기 이름만 허락하는 `${aws:username}`은 좁힌 것이다."""
        return any(re.fullmatch(r"\*|arn:[^:]*:\w+:[^:]*:[^:]*:(?:\*|(?:user|role|group|policy|function|instance)/\*)|arn:aws:s3:::\*(?:/\*)?", r) for r in self.resources)

    @property
    def limited(self):
        return any(name not in WEAK and not any(value in ("0.0.0.0/0", "::/0", "*") for value, _no in values) for name, values in self.tests.items())

    def may(self, names):
        """허락한 동작 가운데 names에 드는 것: (이름, 줄)"""
        return [(name, no) for action, no in self.actions if action not in ("*", "*:*") for name in names if fnmatchcase(name, action.replace("[", "[[]"))]


def line_of(rule, name):
    return rule.node.get(name).line


def check_rules(statements, out, style="json"):
    """정책 하나의 문장들을 본다. 판정은 허락(Allow)하는 문장에만 한다."""
    def add(level, title, line, why, fix, good, deep="access"):
        good = re.sub(r'"([\w:.-]+)": ', lambda m: (m[1] if m[1].isalnum() else f'"{m[1]}"') + " = ", good) if style == "hcl" else good
        out.add(level, title, line, why, fix, good, deep)

    rules = [Rule(node) for node in statements if node.get("Effect").value.lower() == "allow"]
    passing, running, climbing = [], [], []
    for rule in rules:
        everything = next((no for action, no in rule.actions if action in ("*", "*:*")), 0)
        if everything and "*" in rule.resources:
            add("높음", "모든 것을 할 수 있는 권한", everything, "이 권한을 가진 열쇠 하나가 새면 계정 전체를 빼앗깁니다.", "쓰는 동작과 자원만 적습니다.", '"Action": ["s3:GetObject"],\n"Resource": "arn:aws:s3:::shop-photos/*"')
        elif rule.wide and (whole := next(((action, no) for action, no in rule.actions if re.fullmatch(r"[\w-]+:\*", action)), None)) and not rule.owned:
            name = whole[0].partition(":")[0]
            if name not in ("iam", "logs", "cloudwatch", "xray"):
                add("중간", f"{name} 서비스의 모든 동작을 허락함", whole[1], "보기만 하면 되는 프로그램도 지우고 바꿀 수 있습니다. 열쇠가 새면 이 서비스의 자료를 모두 잃을 수 있습니다.", "쓰는 동작만 적고, 자원도 이름으로 좁힙니다.",
                    f'"Action": ["{ {"s3": "s3:GetObject", "ec2": "ec2:DescribeInstances", "dynamodb": "dynamodb:GetItem", "sqs": "sqs:SendMessage", "lambda": "lambda:InvokeFunction"}.get(name, name + ":쓰는_동작") }"],\n"Resource": "쓰는 자원의 ARN"')
        if rule.node.has("NotPrincipal"):
            add("높음", "몇 명만 빼고 모두에게 허락함", line_of(rule, "NotPrincipal"), "`NotPrincipal`에 적지 않은 사람은 로그인하지 않았어도 모두 허락됩니다.", "`Principal`에 허락할 사람만 적습니다.", '"Principal": {"AWS": "arn:aws:iam::111122223333:role/shop"}')
        if rule.node.has("NotAction") and not rule.owned:
            add("중간", "몇 가지만 빼고 모두 허락함", line_of(rule, "NotAction"), "적지 않은 동작은 앞으로 새로 생기는 서비스까지 모두 허락됩니다. 막으려고 적은 것처럼 보여 놓치기 쉽습니다.", "`Action`에 쓰는 동작만 적습니다.", '"Action": ["s3:GetObject", "s3:PutObject"]')
        if rule.node.has("NotResource"):
            add("중간", "몇 군데만 빼고 모두 허락함", line_of(rule, "NotResource"), "적지 않은 자원은 새로 만든 것까지 모두 허락됩니다.", "`Resource`에 쓰는 자원만 적습니다.", '"Resource": "arn:aws:s3:::shop-photos/*"')
        if rule.anyone and not rule.limited:
            check_anyone(rule, add)
        check_trust(rule, add)
        if rule.owned or rule.limited or everything and "*" in rule.resources:
            continue
        if rule.wide:
            climbing += rule.may(CLIMB)
            if "iam:passedtoservice" not in rule.tests:
                passing += rule.may(["iam:passrole"])
        running += rule.may(RUNS)
    if climbing:
        name, line = climbing[0]
        add("높음", "스스로 관리자가 될 수 있는 권한", line, f"{CLIMB[name]}. 이 정책이 좁아 보여도 관리자 권한을 준 것과 같습니다.", "사람의 권한을 다루는 일은 관리자만 하게 합니다. 자기 비밀번호나 열쇠를 바꾸는 일이라면 자기 이름으로만 좁힙니다.",
            '"Action": ["iam:ChangePassword", "iam:GetUser"],\n"Resource": "arn:aws:iam::*:user/${aws:username}"')
    if passing and (not climbing or passing[0][1] != climbing[0][1]):
        line = passing[0][1]
        why = "아무 역할이나 서버나 함수에 붙일 수 있습니다."
        why += " 이 정책은 서버나 함수를 만드는 것도 허락하므로, 관리자 역할을 붙여 그 권한으로 무엇이든 할 수 있습니다." if running else " 서버나 함수를 만드는 권한과 만나면, 관리자 역할을 붙여 그 권한을 쓸 수 있습니다."
        add("높음" if running else "중간", "아무 역할이나 넘겨줄 수 있음", line, why, "넘길 역할을 이름으로 적고, 어느 서비스에 넘기는지도 정합니다.",
            '"Action": "iam:PassRole",\n"Resource": "arn:aws:iam::111122223333:role/shop-web",\n"Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}')


def check_anyone(rule, add):
    names = [action for action, _no in rule.actions]
    if names and all(name in ("s3:getobject", "s3:getobjectversion") for name in names):
        add("중간", "저장소의 파일을 누구나 보게 함", rule.anyone, "주소를 아는 사람은 누구나 내려받을 수 있습니다. 홈페이지 그림처럼 공개할 것만 있다면 괜찮지만, 백업이나 회원 자료를 함께 두면 같이 공개됩니다.", "공개할 파일만 다른 저장소에 두고, CloudFront 같은 앞단으로만 내보냅니다.",
            '"Principal": {"Service": "cloudfront.amazonaws.com"},\n"Condition": {"StringEquals": {"AWS:SourceArn": "arn:aws:cloudfront::111122223333:distribution/E1EXAMPLE"}}')
    else:
        add("높음", "아무 계정에나 권한을 줌", rule.anyone, "좁히는 조건이 없어, 다른 사람의 AWS 계정이나 로그인하지 않은 사람도 쓸 수 있습니다." + (" 적어 둔 조건은 누구나 맞출 수 있는 것입니다." if rule.tests else ""), "받을 계정이나 서비스를 적습니다.",
            '"Principal": {"Service": "ec2.amazonaws.com"}' if any("assumerole" in name for name in names) else '"Principal": {"AWS": "arn:aws:iam::111122223333:role/shop"}')


def check_trust(rule, add):
    """역할을 맡을 사람을 정하는 신뢰 정책."""
    names = {action for action, _no in rule.actions}
    if "sts:assumerolewithwebidentity" in names:
        for host, (name, sample) in ISSUERS.items():
            where = next((no for word, no in rule.issuers if word.lower().endswith("oidc-provider/" + host)), 0) or (rule.issuers[0][1] if rule.issuers and any(test.startswith(host + ":") for test in rule.tests) else 0)
            if not where:
                continue
            subjects = rule.tests.get(host + ":sub", [])
            good = f'"Condition": {{\n  "StringEquals": {{"{host}:aud": "sts.amazonaws.com"}},\n  "StringLike": {{"{host}:sub": "{sample}"}}\n}}'
            fix = f"`{host}:sub`에 내 저장소와 브랜치를 적습니다." + (" 2026년 7월 15일 뒤에 만든 저장소는 `repo:my-shop@주인번호/shop@저장소번호:…`처럼 번호가 붙은 모양입니다." if name == "GitHub Actions" else "")
            if not subjects:
                add("높음", f"아무 {name} 작업이나 역할을 맡을 수 있음", where, f"{name}는 누구나 가입해 쓸 수 있는데, 어느 저장소의 작업인지 확인하지 않습니다. 남의 저장소에서 돌린 작업도 이 역할의 권한을 받습니다. `aud`는 모두 같은 값이라 막아 주지 못합니다.", fix, good)
            elif bad := next((no for word, no in subjects if re.match(r"[^:/]*[*?]|[a-z_]+:[^/:]*[*?][^/:]*(?:[/:]|$)", word) and not re.match(r"repo:[^/*?@]+@[^/]*/", word)), 0):
                add("높음", f"남의 {name} 작업도 역할을 맡을 수 있음", bad, "주인 이름에 `*`가 있어, 이름이 비슷한 남의 계정에서 돌린 작업도 맞습니다.", fix, good)
    if "sts:assumerole" in names and not rule.tests:
        outside = next(((word, no) for word, no in rule.accounts if re.fullmatch(r"\d{12}|arn:aws[\w-]*:iam::\d{12}:root", word)), None)
        if outside:
            number = re.search(r"\d{12}", outside[0])[0]
            add("낮음", "다른 계정이 역할을 맡게 함", outside[1], f"계정 {number}에서 권한을 받은 사람은 모두 이 역할을 맡을 수 있습니다. 내 계정이면 그대로 두어도 됩니다. 바깥 회사라면, 그 회사의 다른 고객이 내 역할을 대신 쓰게 만들 수 있습니다(혼동된 대리인).",
                "바깥 회사에 준 역할이면 그 회사가 정해 준 번호(ExternalId)를 확인합니다.", '"Condition": {"StringEquals": {"sts:ExternalId": "회사가_정해_준_번호"}}')


def check_policy(text, out):
    for statements in find_statements(read(text)):
        check_rules(statements, out)
