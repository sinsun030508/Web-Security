"""테라폼 상태 파일 살펴보기, 서버를 켤 때 넘기는 스크립트의 비밀 값 검사."""

import base64
import json

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study137 import STATE, WORD
from lab.code_check import check_code
from lab.key_tool import letters
from lab.tfstate_tool import SAMPLES, is_tfstate, look_tfstate, made_state

WORDS = letters(22, 9001)


def told(text):
    looked = look_tfstate(text)
    return {f.title: f.proof for f in looked.findings}, looked


def one(kind, values, marked=(), mode="managed", **more):
    return made_state([(mode, kind, "a", values, marked)], **more)


def test_shop_sample():
    found, looked = told(SAMPLES["shop"][1]())
    assert list(found) == ["비밀 값 4개가 글자 그대로 남음", "서버를 켤 때 넘기는 스크립트에 비밀 값이 있음", "관리용 포트가 인터넷 전체에 열려 있음", "비밀 값을 가리지 않고 출력함", "데이터베이스에 바깥 주소가 있음", "우리 시스템의 지도가 됨"]
    assert found["비밀 값을 가리지 않고 출력함"] == ["output.db_url = (가림)"] and found["관리용 포트가 인터넷 전체에 열려 있음"] == ["aws_security_group.db  MySQL(3306)"]
    assert [what for what, _how in looked.todo] == ["데이터베이스의 비밀번호", "클라우드의 열쇠", "비밀 보관소에 넣은 값", "그 밖의 비밀 값"]
    for no, size in ((137, 20), (138, 40), (139, 32)):
        assert letters(size, no) not in str(looked)


def test_good_samples():
    for key in ("good", "sealed"):
        found, _looked = told(SAMPLES[key][1]())
        assert found == {}


@pytest.mark.parametrize("kind, values, hit", [
    ("aws_db_instance", {"password": WORDS}, True), ("aws_db_instance", {"password": None, "password_wo_version": 3}, False), ("aws_db_instance", {"master_user_secret_kms_key_id": WORDS}, False),
    ("aws_ssm_parameter", {"type": "SecureString", "value": WORDS}, True), ("aws_ssm_parameter", {"type": "String", "value": "ap-northeast-2a"}, False),
    ("aws_secretsmanager_secret", {"name": "shop/db-password", "arn": "arn:aws:secretsmanager:ap-northeast-2:1:secret:a"}, False), ("kubernetes_secret", {"data": {"plain": WORDS}}, True),
    ("aws_cognito_user_pool", {"password_policy": [{"minimum_length": 12, "require_symbols": True, "temporary_password_validity_days": 7}]}, False),
    ("aws_lambda_function", {"environment": [{"variables": {"API_TOKEN": WORDS, "STAGE": "production"}}]}, True), ("aws_dynamodb_table", {"hash_key": "customer_id", "range_key": "created_at"}, False)])
def test_which_columns_are_secret(kind, values, hit):
    assert any("글자 그대로" in t for t in told(one(kind, values))[0]) is hit


def test_marked_column_with_a_plain_word():
    # 상태 파일이 가릴 것으로 적어 둔 칸은 값이 흔한 말이어도 알린다
    assert told(one("aws_db_instance", {"password": "changeme-please"}, ["password"]))[0]


def test_old_and_shown_shapes():
    old = json.dumps({"version": 3, "terraform_version": "0.11.14", "serial": 3, "lineage": "a", "modules": [{"path": ["root"], "outputs": {}, "resources": {"aws_db_instance.main": {"type": "aws_db_instance", "primary": {"id": "x", "attributes": {"password": WORDS, "port": "3306"}}}}}]})
    shown = json.dumps({"format_version": "1.0", "terraform_version": "1.13.4", "values": {"root_module": {"child_modules": [{"resources": [{"address": "module.db.aws_db_instance.main", "mode": "managed", "type": "aws_db_instance", "values": {"password": WORDS}, "sensitive_values": {"password": True}}]}]}}})
    assert told(old)[0]["비밀 값 1개가 글자 그대로 남음"] == ["aws_db_instance.main  password = (가림)"]
    assert told(shown)[0]["비밀 값 1개가 글자 그대로 남음"] == ["module.db.aws_db_instance.main  password = (가림)"]
    kept = json.dumps({"version": 3, "serial": 1, "lineage": "a", "backend": {"type": "s3", "config": {"bucket": "b", "access_key": None, "secret_key": WORDS}}})
    assert told(kept)[0]["상태를 두는 곳의 열쇠가 적혀 있음"] == ["backend.config.secret_key = (가림)"]


def test_script_is_opened():
    packed = base64.b64encode(f"#!/bin/bash\nexport API_TOKEN={WORDS}\n/opt/run.sh\n".encode()).decode()
    assert "안의 API_TOKEN" in told(one("aws_instance", {"user_data_base64": packed}))[0]["서버를 켤 때 넘기는 스크립트에 비밀 값이 있음"][0]
    calm = "#!/bin/bash\nDB_PASSWORD=$(aws secretsmanager get-secret-value --secret-id shop/db)\n"
    assert told(one("aws_instance", {"user_data": calm}))[0] == {}


def test_routing_and_errors():
    for _name, made in SAMPLES.values():
        assert is_tfstate(made()) and tool_for_text(made()) == "tfstate_tool"
    assert tool_for_file("terraform.tfstate", STATE.encode()) == "tfstate_tool" == tool_for_file("terraform.tfstate.backup", STATE.encode())
    for wrong in ("", "{}", "[]", 'resource "a" "b" {}', '{"version":3,"sources":[],"mappings":""}'):
        assert not is_tfstate(wrong)
        with pytest.raises(ValueError):
            look_tfstate(wrong)


def test_case_agrees_with_the_tool():
    found, looked = told(STATE)
    assert found["비밀 값 2개가 글자 그대로 남음"] == ["aws_db_instance.main  password = (가림)", "aws_iam_access_key.uploader  secret = (가림)"] and WORD not in str(looked)
    assert found["관리용 포트가 인터넷 전체에 열려 있음"] == ["aws_security_group.db  PostgreSQL(5432)"]


def test_screen():
    app = create_app(progress_path=None)
    app.config["TESTING"] = True
    with app.test_client() as client:
        client.get("/tools/tfstate")
        with client.session_transaction() as session:
            token = session["csrf_token"]
        page = client.post("/tools/tfstate", data={"csrf_token": token, "text": STATE}).text
        assert "새어 나갔다면 바꾸는 순서" in page and WORD not in page.partition("</form>")[2]


TF = 'resource "aws_instance" "web" {\n  ami = "ami-1"\n  user_data = <<-EOF\n    #!/bin/bash\n    %s\n  EOF\n}\n'


@pytest.mark.parametrize("row, severity", [
    ("echo DB_PASSWORD=${var.db_password} >> /etc/env", "중간"), ("echo ${random_password.db.result}", "중간"), ("export API_TOKEN=" + letters(24, 9002), "높음"),
    ("aws secretsmanager get-secret-value --secret-id ${var.db_secret_arn}", ""), ("export SECRET_NAME=${var.secret_name}", ""), ("DB_PASSWORD=$(cat /run/secret)", ""), ("# ${var.db_password}는 넣지 않는다", "")])
def test_launch_script(row, severity):
    issues = [i for i in check_code(TF % row, lang="deploy").issues if "스크립트에 비밀" in i.title]
    assert [(i.severity, i.line) for i in issues] == ([(severity, 5)] if severity else [])


def test_launch_script_in_a_call():
    text = 'resource "aws_instance" "web" {\n  user_data = templatefile("run.sh", {\n    host     = var.host\n    password = var.db_password\n  })\n}\n'
    assert [i.line for i in check_code(text, lang="deploy").issues if "스크립트에 비밀" in i.title] == [4]
