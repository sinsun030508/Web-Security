"""새어 나간 열쇠 알아보기. 시험에 쓰는 열쇠는 모두 여기서 지어낸다(저장소의 비밀 값 검사에 걸리지 않게 조각으로 적는다)."""

import re

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.code_base import cover
from lab.code_check import check_code
from lab.key_shapes import END, SHAPES, START, aws_account, github_real, tail
from lab.key_tool import letters, look_keys, made_github, sample
from lab.regex_check import LOOKS, judge

CAPITAL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
HEX = "0123456789abcdef"
MADE = {
    "aws": "AKIA" + letters(16, 5, CAPITAL), "aws-temp": "ASIA" + letters(16, 9, CAPITAL), "github": made_github(3), "github-fine": "github" + "_pat_" + letters(22, 3) + "_" + letters(59, 4),
    "github-app": "ghs" + "_1234567_eyJ" + letters(120, 3) + "." + "eyJ" + letters(200, 4) + "." + letters(86, 5),
    "gitlab": "glpat" + "-" + letters(20, 3), "npm": "npm" + "_" + letters(36, 3), "pypi": "pypi" + "-AgE" + letters(120, 3), "rubygems": "rubygems" + "_" + letters(48, 3, HEX), "docker": "dckr" + "_pat_" + letters(27, 3),
    "slack": "xoxb" + "-" + "731904528816-" + letters(24, 3), "slack-hook": "https://hooks." + "slack.com/services/T" + letters(9, 3, CAPITAL) + "/B" + letters(9, 4, CAPITAL) + "/" + letters(24, 5),
    "discord-hook": "https://discord" + ".com/api/webhooks/" + "112233445566778899/" + letters(68, 3), "telegram": "712345678:" + "AA" + letters(33, 3), "stripe": "sk" + "_live_" + letters(24, 3), "stripe-test": "sk" + "_test_" + letters(24, 3),
    "stripe-public": "pk" + "_live_" + letters(24, 3), "toss": "live" + "_gsk_" + letters(24, 3), "toss-test": "test" + "_ck_" + letters(24, 3), "anthropic": "sk-ant" + "-api03-" + letters(95, 3),
    "openai": "sk-proj" + "-" + letters(20, 3) + "T3Blbk" + "FJ" + letters(20, 4), "google": "AIza" + letters(35, 3), "google-auth": "AQ" + "." + letters(50, 3), "google-client": "GOCSPX" + "-" + letters(28, 3), "google-token": "ya29" + "." + letters(60, 3),
    "azure-client": "abc8Q" + "~" + letters(34, 3), "sendgrid": "SG" + "." + letters(22, 3) + "." + letters(43, 4), "mailgun": "key" + "-" + letters(32, 3, HEX), "twilio": "SK" + letters(32, 3, HEX), "digitalocean": "dop" + "_v1_" + letters(64, 3, HEX),
    "vault": "hvs" + "." + letters(90, 3), "terraform": letters(14, 3) + ".atlas" + "v1." + letters(67, 4), "databricks": "dapi" + letters(32, 3, HEX), "huggingface": "hf" + "_" + letters(34, 3, "abcdefghijklmnop"), "shopify": "shpat" + "_" + letters(32, 3, HEX),
    "supabase": "sb_secret" + "_" + letters(31, 3), "supabase-public": "sb_publishable" + "_" + letters(31, 3), "notion": "ntn" + "_" + letters(46, 3), "linear": "lin" + "_api_" + letters(40, 3), "grafana": "glsa" + "_" + letters(32, 3) + "_" + letters(8, 4, HEX),
    "postman": "PMAK" + "-" + letters(24, 3, HEX) + "-" + letters(34, 4, HEX), "age": "AGE-SECRET" + "-KEY-1" + letters(58, 3, CAPITAL), "cloudflare": "v1.0-" + letters(24, 3, HEX) + "-" + letters(146, 4, HEX), "webhook-sign": "whsec" + "_" + letters(32, 3),
}


def one(text):
    key, = look_keys(text).keys
    return key


@pytest.mark.parametrize("kind", MADE)
def test_every_shape_is_known_and_hidden(kind):
    value = MADE[kind]
    for text in (value, f'const KEY = "{value}";', f"KEY={value}\n", f"열쇠는 {value} 입니다", f"<b>{value}</b>"):
        key = one(text)
        assert key.shape.key == kind and key.severity in (key.shape.level, "중간")
        assert value[-12:] not in key.shown and key.shown.count("****") == 1
    assert tool_for_text(value) == "key_tool"
    assert key.shape.can and (not key.shape.level or key.shape.off and key.shape.look)


@pytest.mark.parametrize("kind", [s.key for s in SHAPES if s.sure])
def test_sure_shapes_are_covered_everywhere(kind):
    """코드 검사도 같은 모양을 알아보고 결과에서 가린다."""
    value = MADE[kind]
    assert value[-12:] not in cover(f"x = {value}")
    assert [i.key for i in check_code(f'client = connect("{value}")\n').issues] == ["secret"]


def test_the_rest_is_in_the_list():
    assert {s.key for s in SHAPES} - set(MADE) == {"google-json", "aws-secret", "azure-storage", "private", "database", "jwt"}
    assert len({s.name for s in SHAPES}) == len(SHAPES)


def test_github():
    assert github_real(made_github(8)) is True and github_real("ghp" + "_" + "a" * 36) is False and github_real("ghs" + "_1_eyJ") is None
    assert len(tail("a")) == 6
    broken = made_github(8)[:-1] + "_"
    assert not look_keys(broken).keys
    assert one("ghp" + "_" + letters(36, 5)).severity == "낮음"
    new = "ghs" + "_1234567_eyJ" + letters(120, 3) + "." + "eyJ" + letters(200, 4) + "." + letters(86, 5)
    assert one(new).shape.key == "github-app" and letters(86, 5) not in cover(new)


def test_aws():
    assert aws_account("ASIAQNZGKIQY56JQ7WML") == "029608264753"  # 널리 알려진 설명 글의 예
    alone, both = look_keys(MADE["aws"]).keys, look_keys(MADE["aws"] + "\naws_secret_access_key = " + letters(40, 6)).keys
    assert [k.severity for k in alone] == ["중간"] and [k.severity for k in both] == ["높음", "높음"]
    assert one("AKIAIOSFODNN7" + "EXAMPLE").severity == ""


@pytest.mark.parametrize("url, severity", [
    ("postgresql://app:Tq8vLm2x@db.shop.example/app", "높음"), ("mysql://root:Tq8vLm2x@localhost:3306/app", "낮음"), ("redis://:Tq8vLm2x@10.0.0.5:6379/0", "높음"), ("mongodb+srv://a:Tq8vLm2x@c.mongodb.example/x", "높음"),
])
def test_database(url, severity):
    key = one(url)
    assert key.severity == severity and "Tq8vLm2x" not in repr((key.shown, key.notes))


@pytest.mark.parametrize("text", [
    "postgresql://user:password@db/app", "postgresql://user:${DB_PASSWORD}@db/app", "postgresql://user:<password>@db/app", "task-key-name sk-learn pk_id", "import sklearn", "SKU1234", "https://hooks.slack.com/services/", "SG.name.value",
    "AKIAnotakey", "key-value", "a AIza b", "eyJhbGciOiJIUzI1NiJ9", "hf_model_name", "sk-" + "a" * 48, '{"type": "service_account"}',
])
def test_not_a_key(text):
    assert not look_keys(text).keys


def test_private_key_and_service_account():
    body = "\n".join(letters(64, n) for n in range(4))
    head, foot = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
    key = one(f"{head}\n{body}\n{foot}")
    assert key.severity == "높음" and body[:20] not in key.shown
    assert one(f"{head}\n...\n{foot}").severity == ""
    line = f'{{"type": "service_account", "private_key": "{head}\\n{letters(64, 1)}\\n{foot}\\n"}}'
    assert one(line).shape.key == "google-json"


@pytest.mark.parametrize("shape", SHAPES, ids=lambda s: s.key)
def test_shapes_do_not_explode(shape):
    risk = judge(shape.pattern, search=False)
    assert risk.level != "높음" or LOOKS in risk.notes


def test_sure_shapes_start_and_end_alike():
    """SURE는 앞뒤를 한 번만 적으므로 모두 같은 앞뒤를 써야 한다."""
    assert all(s.pattern.startswith(START) and s.pattern.endswith(END) and "?P<" not in s.pattern for s in SHAPES if s.sure)


def test_groups_and_names():
    value = MADE["stripe"]
    looked = look_keys(f"a={value}\nb={value}\nADMIN_PASSWORD=Tq8vLm2xWz\nDEBUG=true\n")
    assert looked.keys[0].lines == [1, 2] and looked.named == [("ADMIN_PASSWORD", 3)] and looked.urgent == 1
    with pytest.raises(ValueError):
        look_keys("  ")


def test_sample_and_screen(client):  # noqa: F811
    looked = look_keys(sample())
    assert looked.urgent == 5 and [n for n, _ in looked.named] == ["ADMIN_PASSWORD"] and tool_for_text(sample()) == "key_tool"
    page = send(client, "/tools/keys", sample="1").get_data(as_text=True)
    values = re.findall(r"(?m)=(\S{12,})$", sample())
    assert "GitHub 개인 토큰" in page and "sev-높음" in page and not any(v[-10:] in page for v in values)
    assert "열쇠가 적힌 글을" in send(client, "/tools/keys", text="").get_data(as_text=True)
