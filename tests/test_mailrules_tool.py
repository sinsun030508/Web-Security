"""메일 규칙 살펴보기와 암호화 코드 검사를 확인한다. 이름과 주소는 모두 지어낸 것이다."""

import json
import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study107 import LOG
from lab.code_base import CIPHERS
from lab.code_check import check_code
from lab.mailrules_tool import SAMPLE_GMAIL, SAMPLE_SIEVE, as_text, look_mailrules, sample_exchange

HIDDEN, PICKED, WHOLE, SWEPT, NAME = "돈이나 계정에 관한 메일을 숨김", "돈이나 계정에 관한 메일을 골라 바깥으로 보냄", "모든 메일을 바깥으로 보냄", "거의 모든 메일을 숨김", "이름이 알아볼 수 없는 규칙"


def found(text, mine=""):
    return {f.title: f.severity for f in look_mailrules(text if isinstance(text, str) else json.dumps(text, ensure_ascii=False), mine).findings}


def outlook(**more):
    return [{"MailboxOwnerId": "haru@office.example", "Name": "일", "Enabled": True} | more]


def test_samples():
    got = found(sample_exchange())
    assert got[WHOLE] == got[PICKED] == got[HIDDEN] == "높음" and got[NAME] == "중간"
    assert found(SAMPLE_GMAIL)[HIDDEN] == found(SAMPLE_SIEVE)[SWEPT] == "높음"
    assert "보고서" in as_text(look_mailrules(sample_exchange()))
    assert any("2명" in n for n in look_mailrules(sample_exchange()).notes)


def test_plain_rules_are_quiet():
    assert not found(outlook(FromAddressContainsWords=["news@shop.example"], MoveToFolder="소식지", MarkAsRead=True))
    assert not found(outlook(SubjectContainsWords=["송장"], MoveToFolder="회계"))
    assert not found(outlook(ForwardTo=['"총무" [EX:/o=ExchangeLabs/cn=desk]'], SubjectContainsWords=["회의실"], MoveToFolder=""))
    assert not found(outlook(ForwardTo=["desk@team.office.example"], SubjectContainsWords=["송장"], MoveToFolder=""))
    assert not found('require ["fileinto"];\nif header :is "X-Phishing-Flag" "YES" { fileinto "Junk"; stop; }\n')


@pytest.mark.parametrize("mine, level", [("", "중간"), ("home.example", "높음"), ("home.example, out.example", None)])
def test_own_domains(mine, level):
    text = SAMPLE_GMAIL.replace("<apps:property name='hasTheWord' value='인증번호 OR 재설정'/>", "").replace("another.example.net", "out.example")
    assert found(text, mine).get(WHOLE) == level


def test_switched_off_rule_is_low():
    assert found(outlook(Enabled=False, SubjectContainsWords=["invoice"], DeleteMessage=True))[HIDDEN] == "낮음"


def test_format_list_with_wrapped_value():
    text = "Name                 : ...\nEnabled              : True\nSubjectContainsWords : {invoice, wire transfer}\nForwardTo            : {\"x\" [SMTP:a@\n                       out.example]}\nDeleteMessage        : True\nMailboxOwnerId       : haru\n\nName     : partner\nState    : Enabled\nSenderDomainIs : {partner.example}\nSetSCL   : -1\nDeleteMessage : False\n"
    looked = look_mailrules(text)
    assert looked.rules[0].sends == ["a@out.example"] and len(looked.rules) == 2
    assert {PICKED, HIDDEN, NAME, "보낸 주소만 보고 스팸 검사를 건너뜀"} == {f.title for f in looked.findings}


def test_graph_gmail_api_and_csv():
    graph = {"value": [{"displayName": "x", "isEnabled": True, "conditions": {"subjectContains": ["a;"]}, "actions": {"moveToFolder": "AQMk", "markAsRead": True}}]}
    assert SWEPT in found(graph)
    api = {"filter": [{"id": "1", "criteria": {"query": "password OR reset"}, "action": {"addLabelIds": ["TRASH"], "removeLabelIds": ["INBOX"]}}]}
    assert HIDDEN in found(api)
    assert {WHOLE, SWEPT} <= found("UserPrincipalName,RuleName,Enabled,ForwardTo,MoveToFolder,MarkAsRead\nh@o.example,rss,True,,RSS Feeds,True\nh@o.example,b,True,x@out.example,,\n").keys()


def test_forwarding_without_a_copy():
    row = {"UserPrincipalName": "h@o.example", "ForwardingSmtpAddress": "smtp:x@out.example", "DeliverToMailboxAndForward": False}
    assert {WHOLE, "보낸 뒤 원래 메일함에는 남기지 않음"} == found([row]).keys()
    assert found([row | {"ForwardingSmtpAddress": None}]) == {}


def test_sieve_blocks():
    text = 'require ["fileinto","copy"];\n# rule:[가]\nif header :contains "Subject" "a" { fileinto "A"; }\nelsif allof (not header :contains "From" "b@b.example", true) { redirect :copy "x@out.example"; }\nelse { keep; }\n# rule:[끔]\nif false { discard; }\n'
    rules = look_mailrules(text).rules
    assert [r.on for r in rules] == [True, True, False] and rules[1].copy and rules[0].folder == "A"


def test_audit_log_of_the_case():
    looked = look_mailrules(LOG)
    assert [f.title for f in looked.findings] == [HIDDEN, NAME] and "2029-02-12T03:21:16" in looked.findings[0].proof[0]


def test_known_by_any_tool():
    for text in (LOG, sample_exchange(), SAMPLE_GMAIL, SAMPLE_SIEVE):
        assert tool_for_text(text) == "mailrules_tool"
    assert tool_for_file("mailFilters.xml", SAMPLE_GMAIL.encode()) == "mailrules_tool"


def test_long_input_is_quick():
    began = time.perf_counter()
    for text in ('if header "' * 60_000, "require " + '["a",' * 60_000, "<feed schemas.google.com/apps/2006" + "<entry><apps:property name='" * 20_000, "Name : " + "x, " * 100_000, '{"Operation": "New-InboxRule"}\n' * 20_000):
        try:
            look_mailrules(text)
        except ValueError:
            pass
    assert time.perf_counter() - began < 8


def test_screen():
    client = create_app(progress_path=None).test_client()
    client.get("/tools/mailrules")
    with client.session_transaction() as kept:
        token = kept["csrf_token"]
    for sample in ("exchange", "gmail", "sieve"):
        assert "sev-높음" in client.post("/tools/mailrules", data={"csrf_token": token, "sample": sample}).get_data(as_text=True)
    assert 'role="alert"' in client.post("/tools/mailrules", data={"csrf_token": token, "text": "안녕"}).get_data(as_text=True)


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues if i.key in ("weakcipher", "fixediv")]


@pytest.mark.parametrize("lang, code, key", [
    ("js", 'crypto.createCipheriv("aes-256-ecb", key, null)', "weakcipher"), ("js", 'const iv = Buffer.alloc(16, 0);\nconst c = crypto.createCipheriv("aes-256-cbc", key, iv);', "fixediv"),
    ("python", "AES.new(key, AES.MODE_ECB)", "weakcipher"), ("python", "AES.new(key, AES.MODE_CBC, b'0'*16)", "fixediv"), ("python", "Cipher(algorithms.AES(key), modes.CBC(b'\\x00' * 16))", "fixediv"),
    ("php", "$x = openssl_encrypt($t, 'AES-128-ECB', $key);", "weakcipher"), ("php", "$x = openssl_encrypt($t, 'aes-256-cbc', $key, 0, '1234567890123456');", "fixediv"),
    ("java", 'Cipher c = Cipher.getInstance("AES");', "weakcipher"), ("java", "c.init(1, key, new IvParameterSpec(new byte[16]));", "fixediv"), ("kotlin", "val iv = ByteArray(16)\nc.init(1, key, IvParameterSpec(iv))", "fixediv"),
    ("cs", "aes.Mode = CipherMode.ECB;", "weakcipher"), ("cs", "aes.IV = new byte[16];", "fixediv"), ("go", "nonce := make([]byte, 12)\nout := gcm.Seal(nil, nonce, text, nil)", "fixediv"), ("go", "b, _ := des.NewCipher(key)", "weakcipher"),
    ("ruby", 'OpenSSL::Cipher.new("aes-128-ecb")', "weakcipher"), ("ruby", 'cipher.iv = "1234567890123456"', "fixediv"), ("swift", "CCCrypt(a, b, CCOptions(kCCOptionECBMode), k)", "weakcipher"), ("c", "EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), NULL, k, NULL);", "weakcipher"),
])
def test_weak_ciphers(lang, code, key):
    assert keys(code, lang) == [key]


@pytest.mark.parametrize("lang, code", [
    *CIPHERS.items(), ("java", 'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'), ("java", "byte[] iv = new byte[12];\nrandom.nextBytes(iv);\nc.init(1, key, new GCMParameterSpec(128, iv));"),
    ("js", 'const iv = Buffer.alloc(16);\ncrypto.randomFillSync(iv);\nconst c = crypto.createCipheriv("aes-256-cbc", key, iv);'), ("go", "nonce := make([]byte, 12)\nio.ReadFull(rand.Reader, nonce)\nout := gcm.Seal(nil, nonce, text, nil)"),
    ("php", "$iv = random_bytes(16);\n$x = openssl_encrypt($t, 'aes-256-cbc', $key, 0, $iv);"), ("python", "# AES.new(key, AES.MODE_ECB)"), ("php", "$x = openssl_decrypt($t, 'aes-128-ecb', $key);"),
])
def test_good_ciphers(lang, code):
    assert keys(code, lang) == []
