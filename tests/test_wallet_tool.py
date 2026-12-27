"""지갑 서명 요청 살펴보기, 한 번 쓴 서명을 다시 받아 주는 코드 검사."""

import json

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study130 import ASKED
from lab.code_base import HELP
from lab.code_check import check_code
from lab.wallet_read import CALLS, SELECTORS, checksum, decode, keccak, odd_case, type_text, typed_hashes
from lab.wallet_tool import KNOWN, MAX, ME, PERMIT2, SAMPLES, SHOP, THIEF, is_wallet, look_wallet, order, permit, typed

USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
SOON = "1000000060"  # 이미 지난 시각


def told(text):
    looked = look_wallet(text if isinstance(text, str) else json.dumps(text))
    return [(f.severity, f.title) for f in looked.findings], looked


def word(value):
    return (int(value, 16) if isinstance(value, str) else value).to_bytes(32, "big").hex()


def call(name, *words):
    selector = next(s for s, c in SELECTORS.items() if c == name)
    return "0x" + selector.hex() + "".join(word(w) for w in words)


def test_keccak_and_address():
    assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert len(SELECTORS) == len(CALLS) and SELECTORS[bytes.fromhex("095ea7b3")].startswith("approve") and all(checksum(a) == a for a in KNOWN)
    assert odd_case("0x" + USDC[2:].swapcase()) and not odd_case(USDC.lower()) and not odd_case(USDC)


def test_example_of_the_standard():
    """EIP-712 문서에 있는 예와 답."""
    data = json.loads(typed("Ether Mail", "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC", "Mail", {"Mail": "Person from, Person to, string contents", "Person": "string name, address wallet"}, {
        "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"}, "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"}, "contents": "Hello, Bob!"}))
    first, second, whole = typed_hashes(data)
    assert type_text(data["types"], "Mail") == "Mail(Person from,Person to,string contents)Person(string name,address wallet)"
    assert whole == "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2" and first == "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"


def test_usdc_domain():
    """체인에 있는 USDC 계약이 돌려주는 값과 같은 도메인 해시."""
    assert look_wallet(SAMPLES["permit"][1]).hashes[0][1] == "0x06c37168a7db5138defc7866392bb87a741f9b3d104deb5094588ce041cae335"


def test_permit():
    found, looked = told(SAMPLES["permit"][1])
    assert found == [("높음", "이 토큰을 가진 만큼 모두 가져갈 수 있게 됨"), ("중간", "허락이 오래 살아 있음")] and "거절" in looked.verdict
    found, looked = told(permit(USDC, "USD Coin", THIEF, "5250000", SOON))
    assert found == [("높음", "적힌 만큼 토큰을 가져갈 수 있게 됨")] and "5.25 USDC" in str(looked.rows) and "기한이 이미 지났습니다" in looked.notes[0]
    assert told(permit(USDC, "USD Coin", THIEF, 0, SOON))[0] == []
    dai = typed("Dai Stablecoin", "0x6B175474E89094C44Da98b954EedeAC495271d0F", "Permit", {"Permit": "address holder, address spender, uint256 nonce, uint256 expiry, bool allowed"}, {"holder": ME, "spender": THIEF, "nonce": 0, "expiry": 0, "allowed": True})
    assert told(dai)[0][0] == ("높음", "이 토큰을 가진 만큼 모두 가져갈 수 있게 됨")


def test_permit2_batch_and_fake_contract():
    types = {"PermitBatch": "PermitDetails[] details, address spender, uint256 sigDeadline", "PermitDetails": "address token, uint160 amount, uint48 expiration, uint48 nonce"}
    message = {"details": [{"token": t, "amount": str((1 << 160) - 1), "expiration": SOON, "nonce": 0} for t in (USDC, SHOP)], "spender": THIEF, "sigDeadline": SOON}
    found, looked = told(typed("Permit2", PERMIT2, "PermitBatch", types, message, version=""))
    assert [s for s, _t in found] == ["높음", "높음"] and len(looked.hashes) == 3 and "(Permit2)" in str(looked.rows)
    assert ("높음", "이름은 Permit2인데 계약의 주소가 다름") in told(typed("Permit2", SHOP, "PermitBatch", types, message, version=""))[0]


def test_market_orders():
    assert told(order("1"))[0] == [("높음", "내 것을 거저 넘기는 주문")]
    found, looked = told(order("1500000000000000000"))
    assert found == [("중간", "마켓에 파는 주문을 올림")] and "1.5개" in str(looked.rows)
    root = typed("Blur Exchange", SHOP, "Root", {"Root": "bytes32 root"}, {"root": "0x" + "ab" * 32})
    assert told(root)[0] == [("높음", "내용을 볼 수 없는 묶음에 서명함")]


def test_safe_delegatecall():
    types = {"SafeTx": "address to, uint256 value, bytes data, uint8 operation, uint256 nonce"}
    found, looked = told(typed("", SHOP, "SafeTx", types, {"to": USDC, "value": 0, "data": call("transfer(address,uint256)", THIEF, 7_000_000), "operation": 1, "nonce": 3}, version=""))
    assert [t for _s, t in found] == ["남의 코드를 내 지갑의 권한으로 실행함", "토큰이 바로 나감"] and "7 USDC" in str(looked.rows)


@pytest.mark.parametrize("data,to,expected", [
    (call("approve(address,uint256)", THIEF, int(MAX)), USDC, [("높음", "이 토큰을 가진 만큼 모두 가져갈 수 있게 됨")]), (call("approve(address,uint256)", THIEF, 10_000_000), USDC, [("중간", "적힌 만큼 토큰을 가져갈 수 있게 됨")]), (call("approve(address,uint256)", THIEF, 0), USDC, []),
    (call("setApprovalForAll(address,bool)", THIEF, 1), SHOP, [("높음", "이 모음의 NFT를 모두 가져갈 수 있게 됨")]), (call("setApprovalForAll(address,bool)", THIEF, 0), SHOP, []), (call("transfer(address,uint256)", THIEF, 5), USDC, [("중간", "토큰이 바로 나감")]),
    (call("transferOwnership(address)", THIEF), SHOP, [("높음", "계약을 다스리는 권한이 넘어감")]), ("0xdeadbeef", SHOP, [("중간", "무엇을 하는지 이 자료만으로는 알 수 없음")]), (call("approve(address,uint256)", THIEF), USDC, [("중간", "무엇을 하는지 이 자료만으로는 알 수 없음")]),
])
def test_calls(data, to, expected):
    assert told({"from": ME, "to": to, "data": data})[0] == expected


def test_calls_inside_calls():
    inner = bytes.fromhex(call("setApprovalForAll(address,bool)", THIEF, 1)[2:])
    data = call("multicall(bytes[])", 32, 1, 32, len(inner)) + inner.ljust(96, b"\0").hex()
    found, looked = told({"to": SHOP, "data": data})
    assert found == [("높음", "이 모음의 NFT를 모두 가져갈 수 있게 됨")] and looked.rows[0][0] == "호출 1개를 한꺼번에"
    with pytest.raises(ValueError):
        decode("bytes[]", bytes.fromhex(word(32) + word(1 << 200)))


def test_lure_and_delegation():
    found, looked = told(SAMPLES["claim"][1])
    assert found == [("높음", "받는다고 하면서 코인을 보내게 함")] and "2개" in str(looked.rows)
    assert told({"chainId": 1, "address": THIEF, "nonce": 0})[0] == [("높음", "지갑을 통째로 남의 코드에 맡김")] and told({"chainId": 1, "address": "0x" + "0" * 40, "nonce": 0})[0] == []


def test_logins_and_blind():
    found, looked = told(SAMPLES["login"][1])
    assert found == [] and "market.example" in str(looked.rows)
    assert ("높음", "로그인하는 곳과 돌아갈 곳이 다름") in told(SAMPLES["login"][1].replace("URI: https://market.example", "URI: https://market.example.evil.example"))[0]
    assert told(json.dumps({"method": "personal_sign", "params": ["0x" + SAMPLES["login"][1].encode().hex(), ME]}))[0] == []
    assert told({"method": "eth_sign", "params": [ME, "0x" + "9c" * 32]})[0] == [("높음", "무엇에 서명하는지 알 수 없음")]


def test_never_shows_a_key_or_words():
    key = "4f" * 32
    assert key not in str(look_wallet(key)) and "개인 키라면" in look_wallet(key).findings[0].fix
    words = "river lamp ocean paper stone candle forest mirror window garden silver bridge"
    with pytest.raises(ValueError, match="복구 문구") as error:
        look_wallet(words)
    assert "river" not in str(error.value) and is_wallet(words) and not is_wallet("the quick brown fox jumps over the lazy dog and then sleeps well")


def test_where_it_goes():
    for _name, text in SAMPLES.values():
        assert tool_for_text(text) == "wallet_tool"
    assert tool_for_text(ASKED) == "wallet_tool" and tool_for_text(call("approve(address,uint256)", THIEF, 5)) == "wallet_tool"
    for text in ('{"to": "a@b.example", "data": "hello"}', '{"calls": [{"to": "02-000-0000"}], "name": "x"}', "0x1234567890abcdef", '{"method": "login", "params": ["a"]}'):
        assert tool_for_text(text) != "wallet_tool"


def test_page():
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/wallet").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/wallet", data={"csrf_token": token, "sample": "permit"}).get_data(as_text=True)
    assert THIEF in page and "하드웨어 지갑의 화면과 견줄 값" in page
    assert "알아보지 못했습니다" in client.post("/tools/wallet", data={"csrf_token": token, "text": "안녕하세요"}).get_data(as_text=True)


BAD = {
    "python": '@app.post("/login")\ndef login():\n    body = request.get_json()\n    signer = Account.recover_message(encode_defunct(text=body["message"]), signature=body["signature"])\n    session["wallet"] = signer\n    return jsonify(ok=True)\n',
    "js": 'app.post("/login", async (req, res) => {\n  const signer = ethers.utils.verifyMessage(req.body.message, req.body.signature);\n  req.session.wallet = signer;\n  res.json({ ok: true });\n});\n',
    "php": '<?php\nsession_start();\n$signer = $wallet->personal_ecRecover($_POST["message"], $_POST["signature"]);\n$_SESSION["wallet"] = $signer;\n',
    "java": 'class Login {\n  @PostMapping("/login")\n  Reply login(@RequestBody LoginBody body) throws Exception {\n    BigInteger key = Sign.signedPrefixedMessageToKey(body.message().getBytes(), read(body.signature()));\n    return reply(jwt.issue(Keys.getAddress(key)));\n  }\n}\n',
    "go": 'package main\n\nfunc login(w http.ResponseWriter, r *http.Request) {\n\tkey, err := crypto.SigToPub(accounts.TextHash([]byte(r.FormValue("message"))), signature(r))\n\tif err != nil {\n\t\treturn\n\t}\n\tsetSession(w, crypto.PubkeyToAddress(*key))\n}\n',
}


def hits(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "walletnonce"]


@pytest.mark.parametrize("lang,line", [("python", 4), ("js", 2), ("php", 3), ("java", 4), ("go", 4)])
def test_signature_used_again(lang, line):
    assert hits(BAD[lang], lang) == [line]


def test_signature_used_once():
    assert hits(BAD["python"].replace('    signer =', '    if body["message"] != text_for(session.pop("nonce")):\n        abort(400)\n    signer ='), "python") == []
    assert hits('const signer = verifyMessage("안녕하세요", signature);\nconsole.log(signer);\n', "js") == []
    for lang, good in HELP["walletnonce"][4].items():
        assert hits(good, lang) == []
