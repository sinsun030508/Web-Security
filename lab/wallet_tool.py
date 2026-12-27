"""지갑에 뜬 서명 요청과 거래를 읽어, 서명하면 무엇이 누구에게 넘어가는지 알려 준다. 접속하거나 서명하지 않는다."""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.wallet_read import ADDRESS, SELECTORS, checksum, number, odd_case, read_call, typed_hashes

PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
KNOWN = {PERMIT2: "Permit2", "0x0000000000000068F116a894984e2DB1123eB395": "Seaport 1.6", "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC": "Seaport 1.5", "0xcA11bde05977b3631167028862bE2a173976CA11": "Multicall3",
         "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48": "USDC", "0xdAC17F958D2ee523a2206206994597C13D831ec7": "USDT", "0x6B175474E89094C44Da98b954EedeAC495271d0F": "DAI", "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2": "WETH"}
DECIMALS = {"USDC": 6, "USDT": 6, "DAI": 18, "WETH": 18}
CHAINS = {1: "이더리움", 10: "옵티미즘", 56: "BNB 체인", 137: "폴리곤", 8453: "베이스", 42161: "아비트럼", 43114: "아발란체", 8217: "카이아", 11155111: "세폴리아(시험용)"}
KST = timezone(timedelta(hours=9))
SIWE = re.compile(r"^(?:https?://)?([^\s/]{1,253}) wants you to sign in with your Ethereum account:[ \t]*\n(0x[0-9a-fA-F]{40})", re.M)
HEX = re.compile(r"0[xX][0-9a-fA-F]*")
WORDS = re.compile(r"(?!.*\b(?:the|and|for|are|was|not|but|with|from|have)\b)(?:[a-z]{3,8}\s+){11}(?:(?:[a-z]{3,8}\s+){3}){0,4}[a-z]{3,8}")
LURE = {"claim", "Claim", "claimRewards", "claimReward", "ClaimReward", "ClaimRewards", "SecurityUpdate", "securityUpdate", "Connect", "connect", "networkMerge", "NetworkMerge", "mint", "swap"}
CANT = "`revoke.cash`에서 지갑 주소로 허락의 목록을 보고, 받을 곳이 낯선 줄을 끊습니다(끊는 데도 수수료가 조금 듭니다)."
GONE = "**수수료 없는 서명은 체인에 남지 않아 허락 목록에도 보이지 않습니다.** 이미 서명했다면 그 토큰을 새 지갑으로 먼저 옮기세요."


@dataclass
class Looked:
    kind: str
    rows: list = field(default_factory=list)  # (무엇, 누구에게, 얼마나, 언제까지)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    hashes: list = field(default_factory=list)
    verdict: str = ""

    def add(self, severity, title, proof, why, fix):
        if len(self.findings) < 40 and not any(f.title == title and f.proof == proof for f in self.findings):
            self.findings.append(Finding(severity, title, proof, why, fix))

    def row(self, what, who="", much="", until=""):
        if len(self.rows) < 200:
            self.rows.append((what, who, much, until))


def place(value):
    """주소를 이름과 함께. 주소가 아니면 내용을 보여 주지 않는다."""
    if not isinstance(value, str) or not ADDRESS.fullmatch(value):
        return "(주소가 아님)"
    whole = checksum(value)
    return f"{whole} ({KNOWN[whole]})" if whole in KNOWN else whole


def amount(value, token="", top=256):
    """양을 글로. (글, 사실상 전부인지)"""
    try:
        many = number(value)
    except ValueError:
        return "(읽지 못함)", False
    if many >= 1 << (top - 1):
        return "제한 없음(가진 것 전부)", True
    name = KNOWN.get(checksum(token), "") if isinstance(token, str) and ADDRESS.fullmatch(token) else ""
    if name in DECIMALS:
        whole, rest = divmod(many, 10 ** DECIMALS[name])
        rest = str(rest).zfill(DECIMALS[name]).rstrip("0")
        return f"{whole:,}{'.' + rest if rest else ''} {name}", whole >= 10 ** 12
    return f"{many:,} (토큰마다 소수 자리가 달라 그대로 적음)", many >= 10 ** 40


def coins(value):
    """체인의 기본 코인. 소수 18자리."""
    try:
        whole, rest = divmod(number(value), 10 ** 18)
    except ValueError:
        return "(읽지 못함)"
    rest = str(rest).zfill(18).rstrip("0")
    return f"{whole:,}{'.' + rest if rest else ''}개"


def until(value):
    """기한을 글로. (글, 앞으로 남은 날. 모르면 None)"""
    try:
        at = number(value)
    except ValueError:
        return "(읽지 못함)", None
    if at >= 1 << 40:
        return "끝없이", 10 ** 6
    if at < 10 ** 9:
        return "(시각이 아님)" if at else "정하지 않음", None
    when = datetime.fromtimestamp(at, KST)
    return f"{when:%Y-%m-%d %H:%M}(한국 시각)까지", (when - datetime.now(KST)).days


def of(data, *names):
    """이름의 대소문자를 가리지 않고 칸의 값을 찾는다."""
    low = {str(k).lower(): v for k, v in data.items()} if isinstance(data, dict) else {}
    return next((low[n.lower()] for n in names if n.lower() in low), None)


def allow(looked, token, who, much, top, till, signed=True):
    """토큰을 가져갈 수 있게 허락하는 일."""
    text, whole = amount(much, token, top)
    ends, days = until(till) if till is not None else ("", None)
    looked.row(f"{place(token)}의 토큰을 가져가도록 허락", place(who), text, ends)
    if text.startswith("0 "):
        looked.notes.append("허락하는 양이 0이면 전에 준 허락을 **거두는** 것입니다.")
        return
    proof = [f"받는 곳 {place(who)}", f"토큰 {place(token)}", f"양 {text}"]
    if whole:
        looked.add("높음", "이 토큰을 가진 만큼 모두 가져갈 수 있게 됨", proof, "로그인이나 확인이 아니라 **돈을 꺼내 갈 권한**입니다. 지금 있는 것뿐 아니라 나중에 들어오는 것까지 언제든 가져갑니다." + (" 수수료가 들지 않아 아무 일도 없는 것처럼 보입니다." if signed else ""), "거절합니다. 꼭 필요한 거래라면 쓸 만큼만 적습니다. " + (GONE if signed else CANT))
    else:
        looked.add("높음" if signed else "중간", "적힌 만큼 토큰을 가져갈 수 있게 됨", proof, "서명을 받은 쪽이 원하는 때에 가져갑니다." + (" 이 서명 하나로 되므로 다시 묻지 않습니다." if signed else ""), "양과 받는 곳이 내가 하려던 거래와 같은지 봅니다. 모르는 주소면 거절합니다. " + (GONE if signed else CANT))
    if days is not None and days < 0:
        looked.notes.append("기한이 이미 지났습니다. 아직 쓰이지 않았다면 더는 쓸 수 없습니다.")
    elif days is not None and days > 30:
        looked.add("중간", "허락이 오래 살아 있음", [f"기한 {ends}"], "보통의 거래는 몇 분에서 몇 시간이면 끝납니다. 기한이 길면 잊었을 때, 잔액이 늘었을 때를 골라 씁니다.", "정상인 사이트라면 기한이 짧습니다. 길 까닭을 모르면 거절합니다.")


def look_typed(looked, data, depth=0):
    domain, message, primary = data.get("domain"), data.get("message"), data.get("primaryType")
    if not isinstance(domain, dict) or not isinstance(message, dict) or not isinstance(primary, str):
        raise ValueError("서명할 글에 `domain`, `message`, `primaryType`이 있어야 합니다.")
    contract = of(domain, "verifyingContract")
    looked.kind = "체인에 올리지 않는 서명(EIP-712)"
    try:
        chain = number(of(domain, "chainId"))
        looked.row("쓰이는 체인", CHAINS.get(chain, f"번호 {chain}"))
    except ValueError:
        looked.add("중간", "어느 체인에서 쓰일지 정하지 않음", ["domain.chainId 없음"], "다른 체인에 같은 주소의 계약이 있으면 서명 하나가 여러 곳에서 쓰일 수 있습니다.", "만드는 쪽이라면 `chainId`와 `verifyingContract`를 꼭 넣습니다.")
    if contract is not None:
        looked.row("서명을 받아들일 계약", place(contract))
    title = str(of(domain, "name") or "")
    real = {"permit2": "Permit2", "seaport": "Seaport"}.get(title.lower())
    if real and isinstance(contract, str) and ADDRESS.fullmatch(contract) and not KNOWN.get(checksum(contract), "").startswith(real):
        looked.add("높음", f"이름은 {real}인데 계약의 주소가 다름", [f"계약 {place(contract)}"], "이름은 누구나 적을 수 있습니다. 진짜인지는 주소로만 압니다.", "거절합니다. 공식 문서의 주소와 견주어 보기 전에는 믿지 않습니다.")
    keys = {str(k).lower() for k in message}
    if primary == "Permit" or {"spender", "value", "nonce"} <= keys or {"holder", "spender", "allowed"} <= keys:
        if "allowed" in keys:
            much = (1 << 256) - 1 if of(message, "allowed") else 0
        else:
            much = of(message, "value", "amount", "tokenId")
        if "tokenid" in keys and "value" not in keys:
            looked.row("NFT 하나를 가져가도록 허락", place(of(message, "spender")), "", until(of(message, "deadline"))[0])
            looked.add("높음", "NFT를 가져갈 수 있게 됨", [f"받는 곳 {place(of(message, 'spender'))}"], "서명을 받은 쪽이 그 NFT를 옮길 수 있습니다. 예치한 자산을 나타내는 NFT라면 예치금 전부입니다.", "내가 하려던 거래가 아니면 거절합니다. " + GONE)
        else:
            allow(looked, contract, of(message, "spender"), much, 256, of(message, "deadline", "expiry"))
    elif primary in ("PermitSingle", "PermitBatch") or {"details", "spender"} <= keys:
        details = of(message, "details")
        for one in (details if isinstance(details, list) else [details])[:100]:
            allow(looked, of(one, "token"), of(message, "spender"), of(one, "amount"), 160, of(one, "expiration"))
    elif "TransferFrom" in primary and "permitted" in keys:
        permitted = of(message, "permitted")
        for one in (permitted if isinstance(permitted, list) else [permitted])[:100]:
            allow(looked, of(one, "token"), of(message, "spender"), of(one, "amount"), 256, of(message, "deadline"))
        if "witness" in keys:
            looked.notes.append("거래소의 주문이 함께 들어 있습니다(`witness`). 받을 토큰과 받을 곳이 내 지갑인지 그 안에서 확인하세요.")
    elif "WithAuthorization" in primary:
        much = amount(of(message, "value"), contract)[0]
        looked.row("토큰을 바로 보냄", place(of(message, "to")), much, until(of(message, "validBefore"))[0])
        looked.add("높음", "서명만으로 토큰이 나감", [f"받는 곳 {place(of(message, 'to'))}", f"양 {much}"], "거래를 보내지 않아도, 서명을 받은 쪽이 대신 체인에 올려 토큰을 옮깁니다.", "보내려던 곳과 양이 아니면 거절합니다. " + GONE)
    elif {"offer", "consideration"} <= keys:
        look_order(looked, message)
    elif isinstance(of(message, "tree"), list):
        looked.add("높음", "여러 주문에 한꺼번에 서명함", ["tree"], "주문 여러 개를 묶은 글입니다. 안에 내 물건을 공짜로 넘기는 주문이 하나만 있어도 됩니다.", "마켓에서 내가 직접 여러 개를 올린 것이 아니면 거절합니다.")
        stack = [of(message, "tree")]
        while stack and len(looked.rows) < 150:
            one = stack.pop()
            if isinstance(one, list):
                stack += one[:64]
            elif isinstance(one, dict) and isinstance(of(one, "offer"), list) and of(one, "offer"):
                look_order(looked, one)
    elif keys == {"root"} or primary == "Root":
        looked.add("높음", "내용을 볼 수 없는 묶음에 서명함", ["primaryType: Root"], "주문 여러 개를 해시 하나로 줄인 글이라 **무엇을 얼마에 파는지 보이지 않습니다.** 가짜 마켓이 이 모양으로 NFT를 0원에 팔게 합니다.", "마켓의 주소를 직접 쳐서 들어가 내가 올린 것이 아니면 거절합니다.")
    elif {"trader", "side", "price"} <= keys:
        price = amount(of(message, "price"))[0]
        looked.row("NFT를 파는 주문" if str(of(message, "side")) == "1" else "NFT를 사는 주문", place(of(message, "collection")), price, until(of(message, "expirationTime"))[0])
        if str(of(message, "side")) == "1" and price.startswith(("0 ", "1 ")):
            looked.add("높음", "NFT를 거저 넘기는 주문", [f"값 {price}"], "서명을 받은 사람이 이 값에 바로 가져갑니다.", "거절합니다.")
    elif {"to", "operation", "data"} <= keys:
        looked.kind = "여럿이 함께 쓰는 지갑(Safe)의 거래"
        if str(of(message, "operation")) == "1":
            looked.add("높음", "남의 코드를 내 지갑의 권한으로 실행함", ["operation: 1 (delegatecall)"], "지갑의 주인과 규칙까지 바꿀 수 있습니다. 화면에는 평범한 이체로 보이게 해 놓고 이 값만 바꾸는 공격이 있었습니다.", "서명하는 사람마다 **다른 기기에서** 이 값과 아래의 해시를 견줍니다. 까닭을 설명하지 못하면 거절합니다.")
        look_call(looked, of(message, "to"), of(message, "data"), of(message, "value"), depth + 1)
    elif "delegatee" in keys:
        looked.row("투표할 권리를 맡김", place(of(message, "delegatee")), "", until(of(message, "expiry"))[0])
        looked.add("중간", "투표할 권리를 맡김", [f"맡는 곳 {place(of(message, 'delegatee'))}"], "토큰이 나가지는 않지만, 내 몫의 표를 그 주소가 씁니다.", "맡기려던 곳이 맞는지 봅니다. 나중에 자신에게 다시 맡기면 됩니다.")
    elif isinstance(of(message, "functionSignature", "data"), str) and HEX.fullmatch(of(message, "functionSignature", "data")):
        looked.add("중간", "거래를 대신 보내 달라고 맡김", [f"primaryType: {clean(primary, 60)}" if re.fullmatch(r"\w{1,60}", primary) else "대신 보내는 거래"], "수수료를 대신 내 주는 방식입니다. 안에 든 호출은 내가 보낸 것과 똑같이 실행됩니다.", "아래 표에서 안에 든 호출이 무엇인지 보세요.")
        look_call(looked, of(message, "to") or contract, of(message, "functionSignature", "data"), of(message, "value"), depth + 1)
    else:
        looked.notes.append("이 도구가 아는 모양이 아닙니다. 내용만으로는 무엇이 넘어가는지 알 수 없습니다. 주소와 숫자가 든 칸이 있으면 사이트의 설명과 견주고, 설명이 없으면 거절하세요.")
        if "spender" in keys or "operator" in keys:
            looked.add("높음", "누군가에게 권한을 주는 글로 보임", [f"받는 곳 {place(of(message, 'spender', 'operator'))}"], "`spender`나 `operator`는 내 것을 대신 옮길 사람을 가리킬 때 쓰는 이름입니다.", "무엇을 허락하는지 확인하기 전에는 거절합니다.")
    try:
        first, second, whole = typed_hashes(data)
        looked.hashes = [("Domain hash", "0x" + first), ("Message hash", "0x" + second if second else "없음"), ("서명하는 해시", "0x" + whole)]
    except (ValueError, RecursionError):
        looked.notes.append("값과 `types`가 맞지 않아 해시를 셈하지 못했습니다. 하드웨어 지갑의 화면과는 견줄 수 없습니다.")


def look_order(looked, order):
    """Seaport의 주문. 내가 내놓는 것과 내가 받는 것을 견준다."""
    me = str(of(order, "offerer") or "").lower()
    kinds = {"0": "코인", "1": "토큰", "2": "NFT", "3": "NFT", "4": "모음 전체의 아무 NFT", "5": "모음 전체의 아무 NFT"}
    got, nothing = [], True
    offers = of(order, "offer") if isinstance(of(order, "offer"), list) else []
    wants = of(order, "consideration") if isinstance(of(order, "consideration"), list) else []
    for one in offers[:50]:
        kind = kinds.get(str(of(one, "itemType")), "무언가")
        looked.row(f"내놓음: {kind}", place(of(one, "token")), coins(of(one, "startAmount")) if kind == "코인" else amount(of(one, "startAmount"), of(one, "token"))[0] if kind == "토큰" else "1개" if str(of(one, "startAmount")) == "1" else "여러 개")
    for one in wants[:50]:
        mine = str(of(one, "recipient") or "").lower() == me
        much = coins(of(one, "startAmount")) if str(of(one, "itemType")) == "0" else amount(of(one, "startAmount"), of(one, "token"))[0]
        looked.row(f"{'내가 받음' if mine else '남이 받음'}: {kinds.get(str(of(one, 'itemType')), '무언가')}", place(of(one, "recipient")), much, until(of(order, "endTime"))[0])
        if mine:
            got.append(much)
            try:
                nothing = nothing and number(of(one, "startAmount")) <= 1000 and str(of(one, "itemType")) in ("0", "1")
            except ValueError:
                pass
    if offers and nothing:
        looked.add("높음", "내 것을 거저 넘기는 주문", [f"내놓는 것 {len(offers)}가지", f"내가 받는 것 {got[0] if got else '없음'}"], "마켓에 파는 글을 올리는 것과 같은 서명인데, 내가 받는 값이 없습니다. 서명을 받은 사람이 바로 '사' 갑니다.", "거절합니다. 이미 서명했다면 마켓에서 **모든 주문을 취소**하고 NFT를 새 지갑으로 옮깁니다.")
    elif offers:
        looked.add("중간", "마켓에 파는 주문을 올림", [f"내가 받는 것 {', '.join(got[:4])}"], "이 값에 사겠다는 사람이 있으면 다시 묻지 않고 팔립니다.", "값과 기한이 내가 정한 것인지 봅니다. 숫자의 0을 세어 보세요.")


def look_call(looked, to, data, value=None, depth=0):
    """거래 하나. 안에 든 호출도 따라 들어간다."""
    if depth > 6:
        looked.notes.append("호출이 너무 깊게 겹쳐 있어 끝까지 보지 않았습니다.")
        return
    try:
        coin = number(value) if value not in (None, "", "0x") else 0
    except ValueError:
        coin = 0
    sent = coins(coin) if coin else ""
    data = data if isinstance(data, str) else "0x"
    if not HEX.fullmatch(data) or len(data) % 2:
        raise ValueError("거래 자료(`data`)를 읽지 못했습니다. 0x로 시작하는 값을 끝까지 붙여 넣으세요.")
    body = bytes.fromhex(data[2:])
    if not body:
        looked.row("코인을 보냄", place(to), sent or "0")
        if coin:
            looked.add("중간", "코인이 바로 나감", [f"받는 곳 {place(to)}", f"양 {sent}"], "보낸 코인은 되돌릴 수 없습니다.", "받는 주소를 **처음부터 끝까지** 견줍니다. 앞뒤 몇 글자만 같은 주소를 지어내 거래 목록에 끼워 두는 속임수가 있습니다.")
        return
    try:
        name, got = read_call(body)
    except ValueError:
        name, got = "?", []
    if name in ("approve", "increaseAllowance", "increaseApproval") and len(got) == 2:
        allow(looked, to, got[0], got[1], 256, None, signed=False)
    elif name == "approve":
        allow(looked, got[0], got[1], got[2], 160, got[3], signed=False)
    elif name in ("decreaseAllowance", "lockdown", "invalidateNonces"):
        looked.row("전에 준 허락을 줄이거나 거둠", place(to))
        looked.notes.append("허락을 거두는 거래입니다.")
    elif name == "permit":
        allow(looked, to, got[1], got[2] if len(got) == 7 else (1 << 256) - 1 if got[4] else 0, 256, got[3], signed=False)
    elif name == "setApprovalForAll":
        if got[1]:
            looked.row(f"{place(to)}의 NFT를 모두 옮기도록 허락", place(got[0]), "모음 전체")
            looked.add("높음", "이 모음의 NFT를 모두 가져갈 수 있게 됨", [f"받는 곳 {place(got[0])}", f"모음 {place(to)}"], "하나가 아니라 가진 것 전부이고, 나중에 사는 것도 들어갑니다. 'NFT 받기'나 '지갑 확인'이라는 단추 뒤에 자주 숨어 있습니다.", "처음 물건을 올리는 큰 마켓의 주소가 아니면 거절합니다. 이미 했다면 " + CANT)
        else:
            looked.row(f"{place(to)}의 NFT 허락을 거둠", place(got[0]))
            looked.notes.append("전에 준 NFT 허락을 거두는 거래입니다.")
    elif name in ("transfer", "transferFrom", "safeTransferFrom", "safeBatchTransferFrom"):
        who, much = (got[0], got[1]) if name == "transfer" else (got[1], got[2])
        many = f"{len(much)}가지" if isinstance(much, list) else amount(much, to)[0] if name == "transfer" else "토큰의 양이나 NFT의 번호 " + f"{much:,}"[:60]
        looked.row(f"{place(to)}의 토큰을 보냄", place(who), many)
        looked.add("중간", "토큰이 바로 나감", [f"받는 곳 {place(who)}", f"양 {many}"], "보낸 토큰은 되돌릴 수 없습니다.", "받는 주소를 **처음부터 끝까지** 견줍니다. 앞뒤 몇 글자만 같은 가짜 주소가 거래 목록에 끼어 있을 수 있습니다.")
    elif name in ("multicall", "aggregate3", "executeBatch"):
        inside = got[-1]
        looked.row(f"호출 {len(inside)}개를 한꺼번에", place(to))
        for one in inside[:50]:
            where, part, extra = (to, one, 0) if isinstance(one, bytes) else (one[0], one[2], one[1] if name == "executeBatch" else 0)
            look_call(looked, where, "0x" + part.hex(), extra, depth + 1)
    elif name == "execTransaction":
        looked.row("Safe 지갑의 거래를 실행", place(to))
        if got[3] == 1:
            looked.add("높음", "남의 코드를 내 지갑의 권한으로 실행함", ["operation: 1 (delegatecall)"], "지갑의 주인과 규칙까지 바꿀 수 있습니다.", "까닭을 설명하지 못하면 거절합니다.")
        look_call(looked, got[0], "0x" + got[2].hex(), got[1], depth + 1)
    elif name in ("transferOwnership", "upgradeTo", "upgradeToAndCall", "grantRole"):
        who = got[-1] if name in ("transferOwnership", "grantRole") else got[0]
        looked.row("계약의 주인이나 코드를 바꿈", place(who))
        looked.add("높음", "계약을 다스리는 권한이 넘어감", [f"부르는 함수 {name}", f"받는 곳 {place(who)}"], "내가 관리하는 계약이라면, 받는 쪽이 그 안의 자산과 코드를 마음대로 바꿉니다.", "운영하는 사람끼리 미리 정한 작업이 아니면 거절합니다.")
    elif name in LURE and coin:
        looked.row("이름은 '받기'인데 코인을 보냄", place(to), sent)
        looked.add("높음", "받는다고 하면서 코인을 보내게 함", [f"부르는 함수 {name}", f"나가는 양 {sent}"], "함수의 이름은 계약을 만든 사람이 마음대로 짓습니다. 'Claim'이나 'SecurityUpdate'라고 적혀 있어도 하는 일은 **내 코인을 보내는 것**입니다.", "받는 일에 코인을 보낼 까닭은 없습니다. 거절합니다.")
    else:
        looked.row("알 수 없는 호출" if name in ("", "?") else f"{name} 부르기", place(to), sent)
        looked.add("중간", "무엇을 하는지 이 자료만으로는 알 수 없음", [f"함수 번호 0x{body[:4].hex()}"] + ([f"나가는 양 {sent}"] if sent else []), "계약의 코드를 보아야 압니다. 지갑이 '알 수 없는 거래'라고 하는 것도 같은 까닭입니다.", "지갑이 보여 주는 '잔액 변화'를 봅니다. 나가는 것만 있고 들어오는 것이 없으면 거절합니다.")


def look_words(looked, text):
    """지갑이 글자로 보여 주는 서명."""
    looked.kind = "글에 하는 서명"
    m = SIWE.search(text)
    if not m:
        looked.notes.append("글자로 읽히는 글에 하는 서명은 토큰을 바로 옮기지 못합니다. 다만 그 글이 다른 사이트의 로그인에 쓰일 수 있으니, 글에 적힌 사이트가 지금 열어 둔 사이트인지 보세요.")
        return
    looked.kind = "지갑으로 로그인하는 서명"
    host = m[1].rsplit("@", 1)[-1]
    fields = {k.lower(): v.strip() for k, v in re.findall(r"^(URI|Version|Chain ID|Nonce|Issued At|Expiration Time):[ \t]*([^\n]{0,300})", text, re.M)}
    looked.row("이 지갑으로 로그인", clean(host, 100), "", clean(fields.get("expiration time", "정하지 않음"), 40))
    looked.notes.append("**주소창의 주소가 위의 이름과 똑같은지** 보세요. 다르면 가짜 사이트가 진짜 사이트의 로그인을 대신 받아 가는 것입니다.")
    there = re.match(r"\w{1,20}://([^/\s?#]{1,253})", fields.get("uri", ""))
    if there and there[1].rsplit("@", 1)[-1].lower() != host.lower():
        looked.add("높음", "로그인하는 곳과 돌아갈 곳이 다름", [f"첫 줄 {clean(host, 100)}", f"URI {clean(there[1], 100)}"], "한 사이트의 글이 아니라 섞어서 지은 글입니다.", "거절합니다.")
    if len(fields.get("nonce", "")) < 8:
        looked.add("중간", "한 번만 쓰는 값이 없거나 짧음", ["Nonce 8글자 미만"], "서명을 훔친 사람이 같은 서명으로 다시 로그인할 수 있습니다.", "사이트를 만드는 쪽이면 로그인마다 서버가 새로 만든 값을 넣고, 쓴 뒤에 지웁니다.")
    if "expiration time" not in fields:
        looked.add("낮음", "서명의 기한이 없음", ["Expiration Time 없음"], "서버가 따로 막지 않으면 오래된 서명도 받아 줄 수 있습니다.", "사이트를 만드는 쪽이면 몇 분 뒤로 기한을 넣고 서버에서 확인합니다.")


def blind(looked):
    looked.kind = "내용을 알 수 없는 해시"
    looked.add("높음", "무엇에 서명하는지 알 수 없음", ["32바이트 값 하나"], "해시만 보고는 로그인인지 전 재산을 보내는 거래인지 알 수 없습니다. 빈 종이에 도장을 찍는 것과 같습니다(`eth_sign`).", "거절합니다. **이 값이 내 개인 키라면 아무 데도 붙여 넣지 말고**, 이미 다른 사이트에 넣었다면 자산을 새 지갑으로 옮기세요.")


def look_delegation(looked, items, sponsor=True):
    for one in items[:20]:
        target = of(one, "address", "contractAddress", "delegate")
        looked.row("내 지갑이 이 코드대로 움직이게 함", place(target))
        if isinstance(target, str) and ADDRESS.fullmatch(target) and int(target, 16) == 0:
            looked.notes.append("0번 주소에 맡기는 것은 전에 맡긴 코드를 **지우는** 것입니다.")
            continue
        looked.add("높음", "지갑을 통째로 남의 코드에 맡김", [f"맡는 코드 {place(target)}"], "이 서명(EIP-7702)을 하면 내 지갑 주소가 그 계약의 코드대로 움직입니다. 나쁜 코드라면 모든 토큰을 한 번에 옮기고, **나중에 들어오는 것까지** 가져갑니다.", "지갑 앱이 스스로 권하는 기능이 아니라 사이트가 요청한 것이면 거절합니다. 이미 했다면 0번 주소로 다시 맡겨 지우고, 새 지갑으로 옮깁니다.")


def look_wallet(text):
    text = text.strip()
    if not text:
        raise ValueError("지갑에 뜬 서명 요청이나 거래 자료를 붙여 넣으세요.")
    if WORDS.fullmatch(text):
        raise ValueError("**지갑의 복구 문구처럼 보입니다.** 읽지 않았고 저장하지도 않았습니다. 복구 문구는 어떤 사이트에도, 어떤 도구에도 넣지 마세요. 다른 곳에 넣은 적이 있다면 자산을 새 지갑으로 옮기세요.")
    looked = Looked("")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, str):
        text, data = data, None
    for _ in range(3):  # 지갑에 보내는 요청의 포장을 벗긴다
        if not isinstance(data, dict) or not isinstance(data.get("params"), list) or not data["params"]:
            break
        method, params = str(data.get("method", "")), data["params"]
        if method.startswith("eth_signTypedData"):
            data = next((p for p in reversed(params) if isinstance(p, dict) or isinstance(p, str) and p.lstrip().startswith("{")), None)
            if isinstance(data, str):
                try:
                    data = json.loads(data)
                except (ValueError, RecursionError):
                    data = None
        elif method in ("personal_sign", "eth_sign"):
            text, data = next((p for p in params if isinstance(p, str) and not ADDRESS.fullmatch(p)), ""), None
        else:
            data = params[0]
    if isinstance(data, dict) and "primaryType" in data:
        look_typed(looked, data)
    elif isinstance(data, dict) and isinstance(data.get("calls"), list):
        looked.kind = "거래 여러 개를 한꺼번에"
        for one in data["calls"][:50]:
            look_call(looked, of(one, "to"), of(one, "data") or "0x", of(one, "value"), 1)
    elif isinstance(data, dict) and isinstance(data.get("authorizationList"), list):
        looked.kind = "지갑을 코드에 맡기는 거래(EIP-7702)"
        look_delegation(looked, data["authorizationList"])
        if of(data, "to"):
            look_call(looked, of(data, "to"), of(data, "data", "input") or "0x", of(data, "value"))
    elif isinstance(data, dict) and {"address", "nonce", "chainId"} <= data.keys() and "to" not in data or isinstance(data, dict) and {"contractAddress", "nonce", "chainId"} <= data.keys():
        looked.kind = "지갑을 코드에 맡기는 서명(EIP-7702)"
        look_delegation(looked, [data])
    elif isinstance(data, dict) and ("to" in data or "data" in data or "input" in data):
        looked.kind = "체인에 올리는 거래"
        look_call(looked, of(data, "to"), of(data, "data", "input") or "0x", of(data, "value"))
    elif data is not None:
        raise ValueError("지갑의 서명 요청이나 거래가 아닙니다. `primaryType`이 든 글이나 `to`와 `data`가 든 거래를 넣어 주세요.")
    elif re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{64}", text):
        blind(looked)
    elif HEX.fullmatch(text) and len(text) >= 10 and len(text) % 2 == 0:
        body = bytes.fromhex(text[2:])
        said = body.decode("utf-8", "replace")
        if "\ufffd" not in said and re.fullmatch(r"[^\x00-\x08\x0e-\x1f\x7f]+", said):
            look_words(looked, said)
        elif body[:4] in SELECTORS or len(body) % 32 == 4:
            looked.kind = "체인에 올리는 거래의 자료"
            looked.notes.append("받는 계약의 주소가 없어 어느 토큰인지는 알 수 없습니다. `to`까지 있는 거래를 넣으면 함께 봅니다.")
            look_call(looked, "", text)
        else:
            blind(looked)
    elif SIWE.search(text):
        look_words(looked, text)
    else:
        raise ValueError("지갑의 서명 요청을 알아보지 못했습니다. 지갑 화면의 '자세히'나 '데이터'에 있는 글을 통째로 붙여 넣으세요.")
    odd = sorted({a for a in ADDRESS.findall(json.dumps(data) if data is not None else "")[:200] if odd_case(a)})
    if odd:
        looked.add("중간", "주소의 대소문자가 규칙과 맞지 않음", odd[:5], "주소의 대소문자는 오타를 알아보는 표시입니다. 한 글자라도 잘못 옮기거나 바꾸면 어긋납니다.", "공식 문서에서 주소를 다시 복사해 견줍니다.")
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    looked.notes = list(dict.fromkeys(looked.notes))
    worst = looked.findings[0].severity if looked.findings else ""
    looked.verdict = {"높음": "내가 하려던 일이 정확히 이것이 아니라면 거절하세요", "중간": "주소와 양을 확인한 뒤에 정하세요"}.get(worst, "여기서 넘어가는 것은 찾지 못했습니다")
    return looked


AFTER = [
    ("서명만 했고 아직 빠져나가지 않았다면", ["그 토큰과 NFT를 **새 지갑으로 먼저** 옮깁니다. 허락을 끊는 것보다 빠르고 확실합니다.", "체인에 올리지 않은 서명은 `revoke.cash`의 허락 목록에 아직 보이지 않습니다. 목록이 깨끗하다고 안심하지 마세요. 토큰에 따라 서명을 무효로 만드는 메뉴(Permit signatures)가 있습니다."]),
    ("거래를 승인했다면", ["`revoke.cash`를 직접 쳐서 열고 낯선 허락을 끊습니다. 검색 광고에는 가짜 해지 사이트가 있습니다.", "지갑이 코드에 맡겨져 있는지(EIP-7702 delegation)도 봅니다."]),
    ("복구 문구를 넣었다면", ["허락을 끊어도 소용없습니다. 새 문구로 만든 지갑에 옮기고, 옛 지갑은 다시 쓰지 않습니다."]),
    ("이미 빠져나갔다면", ["거래 번호와 주소, 사이트 화면을 남기고 **112**나 경찰청 사이버범죄 신고 시스템에 신고합니다. 거래소로 들어간 것이 보이면 그 거래소에도 알립니다.", "'되찾아 준다'며 먼저 돈을 달라는 연락은 두 번째 사기입니다."]),
]

ME, THIEF, SHOP = ("0x" + c * 40 for c in "123")
ME, THIEF, SHOP = checksum(ME), checksum("0x9f3c" + "71be" * 9), checksum(SHOP)
MAX = str((1 << 256) - 1)


def typed(name, contract, primary, types, message, version="1", chain=1):
    fields = [("name", "string")] + ([("version", "string")] if version else []) + [("chainId", "uint256"), ("verifyingContract", "address")]
    domain = {"name": name, **({"version": version} if version else {}), "chainId": chain, "verifyingContract": contract}
    return json.dumps({"types": {"EIP712Domain": [{"name": n, "type": t} for n, t in fields], **{k: [dict(zip(("type", "name"), f.split())) for f in v.split(", ")] for k, v in types.items()}}, "primaryType": primary, "domain": domain, "message": message}, ensure_ascii=False, indent=2)


def permit(token, name, spender, value, deadline, version="2", owner=ME):
    return typed(name, token, "Permit", {"Permit": "address owner, address spender, uint256 value, uint256 nonce, uint256 deadline"}, {"owner": owner, "spender": spender, "value": value, "nonce": 0, "deadline": deadline}, version)


def order(price):
    item = "uint8 itemType, address token, uint256 identifierOrCriteria, uint256 startAmount, uint256 endAmount"
    return typed("Seaport", "0x0000000000000068F116a894984e2DB1123eB395", "OrderComponents", {
        "OrderComponents": "address offerer, address zone, OfferItem[] offer, ConsiderationItem[] consideration, uint8 orderType, uint256 startTime, uint256 endTime, bytes32 zoneHash, uint256 salt, bytes32 conduitKey, uint256 counter",
        "OfferItem": item, "ConsiderationItem": item + ", address recipient"}, {
        "offerer": ME, "zone": "0x" + "0" * 40, "offer": [{"itemType": 2, "token": SHOP, "identifierOrCriteria": "417", "startAmount": "1", "endAmount": "1"}],
        "consideration": [{"itemType": 0, "token": "0x" + "0" * 40, "identifierOrCriteria": "0", "startAmount": price, "endAmount": price, "recipient": ME}], "orderType": 0, "startTime": "1893456000", "endTime": "1896048000", "zoneHash": "0x" + "0" * 64, "salt": "7", "conduitKey": "0x" + "0" * 64, "counter": "0"}, version="1.6")


SAMPLES = {
    "permit": ("'로그인 확인'이라던 서명", permit("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USD Coin", THIEF, MAX, MAX)),
    "nft": ("NFT 마켓의 주문", order("1")),
    "claim": ("에어드롭 받기", json.dumps({"method": "eth_sendTransaction", "params": [{"from": ME, "to": THIEF, "value": "0x1bc16d674ec80000", "data": "0x5fba79f5"}]}, indent=2)),
    "login": ("지갑으로 로그인", f"market.example wants you to sign in with your Ethereum account:\n{ME}\n\n마을 장터에 로그인합니다.\n\nURI: https://market.example/login\nVersion: 1\nChain ID: 1\nNonce: k3Jd81mZq0Pa\nIssued At: 2026-12-27T08:00:00Z\nExpiration Time: 2026-12-27T08:05:00Z"),
}


def is_wallet(text):
    """지갑의 서명 요청이나 거래인가."""
    text = text.strip()
    if len(text) > 400_000:
        return False
    if SIWE.search(text[:5000]) and len(text) < 5000 or WORDS.fullmatch(text[:400]) and len(text) < 400:
        return True
    if re.fullmatch(r"0[xX][0-9a-fA-F]{8,}", text):
        return bytes.fromhex(text[2:10]) in SELECTORS and (len(text) - 10) % 64 == 0
    if not text.startswith("{") or not ADDRESS.search(text):
        return False
    if not re.search(r'"(?:primaryType|authorizationList|calls)"|"method"\s{0,3}:\s{0,3}"(?:eth_sign|personal_sign|eth_sendTransaction|wallet_sendCalls)|"(?:data|input)"\s{0,3}:\s{0,3}"0x[0-9a-fA-F]{8}', text):
        return False
    try:
        looked = look_wallet(text)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return False
    return bool(looked.rows or looked.findings)


def register(app):
    @app.route("/tools/wallet", methods=["GET", "POST"])
    def wallet_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_wallet(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("wallet_tool.html", looked=looked, error=error, samples=SAMPLES, after=AFTER)
