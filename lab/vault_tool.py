"""내보낸 비밀번호 목록 살펴보기: 여러 곳에서 돌려 쓴 비밀번호, 맞히기 쉬운 비밀번호, 파일에 함께 든 2단계 인증 열쇠를 찾아 무엇부터 바꿀지 알려 준다.

비밀번호, 2단계 인증 열쇠, 메모의 내용은 결과에 담지 않는다. 아이디도 보여 주지 않는다. 아무것도 저장하거나 보내지 않는다.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field

from flask import render_template, request

from lab.key_tool import letters
from lab.password_tool import count_guesses
from lab.pcap_base import SEVERITY_ORDER
from lab.pdf_tool import safe
from lab.ssh_tool import Finding
from lab.vault_read import Item, is_1pux, is_vault, read_vault

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
EASY, SOSO = 1e6, 1e10  # 로그인 화면에서 맞힐 만한 횟수, 새어 나간 해시를 금방 푸는 횟수
MAIL = re.compile(r"(?:\A|\.)(?:gmail|google|naver|daum|kakao|nate|outlook|live|microsoft|office|icloud|apple|yahoo|proton|protonmail|zoho|fastmail)\.\w{2,3}(?:\.\w{2})?\Z|(?:\A|\.)(?:mail|webmail)\.", re.I)
MONEY = re.compile(r"bank|pay|card|wallet|invest|crypto|bitcoin|upbit|bithumb|toss|은행|뱅크|증권|카드|페이", re.I)
HOME = re.compile(r"(?:.*\.)?(?:localhost|local|lan|internal|home\.arpa)|(?:127|10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.[\d.]+", re.I)
NOTED = re.compile(r"(?:복구|백업|일회용|인증)\s?(?:코드|번호|키)|recovery|backup.?codes?|seed.?phrase|mnemonic|private.?key|BEGIN [A-Z ]{0,30}PRIVATE|비밀번호|비번|password|주민|여권|\bpin\b", re.I)
SHOW = 8


@dataclass
class Looked:
    facts: list
    findings: list
    turn: list = field(default_factory=list)  # 바꿀 차례: (곳, 까닭)
    notes: list = field(default_factory=list)


def show(item: Item) -> str:
    """어디의 것인지만. 아이디와 비밀번호는 넣지 않는다."""
    hosts = item.hosts()
    return safe(hosts[0] if hosts else item.name or "(이름 없음)", 80)


def core(password: str) -> str:
    """앞뒤의 숫자와 기호를 뗀 가운데. `Spring2028!`과 `spring2029`는 같은 것으로 본다."""
    return re.sub(r"\A[\W\d_]+|[\W\d_]+\Z", "", password).lower()


def listed(items):
    names = list(dict.fromkeys(show(i) for i in items))
    return ", ".join(names[:SHOW]) + (f" 밖에 {len(names) - SHOW}곳" if len(names) > SHOW else "")


def is_mail(item):
    return any(MAIL.search(h) for h in item.hosts())


def is_money(item):
    return any(MONEY.search(h) for h in item.hosts()) or bool(MONEY.search(item.name))


def look_vault(data) -> Looked:
    vault = read_vault(data)
    logins = [i for i in vault.items if i.password]
    if not vault.items:
        raise ValueError("목록이 비어 있습니다.")
    out, why, notes = [], defaultdict(list), []

    def add(severity, title, proof, reason, fix):
        out.append(Finding(severity, title, [p for p in proof if p], reason, fix))

    same = defaultdict(list)
    for item in logins:
        same[item.password].append(item)
    shared = {pw: got for pw, got in same.items() if len({i.site() for i in got}) > 1}
    if shared:
        groups = sorted(shared.values(), key=lambda got: (-any(map(is_mail, got)), -len(got)))
        for got in groups:
            for item in got:
                why[show(item)].append((0 if is_mail(item) else 1 if is_money(item) else 2, "다른 곳과 비밀번호가 같음"))
        mails = [got for got in groups if any(map(is_mail, got))]
        add(HIGH, "여러 곳에서 같은 비밀번호를 씀", [f"묶음 {n}: {listed(got)}" for n, got in enumerate(groups[:SHOW], 1)] + ([f"묶음이 {len(groups) - SHOW}개 더 있음"] if len(groups) > SHOW else []),
            "한 곳에서 새어 나가면 범인은 같은 이메일과 비밀번호를 다른 사이트에 모두 넣어 봅니다. 약한 사이트 하나가 나머지의 열쇠가 됩니다." + (" **메일의 비밀번호도 섞여 있습니다.** 메일에 들어가면 다른 곳의 비밀번호를 모두 다시 정할 수 있습니다." if mails else ""),
            "메일, 돈이 오가는 곳, 나머지의 차례로 바꿉니다. 사이트마다 관리 앱이 지어 주는 긴 비밀번호를 씁니다.")
    near = defaultdict(dict)
    for pw, got in same.items():
        if len(core(pw)) >= 5:
            near[core(pw)][pw] = got
    alike = [[i for got in group.values() for i in got] for group in near.values() if len(group) > 1]
    alike = [got for got in alike if len({i.site() for i in got}) > 1]
    if alike:
        for item in (i for got in alike for i in got):
            why[show(item)].append((3, "다른 곳과 비밀번호가 거의 같음"))
        add(MIDDLE, "숫자나 기호만 바꾼 비밀번호", [f"묶음 {n}: {listed(got)}" for n, got in enumerate(alike[:SHOW], 1)], "끝의 숫자나 느낌표만 다른 비밀번호입니다. 하나를 아는 사람은 몇십 번 안에 나머지를 맞힙니다. 범인이 쓰는 프로그램도 이렇게 바꿔 넣어 봅니다.", "조금 바꾸지 말고 새로 지은 비밀번호를 씁니다.")
    easy, soso, named = [], [], []
    for pw, got in same.items():
        guesses = count_guesses(pw[:100])[0]
        (easy if guesses < EASY else soso if guesses < SOSO else []).extend(got)
        for item in got:
            words = {w for w in re.split(r"[\W\d_]+", " ".join([item.site().split(".")[0], item.user.split("@")[0]]).lower()) if len(w) > 3}
            if any(w in pw.lower() for w in words) and len(pw) < 20:
                named.append(item)
    for got, severity, title, reason, rank in ((easy, HIGH, "금방 맞힐 수 있는 비밀번호", "흔한 낱말이나 이어진 글자, 날짜로 되어 있어 백만 번 안에 맞힐 수 있습니다. 로그인 횟수를 막지 않는 사이트라면 로그인 화면에서도 풀립니다.", 2),
                                               (soso, MIDDLE, "사이트가 털리면 곧 풀리는 비밀번호", "짧거나 짐작할 만한 조각이 섞여 있습니다. 사이트에서 회원 정보가 새어 나가면 범인의 컴퓨터로 금방 풀 수 있습니다.", 4),
                                               (named, MIDDLE, "사이트나 아이디의 이름이 든 비밀번호", "비밀번호에 그 사이트의 이름이나 내 아이디가 들어 있습니다. 하나가 새면 다른 곳의 비밀번호도 규칙으로 짐작합니다.", 3)):
        if got:
            for item in got:
                why[show(item)].append((rank, title))
            add(severity, title, [listed(got)], reason, "관리 앱이 지어 주는 16자 넘는 비밀번호로 바꿉니다. 외워야 하는 것이면 관계없는 낱말 네댓 개를 잇습니다.")
    codes = [i for i in vault.items if i.totp]
    if codes:
        add(MIDDLE, "2단계 인증의 열쇠도 파일에 들어 있음", [f"{len(codes)}곳: {listed(codes)}"], "6자리 숫자를 만드는 열쇠입니다. 이 파일을 가진 사람은 비밀번호와 숫자를 둘 다 가진 것이라, 2단계 인증이 막아 주지 못합니다.", "파일을 다른 사람이 보았을 수 있으면 비밀번호와 함께 2단계 인증도 껐다가 다시 등록합니다. 메일처럼 중요한 곳은 보안 키나 다른 기기의 앱에 따로 두면 더 안전합니다.")
    plain = [i for i in logins if any(u.lower().startswith("http://") and h and not HOME.fullmatch(h) for u, h in ((u, next(iter(Item(urls=[u]).hosts()), "")) for u in i.urls))]
    if plain:
        add(LOW, "HTTP 주소로 저장한 로그인", [listed(plain)], "저장한 주소가 `http://`입니다. 지금은 HTTPS로 넘어가는 사이트일 수도 있지만, 아니라면 같은 와이파이의 사람이 비밀번호를 볼 수 있습니다.", "주소를 `https://`로 바꿔 열어 보고, 열리면 저장한 주소도 고칩니다. 안 되면 그 비밀번호는 다른 곳에 쓰지 않습니다.")
    noted = [i for i in vault.items if NOTED.search(i.note)]
    if noted:
        add(LOW, "메모에 적어 둔 비밀 값", [listed(noted)], "메모에 복구 코드나 비밀번호 같은 낱말이 있습니다. 내보낸 파일에서는 메모도 그대로 읽힙니다.", "복구 코드는 종이에 적어 따로 두면, 이 파일이나 앱이 뚫려도 남습니다.")
    add(MIDDLE, "잠그지 않은 비밀번호 파일", [f"로그인 {len(logins)}개" + (f", 카드나 글 {sum(i.more for i in vault.items)}개" if any(i.more for i in vault.items) else "")], "이 파일은 누구나 열어 볼 수 있는 글입니다. 내려받기 폴더와 휴지통, 자동으로 올라가는 클라우드 폴더에 남아 있다가 새는 일이 많습니다. 정보를 훔치는 악성 프로그램이 먼저 찾는 파일이기도 합니다.",
        "옮겨 넣은 다음 바로 지우고 휴지통도 비웁니다. 클라우드 폴더에 있었다면 그곳의 휴지통과 지난 판도 지웁니다. 보관할 것이면 앱에서 **암호로 잠근 파일**로 내보냅니다.")
    turn = [(name, ", ".join(dict.fromkeys(t for _r, t in sorted(got)))) for name, got in sorted(why.items(), key=lambda kv: (min(r for r, _t in kv[1]), kv[0]))]
    if len(turn) > 60:
        notes.append(f"바꿀 곳이 많아 {len(turn)}곳 가운데 앞의 60곳만 적었습니다.")
    if any(i.passkey for i in vault.items):
        notes.append(f"패스키를 저장한 곳이 {sum(i.passkey for i in vault.items)}곳 있습니다. 앱에 따라 내보낸 파일에 패스키의 비밀 열쇠도 들어 있습니다.")
    notes.append("이미 새어 나간 비밀번호인지는 견주지 않았습니다. 브라우저나 관리 앱의 '비밀번호 확인' 기능으로 볼 수 있습니다.")
    facts = [("만든 곳", vault.kind), ("모두", f"{len(vault.items):,}개"), ("비밀번호가 있는 것", f"{len(logins):,}개"), ("서로 다른 비밀번호", f"{len(same):,}개"), ("2단계 인증의 열쇠가 든 것", f"{len(codes):,}개")]
    return Looked(facts, sorted(out, key=lambda f: SEVERITY_ORDER.index(f.severity)), turn[:60], notes)


def sample_vault(good=False) -> str:
    """부를 때 지어내는 크롬의 목록."""
    made = [letters(18, n) for n in range(1, 9)]
    if good:
        return "name,url,username,password,note\n" + "".join(f"{s},https://{s}.example/,mina@mail.example,{made[n]},\n" for n, s in enumerate(("library", "bookshop", "garden", "cinema")))
    old = "Minari" + "0412"
    return "name,url,username,password,note\n" + "".join(",".join(row) + "\n" for row in (
        ("메일", "https://mail.village.example/", "mina", old + "!", ""), ("책방", "https://bookshop.example/login", "mina@mail.village.example", old + "!", ""), ("동네 게시판", "http://board.town.example/", "mina", old + "!", ""),
        ("영화관", "https://cinema.example/", "mina", old + "!!", ""), ("시험용", "https://test.garden.example/", "mina", "123" + "456", ""), ("은행", "https://bank.example/", "mina88", made[0], "복구 코드는 서랍"), ("사진", "https://photo.example/", "mina", made[1], "")))


def register(app):
    @app.route("/tools/vault", methods=["GET", "POST"])
    def vault_tool():
        looked, error = None, None
        if request.method == "POST":
            sample, upload = request.form.get("sample", ""), request.files.get("file")
            data = sample_vault(sample == "good") if sample else upload.read() if upload and upload.filename else request.form.get("text", "")
            try:
                looked = look_vault(data)
            except ValueError as exc:
                error = str(exc)
        return render_template("vault_tool.html", looked=looked, error=error)
