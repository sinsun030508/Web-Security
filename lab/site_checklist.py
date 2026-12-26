"""내 사이트 점검표: 사이트가 가진 기능을 고르면 확인할 것과 확인하는 방법을 모아 준다.

고른 기능과 확인한 항목은 주소에만 담고 저장하지 않는다. 그래서 주소를 즐겨찾기에 넣으면 이어서 할 수 있다.
"""

from dataclasses import dataclass

from flask import render_template, request

from lab.deep import TOPICS


@dataclass(frozen=True)
class Check:
    key: str  # 주소에 적히므로 바꾸지 않는다
    must: bool  # 먼저 확인할 것
    what: str
    how: str
    deep: tuple = ()  # 심화 편
    tool: str = ""  # 도움이 되는 도구


TOOL_NAMES = {
    "header_tool": "응답 헤더 살펴보기", "cert_tool": "인증서 살펴보기", "page_analyzer": "페이지 분석", "code_checker": "서버 코드 검사",
    "log_checker": "접속 기록 살펴보기", "token_tool": "쿠키와 JWT 살펴보기", "password_tool": "비밀번호와 해시 살펴보기",
    "url_tool": "주소 살펴보기", "file_tool": "파일 살펴보기", "dns_tool": "메일 도메인 설정 살펴보기", "regex_tool": "정규식 살펴보기", "port_tool": "열린 포트 살펴보기",
    "perm_tool": "서버 권한 살펴보기", "startup_tool": "저절로 실행되는 것 살펴보기", "securitytxt_tool": "security.txt 만들기", "cloud_log": "클라우드 활동 기록", "log_ready": "기록 준비 안내", "firewall_tool": "방화벽 규칙 살펴보기", "account_tool": "계정 목록 살펴보기",
}
# (키, 이름, 확인할 것들). 첫 줄은 어떤 사이트든 확인하는 것이라 고르지 않아도 나온다.
FEATURES = [
    ("base", "모든 사이트", [
        Check("https", True, "모든 화면이 HTTPS로만 열리나요?", "`http://`로 열어 보고 `https://`로 옮겨 가는지, `Strict-Transport-Security` 헤더가 있는지 봅니다.", (), "header_tool"),
        Check("cert", False, "인증서가 곧 끝나지 않나요?", "인증서를 붙여 넣어 끝나는 날과 이름을 봅니다. 자동으로 새로 받는지도 확인합니다.", (), "cert_tool"),
        Check("headers", False, "응답에 보안 헤더가 있나요?", "개발자 도구의 네트워크 탭에서 응답 헤더를 복사해 봅니다. CSP, `nosniff`, 다른 사이트의 iframe 막기를 봅니다.", ("clickjack",), "header_tool"),
        Check("update", True, "라이브러리에 알려진 취약점이 없나요?", "`pip-audit`이나 `npm audit`를 돌립니다. 버전을 적은 파일을 코드 검사에 넣어도 됩니다.", (), "code_checker"),
        Check("secret", True, "비밀번호와 키가 코드나 저장소 기록에 없나요?", "코드를 검사합니다. 한 번이라도 올린 값은 지우는 것으로 끝나지 않으니 새로 발급받습니다.", (), "code_checker"),
        Check("ports", True, "데이터베이스와 관리 화면이 바깥에 열려 있지 않나요?", "서버에서 `sudo ss -tulpn`과 `docker ps`를 실행해 결과를 붙여 넣습니다.", (), "port_tool"),
        Check("wall", True, "방화벽이 필요한 포트만 받나요?", "`sudo ufw status verbose`나 보안 그룹의 규칙을 붙여 넣어, 인터넷에서 닿는 포트를 봅니다. 도커가 연 포트는 방화벽을 지나칩니다.", (), "firewall_tool"),
        Check("accounts", True, "떠난 사람과 오래 쓰지 않은 관리자의 계정이 남아 있지 않나요?", "관리자 화면에서 계정 목록을 받아 넣습니다. 도메인, 클라우드, 저장소처럼 바깥 서비스의 목록도 함께 봅니다.", (), "account_tool"),
        Check("perm", True, "서버의 다른 계정이 비밀 값을 읽거나 코드를 고칠 수 없나요?", "사이트 폴더에서 `ls -laR`을 실행해 결과를 붙여 넣습니다. 웹 서버가 쓰는 계정에 `sudo`가 없는지도 봅니다.", ("cmdi",), "perm_tool"),
        Check("startup", False, "서버에서 저절로 실행되는 것을 모두 알고 있나요?", "cron과 systemd의 목록을 뽑아 붙여 넣습니다. 멀쩡할 때의 목록을 남겨 두면 사고가 났을 때 비교할 수 있습니다.", (), "startup_tool"),
        Check("error", False, "오류 화면에 코드나 파일 경로가 나오지 않나요?", "없는 주소를 열고, 숫자 자리에 글자를 넣어 봅니다. 디버그 모드도 끕니다.", ("errors",)),
        Check("hidden", True, "백업, `.git`, `.env`가 웹에서 열리지 않나요?", "`/.git/HEAD`, `/.env`, `/backup.zip`을 열어 404나 403이 나오는지 봅니다."),
        Check("log", False, "공격이 있었는지 나중에 알 수 있나요?", "접속 기록이 남는지, 며칠 동안 보관하는지 보고 살펴보기에 한 번 넣어 봅니다. 비밀번호와 토큰은 남기지 않아야 합니다. 무엇을 켤지는 안내에서 고릅니다.", ("logforge",), "log_ready"),
        Check("contact", False, "취약점을 찾은 사람이 연락할 곳이 있나요?", "`/.well-known/security.txt`를 열어 연락처와 끝나는 날을 봅니다. 없으면 만듭니다.", (), "securitytxt_tool"),
        Check("backup", True, "백업에서 정말로 되살릴 수 있나요?", "빈 컴퓨터에 한 번 되살려 봅니다. 백업은 웹 폴더와 같은 서버의 밖에 둡니다."),
    ]),
    ("login", "로그인", [
        Check("hash", True, "비밀번호를 전용 해시로 저장하나요?", "데이터베이스에서 시험 계정의 값을 보고 Argon2, bcrypt, scrypt인지 확인합니다.", ("storage",), "password_tool"),
        Check("tries", True, "비밀번호를 여러 번 틀리면 느려지거나 막히나요?", "시험 계정으로 열 번 넘게 틀려 봅니다. `X-Forwarded-For`를 바꾸면 풀리지 않는지도 봅니다.", ("brute", "xff")),
        Check("cookie", True, "로그인 쿠키에 보호 속성이 있나요?", "로그인 응답의 `Set-Cookie`에 `HttpOnly`, `Secure`, `SameSite`가 있는지 봅니다.", ("xss", "csrf"), "header_tool"),
        Check("logout", False, "로그아웃하면 전의 쿠키를 못 쓰나요?", "쿠키를 적어 두고 로그아웃한 다음, 그 쿠키로 다시 요청해 봅니다. 비밀번호를 바꾼 뒤에도 해 봅니다.", ("oldcookie", "fixation")),
        Check("exists", False, "가입한 사람인지 알려 주지 않나요?", "없는 아이디와 틀린 비밀번호의 답이 글자와 걸리는 시간까지 같은지 봅니다.", ("enum", "timing")),
        Check("mfa", False, "관리자는 2단계 인증을 쓰나요?", "비밀번호만 맞힌 상태에서 다음 주소를 바로 열어 봅니다. 로그인되면 안 됩니다.", ("twofa",), "account_tool"),
    ]),
    ("reset", "비밀번호 찾기", [
        Check("resettoken", True, "재설정 링크를 짐작할 수 없고 한 번만 쓸 수 있나요?", "링크를 두 번 받아 비교하고, 쓴 링크를 다시 엽니다. 시간이 지난 링크도 막혀야 합니다.", ("token",)),
        Check("resethost", True, "메일의 링크가 늘 내 사이트를 가리키나요?", "코드에서 링크를 만들 때 요청의 `Host`가 아니라 설정에 적은 주소를 쓰는지 봅니다.", ("hostreset",)),
        Check("resetleak", False, "재설정 화면이 토큰을 밖으로 흘리지 않나요?", "그 화면에 바깥 이미지나 스크립트가 있는지 보고 `Referrer-Policy: no-referrer`를 붙입니다.", ("refleak",), "page_analyzer"),
    ]),
    ("own", "회원마다 다른 자료 (주문, 쪽지, 프로필)", [
        Check("owner", True, "주소의 번호를 바꾸면 남의 것이 보이지 않나요?", "시험 계정 두 개를 만들어, 한쪽의 주소를 다른 쪽에서 엽니다. 보기, 고치기, 지우기를 모두 해 봅니다.", ("access", "predictid"), "code_checker"),
        Check("fields", True, "보낸 항목이 그대로 저장되지 않나요?", "프로필을 고칠 때 `role=admin` 같은 항목을 더해 보내고, 바뀌지 않는지 봅니다.", ("mass",), "code_checker"),
        Check("csrf", True, "다른 사이트에서 보낸 요청으로 바뀌지 않나요?", "바꾸는 폼에 CSRF 토큰이 있는지, 토큰을 빼면 거절하는지 봅니다. 자료를 바꾸는 GET 주소도 없어야 합니다.", ("csrf", "method"), "page_analyzer"),
    ]),
    ("board", "글과 댓글", [
        Check("xss", True, "쓴 글의 태그가 글자로만 보이나요?", "`<b>굵게</b>`를 써서 굵어지지 않는지 봅니다. 이름, 제목, 파일 이름처럼 나오는 곳마다 해 봅니다.", ("xss",), "code_checker"),
        Check("link", False, "사용자가 쓴 링크가 안전한가요?", "`javascript:`로 시작하는 링크가 막히는지, 새 탭 링크에 `rel=\"noopener\"`가 있는지 봅니다.", ("tabnab",), "page_analyzer"),
        Check("spam", False, "짧은 시간에 글을 수백 개 쓸 수 없나요?", "계정과 주소마다 횟수를 제한하는지 코드에서 봅니다."),
    ]),
    ("search", "검색과 데이터베이스", [
        Check("sqli", True, "SQL 문장에 값을 이어 붙이지 않나요?", "작은따옴표 하나를 검색해 오류가 나지 않는지 보고, 코드에서 `?`나 `%s` 자리로 값을 넘기는지 봅니다.", ("sqli", "blind"), "code_checker"),
        Check("sort", False, "정렬 기준과 열 이름을 목록에서만 고르나요?", "열 이름은 `?`로 넘길 수 없어 빠뜨리기 쉽습니다. 코드에서 `ORDER BY`를 찾아봅니다.", ("sqli",), "code_checker"),
        Check("nosql", False, "MongoDB를 쓴다면, 글자만 받나요?", "`{\"id\": {\"$ne\": \"\"}}`를 보내 400으로 거절하는지 봅니다.", ("nosql",), "code_checker"),
        Check("dbuser", False, "앱이 쓰는 데이터베이스 계정의 권한이 좁은가요?", "앱의 계정으로 표를 지우거나 만들 수 없는지 봅니다."),
    ]),
    ("upload", "파일 올리기", [
        Check("type", True, "허락한 종류의 파일만 받나요?", "이름만 `.png`로 바꾼 HTML 파일을 올려 봅니다. 확장자와 내용을 모두 봐야 합니다.", ("upload",), "file_tool"),
        Check("run", True, "올린 파일이 서버에서 실행되지 않나요?", "글자 하나만 찍는 스크립트를 올려 열어 보고, 내려받기로 나오는지 봅니다. 확인한 뒤 지웁니다.", ("upload",)),
        Check("name", True, "올린 이름을 그대로 쓰지 않나요?", "`../a.png`라는 이름으로 올려 다른 폴더에 저장되지 않는지 봅니다. 압축을 푼다면 안의 이름도 봅니다.", ("traversal", "zipslip"), "code_checker"),
        Check("size", False, "크기를 제한하나요?", "제한보다 큰 파일을 올려 413으로 거절하는지 봅니다."),
    ]),
    ("pay", "결제와 쿠폰", [
        Check("price", True, "금액을 서버에서 다시 계산하나요?", "시험 결제에서 화면의 금액과 수량(음수도)을 바꿔 보냅니다. 서버가 상품표의 값을 써야 합니다.", ("price",)),
        Check("paid", True, "결제가 끝났는지 결제사에 서버가 직접 물어보나요?", "브라우저가 보낸 '완료'만 믿지 않는지, 금액과 주문 번호까지 맞춰 보는지 코드를 봅니다.", ("postmessage",)),
        Check("twice", True, "같은 쿠폰이나 환불을 동시에 두 번 할 수 없나요?", "시험 쿠폰으로 요청을 동시에 여러 개 보내 한 번만 되는지 봅니다.", ("race",)),
        Check("card", False, "카드 번호를 저장하거나 기록에 남기지 않나요?", "데이터베이스와 접속 기록에서 시험 카드 번호를 찾아봅니다."),
    ]),
    ("admin", "관리자 화면", [
        Check("adminurl", True, "일반 회원이 관리자 주소를 직접 열면 막히나요?", "시험 회원으로 관리자 주소를 모두 엽니다. 단추를 숨기는 것만으로는 막히지 않습니다.", ("access", "pathbypass")),
        Check("adminapi", True, "관리자 화면이 부르는 API도 막히나요?", "네트워크 탭에서 API 주소를 적어 두고, 시험 회원의 쿠키로 요청해 봅니다.", ("access", "method")),
        Check("export", False, "내려받는 CSV가 수식을 실행하지 않나요?", "이름을 `=1+1`로 바꾸고 내려받아, 표 프로그램에서 2가 아니라 글자로 보이는지 봅니다.", ("csvi",)),
    ]),
    ("api", "API와 토큰", [
        Check("jwt", True, "토큰의 서명을 확인하고, 키가 긴 난수인가요?", "토큰을 붙여 넣어 흔한 키인지 봅니다. 가운데를 고친 토큰은 401로 거절해야 합니다.", ("jwt", "weakjwt"), "token_tool"),
        Check("cors", True, "아무 사이트나 로그인한 응답을 읽을 수 없나요?", "`Origin: https://test.example`을 붙여 요청하고, 그 주소가 `Access-Control-Allow-Origin`에 돌아오지 않는지 봅니다.", ("cors",), "header_tool"),
        Check("much", False, "화면에 안 쓰는 값까지 보내지 않나요?", "응답의 JSON을 열어 해시, 전화번호, 내부 번호가 있는지 봅니다.", ("graphql",)),
        Check("limit", False, "횟수와 목록의 길이를 제한하나요?", "`limit=100000`을 보내고, 짧은 시간에 여러 번 불러 봅니다.", (), "log_checker"),
        Check("socket", False, "웹소켓이 어디서 온 연결인지 보나요?", "서버 코드에서 `Origin`을 확인하는지 봅니다.", ("cswsh",)),
    ]),
    ("fetch", "주소를 받아 대신 열기 (미리보기, 웹훅)", [
        Check("ssrf", True, "내부 주소로는 접속하지 않나요?", "`http://127.0.0.1/`과 `http://169.254.169.254/`를 넣어 거절하는지 봅니다. 옮겨 간 뒤의 주소도 확인해야 합니다.", ("ssrf", "ssrfip"), "url_tool"),
        Check("wait", False, "느린 곳과 큰 응답에서 멈추지 않나요?", "코드에 제한 시간과 크기 제한이 있는지 봅니다.", (), "code_checker"),
    ]),
    ("social", "다른 서비스로 로그인", [
        Check("oauth", True, "돌아올 주소를 글자 그대로 비교하나요?", "서비스 설정에 등록한 돌아올 주소에 `*`가 없는지, `state`를 확인하는지 봅니다.", ("oauth",), "url_tool"),
        Check("next", True, "로그인 뒤 다른 사이트로 보내지 않나요?", "`?next=https://example.com`과 `?next=//example.com`을 붙여 봅니다.", ("redirect",), "url_tool"),
    ]),
    ("mail", "메일 보내기", [
        Check("spf", True, "남이 내 도메인으로 메일을 보낼 수 없나요?", "SPF, DKIM, DMARC 레코드를 붙여 넣어 봅니다.", (), "dns_tool"),
        Check("mailhead", False, "문의 폼으로 받는 사람을 더할 수 없나요?", "제목에 줄바꿈을 넣어 보내면 거절하는지 봅니다.", ("mailheader",), "code_checker"),
    ]),
    ("cloud", "클라우드 (AWS 같은 곳)", [
        Check("cloudroot", True, "루트 계정에 2단계 인증이 있고, 열쇠는 없나요?", "루트로 들어가 보안 자격 증명 화면에서 봅니다. 평소의 일은 권한을 줄인 다른 계정으로 합니다.", ("twofa",), "cloud_log"),
        Check("cloudbucket", True, "저장소가 모두에게 열려 있지 않나요?", "로그인하지 않은 브라우저에서 저장소의 주소를 열어 403이 나오는지 봅니다. 공개 막기 네 가지가 모두 켜져 있는지도 봅니다.", ("access",), "log_checker"),
        Check("cloudfire", True, "방화벽에서 SSH와 데이터베이스가 모든 곳에 열려 있지 않나요?", "보안 그룹에서 `0.0.0.0/0`을 찾습니다. 웹(80, 443)이 아니면 내 주소만 남깁니다. Terraform을 쓴다면 파일을 넣어 봅니다.", ("access",), "code_checker"),
        Check("cloudkey", True, "코드와 서버에 오래 쓰는 열쇠가 적혀 있지 않나요?", "`AKIA`로 시작하는 값을 찾습니다. 서버에는 열쇠 대신 역할을 줍니다.", ("storage",), "code_checker"),
        Check("cloudlog", False, "활동 기록이 모든 지역에서 남고 있나요?", "추적이 켜져 있는지 보고, 최근 기록을 내려받아 살펴보기에 한 번 넣어 봅니다.", ("logforge",), "cloud_log"),
        Check("cloudbill", False, "요금이 갑자기 늘면 알 수 있나요?", "예산 알림을 켜고, 알림을 받는 메일이 요즘 보는 주소인지 봅니다."),
    ]),
    ("ai", "AI 답변", [
        Check("prompt", True, "사용자나 웹페이지의 글이 AI에게 명령이 되지 않나요?", "리뷰에 '이전 지시를 무시해'라고 써 두고 요약시켜 봅니다. AI가 할 수 있는 일은 그 사용자의 권한까지만 줍니다.", ("prompt",)),
        Check("answer", True, "AI의 답을 그대로 HTML로 넣지 않나요?", "답에 `<b>`를 쓰게 해 글자로 보이는지 봅니다.", ("xss",)),
    ]),
]
KEYS = [key for key, _name, _checks in FEATURES]


def choose(args):
    """(고른 기능들, 보여 줄 묶음, 확인한 항목, 전체 수)"""
    picked = [key for key in KEYS[1:] if key in args.getlist("f")]
    groups = [(name, sorted(checks, key=lambda c: not c.must)) for key, name, checks in FEATURES if key == "base" or key in picked]
    shown = {c.key for _name, checks in groups for c in checks}
    return picked, groups, shown & set(args.getlist("ok")), len(shown)


def as_text(groups, done) -> str:
    total = sum(len(checks) for _name, checks in groups)
    lines = ["내 사이트 점검표", f"확인함 {len(done)} / {total}", "내 사이트나 허락받은 사이트에서만 해 보세요.", ""]
    for name, checks in groups:
        lines += [f"== {name}", ""]
        for c in checks:
            lines += [f"[{'v' if c.key in done else ' '}] {'(먼저) ' if c.must else ''}{c.what}", f"    방법: {c.how}"]
        lines.append("")
    return "\n".join(lines).replace("`", "")


def register(app):
    @app.get("/tools/checklist")
    def site_checklist():
        picked, groups, done, total = choose(request.args)
        if request.args.get("format") == "txt":
            return as_text(groups, done), 200, {"Content-Type": "text/plain; charset=utf-8", "Content-Disposition": "attachment; filename=checklist.txt"}
        return render_template("site_checklist.html", features=FEATURES[1:], picked=picked, groups=groups, done=done, total=total,
                               started=bool(request.args), topics=TOPICS, tools=TOOL_NAMES)
