"""사고 조사 연습: 메일, 접속 기록, 코드, 응답 헤더를 단서로 어떻게 뚫렸는지 순서대로 밝혀낸다.

이름과 주소는 모두 가짜이고, 정답은 테스트가 살펴보기 도구의 결과와 맞춰 본다.
"""

from dataclasses import dataclass

from flask import Response, abort, render_template, request

from lab import case_study10, case_study11, case_study12, case_study13, case_study14, case_study15, case_study16, case_study17, case_study18, case_study19, case_study2, case_study20, case_study21, case_study22, case_study23, case_study24, case_study25, case_study26, case_study27, case_study28, case_study29, case_study3, case_study30, case_study31, case_study32, case_study33, case_study34, case_study35, case_study36, case_study37, case_study38, case_study39, case_study4, case_study40, case_study41, case_study42, case_study43, case_study44, case_study45, case_study46, case_study47, case_study48, case_study49, case_study5, case_study50, case_study51, case_study52, case_study53, case_study54, case_study55, case_study56, case_study57, case_study58, case_study59, case_study60, case_study61, case_study62, case_study63, case_study64, case_study65, case_study66, case_study67, case_study68, case_study69, case_study70, case_study71, case_study72, case_study73, case_study74, case_study75, case_study76, case_study77, case_study78, case_study79, case_study80, case_study81, case_study82, case_study83, case_study84, case_study85, case_study86, case_study87, case_study88, case_study89, case_study90, case_study91, case_study92, case_study93, case_study94, case_study95, case_study96, case_study97, case_study98, case_study99, case_study100, case_study101, case_study102, case_study103, case_study104, case_study105, case_study106, case_study107, case_study108, case_study109, case_study110, case_study111, case_study112, case_study113, case_study114, case_study115, case_study116, case_study117, case_study118, case_study119, case_study120, case_study121, case_study122, case_study123, case_study124, case_study125, case_study126, case_study127, case_study128, case_study129, case_study130, case_study131, case_study132, case_study133, case_study134, case_study135, case_study136, case_study137, case_study138, case_study139, case_study6, case_study7, case_study8, case_study9
from lab.pcap_challenge import mark

MAIL = """\
Received: from out.example.org (out.example.org [203.0.113.77]) by mx.shop.example; Mon, 7 Dec 2026 09:12:41 +0900
Authentication-Results: mx.shop.example; spf=softfail; dkim=none; dmarc=fail
From: "쇼핑몰 보안팀" <security@shop.example>
To: manager@shop.example
Subject: [긴급] 관리자 비밀번호가 오늘 만료됩니다
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>지금 갱신하지 않으면 관리자 계정이 정지됩니다.</p>
<p><a href="https://admin.shop.example.account-renew.example/login">https://admin.shop.example/login</a></p>
"""


def _log() -> str:
    phone, thief = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0", "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"
    rows = [("09:05:10", "198.51.100.20", "GET", "/", 200, 5120, phone), ("09:05:14", "198.51.100.20", "GET", "/products?page=2", 200, 7300, phone), ("09:08:31", "192.0.2.15", "POST", "/login", 302, 210, phone), ("09:08:32", "192.0.2.15", "GET", "/admin/orders", 200, 8800, phone),
            ("09:21:03", "198.51.100.31", "GET", "/products/7", 200, 4100, phone), ("09:31:47", "203.0.113.77", "GET", "/login", 200, 2100, thief), ("09:31:55", "203.0.113.77", "POST", "/login", 302, 210, thief), ("09:32:01", "203.0.113.77", "GET", "/admin/banners", 200, 3900, thief),
            ("09:32:40", "203.0.113.77", "POST", "/admin/banners/upload", 302, 190, thief), ("09:33:02", "203.0.113.77", "GET", "/uploads/banner.php?c=id", 200, 54, thief), ("09:33:20", "203.0.113.77", "GET", "/uploads/banner.php?c=ls%20..%2Fbackup", 200, 131, thief),
            ("09:33:58", "203.0.113.77", "GET", "/backup/shop.sql", 200, 48213377, thief), ("09:35:12", "198.51.100.20", "GET", "/products/12", 200, 4080, phone), ("09:40:09", "192.0.2.15", "GET", "/admin/orders", 200, 8800, phone)]
    return "".join(f'{ip} - - [07/Dec/2026:{at} +0900] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, method, path, status, size, agent in rows)


CODE = """\
@app.post("/admin/banners/upload")
def upload_banner():
    if session.get("role") != "admin":
        abort(403)
    file = request.files["banner"]
    file.save("uploads/" + file.filename)
    return redirect("/admin/banners")
"""

HEADERS = """\
HTTP/1.1 302 Found
Location: /admin/orders
Set-Cookie: session=6f1d2c9ab37e4f508812; Path=/; Secure; SameSite=Lax
Strict-Transport-Security: max-age=31536000
X-Content-Type-Options: nosniff
"""

# (제목, 설명, 내용, 여는 도구)
CLUES = [
    ("단서 1. 관리자가 받은 메일", "사고가 난 날 아침에 관리자가 받은 메일의 원본입니다.", MAIL, "mail_check"),
    ("단서 2. 접속 기록", "그날 오전 쇼핑몰 서버의 기록입니다. 관리자의 자리는 192.0.2.15입니다.", _log(), "log_checker"),
    ("단서 3. 배너 올리는 코드", "관리자 화면에서 배너 그림을 올릴 때 실행되는 코드입니다. 이 서버는 uploads 폴더의 PHP도 실행합니다.", CODE, "code_checker"),
    ("단서 4. 로그인 응답의 헤더", "로그인에 성공하면 서버가 보내는 헤더입니다.", HEADERS, "header_tool"),
]
QUESTIONS = [
    ("메일의 링크를 누르면 진짜로 가는 사이트의 이름은? (전체 이름이나 끝의 두 칸)", ["account-renew.example", "admin.shop.example.account-renew.example"],
     "보이는 글자 말고 `href`를 보세요. 첫 빗금(/) 바로 앞이 주인입니다.", "앞의 `admin.shop.example`은 누구나 붙일 수 있는 부분입니다. 관리자는 여기에 비밀번호를 넣었습니다."),
    ("메일이 가짜임을 알려 주는 DMARC 확인 결과는?", ["fail", "dmarc=fail"],
     "`Authentication-Results` 줄을 보세요.", "보낸 사람은 회사 주소로 적혀 있지만 확인에 실패했습니다. 회사의 DMARC가 `reject`였다면 도착하지 않았을 메일입니다."),
    ("공격자의 IP 주소는?", ["203.0.113.77"],
     "관리자의 자리가 아닌데 `/admin`에 들어간 주소를 찾으세요.", "비밀번호를 한 번에 맞혔습니다. 여러 번 찍어 본 것이 아니라 이미 알고 있었다는 뜻입니다."),
    ("공격자가 관리자로 로그인한 시각은? (시:분:초)", ["09:31:55", "9:31:55"],
     "공격자의 `POST /login`이 302로 끝난 줄입니다.", "메일이 온 지 약 20분 뒤입니다. 다른 나라나 처음 보는 기기의 로그인을 알려 주거나 2단계 인증을 썼다면 여기서 막혔습니다."),
    ("공격자가 서버에 올려서 실행한 파일의 이름은?", ["banner.php", "/uploads/banner.php", "uploads/banner.php"],
     "올린 직후 `/uploads/`에서 연 것을 보세요.", "주소의 `c` 값을 서버에서 명령으로 실행하는 웹셸입니다."),
    ("웹셸로 실행한 두 번째 명령은? (풀어 쓴 모양)", ["ls ../backup"],
     "`%20`은 빈칸, `%2F`는 빗금입니다. 페이로드 도구로 풀 수 있습니다.", "백업 폴더에 무엇이 있는지 찾아봤습니다."),
    ("위험한 파일을 그대로 저장한 코드는 몇 번째 줄?", ["6", "6번", "6번째", "6행", "6줄"],
     "파일 이름을 확인하지 않고 쓰는 줄입니다.", "이름과 종류를 확인하지 않아 `.php`가 그대로 저장됐습니다. 새 이름을 붙이고, 실행되지 않는 폴더에 둬야 합니다."),
    ("공격자가 마지막으로 가져간 파일은?", ["/backup/shop.sql", "shop.sql", "backup/shop.sql"],
     "응답 크기가 유난히 큰 줄을 찾으세요.", "48MB짜리 데이터베이스 백업입니다. 웹에서 열리는 폴더에 백업을 두면 안 됩니다."),
    ("로그인 쿠키에 빠져 있는, 스크립트가 읽지 못하게 하는 속성은?", ["HttpOnly"],
     "`Secure`, `SameSite`와 함께 붙이는 것입니다.", "이번 사고의 원인은 아니지만, 다음에 XSS가 생기면 로그인을 통째로 빼앗깁니다. 조사할 때 함께 고칩니다."),
]
STORY = [("09:12", "회사를 사칭한 메일이 도착합니다."), ("09:12~09:31", "관리자가 가짜 화면에 비밀번호를 넣습니다. 기록에 없는 일이라 앞뒤로 미루어 짐작한 것입니다."), ("09:31", "공격자가 그 비밀번호로 한 번에 로그인합니다."), ("09:32", "배너 올리기로 웹셸을 올립니다."), ("09:33", "웹셸로 백업 폴더를 찾고, 데이터베이스 백업을 가져갑니다.")]
TODO = ["관리자 계정의 로그인을 모두 끊고 비밀번호를 바꿉니다. 같은 비밀번호를 쓴 다른 곳도 바꿉니다.", "서버를 인터넷에서 떼어 놓고, 지우기 전에 디스크와 기록의 사본을 남깁니다.", "웹셸을 지우는 것으로 끝내지 않고, 깨끗한 백업으로 서버를 새로 만듭니다.",
        "올린 파일의 이름과 종류를 확인하고 `uploads`에서 코드가 실행되지 않게 합니다.", "백업을 웹 폴더 밖으로 옮깁니다. 관리자 로그인에 2단계 인증을 켜고 DMARC를 `reject`로 올립니다.", "개인정보가 새어 나갔으면 법에서 정한 기한 안에 신고하고, 피해자에게 알립니다."]


@dataclass(frozen=True)
class Case:
    title: str
    lead: str
    clues: list
    questions: list
    story: list
    todo: list


CASES = [
    Case("관리자에게 온 메일", "12월 7일 오전, 가상의 쇼핑몰에서 고객 정보가 새어 나갔습니다. 네 가지 단서를 보고 공격자가 어떻게 들어와 무엇을 가져갔는지 밝혀내세요.",
         CLUES, QUESTIONS, STORY, TODO),
    Case("남의 주문을 본 회원", "일주일 뒤인 12월 14일 오후, 같은 쇼핑몰의 주문과 회원 목록이 또 새어 나갔습니다. 이번에는 관리자의 비밀번호가 새지 않았습니다. 세 가지 단서를 보고 밝혀내세요.",
         case_study2.CLUES, case_study2.QUESTIONS, case_study2.STORY, case_study2.TODO),
    Case("후기에 숨은 스크립트", "다시 일주일 뒤인 12월 21일 오전, 직원이 아닌 사람이 주문 관리 화면을 열었습니다. 비밀번호도 토큰의 키도 새지 않았습니다. 이번에는 패킷 파일이 있습니다.",
         case_study3.CLUES, case_study3.QUESTIONS, case_study3.STORY, case_study3.TODO),
    Case("한 번에 맞힌 비밀번호", "12월 29일 아침, 직원이 서버에서 모르는 계정을 발견했습니다. 웹사이트에는 이상한 글도 주문도 없습니다. 세 가지 단서를 보고 밝혀내세요.",
         case_study4.CLUES, case_study4.QUESTIONS, case_study4.STORY, case_study4.TODO),
    Case("로봇이 아닙니다", "12월 30일 오후, 회사의 파일 서버에서 보안 기록이 통째로 지워졌습니다. 메일의 첨부 파일을 연 사람도, 비밀번호를 알려 준 사람도 없습니다. 세 가지 단서를 보고 밝혀내세요.",
         case_study5.CLUES, case_study5.QUESTIONS, case_study5.STORY, case_study5.TODO),
    Case("청소했는데 다시", "해가 바뀐 1월 4일, 네 번째 사건의 서버에서 또 이상한 접속이 보입니다. 그때 모르는 계정과 예약 작업을 지우고 비밀번호도 모두 바꿨습니다. 네 가지 단서를 보고 남아 있던 뒷문을 모두 찾아내세요.",
         case_study6.CLUES, case_study6.QUESTIONS, case_study6.STORY, case_study6.TODO),
    Case("한 글자 차이", "1월 7일 아침, 새로 만든 웹 서버에서 처음 보는 프로그램이 돌고 있습니다. 비밀번호 로그인은 꺼 두었고, 웹사이트의 코드에서도 빈틈을 찾지 못했습니다. 네 가지 단서를 보고 밝혀내세요.",
         case_study7.CLUES, case_study7.QUESTIONS, case_study7.STORY, case_study7.TODO),
    Case("열려 있던 저장소", "1월 11일 낮, 쇼핑몰의 회원 목록을 판다는 글이 올라왔습니다. 웹 서버와 데이터베이스에는 들어온 흔적이 없습니다. 네 가지 단서를 보고 목록이 어디로 나갔는지 밝혀내세요.",
         case_study8.CLUES, case_study8.QUESTIONS, case_study8.STORY, case_study8.TODO),
    Case("갑자기 늘어난 요금", "1월 15일 아침, 클라우드 요금 알림이 울렸습니다. 서울 지역의 서버 목록은 평소와 같고, 새어 나간 열쇠나 비밀번호도 없습니다. 세 가지 단서를 보고 누가 무엇을 켰는지 밝혀내세요.",
         case_study9.CLUES, case_study9.QUESTIONS, case_study9.STORY, case_study9.TODO),
    Case("파일에 적지 않은 비밀번호", "1월 19일 아침, 데이터베이스에 새벽 03:52에 바깥에서 로그인한 기록이 있습니다. 앱이 쓰는 계정이고 비밀번호는 한 번에 맞았습니다. 그 비밀번호는 코드에도 설정 파일에도 적혀 있지 않습니다. 네 가지 단서를 보고 어디서 샜는지 밝혀내세요.",
         case_study10.CLUES, case_study10.QUESTIONS, case_study10.STORY, case_study10.TODO),
    Case("우리 도메인의 낯선 페이지", "1월 22일 오전, 관리자 화면에서 회원 목록이 내려받아졌습니다. 관리자의 비밀번호는 길고, 2단계 인증도 켜 두었습니다. 서버의 코드에서도 빈틈을 찾지 못했습니다. 네 가지 단서를 보고 어떻게 들어왔는지 밝혀내세요.",
         case_study11.CLUES, case_study11.QUESTIONS, case_study11.STORY, case_study11.TODO),
    Case("사라진 적립금", "1월 26일 저녁, 회원 세 명이 적립금이 사라졌다고 알려 왔습니다. 비밀번호는 모두 다르고, 가짜 사이트에 적은 사람도 없습니다. 모두 휴대전화 앱으로 로그인했습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study12.CLUES, case_study12.QUESTIONS, case_study12.STORY, case_study12.TODO),
    Case("스스로 관리자가 된 회원", "1월 29일 오후, 새해 이벤트의 응모자들에게 광고 전화가 걸려 오기 시작했습니다. 관리자의 계정은 새지 않았고, 데이터베이스는 관리자만 목록을 보게 막아 두었습니다. 세 가지 단서를 보고 밝혀 보세요.",
         case_study13.CLUES, case_study13.QUESTIONS, case_study13.STORY, case_study13.TODO),
    Case("만든 적 없는 버전", "2월 9일 오후, 쇼핑몰의 라이브러리를 쓰는 회사에서 '2.4.1이 이상하다'는 연락이 왔습니다. 그날 올린 버전은 2.4.0뿐이고, 직원의 계정은 새지 않았습니다. 세 가지 단서를 보고 밝혀 보세요.",
         case_study14.CLUES, case_study14.QUESTIONS, case_study14.STORY, case_study14.TODO),
    Case("자고 있던 직원의 로그인", "2월 17일 아침, 직원의 계정으로 간밤에 회원 자료를 내려받은 기록이 나왔습니다. 그 직원은 자고 있었고, 비밀번호를 적어 둔 곳도 없습니다. 로그인에 실패한 기록도 없습니다. 세 가지 단서를 보고 밝혀 보세요.",
         case_study15.CLUES, case_study15.QUESTIONS, case_study15.STORY, case_study15.TODO),
    Case("횟수 제한에 걸리지 않은 로그인", "3월 3일 저녁, 부르지 않은 로그인 문자를 받은 회원이 그날 밤 주문한 주소로 이상한 연락을 받았습니다. 로그인 번호는 아무에게도 알려 주지 않았고, 서버에는 횟수 제한이 걸려 있습니다. 세 가지 단서를 보고 밝혀 보세요.",
         case_study16.CLUES, case_study16.QUESTIONS, case_study16.STORY, case_study16.TODO),
    Case("진짜 회사가 보낸 메일", "3월 11일 밤, 한 회원이 적립금을 모두 잃었습니다. 비밀번호를 다시 정하라는 메일을 받고 눌렀는데, 조사해 보니 그 메일은 가짜가 아니라 정말 쇼핑몰이 보낸 것이었습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study17.CLUES, case_study17.QUESTIONS, case_study17.STORY, case_study17.TODO),
    Case("한 번만 쓸 수 있는 쿠폰", "3월 21일 아침, 적립금 장부의 숫자가 맞지 않습니다. 어제 만든 계정 하나가 한 번만 쓸 수 있는 환영 쿠폰으로 정해진 것보다 훨씬 많은 적립금을 받았습니다. 이미 쓴 쿠폰인지 확인하는 코드도 있습니다. 세 가지 단서를 보고 밝혀 보세요.",
         case_study18.CLUES, case_study18.QUESTIONS, case_study18.STORY, case_study18.TODO),
    Case("진짜 주소로 보낸 함정", "3월 24일 낮, 한 회원의 주문 내역이 바깥에 나돌았습니다. 회원은 진짜 쇼핑몰의 주소를 눌렀을 뿐이고, 비밀번호를 적은 적도 없습니다. 범인은 로그인한 적이 없습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study19.CLUES, case_study19.QUESTIONS, case_study19.STORY, case_study19.TODO),
    Case("링크 미리 보기", "3월 28일 낮, 데이터베이스의 비밀번호를 회사 밖에서 읽어 간 기록이 나왔습니다. 클라우드의 열쇠는 어느 파일에도 적혀 있지 않고, 직원의 계정도 새지 않았습니다. 내부 주소를 막는 코드도 있습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study20.CLUES, case_study20.QUESTIONS, case_study20.STORY, case_study20.TODO),
    Case("말을 너무 잘 듣는 도우미", "4월 12일 밤, 상품을 말로 찾아 주는 AI 도우미를 새로 붙인 지 하루 만에 회원 목록이 나돌았습니다. AI에게는 회원의 정보를 절대로 말하지 말라고 적어 두었습니다. 세 가지 단서를 보고 밝혀 보세요.",
         case_study21.CLUES, case_study21.QUESTIONS, case_study21.STORY, case_study21.TODO),
    Case("바뀐 계좌", "4월 20일 오후, 포장 상자를 대는 거래처에서 대금이 들어오지 않았다고 전화했습니다. 담당자는 사흘 전에 보냈습니다. 거래처와는 늘 메일로 이야기해 왔고, 우리 회사의 메일 계정에 남이 들어온 기록은 없습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study22.CLUES, case_study22.QUESTIONS, case_study22.STORY, case_study22.TODO),
    Case("월요일 아침, 열리지 않는 파일", "5월 3일 월요일 아침, 파일 서버의 문서가 하나도 열리지 않습니다. 파일마다 이름 끝에 `.locked`가 붙었고, 돈을 보내라는 글이 남아 있습니다. 주말에 출근한 사람은 없습니다. 네 가지 단서를 보고 어떻게 들어왔는지, 무엇으로 되살릴 수 있는지 밝혀 보세요.",
         case_study23.CLUES, case_study23.QUESTIONS, case_study23.STORY, case_study23.TODO),
    Case("그만둔 직원의 열쇠", "5월 26일 오후, 새로 가입한 회원들이 다른 쇼핑몰의 광고 문자를 받기 시작했습니다. 사이트의 코드에서는 빈틈을 찾지 못했고, 서버의 비밀번호를 틀린 기록도 없습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study24.CLUES, case_study24.QUESTIONS, case_study24.STORY, case_study24.TODO),
    Case("있음과 없음", "6월 9일 아침, 거래처와 맺은 계약서가 바깥에 나돌았습니다. 직원의 계정으로 들어온 기록이 있지만, 비밀번호를 틀린 적은 한 번도 없습니다. 그 직원은 아무에게도 비밀번호를 말하지 않았다고 합니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study25.CLUES, case_study25.QUESTIONS, case_study25.STORY, case_study25.TODO),
    Case("새 주인", "6월 21일 저녁, 쇼핑몰 회원들의 주소록이 바깥에서 팔린다는 연락을 받았습니다. 관리자 화면은 비밀번호와 인증 번호를 모두 물어보고, 직원은 수상한 메일을 연 적이 없다고 합니다. 다섯 가지 단서를 보고 밝혀 보세요.",
         case_study26.CLUES, case_study26.QUESTIONS, case_study26.STORY, case_study26.TODO),
    Case("들어오지 않은 돈", "7월 6일 아침, 쇼핑몰이 보낸 상품권은 아홉 장인데 돈은 세 장 값만 들어왔습니다. 관리자 화면에는 모두 '결제 완료'로 적혀 있고, 데이터베이스에 누가 들어온 흔적은 없습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study27.CLUES, case_study27.QUESTIONS, case_study27.STORY, case_study27.TODO),
    Case("숨긴 단추", "7월 20일 아침, 이틀 전에 가입한 회원이 적립금만으로 90만 원어치를 주문했습니다. 적립금은 관리자만 줄 수 있고, 관리자 화면에 낯선 사람이 들어온 기록은 없습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study28.CLUES, case_study28.QUESTIONS, case_study28.STORY, case_study28.TODO),
    Case("대문자 하나", "7월 27일 아침, 쇼핑몰 첫 화면에 회사에서 쓰지 않은 환불 안내가 걸려 있습니다. 관리자 주소는 회사 밖에서 열리지 않게 막아 두었는데도 그렇습니다. 네 가지 단서를 보고 어디로 들어왔는지 밝혀 보세요.",
         case_study29.CLUES, case_study29.QUESTIONS, case_study29.STORY, case_study29.TODO),
    Case("방화벽에 없는 포트", "8월 9일 아침, 98만 원짜리 카메라가 새벽에 9,800원에 팔렸습니다. 지금 화면의 값은 멀쩡합니다. 관리자는 그 시간에 자고 있었고 비밀번호도 새어 나가지 않았습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study30.CLUES, case_study30.QUESTIONS, case_study30.STORY, case_study30.TODO),
    Case("두 번 나간 카드 번호", "8월 23일, 카드 회사가 전화했습니다. 부정 사용된 카드들이 모두 우리 쇼핑몰에서 결제한 카드라고 합니다. 서버의 파일은 하나도 바뀌지 않았고 접속 기록도 깨끗합니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study31.CLUES, case_study31.QUESTIONS, case_study31.STORY, case_study31.TODO),
    Case("버린 이름으로 온 편지", "9월 6일 아침, 관리자가 9월 4일 새벽에 회원 목록을 내려받은 기록이 있습니다. 그 시간에 일한 사람은 없고, 비밀번호가 틀렸다는 기록도 없습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study32.CLUES, case_study32.QUESTIONS, case_study32.STORY, case_study32.TODO),
    Case("그림 한 장이 든 메일", "9월 20일 월요일, 토요일 새벽에 파일 서버에서 2.1GB가 나간 것을 발견했습니다. 직원의 계정으로 VPN에 들어온 사람이 한 일인데, 그 직원은 아무것도 누르지 않았다고 합니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study33.CLUES, case_study33.QUESTIONS, case_study33.STORY, case_study33.TODO),
    Case("열두 번의 알림", "10월 4일 월요일, 데이터베이스가 인터넷에 열려 있는 것을 발견했습니다. 규칙을 바꾼 것은 관리자 계정이고 2단계 인증도 통과했습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study34.CLUES, case_study34.QUESTIONS, case_study34.STORY, case_study34.TODO),
    Case("어제 단 카메라", "10월 18일 월요일, 주말 내내 가게의 인터넷이 느렸습니다. 컴퓨터는 모두 꺼져 있었는데 공유기의 기록은 새벽까지 이어집니다. 금요일에 감시 카메라를 새로 달았습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study35.CLUES, case_study35.QUESTIONS, case_study35.STORY, case_study35.TODO),
    Case("막았는데 나간 비밀번호", "10월 25일 월요일, 디자인 팀이 쓰는 관리 계정에 다른 나라에서 로그인하려 했다는 알림이 왔습니다. 방화벽은 수상한 접속을 모두 막았다고 적고 있습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study36.CLUES, case_study36.QUESTIONS, case_study36.STORY, case_study36.TODO),
    Case("이상한 별명", "11월 1일 월요일 아침, 첫 화면의 순위에 전화번호가 잔뜩 보인다는 전화를 받았습니다. 웹 서버의 코드는 지난달에 점검을 마쳤고, 웹 접속 기록에도 공격 문자열은 없습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study37.CLUES, case_study37.QUESTIONS, case_study37.STORY, case_study37.TODO),
    Case("파드에 놓인 열쇠", "11월 9일 화요일, 쿠버네티스의 감사 기록에서 모르는 주소를 발견했습니다. 그 주소는 회사의 누구도 아닌 쇼핑몰 프로그램의 이름으로 일했습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study38.CLUES, case_study38.QUESTIONS, case_study38.STORY, case_study38.TODO),
    Case("이름이 이상한 사진", "11월 15일 월요일, 중고 장터의 서버가 느리다는 연락을 받았습니다. 바쁜 프로그램은 리눅스 커널의 일꾼처럼 보이고, 앱의 기록에는 실패한 업로드 몇 줄뿐입니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study39.CLUES, case_study39.QUESTIONS, case_study39.STORY, case_study39.TODO),
    Case("지웠는데 남아 있는 파일", "11월 22일 월요일 아침, 환불 메일을 받았다는 손님들의 전화가 이어집니다. 그런 메일을 보낸 사람은 없는데, 메일은 진짜 회사 서버에서 나갔습니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study40.CLUES, case_study40.QUESTIONS, case_study40.STORY, case_study40.TODO),
    Case("이름에 점이 많은 파일", "11월 29일 월요일, 홈페이지를 만들어 주는 작은 서비스의 서버가 밤새 바깥으로 이상한 통신을 했다는 연락을 받았습니다. 앱의 기록에는 모두 성공한 업로드뿐입니다. 네 가지 단서를 보고 밝혀 보세요.",
         case_study41.CLUES, case_study41.QUESTIONS, case_study41.STORY, case_study41.TODO),
    Case("메모에 적힌 비밀번호", "12월 6일 월요일, 거래처 여러 곳에서 입금할 계좌가 바뀌었다는 메일을 받았다고 물어 왔습니다. 부품을 파는 우리 회사는 그런 메일을 보낸 적이 없습니다. 담당자의 이름과 전화번호까지 맞았다고 합니다. 연락처는 데이터베이스에만 있습니다.",
         case_study42.CLUES, case_study42.QUESTIONS, case_study42.STORY, case_study42.TODO),
    Case("모두 막았다는 알림", "12월 13일 월요일 오후, 그릇 가게의 회원들이 처음 보는 광고 문자를 받았다고 전화합니다. 아침에 본 웹 방화벽의 알림은 '공격 3건 차단'이었고, 담당자는 안심하고 있었습니다.",
         case_study43.CLUES, case_study43.QUESTIONS, case_study43.STORY, case_study43.TODO),
    Case("앞과 뒤 사이의 값", "1월 10일 월요일 아침, 책 모임 사이트의 회원이 비밀번호가 맞지 않고 모아 둔 포인트도 사라졌다고 합니다. 새벽에 재설정 메일이 와 있었지만 자느라 열지 않았습니다. 메일함에 남이 들어온 흔적도 없습니다.",
         case_study44.CLUES, case_study44.QUESTIONS, case_study44.STORY, case_study44.TODO),
    Case("분명히 껐던 설정", "1월 17일 월요일 아침, 동네 병원의 예약 서버에 토요일 밤과 일요일 새벽 사이 낯선 주소가 들어온 기록이 있습니다. 서버를 맡은 유나는 사흘 전에 비밀번호 로그인을 껐습니다. 키가 없으면 들어올 수 없어야 합니다.",
         case_study45.CLUES, case_study45.QUESTIONS, case_study45.STORY, case_study45.TODO),
    Case("열어 보기만 한 과제", "1월 20일 목요일 아침, 쇼핑몰의 GitHub에서 새벽에 저장소 여러 개를 내려받았다는 알림이 왔습니다. 계정의 주인인 지호는 그 시각에 자고 있었습니다. 어제 이직 과제로 받은 저장소를 열어 보기는 했지만, 설치도 실행도 하지 않았다고 합니다.",
         case_study46.CLUES, case_study46.QUESTIONS, case_study46.STORY, case_study46.TODO),
    Case("아무도 읽지 않은 이천 줄", "2월 10일 목요일 아침, 화면 부품을 만들어 나누는 달그림 팀에 연락이 옵니다. 새 버전 4.2.2를 받은 회사의 빌드 서버가 이상하다는 것입니다. 준서는 2월 2일에 올린 4.2.0 뒤로 새 버전을 올린 적이 없습니다.",
         case_study47.CLUES, case_study47.QUESTIONS, case_study47.STORY, case_study47.TODO),
    Case("회의 중에 열린 월급 명세", "2월 15일 화요일 아침, 인사 이사 소라에게 어제 오후 월급 명세를 예순 개 넘게 열어 보았다는 알림이 왔습니다. 그 시각 소라는 바깥 회의에 있었습니다. 비밀번호도 휴대폰 확인도 뚫린 흔적이 없습니다.",
         case_study48.CLUES, case_study48.QUESTIONS, case_study48.STORY, case_study48.TODO),
    Case("진짜 주소에서 온 가짜 메일", "2월 21일 월요일 저녁, 꽃집 손님들이 '환불을 받으라'는 메일을 받았습니다. 보낸 주소도, 메일의 검사 결과도 모두 진짜 꽃집의 것입니다. 꽃집에서는 아무도 그런 메일을 보내지 않았습니다.",
         case_study49.CLUES, case_study49.QUESTIONS, case_study49.STORY, case_study49.TODO),
    Case("송장을 물었을 뿐인데", "3월 13일 월요일, 가구 회사의 경쟁사가 우리 단가표를 그대로 들고 거래처를 찾아왔습니다. 단가표를 마지막으로 연 것은 하늘의 AI 비서였습니다. 하늘은 배송이 어디쯤 왔는지 물어보았을 뿐이라고 합니다.",
         case_study50.CLUES, case_study50.QUESTIONS, case_study50.STORY, case_study50.TODO),
    Case("내가 부르지 않은 값", "3월 22일 수요일 아침, 경매 사이트의 회원 지우에게 낡은 시계를 290만 원에 부르셨다는 안내가 왔습니다. 입찰은 지우의 집에서, 지우의 브라우저로 들어왔습니다. 지우는 그 시계를 본 적도 없습니다.",
         case_study51.CLUES, case_study51.QUESTIONS, case_study51.STORY, case_study51.TODO),
    Case("스무 바이트짜리 파일", "3월 26일 일요일, 동네 수영장의 회원 명단을 판다는 글이 올라왔다고 회원이 알려 왔습니다. 데이터베이스에 누가 들어온 흔적은 없습니다. 명단에는 최근에 가입한 회원이 몇 명 빠져 있었습니다.",
         case_study52.CLUES, case_study52.QUESTIONS, case_study52.STORY, case_study52.TODO),
    Case("한 박자 일찍 친 비밀번호", "3월 29일 수요일 아침, 작은 천문대의 후원 회원 자료가 밤사이 밖으로 나간 것을 알았습니다. 자료를 다루는 계정은 비밀번호를 한 번도 틀리지 않고 열렸습니다. 주인은 그 비밀번호를 아무에게도 말하지 않았다고 합니다.",
         case_study53.CLUES, case_study53.QUESTIONS, case_study53.STORY, case_study53.TODO),
    Case("지워도 다시 생기는 글", "4월 5일 수요일, 산악회 게시판의 광고 글을 두 번째로 지우고 있습니다. 뒷문으로 보이는 파일은 그저께 지웠고 비밀번호도 모두 바꿨습니다. 그런데 어젯밤 아무도 로그인하지 않았는데 글이 다시 생겼습니다.",
         case_study54.CLUES, case_study54.QUESTIONS, case_study54.STORY, case_study54.TODO),
    Case("카페에서 지운 경고", "4월 10일 월요일, 영상 제작사의 파일 서버에 아무도 만들지 않은 관리자 계정이 하나 있습니다. 서버의 비밀번호를 맞혀 본 흔적은 없습니다. 하루 님은 토요일에 카페에서 접속하다가 처음 보는 경고가 떴던 것을 기억해 냈습니다.",
         case_study55.CLUES, case_study55.QUESTIONS, case_study55.STORY, case_study55.TODO),
    Case("밤 11시 12분의 도면", "4월 13일, 건축 사무소의 도면이 바깥에 나돕니다. 총무 팀장은 프록시의 기록에서 큰 자료가 나간 시각을 찾았고, 그때 건물에 있던 사람은 경비원 한 사람뿐이라고 합니다. 저녁에 그 사람을 부르기 전에 기록을 다시 봐 달라는 부탁을 받았습니다.",
         case_study56.CLUES, case_study56.QUESTIONS, case_study56.STORY, case_study56.TODO),
    Case("남의 주소로 읽은 계약서", "4월 18일, 거래처가 우리 회사의 계약서를 가진 사람이 있다고 알려 왔습니다. 파일 서버의 기록에는 전날 밤 이민지 님의 VPN 주소가 계약서를 읽었다고 적혀 있습니다. 이민지 님은 노트북을 끄고 잤다고 합니다.",
         case_study57.CLUES, case_study57.QUESTIONS, case_study57.STORY, case_study57.TODO),
    Case("같은 구멍, 다른 결과", "4월 22일 밤, 표를 파는 사이트의 두 서버에 같은 사람이 같은 구멍으로 들어왔습니다. 프로그램도 판도 같은데 east는 모두 빼앗겼고 west는 앱 하나만 뚫렸습니다. 무엇이 달랐는지 찾아 주세요.",
         case_study58.CLUES, case_study58.QUESTIONS, case_study58.STORY, case_study58.TODO),
    Case("기록만 보라고 했는데", "4월 28일 낮, 게임 회사가 노트북을 걸고 추첨을 합니다. 그날 아침 추첨 설정에 못 보던 줄이 하나 늘어 있었습니다. 전날 밤에 관리자 권한을 쓴 세 사람은 모두 허용된 명령만 썼습니다. 누가 어떻게 바꾸었는지 찾아 주세요.",
         case_study59.CLUES, case_study59.QUESTIONS, case_study59.STORY, case_study59.TODO),
    Case("개봉 전에 올라온 예고편", "5월 3일 저녁, 다음 주에 공개할 예고편이 인터넷에 올라왔습니다. 파일은 편집실의 컴퓨터 두 대에만 열어 둔 폴더에 있었고, 접근 기록에는 직원의 번호가 남아 있습니다. 정말 그 직원이 한 일인지 찾아 주세요.",
         case_study60.CLUES, case_study60.QUESTIONS, case_study60.STORY, case_study60.TODO),
    Case("설정은 그대로인데", "5월 9일 아침, 꽃집의 배송 알림이 손님들에게 가지 않습니다. 우리 서버가 스팸을 보내서 차단되었다고 합니다. 메일 서버의 설정은 2년째 한 글자도 바꾸지 않았습니다. 무엇이 달라졌는지 찾아 주세요.",
         case_study61.CLUES, case_study61.QUESTIONS, case_study61.STORY, case_study61.TODO),
    Case("되돌아온 주소", "5월 12일 아침, 손님이 새벽에 비밀번호를 빼앗겼다고 전화합니다. 주소도 맞았고 자물쇠도 있었다고 합니다. 그런데 웹 서버에는 그 손님이 온 기록이 없고, 지금은 모든 것이 정상입니다. 새벽에 무슨 일이 있었는지 찾아 주세요.",
         case_study62.CLUES, case_study62.QUESTIONS, case_study62.STORY, case_study62.TODO),
    Case("늘 초록색이던 아이콘", "5월 19일 새벽, 누군가 김 대리의 계정으로 회계 서버에 들어와 거래처 목록을 가져갔습니다. 비밀번호를 한 번도 틀리지 않았습니다. 김 대리는 비밀번호를 알려 준 적이 없고, 컴퓨터의 백신도 늘 켜져 있었다고 합니다. 비밀번호가 어떻게 새어 나갔는지 찾아 주세요.",
         case_study63.CLUES, case_study63.QUESTIONS, case_study63.STORY, case_study63.TODO),
    Case("세 번 바꾼 암호", "작은 책방의 와이파이에 모르는 기기가 붙어 예약 손님의 명단을 열어 보았습니다. 주인은 사흘 밤 잇따라 길고 어려운 암호로 바꾸었습니다. 그런데 다음 날 점심이면 그 기기가 새 암호로 다시 붙어 있습니다. 암호를 아는 사람은 주인뿐입니다. 누가 알려 주었는지 찾아 주세요.",
         case_study64.CLUES, case_study64.QUESTIONS, case_study64.STORY, case_study64.TODO),
    Case("읽기만 하는 계정", "5% 할인 쿠폰이 하룻밤 사이에 90%로 바뀌어 주문이 412건 들어왔습니다. 데이터베이스는 매출 화면의 읽기 전용 계정이 고쳤다고 적었습니다. 담당자는 그 계정에 읽기 말고는 준 적이 없다고 하고, 그 말은 사실입니다. 어떻게 고칠 수 있었는지 찾아 주세요.",
         case_study65.CLUES, case_study65.QUESTIONS, case_study65.STORY, case_study65.TODO),
    Case("승인은 분명히 한 명", "공연 예매 사이트의 결제 화면에 카드 번호를 빼내는 코드가 들어갔습니다. main은 한 사람이 승인해야만 합쳐지고, 문제의 PR에도 승인이 하나 있습니다. 그런데 팀에서 그 PR을 본 사람이 없습니다. 누가 승인했는지, 왜 규칙이 막지 못했는지 찾아 주세요.",
         case_study66.CLUES, case_study66.QUESTIONS, case_study66.STORY, case_study66.TODO),
    Case("아무도 건드리지 않은 서버", "영화제 예매가 열리는 날 아침, 사이트에 '연결이 비공개로 설정되어 있지 않습니다'라는 경고가 뜹니다. 모두 해킹을 의심하지만 서버에 들어온 사람도, 서버를 고친 사람도 없습니다. 발급 기록에는 처음 보는 기관까지 있습니다. 무엇이 공격이고 무엇이 아닌지 가려 주세요.",
         case_study67.CLUES, case_study67.QUESTIONS, case_study67.STORY, case_study67.TODO),
    Case("저만 아는 비밀번호", "연구실 서버에서 설문 응답자의 전화번호가 새어 나갔습니다. 데이터베이스의 비밀번호는 조교만 읽을 수 있는 파일에 있었고, 그 파일을 읽은 사람은 없습니다. 관리자 권한을 빼앗긴 흔적도 없습니다. 비밀번호가 어디로 나갔는지 찾아 주세요.",
         case_study68.CLUES, case_study68.QUESTIONS, case_study68.STORY, case_study68.TODO),
    Case("한 번 누른 기부", "후원자는 카페에서 기부 단추를 한 번 눌렀다는데 3만 원이 두 번 나갔습니다. 두 번 모두 같은 IP 주소와 같은 로그인이었고, 비밀번호나 쿠키가 새어 나간 흔적은 없습니다. 누가 무엇을 보냈는지 찾아 보세요.",
         case_study69.CLUES, case_study69.QUESTIONS, case_study69.STORY, case_study69.TODO),
    Case("치운 서버의 이름", "세무 사무소의 급여 폴더가 인사 담당자의 이름으로 열렸습니다. 본인은 그 시각에 다른 일을 하고 있었고, PC에 악성 코드도, 비밀번호를 틀린 기록도 없습니다. 지난달에 치운 옛 서버와 새로 단 회의실 화면 사이에서 무슨 일이 있었는지 찾아 보세요.",
         case_study70.CLUES, case_study70.QUESTIONS, case_study70.STORY, case_study70.TODO),
    Case("아무도 누르지 않은 삭제", "요리 모임 사이트의 요리법이 일요일 새벽에 모두 사라졌습니다. 기록에는 운영자의 계정이 지운 것으로 나오지만 운영자는 자고 있었습니다. 되살리고 비밀번호까지 바꾸었는데 월요일 오전에 하나가 또 사라졌습니다. 두 번의 삭제를 누가, 어떻게 했는지 찾아 보세요.",
         case_study71.CLUES, case_study71.QUESTIONS, case_study71.STORY, case_study71.TODO),
    Case("네 시간 동안의 공개", "자전거 대여 서비스의 회원들이 낸 면허증 사진을 모르는 사람이 가지고 있습니다. 저장소에도 데이터베이스에도 들어온 흔적이 없습니다. 지난주에 한 일은 외주 업체에 서버의 디스크 사본을 하나 넘긴 것뿐이고, 그것도 그날 저녁에 되돌렸습니다. 무엇이 어떻게 나갔는지 찾아 보세요.",
         case_study72.CLUES, case_study72.QUESTIONS, case_study72.STORY, case_study72.TODO),
    Case("알림이 없던 두 주", "주문 가구 회사의 도면이 다른 공방의 상품으로 나왔습니다. 자료를 바깥으로 보내는 프로그램을 찾는 탐지 규칙이 켜져 있었고 오류도 없었는데, 41GB가 나가는 동안 한 번도 울리지 않았습니다. 규칙이 왜 조용했는지 찾아 보세요.",
         case_study73.CLUES, case_study73.QUESTIONS, case_study73.STORY, case_study73.TODO),
    Case("끝까지 맞는 주소", "비밀번호를 모두 없애고 지문으로만 들어가는 공동 주택 관리 서비스에서, 입주민 대표의 계정으로 관리비 계좌가 바뀌었습니다. 휴대전화는 손에 있었고, 서버의 기록에는 진짜 패스키로 로그인했다고 나옵니다. 어떻게 들어왔는지 찾아 보세요.",
         case_study74.CLUES, case_study74.QUESTIONS, case_study74.STORY, case_study74.TODO),
    Case("신고가 없던 날", "온라인 학원의 시험 문제가 시험 전날 밤에 새어 나갔습니다. 후기 칸에 구멍이 있었지만, 정해 둔 곳이 아닌 스크립트는 브라우저가 막고 신고까지 하게 되어 있었습니다. 그날은 신고가 하나도 없었습니다. 까닭을 찾아 보세요.",
         case_study75.CLUES, case_study75.QUESTIONS, case_study75.STORY, case_study75.TODO),
    Case("있는데 없다고 한 답", "후원자가 코인으로 보낸 후원금이 다른 지갑으로 갔습니다. 지난주에 악성 라이브러리가 있는지 확인했을 때는 부품 목록에 없었습니다. 목록이 틀리지 않았는데 왜 틀린 답을 했는지 찾습니다.",
         case_study76.CLUES, case_study76.QUESTIONS, case_study76.STORY, case_study76.TODO),
    Case("내 카드가 없는 내 목록", "배달 앱에서 카드를 등록한 손님의 목록에는 카드가 없고, 그 카드로 모르는 주문이 결제되었습니다. 로그인 쿠키는 훔칠 수 없게 잘 막아 두었습니다. 훔치지 않고 무엇을 했는지 찾습니다.",
         case_study77.CLUES, case_study77.QUESTIONS, case_study77.STORY, case_study77.TODO),
    Case("밖에서 열리지 않는 서버", "설계사무소의 입찰가가 세 번이나 새어 나갔습니다. 입찰가를 둔 사내 서버는 인터넷에서 열리지 않고, 방화벽에도 들어온 접속이 없습니다. 누가 어떻게 읽었는지 찾습니다.",
         case_study78.CLUES, case_study78.QUESTIONS, case_study78.STORY, case_study78.TODO),
    Case("모두가 서윤 님이 된 십 분", "서점의 행사 날, 손님 이백여 명의 화면에 같은 사람의 이름이 떴습니다. 서버를 맡은 사람은 세션이 털렸다고 봅니다. 한 사람의 쿠키가 어떻게 모두에게 갔는지 찾습니다.",
         case_study79.CLUES, case_study79.QUESTIONS, case_study79.STORY, case_study79.TODO),
    Case("같은 카페, 다른 계좌", "두 주민이 같은 카페에서 같은 관리비 사이트를 열었는데 한 사람만 다른 계좌를 보았습니다. 사이트는 모두 HTTPS이고 서버에서 바뀐 것도 없습니다. 무엇이 두 사람을 갈랐는지 찾습니다.",
         case_study80.CLUES, case_study80.QUESTIONS, case_study80.STORY, case_study80.TODO),
    Case("하얀 화면의 과제", "고친 적 없는 점수가 선생님의 이름으로 바뀌었습니다. 과제는 .txt와 .pdf만 올릴 수 있고 비밀번호도 새지 않았습니다. 과제 하나를 연 것만으로 어떻게 점수가 바뀌었는지 찾습니다.",
         case_study81.CLUES, case_study81.QUESTIONS, case_study81.STORY, case_study81.TODO),
    Case("말한 적 없는 상담", "상담을 예약한 손님에게 그 주제의 광고가 따라다닙니다. 사이트는 주소가 새지 않게 `no-referrer`를 붙여 두었고, 정말로 `Referer`는 비어 있습니다. 무엇이 어떻게 나갔는지 찾습니다.",
         case_study82.CLUES, case_study82.QUESTIONS, case_study82.STORY, case_study82.TODO),
    Case("저절로 바뀐 화면", "도서관의 행사 안내를 읽던 이용자의 화면이 아무것도 누르지 않았는데 로그인 화면으로 바뀝니다. 서버는 그대로이고, 하나뿐인 바깥 창은 지난주에 더 단단히 묶었다고 합니다.",
         case_study83.CLUES, case_study83.QUESTIONS, case_study83.STORY, case_study83.TODO),
    Case("같은 파일, 두 이름", "한 지원자의 이력서를 두 사람이 받았습니다. 한 사람은 `.pdf`를 보고 눌렀고, 한 사람은 `.scr`를 보고 열지 않았습니다. 지문이 같은 한 파일입니다.",
         case_study84.CLUES, case_study84.QUESTIONS, case_study84.STORY, case_study84.TODO),
    Case("404였던 문", "체육관에서만 열리는 관리 화면의 회원 목록이 바깥으로 나갔습니다. 막는 설정은 2년 동안 바뀌지 않았고, 바뀐 것은 뒤의 프로그램뿐입니다. 주소는 하나도 바꾸지 않았다고 합니다.",
         case_study85.CLUES, case_study85.QUESTIONS, case_study85.STORY, case_study85.TODO),
    Case("맞지 않는 장부", "포인트 선물은 한 번에 5,000점까지입니다. 기록에도 그보다 큰 선물은 없습니다. 그런데 주말 사이에 38만 점이 나갔습니다.",
         case_study86.CLUES, case_study86.QUESTIONS, case_study86.STORY, case_study86.TODO),
    Case("줄지 않는 잔액", "카페의 앱 카드로 나간 커피가 충전된 돈보다 많습니다. 잔액이 모자라면 결제가 되지 않게 해 두었다고 합니다.",
         case_study87.CLUES, case_study87.QUESTIONS, case_study87.STORY, case_study87.TODO),
    Case("두 줄짜리 열쇠", "아직 상영하지 않은 출품작이 인터넷에 올라왔습니다. 출품자의 열쇠는 모두 파일만 올릴 수 있게 묶어서 등록한다고 합니다.",
         case_study88.CLUES, case_study88.QUESTIONS, case_study88.STORY, case_study88.TODO),
    Case("6만 년짜리 방문증", "예약이 없던 토요일 밤, 함께 쓰는 녹음실에서 마이크가 사라졌습니다. 문은 하루만 쓸 수 있는 방문증으로 엽니다.",
         case_study89.CLUES, case_study89.QUESTIONS, case_study89.STORY, case_study89.TODO),
    Case("오지 않은 메일", "수공예 장터 판매자의 정산 계좌가 바뀌었습니다. 비밀번호를 다시 정하는 메일은 가입한 주소로만 간다고 합니다.",
         case_study90.CLUES, case_study90.QUESTIONS, case_study90.STORY, case_study90.TODO),
    Case("열두 번째 방의 손님", "입찰 마감 전에 견적 금액이 새어 나갔습니다. 서류를 맡기는 곳은 방마다 폴더를 나누고 밖으로 나가는 이름을 막았다고 합니다.",
         case_study91.CLUES, case_study91.QUESTIONS, case_study91.STORY, case_study91.TODO),
    Case("꺼 둔 손님 보기", "도서관 독서 모임의 회원 명단이 인터넷 검색에 나왔습니다. 손님 보기는 처음부터 꺼 두었고 설정은 바꾼 적이 없다고 합니다.",
         case_study92.CLUES, case_study92.QUESTIONS, case_study92.STORY, case_study92.TODO),
    Case("추첨 전에 나온 1등", "마을 연말 추첨을 시작하기도 전에 명단 화면에 1등이 있습니다. 당첨 칸은 코드에 박혀 있어서 응모하는 사람이 바꿀 수 없다고 합니다.",
         case_study93.CLUES, case_study93.QUESTIONS, case_study93.STORY, case_study93.TODO),
    Case("확인한 5만 원, 나간 500만 원", "시장 상인회가 정산 파일을 한 줄씩 확인하고 보냈는데, 한 가게의 돈이 백 배로 불어 모르는 계좌로 갔습니다. 파일은 바뀌지 않았습니다.",
         case_study94.CLUES, case_study94.QUESTIONS, case_study94.STORY, case_study94.TODO),
    Case("명단에 없는 직원", "도서관 메일로 간 링크를 열어야 가입되는 게시판에 모르는 직원이 생겼습니다. 도서관 메일함에 들어간 사람은 없습니다.",
         case_study95.CLUES, case_study95.QUESTIONS, case_study95.STORY, case_study95.TODO),
    Case("권한이 없던 달력", "권한이 하나도 필요 없다고 심사한 기능이 회원 명단을 내보냈습니다. 심사한 파일과 설치한 파일의 지문은 같습니다.",
         case_study96.CLUES, case_study96.QUESTIONS, case_study96.STORY, case_study96.TODO),
    Case("비행기 안에서 한 로그인", "비행기에 있던 회원의 계정에 누군가 들어왔습니다. 재현해 보니 틀린 비밀번호였는데도 맞다고 나왔습니다.",
         case_study97.CLUES, case_study97.QUESTIONS, case_study97.STORY, case_study97.TODO),
    Case("첫 화면 대신 온 명단", "전시회의 첫 화면을 연 손님이 직원용 명단을 받았습니다. 앞에 놓인 프록시의 기록에는 그 명단을 연 사람이 없습니다.",
         case_study98.CLUES, case_study98.QUESTIONS, case_study98.STORY, case_study98.TODO),
    Case("반년 뒤에 깨어난 댓글", "글 목록을 열기만 한 회원 84명의 이름으로 광고 댓글이 달렸습니다. 목록 첫 쪽에는 반년 전 댓글이 하나 보입니다.",
         case_study99.CLUES, case_study99.QUESTIONS, case_study99.STORY, case_study99.TODO),
    Case("붙인 적 없는 이름표", "겨울 캠프의 참가자 명단 214건이 참가자 한 사람에게 나갔습니다. 앞문은 직원 표시를 붙인 적이 없다고 합니다.",
         case_study100.CLUES, case_study100.QUESTIONS, case_study100.STORY, case_study100.TODO),
    Case("집 안에서 걸려 온 질문", "공유기에 연 포트가 하나도 없는데, 집 서버에만 적어 둔 가족의 연락처가 새었습니다. 부엌 벽에는 요리법을 띄워 둔 태블릿이 있습니다.",
         case_study101.CLUES, case_study101.QUESTIONS, case_study101.STORY, case_study101.TODO),
    Case("로그인한 사람은 저뿐인데", "인쇄도 하지 않은 실기 시험지가 대화방에 올라왔습니다. 시험지가 있던 서버에 들어올 수 있는 사람은 한 명입니다.",
         case_study102.CLUES, case_study102.QUESTIONS, case_study102.STORY, case_study102.TODO),
    Case("이 분 사십오 초", "잠긴 폴더에만 있던 급여표 212명분이 게시판에 올라왔습니다. 그 폴더에 다른 사람이 들어간 흔적은 없습니다.",
         case_study103.CLUES, case_study103.QUESTIONS, case_study103.STORY, case_study103.TODO),
    Case("뒷면에 적힌 열쇠", "비밀번호를 단단히 저장했고 잠긴 계정도 없는데, 체육관 회원 네 명의 수업 예약이 저절로 취소됐습니다.",
         case_study104.CLUES, case_study104.QUESTIONS, case_study104.STORY, case_study104.TODO),
    Case("다시 켜면 낫는 병", "회원 표에는 손댄 흔적이 없는데, 어제저녁 몇 시간 동안 모든 회원에게 직원 화면이 열렸습니다. 한 사람만 빼고요.",
         case_study105.CLUES, case_study105.QUESTIONS, case_study105.STORY, case_study105.TODO),
    Case("회의에 들어오는 코드", "주소도 진짜였고 2단계 인증도 본인이 직접 눌렀습니다. 그런데 두 시간 반 뒤, 다른 나라에서 누군가 그 메일을 읽고 있었습니다.",
         case_study106.CLUES, case_study106.QUESTIONS, case_study106.STORY, case_study106.TODO),
    Case("답이 없던 사흘", "비밀번호를 바꾼 뒤로 낯선 로그인은 한 번도 없었습니다. 그런데 거래처 두 곳이 가짜 계좌로 돈을 보냈습니다. 먼저 물어보았는데 답이 없었다면서요.",
         case_study107.CLUES, case_study107.QUESTIONS, case_study107.STORY, case_study107.TODO),
    Case("풀지 않고 읽은 표", "표는 모두 잠가 두었고 열쇠도 새지 않았습니다. 그런데 자기 표밖에 모르는 사람이 누가 누구를 찍었는지 모두 맞혔습니다.",
         case_study108.CLUES, case_study108.QUESTIONS, case_study108.STORY, case_study108.TODO),
    Case("화면에 없는 전화번호", "화면도 코드도 석 달째 그대로입니다. 그런데 며칠 전부터 판매자에게 모르는 전화가 걸려 옵니다.",
         case_study109.CLUES, case_study109.QUESTIONS, case_study109.STORY, case_study109.TODO),
    Case("가벼워진 꾸러미", "열쇠가 든 파일은 저장소에 한 번도 올라간 적이 없습니다. 그런데 그 열쇠로 메일 4만 8천 통이 나갔습니다.",
         case_study110.CLUES, case_study110.QUESTIONS, case_study110.STORY, case_study110.TODO),
    Case("서른두 글자 가운데 넷", "관리자 비밀번호는 서른두 글자이고 아무에게도 알려 주지 않았습니다. 그런데 누군가 4분 만에 관리자로 들어왔습니다.",
         case_study111.CLUES, case_study111.QUESTIONS, case_study111.STORY, case_study111.TODO),
    Case("아무도 고치지 않은 배포", "저장소는 나흘 동안 아무도 고치지 않았습니다. 그런데 아침에 열어 보니 신청 단추가 모르는 결제 화면으로 이어졌습니다.",
         case_study112.CLUES, case_study112.QUESTIONS, case_study112.STORY, case_study112.TODO),
    Case("새벽 두 시 사십 분의 새 판", "빌드 서버에만 넣어 둔 열쇠로 누군가 서버 서른 대를 켰습니다. 저장소에는 이번 달에 올라간 커밋이 없습니다.",
         case_study113.CLUES, case_study113.QUESTIONS, case_study113.STORY, case_study113.TODO),
    Case("25초마다 바뀌는 투표", "자고 있던 밤에 내 이름으로 주민 스무 명에게 돈을 빌려 달라는 메시지가 갔습니다. 비밀번호도 인증번호도 새지 않았습니다.",
         case_study114.CLUES, case_study114.QUESTIONS, case_study114.STORY, case_study114.TODO),
    Case("검사에서는 얌전했던 견적서", "거래처의 진짜 주소에서 온 견적서를 열었습니다. 바깥의 자동 검사는 '수상한 동작 없음'이라고 했습니다.",
         case_study115.CLUES, case_study115.QUESTIONS, case_study115.STORY, case_study115.TODO),
    Case("정말로 열린 이력서", "이력서 PDF를 두 번 눌렀더니 이력서가 잘 열렸습니다. 다음 날 보니 그 파일은 PDF가 아니었습니다.",
         case_study116.CLUES, case_study116.QUESTIONS, case_study116.STORY, case_study116.TODO),
    Case("새까맣게 가린 회의록", "이름을 검게 가려 올린 회의록이, 가린 그 이름으로 검색되었습니다.",
         case_study117.CLUES, case_study117.QUESTIONS, case_study117.STORY, case_study117.TODO),
    Case("우리의 마지막 값을 아는 상대", "둘만 아는 숫자를 거래처가 정확히 불렀습니다. 메일을 엿본 사람은 없었습니다.",
         case_study118.CLUES, case_study118.QUESTIONS, case_study118.STORY, case_study118.TODO),
    Case("아무도 부르지 않은 회의", "월요일 아침, 편집장의 이름으로 회의 알림이 울렸습니다. 편집장은 부른 적이 없고, 수상한 메일은 금요일에 지웠습니다.",
         case_study119.CLUES, case_study119.QUESTIONS, case_study119.STORY, case_study119.TODO),
    Case("마흔 장에 남은 한 사람", "봉사 활동 확인서를 사람마다 한 장씩 한글 파일로 보냈습니다. 열면 이름이 맞는데, 탐색기의 미리 보기에는 다른 사람의 전화번호가 보입니다.",
         case_study120.CLUES, case_study120.QUESTIONS, case_study120.STORY, case_study120.TODO),
    Case("은행이 받지 않은 전화", "부고 문자의 앱을 설치한 날 밤, 이상해서 은행 대표 번호로 직접 전화했습니다. 상담원은 정상이라고 했는데 은행에는 그 전화를 받은 기록이 없습니다.",
         case_study121.CLUES, case_study121.QUESTIONS, case_study121.STORY, case_study121.TODO),
    Case("자물쇠가 있었는데", "카페의 QR 코드로 무료 와이파이를 연결했습니다. 주소창의 자물쇠를 꼭 확인했는데, 이틀 뒤부터 내 이름으로 이상한 메일이 나갑니다.",
         case_study122.CLUES, case_study122.QUESTIONS, case_study122.STORY, case_study122.TODO),
    Case("사흘 동안 있던 파일", "비밀번호 앱을 바꾸면서 내보낸 파일을 사흘 뒤에 지웠습니다. 일주일 뒤, 2단계 인증을 켜 둔 곳과 목록에 없던 곳에까지 누가 들어왔습니다.",
         case_study123.CLUES, case_study123.QUESTIONS, case_study123.STORY, case_study123.TODO),
    Case("오류가 저절로 사라진 날", "바깥에서 들어올 길이 없는 인쇄소의 서버가 모르는 곳으로 접속합니다. 매일 새벽 업데이트를 빠짐없이 받아 온 서버입니다.",
         case_study124.CLUES, case_study124.QUESTIONS, case_study124.STORY, case_study124.TODO),
    Case("쿠키는 빠졌다고 했는데", "고장을 알리려고 고객센터에 화면 기록을 보냈습니다. 그날 밤부터 관리자 계정에 남이 들어옵니다. 2단계 인증은 한 번도 묻지 않았고, 비밀번호를 바꿔도 또 들어왔습니다.",
         case_study125.CLUES, case_study125.QUESTIONS, case_study125.STORY, case_study125.TODO),
    Case("우리 집 것만 받는 링크", "졸업 사진을 집집마다 다른 링크로 보냈습니다. 그런데 모르는 사람이 다른 집 아이의 사진을 대화방에 올렸습니다. 관리 비밀번호를 바꾼 뒤에도 내려받은 기록이 있습니다.",
         case_study126.CLUES, case_study126.QUESTIONS, case_study126.STORY, case_study126.TODO),
    Case("보낸 적 없는 부고", "산악회 총무의 번호로 부고 문자가 서른 명에게 갔습니다. 총무는 보낸 적이 없다고 합니다. 번호를 도용한 문자를 막아 달라고 신청한 날 밤에도 쉰여덟 명에게 다시 나갔습니다.",
         case_study127.CLUES, case_study127.QUESTIONS, case_study127.STORY, case_study127.TODO),
    Case("한 줄씩 다 본 노트북", "대출 통계 노트북을 공개 저장소에 올린 뒤, 이용자들이 빌린 책의 제목까지 맞는 가짜 연체료 문자를 받았습니다. 노트북의 코드에는 비밀번호가 없습니다. 출력도 이틀 뒤에 지웠습니다.",
         case_study128.CLUES, case_study128.QUESTIONS, case_study128.STORY, case_study128.TODO),
    Case("비밀번호를 두 번 바꾼 총무", "진짜 내 주소에서 거래처로 가짜 계좌를 알리는 답장이 나갔습니다. 낯선 로그인 알림을 받고 비밀번호를 두 번 바꾼 뒤였고, 2단계 인증도 켜져 있었습니다. 비밀번호를 수상한 곳에 넣은 적도 없습니다.",
         case_study129.CLUES, case_study129.QUESTIONS, case_study129.STORY, case_study129.TODO),
    Case("수수료가 없던 확인", "모임의 돈을 모아 둔 지갑에서 18,400 USDC가 나갔습니다. 회계는 보낸 적이 없고, 복구 문구는 금고에 있습니다. 며칠 전 '지갑 확인'에 서명했지만 수수료도 기록도 없었고, 허락 목록까지 확인했습니다.",
         case_study130.CLUES, case_study130.QUESTIONS, case_study130.STORY, case_study130.TODO),
    Case("지운 앱이 깔아 둔 것", "어머니가 부고 문자의 링크로 깐 앱을 다음 날 아들이 지웠습니다. 앱 서랍에도 없는데, 이틀 뒤 은행 앱이 저절로 열리고 490만 원이 나갔습니다. 은행에 바로 전화했지만 상담원은 기다리라고만 했습니다.",
         case_study131.CLUES, case_study131.QUESTIONS, case_study131.STORY, case_study131.TODO),
    Case("바이러스 다섯 개", "창을 닫아도 '바이러스 5개 발견' 경고가 떠서, 적힌 번호로 전화해 330,000원을 내고 고쳤습니다. 경고는 사라졌는데, 사흘 뒤 거래처에 계좌가 바뀌었다는 메일이 내 주소로 나갔습니다. 비밀번호도 2단계 인증도 뚫리지 않았습니다.",
         case_study132.CLUES, case_study132.QUESTIONS, case_study132.STORY, case_study132.TODO),
    Case("72번의 인증 성공", "경쟁사가 우리 견적을 알고 있었습니다. 새벽에 경리의 윈도우 계정으로 파일이 열렸고, 외국 주소에서 '사용자 인증에 성공했습니다'라는 기록이 72번 나왔습니다. 경리는 아무에게도 비밀번호를 알려 준 적이 없다고 합니다.",
         case_study133.CLUES, case_study133.QUESTIONS, case_study133.STORY, case_study133.TODO),
    Case("아무것도 설치하지 않은 날", "클라우드 회사의 보안 점검이라는 메일의 파일 두 개를 차례로 열었습니다. 방패 그림이 있는 창이 22분 동안 '점검 중'이라고 하더니 이상 없다고 했습니다. 설치한 것도, 비밀번호를 친 것도 없고 백신도 깨끗한데 도면이 경쟁사에 가 있었습니다.",
         case_study134.CLUES, case_study134.QUESTIONS, case_study134.STORY, case_study134.TODO),
    Case("0원짜리 표 37장", "예매 사이트에서 표 37장이 0원에 팔렸습니다. 아직 단추도 없는 할인 기능의 주소를 누군가 정확히 불렀습니다. 화면의 스크립트는 한 줄로 줄여 읽을 수 없고 소스맵도 지웠다며, 회사 안의 사람을 의심하고 있습니다.",
         case_study135.CLUES, case_study135.QUESTIONS, case_study135.STORY, case_study135.TODO),
    Case("비밀번호를 채워 준 앱", "온라인 서점의 회원 14명이 적립금을 빼앗겼습니다. 가짜 사이트에 비밀번호를 친 사람은 없고, 비밀번호 관리자가 알아서 채워 주었다고 합니다. 회사는 비밀번호 관리자가 뚫렸거나 앱을 서명하는 열쇠가 새었다고 보고 있습니다.",
         case_study136.CLUES, case_study136.QUESTIONS, case_study136.STORY, case_study136.TODO),
    Case("가려 둔 비밀번호", "태권도장 관리 서비스의 데이터베이스가 밤사이 지워졌습니다. 비밀번호는 무작위 24자이고, 코드에도 저장소에도 빌드 화면에도 적힌 적이 없다고 합니다. 그런데 들어온 사람은 한 번도 틀리지 않았습니다.",
         case_study137.CLUES, case_study137.QUESTIONS, case_study137.STORY, case_study137.TODO),
    Case("깨끗한 서버", "해킹된 꽃집 홈페이지를 새 서버로 옮기고 모든 비밀번호를 바꾸었습니다. 서버에는 이상한 파일도 접속도 없습니다. 그런데 일주일이 지나도 손님들의 비밀번호가 계속 새어 나가고, 어제 바꾼 비밀번호까지 새었습니다.",
         case_study138.CLUES, case_study138.QUESTIONS, case_study138.STORY, case_study138.TODO),
    Case("숫자 화면의 이름표", "교육 플랫폼의 로그인 실패 그래프에 사용자 이름이 수천 줄로 쌓여 있었습니다. 그래프 화면은 사내 메신저 링크로 열려 있었고, 그 숫자 화면은 로그인 없이 바깥에서도 열렸습니다.",
         case_study139.CLUES, case_study139.QUESTIONS, case_study139.STORY, case_study139.TODO),
]


def register(app, missions):
    @app.get("/tools/case")
    @app.get("/tools/case/<int:number>")
    def case_study(number=1):
        if not 1 <= number <= len(CASES):
            abort(404)
        case = CASES[number - 1]
        marked = mark(case.questions, request.args)
        if marked["score"] == len(case.questions) and not marked["show"]:
            missions.finish("case", number)
        return render_template("case_study.html", case=case, cases=CASES, number=number, done=missions.finished("case"), **marked)

    @app.get("/tools/case/case3.pcap")
    def case_capture():
        return Response(case_study3.capture(), content_type="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": f"attachment; filename={case_study3.FILE_NAME}"})
