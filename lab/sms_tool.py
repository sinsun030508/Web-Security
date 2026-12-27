"""받은 문자가 어떤 속임수의 말투인지, 무엇을 노리는지 알려 준다. 주소를 열거나 번호로 연락하지 않는다."""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.mail_check import is_real, safe_link
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.url_tool import HIDDEN, SHORT, look_address, site

MARK = re.compile(r"^[ \t]*\[?[ \t]*(?:web|해외|국제|국외)[ \t]*발신[ \t]*\]?", re.I | re.M)
ABROAD = re.compile(r"\[?[ \t]?(?:국제|국외|해외)[ \t]?발신[ \t]?\]?")
LINK = re.compile(r"(?i)(?<![@\w.])(?:https?://[^\s<>\"']{1,1500}|(?:[a-z0-9-]{1,63}\.){1,6}(?!(?:pdf|jpe?g|png|hwpx?|docx?|xlsx?|zip|txt|mp4)\b)[a-z]{2,18}(?![\w@.-])(?:/[^\s<>\"']{0,1000})?)")
PHONE = re.compile(r"(?<![\d-])(?:\+?82[- ]?1[016789]|01[016789]|070|050\d|0[2-6]\d?)[-. )]{0,2}\d{3,4}[-. ]?\d{4}(?!\d)|(?<![\d-])1[568]\d\d[-. ]\d{4}(?!\d)")
MOBILE = re.compile(r"\+?82[- ]?1|01|070|050")
CHAT = re.compile(r"(?i)\b(?:open\.kakao\.com|pf\.kakao\.com|t\.me|telegram\.me|line\.me|band\.us)\b|텔레그램|텔레(?=[ ]?@)|오픈[ ]?(?:채팅|톡)|단톡방|(?:카톡|카카오톡|톡|라인)[ ]?(?:아이디|id\b|친구[ ]?추가|추가|주세요|줘)")
FREE_END = re.compile(r"\.(?:top|xyz|icu|cfd|sbs|click|shop|vip|cc|buzz|lol|quest|cyou|bond|rest|monster|best|live|club|online|site)\Z")
NOT_ASKED = re.compile(r"(?:마세요|마십시오|마시[고기]|말[아고]|않[습으]|하지|절대)")

# 부르는 이름, 문자에서 알아볼 이름, 그곳이 쓰는 주소
PLACES = [
    ("CJ대한통운", r"cj ?(?:대한)?통운|대한통운", ("cjlogistics.com", "cj.net")), ("우체국", r"우체국|우정사업", ("epost.go.kr", "epost.kr", "koreapost.go.kr", "epostbank.go.kr")),
    ("한진택배", r"한진(?:택배| ?배송)", ("hanjin.com", "hanjin.co.kr")), ("롯데택배", r"롯데(?:택배|글로벌로지스)", ("lotteglogis.com",)), ("로젠택배", r"로젠", ("ilogen.com",)),
    ("관세청", r"관세청|세관|개인통관|통관고유", ("customs.go.kr",)), ("경찰청 교통민원24", r"교통민원 ?(?:24)?|이파인|efine", ("efine.go.kr", "police.go.kr")), ("경찰청", r"경찰청", ("police.go.kr", "efine.go.kr")),
    ("정부24", r"정부 ?24|민원 ?24", ("gov.kr",)), ("국세청", r"국세청|홈택스|세무서", ("hometax.go.kr", "nts.go.kr")), ("건강보험공단", r"(?:국민)?건강보험|건보공단", ("nhis.or.kr",)),
    ("국민연금공단", r"국민연금", ("nps.or.kr",)), ("검찰청", r"검찰", ("spo.go.kr",)), ("법원", r"법원", ("scourt.go.kr",)), ("금융감독원", r"금융감독원|금감원", ("fss.or.kr",)),
    ("네이버", r"네이버", ("naver.com", "naver.me", "navercorp.com")), ("카카오", r"카카오(?!톡 ?(?:아이디|추가))", ("kakao.com", "kakaobank.com", "kakaopay.com", "kakaocorp.com", "kko.to", "kakao.co.kr")),
    ("쿠팡", r"쿠팡", ("coupang.com",)), ("토스", r"(?<![가-힣])토스(?![가-힣]{2})", ("toss.im", "tossbank.com", "tosspayments.com")),
    ("업비트", r"업비트", ("upbit.com",)), ("빗썸", r"빗썸", ("bithumb.com",)), ("KISA", r"인터넷진흥원|보호나라", ("kisa.or.kr", "boho.or.kr", "krcert.or.kr")),
]
PLACES = [(name, re.compile(rule, re.I), real) for name, rule, real in PLACES]
STATE = re.compile(r"(?:\A|\.)(?:go\.kr|gov\.kr|korea\.kr)\Z")


@dataclass(frozen=True)
class Trick:
    key: str
    name: str
    rule: re.Pattern
    aim: str  # 무엇을 노리는지
    check: str  # 진짜인지 확인하는 법
    state: bool = False  # 나라의 기관이라고 하는 속임수


def trick(key, name, rule, aim, check, state=False):
    return Trick(key, name, re.compile(rule, re.I), aim, check, state)


G = r"[^\n]{0,30}?"
TRICKS = [
    trick("family", "가족인 척하기", rf"(?:폰|핸드폰|휴대폰|휴대전화|액정|전화기){G}(?:고장|깨[져졌진]|깨트|떨어[뜨트]|부서|수리|망가|분실|잃어|먹통|바[꿨뀌])|(?:이|새|바뀐|임시) ?번호로 ?(?:문자|톡|카톡|연락|답장)|(?:컴퓨터|피시|pc)로 ?(?:문자|보내)",
          "아들딸이나 친구인 척하며 신분증 사진, 카드 번호, 문화상품권 번호를 받거나 원격 조종 앱을 깔게 합니다. 휴대전화가 고장 났다는 말은 **전화를 걸지 못하게** 하려는 것입니다.", "답장하지 말고 원래 알던 번호로 전화해 목소리를 들으세요. 받지 않으면 다른 가족에게 물어봅니다."),
    trick("court", "수사 기관인 척하기", rf"(?:검찰|법원|검사실|수사관|지검|금감원){G}(?:출석|영장|사건|소환|통지|통보|등기|반송|연루|조사)|(?:구속|체포) ?영장|대포 ?통장|명의 ?도용{G}(?:사건|연루)|사건 ?번호",
          "겁을 준 뒤 가짜 누리집에서 영장을 보여 주고, 앱을 깔거나 '안전한 계좌'로 돈을 옮기게 합니다.", "수사 기관은 문자로 영장을 보내거나 돈을 옮기라고 하지 않습니다. 전화를 끊고 112나 1394에 물어봅니다.", True),
    trick("fine", "과태료와 민원", r"과태료|범칙금|교통 ?(?:법규|민원)|속도 ?위반|주정차|위반 ?사실|쓰레기[^\n]{0,20}(?:투기|신고)|층간 ?소음|민원[^\n]{0,8}(?:접수|신고)|체납|미납[^\n]{0,8}(?:안내|고지|통지)",
          "놀라서 바로 누르게 한 뒤, 가짜 기관 화면에서 앱을 깔거나 카드 번호를 넣게 합니다.", "교통 과태료는 `efine.go.kr`을 직접 쳐서, 다른 민원은 정부24 앱에서 확인합니다.", True),
    trick("health", "건강검진과 건강보험", r"건강 ?검진|검진 ?(?:결과|통지|보고|안내|내역)|건강 ?정보 ?보기|건강보험[^\n]{0,20}(?:환급|안내|보기|통지)",
          "검진 결과를 보여 준다며 앱을 깔게 합니다. 깔린 앱은 문자와 인증번호를 빼돌립니다.", "건강보험공단의 공식 앱을 앱 장터에서 받아 보거나, 검진을 받은 병원에 전화합니다.", True),
    trick("parcel", "택배", rf"(?:택배|배송|운송장|소포|통관|통운|물품|주문하신|선물 ?세트){G}(?:주소|도로명|불일치|반송|지연|보류|미수령|불가|실패|확인|조회|오류|예정|입력|배송 ?중)|(?:주소|도로명|운송장){G}(?:불일치|잘못|오류|불명|정정|미확인)",
          "주소를 고치라며 가짜 택배 회사 화면을 열게 합니다. 전화번호를 받아 가거나, 앱을 깔거나, '배송비' 몇백 원을 핑계로 카드 번호를 받습니다.", "물건을 산 가게의 주문 목록이나 택배 회사의 앱에서 운송장 번호로 찾아봅니다."),
    trick("funeral", "부고", r"부고|별세|소천|영면|장례(?:식|예식)|빈소|발인|(?:아버|어머|할머|할아버|부친|모친|장인|장모)[^\n]{0,20}(?:돌아가|떠나)",
          "거절하기 어려운 소식으로 주소를 누르게 해 앱을 깔게 합니다. 앱은 그 휴대전화의 연락처 전부에 같은 문자를 보냅니다. 그래서 **아는 사람의 진짜 번호**로 옵니다.", "누르지 말고 보낸 사람에게 전화합니다. 진짜 부고에는 보통 장례식장의 이름과 호실, 발인 날짜가 글로 적혀 있습니다."),
    trick("wedding", "청첩장과 초대장", r"청첩장|결혼(?:식|합니다|해요)|화촉|돌잔치|새로운 ?출발|초대장",
          "축하할 소식인 척 주소를 누르게 해 앱을 깔게 합니다. 아는 사람의 휴대전화가 먼저 당해 그 번호로 오기도 합니다.", "보낸 사람에게 전화합니다. 날짜와 예식장이 글로 적혀 있지 않다면 더 의심합니다."),
    trick("pay", "하지 않은 결제나 카드 발급", rf"(?:결제|승인|주문|구매|카드{G}(?:발급|신청|배송|접수)|신청 ?접수){G}(?:\n[^\n]{{0,40}}){{0,3}}?(?:본인|고객님|직접){G}(?:아니|아닌|아닐|않|미신청|문의|취소)|본인 ?(?:이 ?|신청이 ?|결제가 ?)?아[니닌닐]{G}(?:문의|신고|연락|취소|확인|접수|차단)|사고 ?(?:예방|접수)[^\n]{{0,10}}1\d{{3}}",
          "놀라서 적힌 번호로 전화하게 합니다. 전화를 받는 '상담원'이 앱을 깔게 하고, 다시 가짜 경찰과 금융감독원으로 이어 줍니다.", "적힌 번호로 걸지 말고, 카드 뒷면의 번호나 카드 회사의 앱에서 승인 내역을 봅니다."),
    trick("crypto", "가상자산 거래소", r"가상 ?(?:자산|화폐)[^\n]{0,40}(?:보상|지급|수령|이체|보호|동결|출금|확인)|비정상 ?활동|자산 ?보호|에어드[랍롭]|(?:업비트|빗썸|코인원|지갑)[^\n]{0,30}(?:보상|로그인|출금|동결|인증)",
          "가짜 거래소 화면에서 로그인 정보와 인증번호, 지갑의 복구 문구를 받아 자산을 옮깁니다.", "거래소의 앱을 직접 열어 알림을 봅니다. 복구 문구는 누구에게도 알려 주지 않습니다."),
    trick("invest", "투자방", r"리딩 ?방|급등 ?주|무료 ?(?:종목|추천주)|수익률? ?\d{2,}|\d{2,4} ?% ?(?:수익|보장)|원금 ?(?:보장|회복)|투자 ?(?:방|정보방|연구소)|상장 ?예정|공모주[^\n]{0,15}(?:배정|특별)|손실 ?(?:보상|복구|회복)|종목 ?(?:추천|공유)",
          "대화방에서 바람잡이가 수익을 자랑하고, 가짜 거래 앱에 돈을 넣게 합니다. 화면의 수익은 숫자일 뿐이고 찾으려 하면 수수료를 더 요구합니다.", "금융감독원 파인(`fine.fss.or.kr`)에서 그 회사가 신고된 곳인지 찾습니다. 원금과 수익을 함께 보장하는 투자는 없습니다."),
    trick("job", "쉬운 돈벌이", r"(?:고수익|재택|부업|당일 ?지급|일당|단기|간단한)[^\n]{0,20}(?:알바|아르바이트|근무|업무|작업|지급|모집|부업)|알바[^\n]{0,20}(?:고수익|일당|모집|가능)|해외 ?(?:근무|취업|상담원)|(?:리뷰|좋아요|구매평)[^\n]{0,15}(?:알바|수익|작업)|(?:통장|계좌) ?(?:대여|임대|삽니다|빌려)",
          "처음에는 조금 주다가 '미션'을 하려면 먼저 돈을 넣으라고 합니다. 현금을 옮기는 일이나 통장을 빌려주는 일이면 **내가 범죄를 돕게** 됩니다. 해외 일자리는 갇히는 일도 있습니다.", "회사 이름을 직접 찾아 전화합니다. 일을 주면서 돈이나 통장, 여권을 먼저 달라는 곳은 가지 않습니다."),
    trick("loan", "대출", r"(?:저금리|저리|정부 ?지원|특례|긴급|무방문|추가|서민|대환|햇살론|신용|한도)[^\n]{0,20}(?:대출|대환|한도|자금)|대\W{0,3}출[^\n]{0,15}(?:상담|가능|승인|대상|신청|한도)",
          "낮은 이자로 바꿔 준다며 먼저 갚을 돈이나 보증금을 보내게 하고, 가짜 은행 앱을 깔게 합니다.", "은행의 앱이나 지점에서 직접 묻습니다. 대출 전에 돈을 먼저 보내라는 은행은 없습니다."),
    trick("refund", "환급금과 지원금", r"환급금?|지원금|보조금|소비 ?쿠폰|민생 ?회복|재난 ?지원|장려금|세금 ?환급",
          "받을 돈이 있다며 신분증 사진, 계좌 번호, 카드 비밀번호를 넣게 합니다.", "환급금은 정부24와 홈택스(`hometax.go.kr`)를 직접 쳐서 찾습니다.", True),
    trick("account", "계정이 위험하다는 경고", r"(?:개인 ?정보|회원 ?정보|유심|계정|아이디|비밀번호)[^\n]{0,20}(?:유출|도용|정지|차단|잠[겼금김]|만료|해킹|교체|이상)|(?:비정상|해외|새로운 ?(?:기기|환경)|승인되지 ?않은)[^\n]{0,15}(?:로그인|접속|접근|거래)",
          "가짜 로그인 화면에서 비밀번호와 인증번호를 받아, 그 자리에서 진짜 계정에 들어갑니다.", "주소를 누르지 말고 그 서비스의 앱을 직접 열어 알림과 로그인 기록을 봅니다."),
    trick("prize", "당첨과 선물", r"당첨|경품|기프티콘|(?:상품권|쿠폰|포인트|세뱃돈|선물|이벤트)[^\n]{0,20}(?:지급|도착|수령|소멸|받으|받기|도전|증정|증정|무료|드립|드려)",
          "선물을 준다며 전화번호와 인증번호를 받거나, 배송비를 핑계로 카드 번호를 받습니다.", "응모한 적이 없으면 당첨도 없습니다. 그 회사의 앱에서 이벤트를 찾아봅니다."),
    trick("greet", "안부와 영상", r"(?:영상|동영상|사진|앨범)[^\n]{0,15}(?:인사|확인해|보세요|봐봐|보기|유출|찍[힌혔])|명절[^\n]{0,30}(?:인사드|직접 ?찾아)|연휴 ?보내세요",
          "궁금해서 누르게 해 앱을 깔게 합니다. 아는 사람의 번호로 오기도 합니다.", "보낸 사람에게 전화해 정말 보냈는지 물어봅니다."),
    trick("stranger", "모르는 사람의 친근한 문자", r"번호[^\n]{0,10}(?:맞나요|맞으신|맞으시|아닌가요|아니신)|잘못 ?보낸|실장님[^\n]{0,20}(?:인가요|맞죠|맞으시)|(?:저장|연락처)[^\n]{0,15}(?:누구|기억)",
          "실수인 척 대화를 시작해 몇 주 동안 친해진 뒤, 투자나 급한 돈 이야기를 꺼냅니다.", "답장하지 않습니다. 답장하면 쓰는 번호라는 것이 알려져 다른 문자도 옵니다."),
]
ASKS = [
    ("앱이나 파일을 직접 깔라고 함", r"\.apk\b|(?:앱|어플|어플리케이션|프로그램|보안 ?모듈)[^\n]{0,12}(?:설치|다운|업데이트|깔아)[^\n]{0,12}", "앱 장터를 거치지 않은 앱은 문자, 연락처, 통화를 가로챌 수 있습니다. 은행에 건 전화를 사기꾼에게 돌리는 앱도 있습니다.", "앱은 플레이 스토어와 앱 스토어에서 이름으로 찾아 받습니다."),
    ("다른 사람이 내 화면을 조종하는 앱을 말함", r"팀 ?뷰어|teamviewer|애니 ?데스크|anydesk|퀵 ?서포트|quick ?support|원격 ?(?:제어|지원|조종|앱|상담)[^\n]{0,15}", "이 앱을 켜 주면 상대가 내 휴대전화에서 은행 앱을 열고 돈을 보냅니다.", "모르는 사람이 시키는 원격 앱은 깔지 않습니다. 이미 깔았다면 비행기 모드로 바꾸고 지웁니다."),
    ("신분증이나 카드의 사진을 달라고 함", r"(?:신분증|주민등록증|면허증|여권|카드|통장)[^\n]{0,15}(?:사진|앞뒤|앞면|뒷면|찍어|보내|촬영)[^\n]{0,15}", "신분증과 카드가 있으면 내 이름으로 휴대전화를 개통하고 계좌를 열어 대출을 받습니다.", "보내지 않습니다. 이미 보냈다면 아래의 '신분증을 보냈다면'을 바로 합니다."),
    ("인증번호나 비밀번호를 달라고 함", r"(?:인증 ?(?:번호|코드|문자)|비밀 ?번호|보안 ?카드|otp|핀 ?번호|복구 ?문구)[^\n]{0,12}(?:알려|보내|불러|회신|전송|답장|캡처|입력 ?(?:후|하시면|해 ?주)|말씀)[^\n]{0,12}", "인증번호는 지금 내 이름으로 하고 있는 일을 허락하는 값입니다. 은행과 기관은 문자나 전화로 묻지 않습니다.", "누구에게도 알려 주지 않습니다. 이미 알려 줬다면 그 서비스의 비밀번호를 바꾸고 모든 기기에서 로그아웃합니다."),
    ("상품권 번호를 사서 보내라고 함", r"(?:문화 ?상품권|상품권|문상|기프트 ?카드|구글 ?카드)[^\n]{0,20}(?:사서|구매|구입|결제|핀|번호|보내|부탁)[^\n]{0,12}", "상품권 번호는 보내는 순간 써 버려서 돌려받을 수 없습니다.", "원래 알던 번호로 전화해 목소리를 들은 뒤에 정합니다."),
    ("적힌 계좌로 먼저 돈을 보내라고 함", r"(?:계좌|수수료|보증금|예치금|입학금|선입금|공탁금|세금|배송비)[^\n]{0,25}(?:입금|송금|이체|납부)[^\n]{0,12}", "받을 돈이 있거나 뽑혔다고 하면서 먼저 돈을 달라고 합니다. 보낸 돈은 몇 분 안에 여러 통장으로 흩어집니다.", "그곳의 누리집을 직접 찾아 대표 번호로 물어봅니다."),
]
ASKS = [(title, re.compile(rule, re.I), why, fix) for title, rule, why, fix in ASKS]
CODE = re.compile(r"(?i)인증 ?(?:번호|코드)[^\d\n]{0,20}\d{4,8}|\d{4,8}[^\d\n]{0,12}인증 ?(?:번호|코드)|(?:verification|security|one-time) code[^\d\n]{0,20}\d{4,8}|\bG-\d{6}\b")
SPLIT = re.compile(r"(?:대[^\w\s(),./]출|카[^\w\s(),./]톡|텔[^\w\s(),./]레|수[^\w\s(),./]익|투[^\w\s(),./]자|바[^\w\s(),./]카|카[^\w\s(),./]지[^\w\s(),./]노)")
HURRY = re.compile(r"(?:오늘|금일|24 ?시간|48 ?시간|\d{1,2} ?분|기한|기간)[^\n]{0,6}(?:까지|내에?|안에|이내|마감|만료|소멸)|즉시|긴급|마지막 ?(?:기회|안내)|선착순|잔여 ?수량|곧 ?마감")

AFTER = [
    ("눌러 보기만 했다면", ["주소를 연 것만으로 돈이 나가는 일은 드뭅니다. 화면을 닫고 아무것도 받거나 넣지 않습니다.", "받은 파일이 있는지 '내 파일'의 다운로드 폴더를 보고, 열지 않은 `.apk`가 있으면 지웁니다.", "휴대전화와 브라우저를 새 판으로 올립니다."]),
    ("앱을 깔았다면", ["바로 **비행기 모드**로 바꿉니다. 앱이 문자와 연락처를 더 보내지 못합니다.", "**다른 사람의 전화**로 112나 118에 겁니다. 내 휴대전화로 걸면 앱이 가로채 사기꾼이 받을 수 있습니다.", "백신 앱으로 검사해 지우고, 되도록 초기화합니다. 초기화하기 전에 문자와 앱의 이름을 화면으로 남깁니다.", "깨끗한 다른 기기에서 비밀번호를 바꾸고 공동인증서와 보안카드를 다시 발급받습니다.", "연락처의 사람들에게 내 번호로 온 문자를 누르지 말라고 알립니다."]),
    ("신분증이나 카드 번호를 보냈다면", ["카드 회사에 전화해 카드를 멈추고 다시 받습니다.", "명의도용 방지 서비스(`msafer.or.kr`)에서 내 이름으로 새로 개통된 휴대전화를 찾고, 새 개통을 막습니다.", "거래하는 은행의 앱이나 지점에서 **안심차단**을 신청해 내 이름의 새 대출과 새 계좌를 막습니다.", "신분증을 잃어버린 것으로 신고하고 새로 받습니다."]),
    ("돈을 보냈다면", ["바로 112나 돈을 보낸 은행에 전화해 **지급 정지**를 부탁합니다. 몇 분이 중요합니다.", "문자, 통화 기록, 보낸 내역을 화면으로 남깁니다. 지우지 않습니다.", "소액 결제가 나갔다면 통신사에 '소액결제확인서'를 받아 경찰에 냅니다. 소액 결제의 한도를 0으로 줄입니다."]),
    ("답장이나 전화를 했다면", ["더 답하지 않고 번호를 차단합니다. 통화하며 말한 것(이름, 생일, 계좌)을 적어 둡니다.", "비밀번호나 인증번호를 말했다면 그 서비스에서 바로 바꿉니다.", "상대가 다른 기관으로 '연결해 준' 전화는 모두 같은 사람들입니다. 끊습니다."]),
]


@dataclass
class Message:
    number: int
    tricks: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    links: list = field(default_factory=list)  # (망가뜨린 주소, 주인 이름, 볼 것)
    verdict: str = ""

    def add(self, severity, title, proof, why, fix):
        self.findings.append(Finding(severity, title, [clean(row, 160) for row in proof if row], why, fix))


@dataclass
class Looked:
    messages: list


def split_messages(text) -> list[str]:
    """'[Web발신]'으로 시작하는 줄마다 나눈다. 잇달아 붙은 표시는 한 문자로 본다."""
    cuts = []
    for m in MARK.finditer(text):
        if not cuts or MARK.sub("", text[cuts[-1]:m.start()]).strip():
            cuts.append(m.start())
    if len(cuts) < 2:
        return [text]
    return [part for a, b in zip([0, *cuts[1:]], [*cuts[1:], len(text)]) if (part := text[a:b].strip())][:20]


def mended(text) -> str:
    """신고할 때 쓰는 hxxp와 [.] 표기를 되돌리고 안 보이는 글자를 뺀다."""
    return HIDDEN.sub("", re.sub(r"(?i)\bhxxp", "http", text).replace("[.]", ".").replace("[:]", ":"))


def bare(url) -> str:
    """경로와 값에는 받은 사람을 알아보는 값이 들어 있을 수 있어 이름만 보여 준다."""
    head = re.match(r"(?:https?://)?[^/?#]{1,200}", url, re.I)
    rest = url[head.end():]
    return safe_link(re.sub(r"//[^/@]{0,200}@", "//…@", head[0])) + ("/…" if rest.strip("/") else "")


def quoted(text, m) -> str:
    """걸린 말의 앞뒤. 전화번호의 가운데와 긴 숫자는 가린다."""
    begin, end = text.rfind("\n", 0, m.start()) + 1, text.find("\n", m.end())
    row = text[max(begin, m.start() - 15):min(len(text) if end < 0 else end, m.end() + 15)]
    return hidden(row)


def hidden(row) -> str:
    row = LINK.sub(lambda m: bare(m[0]), row)
    row = PHONE.sub(lambda m: covered(m[0]), row)
    row = re.sub(r"(?i)((?:비밀 ?번호|인증 ?(?:번호|코드)|password|code)[^\w\n]{0,8})[\w!@#$%^&*-]{4,}", lambda m: m[1] + "…" if re.search(r"[\da-z]", m[0][len(m[1]):], re.I) else m[0], row)
    return re.sub(r"\d(?:[- ]?\d){6,}", "…", row)


def covered(phone) -> str:
    digits = re.sub(r"\D", "", phone)
    return f"{digits[:4] if digits.startswith('1') else digits[:3]}-{'' if digits.startswith('1') else '****-'}{digits[-4:]}"


def look_links(msg, text, tricks, claimed):
    state = any(t.state for t in tricks)
    names = {t.key for t in tricks}
    for url in list(dict.fromkeys(m[0].rstrip(".,;:!?)]}…。♥") for m in LINK.finditer(text)))[:10]:
        a = look_address(url)
        host = a.host
        if not host or a.wrong:
            continue
        owner = site(host)
        shown = bare(url)
        real = next((name for name, _r, hosts in PLACES if is_real(host, hosts)), "") or ("나라의 기관(go.kr)" if STATE.search(host) else "")
        strong = [i for i in a.issues if i.severity == "높음"]
        short = owner in SHORT or host in SHORT
        what = f"{real}의 주소" if real else "줄인 주소라 어디로 가는지 알 수 없음" if short else "누구의 것인지 이름만으로는 알 수 없음"
        msg.links.append((shown, owner, strong[0].title if strong else what))
        if real:
            continue
        for issue in strong[:2]:
            msg.add("높음", issue.title, [shown], issue.why, "누르지 마세요. " + issue.fix)
        if strong or CHAT.search(host):
            continue
        if claimed:
            msg.add("높음", f"{claimed[0][0]}이라고 하면서 다른 곳의 주소를 보냄" if (claimed[0][0][-2:] != "24" and ord(claimed[0][0][-1]) - 0xAC00) % 28 and "가" <= claimed[0][0][-1] <= "힣" else f"{claimed[0][0]}라고 하면서 다른 곳의 주소를 보냄", [shown],
                    f"{claimed[0][0]}에서 쓰는 주소는 `{claimed[0][2][0]}`입니다. 이 주소의 주인은 `{owner}`입니다." + (" 줄인 주소라 진짜로 어디로 가는지도 보이지 않습니다." if short else ""), f"누르지 말고 `{claimed[0][2][0]}`을 직접 치거나 공식 앱을 엽니다.")
        elif state:
            msg.add("높음", "나라의 기관이 쓰지 않는 주소", [shown], f"과태료, 민원, 환급금 같은 나랏일의 화면은 대부분 `go.kr`이나 `or.kr`로 끝납니다. 이 주소는 `{owner}`에서 끝납니다.", "누르지 말고 정부24 앱에서 같은 안내가 있는지 봅니다.")
        elif "parcel" in names:
            msg.add("높음", "택배 문자에 모르는 주소가 들어 있음", [shown], "주소를 고치거나 배송을 확인하라며 누르게 하는 문자는 가장 흔한 속임수입니다. 운송장 번호와 택배 회사의 이름이 없으면 더 그렇습니다.", "누르지 말고 물건을 산 가게의 주문 목록에서 확인합니다.")
        elif tricks:
            msg.add("중간", "누르게 하는 문자에 모르는 주소가 들어 있음", [shown], ("줄인 주소라 어디로 가는지 눌러 보기 전에는 알 수 없습니다." if short else f"주소의 주인은 `{owner}`입니다. 진짜 문자도 이런 주소를 쓰는 일이 있어서 이름만으로는 알 수 없습니다.")
                    + (" 싸게 살 수 있어 버리는 주소로 자주 쓰이는 끝 이름입니다." if FREE_END.search(host) else ""), "누르기 전에 보낸 사람이나 회사에 따로 확인합니다.")
        elif short or FREE_END.search(host):
            msg.add("낮음", "어디로 가는지 알기 어려운 주소", [shown], "줄인 주소이거나, 싸게 살 수 있어 버리는 주소로 자주 쓰이는 끝 이름입니다.", "보낸 사람을 확실히 알 때만 엽니다.")


def look_message(number, raw) -> Message:
    msg, text = Message(number), mended(raw[:5000])
    tricks = [t for t in TRICKS if t.rule.search(text)]
    names = {t.key for t in tricks}
    claimed = [(name, rule, real) for name, rule, real in PLACES if rule.search(LINK.sub(" ", text))]
    if not tricks and not (is_marked(text) or re.match(r"\s*[\[(<【]", text)):  # 이야기하다가 이름이 나온 것은 그곳인 척하는 글이 아니다
        claimed = []
    phones, abroad = list(PHONE.finditer(text)), ABROAD.search(text)
    msg.tricks = tricks[:3]
    look_links(msg, text, tricks, claimed)
    if m := next((t.rule.search(text) for t in tricks if t.key == "family"), None):
        asks = CHAT.search(text) or phones or re.search(r"번호로|문자 ?(?:줘|주|해|보내)|톡 ?(?:줘|해|보내)|부탁|답장|친구 ?추가|연락 ?(?:줘|주)", text) or LINK.search(text)
        if asks:
            msg.add("높음", "휴대전화가 고장 났다며 다른 번호로 말을 검", [quoted(text, m)], "가족인지 확인하는 가장 쉬운 길인 전화를 막고 문자로만 이야기하게 합니다.", "원래 알던 번호로 전화합니다. 우리 집만 아는 것을 물어보아도 됩니다.")
    if phones and names & {"pay", "court", "loan", "account"}:
        own = any(MOBILE.match(p[0]) for p in phones)
        msg.add("높음" if own or abroad else "중간", "겁을 준 뒤 적힌 번호로 전화하게 함", [covered(p[0]) for p in phones[:3]],
                "주소가 없어서 안전해 보이지만, 전화를 받는 사람이 앱을 깔게 하고 돈을 옮기게 합니다." + (" 기관이나 카드 회사가 휴대전화나 070 번호로 문의를 받는 일은 드뭅니다." if own else " 진짜 카드 회사도 이런 모양으로 보내므로 글만으로는 알 수 없습니다."),
                "적힌 번호가 아니라 카드 뒷면이나 공식 누리집에 있는 번호로 겁니다.")
    if abroad and (tricks or claimed) and not msg_code(text):
        msg.add("높음" if claimed or names & {"family", "fine", "health", "parcel", "court", "refund", "pay", "funeral", "wedding", "account"} else "중간", "해외에서 보냈다는 표시가 붙어 있음", [abroad[0]],
                "통신사가 나라 밖에서 온 문자에 붙이는 표시입니다. 우리나라의 기관, 택배 회사, 가족이 보낼 까닭이 없습니다.", "통신사의 앱에서 해외에서 온 문자를 막을 수 있습니다.")
    for title, rule, why, fix in ASKS:
        m = next((m for m in rule.finditer(text) if not NOT_ASKED.search(m[0] + text[m.end():m.end() + 10].split("\n")[0])), None)
        if m and not (title.startswith("적힌 계좌") and not tricks and not re.search(r"합격|당첨|수수료|보증금|선입금", text)):
            msg.add("높음" if tricks or ".apk" in m[0].lower() else "중간", title, [quoted(text, m)], why, fix)
    if (m := CHAT.search(text)) and names & {"invest", "job", "loan", "prize", "crypto", "stranger"}:
        msg.add("높음", "문자에서 대화방으로 옮기게 함", [quoted(text, m)], "대화방은 통신사의 스팸 검사가 닿지 않고, 바람잡이를 넣어 둘 수 있습니다.", "들어가지 않습니다. 이미 들어갔다면 화면을 남기고 나옵니다.")
    if re.search(r"원금 ?보장|수익률? ?보장|\d{2,4} ?% ?(?:수익|보장)|(?:통장|계좌) ?(?:대여|임대|삽니다|빌려)", text) and names & {"invest", "job"}:
        msg.add("높음", "있을 수 없는 조건을 내세움", [quoted(text, m) for t in tricks if t.key in ("invest", "job") and (m := t.rule.search(text))][:2], "원금과 높은 수익을 함께 보장하는 투자는 없고, 통장을 빌려주는 것은 그 자체로 죄가 됩니다.", "답장하지 않고 차단합니다.")
    gone = len(HIDDEN.findall(raw)) - raw.count("\ufeff")
    if gone > 0 and (tricks or gone >= 3) and not re.search("[\u200d\ufe0f]", raw):
        msg.add("중간", "보이지 않는 글자를 끼워 넣음", [f"보이지 않는 글자 {gone}개"], "통신사의 스팸 검사가 낱말을 알아보지 못하게 할 때 씁니다.", "정상적인 회사가 쓸 까닭이 없습니다. 차단합니다.")
    if m := SPLIT.search(text):
        msg.add("중간", "낱말 사이에 기호를 끼워 넣음", [quoted(text, m)], "사람은 읽을 수 있지만 스팸 검사는 알아보지 못하게 쓴 글입니다.", "답장하지 않고 차단합니다.")
    if msg_code(text):
        msg.notes.append("인증번호 문자입니다. **내가 방금 요청한 것이 아니라면** 누군가 내 번호나 비밀번호로 들어오려는 것입니다. 숫자를 누구에게도 알려 주지 말고, 그 서비스의 비밀번호를 바꾸세요.")
    if tricks and HURRY.search(text):
        msg.notes.append("서두르게 하는 말이 있습니다. 생각하거나 물어볼 시간을 주지 않으려는 것입니다.")
    msg.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    if any(f.severity == "높음" for f in msg.findings):
        msg.verdict = "속이려는 문자로 보고 누르거나 답하지 마세요."
    elif msg.findings or tricks and (phones or msg.links):
        msg.verdict = "글만으로는 진짜인지 알 수 없습니다. 아래의 방법으로 따로 확인한 뒤에 누르세요."
    elif tricks:
        msg.verdict = "속이는 문자에도 나오는 말이 있지만, 누르거나 연락하게 하는 것은 없습니다."
    else:
        msg.verdict = "알려진 속임수의 말투는 찾지 못했습니다. 안전하다는 뜻은 아닙니다."
    return msg


def msg_code(text) -> bool:
    return bool(CODE.search(text))


def look_sms(text) -> Looked:
    if not text.strip():
        raise ValueError("받은 문자의 글을 붙여 넣으세요.")
    if len(re.findall(r"[가-힣]", text)) < 5 and not LINK.search(mended(text)):
        raise ValueError("문자에서 읽을 글을 찾지 못했습니다. 우리말로 된 문자를 그대로 붙여 넣으세요.")
    return Looked([look_message(no, part) for no, part in enumerate(split_messages(text[:60_000]), 1)])


def is_marked(text) -> bool:
    """통신사가 붙인 '[Web발신]' 표시로 시작하는 글."""
    return bool(MARK.match(text.lstrip()[:200]))


def is_sms(text) -> bool:
    """표시는 없지만 짧고, 속이는 말투와 누르거나 전화할 곳이 함께 있는 글."""
    if len(text) > 1500 or text.count("\n") > 25 or len(re.findall(r"[가-힣]", text)) < 10 or re.search(r"[{};]\s*$|^\s*(?:#|//|def |const |<)", text, re.M):
        return False
    text = mended(text)
    return any(t.rule.search(text) for t in TRICKS) and bool(LINK.search(text) or PHONE.search(text) or CHAT.search(text) or TRICKS[0].rule.search(text))


SAMPLES = {
    "parcel": ("택배와 과태료", "[Web발신]\nCJ대한통운: 주소 불일치로 배송이 보류되었습니다. 주소 확인: cj-delivery-check.example/ok\n\n[국외발신]\n[교통민원24] 교통법규위반 사실확인 통지서 발송. 확인: http://bit.ly/example24\n"),
    "family": ("엄마, 나 폰 고장", "엄마 나 폰 액정이 깨져서 수리 맡겼어. 지금 컴퓨터로 문자 보내는 거라 전화가 안 돼.\n이 번호로 문자 줘 010-0000-1234\n급하게 인증해야 하는데 엄마 신분증 앞뒤로 찍어서 보내 줄 수 있어?\n"),
    "real": ("멀쩡한 문자", "[Web발신]\n[우체국] 신*호님, 오늘 소포를 배달할 예정입니다. 등기번호 끝자리 4821, 14~16시. 배달 조회: https://service.epost.go.kr/trace\n"),
}


def register(app):
    @app.route("/tools/sms", methods=["GET", "POST"])
    def sms_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_sms(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("sms_tool.html", looked=looked, error=error, samples=SAMPLES, tricks=TRICKS, after=AFTER)
