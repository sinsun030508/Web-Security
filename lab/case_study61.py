"""사고 조사 연습의 예순한 번째 사건: 설정은 그대로인데 메일 서버가 스팸을 보냈다. 앞에 프록시를 둔 뒤로 바깥의 모두가 안쪽 주소로 보였다."""

MAIN = """\
# postconf -n (2028-05-09)
compatibility_level = 3.6
mydestination = flower.example, localhost
myhostname = mail.flower.example
mynetworks = 127.0.0.0/8 172.16.0.0/12
smtp_tls_security_level = may
smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination
smtpd_tls_auth_only = yes
smtpd_tls_security_level = may
"""
BOUNCE = """\
받은 시각: 2028-05-09 08:40
보낸 곳: 큰 메일 회사
내용: 550 5.7.1 [198.51.100.25] Our system has detected that this message is likely unsolicited mail.
      This IP address is listed on a public blocklist. Listed since 2028-05-08 04:00 KST.

돌아온 메일의 제목: [꽃집] 주문하신 꽃다발이 출발했습니다
"""
LOG = """\
May  5 10:20:14 mail postfix/smtpd[2210]: connect from unknown[203.0.113.77]
May  5 10:20:15 mail postfix/smtpd[2210]: NOQUEUE: reject: RCPT from unknown[203.0.113.77]: 554 5.7.1 <test@far.example>: Relay access denied; from=<a@b.example> to=<test@far.example> proto=ESMTP helo=<x>
May  6 15:02:40 mail postfix/smtpd[118]: connect from unknown[172.17.0.1]
May  6 15:02:41 mail postfix/submission/smtpd[121]: 4XyA1: client=unknown[172.17.0.1], sasl_method=PLAIN, sasl_username=order
May  7 23:51:08 mail postfix/smtpd[140]: 4XyC9: client=unknown[172.17.0.1]
May  7 23:51:08 mail postfix/qmgr[9]: 4XyC9: from=<a@b.example>, size=412, nrcpt=1 (queue active)
May  7 23:51:10 mail postfix/smtp[150]: 4XyC9: to=<test@far.example>, relay=mx.far.example[192.0.2.10]:25, status=sent (250 ok)
May  8 03:12:05 mail postfix/smtpd[163]: 4XyD2: client=unknown[172.17.0.1]
May  8 03:12:05 mail postfix/qmgr[9]: 4XyD2: from=<prize@flower.example>, size=8841, nrcpt=50 (queue active)
May  8 03:12:06 mail postfix/smtpd[163]: 4XyD3: client=unknown[172.17.0.1]
May  8 03:12:06 mail postfix/qmgr[9]: 4XyD3: from=<prize@flower.example>, size=8840, nrcpt=50 (queue active)
"""
PROXY = """\
# haproxy의 기록: 시각  들어온 곳 -> 넘긴 곳
May  7 23:51:07  203.0.113.77:50122  -> mail:25
May  8 01:30:44  198.51.100.4:41002  -> mail:587
May  8 03:12:04  203.0.113.58:39910  -> mail:25
May  8 03:12:05  203.0.113.58:39914  -> mail:25

# haproxy.cfg (운영)                       # haproxy.cfg (시험 서버)
listen smtp                                listen smtp
    bind :25                                   bind :25
    mode tcp                                   mode tcp
    server mail mail:25                        server mail mail:25 send-proxy

# 바꾼 일의 기록
2028-05-06 14:50  메일 서버를 컨테이너로 옮기고 앞에 haproxy를 둠. main.cf는 한 글자도 안 바꿈
"""
CLUES = [
    ("단서 1. 돌아온 메일", "꽃집의 배송 알림이 손님에게 가지 않습니다. 큰 메일 회사가 이렇게 답하며 돌려보냈습니다.", BOUNCE, ""),
    ("단서 2. 메일 서버의 기록", "5월 5일부터 8일까지의 기록에서 추린 것입니다.", LOG, ""),
    ("단서 3. 메일 서버의 설정", "2년 동안 문제없이 쓰던 설정입니다. 172.16.0.0/12는 같은 서버의 다른 컨테이너(주문 프로그램)가 알림을 보내려고 넣었습니다.", MAIN, "mailserver_tool"),
    ("단서 4. 앞에 둔 프록시", "바깥의 연결을 받아 메일 서버에 넘기는 프로그램의 기록과 설정, 그리고 바꾼 일의 기록입니다.", PROXY, ""),
]
QUESTIONS = [
    ("스팸을 받을 때 메일 서버가 본 '보낸 곳'의 주소는?", ["172.17.0.1"], "단서 2에서 4XyD2를 받은 줄의 `client=`를 보세요.", "컨테이너와 바깥을 잇는 안쪽 주소입니다. 바깥에서 온 모든 사람이 이 주소 하나로 보였습니다."),
    ("그 주소를 로그인 없이 통과시킨 설정의 이름은?", ["mynetworks"], "단서 3에서 172로 시작하는 주소가 적힌 줄을 찾으세요.", "이 설정 자체는 이상해 보이지 않습니다. '누가 이 주소로 보이는가'가 바뀌었을 뿐입니다."),
    ("스팸을 실제로 보낸 곳의 주소는?", ["203.0.113.58"], "단서 4에서 같은 시각에 들어온 곳을 찾으세요.", "메일 서버의 기록만으로는 알 수 없습니다. 원래 주소는 프록시만 압니다. 두 기록을 시각으로 이어야 합니다."),
    ("문제가 시작된 날은? (월-일)", ["05-06", "5월 6일", "5-6", "5/6", "2028-05-06"], "단서 2에서 `client=`에 처음으로 안쪽 주소가 나온 날과, 단서 4의 바꾼 일을 보세요.", "5월 5일에는 같은 시도가 `Relay access denied`로 막혔습니다. 설정이 아니라 놓인 자리가 바뀌었습니다."),
    ("스팸을 보내기 전에 되는지 시험해 본 사람의 주소는?", ["203.0.113.77"], "5월 5일에 막힌 주소와 5월 7일 밤에 들어온 주소를 견주어 보세요.", "이틀에 한 번쯤 같은 시험을 하다가 열린 것을 알았습니다. 열린 서버의 목록은 사고팔리고, 네 시간도 되지 않아 다른 주소가 스팸을 보냈습니다."),
    ("제대로 로그인해서 메일을 보낸 계정은?", ["order"], "단서 2에서 `sasl_username`을 찾으세요.", "로그인한 메일에는 이 이름이 남습니다. 스팸을 받은 줄에는 없으니 비밀번호가 샌 것이 아닙니다. 비밀번호를 바꾸는 것으로는 멈추지 않습니다."),
    ("프록시가 원래 주소를 알려 주게 하는, 운영 서버에 빠진 말은?", ["send-proxy", "send-proxy-v2"], "단서 4에서 운영과 시험의 설정을 견주세요.", "Postfix에도 `smtpd_upstream_proxy_protocol = haproxy`를 함께 적어야 알아듣습니다. 한쪽만 켜면 메일이 아예 오지 않습니다."),
]
STORY = [("5월 5일", "누군가 바깥에서 대신 보내 달라고 시험하지만 거절됩니다."), ("5월 6일 14:50", "메일 서버를 컨테이너로 옮기고 앞에 프록시를 둡니다. 설정은 그대로입니다."), ("15:02", "이때부터 모든 연결이 172.17.0.1로 보입니다."), ("5월 7일 23:51", "같은 사람이 다시 시험하고, 이번에는 통과합니다."),
         ("5월 8일 03:12", "다른 주소에서 한 통에 50명씩 스팸을 보내기 시작합니다. 보낸 사람은 우리 꽃집으로 되어 있습니다."), ("04:00", "서버의 주소가 차단 목록에 오릅니다."), ("5월 9일 08:40", "배송 알림이 돌아온 것을 보고 압니다.")]
TODO = ["먼저 25번 문을 닫고 `mailq`에 쌓인 메일을 살펴 스팸만 지웁니다.", "`mynetworks`를 주문 프로그램의 주소 하나로 좁히거나, 주문 프로그램도 로그인해서 보내게 합니다.", "프록시와 Postfix 두 곳에 원래 주소를 넘기는 설정을 함께 넣고, 기록의 `client=`에 바깥 주소가 보이는지 확인합니다.", "바깥의 다른 컴퓨터에서 남의 주소로 보내 달라고 해 보아 거절되는지 봅니다. 내 서버에만 합니다.",
        "차단 목록에 지워 달라고 신청하고, 그동안의 배송 알림은 문자로 보냅니다.", "앞에 무언가를 둘 때는 주소로 믿는 설정을 모두 찾습니다. 관리자 화면의 허용 주소, 로그인 횟수 제한도 같은 일을 겪습니다."]
