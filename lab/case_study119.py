"""사고 조사 연습의 백열아홉 번째 사건: 지운 메일의 회의가 달력에 남아 월요일 아침에 울렸다."""

TALK = """\
2029-04-16 11:00  마을 신문의 편집장 라온

  "오늘 아침 10시에 회의 알림이 울렸어요. '원고 마감 회의'인데, 부른 사람이 저예요. 그런데 저는 그런 회의를 만든 적이 없습니다.
   새별 기자는 제가 부른 줄 알고 들어갔대요. 화면에 '줌을 업데이트해야 들어올 수 있습니다'라고 나와서 파일을 받았다고 합니다.

   금요일 저녁에 이상한 메일이 하나 오긴 했어요. 회의 초대였는데 모르는 주소라 바로 지웠습니다. 수락은 누르지 않았어요. 지웠으니 끝난 줄 알았죠."
"""

INVITE = """\
BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//desk//invite 1.0//EN
METHOD:REQUEST
BEGIN:VTIMEZONE
TZID:America/New_York
BEGIN:DAYLIGHT
DTSTART:20070311T020000
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU
TZOFFSETFROM:-0500
TZOFFSETTO:-0400
END:DAYLIGHT
BEGIN:STANDARD
DTSTART:20071104T020000
RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU
TZOFFSETFROM:-0400
TZOFFSETTO:-0500
END:STANDARD
END:VTIMEZONE
BEGIN:VEVENT
UID:c41d0e77@meet-invite.example
SEQUENCE:0
DTSTAMP:20290413T085011Z
ORGANIZER;CN="편집장 라온";SENT-BY="mailto:desk@meet-invite.example":mailto:raon@village-news.example
ATTENDEE;CN="새별";PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:saebyeol@village-news.example
ATTENDEE;CN="한울";PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:hanul@village-news.example
ATTENDEE;CN="라온";PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:raon@village-news.example
SUMMARY:원고 마감 회의
DTSTART;TZID=America/New_York:20290415T210000
DTEND;TZID=America/New_York:20290415T213000
LOCATION:Zoom
DESCRIPTION:Zoom 회의 참여: https://zoom.us.desk-room.example/j/7741902\\n늦지 않
 게 들어와 주세요. 줌이 최신판이어야 합니다.
BEGIN:VALARM
ACTION:DISPLAY
DESCRIPTION:원고 마감 회의
TRIGGER:-PT5M
END:VALARM
END:VEVENT
END:VCALENDAR
"""

MAIL = """\
신문사의 메일과 달력 (관리 화면에서 옮겨 적음)

04-13 17:50  받음    desk@meet-invite.example → 새별, 한울, 라온   "원고 마감 회의"   초대.ics
04-13 17:50  달력    세 사람의 달력에 '원고 마감 회의'가 올라감 (답 없음)
04-13 18:07  지움    라온이 메일을 지움
04-13 18:07  달력    바뀐 것 없음
04-14 ~ 15           주말. 새별과 한울은 메일을 열지 않음
04-16 09:55  달력    세 사람에게 알림

달력 설정 (세 사람 모두 같음)
  초대를 내 달력에 추가:  모든 사용자의 초대
"""

COMPUTER = """\
새별의 컴퓨터 (브라우저의 방문과 내려받기, 윈도우의 경고)

04-16 09:58  방문        https://zoom.us.desk-room.example/j/7741902
04-16 09:59  내려받음    ZoomUpdate.msi   (desk-room.example에서, 4.1 MB)
04-16 10:00  경고        "Windows의 PC 보호"  ZoomUpdate.msi  게시자: 알 수 없는 게시자
04-16 10:00  고름        실행 안 함
04-16 10:03  방문        https://zoom.us.desk-room.example/j/7741902
04-16 10:04  닫음

  ZoomUpdate.msi는 내려받기 폴더에 남아 있음. 설치된 프로그램 목록은 04-02 뒤로 바뀐 것이 없음.
"""

CLUES = [("단서 1. 라온 님의 이야기", "지운 것과 지우지 않은 것을 나누어 보세요.", TALK, ""),
         ("단서 2. 달력에 남은 초대", "일정을 파일로 내려받은 것입니다. 부른 사람과 링크, 적힌 때를 보세요.", INVITE, "ics_tool"),
         ("단서 3. 메일과 달력의 기록", "메일을 지운 뒤 달력이 어떻게 되었는지 보세요.", MAIL, ""),
         ("단서 4. 새별 님의 컴퓨터", "받은 파일이 실행되었는지 봅니다.", COMPUTER, "")]
QUESTIONS = [
    ("이 초대를 실제로 보낸 메일 주소는 무엇인가요?", ["desk@meet-invite.example"], "단서 2의 `SENT-BY`나 단서 3의 첫 줄을 보세요.", "`desk@meet-invite.example`입니다. 초대의 '부른 사람'(`ORGANIZER`)은 만든 사람이 적는 글이라, 라온 님의 이름과 주소를 그대로 적을 수 있습니다. 메일의 보낸 사람만 확인하고 초대 안은 보지 않는 곳이 많습니다."),
    ("회의 링크의 주인은 누구인가요? 이름의 끝부분을 `이름.example` 모양으로 적으세요.", ["desk-room.example"], "주소의 주인은 첫 빗금(/) 바로 앞의 끝부분이 정합니다.", "`desk-room.example`입니다. 앞의 `zoom.us.`은 주인이 마음대로 붙인 글자입니다."),
    ("초대에는 4월 15일 21시로 적혀 있습니다. 한국에서는 언제인가요? `월-일 시:분`으로 적으세요.", ["04-16 10:00", "4-16 10:00", "2029-04-16 10:00", "4월 16일 10시", "4월 16일 10:00"], "뉴욕은 4월에 서머타임이라 세계 표준시보다 4시간 늦습니다. 도구가 바꿔 주기도 합니다.", "4월 16일 10시, 월요일 아침입니다. 금요일 저녁에 보내 주말을 지나게 하고, 바쁜 월요일 아침에 울리게 했습니다. 일요일 밤으로 적힌 까닭은 만든 컴퓨터의 시간대일 뿐, 보낸 사람이 뉴욕에 있다는 증거는 아닙니다."),
    ("메일을 지우면 달력의 일정도 함께 지워졌나요? '예'와 '아니요' 가운데 고르세요.", ["아니요", "아니오", "안 지워졌다", "지워지지 않았다"], "단서 3의 4월 13일 18시 7분 두 줄을 보세요.", "아니요. 메일과 일정은 따로입니다. '모든 사용자의 초대'로 되어 있으면 수락하지 않아도 일정이 올라가고, 메일을 지워도 남아서 때가 되면 울립니다. 그때는 수상한 메일이 아니라 **내 달력의 알림**으로 보입니다."),
    ("새별 님이 받은 파일은 실행되었나요? '예'와 '아니요' 가운데 고르세요.", ["아니요", "아니오", "실행되지 않았다", "실행 안 됨"], "단서 4에서 경고 뒤에 무엇을 골랐는지 보세요.", "아니요. 윈도우의 경고에서 '실행 안 함'을 골랐고, 설치된 프로그램도 그대로입니다. 파일은 아직 남아 있으니 열지 말고 처리해야 합니다. 비밀번호를 넣는 화면이 있었는지는 이 기록에 없어 새별 님에게 물어야 합니다."),
]
STORY = [("4월 13일 17:50", "라온 님의 이름을 적은 초대가 세 사람에게 옵니다. 수락하지 않았는데 달력에 올라갑니다."), ("18:07", "라온 님이 메일만 지웁니다."), ("4월 16일 09:55", "세 사람의 달력이 울립니다."), ("09:58", "새별 님이 라온 님이 부른 회의로 알고 링크를 엽니다."), ("10:00", "받은 파일을 윈도우가 막고, 새별 님이 실행하지 않습니다.")]
TODO = ["세 사람의 달력에서 일정을 **답을 보내지 않고** 지웁니다. '거절'을 누르면 쓰는 주소라는 것을 알려 줍니다.", "달력 설정의 '초대를 내 달력에 추가'를 '보낸 사람이 아는 사람일 때만'이나 '초대에 답했을 때'로 바꿉니다.", "ZoomUpdate.msi는 열지 말고, 해시를 적어 둔 뒤 백신으로 검사하고 지웁니다.", "새별 님이 그 화면에 비밀번호를 넣었는지 묻고, 넣었다면 비밀번호를 바꾸고 로그인된 기기를 모두 내보냅니다.",
        "회의 프로그램의 업데이트는 링크가 아니라 앱 안에서만 합니다.", "수상한 초대를 받으면 메일과 일정을 함께 지우고, 같은 초대를 받은 사람에게 알립니다."]
