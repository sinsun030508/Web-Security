"""달력 초대 살펴보기와, 달력 파일을 글로 이어 붙이는 코드 찾기."""

from datetime import datetime, timedelta

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study119 import INVITE
from lab.code_base import HELP
from lab.code_check import check_code
from lab.ics_read import known_offset, offset_in, read_ics, read_length, when_of, zones_of
from lab.ics_tool import SAMPLE_MEET, SAMPLE_PAY, look_invite, say_rule
from lab.mail_check import read_mail


def made(*rows, method="REQUEST"):
    return "\r\n".join(["BEGIN:VCALENDAR", "VERSION:2.0", f"METHOD:{method}", "BEGIN:VEVENT", "UID:1", *rows, "END:VEVENT", "END:VCALENDAR", ""])


def titles(text):
    return {f.title: f.severity for f in look_invite(text).findings}


def test_samples():
    assert titles(SAMPLE_PAY) == {"부른 사람의 이름은 유명한 곳인데 주소가 다름": "높음", "전화를 걸게 하는 결제 안내": "높음"}
    got = titles(SAMPLE_MEET)
    assert got["보이는 주소와 진짜 주소가 다름"] == got["회의 프로그램의 이름을 내세운 다른 주소"] == "높음"
    assert got["메일을 보낸 곳과 부른 사람이 다름"] == "중간"


def test_normal_invites_are_quiet():
    assert titles(made("SUMMARY:주간 회의", "ORGANIZER;CN=다온:mailto:daon@company.example", "DTSTART:20290416T010000Z", "RRULE:FREQ=WEEKLY",
                       "DESCRIPTION:Join Zoom Meeting: https://company.zoom.us/j/99512345678?pwd=abc\\n결제 모듈 이야기", "URL:https://company.zoom.us/j/99512345678")) == {}
    # 구글 달력과 아웃룩은 주소를 자기 주소로 감싼다
    assert titles(made("DESCRIPTION:<a href=\"https://www.google.com/url?q=https%3A%2F%2Fwww.library.example%2Fa&sa=D\">www.library.example</a>")) == {}


@pytest.mark.parametrize("rows, title, severity", [
    (["ORGANIZER;CN=\"ceo@bank.example\":mailto:x@other.example"], "부른 사람의 이름에 다른 메일 주소가 적혀 있음", "높음"),
    (["ORGANIZER;CN=다온;SENT-BY=\"mailto:a@other.example\":mailto:daon@company.example"], "부른 사람과 실제로 보낸 사람이 다름", "중간"),
    (["DESCRIPTION:a https://one.example/", "X-ALT-DESC;FMTTYPE=text/html:<a href=\"https://two.example/\">열기</a>"], "프로그램마다 다른 링크를 보여 줌", "중간"),
    (["SUMMARY:도메인 만료 안내", "URL:https://renew.example/"], "겁을 주는 말과 링크가 함께 있음", "중간"),
    (["BEGIN:VALARM", "ACTION:PROCEDURE", "ATTACH:file:///c:/run.exe", "END:VALARM"], "알림 때 프로그램을 실행하라고 적혀 있음", "높음"),
    (["BEGIN:VALARM", "ACTION:AUDIO", "ATTACH;VALUE=URI:file://files.example/ding.wav", "END:VALARM"], "알림 소리를 남의 파일 서버에서 가져옴", "높음"),
    (["ATTACH;VALUE=BINARY;ENCODING=BASE64;X-FILENAME=\"../../a.txt\":YWJj"], "첨부 파일의 이름이 다른 폴더를 가리킴", "높음"),
    (["ATTACH;VALUE=BINARY;ENCODING=BASE64;X-FILENAME=\"안건.pdf.exe\":TVqQAAMAAAAEAAAA"], "문서로 위장한 실행 파일", "높음"),
    (["SUMMARY:요가", "SUMMARY:다른 것"], "한 번만 적어야 하는 칸이 두 번 있음", "중간"),
    (["DTSTART:20290416T010000Z", "RRULE:FREQ=MINUTELY"], "쉬지 않고 되풀이되는 일정", "중간"),
    (["DTSTART:20290416T100000", "ATTENDEE:mailto:a@b.example"], "어느 나라 시각인지 적혀 있지 않음", "낮음"),
    (["URL:https://calendar.google.com/calendar/ical/a%40b.example/private-0123456789abcdef/basic.ics"], "아는 사람은 누구나 보는 달력 주소가 들어 있음", "중간"),
    ([f"ATTENDEE:mailto:p{i}@b.example" for i in range(12)], "함께 부른 사람의 주소가 모두 보임", "낮음"),
])
def test_finds(rows, title, severity):
    assert titles(made(*rows)).get(title) == severity


def test_secrets_and_people_are_covered():
    looked = look_invite(made("DESCRIPTION:https://a.example/j?pwd=hunter2secret&x=1 https://calendar.google.com/calendar/ical/me/private-0123456789abcdef/basic.ics", "ATTENDEE;CN=가람:mailto:garam.kim@b.example"))
    shown = str(looked)
    assert "hunter2secret" not in shown and "0123456789abcdef" not in shown and "garam.kim" not in shown


def test_times():
    looked = look_invite(INVITE)
    assert any(name == "때" and value.startswith("2029-04-16 10:00 한국 시각") for name, value in looked.events[0])
    cal = read_ics(INVITE)[0][0]
    zone = zones_of(cal)["America/New_York"]
    assert offset_in(zone, datetime(2029, 1, 5)) == timedelta(hours=-5) and offset_in(zone, datetime(2029, 7, 5)) == timedelta(hours=-4)
    assert offset_in(zone, datetime(2029, 3, 11, 1)) == timedelta(hours=-5) and offset_in(zone, datetime(2029, 3, 11, 3)) == timedelta(hours=-4)
    assert known_offset("Korea Standard Time", datetime(2029, 1, 1)) == timedelta(hours=9)
    # 이름은 서울인데 설명은 다른 차이
    wrong = made("DTSTART;TZID=Asia/Seoul:20290416T100000").replace("BEGIN:VEVENT", "BEGIN:VTIMEZONE\r\nTZID:Asia/Seoul\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0800\r\nTZOFFSETTO:+0800\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT")
    assert titles(wrong) == {"시간대의 이름과 설명이 다름": "낮음"}


def test_reading():
    cals, bad = read_ics("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY;X=\"a:b;c\":긴 \r\n 제목\\, 둘\\n셋\r\nDTSTART:20290230T100000Z\r\n이상한 줄\r\nEND:VEVENT\r\nEND:VCALENDAR")
    event = cals[0].parts[0]
    assert event.text("SUMMARY") == "긴 제목, 둘\n셋" and event.get("SUMMARY").params == {"X": "a:b;c"} and bad == 1
    assert when_of(event.get("DTSTART"), {}) is None
    assert read_length("-P1DT2H") == -timedelta(days=1, hours=2) and read_length("P") is None
    assert say_rule("FREQ=WEEKLY;INTERVAL=2;COUNT=5") == "2주마다, 5번"
    with pytest.raises(ValueError):
        look_invite("그냥 글")
    with pytest.raises(ValueError):
        read_ics("BEGIN:VEVENT\n" * 50)


def test_routes():
    assert tool_for_text(SAMPLE_PAY) == "ics_tool" and tool_for_file("초대.ics", SAMPLE_PAY.encode()) == "ics_tool"
    assert tool_for_text(SAMPLE_MEET) == "mail_check"
    assert "달력 초대가 들어 있음" in [i.title for i in read_mail(SAMPLE_MEET.encode()).issues]
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/invite").status_code == 200
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    for sample in ("pay", "meet"):
        assert "sev-높음" in client.post("/tools/invite", data={"csrf_token": "t", "sample": sample}).text


@pytest.mark.parametrize("lang, row", [
    ("python", 'rows = ["BEGIN:VEVENT", f"SUMMARY:{title}"]'), ("python", 'text = "BEGIN:VEVENT\\nSUMMARY:%s" % title'), ("js", "const t = `BEGIN:VEVENT\\r\\nSUMMARY:${event.title}\\r\\n`;"),
    ("php", '$t = "BEGIN:VEVENT\\r\\nDESCRIPTION:" . $row["memo"] . "\\r\\n";'), ("java", 'out.append("BEGIN:VEVENT\\r\\nSUMMARY:").append(lesson.title());'), ("kotlin", 'val t = "BEGIN:VEVENT\\r\\nLOCATION:$place\\r\\n"'),
    ("cs", 'sb.Append($"BEGIN:VEVENT\\r\\nDESCRIPTION:{evt.Description}\\r\\n");'), ("ruby", 't = "BEGIN:VEVENT\\r\\nSUMMARY:#{event.title}\\r\\n"'), ("go", 't := "BEGIN:VEVENT\\r\\nSUMMARY:" + title + "\\r\\n"')])
def test_code(lang, row):
    assert "icsline" in [i.key for i in check_code(row, lang=lang).issues]


@pytest.mark.parametrize("lang, row", [
    ("python", 'rows = ["BEGIN:VEVENT", f"SUMMARY:{escape(title)}"]'), ("python", 'title = title.replace("\\n", "\\\\n")\nrows = ["BEGIN:VEVENT", f"SUMMARY:{title}"]'), ("js", "const t = `BEGIN:VEVENT\\r\\nSUMMARY:연습\\r\\n`;"),
    ("js", "const a = `SUMMARY:${title}`;"), ("go", 't := "BEGIN:VEVENT\\r\\nSUMMARY:" + "연습"')])
def test_code_quiet(lang, row):
    assert "icsline" not in [i.key for i in check_code(row, lang=lang).issues]


def test_help_examples_are_quiet():
    for lang, good in HELP["icsline"][4].items():
        assert "icsline" not in [i.key for i in check_code(good, lang=lang).issues]


def test_stored_random():
    code = 'using System;\nvar random = new Random();\nvar token = random.Next(100000, 999999).ToString();\nvar side = random.Next(1, 7);\n'
    assert [i.line for i in check_code(code, lang="cs").issues if i.key == "token"] == [3]
