"""윈도우 예약 작업 살펴보기: 내보낸 XML에서 숨긴 작업, 관리자 권한, 사용자 폴더의 프로그램, 권한으로 가린 작업을 찾는다."""

import io

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.task_tool import SAMPLES, is_tasks, look_tasks, make_task, read_tasks, sample_bad, sample_good

SHOP = "C:\\Users\\mina\\backup\\run.bat"


def told(text):
    looked = look_tasks(text)
    return [(f.severity, f.title) for f in looked.findings], looked


def test_sample_bad_finds_the_planted_ones():
    found, looked = told(sample_bad())
    titles = [t for _s, t in found]
    assert "숨긴 작업" in titles and "관리자 권한인데 사용자 폴더의 파일을 실행함" in titles
    assert "작업을 보지 못하게 권한으로 막음" not in titles
    assert any("-enc" in r[1] or "-w hidden" in r[1] for r in looked.rows)
    assert all("aQBlAHgA" not in f.title for f in looked.findings)


def test_sample_good_is_quiet_on_high_items():
    found, _looked = told(sample_good())
    assert [s for s, _t in found] and all(s == "낮음" for s, _t in found)


def test_microsoft_tasks_stay_quiet():
    text = make_task("\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", "%windir%\\system32\\defrag.exe", "-c", user="S-1-5-18", highest=True, hidden=True)
    found, _looked = told(text)
    assert all(s == "낮음" for s, _t in found)


def test_user_folder_as_admin_is_high():
    found, _looked = told(make_task("\\매장 백업", SHOP, user="S-1-5-18"))
    assert ("높음", "관리자 권한인데 사용자 폴더의 파일을 실행함") in found


def test_service_account_with_highest_is_not_admin():
    text = make_task("\\Svc", "C:\\Program Files\\svc\\a.exe", user="S-1-5-19", highest=True)
    _found, looked = told(text)
    assert not any(f.title == "관리자 권한으로 실행되는 작업" for f in looked.findings)


def test_disabled_task_is_low():
    text = make_task("\\Off", SHOP, user="S-1-5-18", highest=True).replace("<Enabled>true</Enabled></Settings>", "<Enabled>false</Enabled></Settings>")
    found, _looked = told(text)
    assert found and all(s == "낮음" for s, _t in found)


def test_hidden_setting_only_flags_non_microsoft():
    assert ("중간", "숨긴 작업") in told(make_task("\\Foo\\Bar", "C:\\Program Files\\a\\a.exe", hidden=True))[0]
    assert not any(t == "숨긴 작업" for _s, t in told(make_task("\\Microsoft\\X", "C:\\Program Files\\a\\a.exe", hidden=True))[0])


def test_denied_read_is_high():
    sd = "D:(D;;FR;;;BU)(A;;FA;;;SY)"
    found, _looked = told(make_task("\\Hidden", "C:\\Program Files\\a\\a.exe", user="S-1-5-18", descriptor=sd))
    assert ("높음", "작업을 보지 못하게 권한으로 막음") in found


def test_everyone_can_change_admin_task():
    sd = "D:(A;;FA;;;WD)(A;;FA;;;BA)"
    found, _looked = told(make_task("\\Open", "C:\\Program Files\\a\\a.exe", user="S-1-5-18", highest=True, descriptor=sd))
    assert ("중간", "관리자 권한의 작업을 누구나 시작하거나 바꿀 수 있음") in found


def test_password_saved_task_and_shared_path():
    found, looked = told(make_task("\\Saved", "\\\\nas\\share\\run.exe", user="DESKTOP\\mina", logon="Password"))
    titles = [t for _s, t in found]
    assert "비밀번호를 저장해 둔 작업" in titles and "관리자 권한으로 실행되는 작업" not in titles


def test_secret_in_command_is_covered():
    _found, looked = told(make_task("\\Keys", "C:\\Program Files\\a\\a.exe", arguments="--password hunter2hunter2", user="DESKTOP\\mina"))
    assert "hunter2hunter2" not in str(looked.findings) and "hunter2hunter2" not in str(looked.rows)


def test_comhandler_and_odd_names():
    xml = make_task("\\Com", "x", user="S-1-5-18").replace("<Exec><Command>x</Command></Exec>", "<ComHandler><ClassId>{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}</ClassId></ComHandler>")
    assert ("중간", "프로그램 이름 대신 번호만 적힘") in told(xml)[0]
    odd = make_task("\\OneDrive\u200b Sync", "C:\\Program Files\\a\\a.exe")
    assert ("높음", "작업의 이름에 보이지 않는 글자가 있음") in told(odd)[0]


def test_broken_and_many_tasks():
    text = sample_good() + "<Task><Actions>"  # 잘린 작업
    tasks, broken, more = read_tasks(text)
    assert len(tasks) == 3 and broken == 1 and not more
    assert any("읽지 못했습니다" in n for n in look_tasks(text).notes)
    assert look_tasks("") is None


def test_ampersand_in_command_must_be_escaped():
    good = make_task("\\Raw", "cmd.exe", arguments="/c a 2>&1", user="S-1-5-18")
    assert "2&gt;&amp;1" in good and look_tasks(good) is not None
    assert look_tasks(good.replace("2&gt;&amp;1", "2>&1")) is None  # 잘못된 XML은 읽지 않는다


def test_routing_and_page():
    for text in (sample_bad(), sample_good()):
        assert is_tasks(text) and tool_for_text(text) == "task_tool"
        assert tool_for_file("tasks.xml", text.encode("utf-16")) == "task_tool" or tool_for_file("tasks.xml", text.encode("utf-8")) == "task_tool"
    assert not is_tasks("<html><body>예약</body></html>") and tool_for_text("") == ""
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/tasks").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/tasks", data={"csrf_token": token, "sample": "bad"}).get_data(as_text=True)
    assert "확인할 것" in page and "숨긴 작업" in page and "Get-ScheduledTask" in page
    page = client.post("/tools/tasks", data={"csrf_token": token, "file": (io.BytesIO(sample_good().encode("utf-8")), "t.xml")}, content_type="multipart/form-data").get_data(as_text=True)
    assert "작업" in page and "GoogleUpdater" in page
    page = client.post("/tools/tasks", data={"csrf_token": token, "text": "hello"}).get_data(as_text=True)
    assert "찾지 못했습니다" in page


@pytest.mark.parametrize("name", list(SAMPLES))
def test_samples_are_strings(name):
    assert isinstance(SAMPLES[name][1](), str)


def test_only_a_denied_read_hides_a_task():
    title = "작업을 보지 못하게 권한으로 막음"

    def told(rule):
        return title in {f.title for f in look_tasks(make_task("\\x", "C:\\Windows\\System32\\a.exe", descriptor=f"D:{rule}(A;;FA;;;SY)")).findings}

    # 윈도우의 Property Definition Sync는 지우기만 거부한다
    assert not told("(D;;SD;;;AU)") and not told("(D;;0x10000;;;AU)") and not told("(D;IO;FA;;;AU)")
    for what in ("FA", "GA", "FR", "GR", "SDRC", "0x1", "0x80000000", "0x1f01ff"):
        assert told(f"(D;;{what};;;BA)"), what
