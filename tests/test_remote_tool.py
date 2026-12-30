"""원격으로 들어온 흔적 살펴보기, 남의 방에 확인 없이 들어가게 하는 코드 검사."""

import io

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study133 import ANYDESK, DESKTOP
from lab.code_base import HELP
from lab.code_check import check_code
from lab.remote_tool import SAMPLES, is_remote, look_remote, place
from lab.sent import decoded


def told(text):
    looked = look_remote(text)
    return [(f.severity, f.title) for f in looked.findings], looked


def test_night_password_and_files():
    found, looked = told(SAMPLES["anydesk"][1])
    assert found == [("높음", "밤에 비밀번호만으로 들어옴"), ("중간", "거절했던 번호가 뒤에 들어옴"), ("중간", "이 컴퓨터에서 상대에게 나간 파일"), ("낮음", "들어온 적이 있는 상대 2곳")]
    assert looked.rows[0][:4] == ("2026-12-10 02:41", "애니데스크", "903117482", "정해 둔 비밀번호로")  # 세계 표준시 17:41


def test_day_visits_are_quiet():
    found, _looked = told("Incoming 2026-12-01, 06:32 User 118224765 118224765\n")
    assert found == [("낮음", "들어온 적이 있는 상대 1곳")]
    assert told("Incoming 2026-12-01, 06:32 Token office@ad 118224765\n")[0][0] == ("중간", "앞에 사람이 없어도 들어올 수 있게 되어 있음")
    only = told("Incoming 2026-12-01, 06:32 REJECTED 118224765 118224765\n")[0]
    assert only == [("낮음", "거절한 접속")]


def test_file_without_mark():
    # 애니데스크는 표시(BOM) 없는 UTF-16으로 적는다
    row = "Clipboard\t\t2025-01-01, 13:37\tstart  \tdownload\t'help.exe' (~0 B out of 4.20 MiB)\nClipboard\t\t2025-01-01, 13:37\tfinish\tdownload\t'help.exe' (~4.20 MiB out of 4.20 MiB)\n"
    data = row.encode("utf-16-le")
    assert decoded(data) == row and decoded("가나다라마바사".encode()) == "가나다라마바사" and decoded(b"") == ""
    assert told(row)[0] == [("높음", "상대가 이 컴퓨터에 넣은 파일: 실행 파일이 있음")]
    assert tool_for_file("file_transfer_trace.txt", data) == "remote_tool"
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/remote").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/remote", data={"csrf_token": token, "file": (io.BytesIO(data), "file_transfer_trace.txt")}, content_type="multipart/form-data").get_data(as_text=True)
    assert "help.exe" in page and "실행 파일이 있음" in page


def test_detailed_trace_only_says_someone_asked():
    text = """\
   info 2022-08-24 00:11:24.676       lsvc   2324   2328   20                anynet.any_socket - Logged in from 203.0.113.9:59562 on relay 30eb2fb5.
   info 2022-08-24 00:11:25.627       back   2472   2496                      app.backend_session - Incoming session request: gh0st (462253849)
   info 2022-08-24 00:20:25.627       back   2472   2496                      app.backend_session - Incoming session request: later (462253850)
"""
    found, looked = told(text)
    assert found == [("낮음", "들어오려고 한 상대 2곳")]
    assert [r[4] for r in looked.rows] == ["", "203.0.113.9"] and "connection_trace.txt" in looked.notes[-1]


def test_teamviewer():
    found, looked = told(SAMPLES["teamviewer"][1])
    assert found[0] == ("중간", "밤에 들어온 원격 접속") and looked.rows[0][5] == "1시간 41분"
    spaced = "1025538549      mechant_host  22-08-2022 14:50:52     22-08-2022 14:51:09     lab     RemoteControl {C2CC2F16-D1F4-4547-9928-EE63891D4CC0}"
    assert told(spaced)[1].rows[0][:3] == ("2022-08-22 23:50", "팀뷰어", "mechant_host (1025538549)")


def test_desktop():
    found, looked = told(SAMPLES["desktop"][1])
    assert found == [("높음", "이 컴퓨터 안에서 온 것으로 적힌 원격 데스크톱"), ("중간", "끊어 둔 화면에 다른 곳에서 다시 들어옴"), ("중간", "인터넷에서 원격 데스크톱에 닿은 접속 3번, 로그인은 없음")]
    head = "Time,Id,User,Ip,Session\n"
    assert told(head + "2026-12-14T09:01:14+09:00,1149,A,203.0.113.4,\n2026-12-14T09:01:15+09:00,21,A,203.0.113.4,2\n")[0] == [("높음", "인터넷에서 원격 데스크톱으로 들어옴")]
    assert told(head + "2026-12-14T09:01:15+09:00,21,A,로컬,1\n2026-12-14T09:05:15+09:00,21,B,192.168.0.3,2\n")[0] == []
    assert [place(x) for x in ("127.0.0.1", "::%16777216", "8.8.8.8", "10.1.1.1", "LOCAL", "")] == ["loop", "loop", "public", "private", "", ""]


def test_routing():
    for text in (*(s[1] for s in SAMPLES.values()), ANYDESK, DESKTOP):
        assert is_remote(text) and tool_for_text(text) == "remote_tool"
    for text in ("", "Incoming mail", "Time,Id,User,By,Ip,Type,Status,Member,Sid\n", "2024/12/31 01:02:03.200  1234  5678 G1   hello"):
        assert not is_remote(text)


BAD = {
    "js": 'const { Server } = require("socket.io");\nio.on("connection", (socket) => {\n  socket.on("watch", ({ orderId }) => {\n    if (!orderId) return;\n    socket.join(`order:${orderId}`);\n  });\n});\n',
    "python": 'from flask_socketio import SocketIO, join_room\n\n@socketio.on("watch")\ndef watch(data):\n    join_room("user_" + str(data["user_id"]))\n',
    "cs": 'public class OrderHub : Hub\n{\n    public Task Watch(string userId) => Groups.AddToGroupAsync(Context.ConnectionId, userId);\n}\n',
    "ruby": 'class OrderChannel < ApplicationCable::Channel\n  def subscribed\n    stream_from "orders_#{params[:order_id]}"\n  end\nend\n',
    "php": "<?php\nBroadcast::channel('orders.{id}', function ($user, $id) {\n    return true;\n});\n",
}


def hits(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "roomjoin"]


def test_rooms_joined_without_a_check():
    assert {lang: hits(code, lang) for lang, code in BAD.items()} == {"js": [5], "python": [5], "cs": [3], "ruby": [3], "php": [2]}


def test_checked_or_open_rooms():
    assert hits(BAD["js"].replace("if (!orderId) return;", "if (!(await mine(socket.data.userId, orderId))) return;"), "js") == []
    assert hits(BAD["js"].replace("order:${orderId}", "user:${socket.data.userId}"), "js") == []
    assert hits(BAD["js"].replace("orderId", "room").replace("order:", "room:"), "js") == []
    assert hits(BAD["ruby"].replace("params[:order_id]", "current_user.id"), "ruby") == []
    assert hits("<?php\nBroadcast::channel('orders.{id}', function ($user, $id) {\n    return $user->id === (int) $id;\n});\n", "php") == []
    assert hits("<?php\nBroadcast::channel('news', fn () => true);\n", "php") == []
    for lang, good in HELP["roomjoin"][4].items():
        assert hits(good, lang) == []
