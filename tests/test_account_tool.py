"""계정 목록 살펴보기: 여러 곳에서 받은 목록의 칸을 알아보는지, 이름과 비밀번호를 가리는지."""

import io
import time
from datetime import date

from lab.account_tool import SAMPLES, look_accounts
from lab.any_tool import tool_for_file, tool_for_text
from tests.test_code_check import client, send  # noqa: F401

DAY = date(2026, 12, 26)
GOOGLE = """First Name [Required],Last Name [Required],Email Address [Required],Password [Required],Status [READ ONLY],Last Sign In [READ ONLY],2sv Enrolled [READ ONLY]
A,Kim,kim@a.example,****,Active,2026/12/01 10:00:00,True
B,Lee,lee@a.example,****,Suspended,Never logged in,False
C,Park,park@a.example,****,Active,Never logged in,False
"""


def found(text, **more):
    return {i.title: [w[0] for w in i.who] for i in look_accounts(text, today=DAY, **more).issues}


def test_team_list():
    issues = found(SAMPLES["team"][1])
    assert issues["관리자의 메일이 회사 도메인이 아님"] == issues["관리자가 90일 넘게 로그인하지 않음"] == [4]
    assert issues["관리자가 2단계 인증을 쓰지 않음"] == [3, 4] and issues["만들고 한 번도 로그인하지 않음"] == [7]
    assert 8 not in sum(issues.values(), [])  # 퇴사한 계정은 이미 멈췄다


def test_aws_report():
    issues = found(SAMPLES["aws"][1])
    assert issues["주인 계정(root)의 접근 키가 켜져 있음"] == [2] and issues["90일 넘게 쓰지 않은 접근 키"] == [4]
    assert issues["2단계 인증을 쓰지 않음"] == [5]  # 화면으로 로그인하지 못하는 deploy는 빠진다


def test_other_shapes():
    assert found(GOOGLE) == {"2단계 인증을 쓰지 않음": [4], "만들고 한 번도 로그인하지 않음": [4]}
    assert look_accounts(GOOGLE, DAY).missing == ["권한"]
    table = "| email | role | last_login | password |\n|---|---|---|---|\n| a@x.example | admin | 12/31/2025 | {} |\n| b@x.example | user | 2026-12-02 | $2b$12$abcdefghijklmnop |"
    looked = look_accounts(table.format("hunter2"), DAY)
    assert {i.title for i in looked.issues} == {"목록에 비밀번호가 그대로 있음", "관리자가 90일 넘게 로그인하지 않음"} and "hunter2" not in str([i.who for i in looked.issues])
    assert "목록에 비밀번호가 그대로 있음" not in found(table.format("true"))
    assert "메일이 회사 도메인이 아님" in found("email,name,mfa\na@x.example,a,true\nb@x.example,b,true", domain="y.example")
    assert found("email,name,mfa\na@x.example,a,true\nb@mail.x.example,b,on\nc@x.example,c,1") == {}
    newer = look_accounts("email,role,last login\na@x.example,admin,2027-05-01\nb@x.example,admin,2027-01-01", DAY)
    assert newer.today == date(2027, 5, 1) and [w[0] for w in newer.issues[0].who] == [3]


def test_not_a_list():
    for text in ("", "hello", "id,name\n1,a", "email,role,last login", "a,b,c\n1,2,3", '"' * 3000, "SELECT id, name, email FROM users"):
        assert look_accounts(text, DAY) is None
    assert all(tool_for_text(text) == "account_tool" for _n, text in SAMPLES.values())
    assert tool_for_file("users.csv", GOOGLE.encode()) == "account_tool" and tool_for_file("sales.csv", b"day,item,count\n1,a,2") == "file_tool"


def test_quick():
    for text in ("email,role,last login\n" + "a@b.c,,\n" * 100_000, "a@" * 400_000, ("a." * 2000 + ",") * 200, "last sign in " * 60_000, "email,role,mfa\n" + "@" * 900_000):
        began = time.monotonic()
        look_accounts(text, DAY)
        assert time.monotonic() - began < 3


def test_screen(client):  # noqa: F811
    page = send(client, "/tools/accounts", sample="team").text
    assert "확인할 것 6가지" in page and "j***@old-shop.example" in page and "2026-12-26 기준" in page
    korean = "메일,이름,권한,마지막 로그인\nkim@a.example,김하나,관리자,2020-01-01\n".encode("cp949")
    page = send(client, "/tools/accounts", file=(io.BytesIO(korean), "a.csv"), day="2020-02-01").text
    assert "계정 1개를" in page and "김하나" not in page and "kim@" not in page
    assert "읽지 못했습니다" in send(client, "/tools/accounts", text="x").text
