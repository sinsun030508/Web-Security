"""사고 조사 연습의 일흔한 번째 사건: 링크를 검사하는 프로그램이 삭제 링크까지 모두 열었다. 지우는 일을 GET으로 만들어 둔 탓이고, 그 이야기를 읽은 회원은 그림 하나로 같은 일을 했다."""

REPORT = """\
2028-07-17 11:20  요리 모임 사이트, 운영자 하린
  "일요일 아침에 보니 요리법이 하나도 없었어요. 백업으로 되살렸는데, 오늘 오전에 또 하나가 사라졌습니다.
   지난번에 지운 기록은 모두 제 계정이래요. 일요일 새벽 3시에는 자고 있었습니다.
   비밀번호를 바꾸고 2단계 인증도 켰는데, 그 뒤에도 하나가 지워졌어요.
   지우기 단추를 누르면 '정말 지울까요?'라고 묻는 창이 꼭 뜨는데, 저는 그 창을 본 적이 없습니다."

사이트를 돌보는 도윤
  "깨진 링크를 찾아 주는 프로그램이 일요일 새벽마다 돌아요. 몇 달째 아무 일도 없었습니다.
   금요일에 회원만 보는 글도 검사하려고 하린 님의 로그인 쿠키를 넣어 준 것 말고는 바꾼 것이 없어요."

게시판의 공지 (2028-07-16 18:05, 하린)
  "링크 검사 프로그램이 /admin/recipes/번호/delete 를 열어서 요리법이 지워졌습니다. 모두 되살렸고, 프로그램은 껐습니다."
"""
ACCESS = """\
# 웹 서버의 기록에서 삭제 주소만 뽑음 (한국 시각. 앞의 IP, 시각, 요청, 상태, 어디서 왔나, 프로그램)
10.0.0.5        07-16 03:00:41  GET /admin/recipes                200   -                                     LinkCheck/3.2
10.0.0.5        07-16 03:00:42  GET /admin/recipes/1/delete       302   https://cook.example/admin/recipes    LinkCheck/3.2
10.0.0.5        07-16 03:00:42  GET /admin/recipes/2/delete       302   https://cook.example/admin/recipes    LinkCheck/3.2
10.0.0.5        07-16 03:00:43  GET /admin/recipes/3/delete       302   https://cook.example/admin/recipes    LinkCheck/3.2
                (같은 모양으로 214줄)
203.0.113.24    07-17 10:12:08  GET /recipes/88                   200   https://cook.example/                 Chrome (하린의 PC)
203.0.113.24    07-17 10:12:09  GET /admin/recipes/57/delete      302   https://cook.example/recipes/88       Chrome (하린의 PC)

# 지난 일요일 (07-09)
10.0.0.5        07-09 03:00:39  GET /admin/recipes                302   -                                     LinkCheck/3.2
10.0.0.5        07-09 03:00:39  GET /login                        200   -                                     LinkCheck/3.2
"""
COMMENTS = """\
# 요리법 88번 '여름 오이냉국'에 달린 댓글 (데이터베이스에서 그대로)
번호   쓴 때              회원     내용
2210   07-15 12:40       bomi     얼음을 넣으니 더 맛있어요!
2231   07-16 21:33       nabi77   사진 올려요 <img src="/admin/recipes/57/delete" alt="오이냉국">
2232   07-16 21:50       jun      사진이 안 보여요

# 요리법 57번 '들기름 막국수'를 쓴 회원: mari
# 7월 요리 대회: 1위 mari(57번), 2위 nabi77(91번)
"""
CODE = '''\
import nh3
from flask import Flask, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from cook import db, only_admin

app = Flask(__name__)
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax")


@app.get("/admin/recipes")
@login_required
@only_admin
def recipes():
    return render_template("admin/recipes.html", rows=db.execute("SELECT id, title FROM recipes").fetchall())


@app.get("/admin/recipes/<int:number>/delete")
@login_required
@only_admin
def remove(number):
    db.execute("DELETE FROM recipes WHERE id = ?", (number,))
    db.commit()
    return redirect(url_for("recipes"))


@app.post("/recipes/<int:number>/comments")
@login_required
def comment(number):
    text = nh3.clean(request.form["text"], tags={"b", "i", "img"}, attributes={"img": {"src", "alt"}})
    db.execute("INSERT INTO comments (recipe, member, body) VALUES (?, ?, ?)", (number, current_user.id, text))
    db.commit()
    return redirect(f"/recipes/{number}")


# templates/admin/recipes.html 의 지우기 단추
#   <a href="/admin/recipes/{{ r.id }}/delete" onclick="return confirm('정말 지울까요?')">지우기</a>
'''
CLUES = [
    ("단서 1. 두 사람의 말과 공지", "운영자와 사이트를 돌보는 사람에게 들은 것, 그리고 일요일 저녁에 올린 공지입니다.", REPORT, ""),
    ("단서 2. 웹 서버의 기록", "삭제 주소가 열린 때의 앞뒤입니다. 302는 '다른 곳으로 가라'는 답입니다. 10.0.0.5는 사이트가 도는 서버입니다.", ACCESS, ""),
    ("단서 3. 요리법 88번의 댓글", "월요일 오전에 운영자가 열어 본 글입니다.", COMMENTS, ""),
    ("단서 4. 사이트의 코드", "요리법을 지우고 댓글을 받는 부분입니다.", CODE, "code_checker"),
]
QUESTIONS = [
    ("일요일 새벽에 요리법을 지운 프로그램의 이름은?", ["LinkCheck", "LinkCheck/3.2", "링크 검사 프로그램"], "단서 2의 맨 오른쪽 칸을 보세요.", "들어온 사람은 없었습니다. 화면에 있는 링크를 하나씩 열어 보는 프로그램이 '지우기' 링크도 똑같이 열었습니다."),
    ("그 프로그램은 몇 달째 돌았습니다. 이번에 처음 지워진 것은 금요일에 무엇을 넣어 주었기 때문인가요?", ["쿠키", "로그인 쿠키", "하린의 쿠키", "cookie"], "지난 일요일(07-09)에는 /admin/recipes 의 답이 302였고, 바로 /login 으로 갔습니다.", "로그인이 없을 때는 관리 화면이 막아 주었습니다. 관리자의 쿠키를 받은 순간부터 이 프로그램은 관리자였습니다. 자동으로 도는 프로그램에는 읽기만 되는 계정을 따로 주어야 합니다."),
    ("'정말 지울까요?' 창이 막지 못한 까닭입니다. 그 창은 어디에서 뜨나요? (브라우저/서버)", ["브라우저", "browser"], "단서 4의 맨 아래에 있는 `onclick`을 보세요.", "묻는 창은 화면의 단추를 눌렀을 때만 뜹니다. 주소를 바로 여는 프로그램이나 그림은 이 창을 만나지 않습니다. 확인은 서버가 해야 합니다."),
    ("월요일 10:12에 57번을 지우게 한 댓글을 쓴 회원은?", ["nabi77"], "10:12:09의 요청은 어느 글에서 왔나요? 그 글의 댓글을 보세요.", "공지에 삭제 주소가 그대로 적혀 있었고, 세 시간 반 뒤에 그 주소를 그림으로 넣은 댓글이 달렸습니다. 하린 님이 글을 열자 브라우저가 그림을 받으려고 그 주소를 열었습니다. 다만 그 계정을 정말 본인이 썼는지는 이 기록만으로는 알 수 없습니다."),
    ("비밀번호를 바꾸고 2단계 인증을 켠 것이 월요일의 삭제를 막을 수 있었나요? (예/아니오)", ["아니오", "아니요", "아니", "no"], "월요일의 요청을 보낸 것은 누구의 브라우저였나요?", "요청은 제대로 로그인한 하린 님의 브라우저가 보냈습니다. `SameSite=Lax`도 소용이 없습니다. 같은 사이트의 글에서 나간 요청이기 때문입니다."),
    ("단서 4에서 고쳐야 할, 지우는 일을 하는 줄의 번호는?", ["22", "22행"], "주소를 받는 줄이 `app.get`인데 값을 바꾸는 함수가 있습니다.", "지우기를 POST로 바꾸고 CSRF 토큰을 확인하면, 링크 검사도 그림도 아무것도 지우지 못합니다. 둘 다 GET만 보내기 때문입니다. 댓글에 그림을 넣게 하는 것은 그대로 두어도 되지만, 올린 파일의 주소만 받는 편이 낫습니다."),
]
STORY = [("몇 달 동안", "링크 검사 프로그램이 로그인 없이 돕니다. 관리 화면은 열지 못해 아무 일도 없습니다."), ("7월 14일 금요일", "회원만 보는 글도 검사하려고 관리자의 쿠키를 넣어 줍니다."), ("7월 16일 03:00", "프로그램이 관리 화면의 링크를 차례로 열어 요리법 214개를 지웁니다."),
         ("18:05", "운영자가 요리법을 되살리고, 삭제 주소를 그대로 적은 공지를 올립니다. 코드는 고치지 않습니다."), ("21:33", "대회 2위인 회원의 계정으로, 1위 요리법의 삭제 주소를 그림으로 넣은 댓글이 달립니다."), ("7월 17일 10:12", "운영자가 그 글을 엽니다. 브라우저가 그림을 받으려다 57번을 지웁니다.")]
TODO = ["지우기, 바꾸기, 돈이 나가는 일은 모두 POST로 바꾸고 CSRF 토큰을 확인합니다. GET 주소에서는 확인 화면만 보여 줍니다.", "다른 GET 주소에도 값을 바꾸는 일이 있는지 코드 전체를 살펴봅니다.", "고칠 때까지 공지에서 주소를 지우고, 2231번 댓글은 증거로 옮겨 둔 뒤 화면에서 내립니다. 57번을 백업에서 되살립니다.",
        "자동으로 도는 프로그램에는 사람의 쿠키 대신 읽기만 되는 계정을 줍니다. 넣어 준 쿠키는 로그아웃으로 없앱니다.", "바로 지우지 말고 '지운 때'만 적어 두면 며칠 안에는 백업 없이도 되살릴 수 있습니다.", "아주 중요한 일은 비밀번호나 인증 번호를 다시 묻습니다."]
