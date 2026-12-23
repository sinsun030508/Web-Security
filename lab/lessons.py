"""각 실습 페이지에 보여 줄 코드와 해설.

코드에서 `marks`에 적힌 줄(1부터 셈)은 화면에서 강조되고, 같은 순서의 해설 번호가 붙는다.
강조된 줄은 실제 코드에 있는 줄과 같아야 한다(tests/test_lab.py에서 확인).
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Snippet:
    file: str
    code: str
    marks: dict[int, str]  # 줄 번호 -> 해설

    def lines(self):
        """(줄 번호, 코드, 해설 번호 또는 None) 목록."""
        order = {line: i for i, line in enumerate(self.marks, start=1)}
        return [(n, text, order.get(n)) for n, text in enumerate(self.code.splitlines(), start=1)]


@dataclass(frozen=True)
class Lesson:
    summary: str
    vulnerable: Snippet
    flow: list[str]
    fixed: Snippet


LOGIN = Lesson(
    summary="사용자가 입력한 글자가 '값'이 아니라 'SQL 명령의 일부'로 실행되는 것이 문제입니다.",
    vulnerable=Snippet(
        file="lab/app.py",
        code="""\
username = request.form.get("username", "")
password = request.form.get("password", "")
sql = (
    "SELECT username FROM users_plain "
    f"WHERE username = '{username}' AND password = '{password}'"
)
try:
    rows = query(sql)
    user = rows[0]["username"] if rows else None
except (sqlite3.Error, sqlite3.Warning) as exc:
    error = str(exc)""",
        marks={
            5: "**문제가 시작되는 곳입니다.** 입력값을 따옴표 사이에 그대로 끼워 넣습니다. "
            "입력값에 `'`가 들어 있으면 거기서 문자열이 끝나고, 그 뒤의 글자는 SQL 명령이 됩니다.",
            8: "DB는 완성된 문장만 받으므로, 어디까지가 개발자가 쓴 코드이고 어디부터가 입력값인지 구분하지 못합니다.",
            9: "결과가 한 줄이라도 있으면 로그인시킵니다. 비밀번호가 맞았는지는 따로 확인하지 않습니다.",
            11: "DB 오류를 화면에 그대로 보여 줍니다. 공격자는 이 오류를 보고 SQL 구조를 짐작할 수 있습니다.",
        },
    ),
    flow=[
        "아이디에 `admin' --`를 넣습니다.",
        "SQL이 `WHERE username = 'admin' --' AND password = '...'`로 완성됩니다.",
        "`'`가 아이디 문자열을 닫고, `--`는 그 뒤를 모두 주석으로 만듭니다.",
        "DB가 실제로 실행하는 조건은 `WHERE username = 'admin'`뿐입니다. 비밀번호 검사가 사라져 관리자로 로그인됩니다.",
    ],
    fixed=Snippet(
        file="lab/app.py",
        code="""\
sql = "SELECT username, password_hash FROM users_hashed WHERE username = ?"
rows = query(sql, (username,))
stored = rows[0]["password_hash"] if rows else DUMMY_HASH
if check_password_hash(stored, password) and rows:
    user = rows[0]["username"]""",
        marks={
            1: "입력값이 들어갈 자리를 `?`로 비워 둡니다. SQL 문장의 구조가 여기서 확정됩니다.",
            2: "입력값은 문장과 따로 전달됩니다. `admin' --`를 넣어도 '이름이 `admin' --`인 사용자'를 찾을 뿐입니다.",
            4: "비밀번호는 SQL 조건이 아니라 해시 비교로 확인합니다. DB가 유출되어도 원래 비밀번호가 바로 드러나지 않습니다.",
        },
    ),
)

SEARCH = Lesson(
    summary="사용자가 입력한 글자를 브라우저가 '글자'가 아니라 'HTML 코드'로 읽는 것이 문제입니다.",
    vulnerable=Snippet(
        file="lab/templates/search.html",
        code='<p class="result">검색어: {{ q|safe }}</p>',
        marks={
            1: "**문제가 시작되는 곳입니다.** Flask의 HTML 템플릿은 원래 `<`를 `&lt;`로 바꿔 줍니다(이스케이프). "
            "`|safe`는 '이 값은 안전하니 바꾸지 말라'는 뜻이라 그 보호가 꺼집니다. "
            "`q`는 누구나 바꿀 수 있는 주소창의 값이므로 안전하지 않습니다.",
        },
    ),
    flow=[
        "검색어에 `<img src=x onerror=alert(1)>`를 넣습니다.",
        "서버가 이 글자를 응답 HTML에 그대로 넣습니다.",
        "브라우저는 진짜 이미지 태그로 읽고 `x`라는 이미지를 불러오려다 실패합니다.",
        "실패했을 때 실행하라고 적힌 `onerror`의 자바스크립트가 실행됩니다.",
        "검색어가 주소에 들어 있으므로, 공격자는 이 주소를 링크로 보내 다른 사람의 브라우저에서 코드를 실행할 수 있습니다.",
    ],
    fixed=Snippet(
        file="lab/templates/search.html",
        code='<p class="result">검색어: {{ q }}</p>',
        marks={
            1: "`|safe`를 뺐습니다. `<img ...>`가 `&lt;img ...&gt;`로 바뀌어 브라우저가 태그가 아닌 글자로 보여 줍니다. "
            "안전한 버전은 CSP 헤더도 보내서, 실수로 이스케이프가 빠져도 스크립트 실행을 막습니다.",
        },
    ),
)

BOARD = Lesson(
    summary="검색과 원인은 같지만, 공격 코드가 서버에 저장되어 페이지를 여는 모든 사람에게 실행됩니다.",
    vulnerable=Snippet(
        file="lab/templates/board.html",
        code="""\
{% for post in posts %}
<div class="result">{{ post|safe }}</div>
{% endfor %}""",
        marks={
            2: "**문제가 시작되는 곳입니다.** DB에서 꺼낸 글을 `|safe`로 이스케이프 없이 출력합니다. "
            "DB에 있던 값이라도 처음에 사용자가 쓴 글이므로 믿으면 안 됩니다.",
        },
    ),
    flow=[
        "공격자가 `<img src=x onerror=alert(1)>`를 글로 남깁니다.",
        "서버가 그 글을 DB에 저장합니다.",
        "다른 사용자가 게시판을 열면 저장된 글이 HTML로 출력됩니다.",
        "링크를 누르지 않고 게시판만 열어도 공격 코드가 실행됩니다. 그래서 반사형보다 피해가 큽니다.",
    ],
    fixed=Snippet(
        file="lab/templates/board.html",
        code="""\
{% for post in posts %}
<div class="result">{{ post }}</div>
{% endfor %}""",
        marks={
            2: "출력할 때 이스케이프합니다. 저장할 때 `<`를 지우는 방식은 빠뜨리기 쉽고 정상적인 글도 망가뜨리므로, "
            "화면에 내보내는 순간에 처리하는 것이 기본입니다.",
        },
    ),
)

FILTER = Lesson(
    summary="공격을 막는 필터가 GET 값만 검사하는데, 실제 기능은 POST 값도 받는 것이 문제입니다.",
    vulnerable=Snippet(
        file="lab/app.py",
        code="""\
if looks_like_attack(request.args.get("name", "")):
    blocked = True
else:
    name = request.values.get("name", "")
    sql = f"SELECT name FROM products WHERE public = 1 AND name = '{name}'"
    products = [r["name"] for r in query(sql)]""",
        marks={
            1: "**첫 번째 문제입니다.** `request.args`에는 주소에 붙은 GET 값만 들어 있습니다. "
            "POST로 보낸 값은 요청 본문에 있어서 여기서는 빈 문자열로 보이고, 검사를 그냥 통과합니다.",
            4: "**두 번째 문제입니다.** `request.values`는 GET과 POST 값을 모두 읽습니다. 검사한 값과 사용하는 값이 서로 다릅니다.",
            5: "**근본 원인입니다.** 입력값을 SQL에 이어 붙입니다. 필터를 지나오기만 하면 바로 SQL 인젝션이 됩니다.",
        },
    ),
    flow=[
        "`' OR 1=1 --`를 GET으로 보내면 필터가 `'`를 발견하고 막습니다.",
        "같은 글자를 POST로 보내면 주소에는 아무 값도 없으므로 필터가 빈 문자열을 검사하고 통과시킵니다.",
        "SQL이 `WHERE public = 1 AND name = '' OR 1=1 --'`로 완성됩니다.",
        "`OR 1=1`은 항상 참이므로 공개하지 않은 상품까지 모두 나옵니다.",
    ],
    fixed=Snippet(
        file="lab/app.py",
        code="""\
name = request.values.get("name", "")
sql = "SELECT name FROM products WHERE public = 1 AND name = ?"
products = [r["name"] for r in query(sql, (name,))]""",
        marks={
            2: "근본 원인을 고쳤습니다. 입력값이 SQL 명령이 될 수 없으므로 GET으로 오든 POST로 오든 결과가 같습니다.",
            3: "필터에 기대지 않습니다. 실제 서비스의 웹 방화벽(WAF)도 보조 수단이며, 쓴다면 주소, 본문, 쿠키, 헤더를 모두 검사해야 합니다.",
        },
    ),
)
