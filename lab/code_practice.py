"""직접 고쳐 보기: 취약한 코드를 고쳐서 내면 서버 코드 검사로 채점한다.

낸 코드는 실행하지 않고 읽기만 한다. 문제가 되는 줄을 지워 버리는 것은 고친 것이 아니므로, 원래 기능이 남아 있는지도 본다.
"""

import ast
import re
import textwrap
from dataclasses import dataclass

from flask import abort, render_template, request

from lab.code_check import LANGS, check_code
from lab.code_other import PIECES
from lab.deep import TOPICS

MAX_ANSWER = 5000


@dataclass(frozen=True)
class Task:
    title: str
    lang: str
    story: str
    code: str
    needs: tuple[tuple[str, str], ...]  # (남아 있어야 하는 모양, 없을 때 알려 줄 말)
    hint: str
    solution: str


TASKS = [
    Task("회원 검색", "python", "이름으로 회원을 찾습니다. 검색은 계속 되어야 합니다.", '''@app.get("/members")
def members():
    name = request.args.get("name", "")
    rows = db.execute(f"SELECT id, name FROM members WHERE name = '{name}'").fetchall()
    return render_template("members.html", rows=rows)
''', ((r"\.execute\(", "DB에서 찾는 코드가 없습니다."), (r"WHERE\s+name", "이름으로 찾는 조건이 없습니다."), (r"\brequest\.args", "사용자가 넣은 이름을 읽지 않습니다.")),
         "SQL에는 `?`만 두고, 값은 `execute`의 두 번째 인자로 넘깁니다.", '''@app.get("/members")
def members():
    name = request.args.get("name", "")
    rows = db.execute("SELECT id, name FROM members WHERE name = ?", (name,)).fetchall()
    return render_template("members.html", rows=rows)
'''),
    Task("상품 정렬", "python", "사용자가 고른 열로 정렬합니다. 열 이름은 `?`로 넘길 수 없습니다.", '''@app.get("/products")
def products():
    order = request.args.get("order", "name")
    return db.execute(f"SELECT * FROM products ORDER BY {order}").fetchall()
''', ((r"ORDER BY", "정렬이 없어졌습니다."), (r"\brequest\.args", "사용자가 고른 열을 읽지 않습니다.")),
         "정렬할 수 있는 열을 미리 적어 두고, 거기에 없으면 거절하거나 기본값을 씁니다.", '''@app.get("/products")
def products():
    order = request.args.get("order", "name")
    if order not in ("name", "price"):
        abort(400)
    return db.execute(f"SELECT * FROM products ORDER BY {order}").fetchall()
'''),
    Task("서버 연결 확인", "python", "입력한 주소로 핑을 보냅니다.", '''@app.post("/ping")
def ping():
    host = request.form["host"]
    result = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)
    return {"ok": result.returncode == 0}
''', ((r"subprocess\.\w+\(", "핑을 보내는 코드가 없습니다."), (r"\bhost\b", "입력한 주소를 쓰지 않습니다."), (r"['\"]ping['\"]|['\"]ping ", "핑을 보내는 코드가 없습니다.")),
         "`shell=True`를 없애고 명령과 인자를 목록으로 나눕니다.", '''@app.post("/ping")
def ping():
    host = str(ipaddress.ip_address(request.form["host"]))  # 주소가 아니면 오류
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True)
    return {"ok": result.returncode == 0}
'''),
    Task("인사말", "python", "주소에 적힌 이름으로 인사합니다.", '''@app.get("/hello/<name>")
def hello(name):
    return f"<h1>안녕하세요, {name}님</h1>"
''', ((r"\breturn\b", "화면에 내보내는 것이 없습니다."), (r"return[^\n]*\bname\b", "이름을 보여 주지 않습니다.")),
         "`escape`로 감싸거나, 템플릿에 변수로 넘깁니다.", '''from markupsafe import escape

@app.get("/hello/<name>")
def hello(name):
    return f"<h1>안녕하세요, {escape(name)}님</h1>"
'''),
    Task("설명서 내려받기", "python", "manuals 폴더의 파일을 보내 줍니다.", '''@app.get("/manual")
def manual():
    name = request.args["file"]
    return send_file("manuals/" + name)
''', ((r"\bsend_f\w+\(", "파일을 보내는 코드가 없습니다."), (r"manuals", "manuals 폴더를 쓰지 않습니다."), (r"\brequest\.args", "고른 파일 이름을 읽지 않습니다.")),
         "폴더 밖으로 나가는 이름을 스스로 거부하는 Flask 함수가 있습니다.", '''@app.get("/manual")
def manual():
    name = request.args["file"]
    return send_from_directory("manuals", name)
'''),
    Task("회원 가입", "python", "비밀번호를 저장하고 인증 번호를 만듭니다. 고칠 곳이 두 군데입니다.", '''@app.post("/join")
def join():
    password = request.form["password"]
    hashed = hashlib.sha256(password.encode()).hexdigest()
    token = str(random.randint(100000, 999999))
    db.execute("INSERT INTO members VALUES (?, ?, ?)", (request.form["id"], hashed, token))
    send_mail(request.form["email"], token)
    return "가입했습니다."
''', ((r"INSERT INTO members", "회원을 저장하지 않습니다."), (r"\btoken\s*=", "인증 번호를 만들지 않습니다."),
      (r"generate_password_hash|argon2|PasswordHasher|bcrypt|scrypt|pbkdf2", "비밀번호를 비밀번호 전용 해시로 바꿔 저장하지 않습니다."),
      (r"\bsecrets\.", "인증 번호를 보안용 난수(`secrets`)로 만들지 않습니다.")),
         "`generate_password_hash`와 `secrets` 모듈을 쓰세요.", '''@app.post("/join")
def join():
    hashed = generate_password_hash(request.form["password"])
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO members VALUES (?, ?, ?)", (request.form["id"], hashed, token))
    send_mail(request.form["email"], token)
    return "가입했습니다."
'''),
    Task("로그인 뒤 이동", "js", "로그인한 뒤 원래 보던 화면으로 돌아갑니다. 갈 수 있는 화면은 홈과 주문 목록입니다.", '''app.post("/login", checkPassword, (req, res) => {
  const next = req.query.next;
  res.redirect(next);
});
''', ((r"\.redirect\s*\(", "이동하는 코드가 없습니다."), (r"req\.query", "돌아갈 화면을 읽지 않습니다."), (r"orders", "주문 목록으로 돌아갈 수 없습니다.")),
         "화면 이름과 주소를 짝지은 목록을 두고, 비교해서 고정된 주소로 보냅니다.", '''app.post("/login", checkPassword, (req, res) => {
  const wantsOrders = req.query.next === "/orders";
  if (wantsOrders) return res.redirect("/orders");
  res.redirect("/");
});
'''),
    Task("로그인", "js", "MongoDB에서 회원을 찾고 로그인 쿠키를 줍니다. 고칠 곳이 두 군데입니다.", '''app.post("/login", async (req, res) => {
  const user = await User.findOne({ id: req.body.id });
  if (!user || !(await bcrypt.compare(req.body.pw, user.hash))) return res.sendStatus(401);
  res.cookie("session", await newSession(user));
  res.sendStatus(204);
});
''', ((r"findOne\s*\(\s*\{[^}]*req\.body\.id|req\.body[\s\S]*findOne", "입력한 아이디로 회원을 찾지 않습니다."), (r"bcrypt\.compare", "비밀번호를 확인하지 않습니다."),
      (r"\.cookie\s*\(\s*[\"']session", "로그인 쿠키를 주지 않습니다."), (r"httpOnly\s*:\s*true", "쿠키에 `httpOnly: true`가 없습니다."),
      (r"secure\s*:\s*true", "쿠키에 `secure: true`가 없습니다.")),
         "`String()`으로 객체를 막고, 쿠키에는 보호 속성을 붙입니다.", '''app.post("/login", async (req, res) => {
  const user = await User.findOne({ id: String(req.body.id) });
  if (!user || !(await bcrypt.compare(String(req.body.pw), user.hash))) return res.sendStatus(401);
  res.cookie("session", await newSession(user), { httpOnly: true, secure: true, sameSite: "lax" });
  res.sendStatus(204);
});
'''),
    Task("게시글 보기", "php", "번호로 글을 찾아 제목을 보여 줍니다. 고칠 곳이 두 군데입니다.", '''<?php
$id = $_GET["id"];
$row = $pdo->query("SELECT title FROM posts WHERE id = $id")->fetch();
echo "<h1>" . $_GET["prefix"] . " " . htmlspecialchars($row["title"]) . "</h1>";
''', ((r"SELECT\s+title\s+FROM\s+posts", "글을 찾지 않습니다."), (r"echo[^;]*prefix|prefix[\s\S]*echo", "머리말(prefix)을 보여 주지 않습니다."),
      (r"\$_GET\s*\[\s*[\"']id", "글 번호를 읽지 않습니다."), (r"htmlspecialchars\s*\(\s*\$row", "제목의 이스케이프가 없어졌습니다.")),
         "번호는 `prepare`와 `execute`로 넘기고, 화면에 나가는 값은 모두 이스케이프합니다.", '''<?php
$stmt = $pdo->prepare("SELECT title FROM posts WHERE id = ?");
$stmt->execute([$_GET["id"]]);
$row = $stmt->fetch();
echo "<h1>" . htmlspecialchars($_GET["prefix"]) . " " . htmlspecialchars($row["title"]) . "</h1>";
'''),
    Task("주문 조회", "java", "이름으로 주문을 찾습니다.", '''String name = request.getParameter("name");
PreparedStatement s = conn.prepareStatement("SELECT * FROM orders WHERE name = '" + name + "'");
ResultSet rows = s.executeQuery();
''', ((r"SELECT \* FROM orders WHERE name", "이름으로 주문을 찾지 않습니다."), (r"getParameter", "사용자가 넣은 이름을 읽지 않습니다."),
      (r"\.setString\s*\(", "`?` 자리에 값을 넣는 `setString`이 없습니다.")),
         "`PreparedStatement`는 문장에 `?`를 써야 효과가 있습니다.", '''String name = request.getParameter("name");
PreparedStatement s = conn.prepareStatement("SELECT * FROM orders WHERE name = ?");
s.setString(1, name);
ResultSet rows = s.executeQuery();
'''),
    Task("내 주문 보기", "python", "로그인한 회원에게 주문 하나를 보여 줍니다. 주소의 번호를 바꾸면 남의 주문도 보입니다. 로그인한 회원의 번호는 `session[\"user_id\"]`에 있습니다.", '''@app.get("/orders/<int:number>")
@login_required
def show_order(number):
    row = db.execute("SELECT * FROM orders WHERE id = ?", (number,)).fetchone()
    if row is None:
        abort(404)
    return render_template("order.html", order=row)
''', ((r"FROM orders", "주문을 찾지 않습니다."), (r"\bnumber\b[\s\S]*\bnumber\b", "주소의 주문 번호를 쓰지 않습니다."), (r"render_template|jsonify", "주문을 보여 주지 않습니다."),
      (r"\bsession\b|current_user", "로그인한 회원이 누구인지 읽지 않습니다."),
      (r"user_id\s*=\s*[?:%]|(?:==|!=)[^\n]*user_id|user_id['\"]?\]?\s*(?:==|!=)", "주문의 주인(`user_id`)과 로그인한 회원을 비교하지 않습니다.")),
         "찾는 조건에 `AND user_id = ?`를 더하면, 남의 주문은 없는 주문과 똑같이 404가 됩니다.", '''@app.get("/orders/<int:number>")
@login_required
def show_order(number):
    row = db.execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (number, session["user_id"])).fetchone()
    if row is None:
        abort(404)
    return render_template("order.html", order=row)
'''),
    Task("토큰 만들기", "js", "로그인에 성공한 회원에게 한 시간 동안 쓸 토큰을 줍니다.", '''app.post("/api/login", checkPassword, (req, res) => {
  const token = jwt.sign({ sub: req.user.id }, "shop2026", { expiresIn: "1h" });
  res.json({ token });
});
''', ((r"jwt\.sign\s*\(", "토큰을 만들지 않습니다."), (r"req\.user\.id", "누구의 토큰인지 적지 않습니다."), (r"expiresIn|\bexp\s*:", "토큰의 끝나는 때가 없어졌습니다."),
      (r"process\.env\b", "서명 키를 환경 변수(`process.env`)에서 읽지 않습니다."), (r"res\.(?:json|send)\s*\(", "토큰을 돌려주지 않습니다.")),
         "키는 긴 난수로 만들어 환경 변수에 두고, 코드에서는 이름으로만 읽습니다.", '''app.post("/api/login", checkPassword, (req, res) => {
  const token = jwt.sign({ sub: req.user.id }, process.env.JWT_KEY, { expiresIn: "1h" });
  res.json({ token });
});
'''),
]


def without_comments(code, lang):
    """주석에 적어 둔 것은 기능으로 치지 않는다."""
    if lang == "python":
        return ast.unparse(ast.parse(textwrap.dedent(code)))
    return PIECES[lang].sub(lambda m: m.group() if m.group()[0] in "\"'`" else " ", code)


def grade(task, code):
    """(통과했는지, 남은 문제, 빠진 기능, 읽지 못한 까닭)"""
    code = code.replace("\r\n", "\n")
    result = check_code(code, lang=task.lang)
    if result.error:
        return False, [], [], result.error
    plain = without_comments(code, task.lang)
    lost = list(dict.fromkeys(message for pattern, message in task.needs if not re.search(pattern, plain)))
    return not result.issues and not lost, result.issues, lost, ""


def register(app):
    @app.route("/code/practice/<int:number>", methods=["GET", "POST"])
    def code_practice(number):
        if not 1 <= number <= len(TASKS):
            abort(404, "그런 문제가 없습니다.")
        task = TASKS[number - 1]
        code, tried = request.form.get("code", "")[:MAX_ANSWER], request.method == "POST"
        passed, issues, lost, error = grade(task, code) if tried else (False, [], [], "")
        return render_template(
            "code_practice.html", task=task, number=number, total=len(TASKS), titles=[t.title for t in TASKS], tried=tried,
            code=code if tried else task.code, passed=passed, issues=issues, lost=lost, error=error, lang=LANGS[task.lang], topics=TOPICS)
