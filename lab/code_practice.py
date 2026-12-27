"""직접 고쳐 보기: 취약한 코드를 고쳐서 내면 서버 코드 검사로 채점한다.

낸 코드는 실행하지 않고 읽기만 한다. 문제가 되는 줄을 지워 버리는 것은 고친 것이 아니므로, 원래 기능이 남아 있는지도 본다.
"""

import ast
import re
import textwrap
from dataclasses import dataclass

from flask import abort, render_template, request

from lab.code_check import LANGS, check_code, grouped
from lab.code_deps_java import blank
from lab.code_other import PIECES
from lab.code_shell import read as read_shell
from lab.code_sql import split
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
    Task("사진 가져오기", "python", "사용자가 적은 주소의 사진을 서버가 대신 가져옵니다. 가져와도 되는 곳은 `img.shop.example`과 `cdn.shop.example`뿐입니다.", '''@app.post("/preview")
def preview():
    url = request.form["url"]
    if not url.startswith("https://img.shop.example"):
        abort(400)
    picture = requests.get(url, timeout=3)
    return Response(picture.content, content_type="image/png")
''', ((r"requests\.get\(|httpx\.get\(|urlopen\(", "사진을 가져오는 코드가 없습니다."), (r"\brequest\.form", "사용자가 적은 주소를 읽지 않습니다."),
      (r"cdn\.shop\.example", "`cdn.shop.example`의 사진을 가져올 수 없습니다."),
      (r"(?:allow|follow)_redirects\s*=\s*False", "리다이렉트를 따라가면 허용한 곳을 거쳐 다른 곳으로 갈 수 있습니다. `allow_redirects=False`가 필요합니다.")),
         "`https://img.shop.example.evil.test`도 저 글자로 시작합니다. `urlsplit(url).hostname`을 허용 목록과 통째로 비교하세요.", '''ALLOWED = {"img.shop.example", "cdn.shop.example"}

@app.post("/preview")
def preview():
    url = request.form["url"]
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED:
        abort(400)
    picture = requests.get(url, timeout=3, allow_redirects=False)
    return Response(picture.content, content_type="image/png")
'''),
    Task("장바구니 되살리기", "python", "쿠키에 담아 둔 장바구니를 다시 꺼냅니다. 장바구니는 상품 번호와 개수의 목록입니다.", '''@app.get("/cart")
def cart():
    raw = request.cookies.get("cart", "")
    items = pickle.loads(base64.b64decode(raw)) if raw else []
    return render_template("cart.html", items=items)
''', ((r"request\.cookies|\bsession\b", "담아 둔 장바구니를 읽지 않습니다."), (r"\bitems\b", "장바구니를 만들지 않습니다."), (r"render_template|jsonify", "장바구니를 보여 주지 않습니다."),
      (r"json\.loads|\bsession\b|\.loads\(", "담아 둔 글을 목록으로 되살리지 않습니다.")),
         "목록과 숫자만 담으면 되므로 JSON으로 충분합니다. JSON은 읽을 때 코드를 실행하지 않습니다.", '''@app.get("/cart")
def cart():
    raw = request.cookies.get("cart", "")
    items = json.loads(base64.b64decode(raw)) if raw else []
    return render_template("cart.html", items=items)
'''),
    Task("사진 올리기", "python", "회원 사진을 받아 사이트에서 바로 보이는 폴더에 저장합니다.", '''@app.post("/photo")
@login_required
def photo():
    sent = request.files["photo"]
    sent.save("static/photos/" + sent.filename)
    return redirect("/me")
''', ((r"\.save\(", "사진을 저장하지 않습니다."), (r"\brequest\.files", "올린 사진을 읽지 않습니다."), (r"static/photos", "사진 폴더를 쓰지 않습니다."),
      (r"['\"]\.?(?:png|jpe?g|webp|gif)['\"]", "그림 확장자만 받는지 확인하지 않습니다. `.html`을 올리면 우리 사이트의 화면으로 열립니다."),
      (r"\buuid4?\b|\bsecrets\.|user_id|current_user", "이름을 서버가 새로 정하지 않습니다. 같은 이름을 올리면 남의 사진을 덮어씁니다.")),
         "확장자는 허용 목록에서 고르고, 파일 이름은 `uuid.uuid4()`로 서버가 정합니다.", '''@app.post("/photo")
@login_required
def photo():
    sent = request.files["photo"]
    ending = sent.filename.rpartition(".")[2].lower()
    if ending not in ("png", "jpg", "webp"):
        abort(400)
    sent.save(f"static/photos/{uuid.uuid4().hex}.{ending}")
    return redirect("/me")
'''),
    Task("내 정보 바꾸기", "js", "로그인한 회원이 이름(name)과 소개(intro)를 바꿉니다. 회원 자료에는 `role`과 `point`도 들어 있습니다.", '''app.post("/me", requireLogin, async (req, res) => {
  await User.updateOne({ _id: req.user.id }, req.body);
  res.sendStatus(204);
});
''', ((r"\.(?:update\w*|findOneAndUpdate|findByIdAndUpdate|save)\s*\(", "바꾼 내용을 저장하지 않습니다."), (r"req\.user\.id", "로그인한 회원의 자료만 바꾸는지 알 수 없습니다."),
      (r"\bname\b", "이름을 바꿀 수 없습니다."), (r"\bintro\b", "소개를 바꿀 수 없습니다."), (r"req\.body", "보낸 내용을 읽지 않습니다.")),
         "`req.body`를 통째로 넘기지 말고, 바꿔도 되는 두 항목만 꺼내 새 객체를 만드세요.", '''app.post("/me", requireLogin, async (req, res) => {
  const { name, intro } = req.body;
  await User.updateOne({ _id: req.user.id }, { name: String(name), intro: String(intro) });
  res.sendStatus(204);
});
'''),
    Task("이미지 만들기", "deploy", "쇼핑몰 서버를 Docker 이미지로 만드는 Dockerfile입니다. DB 비밀번호는 컨테이너를 켤 때 환경 변수로 줍니다. 고칠 곳이 네 군데입니다.", '''FROM python:latest
WORKDIR /app
COPY . .
ENV DB_PASSWORD=shop2026!
RUN pip install -r requirements.txt
EXPOSE 8000
CMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]
''', ((r"(?m)^FROM\s+\S*python", "파이썬 이미지에서 시작하지 않습니다."), (r"(?m)^COPY\s[^\n]*app", "프로그램을 이미지에 넣지 않습니다."),
      (r"requirements\.txt[\s\S]*pip install|pip install[^\n]*requirements\.txt", "라이브러리를 설치하지 않습니다."), (r"(?m)^(?:CMD|ENTRYPOINT)\b[^\n]*gunicorn", "서버를 켜는 명령이 없습니다.")),
         "버전을 정하고, 필요한 파일만 넣고, 비밀번호 줄을 지우고, `USER`로 일반 계정으로 바꾸세요.", '''FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY templates/ templates/
RUN useradd --system shop
USER shop
EXPOSE 8000
CMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]
'''),
    Task("그림 폴더 열어 주기", "conf", "nginx가 `/static` 주소로 그림과 스타일 파일을 내보냅니다. 고칠 곳이 네 군데입니다.", '''server {
    listen 443 ssl;
    server_name shop.example;
    ssl_certificate     /etc/ssl/shop.pem;
    ssl_certificate_key /etc/ssl/shop.key;
    root /srv/shop/public;
    autoindex on;

    location /static {
        alias /srv/shop/static/;
    }
}
''', ((r"listen\s+443\s+ssl", "HTTPS로 받지 않습니다."), (r"location\s+(?:\^~\s+|=\s+)?/static", "`/static` 주소가 없어졌습니다."),
      (r"/srv/shop/static|root\s+/srv/shop\s*;", "그림 폴더를 내보내지 않습니다."), (r"ssl_certificate_key", "인증서 설정이 없어졌습니다.")),
         "`location`과 `alias`의 끝에 `/`가 둘 다 있어야 합니다. 폴더 목록을 끄고, `.git` 같은 숨은 파일을 막고, `add_header`로 보안 헤더를 붙이세요.", '''server {
    listen 443 ssl;
    server_name shop.example;
    ssl_certificate     /etc/ssl/shop.pem;
    ssl_certificate_key /etc/ssl/shop.key;
    root /srv/shop/public;
    add_header X-Content-Type-Options nosniff always;
    add_header Content-Security-Policy "default-src 'self'" always;

    location /static/ {
        alias /srv/shop/static/;
    }
    location ~ /\\.(?!well-known/) {
        deny all;
    }
}
'''),
    Task("제목 검사하기", "deploy", "누군가 풀 리퀘스트를 보내면 GitHub Actions가 제목의 모양을 검사합니다. 아무나 제목과 코드를 써서 보낼 수 있습니다. 고칠 곳이 세 군데입니다.", '''name: title check
on: pull_request_target
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}" | ./check-title.sh
''', ((r"\bpull_request", "풀 리퀘스트가 올 때 실행되지 않습니다."), (r"github\.event\.pull_request\.title", "제목을 읽지 않습니다."), (r"check-title\.sh", "제목을 검사하지 않습니다."),
      (r"actions/checkout", "검사 스크립트를 내려받지 않습니다.")),
         "`pull_request`로 바꾸고, `permissions`에 읽기만 적고, 제목은 `env`에 담아 명령에서는 `\"$TITLE\"`로 읽으세요.", '''name: title check
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: echo "$TITLE" | ./check-title.sh
        env:
          TITLE: ${{ github.event.pull_request.title }}
'''),
    Task("상품 찾기", "go", "이름에 검색어가 든 상품의 수를 세어 화면에 보여 줍니다. 고칠 곳이 두 군데입니다.", '''func search(w http.ResponseWriter, r *http.Request) {
	word := r.URL.Query().Get("word")
	query := fmt.Sprintf("SELECT COUNT(*) FROM products WHERE name LIKE '%%%s%%'", word)
	var count int
	if err := db.QueryRow(query).Scan(&count); err != nil {
		http.Error(w, "찾지 못했습니다.", http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "<h1>%s: %d개</h1>", word, count)
}
''', ((r"\.(?:QueryRow|Query)(?:Context)?\(", "DB에서 찾는 코드가 없습니다."), (r"LIKE", "이름의 일부로 찾는 조건이 없습니다."), (r"r\.(?:URL\.Query|FormValue)", "검색어를 읽지 않습니다."),
      (r"(?:Fprint\w*|\.Write|WriteString|\.Execute\w*)\s*\([^\n]*\bword\b", "검색어를 화면에 보여 주지 않습니다."), (r"(?:Fprint\w*|\.Write|WriteString|\.Execute\w*)\s*\([^\n]*\bcount\b", "상품의 수를 보여 주지 않습니다.")),
         "`LIKE ?`로 두고 `\"%\" + word + \"%\"`를 두 번째 값으로 넘깁니다. 화면에는 `html.EscapeString(word)`를 내보냅니다.", '''func search(w http.ResponseWriter, r *http.Request) {
	word := r.URL.Query().Get("word")
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM products WHERE name LIKE ?", "%"+word+"%").Scan(&count)
	if err != nil {
		http.Error(w, "찾지 못했습니다.", http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "<h1>%s: %d개</h1>", html.EscapeString(word), count)
}
'''),
    Task("쿠버네티스에 올리기", "deploy", "쇼핑몰 서버를 쿠버네티스에 올립니다. DB 비밀번호는 `shop`이라는 Secret의 `db-password`에 따로 넣어 두었습니다. 고칠 곳이 네 군데입니다.", '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  selector:
    matchLabels: {app: shop}
  template:
    metadata:
      labels: {app: shop}
    spec:
      containers:
      - name: web
        image: registry.shop.example/shop:latest
        ports:
        - containerPort: 8000
        env:
        - name: DB_PASSWORD
          value: shop2026!
        securityContext:
          privileged: true
        volumeMounts:
        - name: photos
          mountPath: /app/photos
      volumes:
      - name: photos
        hostPath:
          path: /var/run/docker.sock
''', ((r"kind:\s*Deployment", "Deployment가 없어졌습니다."), (r"image:\s*[\"']?registry\.shop\.example/shop\b", "쇼핑몰 이미지를 쓰지 않습니다."), (r"containerPort:\s*8000", "8000번 포트가 없어졌습니다."),
      (r"DB_PASSWORD[\s\S]*secretKeyRef|envFrom[\s\S]*secretRef", "DB 비밀번호를 Secret에서 가져오지 않습니다."), (r"mountPath:\s*[\"']?/app/photos", "사진 폴더가 없어졌습니다."),
      (r"persistentVolumeClaim|emptyDir", "사진을 둘 볼륨이 없습니다.")),
         "이미지에 버전을 적고, 비밀번호는 `secretKeyRef`로 가져오고, `privileged` 대신 `runAsNonRoot: true`와 `allowPrivilegeEscalation: false`를 적고, 사진은 `persistentVolumeClaim`에 두세요.", '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  selector:
    matchLabels: {app: shop}
  template:
    metadata:
      labels: {app: shop}
    spec:
      containers:
      - name: web
        image: registry.shop.example/shop:1.4.2
        ports:
        - containerPort: 8000
        env:
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef:
              name: shop
              key: db-password
        securityContext:
          runAsNonRoot: true
          allowPrivilegeEscalation: false
          capabilities:
            drop: ["ALL"]
        volumeMounts:
        - name: photos
          mountPath: /app/photos
      volumes:
      - name: photos
        persistentVolumeClaim:
          claimName: shop-photos
'''),
    Task("클라우드 서버 열기", "deploy", "Terraform으로 웹 서버의 방화벽과 데이터베이스를 만듭니다. 웹(443)은 누구나, SSH는 사무실(`203.0.113.10`)에서만 들어와야 합니다. 고칠 곳이 네 군데입니다.", '''resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "shop" {
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 20
  username            = "shop"
  password            = "shop2026!"
  publicly_accessible = true
}
''', ((r"from_port\s*=\s*443[\s\S]{0,200}?0\.0\.0\.0/0|0\.0\.0\.0/0[\s\S]{0,200}?from_port\s*=\s*443", "웹(443)이 모두에게 열려 있지 않습니다."), (r"from_port\s*=\s*22\b", "SSH로 들어올 길이 없어졌습니다."),
      (r"203\.0\.113\.10/32", "사무실 주소를 허락하지 않습니다. 주소 하나는 `/32`로 적습니다."), (r"aws_db_instance", "데이터베이스가 없어졌습니다."),
      (r"\bpassword(?:_wo)?\s*=\s*(?:var|data|random_password|ephemeral)\.|manage_master_user_password\s*=\s*true", "데이터베이스 비밀번호를 정하지 않습니다.")),
         "SSH는 `203.0.113.10/32`에서만 받습니다. 비밀번호는 `sensitive = true`인 변수로 받고, `publicly_accessible`은 끄고, `storage_encrypted`는 켜세요.", '''variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.10/32"]
  }
}

resource "aws_db_instance" "shop" {
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 20
  username            = "shop"
  password            = var.db_password
  storage_encrypted   = true
  publicly_accessible = false
}
'''),
    Task("라이브러리 올리기", "deps", "자바 쇼핑몰의 `pom.xml`입니다. 로그(log4j-core), 글자 채우기(commons-text), JSON(jackson-databind) 라이브러리를 계속 써야 합니다. 고칠 곳이 네 군데입니다.", '''<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.shop</groupId>
  <artifactId>shop</artifactId>
  <version>1.0</version>
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <repositories>
    <repository>
      <id>company</id>
      <url>http://repo.shop.example/maven</url>
    </repository>
  </repositories>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>LATEST</version>
    </dependency>
  </dependencies>
</project>
''', ((r"<artifactId>\s*log4j-core\s*<", "log4j-core가 없어졌습니다."), (r"<artifactId>\s*commons-text\s*<", "commons-text가 없어졌습니다."), (r"<artifactId>\s*jackson-databind\s*<", "jackson-databind가 없어졌습니다."),
      (r"<artifactId>\s*log4j-core\s*</artifactId>\s*<version>", "log4j-core의 버전을 적지 않았습니다."), (r"<artifactId>\s*commons-text\s*</artifactId>\s*<version>", "commons-text의 버전을 적지 않았습니다."),
      (r"<artifactId>\s*jackson-databind\s*</artifactId>\s*<version>", "jackson-databind의 버전을 적지 않았습니다."), (r"repo\.shop\.example", "회사 저장소가 없어졌습니다.")),
         "log4j의 버전은 위쪽 `properties`에 있습니다. 취약점을 고친 버전으로 올리고, `LATEST` 대신 확인한 버전을 적고, 저장소는 `https://`로 바꾸세요.", '''<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.shop</groupId>
  <artifactId>shop</artifactId>
  <version>1.0</version>
  <properties>
    <log4j.version>2.26.1</log4j.version>
  </properties>
  <repositories>
    <repository>
      <id>company</id>
      <url>https://repo.shop.example/maven</url>
    </repository>
  </repositories>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.15.0</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.23.1</version>
    </dependency>
  </dependencies>
</project>
'''),
    Task("영수증 올리고 찾기", "cs", "회원이 영수증을 올리고 가게 이름으로 찾는 ASP.NET Core 코드입니다. 파일은 `/srv/receipts`에 두고, 올린 뒤에는 `next`로 돌아갑니다. 고칠 곳이 네 군데입니다.", '''[Authorize]
public class ReceiptController : Controller
{
    private const string Folder = "/srv/receipts";
    private readonly SqlConnection db;

    [HttpPost, IgnoreAntiforgeryToken]
    public async Task<IActionResult> Upload(IFormFile file, string next)
    {
        var path = Path.Combine(Folder, file.FileName);
        using var stream = System.IO.File.Create(path);
        await file.CopyToAsync(stream);
        return Redirect(next);
    }

    public IActionResult Find(string shop)
    {
        var command = new SqlCommand("SELECT Id, Shop FROM Receipts WHERE Shop = '" + shop + "'", db);
        using var reader = command.ExecuteReader();
        return View(ReadAll(reader));
    }
}
''', ((r"\bUpload\s*\(\s*IFormFile\b", "`Upload`가 파일을 받지 않습니다."), (r"/srv/receipts", "`/srv/receipts`에 저장하지 않습니다."), (r"CopyTo(?:Async)?\s*\(", "파일을 저장하지 않습니다."), (r"Redirect\w*\s*\(\s*[^)]*\bnext\b", "올린 뒤에 `next`로 돌아가지 않습니다."),
      (r"\bFind\s*\(\s*string\s+shop\b", "`Find`가 가게 이름을 받지 않습니다."), (r"Receipts\s+WHERE\s+Shop\s*(?:=|LIKE)", "가게 이름으로 찾지 않습니다."), (r"Execute(?:Reader|ReaderAsync)\s*\(", "찾은 영수증을 읽지 않습니다.")),
         "`IgnoreAntiforgeryToken`을 `ValidateAntiForgeryToken`으로 바꾸고, 파일 이름은 `Guid.NewGuid()`로 새로 짓고, `LocalRedirect`로 돌아가고, SQL은 `@shop` 자리로 값을 넘기세요.", '''[Authorize]
public class ReceiptController : Controller
{
    private const string Folder = "/srv/receipts";
    private readonly SqlConnection db;

    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> Upload(IFormFile file, string next)
    {
        var path = Path.Combine(Folder, Guid.NewGuid() + ".pdf");
        using var stream = System.IO.File.Create(path);
        await file.CopyToAsync(stream);
        return LocalRedirect(next);
    }

    public IActionResult Find(string shop)
    {
        var command = new SqlCommand("SELECT Id, Shop FROM Receipts WHERE Shop = @shop", db);
        command.Parameters.AddWithValue("@shop", shop);
        using var reader = command.ExecuteReader();
        return View(ReadAll(reader));
    }
}
'''),
    Task("서버에 줄 권한", "deploy", "쇼핑몰 서버의 역할에 붙일 AWS 정책입니다. 서버는 `shop-photos` 저장소의 사진을 읽고 쓰고, `shop-worker` 작업을 새로 켭니다. 켤 때 `shop-worker` 역할을 넘겨야 합니다. 고칠 곳이 세 군데입니다.", '''{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Photos",
      "Effect": "Allow",
      "Action": "s3:*",
      "Resource": "*"
    },
    {
      "Sid": "Worker",
      "Effect": "Allow",
      "Action": ["ecs:RunTask", "iam:PassRole"],
      "Resource": "*"
    },
    {
      "Sid": "Keys",
      "Effect": "Allow",
      "Action": ["iam:ListAccessKeys", "iam:CreateAccessKey"],
      "Resource": "*"
    }
  ]
}
''', ((r"s3:(?:GetObject|Get\*|\*)", "사진을 읽지 못합니다. `s3:GetObject`가 필요합니다."), (r"s3:(?:PutObject|Put\*|\*)", "사진을 올리지 못합니다. `s3:PutObject`가 필요합니다."), (r"arn:aws:s3:::shop-photos", "`shop-photos` 저장소가 없습니다."),
      (r"ecs:(?:RunTask|\*)", "작업을 켜지 못합니다. `ecs:RunTask`가 필요합니다."), (r"iam:PassRole", "역할을 넘기지 못합니다. `iam:PassRole`이 필요합니다."), (r"role/shop-worker", "넘길 역할 `shop-worker`의 이름이 없습니다.")),
         "사진은 `s3:GetObject`와 `s3:PutObject`만, `arn:aws:s3:::shop-photos/*`에만 허락하세요. `iam:PassRole`은 문장을 따로 나눠 `arn:aws:iam::111122223333:role/shop-worker`에만 허락하세요. 서버는 열쇠를 만들 일이 없으니 마지막 문장은 지웁니다.", '''{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Photos",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::shop-photos/*"
    },
    {
      "Sid": "Worker",
      "Effect": "Allow",
      "Action": "ecs:RunTask",
      "Resource": "arn:aws:ecs:ap-northeast-2:111122223333:task-definition/shop-worker:*"
    },
    {
      "Sid": "Role",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::111122223333:role/shop-worker",
      "Condition": {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}}
    }
  ]
}
'''),
    Task("상품 목록과 내 정보", "ruby", "상품을 정렬해 보여 주고 회원이 이름과 소개를 바꾸는 Rails 코드입니다. 정렬은 `price`와 `name` 두 가지이고, 바꾼 뒤에는 `next`로 돌아갑니다. 고칠 곳이 네 군데입니다.", '''class ShopController < ApplicationController
  def items
    @items = Item.order(Arel.sql(params[:sort]))
    @title = "<b>#{params[:sort]}</b> 순서".html_safe
  end

  def update
    current_user.update(params.require(:user).permit(:name, :bio, :role))
    redirect_to params[:next], allow_other_host: true
  end
end
''', ((r"\bItem\b[^\n]*\.order\b", "상품을 정렬하지 않습니다."), (r"[\"':]price\b", "`price`로 정렬하지 않습니다."), (r"params(?:\[:sort\]|\.fetch\(:sort)", "고른 순서를 읽지 않습니다."), (r"@title\s*=", "제목을 만들지 않습니다."),
      (r"permit\([^)]*:name[^)]*:bio|permit\([^)]*:bio[^)]*:name", "이름과 소개를 바꾸지 못합니다."), (r"redirect_to[^\n]*params\[:next\]", "바꾼 뒤에 `next`로 돌아가지 않습니다.")),
         "정렬은 `{ \"price\" => :price, \"name\" => :name }.freeze` 같은 표에서 `fetch`로 고르세요. 제목에서는 `html_safe`를 빼고, `permit`에서는 `:role`을 빼세요. 돌아갈 주소는 `url_from(params[:next]) || root_path`로 확인합니다.", '''class ShopController < ApplicationController
  COLUMNS = { "price" => :price, "name" => :name }.freeze

  def items
    @items = Item.order(COLUMNS.fetch(params[:sort], :name))
    @title = "#{params[:sort]} 순서"
  end

  def update
    current_user.update(params.require(:user).permit(:name, :bio))
    redirect_to(url_from(params[:next]) || root_path)
  end
end
'''),
    Task("주문 보기와 사진 올리기", "php", "회원이 주문을 보고, 내 정보를 바꾸고, 사진을 올리는 라라벨 코드입니다. 바꿀 수 있는 정보는 `name`과 `email`입니다. 고칠 곳이 네 군데입니다.", '''class MemberController extends Controller
{
    public function order($id)
    {
        return view('orders.show', ['order' => Order::findOrFail($id)]);
    }

    public function update(Request $request)
    {
        $request->user()->update($request->all());
        return redirect($request->input('next', '/'));
    }

    public function photo(Request $request)
    {
        $file = $request->file('photo');
        $file->move(public_path('photos'), $file->getClientOriginalName());
        return back();
    }
}
''', ((r"findOrFail\(\s*\$id|where\(\s*'id'\s*,\s*\$id|authorize\(", "번호로 주문을 찾지 않습니다."), (r"'orders\.show'", "주문 화면을 보여 주지 않습니다."), (r"->\s*(?:update|fill)\(", "내 정보를 저장하지 않습니다."),
      (r"'name'[^;]*'email'|'email'[^;]*'name'", "이름과 이메일을 바꾸지 못합니다."), (r"'next'|->next\b|intended\(", "바꾼 뒤에 `next`로 돌아가지 않습니다."), (r"->\s*(?:store|storeAs|move)\(", "사진을 저장하지 않습니다.")),
         "주문은 `$request->user()->orders()->findOrFail($id)`나 `auth()->user()->orders()`로 찾으세요. 정보는 `$request->validate([...])`가 돌려준 항목만 저장합니다. 돌아갈 곳은 `in_array`나 표에서 고르고, 사진은 `image` 규칙으로 확인한 뒤 `store('photos')`로 저장하면 이름을 라라벨이 정합니다.", '''class MemberController extends Controller
{
    private const PAGES = ['home' => '/', 'orders' => '/orders'];

    public function order($id)
    {
        return view('orders.show', ['order' => auth()->user()->orders()->findOrFail($id)]);
    }

    public function update(Request $request)
    {
        $data = $request->validate(['name' => 'required|string|max:50', 'email' => 'required|email']);
        $request->user()->update($data);
        return redirect(self::PAGES[$request->input('next', 'home')] ?? '/');
    }

    public function photo(Request $request)
    {
        $request->validate(['photo' => 'required|image|mimes:png,jpg|max:2048']);
        $request->file('photo')->store('photos', 'public');
        return back();
    }
}
'''),
    Task("검색과 주문 보기", "js", "Next.js로 만든 주문 API와 로그인 뒤에 돌아갈 곳을 정하는 코드입니다. `auth()`는 로그인한 사용자의 정보를 돌려줍니다. 고칠 곳이 세 군데입니다.", '''import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/db";

export async function GET(request, { params }) {
  const { id } = await params;
  const order = await prisma.order.findUnique({ where: { id } });
  return NextResponse.json(order);
}

export async function POST(request) {
  const session = await auth();
  const { word } = await request.json();
  const rows = await prisma.$queryRawUnsafe(
    `SELECT id, memo FROM orders WHERE user_id = '${session.user.id}' AND memo LIKE '%${word}%'`);
  return NextResponse.json(rows);
}

export async function PUT(request) {
  const next = request.nextUrl.searchParams.get("next");
  return NextResponse.redirect(new URL(next, request.url));
}
''', ((r"prisma\.order\.find", "주문을 찾지 않습니다."), (r"\$queryRaw|findMany", "주문을 검색하지 않습니다."), (r"\bword\b[\s\S]*\bword\b", "`word`로 검색하지 않습니다."), (r"redirect\(", "다른 페이지로 보내지 않습니다."), (r"[\"']next[\"']", "`next`를 읽지 않습니다.")),
         "주문은 `auth()`로 얻은 사용자의 번호를 조건에 함께 넣어 찾으세요. 검색은 괄호 없는 `$queryRaw` 뒤에 백틱을 바로 붙이면 값이 따로 넘어갑니다. `new URL(next, ...)`은 `next`가 다른 사이트의 주소면 그대로 그 사이트로 갑니다. 갈 곳을 표에서 고르세요.", '''import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/db";

const PAGES = { home: "/", orders: "/orders" };

export async function GET(request, { params }) {
  const session = await auth();
  const { id } = await params;
  const order = await prisma.order.findFirst({ where: { id, userId: session.user.id } });
  return order ? NextResponse.json(order) : NextResponse.json({}, { status: 404 });
}

export async function POST(request) {
  const session = await auth();
  const { word } = await request.json();
  const like = `%${word}%`;
  const rows = await prisma.$queryRaw`SELECT id, memo FROM orders WHERE user_id = ${session.user.id} AND memo LIKE ${like}`;
  return NextResponse.json(rows);
}

export async function PUT(request) {
  const next = request.nextUrl.searchParams.get("next");
  const page = Object.hasOwn(PAGES, next) ? PAGES[next] : "/";
  return NextResponse.redirect(new URL(page, request.url));
}
'''),
    Task("AI 상담과 사진 받기", "python", "FastAPI로 만든 쇼핑몰의 AI 상담과 문의 사진 올리기입니다. 모델은 손님의 글을 읽고 `refund`(환불 안내)나 `status`(배송 안내)를 고릅니다. 고칠 곳이 세 군데입니다.", '''from fastapi import FastAPI, UploadFile
from openai import OpenAI

app, client = FastAPI(), OpenAI()


@app.post("/ask")
def ask(question: str):
    reply = client.responses.create(
        model=MODEL,
        instructions=f"손님의 질문을 읽고 부를 함수를 파이썬으로 적는다. refund()나 status(). 질문: {question}",
        input="",
    )
    return {"answer": eval(reply.output_text)}


@app.post("/photo")
async def photo(file: UploadFile):
    with open("photos/" + file.filename, "wb") as saved:
        saved.write(await file.read())
    return {"ok": True}
''', ((r"responses\.create\(", "모델에게 묻지 않습니다."), (r"output_text", "모델의 답을 읽지 않습니다."), (r"\brefund\b[\s\S]*\bstatus\b|\bstatus\b[\s\S]*\brefund\b", "환불 안내와 배송 안내를 고르지 않습니다."), (r"input\s*=[^\n]*question", "손님의 질문을 `input`으로 보내지 않습니다."), (r"\.write\(|write_bytes\(", "사진을 저장하지 않습니다.")),
         "지시문(`instructions`)에는 코드에 적은 글만 두고 질문은 `input`으로 보내세요. 모델의 답은 실행하지 말고 `ACTIONS`라는 표에서 고르는 데만 씁니다. 사진의 이름은 `uuid4()`로 서버가 정하세요.", '''from uuid import uuid4

from fastapi import FastAPI, UploadFile
from openai import OpenAI

app, client = FastAPI(), OpenAI()
ACTIONS = {"refund": refund, "status": status}


@app.post("/ask")
def ask(question: str):
    reply = client.responses.create(
        model=MODEL,
        instructions="손님의 질문을 읽고 refund나 status 가운데 한 단어만 답한다.",
        input=question,
    )
    action = ACTIONS.get(reply.output_text.strip(), status)
    return {"answer": action()}


@app.post("/photo")
async def photo(file: UploadFile):
    with open(f"photos/{uuid4()}.jpg", "wb") as saved:
        saved.write(await file.read())
    return {"ok": True}
'''),
    Task("쇼핑몰 앱의 설정", "app", "안드로이드 앱의 `AndroidManifest.xml`입니다. 서버는 HTTPS를 쓰고, 주문 자료는 우리 앱만 읽습니다. 고칠 곳이 네 군데입니다.", '''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.shop">
  <uses-permission android:name="android.permission.INTERNET" />
  <application
      android:label="쇼핑몰"
      android:allowBackup="true"
      android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
    <activity android:name=".LoginResultActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="exampleshop" android:host="oauth" />
      </intent-filter>
    </activity>
    <provider
        android:name=".OrderProvider"
        android:authorities="com.example.shop.orders"
        android:exported="true" />
  </application>
</manifest>
''', ((r"MainActivity[\s\S]*LAUNCHER", "앱을 여는 화면이 없습니다."), (r"LoginResultActivity[\s\S]*BROWSABLE", "로그인한 뒤에 앱으로 돌아오지 못합니다."), (r"OrderProvider", "주문 자료를 읽는 부분이 없습니다."), (r"permission\.INTERNET", "인터넷에 접속하지 못합니다.")),
         "백업과 암호화하지 않은 통신을 끄고, 주문 자료(`OrderProvider`)는 다른 앱에 닫으세요. 로그인 결과는 `exampleshop://` 대신 `https` 주소로 받고 `android:autoVerify=\"true\"`를 붙입니다. 첫 화면은 아이콘으로 열어야 하니 그대로 열어 둡니다.", '''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.shop">
  <uses-permission android:name="android.permission.INTERNET" />
  <application
      android:label="쇼핑몰"
      android:allowBackup="false"
      android:usesCleartextTraffic="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
    <activity android:name=".LoginResultActivity" android:exported="true">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="https" android:host="shop.example" android:path="/login/callback" />
      </intent-filter>
    </activity>
    <provider
        android:name=".OrderProvider"
        android:authorities="com.example.shop.orders"
        android:exported="false" />
  </application>
</manifest>
'''),
    Task("앱 서버의 사진과 회원", "kotlin", "휴대전화 앱이 부르는 Ktor 서버입니다. 고칠 곳이 세 군데입니다.", '''import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File

val photos = File("photos")

fun Application.shop() {
    routing {
        get("/members") {
            val name = call.request.queryParameters["name"].orEmpty()
            val rows = db.query("SELECT id, name FROM members WHERE name = '$name'")
            call.respond(rows)
        }
        get("/photo") {
            val name = call.request.queryParameters["name"].orEmpty()
            call.respondFile(File(photos, name))
        }
        get("/hello") {
            val name = call.request.queryParameters["name"].orEmpty()
            call.respondText("<h1>${name}님, 어서 오세요</h1>", ContentType.Text.Html)
        }
    }
}
''', ((r"get\(\"/members\"\)[\s\S]*query\(", "회원을 찾는 기능이 없습니다."), (r"get\(\"/photo\"\)[\s\S]*respondFile\(", "사진을 보내는 기능이 없습니다."), (r"get\(\"/hello\"\)[\s\S]*어서 오세요", "인사하는 기능이 없습니다.")),
         "SQL은 `?` 자리에 값을 따로 넘기고, 사진은 `File(name).name`으로 이름만 남깁니다. 화면에 넣는 이름은 `escapeHTML()`로 바꿉니다.", '''import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.util.*
import io.ktor.util.*
import java.io.File

val photos = File("photos")

fun Application.shop() {
    routing {
        get("/members") {
            val name = call.request.queryParameters["name"].orEmpty()
            val rows = db.query("SELECT id, name FROM members WHERE name = ?", name)
            call.respond(rows)
        }
        get("/photo") {
            val name = File(call.request.queryParameters["name"].orEmpty()).name
            call.respondFile(File(photos, name))
        }
        get("/hello") {
            val name = call.request.queryParameters["name"].orEmpty()
            call.respondText("<h1>${name.escapeHTML()}님, 어서 오세요</h1>", ContentType.Text.Html)
        }
    }
}
'''),
    Task("새 버전을 올리는 스크립트", "shell", "서버에 새 버전을 올리는 셸 스크립트입니다. 고칠 곳이 네 군데입니다. 데이터베이스 비밀번호는 서버의 `/run/secrets/db_password`에도 있습니다.", '''#!/bin/bash
set -eu
DB_PASSWORD="shop-3f9c1e77"

curl -kfsSLo shop.tar.gz https://files.example/shop.tar.gz
tar xzf shop.tar.gz -C /srv/shop
chown -R shop:www-data /srv/shop/uploads
chmod -R 777 /srv/shop/uploads

export DB_PASSWORD
/srv/shop/bin/migrate
curl -fsSL https://tools.example/check.sh | bash
''', ((r"curl[^\n]*shop\.tar\.gz", "새 버전을 받지 않습니다."), (r"DB_PASSWORD=[\s\S]*migrate", "데이터베이스를 바꾸지 못합니다."), (r"chmod|install -d", "올린 사진을 둘 폴더의 권한을 정하지 않습니다."), (r"check\.sh", "올린 뒤에 확인하지 않습니다.")),
         "비밀번호는 `$(cat 파일)`로 읽습니다. `curl`에서 `-k`를 빼고, 폴더에는 주인과 그룹만 쓰게 합니다. 확인 스크립트는 파일로 받아 지문을 맞춰 본 뒤 실행합니다.", '''#!/bin/bash
set -eu
DB_PASSWORD=$(cat /run/secrets/db_password)

curl -fsSLo shop.tar.gz https://files.example/shop.tar.gz
tar xzf shop.tar.gz -C /srv/shop
chown -R shop:www-data /srv/shop/uploads
chmod -R u=rwX,g=rwX,o= /srv/shop/uploads

export DB_PASSWORD
/srv/shop/bin/migrate
curl -fsSLo check.sh https://tools.example/check.sh
sha256sum -c check.sh.sha256
bash check.sh
'''),
    Task("동호회 앱의 데이터베이스 규칙", "rules", "앱이 Firestore를 바로 부르고, 이 규칙이 권한을 정합니다. 고칠 곳이 세 군데입니다. 글(`posts`)에는 쓴 사람이 `author`로, 쪽지(`messages`)에는 보낸 사람과 받는 사람이 `from`과 `to`로 들어 있습니다.", '''rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin';
    }

    match /users/{userId} {
      allow read: if request.auth.uid == userId;
      allow write: if request.auth.uid == userId;
    }

    match /posts/{postId} {
      allow read: if true;
      allow create: if request.auth.uid == request.resource.data.author;
      allow update, delete: if request.auth != null;
    }

    match /messages/{messageId} {
      allow read: if true;
      allow create: if request.auth.uid == request.resource.data.from;
    }

    match /notices/{noticeId} {
      allow read: if true;
      allow write: if isAdmin();
    }
  }
}
''',
         ((r"match\s+/users/\{\w+\}\s*\{(?:(?!match\s)[\s\S]){0,2000}?allow[^:;]{0,60}\b(?:write|update)\b[^:;]{0,60}:\s*if(?!\s+false\b)", "회원이 자기 이름과 사진을 고치는 기능이 없어졌습니다."),
          (r"match\s+/posts/\{\w+\}\s*\{(?:(?!match\s)[\s\S]){0,2000}?allow[^:;]{0,60}\b(?:write|update)\b[^:;]{0,60}:\s*if(?!\s+false\b)[^;]{0,1000}\bauthor\b", "쓴 사람이 자기 글을 고치는 기능이 없어졌습니다."),
          (r"match\s+/messages/\{\w+\}\s*\{(?:(?!match\s)[\s\S]){0,2000}?allow[^:;]{0,60}\b(?:read|get|list)\b[^:;]{0,60}:\s*if(?!\s+false\b)[^;]{0,1000}\bto\b", "쪽지를 받는 사람이 읽는 기능이 없어졌습니다."),
          (r"allow\s+write:\s*if\s+isAdmin\(\)", "관리자가 공지를 쓰는 기능이 없어졌습니다.")),
         "회원 문서에는 `role`도 들어 있습니다. 고친 항목은 `request.resource.data.diff(resource.data).affectedKeys()`로 알 수 있고, `hasOnly([...])`로 허락할 항목만 둡니다. 이미 있는 문서의 주인은 `resource.data`에서 봅니다.",
         '''rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin';
    }

    match /users/{userId} {
      allow read: if request.auth.uid == userId;
      allow create: if request.auth.uid == userId
        && request.resource.data.keys().hasOnly(['name', 'photo']);
      allow update: if request.auth.uid == userId
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name', 'photo']);
    }

    match /posts/{postId} {
      allow read: if true;
      allow create: if request.auth.uid == request.resource.data.author;
      allow update, delete: if request.auth.uid == resource.data.author;
    }

    match /messages/{messageId} {
      allow read: if request.auth.uid in [resource.data.from, resource.data.to];
      allow create: if request.auth.uid == request.resource.data.from;
    }

    match /notices/{noticeId} {
      allow read: if true;
      allow write: if isAdmin();
    }
  }
}
'''),
    Task("서버를 준비하는 플레이북", "deploy", "Ansible로 웹 서버를 준비합니다. 고칠 곳이 네 군데입니다. 배포 계정은 `systemctl restart shop`만 하면 됩니다.", '''- name: 쇼핑몰 서버를 준비한다
  hosts: web
  become: true
  vars:
    db_password: shop-3f9c1e77
  tasks:
    - name: 새 버전을 받는다
      ansible.builtin.get_url:
        url: https://files.example/shop.tar.gz
        dest: /srv/shop.tar.gz
        validate_certs: false

    - name: 사진 폴더를 만든다
      ansible.builtin.file:
        path: /srv/shop/uploads
        state: directory
        owner: shop
        group: www-data
        mode: "0777"

    - name: 데이터베이스를 고친다
      ansible.builtin.command: /srv/shop/bin/migrate
      environment:
        DB_PASSWORD: "{{ db_password }}"

    - name: 배포 계정이 다시 시작할 수 있게 한다
      ansible.builtin.copy:
        dest: /etc/sudoers.d/deploy
        content: "deploy ALL=(ALL) NOPASSWD: ALL\\n"
        mode: "0440"
''',
         ((r"get_url:[\s\S]{0,300}https://files\.example/shop\.tar\.gz", "새 버전을 받는 작업이 없어졌습니다."), (r"path:\s*/srv/shop/uploads[\s\S]{0,300}\bmode:", "사진 폴더의 권한을 정하는 줄이 없어졌습니다."),
          (r"DB_PASSWORD:\s*[\"']?\{\{", "데이터베이스를 고치는 작업에 비밀번호를 넘기지 않습니다."), (r"/etc/sudoers\.d/deploy[\s\S]{0,300}systemctl restart shop", "배포 계정이 서비스를 다시 시작하는 기능이 없어졌습니다.")),
         "비밀번호는 `ansible-vault`로 잠근 파일에 `vault_db_password`라는 이름으로 있다고 보고 `{{ }}`로 읽습니다. 폴더에는 주인과 그룹이 이미 정해져 있습니다.",
         '''- name: 쇼핑몰 서버를 준비한다
  hosts: web
  become: true
  vars:
    db_password: "{{ vault_db_password }}"
  tasks:
    - name: 새 버전을 받는다
      ansible.builtin.get_url:
        url: https://files.example/shop.tar.gz
        dest: /srv/shop.tar.gz

    - name: 사진 폴더를 만든다
      ansible.builtin.file:
        path: /srv/shop/uploads
        state: directory
        owner: shop
        group: www-data
        mode: "0770"

    - name: 데이터베이스를 고친다
      ansible.builtin.command: /srv/shop/bin/migrate
      environment:
        DB_PASSWORD: "{{ db_password }}"

    - name: 배포 계정이 다시 시작할 수 있게 한다
      ansible.builtin.copy:
        dest: /etc/sudoers.d/deploy
        content: "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop\\n"
        mode: "0440"
'''),
    Task("도서관 앱의 API 설명서", "api", "이 설명서로 앱과 서버의 코드를 함께 만듭니다. 고칠 곳이 세 군데입니다.", '''openapi: 3.1.0
info:
  title: 동네 도서관 API
  version: "1.0"
servers:
  - url: http://api.library.example/v1
paths:
  /login:
    post:
      security: []
      responses:
        "200": { description: 토큰 }
  /books:
    get:
      security:
        - bearerAuth: []
      responses:
        "200": { description: 책 목록 }
  /loans/{id}:
    get:
      security:
        - bearerAuth: []
      responses:
        "200":
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/Loan"
    delete:
      responses:
        "204": { description: 반납 }
components:
  securitySchemes:
    bearerAuth: { type: http, scheme: bearer }
  schemas:
    Loan:
      type: object
      properties:
        book: { type: string }
        reader:
          $ref: "#/components/schemas/Reader"
    Reader:
      type: object
      properties:
        name: { type: string }
        password: { type: string }
''',
         ((r"url:\s*[\"']?https?://api\.library\.example/v1", "서버의 주소가 없어졌습니다."), (r"/loans/\{id\}:[\s\S]{0,1000}\n    delete:", "책을 반납하는 주소가 없어졌습니다."), (r"reader:\s*\n\s*\$ref:", "대출에서 빌린 사람이 없어졌습니다."),
          (r"Reader:[\s\S]{0,300}\bname:", "빌린 사람의 이름이 없어졌습니다."), (r"/login:[\s\S]{0,100}security:\s*\[\s*\]", "로그인하는 주소는 로그인 없이 부를 수 있어야 합니다.")),
         "주소의 첫머리, `security`가 빠진 주소, 응답에 따라 들어가는 항목을 차례로 보세요. `security`는 맨 위에 한 번만 적어 모든 주소에 붙일 수도 있습니다.",
         '''openapi: 3.1.0
info:
  title: 동네 도서관 API
  version: "1.0"
servers:
  - url: https://api.library.example/v1
paths:
  /login:
    post:
      security: []
      responses:
        "200": { description: 토큰 }
  /books:
    get:
      security:
        - bearerAuth: []
      responses:
        "200": { description: 책 목록 }
  /loans/{id}:
    get:
      security:
        - bearerAuth: []
      responses:
        "200":
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/Loan"
    delete:
      security:
        - bearerAuth: []
      responses:
        "204": { description: 반납 }
components:
  securitySchemes:
    bearerAuth: { type: http, scheme: bearer }
  schemas:
    Loan:
      type: object
      properties:
        book: { type: string }
        reader:
          $ref: "#/components/schemas/Reader"
    Reader:
      type: object
      properties:
        name: { type: string }
'''),
    Task("요리 모임의 GraphQL 스키마", "graphql", "글을 읽는 것은 누구나, 바꾸는 것은 로그인한 사람만 할 수 있어야 합니다. 이 서버는 `@auth`가 붙은 곳에서 로그인을 확인합니다. 고칠 곳이 두 군데입니다.", '''type Query {
  me: Member @auth
  recipes(first: Int = 20): [Recipe!]!
}

type Recipe {
  id: ID!
  title: String!
  writer: Member!
}

type Member {
  id: ID!
  nickname: String!
  password: String!
}

type Mutation {
  login(name: String!, password: String!): String
  addRecipe(title: String!): Recipe @auth
  editRecipe(id: ID!, title: String!): Recipe @auth
  deleteRecipe(id: ID!): Boolean
}
''',
         ((r"\blogin\([^)]*\bpassword\s*:\s*String!", "로그인할 때 비밀번호를 받지 않습니다."), (r"\bdeleteRecipe\(", "글을 지우는 기능이 없어졌습니다."), (r"\bnickname\s*:", "별명이 없어졌습니다."), (r"\bwriter\s*:\s*Member", "글쓴이가 없어졌습니다.")),
         "`Recipe`의 `writer`를 따라가면 무엇까지 물어볼 수 있는지 보세요. 바꾸는 기능(`Mutation`)끼리도 견주어 보세요.",
         '''type Query {
  me: Member @auth
  recipes(first: Int = 20): [Recipe!]!
}

type Recipe {
  id: ID!
  title: String!
  writer: Member!
}

type Member {
  id: ID!
  nickname: String!
}

type Mutation {
  login(name: String!, password: String!): String
  addRecipe(title: String!): Recipe @auth
  editRecipe(id: ID!, title: String!): Recipe @auth
  deleteRecipe(id: ID!): Boolean @auth
}
'''),
    Task("인사하는 C 프로그램", "c", "이름을 받아 인사하고, 알림이 있으면 함께 보여 주는 프로그램입니다. 긴 이름과 이상한 알림에도 안전하게 고치세요. 문제는 두 가지입니다.",
         r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char name[24];
    if (argc < 2) return 1;
    strcpy(name, argv[1]);
    printf("%s 님, ", name);
    char *notice = getenv("NOTICE");
    if (notice) printf(notice);
    return 0;
}
''',
         ((r"argv\s*\[\s*1\s*\]", "이름을 받지 않습니다."), (r"getenv\s*\(\s*\"NOTICE\"", "알림을 읽지 않습니다."), (r"님, ", "인사하지 않습니다."), (r"\bnotice\s*(?:\)|,)", "알림을 보여 주지 않습니다.")),
         "`strcpy`는 자리의 크기를 모릅니다. `printf`의 첫 번째 값은 글이 아니라 형식입니다.",
         r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char name[24];
    if (argc < 2) return 1;
    int size = snprintf(name, sizeof name, "%s", argv[1]);
    if (size < 0 || (size_t)size >= sizeof name) return 1;
    printf("%s 님, ", name);
    char *notice = getenv("NOTICE");
    if (notice) printf("%s", notice);
    return 0;
}
'''),
    Task("비밀번호 재설정 메일", "python", "비밀번호를 잊은 회원에게 링크를 보내는 코드입니다. 요청에 적힌 이름을 믿지 않게 고치세요. 사이트의 주소는 `https://shop.example`입니다.",
         '''@app.post("/forgot")
def forgot():
    user = User.query.filter_by(email=request.form["email"]).first()
    if user:
        token = secrets.token_urlsafe(32)
        save_reset(user.id, token)
        link = f"https://{request.host}/reset?token={token}"
        send_mail(user.email, "reset.html", link=link)
    return render_template("forgot_done.html")
''',
         ((r"secrets\.token_urlsafe\(", "토큰을 만들지 않습니다."), (r"/reset\?token=", "메일에 링크를 담지 않습니다."), (r"\bsend_mail\(", "메일을 보내지 않습니다."), (r"https://shop\.example|config|environ", "사이트의 주소가 어디에도 없습니다.")),
         "`request.host`는 요청을 보낸 사람이 적은 값입니다. 우리 주소는 우리가 이미 알고 있습니다.",
         '''SITE = "https://shop.example"

@app.post("/forgot")
def forgot():
    user = User.query.filter_by(email=request.form["email"]).first()
    if user:
        token = secrets.token_urlsafe(32)
        save_reset(user.id, token)
        link = f"{SITE}/reset?token={token}"
        send_mail(user.email, "reset.html", link=link)
    return render_template("forgot_done.html")
'''),
    Task("한 번만 쓰는 쿠폰", "python", "쿠폰을 적립금으로 바꿉니다. 같은 요청을 한꺼번에 여러 번 보내도 한 번만 되게 고치세요.",
         '''@app.post("/coupons/use")
def use_coupon():
    me = session["user_id"]
    code = request.form["code"]
    coupon = db.execute("SELECT id, worth, used FROM coupons WHERE code = ? AND user_id = ?", (code, me)).fetchone()
    if coupon is None or coupon["used"]:
        abort(409)
    db.execute("UPDATE coupons SET used = 1 WHERE id = ?", (coupon["id"],))
    db.execute("INSERT INTO point_log (user_id, amount) VALUES (?, ?)", (me, coupon["worth"]))
    db.commit()
    return redirect("/me/points")
''',
         ((r"UPDATE\s+coupons\s+SET\s+used", "쿠폰을 쓴 것으로 적지 않습니다."), (r"INSERT\s+INTO\s+point_log", "적립금을 넣지 않습니다."), (r"rowcount|RETURNING|FOR\s+UPDATE|BEGIN\s+IMMEDIATE", "바뀐 줄이 하나인지 확인하거나, 읽을 때부터 잠가야 합니다."), (r"abort\(\s*4", "이미 쓴 쿠폰을 거절하지 않습니다.")),
         "`UPDATE`의 조건에 '아직 안 씀'을 넣으면 데이터베이스가 하나만 통과시킵니다. 몇 줄이 바뀌었는지는 `rowcount`로 압니다.",
         '''@app.post("/coupons/use")
def use_coupon():
    me = session["user_id"]
    code = request.form["code"]
    coupon = db.execute("SELECT id, worth FROM coupons WHERE code = ? AND user_id = ?", (code, me)).fetchone()
    if coupon is None:
        abort(404)
    done = db.execute("UPDATE coupons SET used = 1 WHERE id = ? AND used = 0", (coupon["id"],))
    if done.rowcount != 1:
        abort(409)
    db.execute("INSERT INTO point_log (user_id, amount) VALUES (?, ?)", (me, coupon["worth"]))
    db.commit()
    return redirect("/me/points")
'''),
    Task("그림을 저장해 두는 설정", "conf", "그림과 글꼴을 빨리 보여 주려고 앞의 웹 서버가 저장해 둡니다. 그런데 회원의 화면까지 저장될 수 있습니다. 빠르게 보여 주는 기능은 남기고 고치세요. 파일은 모두 `/static/` 아래에 있습니다.",
         '''location / {
    proxy_pass http://127.0.0.1:8000;
}

location ~* \\.(?:css|js|png|woff2)$ {
    proxy_cache files;
    proxy_cache_valid 200 10m;
    proxy_ignore_headers Cache-Control Set-Cookie;
    proxy_pass http://127.0.0.1:8000;
}
''',
         ((r"proxy_cache\s+files", "저장해 두는 기능이 없어졌습니다."), (r"proxy_cache_valid\s+200", "얼마나 저장할지 적혀 있지 않습니다."), (r"location\s+(?:\^~\s+)?/static/", "`/static/` 아래만 저장하게 정하지 않았습니다."), (r"location\s+/\s*\{", "나머지 주소를 앱에 넘기지 않습니다.")),
         "주소의 끝(`.css`)은 누구나 붙일 수 있습니다. 앱이 저장하지 말라고 한 것은 따라야 합니다.",
         '''location / {
    proxy_pass http://127.0.0.1:8000;
}

location /static/ {
    proxy_cache files;
    proxy_cache_valid 200 10m;
    proxy_pass http://127.0.0.1:8000;
}
'''),
    Task("회사 계정으로 로그인", "python", "회사의 직원 목록(LDAP)에서 이름과 비밀번호가 맞는 사람을 찾습니다. 비밀번호 칸에 `*`만 넣어도 들어가집니다.", '''@app.post("/login")
def login():
    name, password = request.form["name"], request.form["password"]
    with Connection(Server(LDAP_HOST, use_ssl=True), READER, READER_PASSWORD, auto_bind=True) as conn:
        conn.search(BASE, f"(&(uid={name})(userPassword={password}))", attributes=["cn"])
        if not conn.entries:
            abort(403)
        session["user"] = str(conn.entries[0].cn)
    return redirect("/")
''',
         ((r"\.search\(", "직원을 찾는 기능이 없어졌습니다."), (r"uid=", "이름으로 찾지 않습니다."), (r"\bpassword\b[^\n]{0,40}\)|userPassword=", "비밀번호를 확인하지 않습니다."), (r"session\[['\"]user['\"]\]", "로그인한 것을 기억하지 않습니다.")),
         "`escape_filter_chars`로 이스케이프합니다. 더 좋은 방법은 비밀번호를 검색식에 넣지 않고, 찾은 사람의 이름으로 다시 접속해 보는 것입니다.",
         '''@app.post("/login")
def login():
    name, password = request.form["name"], request.form["password"]
    if not password:  # 빈 비밀번호로 접속하면 이름 없는 접속으로 여겨 성공하는 서버가 있다
        abort(403)
    with Connection(Server(LDAP_HOST, use_ssl=True), READER, READER_PASSWORD, auto_bind=True) as conn:
        conn.search(BASE, f"(uid={escape_filter_chars(name)})", attributes=["cn"])
        if len(conn.entries) != 1:
            abort(403)
        found = conn.entries[0]
    if not Connection(Server(LDAP_HOST, use_ssl=True), found.entry_dn, password).bind():
        abort(403)
    session["user"] = str(found.cn)
    return redirect("/")
'''),
    Task("결제 완료 알림", "python", "결제 회사가 결제가 끝났다고 알려 오면 주문을 결제된 것으로 바꿉니다. 결제 회사는 본문을 `HOOK_SECRET`(바이트)과 함께 HMAC-SHA256으로 계산해 `X-Pay-Signature` 헤더에 16진수로 적어 보냅니다.", '''@app.post("/webhooks/payment")
def payment_done():
    event = request.get_json()
    if event["status"] == "DONE":
        db.execute("UPDATE orders SET status = 'paid' WHERE id = ?", (event["orderId"],))
        db.commit()
    return "", 204
''',
         ((r"webhooks/payment", "알림을 받는 주소가 없어졌습니다."), (r"UPDATE orders", "주문을 결제된 것으로 바꾸지 않습니다."), (r"\bhmac\.(?:new|digest)\(", "본문으로 서명을 만들어 보지 않습니다."), (r"X-Pay-Signature", "결제 회사가 보낸 서명을 읽지 않습니다."), (r"get_data\(|request\.data\b", "서명은 풀어 읽은 값이 아니라 받은 본문 그대로(`request.get_data()`)로 만들어야 합니다."), (r"abort\(|\b40[013]\b|raise ", "서명이 틀렸을 때 거절하지 않습니다.")),
         "본문을 읽어 서명을 직접 만들고, 받은 서명과 `hmac.compare_digest`로 견줍니다. JSON을 푸는 일은 그다음입니다.",
         '''@app.post("/webhooks/payment")
def payment_done():
    made = hmac.new(HOOK_SECRET, request.get_data(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(made, request.headers.get("X-Pay-Signature", "")):
        abort(400)
    event = request.get_json()
    if event["status"] == "DONE":
        db.execute("UPDATE orders SET status = 'paid' WHERE id = ?", (event["orderId"],))
        db.commit()
    return "", 204
'''),
    Task("관리자 주소 막기", "js", "관리자만 쓰는 주소가 네 개 있습니다. 한 곳에 확인이 빠졌습니다. 네 주소의 기능은 모두 남아야 합니다.", '''const router = express.Router();

router.get("/admin/members", requireAdmin, async (req, res) => {
  res.json(await Member.find({}).select("name points"));
});

router.post("/admin/members/:id/block", requireAdmin, async (req, res) => {
  await Member.updateOne({ _id: String(req.params.id) }, { blocked: true });
  res.sendStatus(204);
});

router.post("/admin/points", async (req, res) => {
  const { member, amount } = req.body;
  await addPoints(String(member), Number(amount));
  res.sendStatus(204);
});

router.post("/admin/notice", requireAdmin, async (req, res) => {
  await saveNotice(String(req.body.text));
  res.sendStatus(204);
});
''', ((r"/members['\"`]", "회원 목록 주소가 없습니다."), (r"/block['\"`]", "회원을 막는 주소가 없습니다."), (r"/points['\"`]", "적립금을 주는 주소가 없습니다."), (r"addPoints\(", "적립금을 주는 기능이 없습니다."), (r"/notice['\"`]", "공지를 쓰는 주소가 없습니다."), (r"requireAdmin", "관리자인지 확인하는 곳이 없습니다.")),
         "빠진 곳에 `requireAdmin`을 넣어도 됩니다. 다음에 또 깜빡하지 않으려면 `/admin` 전체에 한 번에 거는 방법을 생각해 보세요.", '''const router = express.Router();
router.use("/admin", requireAdmin);  // 아래에 새로 적는 관리자 주소에도 모두 걸린다

router.get("/admin/members", async (req, res) => {
  res.json(await Member.find({}).select("name points"));
});

router.post("/admin/members/:id/block", async (req, res) => {
  await Member.updateOne({ _id: String(req.params.id) }, { blocked: true });
  res.sendStatus(204);
});

router.post("/admin/points", async (req, res) => {
  const { member, amount } = req.body;
  await addPoints(String(member), Number(amount));
  res.sendStatus(204);
});

router.post("/admin/notice", async (req, res) => {
  await saveNotice(String(req.body.text));
  res.sendStatus(204);
});
'''),
    Task("서비스 세 개 띄우기", "deploy", "쇼핑몰, 세션을 담는 Redis, 컨테이너의 상태를 보는 화면을 함께 띄웁니다. 세 서비스는 모두 남아야 하고, 쇼핑몰은 Redis에 붙을 수 있어야 합니다. 세 곳을 고칩니다.", '''services:
  shop:
    build: .
    ports:
      - "127.0.0.1:3000:3000"
    environment:
      SESSION_STORE: redis://cache:6379/0
      SESSION_SECRET: "k3yb0ard-c4t-2027"

  cache:
    image: redis:7.4
    ports:
      - "6379:6379"

  status:
    image: example/status:2.1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "127.0.0.1:9000:9000"
''', ((r"(?m)^  shop:", "쇼핑몰이 없습니다."), (r"(?m)^  cache:", "Redis가 없습니다."), (r"(?m)^  status:", "상태를 보는 화면이 없습니다."), (r"redis://", "쇼핑몰이 Redis에 붙는 주소가 없습니다."), (r"SESSION_SECRET", "세션의 열쇠를 넘기지 않습니다."), (r"image:\s*redis:", "Redis 이미지가 없습니다.")),
         "같은 파일에 적은 서비스끼리는 `ports`가 없어도 이름으로 붙을 수 있습니다. 열쇠는 파일 밖에 두고, 상태 화면에는 Docker를 조종하는 소켓을 넘기지 않습니다.", '''services:
  shop:
    build: .
    ports:
      - "127.0.0.1:3000:3000"
    environment:
      SESSION_STORE: redis://cache:6379/0
      SESSION_SECRET: ${SESSION_SECRET:?.env에 적으세요}

  cache:
    image: redis:7.4   # shop은 같은 안쪽 네트워크에서 cache라는 이름으로 붙는다

  status:
    image: example/status:2.1
    environment:
      TARGETS: http://shop:3000/health   # Docker를 조종하지 않고 주소로만 확인한다
    ports:
      - "127.0.0.1:9000:9000"
'''),
    Task("새 컴퓨터를 준비하는 스크립트", "ps", "사무실의 새 윈도우 컴퓨터를 준비합니다. 백업 프로그램을 깔고, 스캔한 문서를 모을 공유 폴더를 만들고, 주문 데이터베이스에서 오늘의 주문 수를 확인합니다. 다섯 곳을 고칩니다.", '''#Requires -RunAsAdministrator
Set-MpPreference -DisableRealtimeMonitoring $true
Invoke-WebRequest http://files.example/backup.msi -OutFile backup.msi
Start-Process msiexec.exe -ArgumentList '/i', 'backup.msi', '/qn' -Wait

New-Item -ItemType Directory C:\\scan
icacls C:\\scan /grant 'Everyone:(OI)(CI)F'
Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol

$password = ConvertTo-SecureString 'Orders-4417-kq' -AsPlainText -Force
$login = New-Object PSCredential('report', $password)
Invoke-Sqlcmd -ServerInstance db1 -Credential $login -Query 'SELECT COUNT(*) FROM orders'
''', ((r"backup\.msi", "백업 프로그램을 받지 않습니다."), (r"msiexec", "백업 프로그램을 깔지 않습니다."), (r"C:\\scan", "스캔한 문서를 모을 폴더가 없습니다."), (r"icacls|Grant-SmbShareAccess|New-SmbShare", "폴더를 쓸 사람을 정하지 않습니다."), (r"Invoke-Sqlcmd", "주문 수를 확인하지 않습니다.")),
         "백신은 끄지 않고, 설치 파일은 `https://`로 받아 지문을 견줍니다. 폴더는 `Everyone` 대신 정한 그룹에만 열고, SMB 1판은 켜지 않습니다. 비밀번호는 `Get-Secret`으로 꺼냅니다.", '''#Requires -RunAsAdministrator
Invoke-WebRequest https://files.example/backup.msi -OutFile backup.msi
if ((Get-FileHash backup.msi).Hash -ne $env:BACKUP_SHA256) { throw '내용이 다릅니다' }
Start-Process msiexec.exe -ArgumentList '/i', 'backup.msi', '/qn' -Wait

New-Item -ItemType Directory C:\\scan
icacls C:\\scan /grant 'SHOP\\scan-users:(OI)(CI)M'

$login = Get-Secret -Name orders-report
Invoke-Sqlcmd -ServerInstance db1 -Credential $login -Query 'SELECT COUNT(*) FROM orders'
'''),
    Task("동네 책방의 러스트 서버", "rust", "책방의 axum 서버입니다. 책을 이름으로 찾고, 표지를 보내고, 로그인 뒤에 원래 보던 화면으로 보냅니다. 토큰에 서명하는 키는 환경 변수 `TOKEN_KEY`에도 있습니다. 네 곳을 고칩니다.", '''use axum::{extract::{Path, Query, State}, response::Redirect, Json};

const TOKEN_KEY: &str = "b00kshop-7f2e91c4";

#[derive(Deserialize)]
struct Search { title: String }

#[derive(Deserialize)]
struct After { next: String }

async fn books(State(db): State<PgPool>, Query(q): Query<Search>) -> Result<Json<Vec<Book>>, AppError> {
    let sql = format!("SELECT id, title FROM books WHERE title = '{}'", q.title);
    let found = sqlx::query_as(&sql).fetch_all(&db).await?;
    Ok(Json(found))
}

async fn cover(Path(name): Path<String>) -> Result<Vec<u8>, AppError> {
    Ok(tokio::fs::read(format!("covers/{name}")).await?)
}

async fn after_login(Query(q): Query<After>) -> Redirect {
    Redirect::to(&q.next)
}

fn make_token(user: &str) -> Result<String, AppError> {
    Ok(encode(&Header::default(), &Claims::new(user), &EncodingKey::from_secret(TOKEN_KEY.as_bytes()))?)
}
''', ((r"sqlx::query", "책을 찾지 않습니다."), (r"fs::read", "표지를 보내지 않습니다."), (r"Redirect::", "로그인 뒤에 다른 화면으로 보내지 않습니다."), (r"encode\(", "토큰을 만들지 않습니다."), (r"TOKEN_KEY", "토큰의 키를 가져오지 않습니다.")),
         "SQL에는 `$1`을 적고 `bind`로 값을 넘깁니다. 표지의 번호는 `i64`로 받으면 글자가 들어올 수 없습니다. 이동할 곳은 `match`로 정해 둔 것 가운데서 고릅니다.", '''use axum::{extract::{Path, Query, State}, response::Redirect, Json};

#[derive(Deserialize)]
struct Search { title: String }

#[derive(Deserialize)]
struct After { next: String }

async fn books(State(db): State<PgPool>, Query(q): Query<Search>) -> Result<Json<Vec<Book>>, AppError> {
    let found = sqlx::query_as("SELECT id, title FROM books WHERE title = $1").bind(&q.title).fetch_all(&db).await?;
    Ok(Json(found))
}

async fn cover(Path(id): Path<i64>) -> Result<Vec<u8>, AppError> {
    Ok(tokio::fs::read(format!("covers/{id}.png")).await?)
}

async fn after_login(Query(q): Query<After>) -> Redirect {
    let page = match q.next.as_str() { "orders" => "/orders", "cart" => "/cart", _ => "/" };
    Redirect::to(page)
}

fn make_token(user: &str) -> Result<String, AppError> {
    let key = std::env::var("TOKEN_KEY")?;
    Ok(encode(&Header::default(), &Claims::new(user), &EncodingKey::from_secret(key.as_bytes()))?)
}
'''),
    Task("메모를 담는 아이폰 앱", "swift", "로그인하고, 링크로 열면 메모를 화면에 보이고, 제목으로 메모를 찾는 앱입니다. 네 기능은 모두 남아야 합니다.", r'''import UIKit
import WebKit

final class MemoController: UIViewController {
    let web = WKWebView()

    func login(name: String, password: String) async throws {
        var request = URLRequest(url: URL(string: "http://api.memo.invalid/login")!)
        request.httpMethod = "POST"
        request.httpBody = try JSONEncoder().encode(["name": name, "password": password])
        let (data, _) = try await URLSession.shared.data(for: request)
        let accessToken = String(decoding: data, as: UTF8.self)
        print("로그인 성공 token=\(accessToken)")
        UserDefaults.standard.set(accessToken, forKey: "token")
    }

    func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        web.load(URLRequest(url: url))
        return true
    }

    func find(title: String, db: FMDatabase) throws -> FMResultSet {
        return try db.executeQuery("SELECT * FROM memo WHERE title = '\(title)'", values: nil)
    }
}
''', ((r"/login", "로그인하지 않습니다."), (r"UserDefaults|SecItemAdd|Keychain|keychain", "로그인한 상태를 저장하지 않습니다."), (r"\.load\s*\(", "링크로 연 메모를 보이지 않습니다."), (r"executeQuery", "메모를 찾지 않습니다.")),
         "주소는 `https`로 바꾸고, 토큰은 기록에 적지 말고 키체인에 넣습니다. 링크는 `host`를 확인한 다음에 열고, 찾는 말은 `?`와 `values`로 넘깁니다.", r'''import UIKit
import WebKit

final class MemoController: UIViewController {
    let web = WKWebView()

    func login(name: String, password: String) async throws {
        var request = URLRequest(url: URL(string: "https://api.memo.invalid/login")!)
        request.httpMethod = "POST"
        request.httpBody = try JSONEncoder().encode(["name": name, "password": password])
        let (data, _) = try await URLSession.shared.data(for: request)
        print("로그인 성공")
        save(data)
    }

    func save(_ token: Data) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "token",
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: token,
        ]
        SecItemDelete(query as CFDictionary)
        SecItemAdd(query as CFDictionary, nil)
    }

    func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        guard url.scheme == "https", url.host == "api.memo.invalid" else { return false }
        web.load(URLRequest(url: url))
        return true
    }

    func find(title: String, db: FMDatabase) throws -> FMResultSet {
        return try db.executeQuery("SELECT * FROM memo WHERE title = ?", values: [title])
    }
}
'''),
    Task("메모 앱의 데이터베이스", "sql", "Supabase에 만드는 표와 함수입니다. 회원은 자기 메모만 읽고 고칠 수 있고, 꼬리표로 메모를 찾습니다. 직원의 비밀번호는 해시해서 담습니다. 표와 함수는 모두 남아야 합니다.", r'''create extension if not exists pgcrypto;

create table public.members (id uuid primary key references auth.users, name text, phone text);
create table public.notes (id bigint primary key, owner uuid references auth.users, tag text, body text);
alter table public.notes enable row level security;

create policy "메모를 읽는다" on public.notes for select to authenticated using (owner = auth.uid());
create policy "메모를 고친다" on public.notes for update to authenticated using (true);

create function public.find_notes(word text) returns setof public.notes
language plpgsql security definer as $$
begin
  return query execute 'select * from public.notes where tag = ' || word;
end $$;

create table private.staff (id bigint primary key, name text, password text);
create function private.add_staff(given_name text, given text) returns void
language sql as $$
  insert into private.staff (name, password) values (given_name, md5(given));
$$;
''', ((r"(?i)table\s+public\.members", "회원 표가 없습니다."), (r"(?i)policy[^;]+on\s+public\.notes\s+for\s+(?:update|all)", "메모를 고칠 수 없습니다."), (r"(?i)function\s+public\.find_notes", "메모를 찾는 함수가 없습니다."), (r"(?i)insert\s+into\s+private\.staff", "직원을 넣지 않습니다.")),
         "표를 만들 때마다 행 보안을 켭니다. 고치는 정책에는 `using`과 `with check`가 모두 필요합니다. 찾는 함수는 문장을 이어 붙여 실행하지 말고 값을 그대로 쓰며, 만든 사람의 권한(`security definer`)이 필요한지 다시 생각합니다.", r'''create extension if not exists pgcrypto;

create table public.members (id uuid primary key references auth.users, name text, phone text);
alter table public.members enable row level security;
create policy "내 정보만 본다" on public.members for select to authenticated using (id = (select auth.uid()));

create table public.notes (id bigint primary key, owner uuid references auth.users, tag text, body text);
alter table public.notes enable row level security;

create policy "메모를 읽는다" on public.notes for select to authenticated using (owner = auth.uid());
create policy "메모를 고친다" on public.notes for update to authenticated
  using (owner = auth.uid()) with check (owner = auth.uid());

create function public.find_notes(word text) returns setof public.notes
language sql stable set search_path = '' as $$
  select * from public.notes where tag = word;
$$;

create table private.staff (id bigint primary key, name text, password text);
create function private.add_staff(given_name text, given text) returns void
language sql as $$
  insert into private.staff (name, password) values (given_name, extensions.crypt(given, extensions.gen_salt('bf', 12)));
$$;
'''),
    Task("후기를 보여 주는 스프링 서버", "java", "상품의 후기를 찾고, 후기의 사진을 보내고, 다른 가게의 소개를 미리 보여 주고, 다 쓰면 다른 화면으로 보냅니다. 네 기능은 모두 남아야 합니다.", r'''@RestController
public class ReviewController {
    private static final Logger log = LoggerFactory.getLogger(ReviewController.class);
    private final JdbcTemplate jdbc;
    private final RestTemplate rest = new RestTemplate();

    public ReviewController(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @GetMapping("/reviews")
    public List<Map<String, Object>> find(@RequestParam String item) {
        return jdbc.queryForList("SELECT id, body FROM reviews WHERE item = '" + item + "'");
    }

    @GetMapping("/reviews/photo")
    public byte[] photo(@RequestParam String name) throws IOException {
        return Files.readAllBytes(Paths.get("/srv/reviews/" + name));
    }

    @GetMapping("/reviews/preview")
    public String preview(@RequestParam String url) {
        return rest.getForObject(url, String.class);
    }

    @GetMapping("/reviews/done")
    public String done(@RequestParam String next) {
        return "redirect:" + next;
    }
}
''', ((r"queryForList|\.query\(", "후기를 찾지 않습니다."), (r"readAllBytes|Files\.|Resource", "사진을 보내지 않습니다."), (r"getForObject|getForEntity|exchange", "가게의 소개를 가져오지 않습니다."), (r"redirect:", "다 쓴 뒤에 다른 화면으로 보내지 않습니다.")),
         "SQL에는 `?`를 적고 값을 따로 넘깁니다. 사진은 이름 대신 번호(`long`)로 받습니다. 가져올 주소와 돌아갈 화면은 받지 말고, 정해 둔 것 가운데서 고릅니다.", r'''@RestController
public class ReviewController {
    private static final Logger log = LoggerFactory.getLogger(ReviewController.class);
    private static final Map<String, String> SHOPS = Map.of("cup", "https://cup.example/card", "book", "https://book.example/card");
    private final JdbcTemplate jdbc;
    private final RestTemplate rest = new RestTemplate();

    public ReviewController(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @GetMapping("/reviews")
    public List<Map<String, Object>> find(@RequestParam String item) {
        return jdbc.queryForList("SELECT id, body FROM reviews WHERE item = ?", item);
    }

    @GetMapping("/reviews/photo")
    public byte[] photo(@RequestParam long id) throws IOException {
        return Files.readAllBytes(Paths.get("/srv/reviews/" + id + ".png"));
    }

    @GetMapping("/reviews/preview")
    public String preview(@RequestParam String shop) {
        String url = SHOPS.get(shop);
        if (url == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        return rest.getForObject(url, String.class);
    }

    @GetMapping("/reviews/done")
    public String done() {
        return "redirect:/reviews";
    }
}
'''),
    Task("공지를 보여 주는 화면", "html", "파이썬 서버(Jinja)의 화면입니다. 공지의 제목과 내용, 자세한 화면으로 가는 링크를 보여 주고, 창의 제목에 쓴 사람을 넣고, 아래에 댓글을 씁니다. 다섯 곳을 고칩니다.", '''<!doctype html>
<h1>{{ notice.title }}</h1>
<div class="body">{{ notice.body|safe }}</div>
<p><a href="{{ notice.link }}">자세히 보기</a></p>
<script>
  const writer = "{{ notice.writer }}";
  document.title = writer + "의 공지";
</script>
<form method="post" action="/notices/{{ notice.id }}/comments">
  <input name="text" maxlength="200">
  <button>댓글 쓰기</button>
</form>
{% for c in comments %}
<p data-id={{ c.writer }}>{{ c.text }}</p>
{% endfor %}
''',
         ((r"notice\.body", "공지의 내용이 없습니다."), (r"<a [^>]*href=", "자세히 보기 링크가 없습니다."), (r"<script>[^<]*notice\.writer", "창의 제목에 쓴 사람을 넣지 않습니다."), (r"<form[^>]*method=.post", "댓글을 쓰는 칸이 없습니다."), (r"c\.text", "댓글을 보여 주지 않습니다.")),
         "화면의 자리마다 막는 법이 다릅니다. 본문에서는 `|safe`를 빼고, 스크립트 안에서는 따옴표 대신 `|tojson`을 쓰고, 속성은 따옴표로 감쌉니다. 링크는 앞부분을 우리가 적고, 폼에는 숨은 토큰을 넣습니다.", '''<!doctype html>
<h1>{{ notice.title }}</h1>
<div class="body">{{ notice.body }}</div>   {# 줄바꿈은 CSS의 white-space: pre-line 으로 살린다 #}
<p><a href="https://shop.example/{{ notice.path }}">자세히 보기</a></p>
<script>
  const writer = {{ notice.writer|tojson }};
  document.title = writer + "의 공지";
</script>
<form method="post" action="/notices/{{ notice.id }}/comments">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <input name="text" maxlength="200">
  <button>댓글 쓰기</button>
</form>
{% for c in comments %}
<p data-id="{{ c.writer }}">{{ c.text }}</p>
{% endfor %}
'''),
    Task("사진을 줄여 주는 Go 서버", "go", "사진을 작게 줄이고, 원본을 보내고, 꼬리표로 찾고, 끝나면 다른 화면으로 보냅니다. 줄이는 일은 `convert` 프로그램이 합니다. 네 기능은 모두 남아야 합니다.", '''package photos

import (
	"database/sql"
	"net/http"
	"os/exec"
	"path/filepath"
)

const folder = "/srv/photos"

func Shrink(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	out, err := exec.Command("sh", "-c", "convert '"+name+"' -resize 300 png:-").Output()
	if err != nil {
		http.Error(w, "그림을 줄이지 못했습니다", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(out)
}

func Original(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join(folder, r.URL.Query().Get("name")))
}

func Search(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT id FROM photos WHERE tag = '" + r.URL.Query().Get("tag") + "'")
		if err != nil {
			http.Error(w, "찾지 못했습니다", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		writeIDs(w, rows)
	}
}

func Done(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusSeeOther)
}
''',
         ((r"exec\.Command(?:Context)?\(", "사진을 줄이지 않습니다."), (r"ServeFile|ServeContent|io\.Copy", "원본을 보내지 않습니다."), (r"\.Query(?:Row|Context)?\(", "꼬리표로 찾지 않습니다."), (r"http\.Redirect\(", "끝난 뒤에 다른 화면으로 보내지 않습니다.")),
         "`exec.Command`에 `sh`와 `-c`를 넘기지 말고 프로그램과 인자를 하나씩 넘깁니다. 사진은 이름 대신 번호(`strconv.Atoi`)로 받습니다. SQL의 값은 `$1`로 따로 넘기고, 돌아갈 곳은 받지 않습니다.", '''package photos

import (
	"database/sql"
	"net/http"
	"os/exec"
	"path/filepath"
	"strconv"
)

const folder = "/srv/photos"

// 사진은 이름이 아니라 번호로 받는다. 파일의 이름은 서버가 짓는다
func Shrink(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "없는 사진입니다", http.StatusNotFound)
		return
	}
	out, err := exec.Command("convert", filepath.Join(folder, strconv.Itoa(id)+".png"), "-resize", "300", "png:-").Output()
	if err != nil {
		http.Error(w, "그림을 줄이지 못했습니다", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(out)
}

func Original(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "없는 사진입니다", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, filepath.Join(folder, strconv.Itoa(id)+".png"))
}

func Search(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT id FROM photos WHERE tag = $1", r.URL.Query().Get("tag"))
		if err != nil {
			http.Error(w, "찾지 못했습니다", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		writeIDs(w, rows)
	}
}

func Done(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/photos", http.StatusSeeOther)
}
'''),
    Task("로그인과 카드를 기록하는 서버", "js", "누가 언제 로그인했고 카드를 등록했는지 기록합니다. 기록하는 일은 계속해야 합니다. 비밀번호 확인과 카드의 별명 저장도 그대로 되어야 합니다.", '''const express = require("express");
const bcrypt = require("bcrypt");
const { db, logger, startSession } = require("./shop");

const app = express();
app.use(express.json());

app.post("/login", async (req, res) => {
  const { name, password } = req.body;
  const { rows } = await db.query("SELECT id, hash FROM users WHERE name = $1", [name]);
  const ok = rows.length === 1 && (await bcrypt.compare(password, rows[0].hash));
  logger.info(`login user=${name} password=${password} ok=${ok}`);
  if (!ok) return res.status(401).json({ message: "아이디나 비밀번호가 틀립니다." });
  startSession(res, rows[0].id);
  res.json({ message: "반갑습니다." });
});

app.post("/cards", async (req, res) => {
  try {
    const { cardNumber, nickname } = req.body;
    logger.info({ event: "card", cardNumber, nickname });
    await db.query(`INSERT INTO cards (owner, nickname) VALUES (${req.session.userId}, '${nickname}')`);
    res.sendStatus(204);
  } catch (error) {
    res.status(500).send(error.stack);
  }
});

app.listen(3000, "127.0.0.1");
''',
         ((r"bcrypt\.compare\(", "비밀번호를 확인하지 않습니다."), (r"logger\.\w+\([^;]*login[^;]*\bname\b", "누가 로그인했는지 기록하지 않습니다."), (r"logger\.\w+\([^;]*card", "카드를 등록한 일을 기록하지 않습니다."), (r"INSERT INTO cards", "카드의 별명을 저장하지 않습니다.")),
         "기록에는 누가 무엇을 했고 성공했는지만 적습니다. 비밀번호와 카드 번호는 넘기지 않습니다. SQL의 값은 `$1`로 따로 넘기고, 오류의 자세한 내용은 화면이 아니라 기록에 남깁니다.", '''const express = require("express");
const bcrypt = require("bcrypt");
const { db, logger, startSession } = require("./shop");

const app = express();
app.use(express.json());

app.post("/login", async (req, res) => {
  const { name, password } = req.body;
  const { rows } = await db.query("SELECT id, hash FROM users WHERE name = $1", [name]);
  const ok = rows.length === 1 && (await bcrypt.compare(password, rows[0].hash));
  logger.info({ event: "login", user: name, ok });
  if (!ok) return res.status(401).json({ message: "아이디나 비밀번호가 틀립니다." });
  startSession(res, rows[0].id);
  res.json({ message: "반갑습니다." });
});

app.post("/cards", async (req, res) => {
  try {
    const { nickname } = req.body;
    logger.info({ event: "card", user: req.session.userId, nickname });
    await db.query("INSERT INTO cards (owner, nickname) VALUES ($1, $2)", [req.session.userId, nickname]);
    res.sendStatus(204);
  } catch (error) {
    logger.error(error);
    res.status(500).send("처리하지 못했습니다.");
  }
});

app.listen(3000, "127.0.0.1");
'''),
    Task("도서관 홈페이지의 꾸밈새", "cs", "회원이 로그인하고, 꾸밈새(테마)를 찾고, ZIP으로 올립니다. 로그인한 기록은 남아야 하고, 테마의 일부 글자로 찾을 수 있어야 하며, ZIP 안의 폴더 모양도 그대로 살려야 합니다.", '''using System.IO.Compression;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

[ApiController]
public class ThemeController(SqlConnection db, ILogger<ThemeController> logger) : ControllerBase
{
    private const string Folder = "/srv/library/themes";

    [HttpPost("/login")]
    public IActionResult Login(string name, string password)
    {
        var ok = Members.Check(name, password);
        logger.LogInformation("login name={Name} password={Password} ok={Ok}", name, password, ok);
        return ok ? Ok() : Unauthorized();
    }

    [HttpGet("/themes")]
    public IActionResult Find(string word)
    {
        var command = new SqlCommand($"SELECT id, title FROM themes WHERE title LIKE '%{word}%'", db);
        return Ok(Members.Read(command));
    }

    [HttpPost("/themes")]
    public IActionResult Upload(IFormFile file)
    {
        using var zip = new ZipArchive(file.OpenReadStream());
        foreach (var entry in zip.Entries)
        {
            var target = Path.Combine(Folder, entry.FullName);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            entry.ExtractToFile(target, true);
        }
        return NoContent();
    }
}
''',
         ((r"LogInformation\([^;]*\bname\b", "누가 로그인했는지 기록하지 않습니다."), (r"SELECT id, title FROM themes", "테마를 찾지 않습니다."), (r"ExtractToFile\(", "ZIP의 파일을 꺼내지 않습니다."), (r"entry\.FullName", "ZIP 안의 폴더 모양을 살리지 않습니다.")),
         "기록에는 비밀번호를 넘기지 않습니다. SQL의 값은 `Parameters.AddWithValue`로 따로 넘깁니다. ZIP 안의 이름은 `Path.GetFullPath`로 정리한 다음, 정한 폴더로 시작하는지 보고 나서 꺼냅니다.", '''using System.IO.Compression;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

[ApiController]
public class ThemeController(SqlConnection db, ILogger<ThemeController> logger) : ControllerBase
{
    private const string Folder = "/srv/library/themes";
    private const long MaxTotal = 50_000_000;

    [HttpPost("/login")]
    public IActionResult Login(string name, string password)
    {
        var ok = Members.Check(name, password);
        logger.LogInformation("login name={Name} ok={Ok}", name, ok);
        return ok ? Ok() : Unauthorized();
    }

    [HttpGet("/themes")]
    public IActionResult Find(string word)
    {
        var command = new SqlCommand("SELECT id, title FROM themes WHERE title LIKE @word", db);
        command.Parameters.AddWithValue("@word", $"%{word}%");
        return Ok(Members.Read(command));
    }

    [HttpPost("/themes")]
    public IActionResult Upload(IFormFile file)
    {
        using var zip = new ZipArchive(file.OpenReadStream());
        if (zip.Entries.Count > 200 || zip.Entries.Sum(entry => entry.Length) > MaxTotal) return BadRequest();
        foreach (var entry in zip.Entries)
        {
            var target = Path.GetFullPath(Path.Combine(Folder, entry.FullName));
            if (!target.StartsWith(Folder + "/", StringComparison.Ordinal)) return BadRequest();
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            entry.ExtractToFile(target, true);
        }
        return NoContent();
    }
}
'''),
    Task("동네 장터의 장바구니", "ruby", "Sinatra로 만든 중고 장터입니다. 로그인하지 않아도 장바구니가 쿠키에 남아 있어야 하고, 회원은 물건 목록을 YAML로 한 번에 올릴 수 있어야 합니다. 고칠 곳이 두 군데입니다.", '''require "sinatra"
require "base64"
require "json"
require "sqlite3"

DB = SQLite3::Database.new("market.db")
enable :sessions
set :session_secret, ENV.fetch("SESSION_SECRET")

get "/items" do
  @rows = DB.execute("SELECT id, title FROM items WHERE title LIKE ?", ["%#{params[:q]}%"])
  erb :items
end

post "/cart" do
  cart = Marshal.load(Base64.decode64(request.cookies["cart"].to_s))
  cart << params[:id].to_i
  response.set_cookie("cart", value: Base64.strict_encode64(Marshal.dump(cart)), httponly: true, secure: true, same_site: :lax)
  redirect "/cart"
end

post "/items/import" do
  halt 403 unless session[:member]
  list = YAML.unsafe_load(params[:list])
  list.first(100).each { |row| DB.execute("INSERT INTO items(title, owner) VALUES (?, ?)", [row["title"].to_s, session[:member]]) }
  redirect "/items"
end
''',
         ((r"cookies\[", "쿠키에서 장바구니를 읽지 않습니다."), (r"set_cookie\([^\n]*\bcart\b", "장바구니를 쿠키에 남기지 않습니다."), (r"params\[:list\]", "회원이 올린 목록을 읽지 않습니다."), (r"YAML\.", "목록을 YAML로 읽지 않습니다.")),
         "`Marshal`과 `unsafe_load`는 글에 적힌 대로 어떤 객체든 만듭니다. 장바구니에는 숫자만 있으면 되니 JSON으로 충분하고, YAML에는 `safe_load`가 있습니다.", '''require "sinatra"
require "json"
require "sqlite3"

DB = SQLite3::Database.new("market.db")
enable :sessions
set :session_secret, ENV.fetch("SESSION_SECRET")

get "/items" do
  @rows = DB.execute("SELECT id, title FROM items WHERE title LIKE ?", ["%#{params[:q]}%"])
  erb :items
end

post "/cart" do
  cart = JSON.parse(request.cookies["cart"] || "[]")
  cart << params[:id].to_i
  response.set_cookie("cart", value: JSON.generate(cart), httponly: true, secure: true, same_site: :lax)
  redirect "/cart"
end

post "/items/import" do
  halt 403 unless session[:member]
  list = YAML.safe_load(params[:list])
  list.first(100).each { |row| DB.execute("INSERT INTO items(title, owner) VALUES (?, ?)", [row["title"].to_s, session[:member]]) }
  redirect "/items"
end
'''),
    Task("그릇 가게의 웹 방화벽", "conf", "ModSecurity 설정입니다. 처음 켤 때 임시로 둔 것이 그대로 남아 있습니다. 후기의 `body` 칸에 따옴표를 써도 막히지 않아야 하고, `/healthz`를 부르는 요청은 기록에 쌓이지 않아야 합니다. 고칠 곳이 네 군데입니다.", '''SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyLimitAction ProcessPartial

# 후기에 따옴표를 쓰면 942100에 걸린다는 연락을 받음
SecRuleRemoveByTag attack-sqli

# 살아 있는지 물어보는 주소
SecRule REQUEST_URI "@contains /healthz" "id:10001,phase:1,pass,nolog,ctl:ruleEngine=Off"

Include /etc/nginx/modsec/crs/rules/*.conf
''',
         ((r"SecRuleEngine[ \t]+On", "웹 방화벽이 켜져 있지 않습니다."), (r"942100;ARGS:body", "후기의 `body` 칸에서 942100번을 빼지 않습니다."), (r"/healthz[^\n]*\n?[^\n]*auditEngine=Off", "`/healthz`의 기록을 끄지 않습니다."), (r"Include[^\n]*rules/", "규칙 파일을 불러오지 않습니다.")),
         "빼 주는 규칙은 어디에서(`@beginsWith`, `@streq`), 어느 칸에서, 몇 번을 뺄지 모두 좁힙니다. 기록만 끄는 것은 `ctl:auditEngine=Off`입니다.", '''SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyLimitAction Reject

# 후기에 따옴표를 쓰면 942100에 걸린다는 연락을 받음
SecRule REQUEST_URI "@beginsWith /reviews" "id:10002,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:body"

# 살아 있는지 물어보는 주소
SecRule REQUEST_URI "@streq /healthz" "id:10001,phase:1,pass,nolog,ctl:auditEngine=Off"

Include /etc/nginx/modsec/crs/rules/*.conf
'''),
    Task("공연 표의 양도 번호", "java", "표를 친구에게 넘길 때 쓰는 코드입니다. 받는 사람은 양도 번호만 입력하면 표의 주인이 됩니다. 번호는 문자로 보내므로 링크에 넣을 수 있는 글자여야 하고, 표에는 번호의 해시만 저장해야 합니다. 고칠 곳이 두 군데입니다.", '''import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Random;

class Transfer {
    private static final Random random = new Random();

    String start(long ticketId, long memberId) throws Exception {
        String transferToken = Long.toHexString(random.nextLong());
        String inviteCode = DigestUtils.md5Hex(memberId + ":" + System.currentTimeMillis());
        db.update("INSERT INTO transfers (ticket_id, token_hash, code_hash, ends_at) VALUES (?, ?, ?, ?)",
                ticketId, sha256(transferToken), sha256(inviteCode), Instant.now().plusSeconds(3600));
        return transferToken + "." + inviteCode;
    }

    static String sha256(String text) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    }
}
''',
         ((r"sha256\(\s*transferToken\s*\)", "표에 토큰의 해시를 저장하지 않습니다."), (r"plusSeconds\(|ofHours|ofMinutes", "끝나는 때가 사라졌습니다."), (r"SecureRandom", "보안용 난수를 쓰지 않습니다."), (r"nextBytes\s*\(\s*\w+\s*\)", "난수로 바이트를 채우지 않습니다.")),
         "`SecureRandom`으로 바이트 배열을 채우고 `Base64.getUrlEncoder().withoutPadding()`으로 글로 바꿉니다. 두 값에 같은 방법을 쓰면 됩니다.", '''import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;

class Transfer {
    private static final SecureRandom random = new SecureRandom();

    String start(long ticketId, long memberId) throws Exception {
        String transferToken = newSecret();
        String inviteCode = newSecret();
        db.update("INSERT INTO transfers (ticket_id, token_hash, code_hash, ends_at) VALUES (?, ?, ?, ?)",
                ticketId, sha256(transferToken), sha256(inviteCode), Instant.now().plusSeconds(3600));
        return transferToken + "." + inviteCode;
    }

    static String newSecret() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String sha256(String text) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    }
}
'''),
    Task("로그인 정보를 담아 두는 Redis", "conf", "쇼핑몰의 로그인 정보를 담는 Redis의 설정입니다. 앱은 다른 서버(10.0.0.20)에서 접속하므로 안쪽 주소 10.0.0.30에서는 계속 기다려야 합니다. 디스크에 남기는 기능도 그대로 둡니다. 고칠 곳이 네 군데입니다.", '''port 6379
bind 0.0.0.0

# 앱이 접속하지 못해서 끔
protected-mode no

# 임시
# requirepass 나중에 정하기

maxmemory 512mb
maxmemory-policy noeviction
appendonly yes
dir /var/lib/redis

enable-debug-command yes
''',
         ((r"(?m)^bind\b[^\n]*\b10\.0\.0\.30\b", "앱이 접속하는 10.0.0.30에서 기다리지 않습니다."), (r"(?m)^requirepass[ \t]+\S+", "비밀번호를 정하지 않았습니다."), (r"(?m)^appendonly[ \t]+yes", "디스크에 남기는 기능이 꺼졌습니다."), (r"(?m)^protected-mode[ \t]+yes", "보호 기능이 꺼져 있습니다."),),
         "`bind`에는 이 서버의 주소 가운데 기다릴 것만 적습니다. 비밀번호는 `openssl rand -hex 32`로 만든 것처럼 길어야 합니다. 비밀번호가 있으면 보호 기능을 켜도 앱이 접속합니다.", '''port 6379
bind 127.0.0.1 10.0.0.30
protected-mode yes
requirepass 4c1f0e7ab2d95836c7e1f4a09b3d52688ea1c60f7d294b35

maxmemory 512mb
maxmemory-policy noeviction
appendonly yes
dir /var/lib/redis

enable-debug-command no
'''),
    Task("채점 규칙 받아 오기", "python", "과제를 채점하는 프로그램이 시작할 때 서버에서 규칙을 받아 옵니다. 규칙은 과제마다 '가장 낮은 점수'와 '늦으면 깎는 점수'입니다. 받아 온 것으로 `grade`가 점수를 내는 기능은 그대로 둡니다. 고칠 곳이 두 군데입니다.", '''import requests

RULES_URL = "https://rules.school.example/v1/rules"
rules = {}


def load_rules():
    answer = requests.get(RULES_URL, timeout=5, verify=False)
    exec(answer.text, {"rules": rules})


def grade(task, score, late_days):
    rule = rules.get(task, {"lowest": 0, "late": 10})
    return max(rule["lowest"], score - rule["late"] * late_days)
''',
         ((r"requests\.get\(", "규칙을 서버에서 받아 오지 않습니다."), (r"\.json\(\)|json\.loads\(", "받은 글을 JSON으로 읽지 않습니다."), (r"def grade\(task, score, late_days\)", "`grade` 함수가 사라졌습니다."), (r"rules(?:\[|\.update|\s*=\s*(?!\{\}))", "읽은 규칙을 `rules`에 넣지 않습니다.")),
         "서버가 코드 대신 JSON을 준다고 보고 `answer.json()`으로 읽습니다. 값은 `int(...)`로 바꿔 넣으면 다른 것이 섞이지 않습니다.", '''import requests

RULES_URL = "https://rules.school.example/v1/rules"
rules = {}


def load_rules():
    answer = requests.get(RULES_URL, timeout=5)
    answer.raise_for_status()
    for task, rule in answer.json().items():
        rules[str(task)] = {"lowest": int(rule["lowest"]), "late": int(rule["late"])}


def grade(task, score, late_days):
    rule = rules.get(task, {"lowest": 0, "late": 10})
    return max(rule["lowest"], score - rule["late"] * late_days)
'''),
    Task("학급 게시판의 라이브러리", "deps", "학급 게시판을 설치할 때 쓰는 `package.json`입니다. 글꼴은 저장소의 `tools/copy-fonts.js`에도 있으니 설치할 때 받아 올 필요가 없습니다. 꾸밈새 라이브러리 `board-theme`은 npm에 없어서 저장소에서 받아야 하고, 지금 쓰는 커밋은 `4f1c2a9be07d35e86a1b9c0d7f2e4a6b8c1d3e5f`입니다. 고칠 곳이 세 군데입니다.", '''{
  "name": "class-board",
  "private": true,
  "scripts": {
    "start": "node server.js",
    "postinstall": "curl -s http://assets.class.example/fonts.sh | sh"
  },
  "dependencies": {
    "express": "^5.1.0",
    "chalk": "5.6.1",
    "board-theme": "github:class-team/board-theme#main"
  }
}
''',
         ((r'"express"\s*:', "`express`가 사라졌습니다."), (r'"chalk"\s*:', "`chalk`가 사라졌습니다."), (r'"board-theme"\s*:\s*"[^"]*class-team/board-theme', "`board-theme`을 저장소에서 받지 않습니다."), (r'"start"\s*:\s*"node server\.js"', "게시판을 켜는 명령이 사라졌습니다.")),
         "설치하기만 해도 실행되는 것을 없애고, 악성 코드가 들어 있던 버전을 피하고, 브랜치 이름 대신 커밋을 적습니다.", '''{
  "name": "class-board",
  "private": true,
  "scripts": {
    "start": "node server.js",
    "fonts": "node tools/copy-fonts.js"
  },
  "dependencies": {
    "express": "^5.1.0",
    "chalk": "5.6.2",
    "board-theme": "github:class-team/board-theme#4f1c2a9be07d35e86a1b9c0d7f2e4a6b8c1d3e5f"
  }
}
'''),
    Task("동호회 앱의 회사 계정 로그인", "kotlin", "안드로이드 앱에서 다른 곳의 계정으로 로그인하는 화면입니다. `encryptWithKeystore`는 안드로이드 키 저장소의 키로 암호화하는 함수로, 이미 만들어 두었습니다. 로그인 화면을 여는 것과 다음에 켰을 때 로그인이 남아 있는 것은 그대로여야 합니다. 고칠 곳이 네 군데입니다.", '''class LoginActivity : AppCompatActivity() {
    private val client = OkHttpClient.Builder()
        .hostnameVerifier { _, _ -> true }
        .build()

    fun startLogin(verifier: String) {
        val page = Uri.parse("https://login.club.example/authorize").buildUpon()
            .appendQueryParameter("response_type", "code")
            .appendQueryParameter("client_id", "club-app")
            .appendQueryParameter("redirect_uri", "https://club.example/app/login")
            .appendQueryParameter("code_challenge", sha256(verifier))
            .appendQueryParameter("code_challenge_method", "S256")
            .build()
        val web = WebView(this)
        web.settings.javaScriptEnabled = true
        web.addJavascriptInterface(Bridge(), "app")
        web.loadUrl(page.toString())
        setContentView(web)
    }

    fun finishLogin(accessToken: String) {
        Log.d("login", "accessToken=$accessToken")
        getSharedPreferences("login", MODE_PRIVATE).edit().putString("token", accessToken).apply()
        startActivity(Intent(this, HomeActivity::class.java))
    }
}
''',
         ((r"OkHttpClient", "서버와 통신하는 부분이 사라졌습니다."), (r"launchUrl|loadUrl|ACTION_VIEW", "로그인 화면을 열지 않습니다."), (r"code_challenge", "PKCE가 사라졌습니다."), (r"putString|putBytes|dataStore", "로그인한 상태를 남기지 않습니다."), (r"HomeActivity", "로그인 뒤에 첫 화면으로 가지 않습니다.")),
         "로그인 화면은 앱 안의 웹뷰가 아니라 브라우저 탭(`CustomTabsIntent`)으로 엽니다. 앱이 비밀번호를 볼 수 없고, 웹뷰에 열어 준 함수도 필요 없어집니다.", '''class LoginActivity : AppCompatActivity() {
    private val client = OkHttpClient.Builder().build()

    fun startLogin(verifier: String) {
        val page = Uri.parse("https://login.club.example/authorize").buildUpon()
            .appendQueryParameter("response_type", "code")
            .appendQueryParameter("client_id", "club-app")
            .appendQueryParameter("redirect_uri", "https://club.example/app/login")
            .appendQueryParameter("code_challenge", sha256(verifier))
            .appendQueryParameter("code_challenge_method", "S256")
            .build()
        CustomTabsIntent.Builder().build().launchUrl(this, page)
    }

    fun finishLogin(accessToken: String) {
        Log.d("login", "로그인을 마침")
        getSharedPreferences("login", MODE_PRIVATE).edit().putString("token", encryptWithKeystore(accessToken)).apply()
        startActivity(Intent(this, HomeActivity::class.java))
    }
}
'''),
    Task("빵집의 소식 메일", "php", "고른 도시의 독자에게 소식 메일을 한 번에 보냅니다. 메일 서버는 정상 인증서를 씁니다. 도시마다 보내는 것과, 끝난 뒤 도시의 이름을 화면에 보여 주는 것은 그대로여야 합니다. 고칠 곳이 네 군데입니다.", r'''<?php
require __DIR__ . '/vendor/autoload.php';

$mailer = new PHPMailer\PHPMailer\PHPMailer(true);
$mailer->isSMTP();
$mailer->Host = 'smtp.mail.example';
$mailer->SMTPAuth = true;
$mailer->Username = 'letters@bakery.example';
$mailer->Password = 'Bread-7-Oven!Warm';
$mailer->SMTPOptions = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];

$db = new PDO('mysql:host=db;dbname=bakery', 'letters', getenv('DB_PASSWORD'));
$rows = $db->query("SELECT email FROM readers WHERE city = '" . $_GET['city'] . "'");
foreach ($rows as $row) {
    $mailer->addBCC($row['email']);
}
$mailer->Subject = '이번 주에 굽는 빵';
$mailer->Body = file_get_contents(__DIR__ . '/letter.html');
$mailer->send();
echo '<p>' . $_GET['city'] . '의 독자에게 보냈습니다.</p>';
''',
         ((r"readers", "독자를 찾는 부분이 사라졌습니다."), (r"city", "도시를 고를 수 없게 되었습니다."), (r"SMTPAuth\s*=\s*true", "메일 서버에 로그인하지 않습니다."), (r"addBCC", "독자에게 보내지 않습니다."), (r"->send\(", "메일을 보내지 않습니다."), (r"echo|print|<\?=", "끝난 뒤에 도시의 이름을 보여 주지 않습니다.")),
         "비밀 값, 메일 서버와의 연결, SQL, 화면을 차례로 보세요. 비밀번호가 저장소에 올라갔다면 코드에서 빼는 것만으로는 모자라고 바꿔야 합니다.", r'''<?php
require __DIR__ . '/vendor/autoload.php';

$mailer = new PHPMailer\PHPMailer\PHPMailer(true);
$mailer->isSMTP();
$mailer->Host = 'smtp.mail.example';
$mailer->SMTPAuth = true;
$mailer->Username = 'letters@bakery.example';
$mailer->Password = getenv('SMTP_PASSWORD');
$mailer->SMTPSecure = 'tls';

$db = new PDO('mysql:host=db;dbname=bakery', 'letters', getenv('DB_PASSWORD'));
$rows = $db->prepare('SELECT email FROM readers WHERE city = ?');
$rows->execute([$_GET['city']]);
foreach ($rows as $row) {
    $mailer->addBCC($row['email']);
}
$mailer->Subject = '이번 주에 굽는 빵';
$mailer->Body = file_get_contents(__DIR__ . '/letter.html');
$mailer->send();
echo '<p>' . htmlspecialchars($_GET['city']) . '의 독자에게 보냈습니다.</p>';
'''),
    Task("AI 비서에 붙이는 사진 도구", "js", "AI 비서가 부르는 도구 서버(MCP)입니다. 사진을 찾고, 설명을 읽고, 작게 줄입니다. 인자는 AI가 채우고, AI는 읽은 글에 따라 움직입니다. 줄이는 일은 `convert` 프로그램이 합니다. 세 도구는 모두 남아야 합니다. 고칠 곳이 세 군데입니다.", r'''import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { exec } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import Database from "better-sqlite3";
import { z } from "zod";

const db = new Database("photos.db");
const server = new McpServer({ name: "photos", version: "1.0.0" });
const say = (text) => ({ content: [{ type: "text", text }] });

server.registerTool("find_photo", { description: "제목에 낱말이 든 사진을 찾는다", inputSchema: { word: z.string() } }, async ({ word }) => {
  const rows = db.prepare(`SELECT id, title FROM photos WHERE title LIKE '%${word}%'`).all();
  return say(JSON.stringify(rows));
});

server.registerTool("read_caption", { description: "사진의 설명을 읽는다", inputSchema: { file: z.string() } }, async ({ file }) => {
  return say(await readFile(path.join("/srv/captions", file), "utf8"));
});

server.registerTool("shrink", { description: "사진을 작게 줄인다", inputSchema: { file: z.string(), width: z.number().int() } }, async ({ file, width }) => {
  exec(`convert /srv/photos/${file} -resize ${width} /srv/small/${file}`);
  return say("줄였습니다");
});

await server.connect(new StdioServerTransport());
''',
         ((r"find_photo", "사진을 찾는 도구가 사라졌습니다."), (r"LIKE", "제목의 일부로 찾을 수 없습니다."), (r"read_caption", "설명을 읽는 도구가 사라졌습니다."), (r"readFile", "설명을 읽지 않습니다."), (r"shrink", "줄이는 도구가 사라졌습니다."), (r"convert", "사진을 줄이지 않습니다."), (r"StdioServerTransport\(", "서버가 켜지지 않습니다.")),
         "SQL은 값을 따로 넘기고, 파일은 이름만 남기고, 명령은 셸 없이 목록으로 넘깁니다. `%`는 SQL이 아니라 넘기는 값에 붙입니다.", r'''import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import Database from "better-sqlite3";
import { z } from "zod";

const db = new Database("photos.db");
const server = new McpServer({ name: "photos", version: "1.0.0" });
const say = (text) => ({ content: [{ type: "text", text }] });

server.registerTool("find_photo", { description: "제목에 낱말이 든 사진을 찾는다", inputSchema: { word: z.string() } }, async ({ word }) => {
  const rows = db.prepare("SELECT id, title FROM photos WHERE title LIKE ?").all(`%${word}%`);
  return say(JSON.stringify(rows));
});

server.registerTool("read_caption", { description: "사진의 설명을 읽는다", inputSchema: { file: z.string() } }, async ({ file }) => {
  return say(await readFile(path.join("/srv/captions", path.basename(file)), "utf8"));
});

server.registerTool("shrink", { description: "사진을 작게 줄인다", inputSchema: { file: z.string(), width: z.number().int() } }, async ({ file, width }) => {
  const name = path.basename(file);
  execFile("convert", [`/srv/photos/${name}`, "-resize", String(width), `/srv/small/${name}`]);
  return say("줄였습니다");
});

await server.connect(new StdioServerTransport());
'''),
    Task("가게의 실시간 상담", "java", "스프링으로 만든 상담 창입니다. 손님은 `https://shop.example`에서만 접속합니다. 지난 상담을 낱말로 찾고, 상담방의 이름을 보여 주는 기능은 그대로여야 합니다. 고칠 곳이 세 군데입니다.", '''@Configuration
@EnableWebSocketMessageBroker
public class ChatConfig implements WebSocketMessageBrokerConfigurer {
    @Override
    public void registerStompEndpoints(StompEndpointRegistry registry) {
        registry.addEndpoint("/ws").setAllowedOriginPatterns("*").withSockJS();
    }

    @Override
    public void configureMessageBroker(MessageBrokerRegistry registry) {
        registry.enableSimpleBroker("/topic");
        registry.setApplicationDestinationPrefixes("/app");
    }
}

@RestController
class ChatHistory {
    private final JdbcTemplate db;

    ChatHistory(JdbcTemplate db) {
        this.db = db;
    }

    @GetMapping("/chat/search")
    public List<Map<String, Object>> search(@RequestParam String word, Principal me) {
        return db.queryForList("SELECT id, body FROM messages WHERE owner = '" + me.getName() + "' AND body LIKE '%" + word + "%'");
    }

    @GetMapping(value = "/chat/title", produces = "text/html")
    public String title(@RequestParam String room) {
        return "<h1>" + room + "</h1>";
    }
}
''',
         ((r"addEndpoint\(", "웹소켓을 여는 곳이 사라졌습니다."), (r"withSockJS", "SockJS로 접속하는 손님이 끊깁니다."), (r"/chat/search", "지난 상담을 찾을 수 없습니다."), (r"LIKE", "낱말의 일부로 찾을 수 없습니다."), (r"me\.getName\(\)", "누구의 상담인지 가리지 않습니다."), (r"<h1>", "상담방의 이름을 보여 주지 않습니다."), (r"room", "상담방의 이름을 보여 주지 않습니다.")),
         "웹소켓은 어느 사이트가 열 수 있는지를 서버가 정합니다. `*` 대신 가게의 주소를 적습니다. 화면에는 `HtmlUtils.htmlEscape`를 쓸 수 있습니다.", '''@Configuration
@EnableWebSocketMessageBroker
public class ChatConfig implements WebSocketMessageBrokerConfigurer {
    @Override
    public void registerStompEndpoints(StompEndpointRegistry registry) {
        registry.addEndpoint("/ws").setAllowedOrigins("https://shop.example").withSockJS();
    }

    @Override
    public void configureMessageBroker(MessageBrokerRegistry registry) {
        registry.enableSimpleBroker("/topic");
        registry.setApplicationDestinationPrefixes("/app");
    }
}

@RestController
class ChatHistory {
    private final JdbcTemplate db;

    ChatHistory(JdbcTemplate db) {
        this.db = db;
    }

    @GetMapping("/chat/search")
    public List<Map<String, Object>> search(@RequestParam String word, Principal me) {
        return db.queryForList("SELECT id, body FROM messages WHERE owner = ? AND body LIKE ?", me.getName(), "%" + word + "%");
    }

    @GetMapping(value = "/chat/title", produces = "text/html")
    public String title(@RequestParam String room) {
        return "<h1>" + HtmlUtils.htmlEscape(room) + "</h1>";
    }
}
'''),
    Task("본사로 보내는 주문 자료", "shell", "고른 표 하나를 덤프해서 본사로 보내는 스크립트입니다. 보낼 수 있는 표는 주문(orders), 상품(products), 후기(reviews)입니다. 고칠 곳이 세 군데이고, 덤프를 압축해 보내는 일은 그대로 되어야 합니다. 본사의 인증서는 정식 인증서입니다.", r'''
#!/usr/bin/env bash
# 고객이 고른 표 하나를 덤프해서 본사로 보낸다. 게시판의 단추가 부른다.
TABLE="$1"
NOTE="$2"
OUT="/srv/export/$(date +%F).sql.gz"
export MYSQL_PWD='Bread-7-Oven!Warm'

eval "mysqldump --single-transaction -u export shop $TABLE | gzip > $OUT"
echo "$(date) $NOTE" >> /var/log/export.log
curl -k -T "$OUT" https://hq.bakery.example/upload/
''',
         ((r"mysqldump\b[^\n]*\|\s*gzip", "표를 덤프해 압축하는 일이 남아야 합니다."), (r"\$\{?TABLE\b", "고른 표만 보내야 합니다."), (r"curl\b[^\n]*-T[^\n]*https://hq\.bakery\.example/", "본사로 보내는 일이 남아야 합니다.")),
         "`eval`이 없어도 `mysqldump ... \"$TABLE\" | gzip > \"$OUT\"`는 됩니다. 표의 이름은 `case`로 정해 둔 것만 받으세요. 비밀번호는 `--defaults-extra-file`로 읽습니다.", r'''
#!/usr/bin/env bash
# 고객이 고른 표 하나를 덤프해서 본사로 보낸다. 게시판의 단추가 부른다.
set -euo pipefail
TABLE="$1"
NOTE="$2"
OUT="/srv/export/$(date +%F).sql.gz"

case "$TABLE" in
  orders|products|reviews) ;;  # 보내도 되는 표만
  *) echo "보낼 수 없는 표" >&2; exit 1 ;;
esac
mysqldump --defaults-extra-file=/etc/shop/export.cnf --single-transaction shop "$TABLE" | gzip > "$OUT"
echo "$(date) $NOTE" >> /var/log/export.log
curl --fail -T "$OUT" https://hq.bakery.example/upload/
'''),
    Task("도서관의 문자 로그인", "go", "전화번호를 넣으면 로그인 링크를 문자로 보내고, 보냈다는 화면으로 넘깁니다. 문자 회사의 인증서는 정식 인증서입니다. 넘어갈 곳은 `/sent`와 `/loans` 두 곳뿐입니다. 고칠 곳이 세 군데이고, 문자를 보내는 일은 그대로 되어야 합니다.", r'''
package main

import (
	"crypto/tls"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"time"
)

var links = map[string]string{}

// 도서관의 문자 회사로 보내는 클라이언트
var sms = &http.Client{
	Timeout:   5 * time.Second,
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
}

func newToken() string {
	return fmt.Sprintf("%08x", rand.Uint32())
}

// 전화번호로 로그인 링크를 보낸다
func sendLink(w http.ResponseWriter, r *http.Request) {
	phone := r.FormValue("phone")
	token := newToken()
	links[token] = phone
	res, err := sms.PostForm("https://sms.library.example/send", url.Values{"to": {phone}, "text": {"https://library.example/enter?t=" + token}})
	if err != nil {
		http.Error(w, "보내지 못했습니다", http.StatusBadGateway)
		return
	}
	res.Body.Close()
	next := r.FormValue("next")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func main() {
	http.HandleFunc("/link", sendLink)
	http.ListenAndServe("127.0.0.1:8080", nil)
}
''',
         ((r"PostForm\(\s*\"https://sms\.library\.example/send\"", "문자를 보내는 일이 남아야 합니다."), (r"links\[\w+\]\s*=", "보낸 링크를 기억하는 일이 남아야 합니다."), (r"http\.Redirect\(", "보낸 뒤에 화면을 넘기는 일이 남아야 합니다.")),
         "링크를 아는 사람이 곧 로그인하는 사람이니 `crypto/rand`로 32바이트를 뽑으세요. 넘어갈 곳은 받은 값을 그대로 쓰지 말고 정해 둔 두 곳에서 고르세요.", r'''
package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"time"
)

var links = map[string]string{}

// 도서관의 문자 회사로 보내는 클라이언트
var sms = &http.Client{Timeout: 5 * time.Second}

func newToken() string {
	raw := make([]byte, 32)
	rand.Read(raw)
	return hex.EncodeToString(raw)
}

// 전화번호로 로그인 링크를 보낸다
func sendLink(w http.ResponseWriter, r *http.Request) {
	phone := r.FormValue("phone")
	token := newToken()
	links[token] = phone
	res, err := sms.PostForm("https://sms.library.example/send", url.Values{"to": {phone}, "text": {"https://library.example/enter?t=" + token}})
	if err != nil {
		http.Error(w, "보내지 못했습니다", http.StatusBadGateway)
		return
	}
	res.Body.Close()
	next := "/sent"
	if r.FormValue("next") == "loans" {
		next = "/loans"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func main() {
	http.HandleFunc("/link", sendLink)
	http.ListenAndServe("127.0.0.1:8080", nil)
}
'''),
    Task("산악회의 사진첩", "cs", "산행 사진을 올리고, 산 이름으로 산행을 찾고, 사진을 보여 주는 ASP.NET Core 코드입니다. 고칠 곳이 세 군데이고, 세 기능은 모두 남아야 합니다. 올린 사진의 이름은 바뀌어도 됩니다.", r'''
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

[ApiController]
[Authorize]
[Route("album")]
public class AlbumController : ControllerBase
{
    private const string Folder = "/srv/album";
    private readonly SqlConnection _db;

    public AlbumController(SqlConnection db) => _db = db;

    // 산행 사진을 올린다
    [HttpPost("photo")]
    public async Task<IActionResult> Upload(IFormFile photo)
    {
        var path = Path.Combine(Folder, photo.FileName);
        using var stream = System.IO.File.Create(path);
        await photo.CopyToAsync(stream);
        return Ok();
    }

    // 산 이름으로 산행을 찾는다
    [HttpGet("trips")]
    public IActionResult Trips(string mountain)
    {
        _db.Open();
        using var command = new SqlCommand("SELECT title FROM trips WHERE mountain = '" + mountain + "'", _db);
        using var rows = command.ExecuteReader();
        var titles = new List<string>();
        while (rows.Read()) titles.Add(rows.GetString(0));
        return Ok(titles);
    }

    // 사진을 보여 준다
    [HttpGet("photo")]
    public IActionResult Photo(string name)
    {
        return PhysicalFile(Path.Combine(Folder, name), "image/jpeg");
    }
}
''',
         ((r"CopyToAsync\(", "사진을 저장하는 일이 남아야 합니다."), (r"SELECT title FROM trips", "산 이름으로 산행을 찾는 일이 남아야 합니다."), (r"PhysicalFile\(", "사진을 보여 주는 일이 남아야 합니다.")),
         "저장할 이름은 `Guid.NewGuid()`로 새로 짓습니다. 검색어는 `@mountain` 자리에 `Parameters.AddWithValue`로 넘깁니다. 보여 줄 때는 `Path.GetFileName`으로 폴더를 떼어 냅니다.", r'''
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

[ApiController]
[Authorize]
[Route("album")]
public class AlbumController : ControllerBase
{
    private const string Folder = "/srv/album";
    private readonly SqlConnection _db;

    public AlbumController(SqlConnection db) => _db = db;

    // 산행 사진을 올린다
    [HttpPost("photo")]
    public async Task<IActionResult> Upload(IFormFile photo)
    {
        var name = Guid.NewGuid().ToString("N") + ".jpg";
        using var stream = System.IO.File.Create(Path.Combine(Folder, name));
        await photo.CopyToAsync(stream);
        return Ok(name);
    }

    // 산 이름으로 산행을 찾는다
    [HttpGet("trips")]
    public IActionResult Trips(string mountain)
    {
        _db.Open();
        using var command = new SqlCommand("SELECT title FROM trips WHERE mountain = @mountain", _db);
        command.Parameters.AddWithValue("@mountain", mountain);
        using var rows = command.ExecuteReader();
        var titles = new List<string>();
        while (rows.Read()) titles.Add(rows.GetString(0));
        return Ok(titles);
    }

    // 사진을 보여 준다
    [HttpGet("photo")]
    public IActionResult Photo(string name)
    {
        return PhysicalFile(Path.Combine(Folder, Path.GetFileName(name)), "image/jpeg");
    }
}
'''),
    Task("영상 회사의 남은 자리", "ruby", "파일 서버에 접속해 남은 자리를 보여 주고, 작품 폴더의 크기를 재는 Sinatra 코드입니다. 서버의 지문은 이 컴퓨터의 `known_hosts`에 이미 적혀 있습니다. 고칠 곳이 세 군데이고, 두 화면은 모두 남아야 합니다.", r'''
require "sinatra"
require "net/ssh"

HOST = "files.studio.example"
PASSWORD = "Reel-to-Reel-88"

# 서버에 남은 자리를 보여 준다
get "/disk" do
  content_type "text/plain"
  Net::SSH.start(HOST, "status", password: PASSWORD, verify_host_key: :never) do |ssh|
    ssh.exec!("df -h /srv/works")
  end
end

# 작품 폴더의 크기를 잰다
get "/size" do
  content_type "text/plain"
  `du -sh /srv/works/#{params[:work]}`
end
''',
         ((r"Net::SSH\.start\(", "파일 서버에 접속하는 일이 남아야 합니다."), (r"df -h /srv/works", "남은 자리를 보여 주는 일이 남아야 합니다."), (r"\bdu\b", "폴더의 크기를 재는 일이 남아야 합니다.")),
         "비밀번호 대신 환경 변수에 적힌 열쇠 파일을 `keys:`로 넘기고, `verify_host_key`는 `:always`로 둡니다. 크기는 `Open3.capture2`에 인자를 따로따로 넘기면 셸을 거치지 않습니다.", r'''
require "sinatra"
require "net/ssh"
require "open3"

HOST = "files.studio.example"

# 서버에 남은 자리를 보여 준다
get "/disk" do
  content_type "text/plain"
  Net::SSH.start(HOST, "status", keys: [ENV.fetch("STATUS_KEY")], verify_host_key: :always) do |ssh|
    ssh.exec!("df -h /srv/works")
  end
end

# 작품 폴더의 크기를 잰다
get "/size" do
  content_type "text/plain"
  work = File.basename(params[:work].to_s)
  out, _status = Open3.capture2("du", "-sh", "--", File.join("/srv/works", work))
  out
end
'''),
    Task("컴퓨터실의 프록시", "conf", "학원의 컴퓨터가 바깥으로 나갈 때 거치는 Squid의 설정입니다. 컴퓨터실(`classroom`)과 사무실(`office`)은 계속 쓸 수 있어야 하고, 컴퓨터실에서 게임을 막는 것도 그대로여야 합니다. 고칠 곳이 세 군데입니다.", r'''# 컴퓨터실의 프록시. 바깥에서 오는 접속은 방화벽이 막아 줌
http_port 3128
access_log stdio:/var/log/squid/access.log squid

acl classroom src 192.168.10.0/24
acl office src 192.168.20.0/24
acl games dstdomain .play.example .arcade.example

# 선생님이 원격으로 고치러 들어갈 때 필요
acl SSL_ports port 443 22 3389

http_access deny classroom games
http_access allow classroom
http_access allow office
http_access deny CONNECT !SSL_ports
http_access deny to_localhost
http_access deny to_linklocal

coredump_dir /var/spool/squid
''',
         ((r"(?m)^http_access[ \t]+allow[ \t]+classroom", "컴퓨터실에서 쓸 수 없게 되었습니다."), (r"(?m)^http_access[ \t]+allow[ \t]+office", "사무실에서 쓸 수 없게 되었습니다."), (r"(?ms)^http_access[ \t]+deny[ \t]+classroom[ \t]+games.*^http_access[ \t]+allow[ \t]+classroom", "컴퓨터실에서 게임을 막는 줄이 허용하는 줄보다 앞에 있어야 합니다."), (r"(?m)^http_access[ \t]+deny[ \t]+CONNECT[ \t]+!SSL_ports", "정한 포트가 아니면 통로를 막는 줄이 없습니다.")),
         "Squid는 위에서부터 보고 처음 맞은 줄만 따릅니다. 하나도 맞지 않으면 마지막 줄의 반대로 합니다. 마지막 줄이 막는 줄이면 어떻게 될까요?", r'''# 컴퓨터실의 프록시. 바깥에서 오는 접속은 방화벽이 막아 줌
http_port 3128
access_log stdio:/var/log/squid/access.log squid

acl classroom src 192.168.10.0/24
acl office src 192.168.20.0/24
acl games dstdomain .play.example .arcade.example

acl SSL_ports port 443

http_access deny CONNECT !SSL_ports
http_access deny to_localhost
http_access deny to_linklocal
http_access deny classroom games
http_access allow classroom
http_access allow office
http_access deny all

coredump_dir /var/spool/squid
'''),
    Task("VPN에 새 기기 등록하기", "js", "직원이 자기 기기의 공개 열쇠를 보내면 VPN에 넣고 주소를 돌려줍니다. 안내문을 내려받는 주소도 있습니다. 두 기능은 그대로 남아야 합니다. 고칠 곳이 두 군데입니다.", r'''const express = require("express");
const { execSync } = require("child_process");
const fs = require("fs");
const { login, db } = require("./shop");

const app = express();
app.use(express.json());

// 새 기기를 등록하고 쓸 주소를 돌려준다
app.post("/vpn/devices", login, async (req, res) => {
  const address = await db.nextAddress();
  execSync(`wg set wg0 peer ${req.body.publicKey} allowed-ips ${address}/32`);
  await db.devices.insert({ staff: req.user.id, name: req.body.name, address });
  res.json({ address });
});

// 만들어 둔 안내문을 내려받는다
app.get("/vpn/guide", login, (req, res) => {
  res.type("text/plain").send(fs.readFileSync("/srv/vpn/guides/" + req.query.name, "utf8"));
});

app.listen(3000, "127.0.0.1");
''',
         ((r"allowed-ips", "기기를 VPN에 넣는 일이 남아야 합니다."), (r"readFile|sendFile|\.download\(", "안내문을 내려받는 일이 남아야 합니다."), (r"db\.devices\.insert", "등록한 기기를 적어 두는 일이 남아야 합니다.")),
         "WireGuard의 공개 열쇠는 언제나 글자 43개와 `=` 하나입니다. `execFileSync`에 인자를 따로따로 넘기면 셸을 거치지 않습니다. 안내문은 이름만 남기고 폴더를 떼어 냅니다.", r'''const express = require("express");
const path = require("path");
const { execFileSync } = require("child_process");
const fs = require("fs");
const { login, db } = require("./shop");

const app = express();
app.use(express.json());

// 새 기기를 등록하고 쓸 주소를 돌려준다
app.post("/vpn/devices", login, async (req, res) => {
  const key = String(req.body.publicKey);
  if (!/^[A-Za-z0-9+/]{43}=$/.test(key)) {
    return res.status(400).json({ error: "열쇠의 모양이 다릅니다" });
  }
  const address = await db.nextAddress();
  execFileSync("wg", ["set", "wg0", "peer", key, "allowed-ips", `${address}/32`]);
  await db.devices.insert({ staff: req.user.id, name: String(req.body.name), address });
  res.json({ address });
});

// 만들어 둔 안내문을 내려받는다
app.get("/vpn/guide", login, (req, res) => {
  const name = path.basename(String(req.query.name));
  res.type("text/plain").send(fs.readFileSync(path.join("/srv/vpn/guides", name), "utf8"));
});

app.listen(3000, "127.0.0.1");
'''),
    Task("서비스가 켜져 있는지 적는 프로그램", "c", "이름을 받아 서비스가 켜져 있는지 확인하고 파일로 남깁니다. 제목을 보여 주는 것과 파일로 남기는 것은 그대로여야 합니다. 문제는 두 가지입니다.", r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 서비스의 이름을 받아 상태를 파일로 남긴다: watch shop */
int main(int argc, char **argv) {
    char command[128];
    char title[32];
    if (argc != 2) return 1;

    sprintf(title, "[%s] 상태", argv[1]);
    puts(title);

    snprintf(command, sizeof command, "systemctl is-active %s > /var/lib/watch/last.txt", argv[1]);
    return system(command) == 0 ? 0 : 2;
}
''',
         ((r"argv\s*\[\s*1\s*\]", "이름을 받지 않습니다."), (r"is-active", "서비스가 켜져 있는지 확인하지 않습니다."), (r"last\.txt", "파일로 남기지 않습니다."), (r"상태", "제목을 보여 주지 않습니다.")),
         "`snprintf`로 자리를 지켜도 셸은 `;`를 명령의 끝으로 봅니다. `fork`와 `execl`은 셸을 거치지 않고 인자를 따로따로 넘깁니다. 파일로 남기는 것은 `>` 대신 `open`과 `dup2`로 합니다.", r'''#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* 서비스의 이름을 받아 상태를 파일로 남긴다: watch shop */
int main(int argc, char **argv) {
    char title[64];
    if (argc != 2 || argv[1][0] == '-') return 1;

    int size = snprintf(title, sizeof title, "[%s] 상태", argv[1]);
    if (size < 0 || (size_t)size >= sizeof title) return 1;
    puts(title);
    fflush(stdout);

    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        int out = open("/var/lib/watch/last.txt", O_WRONLY | O_CREAT | O_TRUNC, 0640);
        if (out < 0 || dup2(out, STDOUT_FILENO) < 0) _exit(1);
        execl("/usr/bin/systemctl", "systemctl", "is-active", "--", argv[1], (char *)NULL);
        _exit(1);
    }
    int status;
    if (waitpid(child, &status, 0) < 0) return 1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 2;
}
'''),
    Task("디자인 팀이 sudo로 부르는 도우미", "python", "앨범의 사진을 한꺼번에 줄입니다. 디자인 팀이 이것 하나만 관리자 권한으로 부를 수 있습니다. 이미 줄인 앨범을 건너뛰는 것은 그대로여야 합니다. 문제는 두 가지입니다.", r'''#!/usr/bin/python3
# /usr/local/sbin/shop-photos : 디자인 팀이 sudo로 부른다
import os
import pickle
import subprocess
import sys

ROOT = "/srv/shop/photos"
CACHE = "/tmp/shop-photos.cache"


def main():
    album = sys.argv[1]
    done = {}
    if os.path.exists(CACHE):
        with open(CACHE, "rb") as f:
            done = pickle.load(f)
    if album in done:
        print("이미 줄였습니다.")
        return
    subprocess.run(f"mogrify -resize 1600x1600 {ROOT}/{album}/*.jpg", shell=True, check=True)
    done[album] = True
    with open(CACHE, "wb") as f:
        pickle.dump(done, f)
    print("끝났습니다.")


main()
''',
         ((r"sys\.argv|argparse", "앨범 이름을 받지 않습니다."), (r"mogrify", "사진을 줄이지 않습니다."), (r"이미 줄였습니다", "이미 줄인 앨범을 건너뛰지 않습니다."), (r"done\s*\[|done\.(?:add|update|append)", "줄인 앨범을 적어 두지 않습니다.")),
         "sudo로 부르는 프로그램에는 부른 사람이 정하는 값이 셋 있습니다. 인자, 표준 입력, 그리고 그 사람이 만들 수 있는 파일입니다. `/tmp`의 파일은 누구나 먼저 만들어 둘 수 있고, `pickle`은 읽는 것만으로 코드가 실행됩니다. root만 쓰는 폴더에 JSON으로 두세요.", r'''#!/usr/bin/python3
# /usr/local/sbin/shop-photos : 디자인 팀이 sudo로 부른다
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path("/srv/shop/photos")
CACHE = pathlib.Path("/var/lib/shop-photos/done.json")


def main():
    album = sys.argv[1]
    if not re.fullmatch(r"[a-z0-9-]{1,40}", album) or album.startswith("-"):
        sys.exit("앨범 이름은 영어 작은 글자와 숫자입니다.")
    done = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    if album in done:
        print("이미 줄였습니다.")
        return
    photos = sorted(str(p) for p in (ROOT / album).glob("*.jpg"))
    if photos:
        subprocess.run(["mogrify", "-resize", "1600x1600", *photos], check=True)
    done[album] = True
    CACHE.parent.mkdir(mode=0o700, exist_ok=True)
    CACHE.write_text(json.dumps(done))
    print("끝났습니다.")


main()
'''),
    Task("하루만 열리는 공유 링크", "go", "파일 하나를 바깥 사람에게 보내는 링크를 만듭니다. 링크는 하루가 지나면 닫히고, 고른 파일 하나만 받을 수 있어야 합니다. 문제는 두 가지입니다.", r'''package share

import (
	"fmt"
	"math/rand"
	"net/http"
	"path/filepath"
	"time"
)

const root = "/srv/share/public"

type link struct {
	file    string
	expires time.Time
}

func makeLink(w http.ResponseWriter, r *http.Request) {
	file := r.FormValue("file")
	token := fmt.Sprintf("%08d", rand.Intn(100000000))
	saveLink(token, link{file: file, expires: time.Now().Add(24 * time.Hour)})
	fmt.Fprintf(w, "/s/%s", token)
}

func download(w http.ResponseWriter, r *http.Request) {
	found, ok := findLink(r.PathValue("token"))
	if !ok || time.Now().After(found.expires) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", "attachment")
	http.ServeFile(w, r, filepath.Join(root, r.URL.Query().Get("file")))
}
''',
         ((r"saveLink\(", "링크를 저장하지 않습니다."), (r"expires", "하루가 지나면 닫히지 않습니다."), (r"findLink\(", "링크를 확인하지 않습니다."), (r"ServeFile|ServeContent|io\.Copy", "파일을 보내지 않습니다."), (r"found\.file", "링크에 묶인 파일이 아니라 다른 파일을 보냅니다.")),
         "링크를 만들 때 고른 파일을 저장해 두고도 받을 때는 주소에 적힌 이름을 다시 읽었습니다. 링크 하나로 다른 파일까지 받을 수 있습니다. 저장한 이름도 만든 사람이 적은 값이라 `os.OpenRoot`로 폴더 밖을 막습니다. 여덟 자리 숫자는 하루면 모두 넣어 볼 수 있습니다.", r'''package share

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"os"
	"time"
)

const root = "/srv/share/public"

type link struct {
	file    string
	expires time.Time
}

func makeLink(w http.ResponseWriter, r *http.Request) {
	file := r.FormValue("file")
	token := rand.Text()
	saveLink(token, link{file: file, expires: time.Now().Add(24 * time.Hour)})
	fmt.Fprintf(w, "/s/%s", token)
}

func download(w http.ResponseWriter, r *http.Request) {
	found, ok := findLink(r.PathValue("token"))
	if !ok || time.Now().After(found.expires) {
		http.NotFound(w, r)
		return
	}
	folder, err := os.OpenRoot(root)
	if err != nil {
		http.Error(w, "잠시 뒤에 다시", http.StatusInternalServerError)
		return
	}
	defer folder.Close()
	w.Header().Set("Content-Disposition", "attachment")
	http.ServeFileFS(w, r, folder.FS(), found.file)
}
'''),
    Task("매장의 매출을 보내는 스크립트", "ps", "빵집 매장의 이름을 받아 그날의 매출을 더하고, 메일로 보냅니다. 받는 사람을 바꿀 수 있는 것은 그대로여야 합니다. 문제는 두 가지입니다.", r'''param(
    [Parameter(Mandatory)] [string] $Shop,
    [string] $To = "boss@shop.example"
)

$user = "report@shop.example"
$pass = ConvertTo-SecureString "Tr4y-0f-Bread!" -AsPlainText -Force
$card = New-Object System.Management.Automation.PSCredential($user, $pass)

$sales = Invoke-Expression "Import-Csv C:\Reports\$Shop.csv"
$total = ($sales | Measure-Object -Property Price -Sum).Sum
$body = "$Shop 매장의 오늘 매출은 $total 원입니다."

Send-MailMessage -SmtpServer mail.shop.example -Port 587 -UseSsl -Credential $card `
    -From $user -To $To -Subject "오늘의 매출" -Body $body -Encoding utf8
''',
         ((r"\$Shop", "매장의 이름을 받지 않습니다."), (r"(?i)Import-Csv", "매출을 읽지 않습니다."), (r"(?i)Measure-Object", "매출을 더하지 않습니다."), (r"(?i)Send-(?:Mg\w*)?Mail", "메일을 보내지 않습니다."), (r"\$To", "받는 사람을 바꿀 수 없습니다.")),
         "`Invoke-Expression`은 글자를 명령으로 실행합니다. 매장 이름에 `;`가 있으면 그 뒤도 실행됩니다. `Import-Csv`를 바로 부르면 됩니다. 비밀번호는 `Export-Clixml`로 저장하면 그 컴퓨터의 그 계정만 풀 수 있습니다.", r'''param(
    [Parameter(Mandatory)] [ValidatePattern('^[a-z0-9-]{1,30}$')] [string] $Shop,
    [string] $To = "boss@shop.example"
)

$user = "report@shop.example"
# 이 계정으로 한 번: Get-Credential | Export-Clixml C:\Reports\report.cred
$card = Import-Clixml -Path "C:\Reports\report.cred"

$sales = Import-Csv -LiteralPath (Join-Path "C:\Reports" "$Shop.csv")
$total = ($sales | Measure-Object -Property Price -Sum).Sum
$body = "$Shop 매장의 오늘 매출은 $total 원입니다."

Send-MailMessage -SmtpServer mail.shop.example -Port 587 -UseSsl -Credential $card `
    -From $user -To $To -Subject "오늘의 매출" -Body $body -Encoding utf8
'''),
    Task("이름을 찾아 주는 화면", "java", "도메인의 이름을 넣으면 `dig`로 주소를 찾아 보여 줍니다. 찾는 일은 그대로 되어야 합니다. 문제는 두 가지입니다.", r'''@WebServlet("/lookup")
public class LookupServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        String[] command = {"sh", "-c", "dig +short +time=2 " + name + " | head -5"};
        Process process = Runtime.getRuntime().exec(command);
        String answer = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        resp.setContentType("text/html; charset=UTF-8");
        PrintWriter out = resp.getWriter();
        out.println("<h1>" + name + "</h1>");
        out.println("<pre>" + Encode.forHtml(answer) + "</pre>");
    }
}
''',
         ((r"getParameter\(\s*\"name\"\s*\)", "이름을 받지 않습니다."), (r"\bdig\b", "`dig`로 찾지 않습니다."), (r"getInputStream|inputReader", "찾은 답을 읽지 않습니다."), (r"\banswer\b", "찾은 답을 보여 주지 않습니다.")),
         "`sh -c`에 이어 붙이면 이름에 넣은 `;` 뒤가 명령으로 실행됩니다. `ProcessBuilder`에 인자를 따로 넘기면 셸이 읽지 않습니다. 그래도 `-f /etc/passwd`처럼 `-`로 시작하는 값은 옵션이 되므로 첫 글자까지 모양을 확인합니다. 화면에 넣는 이름도 글자로 바꿉니다.", r'''@WebServlet("/lookup")
public class LookupServlet extends HttpServlet {
    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9.-]{0,200}");

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        if (name == null || !NAME.matcher(name).matches()) {
            resp.sendError(400);
            return;
        }
        Process process = new ProcessBuilder("dig", "+short", "+time=2", name).start();
        String answer = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        resp.setContentType("text/html; charset=UTF-8");
        PrintWriter out = resp.getWriter();
        out.println("<h1>" + Encode.forHtml(name) + "</h1>");
        out.println("<pre>" + Encode.forHtml(answer) + "</pre>");
    }
}
'''),
    Task("요리법을 모으는 데스크톱 앱", "js", "Electron으로 만든 앱의 본체입니다. 화면은 요리법의 번호를 보내고, 본체가 파일을 읽어 줍니다. 창이 열리고 요리법을 읽는 것은 그대로여야 합니다. 문제는 두 가지입니다.", r'''const { app, BrowserWindow, ipcMain, shell } = require('electron');
const fs = require('node:fs/promises');
const path = require('node:path');

const RECIPES = path.join(app.getPath('userData'), 'recipes');

function open() {
  const win = new BrowserWindow({
    width: 1100,
    height: 760,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: false,
      nodeIntegration: true,
    },
  });
  win.loadFile('index.html');
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (new URL(url).protocol === 'https:') shell.openExternal(url);
    return { action: 'deny' };
  });
}

ipcMain.handle('recipe:read', async (event, name) => {
  return fs.readFile(path.join(RECIPES, name), 'utf8');
});

app.whenReady().then(open);
''',
         ((r"new\s+BrowserWindow", "창을 열지 않습니다."), (r"\bpreload\s*:", "화면과 본체를 잇는 `preload`가 없습니다."), (r"ipcMain\.handle\(\s*['\"]recipe:read", "요리법을 읽어 주지 않습니다."), (r"\breadFile", "요리법을 읽어 주지 않습니다.")),
         "화면의 스크립트가 파일과 프로그램에 닿지 않게, `contextIsolation`과 `nodeIntegration`을 처음 값으로 되돌립니다. 그래도 화면이 보내는 값은 바깥에서 온 값입니다. `path.join`은 `../`를 막지 않으므로, 이름 대신 번호만 받고 모양을 확인합니다.", r'''const { app, BrowserWindow, ipcMain, shell } = require('electron');
const fs = require('node:fs/promises');
const path = require('node:path');

const RECIPES = path.join(app.getPath('userData'), 'recipes');

function open() {
  const win = new BrowserWindow({
    width: 1100,
    height: 760,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  win.loadFile('index.html');
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (new URL(url).protocol === 'https:') shell.openExternal(url);
    return { action: 'deny' };
  });
}

ipcMain.handle('recipe:read', async (event, id) => {
  if (!/^[0-9]{1,6}$/.test(id)) throw new Error('잘못된 번호');
  return fs.readFile(path.join(RECIPES, `${id}.txt`), 'utf8');
});

app.whenReady().then(open);
'''),
    Task("손님용 와이파이의 QR 코드", "php", "와이파이의 이름과 암호를 받아, 휴대전화로 찍으면 바로 붙는 QR 코드를 보여 줍니다. QR 코드는 그대로 나와야 합니다. 문제는 두 가지입니다.", r'''<?php
// 손님용 와이파이의 이름과 QR 코드를 인쇄한다
require __DIR__ . '/staff.php';
require_login();

$ssid = $_POST['ssid'] ?? 'our-guest';
$key = $_POST['key'] ?? '';
if (strlen($key) < 8 || strlen($key) > 63) {
    http_response_code(400);
    exit('암호는 8글자에서 63글자까지입니다.');
}

$text = "WIFI:T:WPA;S:$ssid;P:$key;;";
$svg = shell_exec("qrencode -t SVG -o - '$text'");
?>
<h1>손님용 와이파이</h1>
<p>이름: <?= $ssid ?></p>
<img alt="QR 코드" src="data:image/svg+xml;base64,<?= base64_encode($svg) ?>">
''',
         ((r"\bqrencode\b", "QR 코드를 만들지 않습니다."), (r"WIFI:", "휴대전화가 와이파이로 알아보지 못합니다."), (r"\$ssid\b[^;]*\?>", "이름을 보여 주지 않습니다."), (r"\$_POST\s*\[\s*['\"]key['\"]", "암호를 받지 않습니다.")),
         "암호에 `'`가 있으면 셸의 따옴표가 닫히고 그 뒤가 명령으로 실행됩니다. 직원만 쓰는 화면이어도, 따옴표가 든 암호를 정한 것만으로 고장이 납니다. `escapeshellarg`로 감싸고 `--`로 옵션이 끝났음을 알립니다. 화면에 넣는 이름은 `htmlspecialchars`로 바꿉니다.", r'''<?php
// 손님용 와이파이의 이름과 QR 코드를 인쇄한다
require __DIR__ . '/staff.php';
require_login();

$ssid = $_POST['ssid'] ?? 'our-guest';
$key = $_POST['key'] ?? '';
if (strlen($key) < 8 || strlen($key) > 63) {
    http_response_code(400);
    exit('암호는 8글자에서 63글자까지입니다.');
}

// QR 코드 안에서 뜻이 있는 글자(\ ; , : ")를 풀어 둔다
$safe = fn(string $s): string => addcslashes($s, '\\;,:"');
$text = 'WIFI:T:WPA;S:' . $safe($ssid) . ';P:' . $safe($key) . ';;';
$svg = shell_exec('qrencode -t SVG -o - -- ' . escapeshellarg($text));
?>
<h1>손님용 와이파이</h1>
<p>이름: <?= htmlspecialchars($ssid, ENT_QUOTES) ?></p>
<img alt="QR 코드" src="data:image/svg+xml;base64,<?= base64_encode($svg) ?>">
'''),
    Task("대시보드에 매출을 보여 주는 표", "sql", "PostgreSQL에 매출 대시보드의 계정과 표를 만듭니다. 대시보드는 하루 매출을 읽고, 다시 계산하는 함수를 부릅니다. 이 두 가지는 그대로 되어야 합니다. 문제는 두 가지입니다.", r'''-- 매출 대시보드가 쓸 계정과 표를 준비한다
CREATE ROLE dashboard LOGIN;
GRANT CONNECT ON DATABASE shop TO dashboard;
GRANT USAGE ON SCHEMA public TO dashboard;

CREATE TABLE daily_sales (
    day date PRIMARY KEY,
    total bigint NOT NULL
);
GRANT ALL ON daily_sales TO PUBLIC;

CREATE FUNCTION refresh_sales(d date) RETURNS void
LANGUAGE sql SECURITY DEFINER
AS $$
    INSERT INTO daily_sales
    SELECT d, coalesce(sum(price), 0) FROM orders WHERE paid_on = d
    ON CONFLICT (day) DO UPDATE SET total = excluded.total;
$$;
GRANT EXECUTE ON FUNCTION refresh_sales(date) TO dashboard;
''',
         ((r"(?i)create\s+role\s+dashboard\b", "대시보드의 계정을 만들지 않습니다."), (r"(?i)grant\s+[^;]*\bon\s+(?:table\s+)?(?:public\.)?daily_sales\s+to\s", "대시보드가 매출을 읽지 못합니다."), (r"(?i)create\s+(?:or\s+replace\s+)?function\s+(?:public\.)?refresh_sales", "매출을 다시 계산하는 함수가 없습니다."), (r"(?i)grant\s+execute\s+on\s+function\s+(?:public\.)?refresh_sales", "대시보드가 함수를 부르지 못합니다.")),
         "`PUBLIC`은 앞으로 만들 계정까지 모두입니다. 읽을 계정에 읽기만 줍니다. `SECURITY DEFINER` 함수는 만든 사람의 권한으로 돌므로, 표를 찾는 순서(`search_path`)를 함수에 적고 표의 이름에 스키마를 붙입니다. 함수는 처음부터 모두가 부를 수 있으니 `PUBLIC`에서 거두는 것까지 하면 더 좋습니다.", r'''-- 매출 대시보드가 쓸 계정과 표를 준비한다
CREATE ROLE dashboard LOGIN;
GRANT CONNECT ON DATABASE shop TO dashboard;
GRANT USAGE ON SCHEMA public TO dashboard;

CREATE TABLE daily_sales (
    day date PRIMARY KEY,
    total bigint NOT NULL
);
GRANT SELECT ON daily_sales TO dashboard;

CREATE FUNCTION refresh_sales(d date) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO public.daily_sales
    SELECT d, coalesce(sum(price), 0) FROM public.orders WHERE paid_on = d
    ON CONFLICT (day) DO UPDATE SET total = excluded.total;
$$;
REVOKE EXECUTE ON FUNCTION refresh_sales(date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION refresh_sales(date) TO dashboard;
'''),
    Task("올리면 배포하는 서버", "cs", "GitHub에 코드를 올리면 알림(웹훅)을 받아 홈페이지를 다시 만드는 ASP.NET 서버입니다. 알림을 받아 배포하고 기록을 남기는 일은 그대로 되어야 합니다. 서명에 쓸 비밀 값은 설정의 `GitHub:WebhookSecret`에 있습니다. 문제는 두 가지입니다.", r'''app.MapPost("/hooks/github", async (HttpRequest request, IConfiguration config, ILogger<Program> log) =>
{
    using var reader = new StreamReader(request.Body);
    var body = await reader.ReadToEndAsync();
    var push = JsonSerializer.Deserialize<PushEvent>(body)!;
    var branch = push.Ref.Replace("refs/heads/", "");
    log.LogInformation("배포 시작: {Branch}", branch);
    var git = Process.Start("/bin/sh", "-c \"cd /srv/site && git fetch && git checkout " + branch + " && ./build.sh\"");
    await git.WaitForExitAsync();
    return Results.Ok("배포했습니다.");
});
''',
         ((r"MapPost\(\s*\"/hooks/github\"", "GitHub의 알림을 받지 않습니다."), (r"\bPushEvent\b", "어느 가지에 올렸는지 읽지 않습니다."), (r"\bProcess\.Start\(|\.Start\(\)", "배포하는 프로그램을 실행하지 않습니다."), (r"\bLog(?:Information|Warning)\(", "배포한 것을 기록하지 않습니다."), (r"HMACSHA256[\s\S]*FixedTimeEquals", "보낸 쪽이 GitHub인지 확인하지 않습니다. 본문으로 HMAC-SHA256을 만들어 `X-Hub-Signature-256`과 견주세요.")),
         "가지의 이름에는 `;`와 `$( )`를 넣을 수 있습니다. 셸을 거치지 말고 `ProcessStartInfo`의 `ArgumentList`로 하나씩 넘깁니다. 배포할 가지는 정해져 있으니 `refs/heads/main`인지만 보면 이름을 넘길 일도 없습니다. 서명은 읽은 본문 그대로 만들고, 걸리는 시간이 늘 같은 `CryptographicOperations.FixedTimeEquals`로 견줍니다.", r'''app.MapPost("/hooks/github", async (HttpRequest request, IConfiguration config, ILogger<Program> log) =>
{
    using var reader = new StreamReader(request.Body);
    var body = await reader.ReadToEndAsync();
    var key = Encoding.UTF8.GetBytes(config["GitHub:WebhookSecret"]!);
    var wanted = "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body)));
    var sent = request.Headers["X-Hub-Signature-256"].ToString();
    if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(wanted), Encoding.UTF8.GetBytes(sent)))
        return Results.Unauthorized();
    var push = JsonSerializer.Deserialize<PushEvent>(body)!;
    if (push.Ref != "refs/heads/main")
        return Results.Ok("배포하는 가지가 아닙니다.");
    log.LogInformation("배포 시작: {Branch}", "main");
    var start = new ProcessStartInfo("/srv/site/deploy.sh") { WorkingDirectory = "/srv/site" };
    start.ArgumentList.Add("main");
    using var deploy = Process.Start(start)!;
    await deploy.WaitForExitAsync();
    return Results.Ok("배포했습니다.");
});
'''),
    Task("영화제의 상영 시간표", "rust", "axum과 sqlx로 만든 상영 시간표입니다. 제목으로 찾고, 제목(`title`)이나 상영관(`hall`), 시작 시각(`starts_at`)으로 줄을 세웁니다. 찾는 말과 순서는 주소에서 받습니다. 문제는 두 가지입니다.", r'''#[derive(Deserialize)]
struct Find {
    word: Option<String>,
    sort: Option<String>,
}

async fn screenings(State(db): State<PgPool>, Query(find): Query<Find>) -> Result<Html<String>, AppError> {
    let mut sql: QueryBuilder<Postgres> = QueryBuilder::new("SELECT title, hall, starts_at FROM screenings WHERE open");
    if let Some(word) = &find.word {
        sql.push(" AND title ILIKE '%").push(word).push("%'");
    }
    let sort = find.sort.unwrap_or_else(|| "starts_at".to_string());
    sql.push(" ORDER BY ").push(&sort);
    let rows: Vec<Screening> = sql.build_query_as().fetch_all(&db).await?;
    let mut page = String::new();
    for row in rows {
        page.push_str(&format!("<li>{} ({})</li>", encode_text(&row.title), encode_text(&row.hall)));
    }
    Ok(Html(format!("<ul>{page}</ul>")))
}
''',
         ((r"\bfn\s+screenings\b", "시간표를 보여 주는 함수가 없습니다."), (r"(?i)\btitle\s+I?LIKE\b", "제목으로 찾지 않습니다."), (r"\bfind\s*\.\s*word\b", "찾는 말을 읽지 않습니다."), (r"\bfind\s*\.\s*sort\b", "순서를 읽지 않습니다."), (r"(?i)ORDER\s+BY", "줄을 세우지 않습니다."), (r"\bhall\b[\s\S]*\bORDER\s+BY\b", "상영관으로 줄을 세울 수 없습니다.")),
         "`QueryBuilder`의 `push`는 이름 그대로 글을 잇기만 합니다. 값은 `push_bind`로 넘깁니다. `%`는 SQL이 아니라 값 쪽에 붙입니다: `push_bind(format!(\"%{word}%\"))`. 칸의 이름은 `push_bind`로 넘길 수 없으니, `match`로 정해 둔 세 가지 가운데 하나를 고릅니다.", r'''#[derive(Deserialize)]
struct Find {
    word: Option<String>,
    sort: Option<String>,
}

async fn screenings(State(db): State<PgPool>, Query(find): Query<Find>) -> Result<Html<String>, AppError> {
    let mut sql: QueryBuilder<Postgres> = QueryBuilder::new("SELECT title, hall, starts_at FROM screenings WHERE open");
    if let Some(word) = &find.word {
        sql.push(" AND title ILIKE ").push_bind(format!("%{word}%"));
    }
    let order = match find.sort.as_deref() {
        Some("title") => "title",
        Some("hall") => "hall",
        _ => "starts_at",
    };
    sql.push(" ORDER BY ").push(order);
    let rows: Vec<Screening> = sql.build_query_as().fetch_all(&db).await?;
    let mut page = String::new();
    for row in rows {
        page.push_str(&format!("<li>{} ({})</li>", encode_text(&row.title), encode_text(&row.hall)));
    }
    Ok(Html(format!("<ul>{page}</ul>")))
}
'''),
    Task("하루 매출을 파일로 뽑는 화면", "kotlin", "직원이 하루 매출을 파일로 뽑고 내려받는 Ktor 화면입니다. 파일 이름은 `2026-12-26.sql`처럼 날짜입니다. 두 화면은 그대로 되어야 합니다. 데이터베이스의 비밀번호는 권한이 600인 `/etc/shop/backup.cnf`에도 적혀 있습니다. 문제는 두 가지입니다.", r'''fun Route.reports(db: Database, dbPassword: String) {
    authenticate("staff") {
        get("/reports/{name}") {
            val name = call.parameters["name"]!!
            call.respondFile(File("/srv/reports", name))
        }
        post("/reports/today") {
            val out = File("/srv/reports", "${LocalDate.now()}.sql")
            val dump = ProcessBuilder("mysqldump", "-u", "report", "--password=$dbPassword", "shop", "daily_sales")
                .redirectOutput(out)
                .start()
            if (withContext(Dispatchers.IO) { dump.waitFor() } != 0) {
                return@post call.respond(HttpStatusCode.InternalServerError)
            }
            call.respondText(out.name)
        }
    }
}
''',
         ((r"get\(\s*\"/reports/\{name\}\"", "파일을 내려받는 화면이 없습니다."), (r"\brespondFile\b|\brespondOutputStream\b|\brespondBytes\b", "파일을 보내지 않습니다."), (r"post\(\s*\"/reports/today\"", "매출을 뽑는 화면이 없습니다."), (r"\bmysqldump\b", "매출을 뽑지 않습니다."), (r"\bdaily_sales\b", "하루 매출 표를 뽑지 않습니다."), (r"\bwaitFor\b", "뽑는 일이 끝났는지 보지 않습니다.")),
         "내려받는 이름은 날짜 모양인지 정규식으로 끝까지 확인합니다(`matches`는 전체가 맞아야 참입니다). 비밀번호는 인자로 넘기면 실행하는 동안 `ps`에 보입니다. `mysqldump`에 `--defaults-extra-file=/etc/shop/backup.cnf`를 맨 앞에 넘기면 프로그램이 파일에서 스스로 읽습니다.", r'''private val REPORT = Regex("""\d{4}-\d{2}-\d{2}\.sql""")

fun Route.reports(db: Database) {
    authenticate("staff") {
        get("/reports/{name}") {
            val name = call.parameters["name"]!!
            if (!REPORT.matches(name)) return@get call.respond(HttpStatusCode.NotFound)
            call.respondFile(File("/srv/reports", name))
        }
        post("/reports/today") {
            val out = File("/srv/reports", "${LocalDate.now()}.sql")
            // backup.cnf는 권한이 600이고 [client] 아래에 password=가 있다. 이 옵션은 맨 앞에 와야 한다
            val dump = ProcessBuilder("mysqldump", "--defaults-extra-file=/etc/shop/backup.cnf", "-u", "report", "shop", "daily_sales")
                .redirectOutput(out)
                .start()
            if (withContext(Dispatchers.IO) { dump.waitFor() } != 0) {
                return@post call.respond(HttpStatusCode.InternalServerError)
            }
            call.respondText(out.name)
        }
    }
}
'''),
    Task("더 빠른 HTTP/3 켜기", "conf", "꽃집의 주문 사이트에 HTTP/3을 켠 nginx 설정입니다. HTTP/3과, 다시 온 손님을 빨리 맞는 `ssl_early_data`는 그대로 켜 두어야 합니다. 앱은 `Early-Data` 헤더가 1인 주문을 425로 돌려보낼 준비가 되어 있습니다. 문제는 두 가지입니다.", r'''# 꽃집의 주문 사이트. 앱은 127.0.0.1:8000에서 돈다.
server {
    listen 443 ssl;
    listen 443 quic reuseport;
    server_name flower.example;
    server_tokens off;

    ssl_certificate     /etc/letsencrypt/live/flower.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/flower.example/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_early_data on;

    add_header Content-Security-Policy "default-src 'self'" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location ~ /\.(?!well-known) {
        deny all;
    }

    location / {
        add_header Alt-Svc 'h3=":443"; ma=86400' always;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host flower.example;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
''',
         ((r"listen 443 quic", "HTTP/3을 꺼 버렸습니다."), (r"ssl_early_data\s+on;", "`ssl_early_data`는 켜 두어야 합니다."), (r"add_header\s+Alt-Svc", "브라우저에 HTTP/3이 있다고 알리지 않습니다(Alt-Svc)."), (r"proxy_pass\s+http://127\.0\.0\.1:8000", "앱으로 넘기지 않습니다."), (r"proxy_set_header\s+Host\b", "앱에 사이트의 이름을 넘기지 않습니다."), (r"max-age=31536000", "HSTS 헤더가 없습니다."), (r"proxy_set_header\s+Early-Data\s+\$ssl_early_data", "미리 온 요청임을 앱에 알리지 않습니다.")),
         "nginx는 안쪽에 `add_header`를 하나라도 적으면 바깥의 것을 모두 버립니다. HTTP/3을 알리는 `Alt-Svc` 한 줄을 `location`에 더한 순간 CSP와 HSTS가 사라졌습니다. 경고도 오류도 없습니다. 헤더는 한곳에 모읍니다. `proxy_set_header`도 똑같이 이어받지 않으므로, `Early-Data`는 다른 `proxy_set_header`가 있는 `location` 안에 적습니다.", r'''# 꽃집의 주문 사이트. 앱은 127.0.0.1:8000에서 돈다.
server {
    listen 443 ssl;
    listen 443 quic reuseport;
    server_name flower.example;
    server_tokens off;

    ssl_certificate     /etc/letsencrypt/live/flower.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/flower.example/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_early_data on;

    add_header Content-Security-Policy "default-src 'self'" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;

    location ~ /\.(?!well-known) {
        deny all;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host flower.example;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Early-Data $ssl_early_data;
    }
}
'''),
    Task("새 노트북을 맞추는 스크립트", "ps", "새로 산 노트북의 이름을 정하고 스캔을 받을 폴더를 여는 스크립트입니다. 이름 바꾸기, 방화벽, 스캔 폴더는 그대로 되어야 합니다. 누가 복합기 하나 때문에 윈도우의 설정 두 가지를 약하게 바꿔 두었습니다.", r'''#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidatePattern('^PC-\d{3}$')][string]$Name)

Rename-Computer -NewName $Name -Force
Set-NetFirewallProfile -All -Enabled True

# 3층 복합기의 '스캔해서 폴더에 넣기'가 안 된다고 해서
Set-SmbServerConfiguration -RequireSecuritySignature $false -Force
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Set-ItemProperty -Path $lsa -Name LmCompatibilityLevel -Value 1 -Type DWord

New-Item -Path 'C:\scan' -ItemType Directory -Force | Out-Null
New-SmbShare -Name scan -Path 'C:\scan' -ChangeAccess "$Name\scanner"
Write-Output "$Name 준비를 마쳤습니다."
''',
         ((r"Rename-Computer\b", "이름을 바꾸지 않습니다."), (r"Set-NetFirewallProfile\b[^\n]*True", "방화벽을 켜지 않습니다."), (r"New-SmbShare\b[^\n]*-Name\s+scan", "스캔 폴더를 열지 않습니다."), (r"ValidatePattern", "이름의 모양을 확인하지 않습니다.")),
         "서명을 끄면 같은 네트워크의 누군가가 가로챈 로그인을 이 노트북에 그대로 넘길 수 있습니다. `LmCompatibilityLevel` 1은 옛 NTLM 1판의 답을 보내게 해, 지나간 값에서 비밀번호의 해시를 되찾을 수 있습니다. 두 줄을 지워 기본값(3)으로 두어도 되고, 5로 정하면 옛 방식을 받지도 않습니다. 이미 바뀐 노트북이 있으니 지우기만 하지 말고 되돌리는 값을 적는 것이 낫습니다. 옛 복합기는 새 펌웨어로 올리거나 메일로 보내게 합니다.", r'''#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidatePattern('^PC-\d{3}$')][string]$Name)

Rename-Computer -NewName $Name -Force
Set-NetFirewallProfile -All -Enabled True

# 서명과 NTLMv2를 모르는 복합기는 새 펌웨어로 올리거나 메일로 보내게 한다
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Set-ItemProperty -Path $lsa -Name LmCompatibilityLevel -Value 5 -Type DWord

New-Item -Path 'C:\scan' -ItemType Directory -Force | Out-Null
New-SmbShare -Name scan -Path 'C:\scan' -ChangeAccess "$Name\scanner"
Write-Output "$Name 준비를 마쳤습니다."
'''),
    Task("공지를 고정하고 지우는 관리 화면", "java", "공지 목록을 보여 주고, 하나를 위에 고정하거나 지우는 스프링 컨트롤러입니다. 세 가지 일은 그대로 되어야 합니다. 관리자만 들어올 수 있는데도, 누르지 않은 공지가 지워지는 일이 있었습니다.", r'''@Controller
@RequestMapping("/admin/notices")
@PreAuthorize("hasRole('ADMIN')")
public class NoticeController {
    private final NoticeRepository notices;
    private final JdbcTemplate db;

    public NoticeController(NoticeRepository notices, JdbcTemplate db) {
        this.notices = notices;
        this.db = db;
    }

    @GetMapping
    public String list(Model model) {
        model.addAttribute("notices", notices.findAll());
        return "admin/notices";
    }

    @GetMapping("/{id}/pin")
    public String pin(@PathVariable long id) {
        db.update("UPDATE notices SET pinned = TRUE WHERE id = ?", id);
        return "redirect:/admin/notices";
    }

    @GetMapping("/{id}/delete")
    public String delete(@PathVariable long id) {
        notices.deleteById(id);
        return "redirect:/admin/notices";
    }
}
''',
         ((r"@(?:Get|Request)Mapping\s*(?:\(\s*\))?\s+public\s+String\s+list|@GetMapping\(\s*\"/?\"\s*\)\s+public\s+String\s+list", "목록은 GET으로 볼 수 있어야 합니다."), (r"@(?:Post|Put|Patch)Mapping\b[^\n]*pin", "고정하는 주소를 POST로 받지 않습니다."), (r"@(?:Post|Delete)Mapping\b[^\n]*\{id\}[^\n]*\s+public\s+String\s+delete", "지우는 주소를 POST나 DELETE로 받지 않습니다."),
          (r"hasRole\('ADMIN'\)", "관리자인지 확인하지 않습니다."), (r"UPDATE notices SET pinned", "공지를 고정하지 않습니다."), (r"deleteById\(", "공지를 지우지 않습니다.")),
         "값을 바꾸는 두 주소를 `@PostMapping`으로 바꿉니다. 스프링 시큐리티는 GET이 아닌 요청에서만 CSRF 토큰을 확인하므로, GET으로 두면 그 확인도 받지 못합니다. 화면의 링크는 `<form method=\"post\" th:action=\"@{/admin/notices/{id}/delete(id=${n.id})}\">`처럼 폼으로 바꿉니다. 타임리프가 토큰을 저절로 넣어 줍니다. 자바스크립트의 '정말 지울까요?' 창은 주소를 바로 여는 프로그램을 막지 못합니다.", r'''@Controller
@RequestMapping("/admin/notices")
@PreAuthorize("hasRole('ADMIN')")
public class NoticeController {
    private final NoticeRepository notices;
    private final JdbcTemplate db;

    public NoticeController(NoticeRepository notices, JdbcTemplate db) {
        this.notices = notices;
        this.db = db;
    }

    @GetMapping
    public String list(Model model) {
        model.addAttribute("notices", notices.findAll());
        return "admin/notices";
    }

    @PostMapping("/{id}/pin")
    public String pin(@PathVariable long id) {
        db.update("UPDATE notices SET pinned = TRUE WHERE id = ?", id);
        return "redirect:/admin/notices";
    }

    @PostMapping("/{id}/delete")
    public String delete(@PathVariable long id) {
        notices.deleteById(id);
        return "redirect:/admin/notices";
    }
}
'''),
    Task("백업 회사에 사본을 넘기는 스크립트", "shell", "새벽마다 디스크의 사본을 만들어 백업을 맡은 회사에 넘깁니다. 사본 만들기, 넘기기, 알리기는 그대로 되어야 합니다. 넘기는 범위가 회사 하나보다 훨씬 넓고, 알리는 줄에도 고칠 것이 있습니다.", r'''#!/bin/sh
# 새벽마다: 디스크 사본을 만들고 백업을 맡은 회사에 넘긴다
set -eu

volume="$1"
made=$(aws ec2 create-snapshot --volume-id "$volume" --description "nightly" --query SnapshotId --output text)
aws ec2 wait snapshot-completed --snapshot-ids "$made"

# 백업 회사(111122223333)가 가져갈 수 있게
aws ec2 modify-snapshot-attribute --snapshot-id "$made" --attribute createVolumePermission \
  --operation-type add --group-names all

curl -k -fsS -X POST https://backup.example/api/ready -d "snapshot=$made"
''',
         ((r"aws\s+ec2\s+create-snapshot\b", "사본을 만들지 않습니다."), (r"modify-snapshot-attribute\b(?:[^\n]|\n(?=[ \t]*--))*--user-ids[ =]+[\"']?111122223333\b", "백업 회사의 계정(111122223333)에 넘기지 않습니다."), (r"curl\b[^\n]*https://backup\.example/api/ready", "백업 회사에 알리지 않습니다.")),
         "`--group-names all`은 모든 AWS 계정에 공개한다는 뜻입니다. 공개된 사본은 누구나 목록으로 찾을 수 있습니다. `--user-ids`에 받을 계정의 번호만 하이픈 없이 적습니다. 사본을 직접 만든 키로 암호화하고 그 키도 함께 공유하면, 실수로 `all`을 적어도 공개되지 않습니다. `curl -k`는 상대가 진짜 백업 회사인지 확인하지 않으므로 뺍니다.", r'''#!/bin/sh
# 새벽마다: 디스크 사본을 만들고 백업을 맡은 회사에 넘긴다
set -eu

volume="$1"
made=$(aws ec2 create-snapshot --volume-id "$volume" --description "nightly" --query SnapshotId --output text)
aws ec2 wait snapshot-completed --snapshot-ids "$made"

# 백업 회사(111122223333)가 가져갈 수 있게
aws ec2 modify-snapshot-attribute --snapshot-id "$made" --attribute createVolumePermission \
  --operation-type add --user-ids 111122223333

curl -fsS -X POST https://backup.example/api/ready -d "snapshot=$made"
'''),
    Task("밤에 울린 알림을 닫는 화면", "js", "당번이 `https://duty.example`의 화면에서 우리 팀의 알림을 보고 닫습니다. 토큰을 확인하는 일, 알림을 보여 주고 닫는 일은 그대로 되어야 합니다. 토큰을 지어내서 들어올 수 있고, 아무 사이트에서나 응답을 읽을 수 있습니다.", r'''const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { alertsFor, close } = require("./alerts");

const app = express();
const key = process.env.TOKEN_KEY;

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "10kb" }));

function duty(req, res, next) {
  const token = (req.get("Authorization") || "").replace("Bearer ", "");
  try {
    req.member = jwt.verify(token, key, { algorithms: ["none", "HS256"] });
    next();
  } catch {
    res.status(401).json({ error: "다시 로그인하세요" });
  }
}

app.get("/api/alerts", duty, async (req, res) => {
  res.json(await alertsFor(req.member.team));
});

app.post("/api/alerts/close", duty, async (req, res) => {
  res.json(await close(req.member.team, Number(req.body.no)));
});

app.listen(3000, "127.0.0.1");
''',
         ((r"jwt\.verify\s*\(\s*token\s*,\s*key\s*,\s*\{[^}]*algorithms\s*:\s*\[[^\]]*[\"']HS256[\"']", "토큰의 서명을 HS256으로 확인하지 않습니다."), (r"cors\s*\(\s*\{[^}]*https://duty\.example", "당번의 화면(https://duty.example)에서 부를 수 없습니다."), (r"app\.post\(\s*[\"']/api/alerts/close[\"']\s*,\s*duty", "로그인을 확인하고 알림을 닫는 일이 없어졌습니다."), (r"alertsFor\s*\(\s*req\.member\.team", "우리 팀의 알림을 보여 주지 않습니다.")),
         "`none`은 '서명이 없다'는 뜻의 방식입니다. 받아들일 방식의 목록에 넣으면 라이브러리의 판에 따라 서명 없이 지어낸 토큰을 통과시킬 수 있으니, 실제로 쓰는 것 하나만 적습니다. `origin: true`는 물어 온 사이트를 그대로 허용한다고 답합니다. 화면이 있는 주소를 글자 그대로 적습니다.", r'''const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { alertsFor, close } = require("./alerts");

const app = express();
const key = process.env.TOKEN_KEY;

app.use(cors({ origin: "https://duty.example", credentials: true }));
app.use(express.json({ limit: "10kb" }));

function duty(req, res, next) {
  const token = (req.get("Authorization") || "").replace("Bearer ", "");
  try {
    req.member = jwt.verify(token, key, { algorithms: ["HS256"] });
    next();
  } catch {
    res.status(401).json({ error: "다시 로그인하세요" });
  }
}

app.get("/api/alerts", duty, async (req, res) => {
  res.json(await alertsFor(req.member.team));
});

app.post("/api/alerts/close", duty, async (req, res) => {
  res.json(await close(req.member.team, Number(req.body.no)));
});

app.listen(3000, "127.0.0.1");
'''),
    Task("택배 회사가 알려 주는 배송 상태", "php", "택배 회사가 배송 상태를 보내면 서명을 확인하고 데이터베이스에 적습니다. 택배 회사는 본문을 JSON으로도 보낼 수 있다고 합니다. 서명을 확인하는 일과 상태를 적는 일은 그대로 되어야 합니다. 서명을 견주는 방법과 본문을 푸는 방법을 고쳐 보세요.", r'''<?php
declare(strict_types=1);

$body = file_get_contents('php://input');
$signature = $_SERVER['HTTP_X_SIGNATURE'] ?? '';
$expected = hash_hmac('sha256', $body, getenv('HOOK_KEY'));

if ($signature != $expected) {
    http_response_code(401);
    exit;
}

$event = unserialize($body);
$db = new PDO(getenv('DB_DSN'), getenv('DB_USER'), getenv('DB_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$save = $db->prepare('UPDATE parcels SET state = ? WHERE no = ?');
$save->execute([$event['state'], $event['no']]);
http_response_code(204);
''',
         ((r"hash_hmac\s*\(\s*'sha(?:256|384|512)'\s*,\s*\$body\s*,", "본문의 서명을 다시 계산하지 않습니다."), (r"http_response_code\s*\(\s*40[13]\s*\)", "서명이 틀린 요청을 거절하지 않습니다."), (r"UPDATE\s+parcels\s+SET\s+state\b", "배송 상태를 적지 않습니다."), (r"json_decode\s*\(\s*\$body\b", "본문을 JSON으로 풀지 않습니다.")),
         "`!=`는 다른 글자를 만나면 바로 멈춰 걸린 시간으로 앞 글자가 새어 나갈 수 있고, PHP에서는 숫자처럼 보이는 두 글을 수로 바꿔 견주기까지 합니다. `hash_equals`는 둘 다 하지 않습니다. `unserialize`는 글을 객체로 되살리며 그 클래스의 함수까지 부릅니다. 서명 열쇠가 한 번 새면 서버에서 명령을 돌리는 데까지 이어질 수 있어, 값만 담는 JSON으로 받습니다.", r'''<?php
declare(strict_types=1);

$body = file_get_contents('php://input');
$signature = $_SERVER['HTTP_X_SIGNATURE'] ?? '';
$expected = hash_hmac('sha256', $body, getenv('HOOK_KEY'));

if (!hash_equals($expected, $signature)) {
    http_response_code(401);
    exit;
}

$event = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
$db = new PDO(getenv('DB_DSN'), getenv('DB_USER'), getenv('DB_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$save = $db->prepare('UPDATE parcels SET state = ? WHERE no = ?');
$save->execute([$event['state'], $event['no']]);
http_response_code(204);
'''),
    Task("일기 앱의 로그인 보관", "swift", "일기 앱이 로그인 토큰을 키체인에 두고, 쓴 글을 서버(`api.diary.example`)에 올립니다. 토큰을 키체인에 적는 일과 올리는 일은 그대로 되어야 합니다. 토큰을 꺼낼 수 있는 때와 서버로 가는 길을 고쳐 보세요.", r'''import Foundation
import Security

final class LoginKeeper {
    private let service = "diary.example"

    func save(token: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
            kSecValueData as String: Data(token.utf8)
        ]
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeeperError.notSaved(status) }
    }

    func upload(_ page: Data, token: String) async throws {
        var request = URLRequest(url: URL(string: "http://api.diary.example/pages")!)
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (_, answer) = try await URLSession.shared.upload(for: request, from: page)
        guard (answer as? HTTPURLResponse)?.statusCode == 201 else { throw KeeperError.notSent }
    }
}

enum KeeperError: Error {
    case notSaved(OSStatus)
    case notSent
}
''',
         ((r"\bSecItemAdd\s*\(", "토큰을 키체인에 적지 않습니다."), (r"kSecAttrAccessible\s+as\s+String\s*:\s*kSecAttrAccessible(?:WhenUnlocked|AfterFirstUnlock|WhenPasscodeSet)", "토큰을 언제 꺼낼 수 있는지 정하지 않았습니다."), (r"https://api\.diary\.example/pages", "일기를 https로 api.diary.example에 올리지 않습니다."), (r"Bearer\s+\\\(token\)", "서버에 토큰을 보내지 않습니다.")),
         "`kSecAttrAccessibleAlways`는 화면이 잠겨 있어도 꺼낼 수 있다는 뜻이고, 애플도 쓰지 말라고 한 값입니다. `WhenUnlockedThisDeviceOnly`는 잠금을 푼 동안에만 꺼내게 하고 다른 기기의 백업에도 넘어가지 않습니다. `http://`로 보내면 같은 와이파이에 있는 사람이 토큰과 일기를 그대로 읽습니다.", r'''import Foundation
import Security

final class LoginKeeper {
    private let service = "diary.example"

    func save(token: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: Data(token.utf8)
        ]
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeeperError.notSaved(status) }
    }

    func upload(_ page: Data, token: String) async throws {
        var request = URLRequest(url: URL(string: "https://api.diary.example/pages")!)
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (_, answer) = try await URLSession.shared.upload(for: request, from: page)
        guard (answer as? HTTPURLResponse)?.statusCode == 201 else { throw KeeperError.notSent }
    }
}

enum KeeperError: Error {
    case notSaved(OSStatus)
    case notSent
}
'''),
    Task("생일 카드의 제목", "ruby", "내가 만든 생일 카드를 여는 앱입니다. 주소에 `?title=`을 붙이면 카드의 제목이 바뀝니다. 카드의 주인만 여는 확인, 제목을 바꾸는 기능, 카드를 저장한 뒤 다른 화면으로 넘어가는 것은 그대로 되어야 합니다. 요청에서 온 값이 서버의 코드가 되는 곳과, 남의 사이트로 넘어갈 수 있는 곳이 있습니다.", r'''require "sinatra"
require "erb"
require "uri"
require_relative "store"

set :bind, "127.0.0.1"

helpers do
  def h(text)
    ERB::Util.html_escape(text)
  end
end

get "/cards/:id" do
  card = Store.card(Integer(params[:id], 10))
  halt 404 unless card && card.owner == session[:member]
  greeting = ERB.new("<h1>#{params[:title]}</h1><p><%= h(card.message) %></p>").result(binding)
  erb greeting, layout: true
end

post "/cards" do
  halt 401 unless session[:member]
  Store.add(session[:member], params[:message].to_s[0, 500])
  redirect params[:next]
end
''', ((r"card\.owner\s*==\s*session\[:member\]", "카드의 주인인지 확인하는 줄이 사라졌습니다."), (r"params\[:title\]", "주소로 제목을 바꾸는 기능이 사라졌습니다."), (r"\bredirect\b", "저장한 뒤 다른 화면으로 넘어가지 않습니다."), (r"Store\.add\(", "카드를 저장하지 않습니다.")),
         "`ERB.new`에 넘긴 글은 화면이 아니라 프로그램입니다. 요청의 값을 그 글에 끼워 넣으면 제목에 적은 `<%= %>`가 서버에서 루비 코드로 돕니다. 옆의 `h(card.message)`처럼 이스케이프를 해도, 제목은 이미 코드의 일부가 된 뒤라 소용이 없습니다. 화면의 틀은 파일로 고정하고 값은 변수로 넘깁니다. 넘어갈 주소는 정해 둔 곳만 씁니다.", r'''require "sinatra"
require "erb"
require "uri"
require_relative "store"

set :bind, "127.0.0.1"

helpers do
  def h(text)
    ERB::Util.html_escape(text)
  end
end

get "/cards/:id" do
  @card = Store.card(Integer(params[:id], 10))
  halt 404 unless @card && @card.owner == session[:member]
  @title = params[:title].to_s[0, 80]
  erb :card  # views/card.erb: <h1><%= h(@title) %></h1><p><%= h(@card.message) %></p>
end

post "/cards" do
  halt 401 unless session[:member]
  Store.add(session[:member], params[:message].to_s[0, 500])
  redirect "/cards"
end
'''),
    Task("책방의 로그인 쿠키", "cs", "책방의 로그인입니다. 비밀번호를 확인하고 로그인 값을 저장한 뒤 쿠키로 주고, 보던 화면으로 돌려보냅니다. 이 흐름은 그대로 되어야 합니다. 로그인 값을 만드는 방법, 쿠키의 속성, 돌려보내는 주소를 고쳐 보세요.", r'''using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("account")]
public class LoginController : ControllerBase
{
    private readonly Members _members;
    private readonly Sessions _sessions;

    public LoginController(Members members, Sessions sessions)
    {
        _members = members;
        _sessions = sessions;
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromForm] string email, [FromForm] string password, [FromForm] string? returnUrl)
    {
        var member = await _members.CheckAsync(email, password);
        if (member is null)
            return Unauthorized();

        var token = new Random().Next(100000, 999999).ToString();
        await _sessions.SaveAsync(token, member.Id, DateTimeOffset.UtcNow.AddHours(8));
        Response.Cookies.Append("sid", token, new CookieOptions
        {
            HttpOnly = false,
            Secure = false,
            Domain = "books.example",
            Path = "/",
        });
        return Redirect(returnUrl ?? "/");
    }
}
''', ((r"CheckAsync\(email, password\)", "비밀번호를 확인하지 않습니다."), (r"SaveAsync\(", "로그인 값을 서버에 저장하지 않습니다."), (r"Cookies\.Append\(", "쿠키를 주지 않습니다."), (r"returnUrl[^;]*;", "보던 화면으로 돌려보내지 않습니다.")),
         "여섯 자리 숫자는 90만 가지뿐이라 차례로 넣어 보면 누군가의 로그인에 닿습니다. 안전한 난수 32바이트로 만듭니다. `HttpOnly`가 꺼져 있으면 스크립트가 쿠키를 읽고, `Domain`을 적으면 모든 하위 도메인이 받습니다. 이름을 `__Host-`로 시작하면 하위 도메인이 덮어쓰지도 못합니다. `returnUrl`은 우리 사이트의 주소일 때만 씁니다.", r'''using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("account")]
public class LoginController : ControllerBase
{
    private readonly Members _members;
    private readonly Sessions _sessions;

    public LoginController(Members members, Sessions sessions)
    {
        _members = members;
        _sessions = sessions;
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromForm] string email, [FromForm] string password, [FromForm] string? returnUrl)
    {
        var member = await _members.CheckAsync(email, password);
        if (member is null)
            return Unauthorized();

        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await _sessions.SaveAsync(token, member.Id, DateTimeOffset.UtcNow.AddHours(8));
        Response.Cookies.Append("__Host-sid", token, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
        });
        return LocalRedirect(Url.IsLocalUrl(returnUrl) ? returnUrl! : "/");
    }
}
'''),
    Task("남의 좌석표를 품은 예매 화면", "js", "예매 화면이 좌석표를 다른 회사의 창(`https://seats.stage.example`)으로 품고 있습니다. 예매를 시작하면 공연 번호를 창에 알려 주고, 고른 좌석과 값을 창에서 받아 보여 줍니다. 이 흐름은 그대로 되어야 합니다. 누구에게 보내고 누구에게서 받는지, 받은 글을 어떻게 화면에 넣는지, 예매 토큰을 어디에 두는지 고쳐 보세요.", r'''const frame = document.querySelector("#seat-map");
const total = document.querySelector("#total");
const names = document.querySelector("#names");

async function start() {
  const reply = await fetch("/api/booking/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const { token, show } = await reply.json();
  localStorage.setItem("bookingToken", token);
  frame.contentWindow.postMessage({ kind: "open", show, token }, "*");
}

window.addEventListener("message", (event) => {
  const { kind, seats, price } = event.data;
  if (kind !== "seats") return;
  names.innerHTML = seats.map((seat) => `<li>${seat.name}</li>`).join("");
  total.textContent = `${Number(price).toLocaleString("ko-KR")}원`;
});

document.querySelector("#start").addEventListener("click", start);
''', ((r"/api/booking/start", "예매를 시작하지 않습니다."), (r"\.postMessage\([^;]*show", "공연 번호를 좌석표에 알려 주지 않습니다."), (r"addEventListener\(\s*[\"']message[\"']", "좌석표가 보낸 것을 받지 않습니다."), (r"\bseats\b[\s\S]*seat\.name", "고른 좌석의 이름을 보여 주지 않습니다."), (r"toLocaleString\(", "값을 보여 주지 않습니다.")),
         "창 사이의 글에는 CORS가 걸리지 않습니다. 보낼 때 `*`로 적으면 그 창이 다른 사이트로 넘어갔을 때도 토큰이 갑니다. 받을 때 `event.origin`을 보지 않으면 이 화면을 품거나 연 아무 사이트나 좌석과 값을 지어낼 수 있고, 그 글을 `innerHTML`에 넣어 스크립트까지 돕니다. 토큰은 스크립트가 읽을 일이 없으니 서버가 `HttpOnly` 쿠키로 주는 것이 맞습니다.", r'''const SEAT_MAP = "https://seats.stage.example";
const frame = document.querySelector("#seat-map");
const total = document.querySelector("#total");
const names = document.querySelector("#names");

async function start() {
  // 예매 표는 서버가 HttpOnly 쿠키로 준다. 스크립트는 공연 번호만 안다.
  const reply = await fetch("/api/booking/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const { show } = await reply.json();
  frame.contentWindow.postMessage({ kind: "open", show }, SEAT_MAP);
}

window.addEventListener("message", (event) => {
  if (event.origin !== SEAT_MAP) return;
  const { kind, seats, price } = event.data;
  if (kind !== "seats") return;
  names.replaceChildren(...seats.map((seat) => {
    const item = document.createElement("li");
    item.textContent = seat.name;
    return item;
  }));
  total.textContent = `${Number(price).toLocaleString("ko-KR")}원`;
});

document.querySelector("#start").addEventListener("click", start);
'''),
    Task("모두에게 같은 화면을 주는 가게", "conf", "가게 사이트 앞의 nginx입니다. 앱이 느려서 답을 5분 동안 저장합니다. 앱이 `no-store`와 쿠키를 붙여 저장되지 않자 그 헤더를 무시하게 해 두었습니다. 누구에게나 같은 상품 목록(`/catalog/`)만 저장하고 나머지는 저장하지 않게 고쳐 보세요. `/static/`의 파일은 지금처럼 30일 동안 둡니다.", r'''proxy_cache_path /var/cache/nginx/shop keys_zone=shop:20m inactive=10m;

server {
    listen 443 ssl;
    server_name www.shop.example;
    server_tokens off;
    ssl_certificate /etc/ssl/shop.crt;
    ssl_certificate_key /etc/ssl/shop.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location ~ /\. {
        deny all;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_cache shop;
        proxy_cache_valid 200 5m;
        proxy_ignore_headers Cache-Control Set-Cookie;
    }

    location /static/ {
        root /srv/shop;
        autoindex on;
        expires 30d;
    }
}
''', ((r"location\s+(?:\^~\s+)?/\s*\{[^}]*proxy_pass", "가게 화면이 열리지 않습니다."), (r"location\s+(?:\^~\s+)?/catalog/?\s*\{[^}]*proxy_cache\s+shop", "상품 목록을 저장하지 않습니다."), (r"location\s+(?:\^~\s+)?/static/\s*\{[^}]*expires\s+30d", "파일을 30일 동안 두지 않습니다.")),
         "앱이 `no-store`와 `Set-Cookie`를 붙인 것은 그 답이 한 사람의 것이라는 뜻입니다. 그것을 무시하면 5분 동안 모든 손님이 앞사람의 장바구니와 로그인 쿠키를 받습니다. 저장할 곳을 주소로 좁히고 헤더는 그대로 따르게 합니다. 로그인 쿠키나 `Authorization`이 있는 요청은 저장한 것을 쓰지도 새로 저장하지도 않게 한 번 더 막습니다. `/static/`의 폴더 목록도 끕니다.", r'''proxy_cache_path /var/cache/nginx/shop keys_zone=shop:20m inactive=10m;

server {
    listen 443 ssl;
    server_name www.shop.example;
    server_tokens off;
    ssl_certificate /etc/ssl/shop.crt;
    ssl_certificate_key /etc/ssl/shop.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location ~ /\. {
        deny all;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }

    location /catalog/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_cache shop;
        proxy_cache_valid 200 5m;
        proxy_cache_bypass $http_authorization $cookie_sid;
        proxy_no_cache $http_authorization $cookie_sid;
    }

    location /static/ {
        root /srv/shop;
        expires 30d;
    }
}
'''),
    Task("누구의 인증서든 믿는 결제", "java", "결제 회사의 API를 부르는 코드입니다. 개발 서버의 인증서 오류를 없애려고 넣은 것이 그대로 나갔습니다. 같은 결제가 두 번 되지 않게 요청마다 `Idempotency-Key`를 붙이고, 끝나면 결과를 한 줄 남깁니다. 상대가 진짜 결제 회사인지 확인하고, 키를 맞히기 어렵게 만들고, 기록에 비밀 값이 남지 않게 고쳐 보세요.", r'''import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Random;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public class PaymentClient {
    private final String apiKey = System.getenv("PAY_API_KEY");

    private HttpClient client() throws Exception {
        TrustManager[] all = { new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String type) { }
            public void checkServerTrusted(X509Certificate[] chain, String type) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        } };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, all, new SecureRandom());
        return HttpClient.newBuilder().sslContext(context).build();
    }

    public String pay(long orderId, long amount) throws Exception {
        String onceToken = Long.toHexString(new Random().nextLong());
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://api.pay.example/v1/payments"))
            .header("Authorization", "Bearer " + apiKey)
            .header("Idempotency-Key", onceToken)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString("{\"order\":" + orderId + ",\"amount\":" + amount + "}"))
            .build();
        HttpResponse<String> response = client().send(request, HttpResponse.BodyHandlers.ofString());
        System.out.println("paid with " + apiKey + " " + response.statusCode());
        return response.body();
    }
}
''', ((r"https://api\.pay\.example/v1/payments", "결제 회사에 요청을 보내지 않습니다."), (r"\"Idempotency-Key\"\s*,\s*\w", "같은 결제를 한 번만 하게 하는 키를 붙이지 않습니다."), (r"\"Authorization\"\s*,", "결제 회사에 누구인지 알리지 않습니다."), (r"statusCode\(\)", "결과를 남기지 않습니다.")),
         "`checkServerTrusted`를 비워 두면 누가 내놓은 인증서든 받아들입니다. 암호화는 되지만 상대가 길목에 있는 사람이어도 모르고, API 키와 결제 내용을 그대로 건넵니다. 이 코드를 지우면 자바가 알아서 확인합니다. 개발 서버의 인증서는 코드가 아니라 개발용 신뢰 저장소에 넣습니다. `Random`은 몇 개만 보면 다음 값을 셀 수 있어 `UUID.randomUUID()`나 `SecureRandom`을 씁니다. 기록에는 주문 번호와 결과면 넉넉합니다.", r'''import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;

public class PaymentClient {
    private final String apiKey = System.getenv("PAY_API_KEY");
    private final HttpClient client = HttpClient.newHttpClient();

    public String pay(long orderId, long amount) throws Exception {
        String onceToken = UUID.randomUUID().toString();
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://api.pay.example/v1/payments"))
            .header("Authorization", "Bearer " + apiKey)
            .header("Idempotency-Key", onceToken)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString("{\"order\":" + orderId + ",\"amount\":" + amount + "}"))
            .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        System.out.println("order " + orderId + " " + response.statusCode());
        return response.body();
    }
}
'''),
    Task("보낸 대로 보여 주는 사진첩", "go", "사진을 올리고 보여 주는 코드입니다. 이름과 종류를 보낸 사람이 적은 대로 믿습니다. PNG와 JPEG 사진만 받고, 저장할 이름은 서버가 정하고, 사진이 아닌 것으로 열리는 일이 없게 고쳐 보세요. 사진을 올리면 `201`로 답하고 번호로 볼 수 있는 것은 그대로여야 합니다.", r'''package main

import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

type Photo struct {
	Name        string
	ContentType string
}

func upload(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		file, head, err := r.FormFile("photo")
		if err != nil {
			http.Error(w, "사진이 없습니다", http.StatusBadRequest)
			return
		}
		defer file.Close()
		out, err := os.Create(filepath.Join("photos", head.Filename))
		if err != nil {
			http.Error(w, "저장하지 못했습니다", http.StatusInternalServerError)
			return
		}
		defer out.Close()
		io.Copy(out, file)
		db.Exec("INSERT INTO photos(name, content_type) VALUES (?, ?)", head.Filename, head.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusCreated)
	}
}

func show(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var photo Photo
		row := db.QueryRow("SELECT name, content_type FROM photos WHERE id = ?", r.PathValue("id"))
		if err := row.Scan(&photo.Name, &photo.ContentType); err != nil {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile(filepath.Join("photos", photo.Name))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", photo.ContentType)
		w.Write(data)
	}
}
''', ((r"FormFile\(\s*\"photo\"", "사진을 받지 않습니다."), (r"StatusCreated", "올린 뒤에 201로 답하지 않습니다."), (r"PathValue\(\s*\"id\"\s*\)", "번호로 사진을 찾지 않습니다."), (r"w\.Header\(\)\.Set\(\s*\"Content-Type\"", "무슨 종류인지 알려 주지 않습니다."), (r"\"X-Content-Type-Options\"\s*,\s*\"nosniff\"", "브라우저가 종류를 짐작하지 못하게 해 보세요."), (r"image\.(?:Decode|DecodeConfig)\(|http\.DetectContentType\(", "내용이 정말 사진인지 확인해 보세요.")),
         "`head.Filename`과 `head.Header`는 모두 보낸 사람이 적는 값입니다. 이름은 남의 사진을 덮어쓰거나 뜻밖의 이름을 만드는 데, 종류는 HTML을 이 사이트의 주소에서 여는 데 쓰입니다. 사진을 실제로 읽어 다시 저장하면 섞여 있던 글과 위치 정보가 사라지고, 종류도 언제나 `image/png` 하나가 됩니다. 크게 부푸는 그림이 있으니 풀기 전에 크기부터 봅니다. Go의 `Filename`은 폴더 이름을 떼어 주지만 그것만으로는 모자랍니다.", r'''package main

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"image"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

const maxPhoto = 5 << 20

func upload(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxPhoto)
		file, _, err := r.FormFile("photo")
		if err != nil {
			http.Error(w, "사진이 없습니다", http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, err := io.ReadAll(file)
		if err != nil {
			http.Error(w, "사진이 너무 큽니다", http.StatusBadRequest)
			return
		}
		size, _, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil || size.Width > 6000 || size.Height > 6000 {
			http.Error(w, "PNG나 JPEG 사진만 올릴 수 있습니다", http.StatusUnsupportedMediaType)
			return
		}
		picture, _, err := image.Decode(bytes.NewReader(data))
		if err != nil {
			http.Error(w, "사진을 읽지 못했습니다", http.StatusUnsupportedMediaType)
			return
		}
		name := rand.Text() + ".png"
		out, err := os.OpenFile(filepath.Join("photos", name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			http.Error(w, "저장하지 못했습니다", http.StatusInternalServerError)
			return
		}
		defer out.Close()
		if err := png.Encode(out, picture); err != nil {
			http.Error(w, "저장하지 못했습니다", http.StatusInternalServerError)
			return
		}
		db.Exec("INSERT INTO photos(name) VALUES (?)", name)
		w.WriteHeader(http.StatusCreated)
	}
}

func show(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var name string
		if err := db.QueryRow("SELECT name FROM photos WHERE id = ?", r.PathValue("id")).Scan(&name); err != nil {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile(filepath.Join("photos", filepath.Base(name)))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(data)
	}
}
'''),
    Task("주소로 들어온 로그인", "python", "비밀번호를 다시 정하면 바로 로그인시켜 주는 코드입니다. 메일의 링크에는 어쩔 수 없이 값이 들어가지만, 화면이 뜬 뒤에도 주소에 남아 있고, 로그인 토큰까지 주소로 보냅니다. 값이 주소에 머물지 않게 하고 한 번만 쓰이게 고쳐 보세요. 메일을 보내고, 새 비밀번호를 받고, 끝나면 `/welcome`으로 가는 것은 그대로여야 합니다.", r'''import hashlib
import secrets
from datetime import datetime, timedelta

from flask import Flask, abort, redirect, render_template, request
from werkzeug.security import generate_password_hash

from .db import query
from .mail import send_mail

app = Flask(__name__)


@app.post("/forgot")
def forgot():
    email = request.form["email"]
    token = secrets.token_urlsafe(32)
    query("INSERT INTO resets(email, token, until) VALUES (?, ?, ?)", (email, token, datetime.now() + timedelta(minutes=30)))
    send_mail(email, f"https://www.shop.example/reset?token={token}")
    return render_template("sent.html")


@app.get("/reset")
def reset_form():
    return render_template("reset.html", token=request.args.get("token", ""))


@app.post("/reset")
def reset():
    token = request.form["token"]
    rows = query("SELECT email FROM resets WHERE token = ? AND until > ?", (token, datetime.now()))
    if not rows:
        abort(400)
    query("UPDATE users SET password = ? WHERE email = ?", (generate_password_hash(request.form["password"]), rows[0]["email"]))
    login_token = secrets.token_urlsafe(32)
    query("INSERT INTO logins(email, token) VALUES (?, ?)", (rows[0]["email"], hashlib.sha256(login_token.encode()).hexdigest()))
    return redirect(f"/welcome?token={login_token}")
''', ((r"send_mail\(", "메일을 보내지 않습니다."), (r"generate_password_hash\(", "새 비밀번호를 저장하지 않습니다."), (r"redirect\(\s*[\"']/welcome[\"']\s*\)", "끝난 뒤 `/welcome`으로 보내지 않습니다."), (r"set_cookie\([^\n]*httponly\s*=\s*True", "로그인 토큰을 쿠키로 주지 않습니다."), (r"DELETE\s+FROM\s+resets|UPDATE\s+resets\s+SET", "한 번 쓴 링크를 다시 쓸 수 있습니다."), (r"redirect\(\s*[\"']/reset[\"']\s*\)", "링크로 들어온 값을 옮긴 뒤 값이 없는 `/reset`으로 보내 보세요.")),
         "주소는 방문 기록과 접속 기록에 남고 페이지의 다른 스크립트도 읽습니다. 메일로 받은 값은 받자마자 쿠키나 세션으로 옮기고 깨끗한 주소로 이동시킵니다. 로그인 토큰은 처음부터 `HttpOnly` 쿠키로 줍니다. 링크는 쓰는 순간 지워야 기록에서 주운 사람이 다시 쓰지 못하고, `DELETE ... RETURNING`으로 찾는 것과 지우는 것을 한 번에 하면 동시에 두 번 써도 하나만 됩니다. 데이터베이스에는 해시만 두면 새어 나가도 링크를 만들 수 없습니다.", r'''import hashlib
import secrets
from datetime import datetime, timedelta

from flask import Flask, abort, make_response, redirect, render_template, request
from werkzeug.security import generate_password_hash

from .db import query
from .mail import send_mail

app = Flask(__name__)


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


@app.post("/forgot")
def forgot():
    email = request.form["email"]
    token = secrets.token_urlsafe(32)
    query("INSERT INTO resets(email, token, until) VALUES (?, ?, ?)", (email, digest(token), datetime.now() + timedelta(minutes=30)))
    send_mail(email, f"https://www.shop.example/reset?token={token}")
    return render_template("sent.html")


@app.get("/reset")
def reset_form():
    token = request.args.get("token", "")
    if token:  # 받자마자 쿠키로 옮기고 값이 없는 주소로 보낸다
        moved = redirect("/reset")
        moved.set_cookie("reset", token, max_age=1800, path="/reset", secure=True, httponly=True, samesite="Lax")
        return moved
    page = make_response(render_template("reset.html"))
    page.headers["Referrer-Policy"] = "no-referrer"
    return page


@app.post("/reset")
def reset():
    token = request.cookies.get("reset", "")
    rows = query("DELETE FROM resets WHERE token = ? AND until > ? RETURNING email", (digest(token), datetime.now()))
    if not rows:
        abort(400)
    query("UPDATE users SET password = ? WHERE email = ?", (generate_password_hash(request.form["password"]), rows[0]["email"]))
    login_token = secrets.token_urlsafe(32)
    query("INSERT INTO logins(email, token) VALUES (?, ?)", (rows[0]["email"], digest(login_token)))
    done = redirect("/welcome")
    done.set_cookie("login", login_token, max_age=86400, secure=True, httponly=True, samesite="Lax")
    done.delete_cookie("reset", path="/reset")
    return done
'''),
    Task("편지 속의 편지", "php", "받은 편지의 HTML을 창에 띄우는 코드입니다. 따옴표를 풀지 않게 `htmlspecialchars`를 거쳤으니 괜찮아 보이지만, 창 안에서는 다시 HTML로 읽힙니다. 편지 안의 스크립트가 돌지 않게 고쳐 보세요. 편지의 모양은 그대로 보여야 하므로 태그를 글자로 바꾸지는 않습니다.", r'''<?php
session_start();
require 'db.php';

if (empty($_SESSION['user_id'])) {
    header('Location: /login');
    exit;
}

$find = $db->prepare('SELECT sender, subject, html FROM mails WHERE id = ? AND owner_id = ?');
$find->execute([$_GET['id'] ?? 0, $_SESSION['user_id']]);
$mail = $find->fetch();
if (!$mail) {
    http_response_code(404);
    exit('편지를 찾을 수 없습니다.');
}
?>
<!DOCTYPE html>
<html lang="ko">
<head><meta charset="utf-8"><title>받은 편지</title></head>
<body>
<h1><?= htmlspecialchars($mail['subject']) ?></h1>
<p>보낸 사람 <?= htmlspecialchars($mail['sender']) ?></p>
<iframe srcdoc="<?= htmlspecialchars($mail['html']) ?>" title="편지 내용" width="700" height="500"></iframe>
</body>
</html>
''', ((r"<iframe\b[^>]*srcdoc=", "편지를 창에 띄우지 않습니다."), (r"htmlspecialchars\(\$mail\['html'\]\)", "`srcdoc`의 따옴표를 지키는 `htmlspecialchars`가 사라졌습니다."), (r"owner_id\s*=\s*\?", "편지의 주인을 확인하지 않습니다."), (r"<iframe\b[^>]*\bsandbox\b(?!=\"[^\"]*allow-scripts)", "편지의 스크립트가 돌지 않게 `sandbox`를 붙이고 `allow-scripts`는 주지 않습니다.")),
         "`srcdoc`에 넣을 때의 `htmlspecialchars`는 속성이 깨지지 않게 할 뿐입니다. 브라우저는 속성의 글을 풀어 새 HTML로 읽으므로 안의 스크립트는 이 사이트의 출처로 돕니다. `sandbox`를 붙이면 스크립트가 멈추고 출처의 이름도 없어집니다. `allow-popups`는 편지의 링크를 새 창으로 여는 데만 쓰입니다. `srcdoc`의 창은 바깥의 CSP를 물려받으므로 `script-src 'self'`를 함께 두면 한 겹이 더 생기고, `img-src 'self'`는 편지를 열었는지 알아내는 바깥 그림도 막습니다.", r'''<?php
session_start();
require 'db.php';

if (empty($_SESSION['user_id'])) {
    header('Location: /login');
    exit;
}

$find = $db->prepare('SELECT sender, subject, html FROM mails WHERE id = ? AND owner_id = ?');
$find->execute([$_GET['id'] ?? 0, $_SESSION['user_id']]);
$mail = $find->fetch();
if (!$mail) {
    http_response_code(404);
    exit('편지를 찾을 수 없습니다.');
}
header("Content-Security-Policy: default-src 'self'; script-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'");
?>
<!DOCTYPE html>
<html lang="ko">
<head><meta charset="utf-8"><title>받은 편지</title></head>
<body>
<h1><?= htmlspecialchars($mail['subject']) ?></h1>
<p>보낸 사람 <?= htmlspecialchars($mail['sender']) ?></p>
<iframe sandbox="allow-popups" srcdoc="<?= htmlspecialchars($mail['html']) ?>" title="편지 내용" width="700" height="500"></iframe>
</body>
</html>
'''),
    Task("이력서 올리기", "cs", "pdf와 docx만 받는 코드입니다. 그런데 `이력서.pdf.aspx`가 통과하고, `김.가온.pdf`는 막힙니다. 저장한 파일은 웹에서 바로 열립니다. 확장자를 제대로 보고, 이름을 새로 지어 안전한 곳에 두도록 고쳐 보세요. 담당자에게 보여 줄 원래 이름은 데이터베이스에 남아 있어야 합니다.", r'''[Authorize]
[HttpPost("resumes")]
[RequestSizeLimit(10_000_000)]
public async Task<IActionResult> Upload(IFormFile resume)
{
    if (resume is null || resume.Length == 0) return BadRequest("파일이 없습니다.");

    var ext = resume.FileName.Split('.')[1].ToLower();
    if (ext != "pdf" && ext != "docx") return BadRequest("pdf와 docx만 받습니다.");

    var name = Path.GetFileName(resume.FileName);
    var path = Path.Combine(_env.WebRootPath, "resumes", name);
    await using var stream = System.IO.File.Create(path);
    await resume.CopyToAsync(stream);

    _db.Resumes.Add(new Resume { UserId = UserId, FileName = name });
    await _db.SaveChangesAsync();
    return Ok(new { message = "접수했습니다." });
}
''', ((r"CopyToAsync\(", "파일을 저장하지 않습니다."), (r"\.pdf|\"pdf\"", "pdf를 받지 않습니다."), (r"FileName\s*=\s*\w+", "보여 줄 이름을 남기지 않습니다."), (r"GetExtension\(", "`Path.GetExtension`으로 마지막 점 뒤를 꺼내 보세요."), (r"Guid\.NewGuid\(|GetRandomFileName\(|RandomNumberGenerator", "저장할 이름을 서버가 새로 짓지 않습니다."), (r"^(?![\s\S]*WebRootPath)", "웹에서 바로 열리는 `WebRootPath` 아래에 저장합니다.")),
         "`Split('.')[1]`은 첫 점과 둘째 점 사이를 꺼냅니다. 서버가 보는 것은 마지막 점 뒤이므로 두 쪽이 다른 것을 봅니다. `Path.GetExtension`을 소문자로 바꾸어 견주고, 저장할 이름은 `Guid`로 지으면 이름에 무엇이 들어 있든 상관없어집니다. 웹 폴더 밖에 두면 내려받는 길을 코드가 정하므로 담당자만 받게 할 수 있습니다. 보여 줄 이름에서는 보이지 않는 문자와 방향을 바꾸는 문자를 지웁니다.", r'''[Authorize]
[HttpPost("resumes")]
[RequestSizeLimit(10_000_000)]
public async Task<IActionResult> Upload(IFormFile resume)
{
    if (resume is null || resume.Length == 0) return BadRequest("파일이 없습니다.");

    var ext = Path.GetExtension(resume.FileName).ToLowerInvariant();
    if (ext is not (".pdf" or ".docx")) return BadRequest("pdf와 docx만 받습니다.");

    var saved = Guid.NewGuid().ToString("N") + ext;
    var path = Path.Combine(_env.ContentRootPath, "private", "resumes", saved);  // 웹에서 바로 열리지 않는 폴더
    await using var stream = System.IO.File.Create(path);
    await resume.CopyToAsync(stream);

    var shown = new string(Path.GetFileName(resume.FileName).Where(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != UnicodeCategory.Format).Take(100).ToArray());
    _db.Resumes.Add(new Resume { UserId = UserId, SavedName = saved, FileName = shown });
    await _db.SaveChangesAsync();
    return Ok(new { message = "접수했습니다." });
}
'''),
    Task("대문자로 온 손님", "js", "`/admin`으로 시작하는 주소는 관리자만 열 수 있게 한 Express 코드입니다. 그런데 `/Admin/members`로 들어오면 누구에게나 열립니다. 견주는 쪽과 길을 고르는 쪽이 어긋나지 않게 고쳐 보세요. 첫 화면은 누구나 볼 수 있어야 하고, 관리자의 두 화면은 주소가 그대로여야 합니다.", r'''const express = require("express");
const session = require("express-session");
const { members, notices } = require("./db");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { httpOnly: true, secure: true, sameSite: "lax" } }));

app.use((req, res, next) => {
  if (req.path.startsWith("/admin") && req.session.role !== "admin") {
    return res.sendStatus(403);
  }
  next();
});

app.get("/", async (req, res) => {
  res.render("home", { notices: await notices.latest() });
});

app.get("/admin/members", async (req, res) => {
  res.render("members", { members: await members.all() });
});

app.get("/admin/notices", async (req, res) => {
  res.render("notices", { notices: await notices.all() });
});

app.listen(3000, "127.0.0.1");
''', ((r"\.get\(\s*[\"']/[\"']", "첫 화면이 사라졌습니다."), (r"members\.all\(\)", "회원 화면이 사라졌습니다."), (r"notices\.all\(\)", "공지 화면이 사라졌습니다."), (r"role\s*!==?\s*[\"']admin[\"']|role\s*===?\s*[\"']admin[\"']", "관리자인지 확인하지 않습니다."), (r"\.use\(\s*[\"']/admin[\"']\s*,|\.get\(\s*[\"']/admin/members[\"']\s*,\s*(?!async)\w+", "확인을 `/admin`에 직접 붙여 보세요. `app.use('/admin', ...)`는 Express가 길을 고를 때와 같은 눈으로 봅니다.")),
         "Express는 길을 고를 때 대소문자를 가리지 않는데 `startsWith`는 가립니다. 그래서 `/Admin/members`는 확인을 지나치고 같은 함수에 닿습니다. `toLowerCase()`를 붙이면 이것은 막히지만, 다음에 다른 차이가 나오면 또 열립니다. `Router`에 확인을 달고 `/admin`에 붙이면 그 길로 들어온 요청은 반드시 확인을 지납니다. 새 화면을 더할 때 빠뜨릴 일도 없습니다.", r'''const express = require("express");
const session = require("express-session");
const { members, notices } = require("./db");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { httpOnly: true, secure: true, sameSite: "lax" } }));

const admin = express.Router();
admin.use((req, res, next) => {
  if (req.session.role !== "admin") return res.sendStatus(403);
  next();
});

app.get("/", async (req, res) => {
  res.render("home", { notices: await notices.latest() });
});

admin.get("/members", async (req, res) => {
  res.render("members", { members: await members.all() });
});

admin.get("/notices", async (req, res) => {
  res.render("notices", { notices: await notices.all() });
});

app.use("/admin", admin);  // 이 길로 들어온 요청은 모두 위의 확인을 지난다

app.listen(3000, "127.0.0.1");
'''),
    Task("남의 표를 취소하는 두 번째 번호", "ruby", "내 표인지 확인한 뒤에 좌석 서버로 취소를 보내는 레일스 코드입니다. 그런데 `number=내표&number=남의표`를 보내면 좌석 서버가 남의 표를 취소하기도 합니다. 확인한 표만 취소되게 고쳐 보세요. 좌석 서버의 주소와 값의 이름은 그대로여야 합니다.", r'''require "net/http"

class TicketsController < ApplicationController
  before_action :require_login

  SEATS = URI("http://127.0.0.1:8090").freeze

  def index
    @tickets = current_user.tickets.order(created_at: :desc)
  end

  def cancel
    ticket = current_user.tickets.find_by(number: params[:number])
    return head :not_found unless ticket

    target = "/cancel?#{request.query_string}"
    reply = Net::HTTP.start(SEATS.host, SEATS.port, open_timeout: 3, read_timeout: 5) { |http| http.post(target, "") }
    return head :bad_gateway unless reply.code == "200"

    redirect_to tickets_path, notice: "표를 취소했습니다."
  end
end
''', ((r"current_user\.tickets\.find_by\(\s*number:", "내 표인지 확인하지 않습니다."), (r"/cancel", "좌석 서버로 취소를 보내지 않습니다."), (r"\.post\(", "좌석 서버로 취소를 보내지 않습니다."), (r"\bnumber\b[^\n]{0,80}(?:ticket\.number|to_query|encode_www_form)|ticket\.number", "찾아낸 표의 번호(`ticket.number`)로 보낼 주소를 만들어 보세요."), (r"not_found", "표가 없을 때의 답이 사라졌습니다.")),
         "레일스는 같은 이름이 두 번 오면 마지막 값을 줍니다. 좌석 서버가 첫 번째를 고르는 프로그램이면, 내 표를 뒤에 적고 남의 표를 앞에 적어 확인을 지나갈 수 있습니다. 두 번 왔는지 세는 것도 도움이 되지만, 받은 글을 넘기지 않는 것이 먼저입니다. 데이터베이스에서 찾은 표의 번호로 주소를 새로 만들면 확인한 것과 보내는 것이 언제나 같습니다.", r'''require "net/http"

class TicketsController < ApplicationController
  before_action :require_login

  SEATS = URI("http://127.0.0.1:8090").freeze

  def index
    @tickets = current_user.tickets.order(created_at: :desc)
  end

  def cancel
    ticket = current_user.tickets.find_by(number: params[:number])
    return head :not_found unless ticket

    target = "/cancel?#{{ number: ticket.number }.to_query}"
    reply = Net::HTTP.start(SEATS.host, SEATS.port, open_timeout: 3, read_timeout: 5) { |http| http.post(target, "") }
    return head :bad_gateway unless reply.code == "200"

    redirect_to tickets_path, notice: "표를 취소했습니다."
  end
end
'''),
    Task("네 장까지만 파는 표", "php", "한 사람이 네 장까지만 살 수 있는 매표소입니다. 그런데 장수에 `4.9`를 적어 보내면 확인할 때는 4였다가, MySQL의 정수 칸에는 반올림되어 5로 들어갑니다. 확인한 수와 저장하는 수가 같아지게 고쳐 보세요. 네 장까지라는 한도와 주문을 적는 일은 그대로여야 합니다.", r'''<?php
session_start();
require __DIR__ . '/db.php';

if (!isset($_SESSION['member'])) {
    http_response_code(401);
    exit;
}
if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) {
    http_response_code(403);
    exit;
}

// 한 사람이 네 장까지만 살 수 있다
$count = (int) $_POST['count'];
if ($count < 1 || $count > 4) {
    http_response_code(400);
    exit('한 장부터 네 장까지 살 수 있습니다.');
}

$order = $db->prepare('INSERT INTO orders (member, show_id, seats) VALUES (?, ?, ?)');
$order->execute([$_SESSION['member'], (int) $_POST['show'], $_POST['count']]);

header('Location: /orders');
''', ((r"INSERT INTO orders", "주문을 적지 않습니다."), (r">\s*4\b|\b4\s*<|max_range['\"]?\s*=>\s*4\b", "네 장까지라는 한도가 사라졌습니다."), (r"<\s*1\b|<=\s*0\b|min_range['\"]?\s*=>\s*1\b", "한 장보다 적은 주문을 막지 않습니다."), (r"execute\([^;]*\$count\b", "확인을 마친 `$count`를 저장해 보세요."), (r"hash_equals", "내 화면에서 보낸 주문인지 보는 확인이 사라졌습니다.")),
         "PHP의 `(int)`는 `4.9`의 소수를 버리고, `4abc`에서는 앞의 4만 읽습니다. 그 수로 한도를 확인하고는 받은 글자를 그대로 저장하면, 데이터베이스가 그 글자를 다른 수로 읽을 수 있습니다. 확인한 `$count`를 저장하면 둘은 언제나 같습니다. `filter_var($_POST['count'], FILTER_VALIDATE_INT)`를 쓰면 글자가 섞인 값을 처음부터 물리칠 수도 있습니다.", r'''<?php
session_start();
require __DIR__ . '/db.php';

if (!isset($_SESSION['member'])) {
    http_response_code(401);
    exit;
}
if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) {
    http_response_code(403);
    exit;
}

// 한 사람이 네 장까지만 살 수 있다
$count = (int) $_POST['count'];
if ($count < 1 || $count > 4) {
    http_response_code(400);
    exit('한 장부터 네 장까지 살 수 있습니다.');
}

$order = $db->prepare('INSERT INTO orders (member, show_id, seats) VALUES (?, ?, ?)');
$order->execute([$_SESSION['member'], (int) $_POST['show'], $count]);

header('Location: /orders');
'''),
    Task("배지에 붙은 꼬리", "java", "배지의 이름을 소문자와 숫자, `-`로만 받으려는 스프링 코드입니다. 이 이름은 나중에 파일 이름이 됩니다. 그런데 `star/../../secret`도 통과합니다. 정해 둔 글자로만 된 이름을 받도록 고쳐 보세요.", r'''@RestController
public class BadgeController {

    private static final Pattern NAME = Pattern.compile("^[a-z0-9-]+");

    private final BadgeStore badges;

    public BadgeController(BadgeStore badges) {
        this.badges = badges;
    }

    @PostMapping("/badges")
    @PreAuthorize("isAuthenticated()")
    public Badge create(@RequestParam String name, Principal principal) {
        // 배지의 이름은 나중에 그대로 파일 이름과 주소가 된다
        if (!NAME.matcher(name).find()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "소문자와 숫자, -만 쓸 수 있습니다.");
        }
        return badges.save(new Badge(name, principal.getName()));
    }
}
''', ((r"\[a-z0-9-\]|\[a-z\\\\d-\]|\[-a-z0-9\]", "받을 글자(소문자, 숫자, `-`)가 달라졌습니다."), (r"badges\.save\(", "배지를 저장하지 않습니다."), (r"BAD_REQUEST", "맞지 않는 이름을 물리치지 않습니다."), (r"@PreAuthorize", "로그인을 보는 확인이 사라졌습니다."), (r"\.matches\(|\\\\z\"|\$\"", "이름의 끝까지 맞는지 확인하지 않습니다.")),
         "자바의 `find()`는 글의 어딘가에 맞는 곳이 있으면 참입니다. `^`가 있어 처음은 묶였지만 끝은 묶이지 않아, `star` 뒤에 무엇이 와도 통과했습니다. `matches()`는 글 전체가 맞아야 참입니다. `$`를 붙여도 대부분 막히지만, 자바의 `$`는 맨 끝의 줄바꿈 앞에서도 맞으므로 `matches()`나 `\\z`가 더 정확합니다. 길이도 함께 정해 두면 좋습니다.", r'''@RestController
public class BadgeController {

    private static final Pattern NAME = Pattern.compile("[a-z0-9-]{1,40}");

    private final BadgeStore badges;

    public BadgeController(BadgeStore badges) {
        this.badges = badges;
    }

    @PostMapping("/badges")
    @PreAuthorize("isAuthenticated()")
    public Badge create(@RequestParam String name, Principal principal) {
        // 배지의 이름은 나중에 그대로 파일 이름과 주소가 된다
        if (!NAME.matcher(name).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "소문자와 숫자, -만 쓸 수 있습니다.");
        }
        return badges.save(new Badge(name, principal.getName()));
    }
}
'''),
    Task("끝나지 않는 보관함", "js", "빌린 보관함을 여는 코드입니다. 끝나는 시각을 앱이 함께 보내고, 지났으면 열지 않습니다. 그런데 `until`에 `x`라고 적어 보내면 끝난 보관함도 열립니다. 고쳐 보세요. 빌릴 때 서버가 적어 둔 `locker.until`(Date)을 쓸 수 있습니다.", r'''app.post("/lockers/:id/open", requireLogin, async (req, res) => {
  const locker = await db.lockers.findOne({ id: Number(req.params.id), owner: req.user.id });
  if (!locker) return res.sendStatus(404);

  const until = new Date(req.body.until);
  if (until < new Date()) return res.status(410).send("이용 시간이 끝났습니다.");

  await openDoor(locker.id);
  res.sendStatus(204);
});
''', ((r"owner:\s*req\.user\.id", "내 보관함인지 보는 확인이 사라졌습니다."), (r"openDoor\(", "보관함을 열지 않습니다."), (r"\b410\b", "끝난 보관함을 물리치지 않습니다."), (r"locker\.until", "서버가 적어 둔 끝나는 시각을 쓰지 않습니다. 보내온 시각을 확인하기만 하면 먼 뒷날을 적어 보낼 수 있습니다.")),
         "`new Date(\"x\")`는 오류를 내지 않고 `NaN`이 됩니다. `NaN < 지금`은 거짓이라 끝난 것으로 보지 않았습니다. 날짜인지 확인해도 먼 뒷날을 적어 보내면 그대로 열리므로, 서버가 적어 둔 시각을 써야 합니다. 비교도 `지금 < 만료`일 때만 통과하게 적으면, 값이 비었거나 날짜가 아닐 때 닫힌 쪽으로 움직입니다.", r'''app.post("/lockers/:id/open", requireLogin, async (req, res) => {
  const locker = await db.lockers.findOne({ id: Number(req.params.id), owner: req.user.id });
  if (!locker) return res.sendStatus(404);

  // 끝나는 시각은 빌릴 때 서버가 적어 둔 것을 쓴다
  if (!(Date.now() < locker.until.getTime())) return res.status(410).send("이용 시간이 끝났습니다.");

  await openDoor(locker.id);
  res.sendStatus(204);
});
'''),
    Task("재설정 메일이 가는 곳", "ruby", "비밀번호를 다시 정하는 링크를 메일로 보내는 레일스 코드입니다. DB는 MySQL 8이고 비교 규칙은 처음 그대로라, `mina@café.example`을 적으면 `mina@cafe.example`인 사람을 찾아 줍니다. 링크가 언제나 계정 주인에게 가도록 고쳐 보세요.", r'''class PasswordResetsController < ApplicationController
  rate_limit to: 5, within: 10.minutes, only: :create

  def create
    user = User.find_by(email: params[:email])

    if user
      link = edit_password_reset_url(user.generate_token_for(:password_reset))
      ResetMailer.with(email: params[:email], link: link).instructions.deliver_later
    end

    redirect_to login_path, notice: "가입한 주소라면 메일을 보냈습니다."
  end
end
''', ((r"rate_limit", "여러 번 부탁하지 못하게 하는 한도가 사라졌습니다."), (r"generate_token_for\(:password_reset\)", "링크에 넣을 토큰을 만들지 않습니다."), (r"ResetMailer", "메일을 보내지 않습니다."), (r"if user|unless user|user&\.|user\.nil\?|return", "없는 주소일 때를 다루지 않습니다."), (r"가입한 주소라면", "가입한 주소인지 알 수 없게 하던 안내가 달라졌습니다.")),
         "DB가 같다고 본 두 주소는 글자까지 같은 것이 아닙니다. 찾은 뒤에는 적어 낸 값을 버리고 `user.email`을 씁니다. DB의 비교 규칙을 글자까지 가리는 것으로 바꾸는 것도 좋지만, 코드를 먼저 고쳐야 DB가 바뀌어도 안전합니다. 한도와 똑같은 안내는 그대로 둡니다.", r'''class PasswordResetsController < ApplicationController
  rate_limit to: 5, within: 10.minutes, only: :create

  def create
    user = User.find_by(email: params[:email])

    if user
      link = edit_password_reset_url(user.generate_token_for(:password_reset))
      ResetMailer.with(email: user.email, link: link).instructions.deliver_later
    end

    redirect_to login_path, notice: "가입한 주소라면 메일을 보냈습니다."
  end
end
'''),
    Task("옆 폴더까지 열리는 설명서", "cs", "설명서 폴더의 PDF를 보내는 ASP.NET Core 코드입니다. `..`로 나가는 것을 막았지만, 옆에 있는 `manuals-internal` 폴더의 파일은 `../manuals-internal/pay.pdf`로 받을 수 있습니다. 설명서 폴더의 파일만 보내도록 고쳐 보세요.", r'''app.MapGet("/manuals/{**name}", (string name, IWebHostEnvironment env) =>
{
    var root = Path.GetFullPath(Path.Combine(env.ContentRootPath, "manuals"));
    var full = Path.GetFullPath(Path.Combine(root, name));
    if (!full.StartsWith(root))
    {
        return Results.NotFound();
    }

    return File.Exists(full) ? Results.File(full, "application/pdf") : Results.NotFound();
}).RequireAuthorization();
''', ((r"GetFullPath\(Path\.Combine\(root,\s*name\)|GetRelativePath|GetFullPath\(name,\s*root\)", "이름을 폴더와 합쳐 정리하지 않습니다."), (r"Results\.File\(", "파일을 보내지 않습니다."), (r"NotFound\(", "없는 파일과 폴더 밖의 파일을 물리치지 않습니다."), (r"RequireAuthorization", "로그인을 보는 확인이 사라졌습니다.")),
         "`StartsWith`는 글의 앞만 봅니다. `manuals`로 시작하는 옆 폴더도 지나갑니다. 바탕 뒤에 폴더를 나누는 글자를 붙이면 폴더 이름이 끝나는 자리까지 봅니다. `StringComparison.Ordinal`을 적어 두면 서버의 언어 설정에 따라 비교가 달라지지 않습니다.", r'''app.MapGet("/manuals/{**name}", (string name, IWebHostEnvironment env) =>
{
    var root = Path.GetFullPath(Path.Combine(env.ContentRootPath, "manuals"));
    var full = Path.GetFullPath(Path.Combine(root, name));
    if (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
    {
        return Results.NotFound();
    }

    return File.Exists(full) ? Results.File(full, "application/pdf") : Results.NotFound();
}).RequireAuthorization();
'''),
    Task("꺼지지 않는 디버그", "python", "환경 변수로 디버그 화면을 켜고 끄는 플라스크 코드입니다. 서버에 `DEBUG=false`로 적어 두었는데도 오류가 나면 코드가 그대로 보입니다. `true`라고 적었을 때만 켜지도록 고쳐 보세요.", r'''import os

from flask import Flask

from shop import db, views

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
DEBUG = os.environ.get("DEBUG", False)

db.init_app(app)
app.register_blueprint(views.shop)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=DEBUG)
''', ((r"environ|getenv", "환경 변수로 켜고 끌 수 없게 되었습니다."), (r"DEBUG", "디버그를 정하는 값이 사라졌습니다."), (r"debug\s*=", "디버그를 켜는 곳에 값을 넘기지 않습니다."), (r"true|[\"']1[\"']|[\"']on[\"']", "켜는 말(`true`)과 견주지 않습니다.")),
         "환경 변수는 언제나 글입니다. `\"false\"`와 `\"0\"`도 비어 있지 않아 참이 됩니다. 켜는 말을 정해 두고 똑같을 때만 켜면, 잘못 적었을 때도 꺼진 쪽으로 움직입니다. 플라스크의 디버그 화면은 서버에서 코드를 실행하는 창도 열 수 있으므로, 진짜 서버에서는 `gunicorn` 같은 서버로 돌리는 것이 더 좋습니다.", r'''import os

from flask import Flask

from shop import db, views

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
DEBUG = os.environ.get("DEBUG", "").strip().lower() == "true"

db.init_app(app)
app.register_blueprint(views.shop)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=DEBUG)
'''),
    Task("저절로 승인된 후기", "go", "후기 제목을 받아 안쪽 서버로 보내는 Go 코드입니다. 승인은 언제나 `no`로 보내는데, 제목에 `\"`를 넣으면 승인된 것처럼 보낼 수 있습니다. JSON을 안전하게 만들어 보세요.", r'''package main

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

var client = &http.Client{Timeout: 5 * time.Second}

func sendReview(w http.ResponseWriter, r *http.Request) {
	title := strings.TrimSpace(r.PostFormValue("title"))
	if title == "" || len(title) > 200 {
		http.Error(w, "제목을 확인해 주세요.", http.StatusBadRequest)
		return
	}
	body := fmt.Sprintf(`{"approved":"no","title":"%s"}`, title)

	res, err := client.Post("http://127.0.0.1:9100/reviews", "application/json", strings.NewReader(body))
	if err != nil {
		http.Error(w, "잠시 뒤에 다시 해 주세요.", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	w.WriteHeader(http.StatusCreated)
}
''', ((r"approved", "승인 칸(`approved`)이 사라졌습니다."), (r"title", "제목을 보내지 않습니다."), (r"json\.(?:Marshal|NewEncoder)", "JSON 라이브러리(`encoding/json`)로 바꾸지 않습니다."), (r"9100/reviews", "안쪽 서버로 보내지 않습니다.")),
         "`fmt.Sprintf`의 `%s`는 글자를 그대로 끼워 넣습니다. 제목에 `좋아요\",\"approved\":\"yes`를 넣으면 `approved`가 두 번 나오고 뒤의 것이 이깁니다. `json.Marshal`은 `\"`를 `\\\"`로 바꿔 제목 안에 가둡니다. 제목에서 `\"`를 지우는 것보다 낫습니다. `\\`와 줄바꿈도 함께 처리하고, 사람이 적은 글을 그대로 지킵니다.", r'''package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

var client = &http.Client{Timeout: 5 * time.Second}

func sendReview(w http.ResponseWriter, r *http.Request) {
	title := strings.TrimSpace(r.PostFormValue("title"))
	if title == "" || len(title) > 200 {
		http.Error(w, "제목을 확인해 주세요.", http.StatusBadRequest)
		return
	}
	body, err := json.Marshal(map[string]string{"approved": "no", "title": title})
	if err != nil {
		http.Error(w, "제목을 확인해 주세요.", http.StatusBadRequest)
		return
	}

	res, err := client.Post("http://127.0.0.1:9100/reviews", "application/json", bytes.NewReader(body))
	if err != nil {
		http.Error(w, "잠시 뒤에 다시 해 주세요.", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	w.WriteHeader(http.StatusCreated)
}
'''),
    Task("칸이 밀리는 방문자 명단", "php", "방문자가 적은 이름과 메모를 직원이 CSV로 내려받는 PHP 코드입니다. 메모에 쉼표나 줄바꿈이 있으면 칸이 밀리고, `=`로 시작하면 엑셀이 계산합니다. 안전하게 적어 보세요.", r'''<?php
require 'login.php';
require 'db.php';

only_staff();

header('Content-Type: text/csv; charset=utf-8');
header('Content-Disposition: attachment; filename="visitors.csv"');

$out = fopen('php://output', 'w');
fwrite($out, "name,phone,memo\r\n");

foreach ($db->query('SELECT name, phone, memo FROM visitors ORDER BY id') as $row) {
    fwrite($out, "{$row['name']},{$row['phone']},{$row['memo']}\r\n");
}
''', ((r"text/csv", "CSV로 내려보내지 않습니다."), (r"visitors", "방문자를 읽지 않습니다."), (r"fputcsv\s*\(", "CSV를 적는 함수(`fputcsv`)를 쓰지 않습니다."), (r"memo", "메모 칸이 사라졌습니다."), (r"\[[^\]\n]*=[^\]\n]*@|str_starts_with|in_array", "`=`, `+`, `-`, `@`로 시작하는 칸을 바꾸지 않습니다.")),
         "`fputcsv`가 쉼표, 따옴표, 줄바꿈이 든 칸을 따옴표로 감싸 줍니다. `escape: ''`를 적어야 `\\\"`가 든 메모도 다른 프로그램이 똑같이 읽습니다. 따옴표로 감싸도 엑셀은 `=`로 시작하는 칸을 계산하므로, 그런 칸 앞에는 `'`를 붙입니다. 전화번호의 `+82`에도 붙지만 사람이 읽는 명단이라 괜찮습니다.", r'''<?php
require 'login.php';
require 'db.php';

only_staff();

header('Content-Type: text/csv; charset=utf-8');
header('Content-Disposition: attachment; filename="visitors.csv"');

$out = fopen('php://output', 'w');
fputcsv($out, ['name', 'phone', 'memo'], escape: '');

foreach ($db->query('SELECT name, phone, memo FROM visitors ORDER BY id') as $row) {
    $cells = [];
    foreach (['name', 'phone', 'memo'] as $column) {
        $cell = (string) $row[$column];
        $cells[] = preg_match('/^[=+\-@\t\r]/', $cell) ? "'" . $cell : $cell;
    }
    fputcsv($out, $cells, escape: '');
}
'''),
    Task("도서관 메일로만 가입하기", "cs", "도서관 메일로 가입할 때만 확인 링크를 보내는 ASP.NET 코드입니다. 그런데 `me@nothaneul.example`로도 가입이 됩니다. 도서관 메일만 지나가게 고쳐 보세요.", r'''app.MapPost("/signup", async (Signup form, Members members, Mailer mailer) =>
{
    var email = form.Email.Trim().ToLowerInvariant();
    if (email.Length > 254 || !email.EndsWith("haneul.example"))
    {
        return Results.BadRequest("도서관 메일로만 가입할 수 있습니다.");
    }

    var token = Tokens.Create();
    await members.AddWaitingAsync(email, Tokens.Hash(token));
    await mailer.SendSignupLinkAsync(email, token);
    return Results.Ok("메일을 확인해 주세요.");
}).RequireRateLimiting("signup");
''', ((r"/signup", "가입을 받지 않습니다."), (r"SendSignupLinkAsync", "확인 링크를 보내지 않습니다."), (r"haneul", "도서관 도메인을 확인하지 않습니다."), (r"@haneul|\.Host\b|LastIndexOf|Split\(", "`@` 뒤가 도서관 도메인과 똑같은지 보지 않습니다."), (r"Regex|IndexOfAny|Any\(|Contains\('", "따옴표나 빈칸이 든 주소를 막지 않습니다.")),
         "두 가지를 봅니다. 먼저 따옴표, 괄호, 빈칸이 없는 주소만 받아서 읽는 방법이 갈리지 않게 합니다. 그다음 `MailAddress`가 읽어 낸 `Host`가 `haneul.example`과 똑같은지 견줍니다. 저장하고 메일을 보낼 때도 넣은 글이 아니라 읽어 낸 `email.Address`를 씁니다.", r'''app.MapPost("/signup", async (Signup form, Members members, Mailer mailer) =>
{
    var text = form.Email.Trim().ToLowerInvariant();
    if (text.Length > 254 || !Regex.IsMatch(text, @"\A[a-z0-9._+-]+@[a-z0-9.-]+\z")
        || !MailAddress.TryCreate(text, out var email) || email.Host != "haneul.example")
    {
        return Results.BadRequest("도서관 메일로만 가입할 수 있습니다.");
    }

    var token = Tokens.Create();
    await members.AddWaitingAsync(email.Address, Tokens.Hash(token));
    await mailer.SendSignupLinkAsync(email.Address, token);
    return Results.Ok("메일을 확인해 주세요.");
}).RequireRateLimiting("signup");
'''),
    Task("사진첩에 한꺼번에 올리기", "js", "사진 여러 장을 ZIP 하나로 올리는 Express 코드입니다. 5MB까지만 받지만, 풀었을 때 몇 GB가 되는 ZIP이면 서버가 멈춥니다. 풀기 전에 크기를 확인하게 고쳐 보세요.", r'''const AdmZip = require("adm-zip");
const multer = require("multer");
const { requireLogin, savePhoto } = require("./board");

const upload = multer({ limits: { fileSize: 5_000_000, files: 1 } });

app.post("/albums/:id/photos", requireLogin, upload.single("photos"), async (req, res) => {
  const zip = new AdmZip(req.file.buffer);
  let saved = 0;
  for (const entry of zip.getEntries()) {
    if (entry.isDirectory || !/\.(?:png|jpe?g)$/i.test(entry.entryName)) continue;
    const photo = entry.getData();
    await savePhoto(req.user.id, Number(req.params.id), photo);
    saved += 1;
  }
  res.json({ saved });
});
''', ((r"/albums/:id/photos", "사진을 받지 않습니다."), (r"requireLogin", "로그인을 확인하지 않습니다."), (r"savePhoto\(", "사진을 저장하지 않습니다."), (r"getData\(|getDataAsync\(", "압축에서 사진을 꺼내지 않습니다."), (r"fileSize", "올리는 파일의 크기를 막던 것이 사라졌습니다."), (r"header\.size", "풀린 크기(`entry.header.size`)를 더하지 않습니다."), (r"[<>]=?\s*[A-Z0-9_]{3,}", "더한 크기를 정한 값과 견주지 않습니다.")),
         "`entry.header.size`는 ZIP에 적힌 풀린 크기입니다. 올린 사람이 거짓으로 작게 적을 수도 있지만, adm-zip 0.6은 적힌 크기를 넘으면 풀기를 멈춥니다. 다른 라이브러리라면 읽은 바이트를 직접 세어야 합니다. 사진의 수와 크기의 합을 모두 정하고, 하나라도 넘으면 풀기 전에 돌려보냅니다.", r'''const AdmZip = require("adm-zip");
const multer = require("multer");
const { requireLogin, savePhoto } = require("./board");

const upload = multer({ limits: { fileSize: 5_000_000, files: 1 } });
const MAX_PHOTOS = 50;
const MAX_TOTAL = 50_000_000;

app.post("/albums/:id/photos", requireLogin, upload.single("photos"), async (req, res) => {
  const zip = new AdmZip(req.file.buffer);
  const photos = zip.getEntries().filter((entry) => !entry.isDirectory && /\.(?:png|jpe?g)$/i.test(entry.entryName));
  const total = photos.reduce((sum, entry) => sum + entry.header.size, 0);
  if (photos.length > MAX_PHOTOS || total > MAX_TOTAL) {
    return res.status(413).json({ error: "사진 50장, 모두 50MB까지 올릴 수 있습니다." });
  }

  for (const entry of photos) {
    const photo = entry.getData();
    await savePhoto(req.user.id, Number(req.params.id), photo);
  }
  res.json({ saved: photos.length });
});
'''),
    Task("가족 앨범의 비밀번호", "php", "앨범마다 비밀번호를 두는 코드입니다. 가족의 메일 주소와 앨범 제목이 길면 아무 비밀번호나 맞다고 나옵니다. 비밀번호가 언제나 끝까지 확인되게 고쳐 보세요.", r'''<?php
require 'db.php';
session_start();

$token = $_POST['csrf_token'] ?? '';
if (!hash_equals($_SESSION['csrf_token'] ?? '', $token)) {
    http_response_code(403);
    exit('다시 시도하세요.');
}

// 가족 앨범마다 비밀번호가 하나 있다. 앨범이 다르면 해시도 달라지게 이름을 붙인다.
$find = $db->prepare('SELECT id, owner_email, title, password_hash FROM albums WHERE id = ?');
$find->execute([(int) ($_POST['album'] ?? 0)]);
$album = $find->fetch();
$typed = (string) ($_POST['password'] ?? '');

if (!$album || !password_verify($album['owner_email'] . '/' . $album['title'] . '/' . $typed, $album['password_hash'])) {
    http_response_code(401);
    exit('앨범이 없거나 비밀번호가 다릅니다.');
}

$new = (string) ($_POST['new_password'] ?? '');
if ($new !== '') {
    $hash = password_hash($album['owner_email'] . '/' . $album['title'] . '/' . $new, PASSWORD_BCRYPT);
    $save = $db->prepare('UPDATE albums SET password_hash = ? WHERE id = ?');
    $save->execute([$hash, $album['id']]);
}

$_SESSION['albums'][$album['id']] = true;
header('Location: /albums/' . $album['id']);
''', ((r"hash_equals\(", "CSRF 토큰을 확인하지 않습니다."), (r"password_verify\(", "비밀번호를 확인하지 않습니다."), (r"password_hash\(", "새 비밀번호를 해시로 바꾸지 않습니다."), (r"\$db->prepare\(", "앨범을 찾지 않습니다."), (r"\$_SESSION\['albums'\]", "앨범을 연 것을 기억하지 않습니다."), (r"UPDATE albums", "새 비밀번호를 저장하지 않습니다.")),
         "`password_hash`는 해시마다 다른 소금을 스스로 넣습니다. 그래서 앨범마다 다른 해시를 얻으려고 이름을 붙일 까닭이 없습니다. 비밀번호만 넣어도 72바이트가 넘으면 뒤가 버려지므로, 정할 때 `strlen`으로 바이트를 세어 알려 줍니다. `mb_strlen`은 글자를 세므로 한글 비밀번호가 빠져나갑니다. 이미 저장한 해시는 옛 방법으로 만든 것이라, 고친 뒤에는 비밀번호를 다시 정하게 해야 합니다.", r'''<?php
require 'db.php';
session_start();

$token = $_POST['csrf_token'] ?? '';
if (!hash_equals($_SESSION['csrf_token'] ?? '', $token)) {
    http_response_code(403);
    exit('다시 시도하세요.');
}

// 가족 앨범마다 비밀번호가 하나 있다. password_hash가 소금을 넣어 주므로 같은 비밀번호라도 해시는 다르다.
$find = $db->prepare('SELECT id, password_hash FROM albums WHERE id = ?');
$find->execute([(int) ($_POST['album'] ?? 0)]);
$album = $find->fetch();
$typed = (string) ($_POST['password'] ?? '');

if (!$album || !password_verify($typed, $album['password_hash'])) {
    http_response_code(401);
    exit('앨범이 없거나 비밀번호가 다릅니다.');
}

$new = (string) ($_POST['new_password'] ?? '');
if ($new !== '') {
    if (strlen($new) > 72) {
        http_response_code(400);
        exit('비밀번호가 너무 깁니다. 영문은 72글자, 한글은 24글자까지입니다.');
    }
    $hash = password_hash($new, PASSWORD_BCRYPT);
    $save = $db->prepare('UPDATE albums SET password_hash = ? WHERE id = ?');
    $save->execute([$hash, $album['id']]);
}

$_SESSION['albums'][$album['id']] = true;
header('Location: /albums/' . $album['id']);
'''),
    Task("주문 서버 앞의 작은 프록시", "go", "밖에서 온 요청을 직접 읽어 뒤의 주문 서버로 넘기고, `/admin`은 막는 Go 코드입니다. 본문에 다른 요청을 숨겨 보내면 막아 둔 `/admin`이 열립니다. 앞뒤의 서버가 요청을 같은 자리에서 끊게 고쳐 보세요.", r'''package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
)

// 가게의 주문을 받아 뒤의 주문 서버로 넘기는 작은 프록시. /admin은 밖에서 열지 못한다.
func main() {
	door, err := net.Listen("tcp", ":8000")
	if err != nil {
		log.Fatal(err)
	}
	for {
		guest, err := door.Accept()
		if err != nil {
			continue
		}
		go serve(guest)
	}
}

func serve(guest net.Conn) {
	defer guest.Close()
	back, err := net.Dial("tcp", "127.0.0.1:8080")
	if err != nil {
		return
	}
	defer back.Close()
	go io.Copy(guest, back)

	in := bufio.NewReader(guest)
	for {
		head, length := "", 0
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			head += line
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				length, _ = strconv.Atoi(strings.TrimSpace(line[15:]))
			}
			if strings.TrimSpace(line) == "" {
				break
			}
		}
		if strings.Contains(strings.SplitN(head, "\n", 2)[0], "/admin") {
			fmt.Fprint(guest, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		io.WriteString(back, head)
		io.CopyN(back, in, int64(length))
	}
}
''', ((r"127\.0\.0\.1:8080", "뒤의 주문 서버로 넘기지 않습니다."), (r":8000", "8000번 포트로 받지 않습니다."), (r"/admin", "`/admin`을 막던 것이 사라졌습니다."), (r"403|StatusForbidden", "막은 주소에 403으로 답하지 않습니다.")),
         "`httputil.ReverseProxy`는 `net/http`가 읽어 낸 요청을 새로 적어 넘깁니다. 길이를 두 가지로 적은 요청이 와도 뒤의 서버에는 한 가지로만 적혀 가므로, 숨긴 글이 새 요청이 되지 않습니다. 소켓에서 직접 읽는 코드를 남겨 두려면 `Transfer-Encoding`이 있거나 `Content-Length`가 둘 이상인 요청을 400으로 답하고 연결을 닫습니다. 두 번째부터 이어서 오는 요청도 같은 확인을 거치는지 봅니다.", r'''package main

import (
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
)

// 가게의 주문을 받아 뒤의 주문 서버로 넘기는 작은 프록시. /admin은 밖에서 열지 못한다.
func main() {
	back := &url.URL{Scheme: "http", Host: "127.0.0.1:8080"}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(back) // 읽어 낸 요청을 새로 적어 넘긴다
	}}
	log.Fatal(http.ListenAndServe(":8000", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(strings.ToLower(path.Clean(r.URL.Path)), "/admin") {
			http.Error(w, "밖에서는 열 수 없습니다.", http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	})))
}
'''),
    Task("동아리 쪽지", "java", "회원들이 쓴 쪽지를 보여 주는 자바 서블릿입니다. 태그를 모두 지웠다고 하는데, 따옴표가 든 쪽지나 끝을 닫지 않은 태그가 든 쪽지에서 스크립트가 돕니다. 쪽지가 글자로만 보이게 고쳐 보세요.", r'''import java.io.IOException;
import java.io.PrintWriter;
import java.util.List;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@WebServlet("/notes")
public class NotesServlet extends HttpServlet {
    private final NoteStore store = NoteStore.open();

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html; charset=utf-8");
        PrintWriter out = response.getWriter();
        out.println("<!doctype html><title>동아리 쪽지</title><h1>동아리 쪽지</h1><ul>");
        List<Note> notes = store.latest(30);
        for (Note note : notes) {
            String text = note.text().replaceAll("<[^>]*>", "");
            out.println("<li title=\"" + text + "\">" + text + "</li>");
        }
        out.println("</ul>");
    }
}
''', ((r"note\.text\(\)", "쪽지의 글을 보여 주지 않습니다."), (r"title=", "쪽지에 마우스를 올리면 보이던 `title`이 사라졌습니다."), (r"latest\(30\)", "쪽지를 30개 불러오던 것이 사라졌습니다.")),
         "`HtmlUtils.htmlEscape`는 `<`, `>`, `&`와 두 가지 따옴표를 모두 바꿉니다. 그래서 `title` 안에 넣어도 값이 끝나지 않고, `3 < 5` 같은 글도 잘리지 않습니다. JSP라면 `<c:out>`이나 `fn:escapeXml`이 같은 일을 합니다. 받은 글은 그대로 저장하고, 보여 주는 자리에서 이스케이프합니다.", r'''import java.io.IOException;
import java.io.PrintWriter;
import java.util.List;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.util.HtmlUtils;

@WebServlet("/notes")
public class NotesServlet extends HttpServlet {
    private final NoteStore store = NoteStore.open();

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html; charset=utf-8");
        PrintWriter out = response.getWriter();
        out.println("<!doctype html><title>동아리 쪽지</title><h1>동아리 쪽지</h1><ul>");
        List<Note> notes = store.latest(30);
        for (Note note : notes) {
            String text = HtmlUtils.htmlEscape(note.text());
            out.println("<li title=\"" + text + "\">" + text + "</li>");
        }
        out.println("</ul>");
    }
}
'''),
    Task("내 쿠폰 목록", "js", "로그인한 사람의 쿠폰을 보여 주는 Express 코드입니다. 다른 하위 도메인에서 심은 `old_session` 쿠키가 함께 오면 남의 쿠폰이 나옵니다. 로그인 쿠키만 정확히 읽게 고쳐 보세요.", r'''import express from "express";
import { findLogin } from "./logins.js";
import { coupons } from "./coupons.js";

const app = express();

app.get("/coupons", async (req, res) => {
  const line = req.headers.cookie ?? "";
  const found = line.match(/session=([\w-]+)/);
  const user = found && (await findLogin(found[1]));
  if (!user) return res.status(401).send("로그인하세요");
  res.json(await coupons.forUser(user.id));
});

app.listen(3000, "127.0.0.1");
''', ((r"/coupons", "쿠폰 주소가 사라졌습니다."), (r"findLogin\(", "로그인을 찾지 않습니다."), (r"\b401\b", "로그인하지 않은 사람에게 401로 답하지 않습니다."), (r"forUser\(", "그 사람의 쿠폰을 불러오지 않습니다.")),
         "정규식 `session=`은 `old_session=`의 뒷부분에도 맞고, 줄에서 먼저 나온 것을 고릅니다. `cookie-parser`는 이름 전체로 꺼내 줍니다. 이름을 `__Host-`로 시작하게 하면 하위 도메인이 같은 이름을 심을 수도 없습니다. `j:`로 시작하는 값은 객체가 되므로 글자인지도 확인합니다.", r'''import express from "express";
import cookieParser from "cookie-parser";
import { findLogin } from "./logins.js";
import { coupons } from "./coupons.js";

const app = express();
app.use(cookieParser());

app.get("/coupons", async (req, res) => {
  const session = req.cookies["__Host-session"];
  const user = typeof session === "string" && (await findLogin(session));
  if (!user) return res.status(401).send("로그인하세요");
  res.json(await coupons.forUser(user.id));
});

app.listen(3000, "127.0.0.1");
'''),
    Task("밤마다 받는 회원 목록", "shell", "회원 목록을 받아 보고서 폴더에 넣는 스크립트입니다. 여러 사람이 로그인하는 서버에서 돕니다. 받는 동안 다른 사람이 목록을 읽거나 바꿔치지 못하게 고쳐 보세요.", r'''#!/bin/bash
# 매일 밤 회원 목록을 받아 보고서 폴더에 넣는다. 다른 사람도 로그인하는 서버에서 돈다
set -euo pipefail

curl -fsS --max-time 60 -o /tmp/members.csv https://api.shop.example/export/members

if [ "$(wc -l < /tmp/members.csv)" -lt 2 ]; then
  echo "받은 목록이 비었습니다" >&2
  exit 1
fi

install -m 600 /tmp/members.csv /srv/reports/members.csv
''', ((r"\bcurl\b[^\n]*api\.shop\.example", "회원 목록을 받지 않습니다."), (r"\bwc\s+-l\b", "빈 목록인지 확인하지 않습니다."), (r"\bexit\s+1\b", "빈 목록일 때 멈추지 않습니다."), (r"/srv/reports/members\.csv", "보고서 폴더에 넣지 않습니다.")),
         "`/tmp`는 누구나 쓰는 폴더입니다. 정해진 이름으로 만들면 다른 계정이 그 이름의 파일을 먼저 만들어 두고, 받은 목록을 읽거나 확인이 끝난 뒤에 바꿀 수 있습니다. `mktemp -d`는 짐작할 수 없는 이름의 폴더를 만들고 나만 열 수 있게 합니다. 옮길 때 `install -m 600`으로 권한을 정해도, 받는 동안의 파일은 지켜 주지 않습니다.", r'''#!/bin/bash
# 매일 밤 회원 목록을 받아 보고서 폴더에 넣는다. 다른 사람도 로그인하는 서버에서 돈다
set -euo pipefail

work=$(mktemp -d)

curl -fsS --max-time 60 -o "$work/members.csv" https://api.shop.example/export/members

if [ "$(wc -l < "$work/members.csv")" -lt 2 ]; then
  echo "받은 목록이 비었습니다" >&2
  exit 1
fi

install -m 600 "$work/members.csv" /srv/reports/members.csv
'''),
    Task("회원의 프로필 사진", "rules", "앱이 사진을 Firebase 저장소에 바로 올립니다. 남의 폴더에는 올리지 못합니다. 그런데 어떤 회원이 몇 기가짜리 동영상과 HTML 파일을 올렸습니다. 사진만, 정한 크기까지만 올리게 고쳐 보세요.", r'''rules_version = '2';

// 동네 도서관 앱의 저장소: 회원의 프로필 사진
service firebase.storage {
  match /b/{bucket}/o {
    match /profiles/{userId}/{fileName} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow write: if request.auth != null && request.auth.uid == userId;
    }
  }
}
''', ((r"match /profiles/\{\w+\}/\{\w+\}", "프로필 사진의 자리가 사라졌습니다."), (r"allow\s+[\w, ]*(?:write|create)", "회원이 사진을 올릴 수 없습니다."), (r"request\.auth\.uid\s*==\s*userId|userId\s*==\s*request\.auth\.uid", "올리는 사람이 폴더의 주인인지 확인하지 않습니다."), (r"request\.resource\.size\s*<", "크기를 확인하지 않습니다."), (r"request\.resource\.contentType", "종류를 확인하지 않습니다.")),
         "앱의 화면에서 크기를 막아도, 저장소는 앱을 거치지 않고 부를 수 있습니다. 규칙에 적은 것만 지켜집니다. `contentType`은 올리는 쪽이 적는 값이라 내용이 정말 사진이라는 뜻은 아닙니다. 그래도 HTML로 열리는 것은 막아 줍니다. 요금을 지키는 것은 크기입니다.", r'''rules_version = '2';

// 동네 도서관 앱의 저장소: 회원의 프로필 사진
service firebase.storage {
  match /b/{bucket}/o {
    match /profiles/{userId}/{fileName} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow write: if request.auth != null && request.auth.uid == userId
        && request.resource.size < 5 * 1024 * 1024
        && request.resource.contentType.matches('image/(png|jpeg|webp)');
    }
  }
}
'''),
    Task("로그인한 뒤에 갈 화면", "kotlin", "로그인을 마치면 원래 가려던 화면을 열어 주는 안드로이드 코드입니다. 다른 앱이 이 화면을 부르면서, 밖에서는 열 수 없는 우리 앱의 화면을 열게 합니다. 주문과 쿠폰 화면으로 가는 기능은 살려서 고쳐 보세요.", r'''package example.shop.app

import android.app.Activity
import android.content.Intent
import android.os.Bundle

// 로그인한 뒤에 원래 가려던 화면으로 보내 준다. 다른 앱도 이 화면을 열 수 있다
class LoginDoneActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val next = intent.getParcelableExtra<Intent>("next")
        if (next != null) {
            startActivity(next)
        } else {
            startActivity(Intent(this, HomeActivity::class.java))
        }
        finish()
    }
}
''', ((r"\bstartActivity\(", "다음 화면을 열지 않습니다."), (r"\bHomeActivity\b", "갈 곳이 없을 때 첫 화면으로 가지 않습니다."), (r"\bOrdersActivity\b", "주문 화면으로 가지 못합니다."), (r"\bCouponsActivity\b", "쿠폰 화면으로 가지 못합니다."), (r"\bfinish\(\)", "로그인 화면을 닫지 않습니다.")),
         "남이 준 인텐트를 그대로 열면 우리 앱의 이름과 권한으로 엽니다. `exported=\"false\"`로 닫아 둔 화면도 안에서 부르는 것이 되어 열리고, 인텐트에 읽기 권한을 붙여 우리 파일을 넘겨주게 할 수도 있습니다. 화면의 이름만 글자로 받고, 어느 화면인지는 앱이 고릅니다.", r'''package example.shop.app

import android.app.Activity
import android.content.Intent
import android.os.Bundle

// 로그인한 뒤에 원래 가려던 화면으로 보내 준다. 다른 앱도 이 화면을 열 수 있다
class LoginDoneActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val next = when (intent.getStringExtra("next")) {
            "orders" -> OrdersActivity::class.java
            "coupons" -> CouponsActivity::class.java
            else -> HomeActivity::class.java
        }
        startActivity(Intent(this, next))
        finish()
    }
}
'''),
    Task("독서실 예약의 가입", "ruby", "가입과 로그인을 맡는 Sinatra 코드입니다. 테스트가 느리다고 고친 한 군데가 진짜 서버에도 그대로 나갔습니다. 이미 가입한 사람의 로그인은 그대로 되게 두고 고쳐 보세요.", r'''# 독서실 예약 사이트의 가입과 로그인 (Sinatra)
require "sinatra"
require "bcrypt"
require_relative "members"

post "/join" do
  password = params["password"].to_s
  halt 400, "비밀번호는 10글자 이상, 72바이트 이하로 적어 주세요" unless password.length >= 10 && password.bytesize <= 72
  Members.create(name: params["name"].to_s[0, 40], sealed: BCrypt::Password.create(password, cost: 4))
  redirect "/login", 303
end

post "/login" do
  member = Members.find_by_name(params["name"].to_s)
  halt 401, "이름이나 비밀번호가 맞지 않습니다" unless member && BCrypt::Password.new(member.sealed) == params["password"].to_s
  session.clear
  session["member"] = member.id
  redirect "/", 303
end
''', ((r"\bMembers\.create\(", "회원을 만들지 않습니다."), (r"\bbytesize\b", "72바이트가 넘는 비밀번호를 거르지 않습니다."), (r"BCrypt::Password\.new\([^\n]*==|\bverify", "로그인할 때 비밀번호를 견주지 않습니다."), (r"\bsession\.clear\b", "로그인할 때 세션을 새로 만들지 않습니다.")),
         "bcrypt의 비용은 1이 오를 때마다 계산이 두 배가 됩니다. 4는 12보다 256배 빨라서, 표가 새면 그만큼 빨리 맞혀 볼 수 있습니다. 비용은 저장한 값 안에 적혀 있으므로 숫자를 올려도 옛 값으로 로그인됩니다. 옛 값은 로그인에 성공했을 때 새 비용으로 다시 계산해 바꿉니다. 테스트에서만 낮추려면 테스트 설정에서 `BCrypt::Engine.cost`를 정합니다.", r'''# 독서실 예약 사이트의 가입과 로그인 (Sinatra)
require "sinatra"
require "bcrypt"
require_relative "members"

post "/join" do
  password = params["password"].to_s
  halt 400, "비밀번호는 10글자 이상, 72바이트 이하로 적어 주세요" unless password.length >= 10 && password.bytesize <= 72
  Members.create(name: params["name"].to_s[0, 40], sealed: BCrypt::Password.create(password, cost: 12))
  redirect "/login", 303
end

post "/login" do
  member = Members.find_by_name(params["name"].to_s)
  halt 401, "이름이나 비밀번호가 맞지 않습니다" unless member && BCrypt::Password.new(member.sealed) == params["password"].to_s
  session.clear
  session["member"] = member.id
  redirect "/", 303
end
'''),
    Task("명단으로 만드는 학원 계정", "cs", "강사가 올린 명단으로 회원의 계정을 한꺼번에 만드는 ASP.NET Core 코드입니다. 한 회원이 자기가 받은 비밀번호로 다른 회원의 계정에 들어갔습니다. 명단으로 만들고 본인에게 안내를 보내는 기능은 살려서 고쳐 보세요.", r'''// 강사가 올린 명단으로 학원 회원의 계정을 한꺼번에 만든다 (ASP.NET Core Identity)
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

public record Row(string Name, string Email);

[ApiController]
[Route("api/roster")]
[Authorize(Roles = "Staff")]
public class RosterController(UserManager<Member> users, IInvites invites) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Import([FromBody] List<Row> rows)
    {
        if (rows.Count > 500) return BadRequest("한 번에 500명까지 올립니다.");
        var made = 0;
        foreach (var row in rows)
        {
            var member = new Member { UserName = row.Email, Email = row.Email, Name = row.Name };
            var result = await users.CreateAsync(member, "Academy2029!");
            if (!result.Succeeded) continue;
            await invites.SendAsync(member);
            made++;
        }
        return Ok(new { made });
    }
}
''', ((r"\bCreateAsync\(", "계정을 만들지 않습니다."), (r"\bSendAsync\(", "본인에게 안내를 보내지 않습니다."), (r"rows\.Count\s*>\s*500", "한 번에 올리는 수의 한계가 없어졌습니다."), (r"Authorize\(Roles", "직원만 올리게 하는 확인이 없어졌습니다."), (r"\.Succeeded\b", "만들지 못한 계정을 가려내지 않습니다.")),
         "모두의 처음 비밀번호가 같으면, 한 사람이 받은 것이 모두의 것입니다. 설정 파일로 옮겨도 같은 값인 것은 그대로입니다. 비밀번호 없이 계정을 만들고 `GeneratePasswordResetTokenAsync`로 만든, 한 번만 쓰는 링크를 본인의 메일로 보내 스스로 정하게 합니다.", r'''// 강사가 올린 명단으로 학원 회원의 계정을 한꺼번에 만든다 (ASP.NET Core Identity)
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

public record Row(string Name, string Email);

[ApiController]
[Route("api/roster")]
[Authorize(Roles = "Staff")]
public class RosterController(UserManager<Member> users, IInvites invites) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Import([FromBody] List<Row> rows)
    {
        if (rows.Count > 500) return BadRequest("한 번에 500명까지 올립니다.");
        var made = 0;
        foreach (var row in rows)
        {
            var member = new Member { UserName = row.Email, Email = row.Email, Name = row.Name };
            var result = await users.CreateAsync(member);  // 비밀번호 없이 만들면 아직 로그인할 수 없다
            if (!result.Succeeded) continue;
            var ticket = await users.GeneratePasswordResetTokenAsync(member);
            await invites.SendAsync(member, ticket);  // 본인이 링크를 열어 스스로 정한다
            made++;
        }
        return Ok(new { made });
    }
}
'''),
    Task("로그인의 두 번째 확인", "python", "비밀번호가 맞은 사람에게 인증 앱의 여섯 자리 코드를 묻는 Flask 코드입니다. 가짜 로그인 화면에 코드를 넣은 회원이 바로 알아차리고 신고했는데도, 8분 뒤에 그 코드로 다른 사람이 들어왔습니다. 코드를 확인하고 몇 번 틀리면 막는 기능은 살려서 고쳐 보세요.", r'''import pyotp
from flask import Flask, abort, redirect, request, session

from shop.accounts import count_tries, forget_tries, user_by_id

app = Flask(__name__)
app.config.from_pyfile("/etc/shop/settings.py")


@app.post("/login/code")
def check_code():
    user = user_by_id(session.get("waiting_id"))
    if user is None:
        abort(401)
    if count_tries(user.id) > 5:
        abort(429)
    # 시계가 틀린 휴대전화가 있어서 넉넉히 받는다.
    if not pyotp.TOTP(user.otp_key).verify(request.form["code"], valid_window=20):
        abort(401)
    forget_tries(user.id)
    session.clear()
    session["user_id"] = user.id
    return redirect("/")
''', ((r"\.verify\(", "코드를 확인하지 않습니다."), (r"count_tries\(", "틀린 횟수를 세지 않습니다."), (r"forget_tries\(", "맞힌 뒤에 횟수를 되돌리지 않습니다."), (r"session\.clear\(\)", "로그인한 뒤에 세션을 새로 시작하지 않습니다."), (r"session\[[\"']user_id[\"']\]\s*=", "로그인한 회원을 적지 않습니다.")),
         "`valid_window`는 앞뒤로 더 받는 칸의 수입니다. 20이면 10분 전의 코드도 통합니다. 1로 줄이고, 시계가 틀린 서버라면 시계를 맞춥니다. 더 단단히 하려면 마지막으로 통한 칸을 저장해, 한 번 쓴 코드를 다시 받지 않습니다.", r'''import pyotp
from flask import Flask, abort, redirect, request, session

from shop.accounts import count_tries, forget_tries, user_by_id

app = Flask(__name__)
app.config.from_pyfile("/etc/shop/settings.py")


@app.post("/login/code")
def check_code():
    user = user_by_id(session.get("waiting_id"))
    if user is None:
        abort(401)
    if count_tries(user.id) > 5:
        abort(429)
    # 앞뒤로 한 칸(30초)만 받는다. 서버의 시계는 chrony가 맞춘다.
    if not pyotp.TOTP(user.otp_key).verify(request.form["code"], valid_window=1):
        abort(401)
    forget_tries(user.id)
    session.clear()
    session["user_id"] = user.id
    return redirect("/")
'''),
    Task("상담 내용을 잠그는 금고", "go", "상담 내용을 AES-GCM으로 암호화해 저장하는 코드입니다. 열쇠는 새지 않았는데, 저장된 글 두 개를 겹쳐 본 사람이 한쪽 내용을 알자 다른 쪽도 읽었습니다. 저장하고 푸는 기능과 회원 번호를 함께 묶는 일은 살려서 고쳐 보세요.", r'''// 상담 앱이 상담 내용을 암호화해 저장한다.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

const maxText = 100_000

type Vault struct{ gcm cipher.AEAD }

// New는 열쇠 관리 서비스에서 받은 32바이트 열쇠로 금고를 만든다.
func New(key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, errors.New("열쇠는 32바이트여야 합니다")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{gcm: gcm}, nil
}

// Seal은 상담 내용을 암호화한다. 앞에 논스를 붙여, 풀 때 떼어 쓴다.
func (v *Vault) Seal(memberID, text []byte) ([]byte, error) {
	if len(text) > maxText {
		return nil, errors.New("너무 깁니다")
	}
	gcm := v.gcm
	nonce := make([]byte, gcm.NonceSize())
	return gcm.Seal(nonce, nonce, text, memberID), nil
}

// Open은 저장한 상담 내용을 푼다.
func (v *Vault) Open(memberID, saved []byte) ([]byte, error) {
	size := v.gcm.NonceSize()
	if len(saved) < size {
		return nil, errors.New("저장한 값이 잘렸습니다")
	}
	return v.gcm.Open(nil, saved[:size], saved[size:], memberID)
}
''', ((r"\.Seal\(", "암호화하지 않습니다."), (r"\.Open\(", "푸는 기능이 없어졌습니다."), (r"text,\s*memberID\)", "회원 번호를 함께 묶지 않아, 다른 회원의 글을 옮겨 붙여도 풀립니다."), (r"maxText\s*\{", "글의 길이를 보지 않습니다."), (r"len\(key\)\s*!=\s*32", "열쇠의 길이를 보지 않습니다.")),
         "`make`로 만든 논스는 모두 0입니다. 같은 열쇠와 논스로 잠근 글 두 개를 겹치면(XOR) 열쇠가 지워지고 두 글만 남습니다. `crypto/rand`의 `rand.Read`로 저장할 때마다 새로 채웁니다. 이미 저장한 글은 풀어서 새로 잠급니다.", r'''// 상담 앱이 상담 내용을 암호화해 저장한다.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

const maxText = 100_000

type Vault struct{ gcm cipher.AEAD }

// New는 열쇠 관리 서비스에서 받은 32바이트 열쇠로 금고를 만든다.
func New(key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, errors.New("열쇠는 32바이트여야 합니다")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{gcm: gcm}, nil
}

// Seal은 상담 내용을 암호화한다. 앞에 논스를 붙여, 풀 때 떼어 쓴다.
func (v *Vault) Seal(memberID, text []byte) ([]byte, error) {
	if len(text) > maxText {
		return nil, errors.New("너무 깁니다")
	}
	gcm := v.gcm
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, text, memberID), nil
}

// Open은 저장한 상담 내용을 푼다.
func (v *Vault) Open(memberID, saved []byte) ([]byte, error) {
	size := v.gcm.NonceSize()
	if len(saved) < size {
		return nil, errors.New("저장한 값이 잘렸습니다")
	}
	return v.gcm.Open(nil, saved[:size], saved[size:], memberID)
}
'''),
    Task("은행에 넘길 정산 파일", "php", "가게가 올린 정산 파일을 읽어 등록된 계좌와 맞는지 확인하는 코드입니다. 통과한 파일은 그대로 은행에 보냅니다. 확인을 통과한 파일인데, 은행은 등록되지 않은 계좌로 돈을 보냈습니다. 계좌와 금액을 확인하는 일은 살려서 고쳐 보세요.", r'''<?php
// 시장 상인회: 은행에 넘길 정산 파일을 살펴본다. 여기서 통과한 파일은 그대로 은행에 보낸다.
declare(strict_types=1);

function read_payouts(PDO $db, string $path): int
{
    $file = new SplFileObject($path);
    if ($file->getSize() > 1_000_000) {
        throw new RuntimeException('파일이 너무 큽니다.');
    }
    $find = $db->prepare('SELECT account FROM shops WHERE name = ?');
    $save = $db->prepare('INSERT INTO payouts (shop, account, amount) VALUES (?, ?, ?)');
    $saved = 0;
    while (($row = $file->fgetcsv(',', '"')) !== false) {
        if ($row === null || count($row) !== 3) {
            continue;
        }
        [$shop, $account, $amount] = $row;
        $find->execute([$shop]);
        if ($find->fetchColumn() !== $account || !ctype_digit($amount)) {
            throw new RuntimeException('등록된 계좌와 다릅니다.');
        }
        $save->execute([$shop, $account, $amount]);
        $saved++;
    }
    return $saved;
}
''', ((r"fgetcsv\(", "CSV를 읽지 않습니다."), (r"fetchColumn\(\)\s*!==\s*\$account", "등록된 계좌와 견주지 않습니다."), (r"ctype_digit\(\$amount\)", "금액이 숫자인지 보지 않습니다."), (r"count\(\$row\)\s*!==\s*3", "칸의 수를 보지 않습니다."), (r"getSize\(\)\s*>", "파일의 크기를 보지 않습니다.")),
         "PHP의 CSV 함수는 정하지 않으면 `\\`를 따로 봅니다. `\"달빛\\\",222-2,900000,\"\"\",111-1,900000`이라는 줄에서 PHP는 계좌를 111-1로, 은행의 프로그램은 222-2로 읽습니다. escape에 빈 글을 넘겨 끕니다. 칸의 수가 다른 줄은 건너뛰지 말고 파일을 통째로 거절하는 편이 더 안전합니다.", r'''<?php
// 시장 상인회: 은행에 넘길 정산 파일을 살펴본다. 여기서 통과한 파일은 그대로 은행에 보낸다.
declare(strict_types=1);

function read_payouts(PDO $db, string $path): int
{
    $file = new SplFileObject($path);
    if ($file->getSize() > 1_000_000) {
        throw new RuntimeException('파일이 너무 큽니다.');
    }
    $find = $db->prepare('SELECT account FROM shops WHERE name = ?');
    $save = $db->prepare('INSERT INTO payouts (shop, account, amount) VALUES (?, ?, ?)');
    $saved = 0;
    while (($row = $file->fgetcsv(',', '"', '')) !== false) {
        if ($row === null || count($row) !== 3) {
            continue;
        }
        [$shop, $account, $amount] = $row;
        $find->execute([$shop]);
        if ($find->fetchColumn() !== $account || !ctype_digit($amount)) {
            throw new RuntimeException('등록된 계좌와 다릅니다.');
        }
        $save->execute([$shop, $account, $amount]);
        $saved++;
    }
    return $saved;
}
'''),
    Task("사람만 잡는 자리", "js", "공연의 자리를 잡기 전에 사람인지 확인하는 Express 코드입니다. 표가 풀리는 날 확인 서비스가 느려지자, 프로그램이 좋은 자리를 모두 잡아 갔습니다. 확인하고 자리를 잡아 주는 기능은 살려서 고쳐 보세요.", r'''// tickets.js  공연 예매: 사람인지 확인한 뒤에 표를 잡아 준다
import express from "express";
import rateLimit from "express-rate-limit";
import { currentUser, holdSeat, log } from "./app.js";

const router = express.Router();

async function verifyCaptcha(answer) {
  try {
    const reply = await fetch("https://captcha.example/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: process.env.CAPTCHA_SECRET, answer }),
      signal: AbortSignal.timeout(3000),
    });
    const { success } = await reply.json();
    return success === true;
  } catch (error) {
    log.warn({ error }, "사람인지 확인하지 못함");
    return true;
  }
}

router.post("/seats/:seat/hold", rateLimit({ windowMs: 60_000, limit: 10 }), async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.sendStatus(401);
  if (typeof req.body.captcha !== "string") return res.sendStatus(400);
  if (!(await verifyCaptcha(req.body.captcha))) {
    return res.status(403).json({ message: "사람인지 확인하지 못했습니다. 잠시 뒤에 다시 해 주세요." });
  }
  res.json({ held: await holdSeat(user.id, String(req.params.seat)) });
});

export default router;
''', ((r"captcha\.example/check", "확인 서비스에 묻지 않습니다."), (r"success\s*===\s*true", "서비스의 답을 보지 않습니다."), (r"AbortSignal\.timeout\(", "답을 기다리는 시간의 한계가 없어졌습니다."), (r"await verifyCaptcha\(", "자리를 잡기 전에 확인하지 않습니다."), (r"holdSeat\(", "자리를 잡아 주지 않습니다."), (r"rateLimit\(", "요청의 횟수를 묶지 않습니다.")),
         "확인하지 못한 것은 통과가 아닙니다. 오류를 받은 곳에서 `false`를 돌려줍니다. 서비스가 오래 멈출 때를 대비한다면, 모두 통과시키지 말고 줄 세우기처럼 다른 방법으로 바꿉니다.", r'''// tickets.js  공연 예매: 사람인지 확인한 뒤에 표를 잡아 준다
import express from "express";
import rateLimit from "express-rate-limit";
import { currentUser, holdSeat, log } from "./app.js";

const router = express.Router();

async function verifyCaptcha(answer) {
  try {
    const reply = await fetch("https://captcha.example/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: process.env.CAPTCHA_SECRET, answer }),
      signal: AbortSignal.timeout(3000),
    });
    const { success } = await reply.json();
    return success === true;
  } catch (error) {
    log.error({ error }, "사람인지 확인하지 못함");
    return false;
  }
}

router.post("/seats/:seat/hold", rateLimit({ windowMs: 60_000, limit: 10 }), async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.sendStatus(401);
  if (typeof req.body.captcha !== "string") return res.sendStatus(400);
  if (!(await verifyCaptcha(req.body.captcha))) {
    return res.status(403).json({ message: "사람인지 확인하지 못했습니다. 잠시 뒤에 다시 해 주세요." });
  }
  res.json({ held: await holdSeat(user.id, String(req.params.seat)) });
});

export default router;
'''),
    Task("도서관 로그인", "java", "마을 도서관의 로그인입니다. 누군가 도서관의 공용 컴퓨터에서 세션 쿠키를 적어 두었다가, 다음 사람이 로그인하자 같은 쿠키로 그 사람의 대출 목록을 보았습니다. 비밀번호를 확인하고 로그인시키는 기능은 살려서 고쳐 보세요.", r'''// LoginController.java  마을 도서관: 회원 로그인
package kr.village.library;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
class LoginController {
    private static final String NOBODY = "$2a$12$" + "x".repeat(53);
    private final MemberRepository members;
    private final PasswordEncoder encoder;
    private final LoginLimit limit;

    LoginController(MemberRepository members, PasswordEncoder encoder, LoginLimit limit) {
        this.members = members;
        this.encoder = encoder;
        this.limit = limit;
    }

    record LoginForm(String email, String password) {}

    @PostMapping("/api/login")
    ResponseEntity<Void> login(@RequestBody LoginForm form, HttpServletRequest request) {
        if (!limit.allow(request.getRemoteAddr(), form.email())) {
            return ResponseEntity.status(429).build();
        }
        Member member = members.findByEmail(form.email()).orElse(null);
        String hash = member == null ? NOBODY : member.getPasswordHash();
        if (!encoder.matches(form.password(), hash) || member == null) {
            return ResponseEntity.status(401).build();
        }
        HttpSession session = request.getSession();
        session.setAttribute("memberId", member.getId());
        return ResponseEntity.noContent().build();
    }
}
''', ((r"encoder\.matches\(", "비밀번호를 확인하지 않습니다."), (r"\|\|\s*member\s*==\s*null", "없는 회원을 거르지 않습니다."), (r"setAttribute\(\s*\"memberId\"", "세션에 회원을 적지 않아 로그인이 되지 않습니다."), (r"limit\.allow\(", "로그인 횟수를 묶지 않습니다."), (r"status\(401\)", "틀렸을 때 알리지 않습니다.")),
         "로그인하기 전의 세션 번호는 남이 알고 있을 수 있습니다. 비밀번호를 확인한 바로 뒤에 `request.changeSessionId()`로 번호를 새로 만듭니다. 스프링 시큐리티의 로그인 필터는 스스로 하지만, 이렇게 직접 만든 로그인은 스스로 불러야 합니다.", r'''// LoginController.java  마을 도서관: 회원 로그인
package kr.village.library;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
class LoginController {
    private static final String NOBODY = "$2a$12$" + "x".repeat(53);
    private final MemberRepository members;
    private final PasswordEncoder encoder;
    private final LoginLimit limit;

    LoginController(MemberRepository members, PasswordEncoder encoder, LoginLimit limit) {
        this.members = members;
        this.encoder = encoder;
        this.limit = limit;
    }

    record LoginForm(String email, String password) {}

    @PostMapping("/api/login")
    ResponseEntity<Void> login(@RequestBody LoginForm form, HttpServletRequest request) {
        if (!limit.allow(request.getRemoteAddr(), form.email())) {
            return ResponseEntity.status(429).build();
        }
        Member member = members.findByEmail(form.email()).orElse(null);
        String hash = member == null ? NOBODY : member.getPasswordHash();
        if (!encoder.matches(form.password(), hash) || member == null) {
            return ResponseEntity.status(401).build();
        }
        HttpSession session = request.getSession();
        request.changeSessionId();
        session.setAttribute("memberId", member.getId());
        return ResponseEntity.noContent().build();
    }
}
'''),
    Task("텃밭 장부의 로그인", "go", "마을 텃밭 장부의 로그인입니다. 이웃의 컴퓨터를 잠깐 빌려 쓴 사람이 장부를 한 번 열어 두고 갔습니다. 그 뒤 이웃이 로그인하자, 그 사람도 자기 컴퓨터에서 이웃의 장부를 보았습니다. 로그인 기능은 살려서 고쳐 보세요.", r'''// login.go  마을 텃밭 장부: 로그인
package main

import (
	"net/http"

	"github.com/alexedwards/scs/v2"
	"golang.org/x/crypto/bcrypt"
)

type App struct {
	sessions *scs.SessionManager
	members  *Members
	limit    *Limiter
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if !a.limit.Allow(r.RemoteAddr) {
		http.Error(w, "잠시 뒤에 다시 해 주세요.", http.StatusTooManyRequests)
		return
	}
	member, hash := a.members.Find(r.Context(), r.PostFormValue("email"))
	err := bcrypt.CompareHashAndPassword(hash, []byte(r.PostFormValue("password")))
	if err != nil || member == nil {
		http.Error(w, "이메일이나 비밀번호가 맞지 않습니다.", http.StatusUnauthorized)
		return
	}
	a.sessions.Put(r.Context(), "memberID", member.ID)
	http.Redirect(w, r, "/ledger", http.StatusSeeOther)
}
''', ((r"CompareHashAndPassword\(", "비밀번호를 확인하지 않습니다."), (r"member == nil", "없는 회원을 거르지 않습니다."), (r"Put\(r\.Context\(\), \"memberID\"", "세션에 회원을 적지 않아 로그인이 되지 않습니다."), (r"limit\.Allow\(", "로그인 횟수를 묶지 않습니다."), (r"StatusUnauthorized", "틀렸을 때 알리지 않습니다.")),
         "로그인하기 전에 받은 세션 번호는 남이 알고 있을 수 있습니다. 회원을 적기 바로 앞에서 `RenewToken`으로 번호를 새로 만들고, 실패하면 로그인시키지 않습니다.", r'''// login.go  마을 텃밭 장부: 로그인
package main

import (
	"net/http"

	"github.com/alexedwards/scs/v2"
	"golang.org/x/crypto/bcrypt"
)

type App struct {
	sessions *scs.SessionManager
	members  *Members
	limit    *Limiter
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if !a.limit.Allow(r.RemoteAddr) {
		http.Error(w, "잠시 뒤에 다시 해 주세요.", http.StatusTooManyRequests)
		return
	}
	member, hash := a.members.Find(r.Context(), r.PostFormValue("email"))
	err := bcrypt.CompareHashAndPassword(hash, []byte(r.PostFormValue("password")))
	if err != nil || member == nil {
		http.Error(w, "이메일이나 비밀번호가 맞지 않습니다.", http.StatusUnauthorized)
		return
	}
	if err := a.sessions.RenewToken(r.Context()); err != nil {
		http.Error(w, "잠시 뒤에 다시 해 주세요.", http.StatusInternalServerError)
		return
	}
	a.sessions.Put(r.Context(), "memberID", member.ID)
	http.Redirect(w, r, "/ledger", http.StatusSeeOther)
}
'''),
    Task("자전거 대여소의 세션 열쇠", "rust", "대여소 회원이 로그인하면 서명한 쿠키를 줍니다. 서버를 새 컴퓨터로 옮긴 뒤에도 아무 오류 없이 켜졌는데, 며칠 뒤 누군가 다른 회원의 번호가 적힌 쿠키를 스스로 만들어 보냈고 서버가 받아 주었습니다. 로그인 기능은 살려서 고쳐 보세요.", r'''// 자전거 대여소의 세션 쿠키 (axum)
use axum::{extract::State, http::StatusCode, Json};
use axum_extra::extract::cookie::{Cookie, Key, SameSite, SignedCookieJar};
use std::env;

pub fn cookie_key() -> Key {
    let secret = env::var("SESSION_SECRET")
        .unwrap_or_else(|_| "bike-station-dev-session-key".to_string());
    Key::derive_from(secret.as_bytes())
}

pub async fn login(
    State(app): State<App>,
    jar: SignedCookieJar,
    Json(form): Json<Login>,
) -> Result<SignedCookieJar, StatusCode> {
    let member = app.members.find(&form.name).await.ok_or(StatusCode::UNAUTHORIZED)?;
    if !app.limiter.allow(&form.name) || !verify(&form.password, &member.hash) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let cookie = Cookie::build(("member", member.id.to_string()))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path("/");
    Ok(jar.add(cookie))
}
''', ((r"env::var\(\s*\"SESSION_SECRET\"", "서명 열쇠를 환경 변수에서 읽지 않습니다."), (r"Key::derive_from\(", "쿠키를 서명할 열쇠를 만들지 않습니다."), (r"verify\(&form\.password", "비밀번호를 확인하지 않습니다."), (r"limiter\.allow\(", "로그인 횟수를 묶지 않습니다."), (r"jar\.add\(cookie\)", "쿠키를 주지 않아 로그인이 되지 않습니다.")),
         "환경 변수를 빠뜨렸을 때 대신 쓰는 글이 저장소에 있으면 누구나 같은 열쇠를 만듭니다. `unwrap_or_else`로 넘어가지 말고 `expect`로 멈추세요.", r'''// 자전거 대여소의 세션 쿠키 (axum)
use axum::{extract::State, http::StatusCode, Json};
use axum_extra::extract::cookie::{Cookie, Key, SameSite, SignedCookieJar};
use std::env;

pub fn cookie_key() -> Key {
    let secret = env::var("SESSION_SECRET")
        .expect("SESSION_SECRET이 없습니다. 서버를 켜지 않습니다.");
    assert!(secret.len() >= 32, "SESSION_SECRET은 32바이트보다 길어야 합니다.");
    Key::derive_from(secret.as_bytes())
}

pub async fn login(
    State(app): State<App>,
    jar: SignedCookieJar,
    Json(form): Json<Login>,
) -> Result<SignedCookieJar, StatusCode> {
    let member = app.members.find(&form.name).await.ok_or(StatusCode::UNAUTHORIZED)?;
    if !app.limiter.allow(&form.name) || !verify(&form.password, &member.hash) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let cookie = Cookie::build(("member", member.id.to_string()))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path("/");
    Ok(jar.add(cookie))
}
'''),
    Task("마을 라디오의 지난 방송", "ruby", "마을 라디오의 지난 방송을 한 쪽씩 돌려주는 Rails 코드입니다. 어떤 회원이 주소 끝의 숫자를 `100000`으로 바꿔 부르자, 방송 6년 치가 한 번에 만들어지느라 다른 사람의 화면이 모두 멈췄습니다. 한 쪽에 몇 개를 볼지 고르는 기능은 남기고 고쳐 보세요.", r'''# 마을 라디오의 지난 방송 목록 (Rails)
class Api::EpisodesController < ApplicationController
  before_action :require_login

  def index
    size = params.fetch(:per_page, 20).to_i
    page = [params[:page].to_i, 1].max

    episodes = current_station.episodes
                              .where(published: true)
                              .order(aired_on: :desc)
                              .offset((page - 1) * size)
                              .limit(size)

    render json: episodes.as_json(only: %i[id title aired_on minutes])
  end
end
''', ((r":per_page", "한 쪽에 볼 개수를 고르는 기능이 사라졌습니다."), (r"before_action :require_login", "로그인을 확인하지 않습니다."), (r"where\(published: true\)", "공개하지 않은 방송까지 돌려줍니다."), (r"\.limit\(", "개수를 묶지 않습니다."), (r"only: %i\[", "돌려줄 칸을 고르지 않습니다.")),
         "`to_i`는 숫자로 바꿀 뿐 크기를 묶지 않습니다. 가장 작은 값과 가장 큰 값을 서버가 정하게 해 보세요. 루비에는 `clamp`가 있습니다.", r'''# 마을 라디오의 지난 방송 목록 (Rails)
class Api::EpisodesController < ApplicationController
  before_action :require_login

  def index
    size = params.fetch(:per_page, 20).to_i.clamp(1, 50)
    page = [params[:page].to_i, 1].max

    episodes = current_station.episodes
                              .where(published: true)
                              .order(aired_on: :desc)
                              .offset((page - 1) * size)
                              .limit(size)

    render json: episodes.as_json(only: %i[id title aired_on minutes])
  end
end
'''),
    Task("마을 공방의 수업료", "python", "마을 공방의 수업 신청과 결제입니다. 월말에 장부를 맞춰 보니 9만 원짜리 도자기 수업 네 자리를 1,000원에 산 사람이 있었습니다. 결제 화면을 고친 적은 없습니다. 자리 수를 고르는 기능은 남기고 고쳐 보세요.", r'''# 마을 공방의 수업 신청과 결제 (Flask)
import stripe
from flask import Blueprint, abort, jsonify, request
from flask_login import current_user, login_required

from models import Lesson, Signup, db

shop = Blueprint("shop", __name__)


@shop.post("/lessons/<int:lesson_id>/pay")
@login_required
def pay(lesson_id):
    lesson = db.session.get(Lesson, lesson_id) or abort(404)
    seats = request.json.get("seats")
    if not isinstance(seats, int) or not 1 <= seats <= 4 or seats > lesson.left:
        abort(400)

    signup = Signup(member_id=current_user.id, lesson_id=lesson.id, seats=seats)
    db.session.add(signup)
    db.session.commit()

    intent = stripe.PaymentIntent.create(
        amount=int(request.json["total"]),
        currency="krw",
        metadata={"signup": signup.id},
    )
    return jsonify(secret=intent.client_secret)
''', ((r"@login_required", "로그인을 확인하지 않습니다."), (r"1 <= seats <= 4", "자리 수를 확인하지 않습니다."), (r"PaymentIntent\.create\(", "결제를 만들지 않습니다."), (r"amount\s*=.*\bseats\b|\bseats\b.*\n(?:.*\n){0,12}.*amount\s*=", "자리 수만큼 셈하지 않습니다."), (r"metadata=", "어느 신청의 결제인지 적지 않습니다.")),
         "화면이 보낸 `total`은 누구나 고쳐 보낼 수 있습니다. 서버는 이미 수업을 표에서 읽었으니, 그 값과 자리 수로 금액을 셈하세요.", r'''# 마을 공방의 수업 신청과 결제 (Flask)
import stripe
from flask import Blueprint, abort, jsonify, request
from flask_login import current_user, login_required

from models import Lesson, Signup, db

shop = Blueprint("shop", __name__)


@shop.post("/lessons/<int:lesson_id>/pay")
@login_required
def pay(lesson_id):
    lesson = db.session.get(Lesson, lesson_id) or abort(404)
    seats = request.json.get("seats")
    if not isinstance(seats, int) or not 1 <= seats <= 4 or seats > lesson.left:
        abort(400)

    signup = Signup(member_id=current_user.id, lesson_id=lesson.id, seats=seats)
    db.session.add(signup)
    db.session.commit()

    intent = stripe.PaymentIntent.create(
        amount=lesson.price * seats,
        currency="krw",
        metadata={"signup": signup.id},
    )
    return jsonify(secret=intent.client_secret)
'''),
    Task("수영장 회원의 비밀번호", "cs", "동네 수영장의 회원 가입과 로그인입니다. 서버를 옮기다 백업 파일이 새어 나갔는데, 이틀 만에 회원 절반의 비밀번호가 풀렸습니다. 회원마다 다른 소금도 쳤는데 말입니다. 소금과 비교하는 방법은 그대로 두고 고쳐 보세요.", r'''// 동네 수영장의 회원 가입과 로그인 (ASP.NET Core)
using System.Security.Cryptography;
using System.Text;

public class MemberService(PoolDb db)
{
    public async Task<bool> JoinAsync(string phone, string password)
    {
        if (password.Length < 10 || await db.Members.AnyAsync(m => m.Phone == phone))
            return false;
        var salt = RandomNumberGenerator.GetBytes(16);
        db.Members.Add(new Member { Phone = phone, Salt = salt, PasswordHash = HashPassword(password, salt) });
        await db.SaveChangesAsync();
        return true;
    }

    public async Task<Member?> LoginAsync(string phone, string password)
    {
        var member = await db.Members.SingleOrDefaultAsync(m => m.Phone == phone);
        if (member is null)
            return null;
        var hash = HashPassword(password, member.Salt);
        return CryptographicOperations.FixedTimeEquals(hash, member.PasswordHash) ? member : null;
    }

    private static byte[] HashPassword(string password, byte[] salt)
    {
        return SHA256.HashData([.. salt, .. Encoding.UTF8.GetBytes(password)]);
    }
}
''', ((r"RandomNumberGenerator\.GetBytes\(16\)", "회원마다 다른 소금을 만들지 않습니다."), (r"FixedTimeEquals|\.Verify", "해시를 걸리는 시간이 같게 비교하지 않습니다."), (r"password\.Length < 1[0-9]", "비밀번호의 길이를 확인하지 않습니다."), (r"Pbkdf2|Argon2|BCrypt|Scrypt|PasswordHasher", "비밀번호를 위한 느린 해시를 쓰지 않습니다.")),
         "SHA-256은 빠르게 셈하려고 만든 것이라 그래픽 카드 한 장이 1초에 수십억 번을 해 봅니다. .NET에 들어 있는 `Rfc2898DeriveBytes.Pbkdf2`로 수십만 번 되풀이하게 하세요.", r'''// 동네 수영장의 회원 가입과 로그인 (ASP.NET Core)
using System.Security.Cryptography;
using System.Text;

public class MemberService(PoolDb db)
{
    public async Task<bool> JoinAsync(string phone, string password)
    {
        if (password.Length < 10 || await db.Members.AnyAsync(m => m.Phone == phone))
            return false;
        var salt = RandomNumberGenerator.GetBytes(16);
        db.Members.Add(new Member { Phone = phone, Salt = salt, PasswordHash = HashPassword(password, salt) });
        await db.SaveChangesAsync();
        return true;
    }

    public async Task<Member?> LoginAsync(string phone, string password)
    {
        var member = await db.Members.SingleOrDefaultAsync(m => m.Phone == phone);
        if (member is null)
            return null;
        var hash = HashPassword(password, member.Salt);
        return CryptographicOperations.FixedTimeEquals(hash, member.PasswordHash) ? member : null;
    }

    private static byte[] HashPassword(string password, byte[] salt)
    {
        return Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);
    }
}
'''),
    Task("마을 장터의 물건 목록", "php", "마을 장터 앱에 물건 목록을 주는 API입니다. 어느 밤 서버가 멈췄는데, 기록에는 `per_page=900000`이라는 요청 스무 번이 있었습니다. 앱이 한 번에 받는 개수를 고르는 기능은 남기고 고쳐 보세요.", r'''<?php
// 마을 장터의 물건 목록 API (라라벨)
namespace App\Http\Controllers;

use App\Models\Item;
use Illuminate\Http\Request;

class ItemController extends Controller
{
    public function index(Request $request)
    {
        $items = Item::query()
            ->where('sold', false)
            ->when($request->filled('town'), fn ($q) => $q->where('town_id', $request->integer('town')))
            ->latest()
            ->paginate((int) $request->input('per_page', 20));

        return $items->through(fn (Item $item) => [
            'id' => $item->id,
            'title' => $item->title,
            'price' => $item->price,
            'photos' => $item->photos->pluck('url'),
        ]);
    }
}
''', ((r"paginate\(|Paginate\(", "쪽을 나누지 않습니다."), (r"per_page", "앱이 개수를 고르지 못합니다."), (r"where\('sold', false\)", "팔린 물건까지 보여 줍니다."), (r"integer\('town'\)", "동네로 고르는 기능이 없어졌습니다."), (r"\bmin\(|max:\d+|between:|\bin:", "한 번에 주는 개수의 끝이 없습니다.")),
         "숫자로 바꾸기만 하면 90만도 숫자입니다. `min`으로 50개쯤에서 자르세요. 물건마다 사진을 따로 읽는 것도 느리게 하니 `with('photos')`로 한 번에 읽으면 더 좋습니다.", r'''<?php
// 마을 장터의 물건 목록 API (라라벨)
namespace App\Http\Controllers;

use App\Models\Item;
use Illuminate\Http\Request;

class ItemController extends Controller
{
    public function index(Request $request)
    {
        $items = Item::query()
            ->where('sold', false)
            ->when($request->filled('town'), fn ($q) => $q->where('town_id', $request->integer('town')))
            ->latest()
            ->with('photos')
            ->paginate(min(max($request->integer('per_page', 20), 1), 50));

        return $items->through(fn (Item $item) => [
            'id' => $item->id,
            'title' => $item->title,
            'price' => $item->price,
            'photos' => $item->photos->pluck('url'),
        ]);
    }
}
'''),
    Task("공개본과 원본", "python", "민원 문서를 맡아 두는 앱입니다. 이름을 지운 공개본은 누구나 받고, 원본은 문서의 주인만 받아야 합니다. 그런데 회원이면 누구든 주소의 번호를 바꿔 남의 원본을 받을 수 있었습니다. 고쳐 보세요.", r'''from flask import Blueprint, abort, render_template, request, send_file
from flask_login import current_user, login_required

from office.models import Document, db
from office.storage import path_of

pages = Blueprint("documents", __name__)


@pages.get("/documents")
@login_required
def mine():
    rows = Document.query.filter_by(owner_id=current_user.id).order_by(Document.made_at.desc()).limit(50)
    return render_template("documents.html", rows=rows)


@pages.get("/documents/<int:number>/public")
def public_copy(number):
    document = Document.query.filter_by(id=number, published=True).first_or_404()
    return send_file(path_of(document.public_key), download_name="공개본.pdf", as_attachment=True)


@pages.get("/documents/<int:number>/original")
@login_required
def original(number):
    document = Document.query.get_or_404(number)
    return send_file(path_of(document.original_key), download_name="원본.pdf", as_attachment=True)
''', ((r"/documents/<int:number>/original", "원본을 받는 기능이 없어졌습니다."), (r"original_key", "원본을 주지 않습니다."), (r"published=True", "공개하지 않은 문서의 공개본까지 나갑니다."), (r"(?s)def original\(.*(?:owner_id|owner)\b.*(?:first_or_404|abort\()", "주인이 아닐 때 막는 곳이 없습니다.")),
         "`@login_required`는 로그인했는지만 봅니다. 목록을 보여 주는 `mine`이 어떻게 찾는지 보고, 원본을 찾을 때도 번호와 주인을 함께 넣으세요. 아니면 찾은 뒤에 `owner_id`를 견주어 `abort(404)`로 끝내도 됩니다.", r'''from flask import Blueprint, abort, render_template, request, send_file
from flask_login import current_user, login_required

from office.models import Document, db
from office.storage import path_of

pages = Blueprint("documents", __name__)


@pages.get("/documents")
@login_required
def mine():
    rows = Document.query.filter_by(owner_id=current_user.id).order_by(Document.made_at.desc()).limit(50)
    return render_template("documents.html", rows=rows)


@pages.get("/documents/<int:number>/public")
def public_copy(number):
    document = Document.query.filter_by(id=number, published=True).first_or_404()
    return send_file(path_of(document.public_key), download_name="공개본.pdf", as_attachment=True)


@pages.get("/documents/<int:number>/original")
@login_required
def original(number):
    document = Document.query.filter_by(id=number, owner_id=current_user.id).first_or_404()
    return send_file(path_of(document.original_key), download_name="원본.pdf", as_attachment=True)
'''),
    Task("도서관의 로그인 뒤 화면", "kotlin", "로그인을 마치면 보던 화면으로 돌려보내는 스프링 서버입니다. 진짜 도서관 주소로 시작하는 링크를 눌러 로그인했는데, 끝나고 나온 화면은 가짜 도서관이었습니다. 보던 화면으로 돌아가는 기능은 남기고 고쳐 보세요.", r'''package kr.example.library

import jakarta.servlet.http.HttpServletResponse
import org.springframework.stereotype.Controller
import org.springframework.ui.Model
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestParam

@Controller
class LoginController(private val members: MemberService, private val sessions: SessionService) {

    @GetMapping("/login")
    fun form(@RequestParam(defaultValue = "/") next: String, model: Model): String {
        model.addAttribute("next", next)
        return "login"
    }

    @PostMapping("/login")
    fun login(@RequestParam name: String, @RequestParam password: String, @RequestParam next: String, response: HttpServletResponse) {
        val member = members.check(name, password)
        if (member == null) {
            response.sendRedirect("/login?failed")
            return
        }
        sessions.start(member, response)
        response.sendRedirect(next)
    }
}
''', ((r"members\.check\(name, password\)", "비밀번호를 확인하지 않습니다."), (r"sessions\.start\(member, response\)", "로그인이 되지 않습니다."), (r"/login\?failed", "비밀번호가 틀렸을 때 갈 곳이 없습니다."), (r"@RequestParam next: String", "보던 화면으로 돌아가는 기능이 없어졌습니다."), (r"(?s)sessions\.start\(.*sendRedirect\(.*\bnext\b|sessions\.start\(.*\bnext\b.*sendRedirect\(", "로그인한 뒤 `next`를 쓰지 않습니다.")),
         "`next`는 링크를 만든 사람이 적은 글입니다. 돌아갈 수 있는 화면을 목록으로 정해 두고, 목록에 없으면 `/`로 보내세요. `/`로 시작하는지만 보면 `//evil.example`이 지나갑니다.", r'''package kr.example.library

import jakarta.servlet.http.HttpServletResponse
import org.springframework.stereotype.Controller
import org.springframework.ui.Model
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestParam

@Controller
class LoginController(private val members: MemberService, private val sessions: SessionService) {

    @GetMapping("/login")
    fun form(@RequestParam(defaultValue = "/") next: String, model: Model): String {
        model.addAttribute("next", next)
        return "login"
    }

    @PostMapping("/login")
    fun login(@RequestParam name: String, @RequestParam password: String, @RequestParam next: String, response: HttpServletResponse) {
        val member = members.check(name, password)
        if (member == null) {
            response.sendRedirect("/login?failed")
            return
        }
        sessions.start(member, response)
        val inside = next in setOf("/", "/loans", "/wishes")
        response.sendRedirect(if (inside) next else "/")
    }
}
'''),
    Task("합창단의 연습 달력", "cs", "연습 일정을 휴대전화 달력이 저절로 받아 가게 하는 주소입니다. 달력 프로그램은 로그인을 못 해서, 주소를 아는 사람은 누구나 볼 수 있습니다. 그래서 아무도 모를 주소여야 하는데, 단원이 아닌 사람이 연습하는 곳과 시각을 알고 찾아왔습니다. 달력이 받아 가는 기능은 남기고 고쳐 보세요.", r'''// 합창단: 연습 일정을 휴대전화 달력이 받아 가는 주소를 회원마다 하나씩 만든다.
var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/calendar/link", async (ClaimsPrincipal user, ChoirDb db) =>
{
    var member = await db.Members.SingleAsync(m => m.Email == user.Identity!.Name);
    var token = new Random().Next(100000, 999999).ToString();
    member.CalendarToken = token;
    await db.SaveChangesAsync();
    return Results.Ok(new { url = $"https://choir.example/calendar/{token}.ics" });
}).RequireAuthorization();

app.MapGet("/calendar/{token}.ics", async (string token, ChoirDb db) =>
{
    var member = await db.Members.SingleOrDefaultAsync(m => m.CalendarToken == token);
    if (member is null) return Results.NotFound();
    var practices = await db.Practices.Where(p => p.TeamId == member.TeamId).ToListAsync();
    return Results.Text(CalendarFile.Write(practices), "text/calendar");
});

app.Run();
''', ((r"MapGet\(\"/calendar/\{\w+\}\.ics\"", "달력이 받아 가는 주소가 없어졌습니다."), (r"CalendarToken == \w+", "받은 값으로 회원을 찾지 않습니다."), (r"member\.CalendarToken = ", "만든 값을 저장하지 않습니다."), (r"RequireAuthorization\(\)", "로그인하지 않은 사람도 주소를 만들 수 있습니다."), (r"Results\.NotFound\(\)", "모르는 값일 때 할 일이 없습니다.")),
         "여섯 자리 숫자는 90만 가지뿐이라 차례로 넣어 보면 금방 맞습니다. 게다가 `Random`은 맞힐 수 있는 값을 만듭니다. `RandomNumberGenerator.GetBytes(32)`를 글자로 바꿔 쓰세요.", r'''// 합창단: 연습 일정을 휴대전화 달력이 받아 가는 주소를 회원마다 하나씩 만든다.
using System.Security.Cryptography;

var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/calendar/link", async (ClaimsPrincipal user, ChoirDb db) =>
{
    var member = await db.Members.SingleAsync(m => m.Email == user.Identity!.Name);
    var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    member.CalendarToken = token;
    await db.SaveChangesAsync();
    return Results.Ok(new { url = $"https://choir.example/calendar/{token}.ics" });
}).RequireAuthorization();

app.MapGet("/calendar/{token}.ics", async (string token, ChoirDb db) =>
{
    var member = await db.Members.SingleOrDefaultAsync(m => m.CalendarToken == token);
    if (member is null) return Results.NotFound();
    var practices = await db.Practices.Where(p => p.TeamId == member.TeamId).ToListAsync();
    return Results.Text(CalendarFile.Write(practices), "text/calendar");
});

app.Run();
'''),
    Task("한글 문서의 첫 쪽", "go", "올린 한글 문서에서 첫 쪽의 글을 뽑아 보여 주는 서버입니다. 올리는 크기는 5MB로 막아 두었습니다. 그런데 40KB짜리 문서 하나를 받고 메모리가 바닥나 서버가 꺼졌습니다. 첫 쪽을 보여 주는 기능은 남기고 고쳐 보세요.", r'''// 마을 소식지: 올린 한글 문서(.hwpx)에서 첫 쪽의 글을 뽑아 미리 보여 준다.
package main

import (
	"archive/zip"
	"bytes"
	"io"
	"log"
	"net/http"
)

func preview(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 5<<20)
	file, _, err := r.FormFile("doc")
	if err != nil {
		http.Error(w, "5MB까지 올릴 수 있습니다.", http.StatusBadRequest)
		return
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "읽지 못했습니다.", http.StatusBadRequest)
		return
	}
	text, err := firstPage(data)
	if err != nil {
		http.Error(w, "한글 문서가 아닙니다.", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(text)
}

func firstPage(data []byte) ([]byte, error) {
	box, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	part, err := box.Open("Preview/PrvText.txt")
	if err != nil {
		return nil, err
	}
	defer part.Close()
	return io.ReadAll(part)
}

func main() {
	http.HandleFunc("POST /preview", preview)
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
''', ((r"MaxBytesReader\(", "올리는 크기를 막던 줄이 없어졌습니다."), (r"zip\.NewReader\(", "올린 문서를 풀지 않습니다."), (r"Preview/PrvText\.txt", "첫 쪽의 글을 읽지 않습니다."), (r"w\.Write\(\w+\)", "읽은 글을 보여 주지 않습니다.")),
         ".hwpx는 ZIP이라 40KB가 풀면 몇십 GB가 될 수 있습니다. `io.LimitReader(part, 한도+1)`로 읽고, 한도를 넘었으면 오류를 돌려주세요. 파일에 적힌 크기(`UncompressedSize64`)는 올린 사람이 적은 값이라 그것만 믿지 않습니다.", r'''// 마을 소식지: 올린 한글 문서(.hwpx)에서 첫 쪽의 글을 뽑아 미리 보여 준다.
package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
)

const maxText = 64 << 10

func preview(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 5<<20)
	file, _, err := r.FormFile("doc")
	if err != nil {
		http.Error(w, "5MB까지 올릴 수 있습니다.", http.StatusBadRequest)
		return
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "읽지 못했습니다.", http.StatusBadRequest)
		return
	}
	text, err := firstPage(data)
	if err != nil {
		http.Error(w, "한글 문서가 아닙니다.", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(text)
}

func firstPage(data []byte) ([]byte, error) {
	box, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	part, err := box.Open("Preview/PrvText.txt")
	if err != nil {
		return nil, err
	}
	defer part.Close()
	text, err := io.ReadAll(io.LimitReader(part, maxText+1))
	if err != nil {
		return nil, err
	}
	if len(text) > maxText {
		return nil, errors.New("미리 보기가 너무 큽니다")
	}
	return text, nil
}

func main() {
	http.HandleFunc("POST /preview", preview)
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
'''),
    Task("마을 회관의 안내 화면", "python", "회관 입구의 안내 화면이 밤마다 새 판을 받아 스스로 설치합니다. HTTPS로 받지만, 새 판을 올려 두는 서버가 털리자 마을의 안내 화면 열두 대가 모두 남의 프로그램을 실행했습니다. 저절로 설치하는 기능은 남기고 고쳐 보세요.", r'''"""마을 회관의 안내 화면: 밤마다 새 판이 있는지 보고, 있으면 받아서 설치한다."""
import json
import subprocess
import tempfile
from pathlib import Path

import requests

SITE = "https://kiosk.village.example/releases"
HERE = Path("/opt/kiosk")


def newest():
    reply = requests.get(f"{SITE}/latest.json", timeout=10)
    reply.raise_for_status()
    return reply.json()


def update():
    release = newest()
    if release["version"] <= json.loads((HERE / "version.json").read_text())["version"]:
        return "이미 새 판입니다."
    with tempfile.TemporaryDirectory(dir=HERE) as box:
        setup = Path(box) / "setup.run"
        data = requests.get(f"{SITE}/setup.run", timeout=60).content
        setup.write_bytes(data)
        setup.chmod(0o700)
        subprocess.run([str(setup), "--quiet"], check=True, timeout=300)
    return f"{int(release['version'])}판을 설치했습니다."


if __name__ == "__main__":
    print(update())
''', ((r"latest\.json", "새 판이 있는지 보지 않습니다."), (r"write_bytes\(", "받은 파일을 적지 않습니다."), (r"subprocess\.run\(", "받은 파일을 설치하지 않습니다."), (r"\.verify\(|compare_digest|sha256", "받은 파일이 만든 사람의 것인지 확인하지 않습니다.")),
         "HTTPS는 오가는 길만 지킵니다. 만드는 사람의 컴퓨터에만 있는 비밀 열쇠로 서명하고, 안내 화면에는 공개 열쇠를 미리 넣어 둔 뒤 실행하기 전에 `Ed25519PublicKey.verify`로 확인하세요. 같은 서버의 `latest.json`에 적힌 지문은 서버를 턴 사람이 함께 바꿀 수 있습니다.", r'''"""마을 회관의 안내 화면: 밤마다 새 판이 있는지 보고, 있으면 받아서 설치한다."""
import json
import subprocess
import tempfile
from pathlib import Path

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SITE = "https://kiosk.village.example/releases"
HERE = Path("/opt/kiosk")
MAKER = Ed25519PublicKey.from_public_bytes((HERE / "maker.pub").read_bytes())  # 설치할 때 함께 넣어 둔 공개 열쇠


def newest():
    reply = requests.get(f"{SITE}/latest.json", timeout=10)
    reply.raise_for_status()
    return reply.json()


def update():
    release = newest()
    if release["version"] <= json.loads((HERE / "version.json").read_text())["version"]:
        return "이미 새 판입니다."
    with tempfile.TemporaryDirectory(dir=HERE) as box:
        setup = Path(box) / "setup.run"
        data = requests.get(f"{SITE}/setup.run", timeout=60).content
        signature = requests.get(f"{SITE}/setup.run.sig", timeout=10).content
        MAKER.verify(signature, int(release["version"]).to_bytes(4, "big") + data)  # 다르면 InvalidSignature로 멈춘다
        setup.write_bytes(data)
        setup.chmod(0o700)
        subprocess.run([str(setup), "--quiet"], check=True, timeout=300)
    return f"{int(release['version'])}판을 설치했습니다."


if __name__ == "__main__":
    print(update())
'''),
    Task("상담소의 잊은 비밀번호", "ruby", "마음 상담소의 비밀번호 재설정입니다. 어떤 회사가 직원들의 메일 주소를 하나씩 넣어 보고, 누가 상담을 받는지 알아냈습니다. 링크를 메일로 보내는 기능은 남기고 고쳐 보세요.", r'''# 마음 상담소: 비밀번호를 잊은 사람에게 다시 정하는 링크를 보낸다.
class PasswordResetsController < ApplicationController
  skip_before_action :require_login
  rate_limit to: 5, within: 10.minutes, only: :create

  def new
  end

  def create
    client = Client.find_by(email: params.expect(:email).to_s.strip.downcase)
    if client.nil?
      redirect_to new_password_reset_path, alert: "가입되지 않은 이메일입니다."
      return
    end
    token = client.generate_token_for(:password_reset)
    ResetMailer.with(client: client, token: token).link.deliver_later
    redirect_to login_path, notice: "재설정 메일을 보냈습니다."
  end
end
''', ((r"find_by\(", "회원을 찾지 않습니다."), (r"generate_token_for\(:password_reset\)", "재설정 링크를 만들지 않습니다."), (r"deliver_later", "메일을 바로 보내면(`deliver_now`) 답이 늦어져 회원인지 드러납니다. `deliver_later`로 보내세요."), (r"rate_limit", "거듭 넣어 보는 것을 막던 줄이 없어졌습니다."), (r"notice:|alert:", "무엇을 했는지 알려 주지 않습니다.")),
         "회원이든 아니든 같은 화면으로 보내고 같은 글을 보여 주세요. '가입한 주소라면 메일을 보냈습니다'처럼 적으면 거짓말도 아니고 회원인지도 드러나지 않습니다. 메일은 회원일 때만 보냅니다.", r'''# 마음 상담소: 비밀번호를 잊은 사람에게 다시 정하는 링크를 보낸다.
class PasswordResetsController < ApplicationController
  skip_before_action :require_login
  rate_limit to: 5, within: 10.minutes, only: :create

  def new
  end

  def create
    client = Client.find_by(email: params.expect(:email).to_s.strip.downcase)
    if client
      token = client.generate_token_for(:password_reset)
      ResetMailer.with(client: client, token: token).link.deliver_later
    end
    redirect_to login_path, notice: "가입한 주소라면 재설정 메일을 보냈습니다. 몇 분 안에 오지 않으면 주소를 확인해 주세요."
  end
end
'''),
    Task("헬스장의 새 비밀번호", "js", "동네 헬스장에서 비밀번호를 바꾸는 API입니다. 비밀번호 앱이 지어 준 스물네 글자를 넣은 회원에게 '길이를 확인해 주세요'라고 답합니다. 긴 비밀번호도 쓸 수 있게 고쳐 보세요.", r'''// 동네 헬스장: 회원이 비밀번호를 바꾼다.
import express from 'express';
import argon2 from 'argon2';
import { z } from 'zod';
import { members, sessions } from './db.js';
import { requireLogin, checkCsrf } from './auth.js';

const Form = z.object({
  current: z.string().max(200),
  password: z.string().min(8).max(16),
});

export const router = express.Router();

router.post('/account/password', requireLogin, checkCsrf, async (req, res) => {
  const form = Form.safeParse(req.body);
  if (!form.success) return res.status(400).json({ error: '비밀번호의 길이를 확인해 주세요.' });
  const member = await members.findById(req.session.memberId);
  if (!(await argon2.verify(member.passwordHash, form.data.current))) {
    return res.status(403).json({ error: '지금 비밀번호가 맞지 않습니다.' });
  }
  await members.setPassword(member.id, await argon2.hash(form.data.password));
  await sessions.endOthers(member.id, req.sessionID);
  res.json({ ok: true });
});
''', (
        (r"password: z\.string\(\)[^\n]*\.min\((?:[89]|[1-9]\d)\)", "너무 짧은 비밀번호는 여전히 막아야 합니다."), (r"password: z\.string\(\)[^\n]*\.max\(\d{2,4}\)", "끝없이 긴 글을 보내면 해시를 셈하느라 서버가 느려집니다. 넉넉한 한계는 남겨 두세요."),
        (r"argon2\.verify\(", "지금 비밀번호를 확인하지 않습니다."), (r"argon2\.hash\(form\.data\.password\)", "비밀번호를 해시로 저장하지 않거나 일부만 저장합니다."), (r"endOthers\(", "다른 기기의 로그인을 끊던 줄이 없어졌습니다.")),
         "해시는 길이가 늘 같아서 비밀번호의 길이를 짧게 막을 까닭이 없습니다. 적어도 64자, 넉넉히 128자까지 받으세요. 짧은 쪽은 늘릴수록 좋습니다.", r'''// 동네 헬스장: 회원이 비밀번호를 바꾼다.
import express from 'express';
import argon2 from 'argon2';
import { z } from 'zod';
import { members, sessions } from './db.js';
import { requireLogin, checkCsrf } from './auth.js';

const Form = z.object({
  current: z.string().max(200),
  password: z.string().min(12).max(128),
});

export const router = express.Router();

router.post('/account/password', requireLogin, checkCsrf, async (req, res) => {
  const form = Form.safeParse(req.body);
  if (!form.success) return res.status(400).json({ error: '비밀번호의 길이를 확인해 주세요.' });
  const member = await members.findById(req.session.memberId);
  if (!(await argon2.verify(member.passwordHash, form.data.current))) {
    return res.status(403).json({ error: '지금 비밀번호가 맞지 않습니다.' });
  }
  await members.setPassword(member.id, await argon2.hash(form.data.password));
  await sessions.endOthers(member.id, req.sessionID);
  res.json({ ok: true });
});
'''),
    Task("도서관의 지도 저장소", "shell", "새 서버에 지도 프로그램의 저장소를 더하는 스크립트입니다. 열쇠의 지문까지 확인합니다. 그런데 이 열쇠로 서명하면 지도뿐 아니라 우분투의 어떤 꾸러미든 바꿔 넣을 수 있습니다. 이 저장소에서만 통하게 고쳐 보세요.", r'''#!/usr/bin/env bash
# 도서관의 새 서버에 지도 프로그램을 설치한다.
set -euo pipefail

repo="https://apt.library-maps.example/ubuntu"
want="8F3C 11A2 7D90 4E5B 66C1  20FD 9B7A 5E31 C4D8 02EF"
work="$(mktemp -d)"
trap 'rm -r -- "$work"' EXIT

apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gnupg

curl -fsSL "$repo/key.asc" -o "$work/key.asc"
have="$(gpg --show-keys --with-colons "$work/key.asc" | awk -F: '$1 == "fpr" { print $10; exit }')"
if [ "$have" != "${want// /}" ]; then
  echo "열쇠의 지문이 다릅니다. 멈춥니다." >&2
  exit 1
fi

gpg --dearmor < "$work/key.asc" > /etc/apt/trusted.gpg.d/library-maps.gpg
echo "deb [arch=amd64] $repo resolute main" > /etc/apt/sources.list.d/library-maps.list

apt-get update
apt-get install -y library-maps
''', (
        (r"--show-keys", "열쇠의 지문을 확인하던 곳이 없어졌습니다."), (r"signed-by=/(?:etc/apt|usr/share)/keyrings/", "저장소의 줄에 `signed-by`로 열쇠의 자리를 적어야 합니다."), (r">\s*/(?:etc/apt|usr/share)/keyrings/\S+|-o\s+/(?:etc/apt|usr/share)/keyrings/\S+", "열쇠를 `trusted.gpg.d`가 아닌 `/etc/apt/keyrings/`에 넣으세요."),
        (r"\$repo resolute main", "지도 저장소를 더하지 않습니다."), (r"apt-get install -y library-maps", "지도 프로그램을 설치하지 않습니다.")),
         "`/etc/apt/trusted.gpg.d/`에 든 열쇠는 모든 저장소에 통합니다. 열쇠를 `/etc/apt/keyrings/`에 두고, 저장소의 줄에 `[arch=amd64 signed-by=…]`로 적으면 그 저장소에서만 통합니다. 폴더가 없을 수 있으니 먼저 만듭니다.", r'''#!/usr/bin/env bash
# 도서관의 새 서버에 지도 프로그램을 설치한다.
set -euo pipefail

repo="https://apt.library-maps.example/ubuntu"
want="8F3C 11A2 7D90 4E5B 66C1  20FD 9B7A 5E31 C4D8 02EF"
work="$(mktemp -d)"
trap 'rm -r -- "$work"' EXIT

apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gnupg

curl -fsSL "$repo/key.asc" -o "$work/key.asc"
have="$(gpg --show-keys --with-colons "$work/key.asc" | awk -F: '$1 == "fpr" { print $10; exit }')"
if [ "$have" != "${want// /}" ]; then
  echo "열쇠의 지문이 다릅니다. 멈춥니다." >&2
  exit 1
fi

install -d -m 755 /etc/apt/keyrings
gpg --dearmor < "$work/key.asc" > /etc/apt/keyrings/library-maps.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/library-maps.gpg] $repo resolute main" > /etc/apt/sources.list.d/library-maps.list

apt-get update
apt-get install -y library-maps
'''),
    Task("구청 민원의 오류 수집", "python", "민원을 접수하다 오류가 나면 오류 수집 서비스(sentry-sdk 2)로 보냅니다. 그런데 보낸 오류에 접수한 사람의 쿠키와 IP 주소, 민원 글과 전화번호까지 들어 있습니다. 오류는 그대로 받으면서 사람의 정보는 보내지 않게 고쳐 보세요. 본문은 폼의 칸으로도, 함수의 변수로도 나갑니다.", r'''"""구청 민원 접수: 오류가 나면 오류 수집 서비스(sentry-sdk 2)로 보낸다."""
import os

import sentry_sdk
from flask import Flask, render_template, request
from sentry_sdk.integrations.flask import FlaskIntegration

from civic.db import save_request
from civic.guard import check_csrf

sentry_sdk.init(
    dsn=os.environ["SENTRY_DSN"],
    environment="production",
    integrations=[FlaskIntegration()],
    traces_sample_rate=0.05,
    send_default_pii=True,
)

app = Flask(__name__)


@app.post("/requests")
def receive():
    check_csrf(request.form)
    number = save_request(request.form["title"], request.form["body"], request.form["phone"])
    return render_template("received.html", number=number)
''', (
        (r"sentry_sdk\.init\(", "오류를 보내는 설정이 없어졌습니다."), (r"send_default_pii\s*=\s*False|data_collection\s*=\s*\{", "`send_default_pii`를 끄거나 `data_collection`으로 보낼 것을 정하세요."),
        (r"max_request_body_size\s*=\s*[\"']never|http_bodies[\"']\s*:\s*\[\s*\]", "보낸 폼의 내용이 아직 함께 나갑니다. `max_request_body_size`를 보세요."), (r"include_local_variables\s*=\s*False|stack_frame_variables[\"']\s*:\s*False", "오류가 난 함수의 변수에도 전화번호가 들어 있습니다. `include_local_variables`를 보세요."),
        (r"save_request\(", "민원을 저장하지 않습니다."), (r"check_csrf\(", "CSRF 확인이 없어졌습니다.")),
         "`send_default_pii`를 끄면 쿠키와 IP 주소가 빠집니다. 폼의 내용은 `max_request_body_size=\"never\"`, 함수의 변수는 `include_local_variables=False`로 따로 끕니다. 진짜 sentry-sdk 2.78로 전화번호를 넣어 보내 보고, 셋을 모두 꺼야 사라지는 것을 확인했습니다. **3판부터는 `send_default_pii`가 없어지고**, 아무것도 적지 않으면 본문과 쿠키를 보냅니다. 그때는 `data_collection`에 `user_info`, `cookies`, `http_bodies`, `stack_frame_variables`를 끄세요.", r'''"""구청 민원 접수: 오류가 나면 오류 수집 서비스(sentry-sdk 2)로 보낸다."""
import os

import sentry_sdk
from flask import Flask, render_template, request
from sentry_sdk.integrations.flask import FlaskIntegration

from civic.db import save_request
from civic.guard import check_csrf

sentry_sdk.init(
    dsn=os.environ["SENTRY_DSN"],
    environment="production",
    integrations=[FlaskIntegration()],
    traces_sample_rate=0.05,
    send_default_pii=False,
    max_request_body_size="never",
    include_local_variables=False,
)

app = Flask(__name__)


@app.post("/requests")
def receive():
    check_csrf(request.form)
    number = save_request(request.form["title"], request.form["body"], request.form["phone"])
    return render_template("received.html", number=number)
'''),
    Task("장터에 바로 올리는 사진", "js", "장터의 물건 사진을 서버를 거치지 않고 저장소에 바로 올립니다. 파일 이름은 서버가 짓고, JPEG만, 5분 동안만 받습니다. 그런데 한 회원이 5분 동안 수백 기가바이트를 올려 요금이 크게 나왔습니다. 사진 한 장은 10MB까지만 받게 고쳐 보세요.", r'''// 동네 장터: 물건 사진을 저장소에 바로 올리도록 허락하는 폼을 만든다.
import { randomUUID } from 'node:crypto';
import express from 'express';
import { S3Client } from '@aws-sdk/client-s3';
import { createPresignedPost } from '@aws-sdk/s3-presigned-post';
import { requireLogin, checkCsrf } from './auth.js';

const s3 = new S3Client({ region: 'ap-northeast-2' });
export const router = express.Router();

router.post('/photos/form', requireLogin, checkCsrf, async (req, res) => {
  const key = `photos/${req.session.memberId}/${randomUUID()}.jpg`;
  const form = await createPresignedPost(s3, {
    Bucket: process.env.PHOTO_BUCKET,
    Key: key,
    Fields: { 'Content-Type': 'image/jpeg' },
    Conditions: [['eq', '$Content-Type', 'image/jpeg']],
    Expires: 300,
  });
  res.json({ key, form });
});
''', (
        (r"content-length-range[\"']\s*,\s*[\d_]+\s*,\s*\S", "`Conditions`에 가장 작은 크기와 가장 큰 크기를 정하는 조건을 넣어야 합니다."), (r"\$Content-Type[\"']\s*,\s*[\"']image/jpeg", "JPEG만 받던 조건이 없어졌습니다."), (r"randomUUID\(\)", "파일 이름은 서버가 지어야 합니다."),
        (r"Expires:\s*(?:[1-9]\d?|[12]\d\d|300)\b", "허락은 5분을 넘지 않아야 합니다."), (r"requireLogin,\s*checkCsrf", "로그인과 CSRF 확인이 없어졌습니다.")),
         "저장소에 바로 올리면 우리 서버의 크기 제한은 쓰이지 않습니다. 저장소가 확인하게 하려면 서명하는 조건에 `['content-length-range', 1, 10 * 1024 * 1024]`를 넣습니다. 브라우저에서 크기를 보는 코드는 고칠 수 있어 막는 데 쓰지 못합니다. 회원 한 명이 한 시간에 받을 수 있는 폼의 수도 함께 정하면 좋습니다.", r'''// 동네 장터: 물건 사진을 저장소에 바로 올리도록 허락하는 폼을 만든다.
import { randomUUID } from 'node:crypto';
import express from 'express';
import { S3Client } from '@aws-sdk/client-s3';
import { createPresignedPost } from '@aws-sdk/s3-presigned-post';
import { requireLogin, checkCsrf } from './auth.js';

const s3 = new S3Client({ region: 'ap-northeast-2' });
export const router = express.Router();

router.post('/photos/form', requireLogin, checkCsrf, async (req, res) => {
  const key = `photos/${req.session.memberId}/${randomUUID()}.jpg`;
  const form = await createPresignedPost(s3, {
    Bucket: process.env.PHOTO_BUCKET,
    Key: key,
    Fields: { 'Content-Type': 'image/jpeg' },
    Conditions: [
      ['eq', '$Content-Type', 'image/jpeg'],
      ['content-length-range', 1, 10 * 1024 * 1024],
    ],
    Expires: 300,
  });
  res.json({ key, form });
});
'''),
    Task("문자로 확인하는 돌봄 신청", "php", "돌봄 신청을 받기 전에 휴대전화 번호를 문자로 확인합니다. 인증번호는 해시로 저장하고, 시간과 횟수도 막았습니다. 그런데 문자를 받지 못한 사람도 확인을 통과합니다. 응답을 고쳐 보세요. 화면에는 남은 시간(초)만 있으면 됩니다.", r'''<?php

namespace App\Http\Controllers;

use App\Services\SmsSender;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;

class PhoneController extends Controller
{
    public function send(Request $request, SmsSender $sms)
    {
        $data = $request->validate(['phone' => ['required', 'regex:/\A01\d{8,9}\z/']]);
        $key = 'sms:' . $data['phone'];
        abort_if(RateLimiter::tooManyAttempts($key, 3), 429);
        RateLimiter::hit($key, 3600);

        $code = (string) random_int(100000, 999999);
        Cache::put('phone:' . $data['phone'], Hash::make($code), now()->addMinutes(3));
        $sms->sendMessage($data['phone'], "[마을 돌봄] 인증번호 {$code}");

        return response()->json(['sent' => true, 'answer' => $code]);
    }

    public function check(Request $request)
    {
        $data = $request->validate(['phone' => ['required', 'string'], 'code' => ['required', 'digits:6']]);
        $key = 'check:' . $data['phone'];
        abort_if(RateLimiter::tooManyAttempts($key, 5), 429);
        RateLimiter::hit($key, 180);

        $saved = Cache::get('phone:' . $data['phone']);
        abort_unless($saved && Hash::check($data['code'], $saved), 400);
        Cache::forget('phone:' . $data['phone']);
        $request->session()->put('phone', $data['phone']);

        return response()->json(['ok' => true]);
    }
}
''', (
        (r"\$sms->sendMessage\(\$data\['phone'\],[^\n]*\{?\$code", "인증번호를 문자로 보내는 줄이 없어졌습니다."), (r"'sent'\s*=>\s*true", "보냈다는 것(`sent`)은 화면에 알려 주어야 합니다."), (r"random_int\(100000,\s*999999\)", "인증번호는 `random_int`로 만들어야 합니다."),
        (r"Hash::make\(\$code\)", "저장하는 값은 해시여야 합니다."), (r"tooManyAttempts\(\$key,\s*5\)", "맞혀 보는 횟수의 제한이 없어졌습니다.")),
         "`'answer' => $code`를 지웁니다. 문자는 **그 번호의 휴대전화를 가진 사람만** 볼 수 있다는 것이 이 확인의 전부인데, 응답에 실으면 누구나 봅니다. 해시한 값을 돌려주어도 안 됩니다. 여섯 자리는 백만 가지뿐이라 금방 맞혀 볼 수 있습니다. 개발할 때 번호가 필요하면 응답 대신 서버의 기록이나 가짜 발송기를 씁니다.", r'''<?php

namespace App\Http\Controllers;

use App\Services\SmsSender;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;

class PhoneController extends Controller
{
    public function send(Request $request, SmsSender $sms)
    {
        $data = $request->validate(['phone' => ['required', 'regex:/\A01\d{8,9}\z/']]);
        $key = 'sms:' . $data['phone'];
        abort_if(RateLimiter::tooManyAttempts($key, 3), 429);
        RateLimiter::hit($key, 3600);

        $code = (string) random_int(100000, 999999);
        Cache::put('phone:' . $data['phone'], Hash::make($code), now()->addMinutes(3));
        $sms->sendMessage($data['phone'], "[마을 돌봄] 인증번호 {$code}");

        return response()->json(['sent' => true, 'seconds' => 180]);
    }

    public function check(Request $request)
    {
        $data = $request->validate(['phone' => ['required', 'string'], 'code' => ['required', 'digits:6']]);
        $key = 'check:' . $data['phone'];
        abort_if(RateLimiter::tooManyAttempts($key, 5), 429);
        RateLimiter::hit($key, 180);

        $saved = Cache::get('phone:' . $data['phone']);
        abort_unless($saved && Hash::check($data['code'], $saved), 400);
        Cache::forget('phone:' . $data['phone']);
        $request->session()->put('phone', $data['phone']);

        return response()->json(['ok' => true]);
    }
}
'''),
    Task("살아 있는지 알려 주는 주소", "python", "감시 프로그램이 1분마다 `/health`를 불러 게시판이 살아 있는지 봅니다. 로그인 없이 열리는 주소입니다. 고장 났을 때 보려고 환경 변수를 함께 담았는데, 세션에 서명하는 열쇠까지 나가고 있었습니다. 감시에 필요한 것만 남겨 보세요. 배포한 판의 번호는 `APP_VERSION`에 있습니다.", r'''import os
import time

from flask import Flask, jsonify

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
STARTED = time.time()


def database_ok():
    try:
        with connect(os.environ["DATABASE_URL"]) as db:
            db.execute("SELECT 1")
        return True
    except OSError:
        app.logger.exception("데이터베이스에 닿지 못함")
        return False


@app.get("/health")
def health():
    ok = database_ok()
    return jsonify(ok=ok, seconds=int(time.time() - STARTED), env=dict(os.environ)), 200 if ok else 503


@app.get("/")
def home():
    return "마을 게시판"
''', (
        (r"jsonify\([^\n]*\bok\s*=\s*ok", "감시 프로그램이 보는 `ok`가 없어졌습니다."), (r"200\s+if\s+ok\s+else\s+503", "고장이면 503을 돌려주어야 합니다."), (r"os\.environ\[[\"']SECRET_KEY", "서명 열쇠는 환경 변수에서 읽어야 합니다."), (r"os\.environ\[[\"']DATABASE_URL", "데이터베이스를 확인하는 부분이 없어졌습니다.")),
         "`env=dict(os.environ)`을 지우고, 필요하면 `version=os.environ.get(\"APP_VERSION\")`처럼 **이름을 정해** 하나만 담습니다. 비밀 값만 골라 빼는 목록은 새 변수를 넣을 때 빠뜨립니다. 이미 열려 있었다면 거기 있던 값을 모두 새로 만듭니다. `SECRET_KEY`가 새면 아무 회원의 세션이나 지어낼 수 있습니다.", r'''import os
import time

from flask import Flask, jsonify

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
STARTED = time.time()


def database_ok():
    try:
        with connect(os.environ["DATABASE_URL"]) as db:
            db.execute("SELECT 1")
        return True
    except OSError:
        app.logger.exception("데이터베이스에 닿지 못함")
        return False


@app.get("/health")
def health():
    ok = database_ok()
    return jsonify(ok=ok, seconds=int(time.time() - STARTED), version=os.environ.get("APP_VERSION", "모름")), 200 if ok else 503


@app.get("/")
def home():
    return "마을 게시판"
'''),
    Task("구글이 맞다고 한 사람", "js", "휴대폰 앱이 구글에서 받은 토큰을 보내면, 구글에 누구인지 물어 로그인시킵니다. 그런데 다른 앱이 받은 토큰을 넣어도 로그인됩니다. 우리 앱에 발급된 것인지 확인하게 고쳐 보세요. 우리 앱의 번호는 `GOOGLE_CLIENT_ID`에 있고, `google-auth-library`를 쓸 수 있습니다. 앱이 보내는 값은 바꾸어도 됩니다.", r'''const express = require("express");
const session = require("express-session");
const members = require("./members");

const app = express();
app.use(express.json({ limit: "10kb" }));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: "lax" },
}));

app.post("/login/google", async (req, res) => {
  const { accessToken } = req.body;
  if (typeof accessToken !== "string") return res.status(400).json({ message: "다시 로그인해 주세요." });

  const answer = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!answer.ok) return res.status(401).json({ message: "로그인하지 못했습니다." });
  const person = await answer.json();

  const member = await members.findOrCreateByGoogle(person.sub);
  req.session.regenerate((error) => {
    if (error) return res.status(500).json({ message: "잠시 뒤에 다시 해 주세요." });
    req.session.memberId = member.id;
    res.json({ name: member.name });
  });
});

module.exports = app;
''', (
        (r"app\.post\(\s*[\"']/login/google", "로그인하는 주소가 없어졌습니다."), (r"findOrCreateByGoogle\(\s*\w+\.sub", "회원은 바뀌지 않는 번호인 `sub`로 찾아야 합니다."), (r"session\.regenerate", "로그인할 때 세션 번호를 새로 만드는 부분이 없어졌습니다."), (r"status\(401\)", "확인하지 못한 토큰은 401로 거절해야 합니다.")),
         "앱이 액세스 토큰 대신 **ID 토큰**을 보내게 하고, `verifyIdToken({ idToken, audience: process.env.GOOGLE_CLIENT_ID })`로 서명과 받는 앱(`aud`)을 함께 확인합니다. `audience`를 빼면 서명만 보므로 남의 앱에 발급된 토큰도 통과합니다. 액세스 토큰을 꼭 써야 하면 `tokeninfo`가 돌려주는 `aud`를 우리 앱의 번호와 견줍니다. 메일 주소가 아니라 `sub`로 회원을 찾는 것도 중요합니다.", r'''const express = require("express");
const session = require("express-session");
const { OAuth2Client } = require("google-auth-library");
const members = require("./members");

const google = new OAuth2Client();
const app = express();
app.use(express.json({ limit: "10kb" }));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: "lax" },
}));

app.post("/login/google", async (req, res) => {
  const { idToken } = req.body;
  if (typeof idToken !== "string") return res.status(400).json({ message: "다시 로그인해 주세요." });

  let person;
  try {
    const ticket = await google.verifyIdToken({ idToken, audience: process.env.GOOGLE_CLIENT_ID });
    person = ticket.getPayload();
  } catch {
    return res.status(401).json({ message: "로그인하지 못했습니다." });
  }

  const member = await members.findOrCreateByGoogle(person.sub);
  req.session.regenerate((error) => {
    if (error) return res.status(500).json({ message: "잠시 뒤에 다시 해 주세요." });
    req.session.memberId = member.id;
    res.json({ name: member.name });
  });
});

module.exports = app;
'''),
    Task("한 번만 통하는 서명", "python", "지갑의 서명으로 로그인하는 서버입니다. 서명할 글이 늘 같아서, 새어 나간 서명 하나로 언제든 다시 들어올 수 있습니다. 로그인마다 다른 값을 서버가 만들어 글에 넣고, 한 번 쓴 값은 다시 받지 않게 고쳐 보세요. 값을 적어 두는 `save_nonce`와, 있으면 지우고 참을 돌려주는 `take_nonce`가 `nonces.py`에 있습니다.", r'''import os

from eth_account import Account
from eth_account.messages import encode_defunct
from flask import Flask, jsonify, request, session

from members import find_by_wallet

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


@app.post("/login/wallet")
def login():
    message = "market.example에 로그인합니다"
    signature = str(request.json.get("signature", ""))
    try:
        signer = Account.recover_message(encode_defunct(text=message), signature=signature)
    except ValueError:
        return jsonify(message="서명을 읽지 못했습니다."), 400
    member = find_by_wallet(signer)
    if member is None:
        return jsonify(message="가입한 지갑이 아닙니다."), 404
    session.clear()
    session["member_id"] = member.id
    return jsonify(name=member.name)
''', (
        (r"app\.post\(\s*[\"']/login/wallet[\"']", "로그인하는 주소가 없어졌습니다."), (r"recover_message\(", "서명에서 지갑 주소를 되찾는 부분이 없어졌습니다."), (r"find_by_wallet\(\s*signer", "회원은 서명에서 되찾은 주소로 찾아야 합니다."), (r"secrets\.token_(?:urlsafe|hex)\(|generate_nonce\(", "짐작할 수 없는 값을 `secrets`로 만들어 주세요."), (r"session\.pop\(|take_nonce\(", "쓴 값을 지우는 부분이 있어야 합니다."), (r"session\.clear\(\)", "로그인할 때 세션을 비우는 부분이 없어졌습니다.")),
         "시작하는 주소에서 `secrets.token_urlsafe(24)`로 값을 만들어 세션과 저장소에 적고, 그 값이 든 글을 돌려줍니다. 로그인할 때는 **브라우저가 보낸 글이 아니라 서버가 적어 둔 값**으로 글을 다시 만들어 확인합니다. 이 서버의 세션은 쿠키에 담겨 있어 옛 쿠키를 다시 보낼 수 있으므로, `session.pop`만으로는 모자라고 서버 쪽에서도 `take_nonce`로 지워야 합니다.", r'''import os
import secrets
import time

from eth_account import Account
from eth_account.messages import encode_defunct
from flask import Flask, jsonify, request, session

from members import find_by_wallet
from nonces import save_nonce, take_nonce

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


@app.post("/login/wallet/start")
def start():
    nonce = secrets.token_urlsafe(24)
    save_nonce(nonce, expires=time.time() + 300)
    session["nonce"] = nonce
    return jsonify(message=f"market.example에 로그인합니다\n한 번만 쓰는 값: {nonce}")


@app.post("/login/wallet")
def login():
    nonce = session.pop("nonce", None)
    if nonce is None or not take_nonce(nonce):
        return jsonify(message="처음부터 다시 해 주세요."), 400
    message = f"market.example에 로그인합니다\n한 번만 쓰는 값: {nonce}"
    signature = str(request.json.get("signature", ""))
    try:
        signer = Account.recover_message(encode_defunct(text=message), signature=signature)
    except ValueError:
        return jsonify(message="서명을 읽지 못했습니다."), 400
    member = find_by_wallet(signer)
    if member is None:
        return jsonify(message="가입한 지갑이 아닙니다."), 404
    session.clear()
    session["member_id"] = member.id
    return jsonify(name=member.name)
'''),
    Task("화면에 비친 예비 코드", "kotlin", "안드로이드 앱에서 2단계 인증의 예비 코드를 복사하는 화면입니다. 안드로이드 13부터는 복사한 글이 화면 구석에 미리 보기로 뜨는데, 예비 코드가 그대로 보여 화면을 녹화하거나 함께 보던 사람이 읽을 수 있습니다. 복사 기능은 그대로 두고, 비밀 값이라고 알려 가리게 고쳐 보세요.", r'''import android.content.ClipData
import android.content.ClipboardManager
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

class BackupCodeActivity : AppCompatActivity() {
    private lateinit var binding: ActivityBackupCodeBinding
    private val account by lazy { AccountStore(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityBackupCodeBinding.inflate(layoutInflater)
        setContentView(binding.root)
        binding.copy.setOnClickListener { copyCode() }
    }

    private fun copyCode() {
        val backupCode = account.nextBackupCode() ?: return
        val clipboard = getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText("예비 코드", backupCode)
        clipboard.setPrimaryClip(clip)
        Toast.makeText(this, "복사했습니다", Toast.LENGTH_SHORT).show()
    }
}
''', (
        (r"nextBackupCode\(\)", "예비 코드를 꺼내는 부분이 없어졌습니다."), (r"setPrimaryClip\(", "복사하는 부분이 없어졌습니다."), (r"IS_SENSITIVE\"?\s*,\s*true", "`ClipDescription.EXTRA_IS_SENSITIVE`를 `true`로 적어 주세요."), (r"\.extras\s*=|setExtras\(", "표시는 `clip.description.extras`에 넣어야 합니다.")),
         "`ClipData`를 만든 다음 `setPrimaryClip`으로 넘기기 **전에** `description.extras`에 `EXTRA_IS_SENSITIVE`를 넣습니다. 그러면 미리 보기에 글자 대신 점이 나옵니다. 가리는 것은 미리 보기뿐이라, 지금 열려 있는 앱과 키보드는 여전히 읽을 수 있습니다. 더 좋은 방법은 복사하지 않고 자동 완성으로 바로 넣는 것입니다.", r'''import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Bundle
import android.os.PersistableBundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

class BackupCodeActivity : AppCompatActivity() {
    private lateinit var binding: ActivityBackupCodeBinding
    private val account by lazy { AccountStore(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityBackupCodeBinding.inflate(layoutInflater)
        setContentView(binding.root)
        binding.copy.setOnClickListener { copyCode() }
    }

    private fun copyCode() {
        val backupCode = account.nextBackupCode() ?: return
        val clipboard = getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText("예비 코드", backupCode)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        clipboard.setPrimaryClip(clip)
        Toast.makeText(this, "복사했습니다", Toast.LENGTH_SHORT).show()
    }
}
'''),
    Task("아무 데나 가는 알림", "js", "동호회 사이트에서 웹 알림을 켜는 서버입니다. 브라우저가 보낸 구독 정보의 `endpoint`로 서버가 바로 접속하므로, 요청을 직접 만들면 서버를 시켜 사내 주소에 접속하게 할 수 있습니다. 알려진 푸시 서비스의 주소만 받도록 고쳐 보세요.", r'''import express from "express";
import webpush from "web-push";
import { requireLogin } from "./auth.js";
import { subscriptions } from "./store.js";

webpush.setVapidDetails("mailto:admin@club.example", process.env.VAPID_PUBLIC, process.env.VAPID_PRIVATE);
const router = express.Router();

router.post("/push/subscribe", requireLogin, express.json({ limit: "4kb" }), async (req, res) => {
  const subscription = req.body.subscription;
  await subscriptions.save(req.user.id, subscription);
  await webpush.sendNotification(subscription, "알림을 켰습니다", { timeout: 5000 });
  res.sendStatus(201);
});

export default router;
''', (
        (r"router\.post\(\s*[\"']/push/subscribe[\"']\s*,\s*requireLogin", "로그인한 회원이 알림을 켜는 주소가 없어졌습니다."), (r"sendNotification\(", "알림을 보내는 부분이 없어졌습니다."), (r"new URL\(", "`new URL()`로 주소를 나누어 호스트를 꺼내 주세요. 글자로 견주면 `https://fcm.googleapis.com.evil.example`에 속습니다."), (r"\.?hostname\b", "`hostname`을 견주어야 합니다."), (r"fcm\.googleapis\.com[\"']", "허락할 푸시 서비스의 이름이 있어야 합니다."), (r"https:", "`https:`인지도 확인해 주세요."), (r"\b40[03]\b", "맞지 않는 주소는 400으로 돌려보내 주세요.")),
         "`endpoint`를 `new URL()`로 나누어 **호스트 전체**를 견줍니다. 애플과 윈도우의 푸시는 앞부분이 바뀌므로 `.push.apple.com`처럼 점까지 넣어 끝을 견줍니다. 그 이름이 글 안에 들어 있는지만 보면 `https://fcm.googleapis.com.evil.example`이 지나갑니다. 확인은 저장하기 **전에** 해야, 나중에 한꺼번에 보내는 일에서도 안전합니다.", r'''import express from "express";
import webpush from "web-push";
import { requireLogin } from "./auth.js";
import { subscriptions } from "./store.js";

webpush.setVapidDetails("mailto:admin@club.example", process.env.VAPID_PUBLIC, process.env.VAPID_PRIVATE);
const router = express.Router();
const PUSH_HOSTS = ["fcm.googleapis.com", "updates.push.services.mozilla.com"];
const PUSH_ENDS = [".push.apple.com", ".notify.windows.com"];

function isPushAddress(endpoint) {
  if (typeof endpoint !== "string" || !URL.canParse(endpoint)) return false;
  const { protocol, hostname, port } = new URL(endpoint);
  return protocol === "https:" && port === "" && (PUSH_HOSTS.includes(hostname) || PUSH_ENDS.some((end) => hostname.endsWith(end)));
}

router.post("/push/subscribe", requireLogin, express.json({ limit: "4kb" }), async (req, res) => {
  const subscription = req.body.subscription;
  if (!isPushAddress(subscription?.endpoint)) return res.sendStatus(400);
  await subscriptions.save(req.user.id, subscription);
  await webpush.sendNotification(subscription, "알림을 켰습니다", { timeout: 5000 });
  res.sendStatus(201);
});

export default router;
'''),
    Task("옆 사람의 상담", "python", "고객 상담 화면에 새 글을 바로 띄우는 서버입니다. 글을 쓸 때는 자기 상담인지 확인하는데, 상담을 **여는** 쪽은 받은 번호의 방에 그대로 넣어 줍니다. 번호만 바꾸면 남의 상담이 실시간으로 옵니다. 자기 상담일 때만 들어가게 고쳐 보세요.", r'''from flask import session
from flask_socketio import SocketIO, disconnect, emit, join_room

from .store import tickets

socketio = SocketIO()


@socketio.on("connect")
def connected():
    if "user_id" not in session:
        disconnect()


@socketio.on("open_ticket")
def open_ticket(data):
    ticket_id = int(data["ticket_id"])
    join_room(f"ticket-{data['ticket_id']}")
    emit("opened", {"ticket_id": ticket_id})


@socketio.on("say")
def say(data):
    ticket = tickets.get(id=int(data["ticket_id"]), owner=session["user_id"])
    if ticket is None:
        return
    emit("said", {"text": str(data["text"])[:500]}, to=f"ticket-{ticket.id}")
''', (
        (r"@socketio\.on\(\s*[\"']open_ticket[\"']", "상담을 여는 부분이 없어졌습니다."), (r"join_room\(", "방에 들어가는 부분이 없어졌습니다."), (r"def open_ticket(?:(?!@socketio)[\s\S]){0,400}?session\[[\"']user_id[\"']\](?:(?!@socketio)[\s\S]){0,400}?join_room\(", "`join_room()`보다 **먼저** `session[\"user_id\"]`로 그 상담의 주인인지 확인해 주세요."), (r"def say\((?:.|\n){0,120}?session\[[\"']user_id[\"']\]", "글을 쓸 때 하던 확인은 남겨 두세요."), (r"[\"']user_id[\"'] not in session", "연결할 때의 로그인 확인도 남겨 두세요.")),
         "연결할 때의 로그인 확인은 **누구인지**만 봅니다. 어느 방에 들어가도 되는지는 들어갈 때마다 따로 보아야 합니다. `tickets.get(id=…, owner=session[\"user_id\"])`처럼 번호와 주인을 함께 찾으면 남의 상담은 아예 나오지 않습니다. 방 이름도 받은 글이 아니라 찾은 줄의 번호로 만듭니다.", r'''from flask import session
from flask_socketio import SocketIO, disconnect, emit, join_room

from .store import tickets

socketio = SocketIO()


@socketio.on("connect")
def connected():
    if "user_id" not in session:
        disconnect()


@socketio.on("open_ticket")
def open_ticket(data):
    ticket = tickets.get(id=int(data["ticket_id"]), owner=session["user_id"])
    if ticket is None:
        return
    join_room(f"ticket-{ticket.id}")
    emit("opened", {"ticket_id": ticket.id})


@socketio.on("say")
def say(data):
    ticket = tickets.get(id=int(data["ticket_id"]), owner=session["user_id"])
    if ticket is None:
        return
    emit("said", {"text": str(data["text"])[:500]}, to=f"ticket-{ticket.id}")
'''),
    Task("메일함에 남은 비밀번호", "php", "관리자가 새 직원의 계정을 만들면 비밀번호를 메일로 알려 주는 코드입니다. 메일은 오래 남고, 직원 대부분은 그 비밀번호를 바꾸지 않습니다. 비밀번호 대신 **한 번만 쓰는 링크**를 보내 직원이 직접 정하게 고쳐 보세요. `SITE_URL`은 설정 파일에 있고, `staff` 표에는 `setup_hash`와 `setup_until` 칸이 있습니다.", r'''<?php
require __DIR__ . '/../bootstrap.php';

require_admin();
verify_csrf($_POST['csrf_token'] ?? '');

$email = filter_input(INPUT_POST, 'email', FILTER_VALIDATE_EMAIL);
if (!$email) {
    http_response_code(400);
    exit('메일 주소를 확인하세요.');
}

$password = bin2hex(random_bytes(8));
$add = $pdo->prepare('INSERT INTO staff (email, password_hash) VALUES (?, ?)');
$add->execute([$email, password_hash($password, PASSWORD_DEFAULT)]);

mail($email, '직원 계정이 만들어졌습니다', "로그인 비밀번호: $password");
echo '직원에게 메일을 보냈습니다.';
''', (
        (r"require_admin\(\)", "관리자인지 보는 확인은 남겨 두세요."), (r"verify_csrf\(", "CSRF 확인은 남겨 두세요."), (r"random_bytes\(\s*(?:1[6-9]|[2-9]\d)\s*\)", "링크의 값은 `random_bytes(32)`처럼 길고 안전한 난수로 만듭니다."), (r"INSERT INTO staff[^;]*setup_hash", "링크의 값을 확인할 수 있게 `setup_hash`에 넣어 주세요."), (r"hash\(\s*['\"]sha256['\"]", "링크의 값은 데이터베이스에 `hash('sha256', $token)`으로 바꾸어 넣습니다. 표가 새어도 링크를 쓸 수 없습니다."), (r"setup_until[\s\S]*(?:INTERVAL|time\(\)|DateTime|strtotime)", "언제까지 쓸 수 있는지 `setup_until`에 넣어 주세요."), (r"mail\(\s*\$email[\s\S]{0,200}SITE_URL", "메일에는 `SITE_URL`로 시작하는 링크를 보내 주세요. 주소를 요청의 `Host`에서 읽으면 안 됩니다.")),
         "비밀번호를 아는 사람은 **그 직원 한 명**이어야 합니다. 링크는 한 번 쓰면 끝나고 한 시간 뒤에도 끝나므로, 나중에 메일함이 뚫려도 쓸모가 없습니다. 값을 `#` 뒤에 붙이면 서버의 접속 기록과 `Referer`에도 남지 않습니다. 받는 화면에서는 스크립트가 이 값을 읽어 POST로 보냅니다.", r'''<?php
require __DIR__ . '/../bootstrap.php';

require_admin();
verify_csrf($_POST['csrf_token'] ?? '');

$email = filter_input(INPUT_POST, 'email', FILTER_VALIDATE_EMAIL);
if (!$email) {
    http_response_code(400);
    exit('메일 주소를 확인하세요.');
}

$token = bin2hex(random_bytes(32));
$add = $pdo->prepare('INSERT INTO staff (email, password_hash, setup_hash, setup_until) VALUES (?, NULL, ?, NOW() + INTERVAL 1 HOUR)');
$add->execute([$email, hash('sha256', $token)]);

mail($email, '직원 계정이 만들어졌습니다', "한 시간 안에 비밀번호를 정하세요: " . SITE_URL . "/setup.php#$token");
echo '직원에게 메일을 보냈습니다.';
'''),
    Task("오류 수집에만 쓸 소스맵", "js", "Vite로 만든 화면의 배포 설정입니다. 오류가 난 줄을 Sentry에서 보려고 소스맵을 만드는데, 같은 파일이 웹 서버에도 올라가 누구나 원래 소스를 읽습니다. **Sentry에는 계속 보내면서** 웹 서버에는 올라가지 않게 고쳐 보세요.", r'''import { sentryVitePlugin } from "@sentry/vite-plugin";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// dist 폴더를 통째로 웹 서버에 올립니다.
export default defineConfig({
  build: {
    outDir: "dist",
    sourcemap: true,
  },
  plugins: [
    react(),
    sentryVitePlugin({
      org: "ticket-shop",
      project: "web",
      authToken: process.env.SENTRY_AUTH_TOKEN,
    }),
  ],
});
''', (
        (r"sentryVitePlugin\(", "Sentry로 보내는 부분은 남겨 두세요."), (r"sourcemap\s*:\s*(?:true|[\"']hidden[\"'])", "소스맵을 끄면 Sentry에서 오류의 줄을 볼 수 없습니다. `\"hidden\"`으로 만들어 주세요."), (r"sourcemap\s*:\s*[\"']hidden[\"']", "`true`는 스크립트 끝에 소스맵의 이름을 적습니다. `\"hidden\"`은 만들기만 하고 적지 않습니다."), (r"filesToDeleteAfterUpload\s*:\s*[^,}]{0,80}\.map", "이름을 숨겨도 파일은 `dist`에 남아 주소 뒤에 `.map`을 붙이면 받아집니다. 플러그인의 `sourcemaps.filesToDeleteAfterUpload`로 올린 뒤에 지워 주세요."), (r"process\.env\.SENTRY_AUTH_TOKEN", "토큰은 환경 변수에서 읽게 두세요.")),
         "두 가지를 함께 해야 합니다. `\"hidden\"`은 스크립트에 이름을 적지 않는 것이고, 파일은 여전히 만들어집니다. 그래서 Sentry에 올린 다음 `filesToDeleteAfterUpload`로 **배포하기 전에 지웁니다.** 이미 올라간 것이 있으면 CDN 캐시에서도 지웁니다.", r'''import { sentryVitePlugin } from "@sentry/vite-plugin";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// dist 폴더를 통째로 웹 서버에 올립니다.
export default defineConfig({
  build: {
    outDir: "dist",
    sourcemap: "hidden",
  },
  plugins: [
    react(),
    sentryVitePlugin({
      org: "ticket-shop",
      project: "web",
      authToken: process.env.SENTRY_AUTH_TOKEN,
      sourcemaps: { filesToDeleteAfterUpload: ["./dist/**/*.map"] },
    }),
  ],
});
'''),
    Task("누르면 사라지는 팀원", "swift", "팀 관리 앱이 `https://team.example/member/remove?id=…` 링크를 받아 팀원을 뺍니다. 관리자가 메신저에서 남이 보낸 링크를 눌렀더니 팀원이 바로 사라졌습니다. 링크는 계속 받되, **누구를 빼는지 보여 주고 물어본 다음** 빼게 고쳐 보세요.", r'''import SwiftUI

@main
struct TeamApp: App {
    @StateObject private var team = TeamStore()

    var body: some Scene {
        WindowGroup {
            MemberListView()
                .environmentObject(team)
                .onOpenURL { url in
                    let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems
                    guard url.path == "/member/remove",
                          let memberID = items?.first(where: { $0.name == "id" })?.value else { return }
                    Task { try await team.removeMember(id: memberID) }
                }
        }
    }
}
''', (
        (r"\.onOpenURL", "링크를 받는 부분은 남겨 두세요."), (r"removeMember\(", "팀원을 빼는 기능은 남겨 두세요."), (r"\.(?:alert|confirmationDialog|sheet)\(", "링크를 받으면 `@State` 변수에 담아 두기만 하고, `.alert`나 `.confirmationDialog`로 물어보세요."), (r"\.onOpenURL(?:(?!removeMember)[\s\S]){0,900}\.(?:alert|confirmationDialog|sheet)\(", "`onOpenURL` 안에서는 아직 빼면 안 됩니다. 물어보는 창의 단추 안으로 옮기세요."), (r"role\s*:\s*\.cancel|\"취소\"", "그만둘 수 있는 단추도 넣어 주세요.")),
         "링크는 화면을 **여는 데까지만** 씁니다. 링크를 만든 사람이 누구인지는 알 수 없으므로, 되돌리기 어려운 일은 앱의 화면에서 사람이 누르게 합니다. 이름을 함께 보여 주어야 엉뚱한 사람을 빼지 않습니다. 관리자인지는 서버가 따로 확인합니다.", r'''import SwiftUI

@main
struct TeamApp: App {
    @StateObject private var team = TeamStore()
    @State private var leaving: Member?

    var body: some Scene {
        WindowGroup {
            MemberListView()
                .environmentObject(team)
                .onOpenURL { url in
                    let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems
                    guard url.path == "/member/remove",
                          let memberID = items?.first(where: { $0.name == "id" })?.value else { return }
                    leaving = team.members.first { $0.id == memberID }
                }
                .alert("이 사람을 팀에서 뺄까요?", isPresented: .constant(leaving != nil), presenting: leaving) { member in
                    Button("빼기", role: .destructive) {
                        leaving = nil
                        Task { try await team.removeMember(id: member.id) }
                    }
                    Button("취소", role: .cancel) { leaving = nil }
                } message: { member in
                    Text(member.name)
                }
        }
    }
}
'''),
    Task("켜질 때 받는 비밀번호", "deploy", "메일을 보내는 서버를 구글 클라우드에 만드는 테라폼입니다. 비밀번호는 이미 Secret Manager의 `smtp-password`에 넣어 두었는데, 시작 스크립트에도 값이 그대로 들어갑니다. **서버가 켜질 때 보관소에서 직접 읽게** 고치고, 이 서버의 계정에 그 비밀 하나만 읽을 권한을 주세요.", r'''resource "google_service_account" "worker" {
  account_id = "mail-worker"
}

resource "google_secret_manager_secret" "smtp" {
  secret_id = "smtp-password"
  replication {
    auto {}
  }
}

resource "google_compute_instance" "worker" {
  name         = "mail-worker"
  machine_type = "e2-small"
  zone         = "asia-northeast3-a"

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }

  network_interface {
    network = "default"
  }

  service_account {
    email  = google_service_account.worker.email
    scopes = ["cloud-platform"]
  }

  metadata_startup_script = <<-EOF
    #!/bin/bash
    export SMTP_PASSWORD="${var.smtp_password}"
    /opt/worker/start.sh
  EOF
}
''', (
        (r"metadata_startup_script[\s\S]{0,600}SMTP_PASSWORD", "`SMTP_PASSWORD`는 시작 스크립트에서 계속 만들어야 합니다. 값을 적는 대신 읽어 오세요."), (r"gcloud\s+secrets\s+versions\s+access|secretmanager\.googleapis\.com", "스크립트에서 `gcloud secrets versions access latest --secret=smtp-password`로 읽으세요."), (r"google_secret_manager_secret_iam_(?:member|binding)", "이대로면 서버가 비밀을 읽을 권한이 없습니다. `google_secret_manager_secret_iam_member`를 더하세요. 프로젝트 전체에 주면 다른 비밀까지 읽습니다."), (r"roles/secretmanager\.secretAccessor", "읽기만 하는 역할은 `roles/secretmanager.secretAccessor`입니다."), (r"google_service_account\.worker\.(?:email|member)", "권한은 이 서버의 계정(`google_service_account.worker`)에 주세요.")),
         "시작 스크립트에는 **어디서 읽을지만** 남습니다. 콘솔에서 서버를 보는 사람도, 상태 파일을 얻은 사람도 값을 알 수 없습니다. 비밀번호를 바꿀 때 서버를 다시 만들지 않아도 됩니다. 다만 서버 안에 들어온 사람은 여전히 이 계정으로 읽을 수 있으니, 권한을 비밀 하나로 좁힌 것이 중요합니다. 예전 스크립트에 적혔던 값은 새로 바꿉니다.", r'''resource "google_service_account" "worker" {
  account_id = "mail-worker"
}

resource "google_secret_manager_secret" "smtp" {
  secret_id = "smtp-password"
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_iam_member" "worker" {
  secret_id = google_secret_manager_secret.smtp.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.worker.email}"
}

resource "google_compute_instance" "worker" {
  name         = "mail-worker"
  machine_type = "e2-small"
  zone         = "asia-northeast3-a"

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }

  network_interface {
    network = "default"
  }

  service_account {
    email  = google_service_account.worker.email
    scopes = ["cloud-platform"]
  }

  metadata_startup_script = <<-EOF
    #!/bin/bash
    export SMTP_PASSWORD="$(gcloud secrets versions access latest --secret=smtp-password)"
    /opt/worker/start.sh
  EOF
}
'''),
    Task("앞 사람의 주문이 보이는 앱", "js", "식당 주문 사이트의 Workbox 서비스 워커입니다. 인터넷이 느리면 저장해 둔 답을 보여 주는데, 가족이 함께 쓰는 태블릿에서 앞 사람의 주문과 주소가 나왔습니다. **누구에게나 같은 메뉴(`/api/menu`)는 느릴 때도 나오게** 두고, 나머지 API의 답은 저장하지 않게 고쳐 보세요. 이미 저장된 `api` 저장소도 지워 주세요.", r'''import { registerRoute, setDefaultHandler } from "workbox-routing";
import { CacheFirst, NetworkFirst, NetworkOnly } from "workbox-strategies";

registerRoute(
  ({ request }) => ["style", "script", "font"].includes(request.destination),
  new CacheFirst({ cacheName: "assets" }),
);

registerRoute(
  ({ url }) => url.pathname.startsWith("/api/"),
  new NetworkFirst({ cacheName: "api", networkTimeoutSeconds: 3 }),
);

setDefaultHandler(new NetworkOnly());

self.addEventListener("message", (event) => {
  if (event.data?.type === "SKIP_WAITING") self.skipWaiting();
});
''', (
        (r"new\s+CacheFirst\(\{\s*cacheName:\s*[\"']assets", "스크립트와 글꼴의 저장은 남겨 두세요."), (r"/api/menu", "메뉴(`/api/menu`)는 느릴 때도 나와야 합니다. 그 주소만 정확히 견주어 저장하세요."), (r"/api/menu[\s\S]{0,120}new\s+(?:NetworkFirst|StaleWhileRevalidate)\(", "메뉴에는 `NetworkFirst`나 `StaleWhileRevalidate`를 쓰세요."), (r"NetworkOnly\(", "나머지는 `NetworkOnly`로 받으세요."), (r"caches\.delete\(\s*[\"']api[\"']\s*\)", "규칙만 고치면 이미 저장된 답이 태블릿에 남습니다. `activate`에서 `caches.delete(\"api\")`로 지우세요.")),
         "저장할 것을 **고르는** 쪽으로 바꿉니다. '개인 정보만 빼기'로 하면 새 주소를 만들 때마다 빼는 것을 잊습니다. 고친 스크립트가 퍼져도 예전에 저장한 것은 스스로 사라지지 않으므로 지우는 줄이 꼭 필요합니다. 로그아웃의 응답에 `Clear-Site-Data`를 붙이면 앞으로 남을 것까지 막습니다.", r'''import { registerRoute, setDefaultHandler } from "workbox-routing";
import { CacheFirst, NetworkFirst, NetworkOnly } from "workbox-strategies";

registerRoute(
  ({ request }) => ["style", "script", "font"].includes(request.destination),
  new CacheFirst({ cacheName: "assets" }),
);

registerRoute(
  ({ url }) => url.pathname === "/api/menu",
  new NetworkFirst({ cacheName: "menu", networkTimeoutSeconds: 3 }),
);

setDefaultHandler(new NetworkOnly());

self.addEventListener("activate", (event) => event.waitUntil(caches.delete("api")));

self.addEventListener("message", (event) => {
  if (event.data?.type === "SKIP_WAITING") self.skipWaiting();
});
'''),
    Task("로그인 실패의 메일 이름표", "python", "로그인 실패 횟수를 세는 숫자 화면을 만들었습니다. 사용자별로 보려고 메일 주소를 이름표로 넣었는데, 숫자 화면이 바깥에서 열리면 메일 주소가 그대로 새고 값이 끝없이 늘어납니다. **결과(성공과 실패)만** 이름표로 두도록 고쳐 보세요.", r'''from prometheus_client import Counter
from flask import Flask, request

app = Flask(__name__)
LOGINS = Counter("login_attempts_total", "로그인 시도", ["result", "user"])


@app.post("/login")
def login():
    ok = check_password(request.form["email"], request.form["password"])
    LOGINS.labels(result="ok" if ok else "fail", user=request.form["email"]).inc()
    return "ok" if ok else "fail", 401 if not ok else 200
''', (
        (r"labels\(\s*result\s*=", "`result` 이름표만 남기세요."), (r"\[\s*['\"]result['\"]\s*\]", "이름표 목록에 `result`만 남기세요.")),
         "이름표 값은 **가짓수가 정해진 것만** 씁니다. 성공과 실패는 두 가지뿐이라 괜찮습니다. 메일 주소는 수만 가지이고 사람을 알아볼 수 있으므로 숫자 화면에 싣지 않습니다. 숫자 화면은 바깥에서 열리지 않게 막습니다.", r'''from prometheus_client import Counter
from flask import Flask, request

app = Flask(__name__)
LOGINS = Counter("login_attempts_total", "로그인 시도", ["result"])


@app.post("/login")
def login():
    ok = check_password(request.form["email"], request.form["password"])
    LOGINS.labels(result="ok" if ok else "fail").inc()
    return "ok" if ok else "fail", 401 if not ok else 200
'''),
]


HASH_NOTE = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'|(?<!\S)\#[^\n]*')  # 설정 파일의 주석


def without_comments(code, lang):
    """주석에 적어 둔 것은 기능으로 치지 않는다."""
    if lang == "python":
        return ast.unparse(ast.parse(textwrap.dedent(code)))
    if lang in ("deps", "app", "html"):
        return blank(code, "<!--", "-->")
    if lang == "shell":
        return read_shell(code)[0]
    if lang == "sql":
        return split(code)[0]
    return PIECES.get("java" if lang in ("kotlin", "rules", "c", "rust", "swift", "cs") else lang, HASH_NOTE).sub(lambda m: m.group() if m.group()[0] in "\"'`" else " ", code)


def grade(task, code):
    """(통과했는지, 남은 문제, 빠진 기능, 읽지 못한 까닭)"""
    code = code.replace("\r\n", "\n")
    result = check_code(code, lang=task.lang)
    if result.error:
        return False, [], [], result.error
    plain = without_comments(code, task.lang)
    lost = list(dict.fromkeys(message for pattern, message in task.needs if not re.search(pattern, plain)))
    return not result.issues and not lost, result.issues, lost, ""


def register(app, missions):
    @app.get("/code/practice")
    def code_practice_list():
        return render_template("code_list.html", heading="직접 고쳐 보기", about="취약한 코드를 고쳐서 내면 채점합니다. 낸 코드는 실행하지 않습니다.",
                               items=TASKS, done=missions.finished("practice"), groups=grouped(t.lang for t in TASKS), endpoint="code_practice", langs=LANGS)

    @app.route("/code/practice/<int:number>", methods=["GET", "POST"])
    def code_practice(number):
        if not 1 <= number <= len(TASKS):
            abort(404, "그런 문제가 없습니다.")
        task = TASKS[number - 1]
        code, tried = request.form.get("code", "")[:MAX_ANSWER], request.method == "POST"
        passed, issues, lost, error = grade(task, code) if tried else (False, [], [], "")
        if passed:
            missions.finish("practice", number)
        return render_template(
            "code_practice.html", task=task, number=number, total=len(TASKS), tried=tried,
            code=code if tried else task.code, passed=passed, issues=issues, lost=lost, error=error, lang=LANGS[task.lang], topics=TOPICS)
