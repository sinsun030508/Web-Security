"""소스 코드 검사에서 함께 쓰는 것: 문제의 모양, 문제별 설명과 고친 코드, 비밀 값 가리기."""

import re
from dataclasses import dataclass

from lab.key_shapes import SURE
from lab.pcap_base import clean

SECRET_NAME = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|secret|secret_?key|api_?key|access_?token|auth_?token|private_?key|jwt_?secret)$", re.I)
# 서명이나 암호에 쓰는 키. 저장하는 자리의 이름(TOKEN_KEY = "auth_token")일 때가 많아 값까지 본다
KEY_NAME = re.compile(r"(?:^|_)(?:jwt|token|sign(?:ing|ature)?|session|cookie|hmac|encrypt(?:ion)?|crypto|cipher|aes)_?key$", re.I)
KEY_VALUE = re.compile(r"(?=(?:[^0-9]*[0-9]){3})(?=.*[A-Za-z])(?!.*(?:token|key|session|auth|user|v\d))\S{10,300}", re.I)
RANDOM_NAME = re.compile(r"token|secret|session|otp|password|passwd|nonce|csrf|api_?key|reset|verif|인증", re.I)
PASSWORD_WORD = re.compile(r"pass(?:word|wd)?\b|\bpwd|_pw\b|\bpw\b|비밀번호", re.I)
# 실제 비밀이 아니라 자리만 표시한 값
PLACEHOLDER = re.compile(r"^(?:<.*>|\$\{.*\}|%\(?.*|x+|\*+|\.+|your[-_ ].*|example.*|placeholder.*|none|null|true|false|.*\s.*)$", re.I)
# 비밀이 아니라 이름, 경로, 앞머리를 적은 값: FTP_PASS, confirmPassword, /api/password/, .data-api, whsec_
NOT_VALUE = re.compile(r"[A-Z]+(?:_[A-Z]+)+|[a-z]+(?:Password|_pass)|/[a-z_]+(?:/[a-z_]+)+/?|\.[a-z]+(?:-[a-z]+)*|\w{1,12}[_:]")
URL_PASSWORD = re.compile(r"(\b[a-z][a-z0-9+]{1,20}://[^:/\s\"'@{}$\[<]{0,60}:)([^@/\s\"'{}$]{3,100})(@)", re.I)
QUOTED_SECRET = re.compile(
    r"""((?:password|passwd|pwd|secret|secret_?key|api[_-]?key|(?:access|auth)_?token|private_?key|(?:jwt|token|signing|session|cookie|hmac|encryption|aes)_?key)["'\]]{0,3}\s{0,9}(?::|=>|=|,)\s{0,9})"""
    r"""(["'`])([^"'`\n]{3,300})\2""", re.I)
KNOWN_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}|" + SURE.pattern)

# 문제 → (제목, 까닭, 막는 법, 심화 편, {언어: 고친 코드})
HELP = {
    "sqli": ("SQL 문장에 값을 이어 붙임",
             "값에 따옴표를 넣으면 SQL 명령이 바뀝니다. 로그인을 뚫거나 다른 표의 데이터를 빼낼 수 있습니다.",
             "값은 SQL 문장과 따로 넘깁니다. 표나 열 이름처럼 따로 넘길 수 없는 것은 허용 목록에서만 고릅니다.", "sqli",
             {"python": 'db.execute("SELECT * FROM users WHERE name = ?", (name,))',
              "js": 'db.query("SELECT * FROM users WHERE name = ?", [name]);',
              "php": '$stmt = $pdo->prepare("SELECT * FROM users WHERE name = ?");\n$stmt->execute([$name]);',
              "java": 'PreparedStatement s = conn.prepareStatement("SELECT * FROM users WHERE name = ?");\ns.setString(1, name);'}),
    "cmdi": ("서버 명령에 값을 이어 붙임",
             "값에 `;`나 `&&`를 넣으면 공격자의 명령이 서버에서 실행됩니다.",
             "셸을 거치지 않고 인자를 목록으로 넘기며, 형식을 먼저 확인합니다.", "cmdi",
             {"python": 'subprocess.run(["ping", "-c", "1", host])', "js": 'execFile("ping", ["-c", "1", host], done);',
              "php": 'if (filter_var($host, FILTER_VALIDATE_IP)) {\n    system("ping -c 1 " . escapeshellarg($host));\n}',
              "java": 'new ProcessBuilder("ping", "-c", "1", host).start();'}),
    "code": ("글자를 코드로 실행함", "글자에 사용자가 넣은 값이 섞이면 서버에서 아무 코드나 실행됩니다.",
             "`eval`을 쓰지 말고, 값은 JSON처럼 정해진 형식으로 읽습니다.", "ssti",
             {"python": "data = json.loads(text)  # 파이썬 값이면 ast.literal_eval(text)", "js": "const data = JSON.parse(text);",
              "php": "$data = json_decode($text, true);"}),
    "deserialize": ("믿을 수 없는 객체를 되살림",
                    "객체를 되살리는 동안 공격자가 넣은 코드가 실행될 수 있습니다.",
                    "바깥에서 온 값은 JSON으로 주고받고, 꼭 필요하면 서명을 먼저 확인합니다.", "deserialize",
                    {"python": "data = json.loads(text)  # YAML은 yaml.safe_load(text)", "js": "const data = JSON.parse(text);",
                     "php": "$data = json_decode($text, true);", "java": "Order order = objectMapper.readValue(json, Order.class);"}),
    "ssti": ("템플릿 문장에 값을 섞음", "값에 `{{ }}`를 넣으면 서버가 템플릿 코드로 실행합니다.",
             "템플릿 문장은 고정하고 값은 변수로 넘깁니다.", "ssti",
             {"python": 'render_template_string("안녕 {{ name }}", name=name)'}),
    "xss": ("이스케이프하지 않은 값을 화면에 내보냄", "값에 `<script>`를 넣으면 보는 사람의 브라우저에서 실행됩니다.",
            "템플릿의 자동 이스케이프를 쓰고, 직접 HTML을 만들 때는 이스케이프합니다.", "xss",
            {"python": 'return render_template("search.html", q=q)', "js": 'res.render("search", { q: req.query.q });',
             "php": "echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');", "java": "out.println(Encode.forHtml(name));  // OWASP Java Encoder"}),
    "traversal": ("입력값으로 파일을 고름", "값에 `../`를 넣으면 정해진 폴더 밖의 파일에 닿을 수 있습니다.",
                  "파일 이름만 남기거나, 완성된 경로가 정해진 폴더 안인지 확인합니다.", "traversal",
                  {"python": 'return send_from_directory("files", name)', "js": 'res.sendFile(path.basename(name), { root: "files" });',
                   "php": '$path = "files/" . basename($name);',
                   "java": 'Path p = base.resolve(name).normalize();\nif (!p.startsWith(base)) throw new SecurityException();'}),
    "upload": ("올린 파일의 이름을 그대로 씀", "이름에 `../`나 `.php`를 넣어 다른 곳에 쓰거나 실행되는 파일을 올릴 수 있습니다.",
               "서버가 새 이름을 만들고, 허용한 확장자와 내용만 받으며, 웹에서 실행되지 않는 폴더에 둡니다.", "upload",
               {"python": 'file.save(UPLOADS / f"{uuid.uuid4().hex}.png")  # 확장자와 내용을 확인한 뒤',
                "php": "move_uploaded_file($_FILES['f']['tmp_name'], $dir . '/' . bin2hex(random_bytes(16)) . '.png');"}),
    "redirect": ("입력값이 가리키는 곳으로 이동시킴", "우리 사이트 주소로 시작하는 링크가 가짜 사이트로 이어져 피싱에 쓰입니다.",
                 "이동할 곳은 허용 목록에서 고르거나 사이트 안의 경로인지 확인합니다.", "redirect",
                 {"python": 'PAGES = {"home": "/", "orders": "/orders"}\nreturn redirect(PAGES.get(request.args.get("next"), "/"))',
                  "js": 'const pages = { home: "/", orders: "/orders" };\nres.redirect(Object.hasOwn(pages, next) ? pages[next] : "/");'}),
    "ssrf": ("입력값이 가리키는 주소로 서버가 접속함", "서버만 닿을 수 있는 내부 주소를 대신 읽게 만들 수 있습니다.",
             "접속할 주소를 허용 목록에서만 고르고, 리다이렉트를 따라가지 않습니다.", "ssrf",
             {"python": 'requests.get(ALLOWED[name], timeout=5, allow_redirects=False)',
              "js": 'await fetch(ALLOWED[name], { redirect: "error" });'}),
    "nosql": ("검색 조건에 객체가 그대로 들어감", '`{"$ne": ""}` 같은 객체를 보내면 조건이 늘 참이 됩니다. `$where`에 이어 붙인 글은 자바스크립트로 실행됩니다.',
              "글자인지 확인하고, 글자로 바꾼 값만 조건에 넣습니다.", "nosql",
              {"js": "User.findOne({ id: String(req.body.id) });"}),
    "ldap": ("LDAP 검색식에 값을 이어 붙임", "값에 `*`나 `)(`를 넣으면 검색 조건이 바뀝니다. 비밀번호 없이 로그인하거나 다른 사람의 정보를 볼 수 있습니다.",
             "값에 든 `( ) * \\`를 이스케이프한 뒤 넣습니다. 비밀번호는 검색 조건에 넣지 말고, 찾은 사람의 이름으로 다시 접속(bind)해 확인합니다.", "ldap",
             {"python": 'from ldap3.utils.conv import escape_filter_chars\nconn.search(base, f"(uid={escape_filter_chars(name)})")',
              "php": '$filter = "(uid=" . ldap_escape($name, "", LDAP_ESCAPE_FILTER) . ")";',
              "java": 'String filter = "(uid=" + LdapEncoder.filterEncode(name) + ")";  // Spring LDAP',
              "js": 'const filter = new EqualityFilter({ attribute: "uid", value: name });  // ldapts, ldapjs',
              "cs": 'var filter = $"(uid={Encoder.LdapFilterEncode(name)})";  // AntiXSS',
              "go": 'filter := fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(name))',
              "ruby": 'filter = Net::LDAP::Filter.eq("uid", name)'}),
    "xpath": ("XPath에 값을 이어 붙임", "값에 따옴표를 넣으면 조건이 바뀌어, XML에 든 다른 사람의 정보까지 나옵니다.",
              "값을 XPath와 따로 넘깁니다. 따로 넘길 수 없으면 허용한 글자만 받습니다.", "xpath",
              {"python": 'tree.xpath("//user[name = $name]", name=name)  # lxml',
               "java": 'xpath.setXPathVariableResolver(v -> name);\nxpath.evaluate("//user[name = $name]", doc);',
               "php": 'if (!preg_match(\'/\\A\\w{1,30}\\z/\', $name)) { exit; }\n$users = $xml->xpath("//user[name=\'$name\']");',
               "js": 'if (!/^\\w{1,30}$/.test(name)) return res.sendStatus(400);',
               "cs": 'var user = doc.Descendants("user").FirstOrDefault(u => (string)u.Element("name") == name);  // LINQ to XML'}),
    "noguard": ("다른 관리자 주소에는 있는 확인이 이 주소에만 없음", "같은 파일의 비슷한 주소는 로그인이나 권한을 확인하는데 이 주소에서는 보이지 않습니다. 화면에서 단추를 숨겼어도 주소를 직접 부르면 됩니다. "
                "다른 곳에서 확인한다면 괜찮습니다.",
                "빠진 확인을 붙입니다. 관리자 주소를 한 묶음에 넣고 묶음 전체에 확인을 걸면 다음에 깜빡해도 막힙니다.", "access",
                {"python": '@admin.before_request  # 이 묶음의 모든 주소에 걸린다\ndef only_staff():\n    if session.get("role") != "admin":\n        abort(403)',
                 "js": 'app.use("/admin", requireLogin, requireAdmin);  // 아래에 적는 관리자 주소에 모두 걸린다',
                 "php": "Route::middleware(['auth', 'can:admin'])->prefix('admin')->group(function () {\n    Route::post('/refund', [RefundController::class, 'store']);\n});",
                 "go": 'admin := r.Group("/admin", RequireAdmin())\nadmin.POST("/refund", refund)'}),
    "mass": ("요청의 모든 항목을 그대로 저장함", "`role=admin`처럼 화면에 없던 항목을 끼워 넣을 수 있습니다.",
             "바꿔도 되는 항목만 골라 저장합니다.", "mass",
             {"python": 'user.email = request.form["email"]', "js": "const { email, name } = req.body;\nawait user.update({ email, name });"}),
    "proto": ("입력 객체를 깊게 합침", "`__proto__`를 넣으면 다른 모든 객체의 값까지 바꿀 수 있습니다.",
              "필요한 항목만 골라 담고, 라이브러리를 최신으로 유지합니다.", "proto",
              {"js": "const { theme } = req.body;\nsettings.theme = theme;"}),
    "storage": ("비밀번호에 빠른 해시를 씀", "해시가 새면 흔한 비밀번호를 초당 수십억 번 맞춰 볼 수 있습니다.",
                "비밀번호 전용의 느린 해시(Argon2, bcrypt, scrypt)를 씁니다.", "storage",
                {"python": "from werkzeug.security import generate_password_hash\nhashed = generate_password_hash(password)",
                 "js": "const hashed = await bcrypt.hash(password, 12);", "php": "$hashed = password_hash($password, PASSWORD_DEFAULT);",
                 "java": "String hashed = new BCryptPasswordEncoder().encode(password);"}),
    "token": ("추측할 수 있는 난수로 비밀 값을 만듦", "보통 난수는 앞의 값을 보고 다음 값을 계산할 수 있습니다.",
              "비밀 값에는 보안용 난수를 씁니다.", "token",
              {"python": "token = secrets.token_urlsafe(32)", "js": 'const token = crypto.randomBytes(32).toString("hex");',
               "php": "$token = bin2hex(random_bytes(32));", "java": "new SecureRandom().nextBytes(bytes);"}),
    "clocktoken": ("아는 값으로 비밀 값을 만듦", "시각이나 이메일은 비밀이 아닙니다. 해시를 거쳐도, 같은 값을 넣어 보면 똑같이 만들 수 있습니다.",
                   "아는 값을 섞지 말고 보안용 난수로 만들어 저장해 두고 견줍니다.", "predictid",
                   {"python": "token = secrets.token_urlsafe(32)", "js": 'const token = crypto.randomBytes(32).toString("hex");',
                    "php": "$token = bin2hex(random_bytes(32));", "java": "byte[] bytes = new byte[32];\nnew SecureRandom().nextBytes(bytes);\nString token = HexFormat.of().formatHex(bytes);"}),
    "secret": ("비밀 값을 코드에 적음", "저장소를 볼 수 있는 사람은 모두 읽을 수 있고, 지워도 기록에 남습니다.",
               "환경 변수나 비밀 관리 도구에서 읽고, 이미 올린 값은 새로 발급받습니다.", "",
               {"python": 'SECRET_KEY = os.environ["SECRET_KEY"]', "js": "const secret = process.env.JWT_SECRET;",
                "php": "$password = getenv('DB_PASSWORD');", "java": 'String password = System.getenv("DB_PASSWORD");'}),
    "debug": ("디버그 모드를 켬", "오류 화면에 코드와 설정이 보이고, Flask에서는 코드 실행까지 이어질 수 있습니다.",
              "실제 서비스에서는 끄고, 켤 때는 환경 변수로만 켭니다.", "errors",
              {"python": "app.run()  # 개발할 때만: flask --app app run --debug", "php": "ini_set('display_errors', '0');"}),
    "tls": ("HTTPS 인증서를 확인하지 않음", "중간에서 가짜 서버가 끼어들어 내용을 읽고 바꿔도 알 수 없습니다.",
            "확인을 끄지 말고, 사설 인증서라면 그 인증서를 믿는 목록에 넣습니다.", "",
            {"python": 'requests.get(url, verify="company-ca.pem")', "js": 'new https.Agent({ ca: fs.readFileSync("company-ca.pem") });',
             "php": "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);"}),
    "jwt": ("토큰의 서명을 확인하지 않음", "내용을 관리자로 바꾼 토큰도 그대로 받아들입니다.",
            "키와 허용할 서명 방식을 정해 검증합니다.", "jwt",
            {"python": 'jwt.decode(token, KEY, algorithms=["HS256"])', "js": 'jwt.verify(token, KEY, { algorithms: ["HS256"] });'}),
    "weakkey": ("토큰의 서명 키가 짧음", "토큰 하나만 있으면 자기 컴퓨터에서 키를 맞혀 보고, 관리자 토큰을 만들 수 있습니다. HS256의 키는 32바이트가 넘어야 합니다.",
                "`secrets.token_hex(32)`로 만든 긴 난수를 환경 변수에 두고 읽습니다.", "jwt",
                {"python": 'KEY = os.environ["JWT_KEY"]  # secrets.token_hex(32)로 만든 값\njwt.decode(token, KEY, algorithms=["HS256"])',
                 "js": 'jwt.verify(token, process.env.JWT_KEY, { algorithms: ["HS256"] });'}),
    "owner": ("누구의 자료인지 확인하지 않고 찾아 줌", "주소의 번호를 바꾸면 남의 자료가 보일 수 있습니다. 이 함수에는 로그인한 사용자를 확인하는 곳이 보이지 않습니다. "
              "다른 곳에서 확인하거나 모두에게 공개된 자료라면 괜찮습니다.",
              "찾는 조건에 로그인한 사용자의 번호를 함께 넣고, 없으면 404로 답합니다.", "access",
              {"python": 'row = db.execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (number, session["user_id"])).fetchone()\nif row is None:\n    abort(404)',
               "js": "const order = await Order.findOne({ _id: String(req.params.id), userId: req.user.id });\nif (!order) return res.sendStatus(404);"}),
    "cors": ("로그인한 응답을 아무 사이트에나 보여 줌", "사용자가 공격자의 사이트를 열면 그 사이트가 개인 정보를 읽을 수 있습니다.",
             "믿는 사이트의 주소만 정확히 적습니다.", "cors",
             {"python": 'CORS(app, origins=["https://my.site"], supports_credentials=True)',
              "js": 'app.use(cors({ origin: "https://my.site", credentials: true }));'}),
    "cookie": ("로그인 쿠키의 보호 속성 빠짐", "`HttpOnly`가 없으면 XSS로 쿠키를 훔칠 수 있습니다.",
               "`HttpOnly`, `Secure`, `SameSite`를 함께 붙입니다.", "xss",
               {"python": 'resp.set_cookie("session", value, httponly=True, secure=True, samesite="Lax")',
                "js": 'res.cookie("session", value, { httpOnly: true, secure: true, sameSite: "lax" });'}),
    "getchange": ("값을 바꾸는 일을 GET 주소로 만듦", "브라우저는 GET을 '보기만 하는 요청'으로 믿습니다. 다른 사이트가 링크나 그림 주소 하나로 로그인한 사람에게 이 일을 시킬 수 있고, 링크를 미리 읽는 프로그램이 저절로 누르기도 합니다. `SameSite=Lax` 쿠키도 링크를 눌러 온 GET에는 따라갑니다.",
                  "POST로 바꾸고 CSRF 토큰을 확인합니다. GET은 확인 화면만 보여 줍니다.", "csrf", {}),
    "csrf": ("CSRF 확인을 끔", "다른 사이트가 사용자 몰래 이 기능을 부를 수 있습니다.",
             "확인을 켜 두고, 토큰이나 서명으로 확인하는 API만 따로 뺍니다.", "csrf", {}),
    "xxe": ("XML 외부 개체를 읽을 수 있음", "XML에 적힌 주소로 서버의 파일을 읽거나 내부에 접속할 수 있습니다.",
            "외부 개체와 DOCTYPE을 끕니다.", "xxe",
            {"python": "from defusedxml.ElementTree import fromstring",
             "java": 'factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'}),
    "zipslip": ("압축을 이름 확인 없이 풂", "압축 안의 `../` 이름으로 폴더 밖의 파일을 덮어쓸 수 있습니다.",
                "안전한 것만 푸는 필터를 쓰거나, 완성된 자리가 정한 폴더 안인지 보고 나서 씁니다.", "zipslip",
                {"python": 'tar.extractall(folder, filter="data")\n# 하나씩 꺼낼 때\nspot = os.path.realpath(os.path.join(folder, name))\nif os.path.commonpath([spot, os.path.realpath(folder)]) != os.path.realpath(folder):\n    abort(400)',
                 "js": 'const spot = path.resolve(folder, entry.entryName);\nif (!spot.startsWith(path.resolve(folder) + path.sep)) throw new Error("폴더 밖을 가리키는 이름");', "java": 'Path spot = folder.resolve(entry.getName()).normalize();\nif (!spot.startsWith(folder.normalize())) throw new IOException("폴더 밖을 가리키는 이름");',
                 "kotlin": 'val spot = File(folder, entry.name).canonicalFile\nrequire(spot.toPath().startsWith(folder.canonicalFile.toPath())) { "폴더 밖을 가리키는 이름" }', "cs": 'var spot = Path.GetFullPath(Path.Combine(folder, entry.FullName));\nif (!spot.StartsWith(Path.GetFullPath(folder) + Path.DirectorySeparatorChar, StringComparison.Ordinal)) throw new IOException("폴더 밖을 가리키는 이름");',
                 "php": '$zip->extractTo($folder);  // `../`를 스스로 걷어 낸다\n# 하나씩 쓸 때는 이름을 새로 짓는다\nfile_put_contents($folder . "/" . bin2hex(random_bytes(8)) . ".png", $zip->getFromIndex($i));'}),
    "redos": ("짧은 글로 멈추게 할 수 있는 정규식", "반복 안에서 같은 글을 여러 가지로 나눠 읽을 수 있어, 끝에서 틀리는 글을 넣으면 걸리는 시간이 폭발합니다.",
              "반복 안의 반복을 없애고, 정규식에 넣기 전에 글의 길이를 제한합니다. /tools/regex에서 어떤 글에 느려지는지 볼 수 있습니다.", "redos",
              {"python": 'if len(text) > 200:\n    abort(400)\nre.fullmatch(r"\\w+(?:\\s\\w+)*", text)'}),
    "errors": ("오류 내용을 사용자에게 보여 줌", "파일 경로와 코드 구조가 드러나 다음 공격의 단서가 됩니다.",
               "자세한 내용은 서버 기록에만 남기고, 사용자에게는 짧은 안내만 보냅니다.", "errors",
               {"python": 'app.logger.exception("주문 실패")\nreturn "처리하지 못했습니다.", 500'}),
}
# Go의 고친 예
for _key, _good in {
    "sqli": 'rows, err := db.Query("SELECT * FROM users WHERE name = ?", name)  // PostgreSQL은 $1',
    "cmdi": 'out, err := exec.Command("ping", "-c", "1", host).Output()',
    "ssti": 'page := template.Must(template.New("hello").Parse(`안녕 {{ .Name }}`))\npage.Execute(w, data)',
    "xss": '// import "html/template" (text/template은 이스케이프하지 않는다)\npage.Execute(w, map[string]string{"Name": name})',
    "traversal": 'root, err := os.OpenRoot("files")  // Go 1.24부터. 폴더 밖으로 나가는 이름은 오류가 난다\nfile, err := root.Open(name)',
    "upload": 'name := rand.Text() + ".png"  // crypto/rand. 확장자와 내용을 확인한 뒤\nout, err := os.Create(filepath.Join("uploads", name))',
    "redirect": 'pages := map[string]string{"home": "/", "orders": "/orders"}\ntarget, ok := pages[r.FormValue("next")]\nif !ok {\n    target = "/"\n}\nhttp.Redirect(w, r, target, http.StatusFound)',
    "ssrf": 'client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}\nresp, err := client.Get(allowed[name])',
    "storage": 'hashed, err := bcrypt.GenerateFromPassword([]byte(password), 12)',
    "clocktoken": 'token := rand.Text()  // crypto/rand, Go 1.24부터',
    "token": 'token := rand.Text()  // crypto/rand, Go 1.24부터',
    "secret": 'password := os.Getenv("DB_PASSWORD")',
    "tls": 'pool := x509.NewCertPool()\npool.AppendCertsFromPEM(companyCA)\nconfig := &tls.Config{RootCAs: pool}',
    "jwt": 'token, err := jwt.Parse(text, func(*jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}))',
    "weakkey": 'signed, err := token.SignedString([]byte(os.Getenv("JWT_KEY")))',
    "cors": 'w.Header().Set("Access-Control-Allow-Origin", "https://my.site")\nw.Header().Set("Access-Control-Allow-Credentials", "true")',
    "cookie": 'http.SetCookie(w, &http.Cookie{Name: "session", Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})',
    "zipslip": 'if !filepath.IsLocal(file.Name) {\n    return errors.New("폴더 밖을 가리키는 이름")\n}\ntarget := filepath.Join(folder, file.Name)',
    "errors": 'log.Printf("주문 실패: %v", err)\nhttp.Error(w, "처리하지 못했습니다.", http.StatusInternalServerError)',
}.items():
    HELP[_key][4]["go"] = _good
# C#의 고친 예
for _key, _good in {
    "owner": 'var me = User.FindFirstValue(ClaimTypes.NameIdentifier);\nvar order = await db.Orders.FirstOrDefaultAsync(o => o.Id == id && o.UserId == me);\nif (order is null) return NotFound();',
    "sqli": 'var users = db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}");\n// 직접 쓸 때: new SqlCommand("... WHERE Name = @name", conn)에 Parameters.AddWithValue("@name", name)',
    "cmdi": 'var info = new ProcessStartInfo("ping") { ArgumentList = { "-n", "1", address.ToString() } };  // IPAddress.TryParse로 확인한 값\nProcess.Start(info);',
    "code": 'var data = JsonSerializer.Deserialize<Order>(text);',
    "deserialize": 'var order = JsonSerializer.Deserialize<Order>(json);  // System.Text.Json',
    "xss": '@Model.Name   @* Razor가 알아서 이스케이프한다 *@\n// 코드에서 직접 만들 때: HtmlEncoder.Default.Encode(name)',
    "traversal": 'var root = Path.GetFullPath("files") + Path.DirectorySeparatorChar;\nvar full = Path.GetFullPath(Path.Combine(root, name));\nif (!full.StartsWith(root, StringComparison.Ordinal)) return NotFound();',
    "upload": 'var name = Path.GetRandomFileName() + ".png";  // 확장자와 내용을 확인한 뒤\nusing var stream = System.IO.File.Create(Path.Combine(uploads, name));',
    "redirect": 'return Url.IsLocalUrl(next) ? LocalRedirect(next) : LocalRedirect("/");',
    "ssrf": 'if (!Allowed.TryGetValue(name, out var url)) return NotFound();\nvar body = await client.GetStringAsync(url);  // AllowAutoRedirect = false로 만든 client',
    "storage": 'var hash = new PasswordHasher<User>().HashPassword(user, password);',
    "clocktoken": 'var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));',
    "token": 'var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));',
    "secret": 'var password = builder.Configuration["Db:Password"];  // 환경 변수나 dotnet user-secrets에 둔다',
    "tls": '// 이 줄을 지우고, 사설 인증서는 서버 컴퓨터의 신뢰 저장소에 등록한다',
    "jwt": 'options.TokenValidationParameters = new TokenValidationParameters\n{\n    RequireSignedTokens = true, ValidateLifetime = true,\n    IssuerSigningKey = key, ValidAlgorithms = ["HS256"]\n};',
    "weakkey": 'var key = new SymmetricSecurityKey(Convert.FromBase64String(builder.Configuration["Jwt:Key"]!));  // 32바이트 이상의 무작위 값',
    "cors": 'policy.WithOrigins("https://my.site").AllowCredentials();',
    "cookie": 'Response.Cookies.Append("session", value, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax });',
    "csrf": '[HttpPost]\n[ValidateAntiForgeryToken]\npublic IActionResult Save(Order order)',
    "xxe": 'var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };',
    "errors": 'logger.LogError(ex, "주문 실패");\nreturn StatusCode(500, "처리하지 못했습니다.");',
    "debug": 'if (app.Environment.IsDevelopment())\n{\n    app.UseDeveloperExceptionPage();\n}',
}.items():
    HELP[_key][4]["cs"] = _good
# 루비의 고친 예
HELP["anchor"] = ("줄마다 확인하는 정규식", "루비의 `^`와 `$`는 글 전체가 아니라 한 줄의 처음과 끝입니다. 값에 줄바꿈을 넣으면 한 줄만 맞아도 통과하고, 나머지 줄에는 무엇이든 넣을 수 있습니다.",
                  "글 전체를 확인할 때는 `\\A`와 `\\z`를 씁니다.", "cmdi", {"ruby": 'return head :bad_request unless host.match?(/\\A[a-z0-9.-]+\\z/)'})
for _key, _good in {
    "owner": 'order = current_user.orders.find(params[:id])  # 남의 번호이면 404가 된다',
    "sqli": 'User.where(name: params[:name])\nUser.where("name LIKE ?", "%#{User.sanitize_sql_like(params[:name])}%")',
    "cmdi": 'system("ping", "-c", "1", host)  # 인자를 나눠 넘기면 셸을 거치지 않는다',
    "code": 'data = JSON.parse(text)',
    "deserialize": 'data = JSON.parse(text)  # YAML은 YAML.safe_load(text)',
    "ssti": 'render "hello", locals: { name: params[:name] }  # hello.html.erb에는 <%= name %>',
    "xss": '<%= item.text %>  <%# raw와 html_safe를 빼면 Rails가 이스케이프한다 %>\nsafe_join([tag.b(name), "님"])  # 도우미에서 HTML을 만들 때',
    "traversal": 'send_file File.join("files", File.basename(params[:name]))',
    "upload": 'name = "#{SecureRandom.uuid}.png"  # 확장자와 내용을 확인한 뒤\nFile.binwrite(Rails.root.join("storage/photos", name), file.read)',
    "redirect": 'redirect_to(url_from(params[:next]) || root_path)  # url_from은 Rails 7부터. 다른 사이트면 nil이다',
    "ssrf": 'Net::HTTP.get(URI(ALLOWED.fetch(params[:name])))',
    "mass": 'params.require(:user).permit(:name, :email)',
    "storage": 'class User < ApplicationRecord\n  has_secure_password  # bcrypt\nend',
    "clocktoken": 'token = SecureRandom.urlsafe_base64(32)',
    "token": 'token = SecureRandom.urlsafe_base64(32)',
    "secret": 'password = ENV.fetch("DB_PASSWORD")  # 또는 Rails.application.credentials',
    "tls": 'http.verify_mode = OpenSSL::SSL::VERIFY_PEER\nhttp.ca_file = "company-ca.pem"',
    "jwt": 'JWT.decode(token, key, true, algorithm: "HS256")',
    "weakkey": 'JWT.encode(payload, ENV.fetch("JWT_KEY"), "HS256")  # SecureRandom.hex(32)로 만든 값',
    "cors": 'headers["Access-Control-Allow-Origin"] = "https://my.site"',
    "cookie": 'cookies[:session] = { value: value, httponly: true, secure: true, same_site: :lax }',
    "csrf": 'protect_from_forgery with: :exception  # Rails의 기본값',
    "xxe": 'doc = Nokogiri::XML(text) { |config| config.strict.nonet }',
    "zipslip": 'target = File.expand_path(entry.name, folder)\nraise "폴더 밖을 가리키는 이름" unless target.start_with?("#{folder}/")',
    "errors": 'Rails.logger.error(e.full_message)\nrender json: { error: "처리하지 못했습니다." }, status: 500',
    "debug": 'config.consider_all_requests_local = false',
}.items():
    HELP[_key][4]["ruby"] = _good
# PHP의 고친 예. 라라벨 함수로 고친 예는 code_laravel.py에 있다.
for _key, _good in {
    "redirect": "$pages = ['home' => '/', 'orders' => '/orders'];\nheader('Location: ' . ($pages[$_GET['next'] ?? ''] ?? '/'));\nexit;",
    "ssrf": "$ch = curl_init(ALLOWED[$name]);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);",
    "mass": "$name = $_POST['name'] ?? '';\n$email = $_POST['email'] ?? '';",
    "ssti": "echo $twig->render('hello.html.twig', ['name' => $name]);",
    "errors": "error_log($e);\nhttp_response_code(500);\necho '처리하지 못했습니다.';",
    "cookie": "session_set_cookie_params(['httponly' => true, 'secure' => true, 'samesite' => 'Lax']);\nsession_start();",
}.items():
    HELP[_key][4]["php"] = _good
HELP["actuator"] = ("서버의 속을 보여 주는 관리 주소를 열어 둠", "`/actuator/env`에서는 설정이, `/actuator/heapdump`에서는 메모리에 있던 비밀번호와 토큰이 보일 수 있습니다.",
                    "바깥에는 `health`와 `info`만 열고, 나머지는 관리자만 들어오게 합니다.", "errors", {"java": '.requestMatchers("/actuator/health", "/actuator/info").permitAll()\n.requestMatchers("/actuator/**").hasRole("ADMIN")'})
HELP["h2"] = ("데이터베이스 관리 화면을 켜 둠", "H2 콘솔에 들어온 사람은 데이터를 모두 보고 바꿀 수 있고, SQL로 서버의 프로그램까지 실행할 수 있습니다.",
              "개발용 설정(application-dev)에서만 켜고, 이 컴퓨터에서만 닿게 둡니다.", "errors", {"java": "spring.h2.console.enabled=false"})
# 자바의 고친 예. 스프링 함수로 고친 예는 code_spring.py에 있다.
for _key, _good in {
    "redirect": 'Map<String, String> pages = Map.of("home", "/", "orders", "/orders");\nresponse.sendRedirect(pages.getOrDefault(next, "/"));',
    "ssrf": 'URL url = ALLOWED.get(name);  // Map<String, URL>\nif (url == null) throw new IllegalArgumentException("허용하지 않은 곳");',
    "tls": "// 확인을 끄는 줄을 지우고, 사설 인증서는 keytool로 truststore에 넣는다",
    "jwt": 'Jwts.parser().verifyWith(key).build().parseSignedClaims(token);',
    "weakkey": 'SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(System.getenv("JWT_KEY")));  // 32바이트 이상의 무작위 값',
    "errors": 'log.error("주문 실패", e);\nresponse.sendError(500, "처리하지 못했습니다.");',
    "csrf": 'http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhook/pay"));  // 서명으로 따로 확인하는 주소만',
}.items():
    HELP[_key][4]["java"] = _good
HELP |= {
    "hostlink": ("메일로 보내는 링크의 주소를 요청에서 읽음", "`Host`와 `X-Forwarded-Host`는 요청을 보낸 사람이 마음대로 적습니다. 공격자가 자기 사이트를 적어 비밀번호 재설정을 신청하면, 피해자는 우리 회사가 보낸 진짜 메일에서 공격자의 사이트로 가는 링크를 받습니다. 누르면 토큰이 넘어갑니다.",
                 "주소는 설정에 적어 둔 값만 쓰고, 정해 둔 이름이 아닌 `Host`는 돌려보냅니다.", "hostreset",
                 {"python": 'SITE = "https://shop.example"  # 요청에서 읽지 않는다\nlink = f"{SITE}/reset?token={token}"', "js": 'const SITE = "https://shop.example";  // 요청에서 읽지 않는다\nconst link = `${SITE}/reset?token=${token}`;',
                  "php": '$link = SITE . "/reset?token=" . $token;  // SITE는 설정에 적은 https://shop.example', "ruby": 'link = "#{ENV.fetch("SITE")}/reset?token=#{token}"  # Rails에서는 config.action_mailer.default_url_options에 이름을 적는다',
                  "go": 'link := site + "/reset?token=" + token  // const site = "https://shop.example"', "java": 'String link = site + "/reset?token=" + token;  // @Value("${shop.site}")', "cs": 'var link = $"{config["Site"]}/reset?token={token}";  // 설정에 적은 주소'}),
    "webhook": ("보낸 쪽을 확인하지 않고 알림을 믿음", "웹훅의 주소는 로그인 없이 누구나 부를 수 있습니다. '결제가 끝났다'는 내용을 똑같이 만들어 보내면, 돈을 내지 않은 주문이 결제된 것으로 바뀝니다.",
                "보낸 회사가 함께 보내는 서명을 본문의 원래 글자 그대로 확인합니다. 서명이 없는 곳이라면 알림은 신호로만 쓰고, 번호로 그 회사에 되물어 금액과 상태를 확인합니다.", "jwt",
                {"python": 'made = hmac.new(HOOK_SECRET, request.get_data(), hashlib.sha256).hexdigest()\nif not hmac.compare_digest(made, request.headers.get("X-Signature", "")):\n    abort(400)',
                 "js": 'app.post("/webhook", express.raw({ type: "application/json" }), (req, res) => {\n  const made = crypto.createHmac("sha256", HOOK_SECRET).update(req.body).digest();\n  const sent = Buffer.from(req.get("X-Signature") ?? "", "hex");\n  if (sent.length !== made.length || !crypto.timingSafeEqual(sent, made)) return res.sendStatus(400);',
                 "php": '$raw = file_get_contents("php://input");\n$made = hash_hmac("sha256", $raw, $hookSecret);\nif (!hash_equals($made, $_SERVER["HTTP_X_SIGNATURE"] ?? "")) { http_response_code(400); exit; }',
                 "cs": 'var made = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body));  // body는 읽은 글자 그대로\nvar sent = Convert.FromHexString(request.Headers["X-Signature"].ToString());\nif (!CryptographicOperations.FixedTimeEquals(made, sent)) return Results.Unauthorized();'}),
    "weakorigin": ("허락할 출처를 글자의 일부만 견줌", "끝이나 앞이 같은지, 들어 있는지만 보면 남이 살 수 있는 이름도 통과합니다. `shop.example`로 끝나는지만 보면 `evilshop.example`이, 시작하는지만 보면 `shop.example.evil.example`이 됩니다. 그 사이트가 로그인한 사람의 답을 읽어 갑니다.",
                   "출처 전체를 정해 둔 목록과 글자까지 견줍니다. 하위 도메인을 모두 받으려면 `https://`로 시작하고 `.shop.example`로 끝나는지, 앞의 점까지 봅니다.", "cors",
                   {"python": 'ALLOWED = {"https://www.my.site", "https://admin.my.site"}\nif origin in ALLOWED:\n    resp.headers["Access-Control-Allow-Origin"] = origin\n    resp.headers["Vary"] = "Origin"',
                    "js": 'const ALLOWED = new Set(["https://www.my.site", "https://admin.my.site"]);\nif (ALLOWED.has(origin)) {\n  res.setHeader("Access-Control-Allow-Origin", origin);\n  res.setHeader("Vary", "Origin");\n}',
                    "php": 'if (in_array($origin, ["https://www.my.site"], true)) {\n    header("Access-Control-Allow-Origin: $origin");\n    header("Vary: Origin");\n}',
                    "java": 'registry.addMapping("/api/**").allowedOriginPatterns("https://*.my.site").allowCredentials(true);',
                    "go": 'if origin == "https://www.my.site" {\n\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\tw.Header().Add("Vary", "Origin")\n}',
                    "conf": 'map $http_origin $allowed_origin {\n    "~^https://[a-z0-9-]+\\.my\\.site$" $http_origin;\n}'}),
    "sharedcache": ("한 사람의 답을 모두가 저장하게 함", "앞에 있는 캐시(CDN, 프록시)는 주소가 같으면 누가 물었는지 보지 않고 저장한 것을 줍니다. 로그인한 사람에 따라 달라지는 답을 저장하게 하면 다음 사람이 앞사람의 내용을 봅니다.",
                    "로그인한 사람의 답에는 `no-store`를 붙입니다. 빠르게 하려면 답이 아니라 누구에게나 같은 자료만 저장합니다.", "cachetrick",
                    {"python": 'resp.headers["Cache-Control"] = "no-store"', "js": 'res.set("Cache-Control", "no-store");', "php": "header('Cache-Control: no-store');",
                     "java": "return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(me);", "go": 'w.Header().Set("Cache-Control", "no-store")', "ruby": "response.headers[\"Cache-Control\"] = \"no-store\"", "cs": 'Response.Headers.CacheControl = "no-store";'}),
    "usermime": ("올린 사람이 적은 종류를 그대로 돌려줌", "파일을 올릴 때 함께 온 `Content-Type`은 보내는 사람이 마음대로 적습니다. 그대로 돌려주면 사진 자리에 올린 HTML이 이 사이트의 주소에서 열려 스크립트가 돕니다.",
                 "받을 종류를 정해 두고 그 가운데 하나로만 답합니다. 나머지는 `application/octet-stream`과 `attachment`로 내려받게 하고 `nosniff`를 붙입니다.", "upload",
                 {"python": 'KINDS = {"png": "image/png", "jpg": "image/jpeg"}\nreturn send_file(path, mimetype=KINDS.get(row["ext"], "application/octet-stream"), as_attachment=row["ext"] not in KINDS)',
                  "js": 'const KINDS = { png: "image/png", jpg: "image/jpeg" };\nif (!KINDS[file.ext]) res.attachment();\nres.set("Content-Type", KINDS[file.ext] || "application/octet-stream");',
                  "php": "$kinds = ['png' => 'image/png', 'jpg' => 'image/jpeg'];\nheader('Content-Type: ' . ($kinds[$row['ext']] ?? 'application/octet-stream'));\nheader('X-Content-Type-Options: nosniff');",
                  "java": 'return ResponseEntity.ok().header("Content-Disposition", "attachment").contentType(MediaType.APPLICATION_OCTET_STREAM).body(bytes);',
                  "go": 'w.Header().Set("Content-Type", "application/octet-stream")\nw.Header().Set("Content-Disposition", "attachment")\nw.Header().Set("X-Content-Type-Options", "nosniff")',
                  "ruby": 'send_data doc.data, type: "application/octet-stream", disposition: "attachment"', "cs": 'return File(doc.Bytes, "application/octet-stream", doc.SafeName);'}),
    "urltoken": ("로그인 토큰을 주소에 실어 이동시킴", "주소는 방문 기록, 접속 기록, `Referer`에 남고, 페이지에 넣은 통계와 광고 스크립트도 읽습니다. 그 주소를 본 사람은 로그인한 사람이 됩니다.",
                 "토큰은 `HttpOnly` 쿠키로 주고 깨끗한 주소로 이동시킵니다. 다른 도메인으로 넘겨야 하면 한 번만 쓰는 짧은 코드를 주고, 받은 서버가 뒤에서 토큰과 바꿉니다.", "refleak",
                 {"python": 'resp = redirect("/welcome")\nresp.set_cookie("session", token, secure=True, httponly=True, samesite="Lax")\nreturn resp',
                  "js": 'res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });\nres.redirect("/welcome");', "php": "setcookie('session', $token, ['secure' => true, 'httponly' => true, 'samesite' => 'Lax', 'path' => '/']);\nheader('Location: /welcome');",
                  "java": 'ResponseCookie c = ResponseCookie.from("session", token).httpOnly(true).secure(true).sameSite("Lax").path("/").build();\nresponse.addHeader("Set-Cookie", c.toString());\nresponse.sendRedirect("/welcome");',
                  "go": 'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})\nhttp.Redirect(w, r, "/welcome", http.StatusSeeOther)',
                  "ruby": 'cookies[:session] = { value: token, secure: true, httponly: true, same_site: :lax }\nredirect_to "/welcome"',
                  "cs": 'Response.Cookies.Append("session", token, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax });\nreturn Redirect("/welcome");'}),
    "openframe": ("남이 쓴 HTML을 제한 없는 창에 띄움", "`srcdoc`으로 띄운 창은 이 사이트의 출처로 돕니다. 안의 스크립트가 로그인한 사람의 쿠키로 요청을 보내고 바깥 화면도 읽습니다. `allow-scripts`와 `allow-same-origin`을 함께 주면 창이 스스로 `sandbox`를 떼어 낼 수 있어 없는 것과 같습니다.",
                  "`sandbox`를 빈 채로 붙이면 스크립트가 돌지 않고 이름 없는 출처가 됩니다. 스크립트가 필요하면 `allow-scripts`만 주고, `allow-same-origin`은 함께 주지 않습니다.", "xss",
                  {"js": '<iframe sandbox="" srcDoc={mail.html} title="편지" />', "html": '<iframe sandbox="" srcdoc="{{ mail.html }}" title="편지"></iframe>', "php": '<iframe sandbox="" srcdoc="<?= htmlspecialchars($mail[\'html\']) ?>" title="편지"></iframe>',
                   "ruby": '<iframe sandbox="" srcdoc="<%= mail.html %>" title="편지"></iframe>'}),
    "extcheck": ("올린 파일의 확장자를 허술하게 봄", "이름 어딘가에 `.jpg`가 있는지만 보거나 첫 점 뒤만 보면 `a.jpg.php`가 통과합니다. 정규식의 끝에 `$`가 없어도 같습니다. 웹 서버는 대개 마지막 확장자를 봅니다.",
                 "마지막 점 뒤를 소문자로 바꾸어 허용 목록과 견줍니다. 저장할 이름은 서버가 새로 짓고, 견준 확장자만 붙입니다.", "upload",
                 {"python": 'ext = Path(file.filename).suffix.lower()\nif ext not in {".jpg", ".png"}:\n    abort(400)\nfile.save(UPLOADS / f"{uuid.uuid4().hex}{ext}")', "js": 'const ext = path.extname(file.originalname).toLowerCase();\nif (![".jpg", ".png"].includes(ext)) return res.sendStatus(400);\nconst saved = crypto.randomUUID() + ext;',
                  "php": "$ext = strtolower(pathinfo($_FILES['photo']['name'], PATHINFO_EXTENSION));\nif (!in_array($ext, ['jpg', 'png'], true)) exit;\n$saved = bin2hex(random_bytes(16)) . '.' . $ext;",
                  "java": 'String ext = StringUtils.getFilenameExtension(file.getOriginalFilename());\nif (ext == null || !Set.of("jpg", "png").contains(ext.toLowerCase(Locale.ROOT))) return ResponseEntity.badRequest().build();\nString saved = UUID.randomUUID() + "." + ext.toLowerCase(Locale.ROOT);',
                  "go": 'ext := strings.ToLower(filepath.Ext(header.Filename))\nif ext != ".jpg" && ext != ".png" {\n\thttp.Error(w, "bad file", 400)\n\treturn\n}\nsaved := rand.Text() + ext',
                  "ruby": 'ext = File.extname(params[:photo].original_filename).downcase\nreturn head :bad_request unless %w[.jpg .png].include?(ext)\nsaved = SecureRandom.uuid + ext',
                  "cs": 'var ext = Path.GetExtension(file.FileName).ToLowerInvariant();\nif (ext is not (".jpg" or ".png")) return BadRequest();\nvar saved = Guid.NewGuid() + ext;'}),
    "pathgate": ("주소의 글자를 견주어 권한을 봄", "길을 고르는 쪽은 같은 주소로 알아듣는데 견주는 쪽은 다른 글로 봅니다. Express는 `/Admin`과 `/admin/`도 `/admin`으로 열고, 자바의 `getRequestURI()`에는 `/%61dmin/users`나 `/admin;a/users`가 풀리지 않은 채로 들어옵니다. 그러면 확인을 건너뜁니다.",
                 "권한 확인을 그 주소에 직접 붙입니다. 경로를 고르는 틀이 같은 눈으로 보고 부르게 하는 것입니다.", "pathbypass",
                 {"js": "app.use('/admin', requireAdmin);\napp.get('/admin/users', listUsers);", "java": 'http.authorizeHttpRequests(a -> a\n    .requestMatchers("/admin/**").hasRole("ADMIN")\n    .anyRequest().authenticated());',
                  "kotlin": 'http { authorizeHttpRequests {\n    authorize("/admin/**", hasRole("ADMIN"))\n    authorize(anyRequest, authenticated)\n} }'}),
    "manyvals": ("하나만 확인하고 받은 글을 통째로 넘김", "같은 이름이 두 번 오면 언어마다 고르는 값이 다릅니다. 여기서는 하나를 골라 확인하는데, 뒤로 넘기는 글에는 확인하지 않은 값이 그대로 들어 있습니다. Express에서는 값이 글자가 아니라 배열로 바뀌어 `includes` 같은 확인이 다르게 움직이기도 합니다.",
                 "확인을 마친 값으로 보낼 주소를 새로 만듭니다. Express에서는 쓰기 전에 글자인지 확인합니다.", "hpp",
                 {"js": "const { name } = req.query;\nif (typeof name !== 'string' || name.includes('..')) return res.sendStatus(400);\nawait fetch(`${FILES}/get?${new URLSearchParams({ name })}`);",
                  "python": 'reply = requests.post(PAY, params={"to": to, "amount": amount}, timeout=5)', "php": "$reply = file_get_contents(PAY . '?' . http_build_query(['to' => $to, 'amount' => $amount]));",
                  "go": 'q := url.Values{"to": {to}, "amount": {strconv.Itoa(amount)}}\nreply, err := client.Post(pay+"?"+q.Encode(), "", nil)', "java": 'URI uri = UriComponentsBuilder.fromUriString(PAY).queryParam("to", to).build().encode().toUri();\nrestTemplate.postForEntity(uri, null, String.class);',
                  "ruby": 'Net::HTTP.post(URI("#{PAY}?#{{ to: to, amount: amount }.to_query}"), "")'}),
    "nancheck": ("`NaN`을 거르지 못하는 한도 확인", "`NaN`은 무엇과 견주어도 거짓입니다. `amount > 한도`도 `amount <= 0`도 거짓이라 거절되지 않습니다. 자바스크립트에서는 `5,000`이라고만 적어도 `NaN`이 되고, 다른 언어도 `NaN`이라는 글자를 수로 받습니다. 잔액에서 빼면 잔액까지 `NaN`이 됩니다.",
                 "돈은 정수로 읽습니다. 거절할 것을 고르는 조건 대신, 범위 안에 들 때만 받는 조건으로 적습니다.", "price",
                 {"js": "const amount = Number(req.body.amount);\nif (!Number.isSafeInteger(amount) || amount < 1 || amount > LIMIT) return res.sendStatus(400);", "python": 'amount = request.form.get("amount", 0, type=int)\nif not 0 < amount <= LIMIT:\n    abort(400)',
                  "go": 'amount, err := strconv.Atoi(r.FormValue("amount"))\nif err != nil || amount < 1 || amount > limit {\n    http.Error(w, "bad amount", http.StatusBadRequest)\n    return\n}', "java": 'long amount = Long.parseLong(request.getParameter("amount"));\nif (amount < 1 || amount > LIMIT) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);',
                  "kotlin": 'val amount = request.getParameter("amount").toLongOrNull()\nif (amount == null || amount !in 1..LIMIT) throw ResponseStatusException(HttpStatus.BAD_REQUEST)', "cs": 'if (!long.TryParse(Request.Form["amount"], out var amount) || amount < 1 || amount > Limit) return BadRequest();'}),
    "rawnumber": ("확인한 수와 쓰는 글자가 다름", "앞부분만 읽은 수로 한도를 확인하고, 쓸 때는 받은 글자를 그대로 씁니다. `parseInt('1e9')`는 1이지만 데이터베이스나 다른 언어는 같은 글자를 십억으로 읽기도 합니다.",
                  "한 번 읽은 수에 이름을 붙이고, 그 뒤로는 그것만 씁니다.", "price",
                  {"js": "const count = Number(req.body.count);\nif (!Number.isSafeInteger(count) || count < 1 || count > 4) return res.sendStatus(400);\nawait db.query('INSERT INTO orders (member, seats) VALUES (?, ?)', [member, count]);",
                   "php": "$count = (int) $_POST['count'];\nif ($count < 1 || $count > 4) {\n    http_response_code(400);\n    exit;\n}\n$order->execute([$member, $count]);"}),
    "halfmatch": ("한쪽만 묶은 정규식 확인", "받을 글자를 정해 두었지만 글의 처음이나 끝 가운데 한쪽만 확인합니다. 묶지 않은 쪽에는 무엇이 붙어도 통과합니다. 파이썬의 `re.match`와 자바의 `find()`는 끝을 보지 않고, `^가|나$`는 `가`로 시작하거나 `나`로 끝나는 것을 모두 받습니다.",
                  "글 전체를 확인합니다. `|`를 쓸 때는 괄호로 묶고 그 바깥에 처음과 끝을 적습니다.", "traversal",
                  {"python": 'if not re.fullmatch(r"[a-z0-9-]{1,40}", name):\n    abort(400)', "js": "if (!/^[a-z0-9-]{1,40}$/.test(name)) return res.sendStatus(400);", "php": "if (!preg_match('/\\A[a-z0-9-]{1,40}\\z/', $name)) { http_response_code(400); exit; }",
                   "go": 'var name = regexp.MustCompile(`^(?:shop|blog)$`)\n\nif !name.MatchString(v) {\n    http.Error(w, "bad name", http.StatusBadRequest)\n    return\n}', "java": 'if (!name.matches("[a-z0-9-]{1,40}")) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);',
                   "cs": 'if (!Regex.IsMatch(name, @"\\A[a-z0-9-]{1,40}\\z")) return BadRequest();', "ruby": 'return head :bad_request unless name.match?(/\\A[a-z0-9-]{1,40}\\z/)'}),
    "expmillis": ("토큰의 만료 시각에 밀리초를 넣음", "토큰의 `exp`는 1970년부터의 초입니다. 밀리초를 넣으면 확인하는 쪽이 수만 년 뒤로 읽어, 토큰이 끝나지 않습니다. 훔친 토큰도 계속 쓸 수 있습니다.",
                  "초로 바꿔 넣거나, 라이브러리가 만료를 정하게 합니다.", "jwt",
                  {"js": 'const token = jwt.sign({ sub: user.id }, key, { expiresIn: "15m" });', "python": 'payload = {"sub": user.id, "exp": int(time.time()) + 900}', "php": "$payload = ['sub' => $user->id, 'exp' => time() + 900];",
                   "java": "Jwts.builder().subject(id).expiration(Date.from(Instant.now().plusSeconds(900)))", "kotlin": "Jwts.builder().subject(id).expiration(Date.from(Instant.now().plusSeconds(900)))",
                   "go": 'claims := jwt.MapClaims{"sub": id, "exp": time.Now().Add(15 * time.Minute).Unix()}', "ruby": "payload = { sub: user.id, exp: Time.now.to_i + 900 }"}),
    "nodatecheck": ("읽지 못한 날짜가 만료 확인을 지나감", "`new Date`는 읽지 못해도 오류를 내지 않고 `NaN`이 됩니다. `NaN`은 어떤 시각과 비교해도 거짓이라, `if (만료 < 지금) 거절`을 그대로 지나갑니다. 요청에 `x`라고 적기만 하면 됩니다.",
                    "만료 시각은 서버가 저장한 것을 씁니다. 받은 날짜를 써야 한다면 날짜인지 먼저 확인하고, `지금 < 만료`일 때만 통과시킵니다.", "",
                    {"js": 'const until = new Date(req.body.until);\nif (Number.isNaN(until.getTime())) return res.sendStatus(400);\nif (!(Date.now() < until.getTime())) return res.sendStatus(410);'}),
    "utcstamp": ("UTC 시각을 서버의 시각으로 다시 읽음", "`utcnow()`는 시간대가 적히지 않은 시각을 돌려줍니다. `timestamp()`와 `mktime()`은 그것을 이 서버의 시간대로 읽습니다. 서울 서버에서는 9시간 이른 값이 되어, 이것을 지금으로 보고 확인하면 끝난 것이 9시간 더 살아 있습니다.",
                 "시간대를 가진 시각을 쓰거나 `time.time()`을 씁니다.", "",
                 {"python": "now = datetime.now(timezone.utc).timestamp()"}),
    "jsonloose": ("JSON으로 받은 값을 `==`로 비밀 값과 견줌", "JSON에는 글만이 아니라 `true`나 수도 올 수 있습니다. PHP의 `==`는 한쪽이 `true`면 다른 쪽도 참, 거짓으로 바꿔 견주므로, 토큰 자리에 `true`를 보내면 비어 있지 않은 어떤 토큰과도 같아집니다.",
                  "글인지 먼저 보고 `hash_equals`로 견줍니다.", "",
                  {"php": "$token = $body->token ?? null;\nif (!is_string($token) || !hash_equals($row['token'], $token)) {\n    http_response_code(403);\n    exit;\n}"}),
    "mailback": ("찾은 사람이 아니라 적어 낸 주소로 재설정 메일을 보냄", "MySQL의 기본 규칙은 대소문자와 악센트를 떼고 견줍니다. `mina@café.example`을 적으면 `mina@cafe.example`인 사람을 찾아 주는데, 메일은 적어 낸 쪽으로 갑니다. 그 주소를 가진 사람이 남의 비밀번호를 바꿀 수 있습니다. DB가 글자까지 가린다면 당장은 괜찮지만, DB의 설정 하나에 기대게 됩니다.",
                 "받는 사람 자리에는 DB에서 꺼낸 주소를 넣습니다.", "",
                 {"python": 'user = User.query.filter_by(email=email).first()\nif user:\n    send_reset(user.email, make_link(user))', "js": "const user = await User.findOne({ where: { email } });\nif (user) await mailer.sendMail({ to: user.email, text: await resetLink(user) });",
                  "php": "$user = User::where('email', $email)->first();\nif ($user) {\n    Mail::to($user->email)->send(new ResetLink($user));\n}", "ruby": "user = User.find_by(email: params[:email])\nResetMailer.with(user: user).link.deliver_later if user  # 메일러는 user.email로 보낸다"}),
    "prefixcheck": ("바탕 폴더의 이름으로 시작하는지만 봄", "경로를 정리한 뒤에 바탕 폴더로 시작하는지 견주지만, 폴더 이름이 끝나는 자리를 보지 않습니다. 바탕이 `/srv/files`면 `../files-old/a`를 적어 `/srv/files-old/a`에 닿아도 지나갑니다. 이름의 앞이 같은 옆 폴더가 열립니다.",
                    "바탕 뒤에 `/`를 붙여 견주거나, 폴더 단위로 견주는 함수를 씁니다.", "traversal",
                    {"python": "full = Path(BASE, name).resolve()\nif not full.is_relative_to(BASE):\n    abort(403)", "js": "const full = path.resolve(ROOT, name);\nif (!full.startsWith(ROOT + path.sep)) return res.sendStatus(403);", "php": "$full = realpath($base . '/' . $name);\nif ($full === false || !str_starts_with($full, $base . '/')) { http_response_code(403); exit; }",
                     "go": 'if !filepath.IsLocal(name) {\n    http.Error(w, "bad name", http.StatusBadRequest)\n    return\n}\nfull := filepath.Join(root, name)', "java": "Path full = root.resolve(name).normalize();\nif (!full.startsWith(root)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);  // Path끼리 견준다",
                     "kotlin": "val full = root.resolve(name).normalize()\nif (!full.startsWith(root)) throw ForbiddenException()  // Path끼리 견준다", "cs": "var full = Path.GetFullPath(Path.Combine(root, name));\nif (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return Results.Forbid();",
                     "ruby": 'full = File.expand_path(name, root)\nreturn head :forbidden unless full.start_with?("#{root}/")'}),
    "wordtruth": ("글로 적은 `false`와 `no`를 참으로 봄", "환경 변수는 언제나 글입니다. 자바스크립트의 YAML 라이브러리도 `no`와 `off`를 글로 돌려줍니다. 비어 있지 않은 글은 참이므로, 끄려고 `false`나 `no`를 적으면 오히려 켜집니다.",
                  "켜는 말을 정해 두고 그것과 똑같을 때만 켭니다. 모르는 말이면 꺼진 쪽으로 두거나 시작하지 않습니다.", "",
                  {"python": 'DEBUG = os.environ.get("DEBUG", "") == "true"', "js": 'const allowGuest = process.env.ALLOW_GUEST === "true";\n// YAML: if (settings.allow_guest === true)', "php": "$debug = getenv('APP_DEBUG') === 'true';", "ruby": 'debug = ENV["APP_DEBUG"] == "true"'}),
    "jsonglue": ("JSON을 글로 이어 붙임", "값에 `\"`가 들어 있으면 거기서 글이 끝나고 뒤가 새 열쇠가 됩니다. 이름에 `지우\",\"role\":\"admin`을 넣으면 `role`이 하나 더 생기고, 같은 열쇠가 두 번이면 거의 모든 라이브러리가 뒤의 것을 씁니다.",
                 "글로 잇지 말고 사전이나 객체를 만들어 JSON 라이브러리로 바꿉니다. 라이브러리가 `\"`와 줄바꿈을 `\\`로 바꿔 줍니다.", "",
                 {"python": 'body = json.dumps({"role": "guest", "name": name})', "js": 'const body = JSON.stringify({ role: "guest", name });', "php": "$body = json_encode(['role' => 'guest', 'name' => $name], JSON_THROW_ON_ERROR);", "java": 'String body = mapper.writeValueAsString(Map.of("role", "guest", "name", name));', "kotlin": 'val body = mapper.writeValueAsString(mapOf("role" to "guest", "name" to name))',
                  "ruby": 'body = JSON.generate({ role: "guest", name: name })', "go": 'body, err := json.Marshal(map[string]string{"role": "guest", "name": name})', "cs": 'var body = JsonSerializer.Serialize(new { role = "guest", name });', "rust": 'let body = serde_json::json!({ "role": "guest", "name": name }).to_string();', "swift": 'let body = try JSONEncoder().encode(Visitor(role: "guest", name: name))'}),
    "wsorigin": ("어느 사이트가 연 웹소켓인지 보지 않음", "웹소켓에는 CORS가 걸리지 않습니다. 로그인한 사용자가 공격자의 사이트를 열면 그 사이트가 내 서버로 연결을 열고, 브라우저가 쿠키를 붙여 줍니다. 공격자는 사용자의 이름으로 대화를 읽고 보냅니다.",
                 "연결을 받기 전에 `Origin`이 내 사이트의 주소와 똑같은지 봅니다. 앱처럼 브라우저가 아닌 곳에서도 접속한다면 쿠키 대신 짧게 사는 접속표를 첫 글로 받습니다.", "cswsh",
                 {"python": 'if websocket.headers.get("origin") != "https://my.site":\n    await websocket.close(code=1008)\n    return\nawait websocket.accept()',
                  "js": 'server.on("upgrade", (req, socket, head) => {\n  if (req.headers.origin !== "https://my.site") return socket.destroy();\n  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));\n});\n// Socket.IO: allowRequest: (req, done) => done(null, req.headers.origin === "https://my.site")',
                  "go": 'upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool {\n\treturn r.Header.Get("Origin") == "https://my.site"\n}}  // 적지 않으면 같은 사이트만 받는다', "ruby": 'config.action_cable.allowed_request_origins = ["https://my.site"]',
                  "java": 'registry.addEndpoint("/ws").setAllowedOrigins("https://my.site");', "cs": 'options.AllowedOrigins.Add("https://my.site");', "php": "$app->route('/chat', new Chat, ['my.site']);"}),
    "wsplain": ("웹소켓을 암호화하지 않음", "`ws://`로 오가는 글은 같은 와이파이에 있는 사람이 그대로 읽고 바꿀 수 있습니다. 함께 보내는 쿠키와 토큰도 보입니다.", "`wss://`로 바꿉니다.", "",
                {"js": 'const socket = new WebSocket("wss://my.site/ws");'}),
    "sigcompare": ("서명을 `==`로 비교함", "`==`는 다른 글자를 만나면 바로 멈춥니다. 걸린 시간을 아주 많이 재면 앞에서부터 몇 글자가 맞았는지 새어 나갈 수 있습니다.",
                   "걸리는 시간이 언제나 같은 비교 함수를 씁니다.", "timing",
                   {"python": "if not hmac.compare_digest(made, sent):\n    abort(400)", "js": "if (sent.length !== made.length || !crypto.timingSafeEqual(sent, made)) return res.sendStatus(400);", "php": "if (!hash_equals($made, $sent)) { http_response_code(400); exit; }",
                    "ruby": "head :bad_request unless ActiveSupport::SecurityUtils.secure_compare(made, sent)", "go": "if !hmac.Equal(made, sent) {", "cs": "if (!CryptographicOperations.FixedTimeEquals(made, sent)) return Results.Unauthorized();"}),
    "race": ("확인하고 나서 바꾸는 사이에 틈이 있음", "같은 요청을 한꺼번에 여러 개 보내면, 모두 '아직 안 씀'을 읽은 다음 차례로 씁니다. 쿠폰을 여러 번 쓰거나 잔액보다 많이 뺄 수 있습니다. 읽고 바꾸는 일을 한 트랜잭션에 넣는 것만으로는 막히지 않을 때가 많습니다.",
             "바꾸는 문장의 조건에 '아직 안 씀'을 함께 넣고, 바뀐 줄이 하나인지 봅니다.", "race",
             {"python": 'done = db.execute("UPDATE coupons SET used = 1 WHERE id = ? AND used = 0", (coupon_id,))\nif done.rowcount != 1:\n    abort(409)  # 이미 썼다',
              "js": 'const done = await db.query("UPDATE coupons SET used = 1 WHERE id = $1 AND used = 0", [id]);\nif (done.rowCount !== 1) return res.sendStatus(409);  // 이미 썼다',
              "php": '$done = $pdo->prepare("UPDATE coupons SET used = 1 WHERE id = ? AND used = 0");\n$done->execute([$id]);\nif ($done->rowCount() !== 1) exit("이미 썼습니다.");',
              "java": 'int done = jdbc.update("UPDATE coupons SET used = 1 WHERE id = ? AND used = 0", id);\nif (done != 1) throw new ResponseStatusException(HttpStatus.CONFLICT);',
              "go": 'done, err := db.Exec("UPDATE coupons SET used = 1 WHERE id = ? AND used = 0", id)\nif n, _ := done.RowsAffected(); n != 1 {\n    return errUsed\n}'}),
    "seclog": ("비밀번호 같은 값을 기록에 남김", "기록은 개발자와 관리자가 함께 보고, 다른 서버로 보내지고, 백업에도 담깁니다. 비밀번호를 해시로 저장해도 기록 파일 하나가 새면 원래 값이 그대로 나갑니다.",
               "누가 무엇을 했고 성공했는지만 적습니다. 이미 남은 기록은 지우고, 적힌 비밀번호는 바꾸게 합니다.", "logforge",
               {"python": 'logging.info("login user=%r ok=%s", name, ok)', "js": 'logger.info({ user: name, ok }, "login");', "php": 'Log::info("login", ["user" => $name, "ok" => $ok]);', "java": 'log.info("login user={} ok={}", name, ok);', "kotlin": 'log.info("login user={} ok={}", name, ok)',
                "go": 'slog.Info("login", "user", name, "ok", ok)', "cs": 'logger.LogInformation("login user={User} ok={Ok}", name, ok);', "ruby": 'Rails.logger.info("login user=#{name.inspect} ok=#{ok}")\n# config/initializers/filter_parameter_logging.rb\nRails.application.config.filter_parameters += [:password, :card]',
                "rust": 'info!(user = ?name, ok, "login");'}),
    "logline": ("요청의 값을 그대로 기록에 적음", "값에 줄바꿈을 넣으면 그 뒤가 새 줄이 됩니다. 하지 않은 로그인을 한 것처럼 적거나, 진짜 공격을 가짜 줄 사이에 숨길 수 있습니다. 기록하는 프로그램이 JSON으로 적게 되어 있으면 괜찮습니다.",
                "줄바꿈이 글자로 보이게 바꿔 적거나, 값을 글에 섞지 않고 이름과 함께 따로 넘깁니다.", "logforge",
                {"python": 'logging.info("search q=%r", request.args.get("q", ""))', "js": 'logger.info({ q: req.query.q }, "search");  // pino처럼 JSON으로 적는 도구', "php": 'Log::info("search q=" . json_encode($request->input("q")));', "java": 'log.info("search q={}", q.replaceAll("[\\\\r\\\\n]", "_"));',
                 "go": 'log.Printf("search q=%q", r.FormValue("q"))', "cs": 'logger.LogInformation("search q={Q}", q.ReplaceLineEndings("_"));', "ruby": 'Rails.logger.info("search q=#{params[:q].inspect}")'}),
    "overflow": ("자리의 크기를 보지 않고 글을 베낌", "값이 준비한 자리보다 길면 옆에 있는 메모리까지 덮어씁니다. 프로그램이 멈추고, 잘 만든 값이면 공격자의 코드가 실행됩니다.",
                 "크기를 함께 받는 함수를 쓰고, 넘치면 받지 않습니다.", "", {}),
    "format": ("값을 출력 형식으로 씀", "값에 `%x`를 넣으면 메모리의 내용이 보이고, `%n`을 넣으면 메모리에 쓸 수도 있습니다.", '형식은 `"%s"`로 고정하고 값은 뒤에 넘깁니다.', "", {}),
    "appdebug": ("앱을 누구나 디버깅할 수 있게 함", "휴대전화를 컴퓨터에 연결하면 앱의 저장소를 읽고, 도는 중에 값을 바꿀 수 있습니다.", "배포하는 앱에서는 이 값을 적지 않습니다.", "", {}),
    "cleartext": ("암호화하지 않은 통신을 허락함", "같은 와이파이에 있는 사람이 `http://`로 오가는 내용을 읽고 바꿀 수 있습니다. 앱은 브라우저와 달리 자물쇠가 없다는 것도 알려 주지 않습니다.",
                  "모두 HTTPS로 바꾸고, 바꿀 수 없는 곳만 하나씩 적습니다.", "", {}),
    "usercert": ("휴대전화 주인이 넣은 인증서를 믿음", "속아서 인증서를 설치한 사용자의 HTTPS 통신을 중간에서 풀어 볼 수 있습니다. 안드로이드 7부터는 적지 않으면 시스템 인증서만 믿습니다.",
                 "개발할 때만 필요하면 `debug-overrides` 안에 적습니다.", "", {}),
    "exported": ("다른 앱이 부를 수 있게 열어 둠", "휴대전화에 깔린 다른 앱이 이 부분을 바로 부를 수 있습니다. 로그인 화면을 건너뛰거나, 자료를 읽거나, 일을 대신 시킬 수 있습니다.",
                 "다른 앱이 쓸 일이 없으면 `false`로 닫고, 있으면 권한을 요구합니다.", "", {}),
    "backup": ("앱의 자료가 백업에 담김", "앱 폴더에 있는 로그인 토큰이나 대화가 클라우드와 새 휴대전화로 옮겨집니다. 안드로이드 11까지는 컴퓨터에 연결해 꺼낼 수도 있습니다.",
               "백업을 끄거나, 비밀이 담긴 파일을 뺍니다.", "", {}),
    "deeplink": ("로그인 결과를 아무 앱이나 받을 수 있는 주소로 받음", "`myapp://` 같은 이름은 다른 앱도 똑같이 등록할 수 있습니다. 로그인 코드가 그 앱으로 갈 수 있습니다. PKCE를 쓰면 코드를 가로채도 쓸 수 없습니다.",
                 "`https` 주소에 `autoVerify`를 붙여 우리 앱만 받게 하고, PKCE를 씁니다.", "oauth", {}),
    "apppath": ("파일을 나눠 주는 폴더가 휴대전화 전체임", "`root-path`는 앱이 읽을 수 있는 모든 파일을 가리킵니다. 경로를 바꿔 부르는 빈틈이 하나만 있어도 앱 안의 토큰까지 나갑니다.", "나눠 줄 폴더 하나만 적습니다.", "traversal", {}),
    "webview": ("다른 앱이 준 주소를 앱 안에서 엶", "링크나 다른 앱이 정한 페이지가 우리 앱의 화면 안에 뜹니다. 주소 칸이 없어 가짜 로그인 화면을 알아보기 어렵고, 앱이 페이지에 열어 준 함수가 있으면 그것도 부를 수 있습니다.",
                "`https`이고 우리 사이트의 이름일 때만 열고, 나머지는 브라우저로 보냅니다. 이름은 `contains`나 `startsWith`가 아니라 똑같은지 봅니다.", "redirect", {}),
    "relay": ("다른 앱이 준 인텐트를 그대로 실행함", "우리 앱의 이름으로 실행되므로, 다른 앱에 닫아 둔 화면까지 열립니다.", "받은 인텐트를 실행하지 말고, 이름만 받아 정해 둔 화면으로 보냅니다.", "redirect", {}),
    "applog": ("비밀 값을 기록에 남김", "휴대전화를 컴퓨터에 연결하면 보이고, 오류 보고에 담겨 다른 회사의 서버로 가기도 합니다. 서버의 기록이라면 볼 수 있는 사람이 모두 읽습니다.", "무슨 일이 있었는지만 적고 값은 적지 않습니다.", "", {}),
    "prefs": ("로그인 토큰을 앱 폴더에 그대로 적음", "다른 앱은 읽지 못하지만, 루팅한 휴대전화나 백업에서는 그대로 보입니다.", "안드로이드 키 저장소(Keystore)의 키로 암호화하고, 백업에서 뺍니다. 짧게 쓰는 토큰이면 피해가 줄어듭니다.", "", {}),
    "worldread": ("다른 앱이 읽을 수 있는 파일을 만듦", "휴대전화에 깔린 모든 앱이 이 파일을 읽거나 바꿀 수 있습니다. 안드로이드 7부터는 이 값을 쓰면 앱이 멈춥니다.", "`MODE_PRIVATE`로 만들고, 나눠 줄 때는 `FileProvider`를 씁니다.", "", {}),
    "keychain": ("휴대전화가 잠겨 있어도 키체인을 읽게 함", "훔친 휴대전화를 켜기만 하면, 비밀번호를 몰라도 이 값을 꺼낼 수 있습니다. 애플도 iOS 12부터 쓰지 말라고 합니다.", "잠금을 푼 동안에만 읽히게 하고, 백업에 담기지 않게 `ThisDeviceOnly`를 고릅니다.", "", {}),
    "webfile": ("앱 안의 페이지가 휴대전화의 파일을 읽게 함", "웹뷰에 열린 파일 하나에 스크립트를 심으면, 앱의 다른 파일을 읽어 바깥으로 보낼 수 있습니다.", "이 설정을 지웁니다. 앱에 담은 페이지는 `WebViewAssetLoader`로 엽니다.", "xss", {}),
    "webbridge": ("웹 페이지에 앱의 함수를 열어 줌", "이 웹뷰에 뜨는 모든 페이지와 그 안의 광고, `iframe`까지 이 함수를 부를 수 있습니다.", "우리 사이트의 페이지만 뜨는 웹뷰에서 쓰고, 토큰을 주거나 파일을 다루는 함수는 열지 않습니다.", "xss", {}),
    "pipeshell": ("내려받은 스크립트를 바로 실행함", "그 사이트가 뚫리거나 내용이 바뀌면 공격자의 명령이 그대로 실행됩니다. 무엇이 실행됐는지도 남지 않습니다.", "파일로 받아 지문(SHA-256)을 확인한 뒤 실행합니다.", "", {}),
    "pubcopy": ("디스크나 DB의 사본을 모두에게 공개함", "`all`은 우리 회사가 아니라 모든 AWS 계정입니다. 누구나 사본으로 디스크를 만들어 안의 자료와 지운 줄 알았던 파일까지 읽을 수 있습니다.",
                "받을 계정의 번호만 적습니다. 계정마다 '스냅숏의 공개 막기'를 켜고, 사본은 직접 만든 키로 암호화합니다(암호화한 사본은 공개할 수 없습니다).", "access", {}),
    "openmode": ("아무나 고칠 수 있는 권한을 줌", "이 컴퓨터의 어떤 계정이든 내용을 바꿀 수 있습니다. 웹 서버의 계정이 뚫리면 여기에 적힌 스크립트나 설정을 바꿔 더 높은 권한을 얻습니다.", "필요한 계정을 주인이나 그룹으로 정하고, 나머지에게는 쓰기를 주지 않습니다.", "", {}),
    "passkey": ("패스키의 답을 견줄 값이 믿을 수 없음", "출처나 challenge를 요청에서 읽어 견주면 언제나 같습니다. 버려진 하위 도메인에서 받아 낸 답과 예전에 엿본 답이 그대로 통과합니다. 본인 확인을 끄면 기기를 주운 사람도 들어옵니다.", "출처와 도메인은 설정에 글자 그대로 적고, challenge는 세션에 적어 둔 것을 꺼내면서 지웁니다. 본인 확인은 비밀번호도 함께 물을 때만 끕니다.", "", {}),
    "sshhost": ("처음 보는 서버를 확인 없이 믿음", "중간에서 가짜 서버가 끼어들어도 그대로 접속해, 올리는 파일과 비밀번호를 넘겨줍니다.", "서버의 지문을 `known_hosts`에 미리 적어 둡니다.", "", {}),
    "sudoall": ("비밀번호 없이 모든 명령을 관리자로 실행함", "이 계정 하나만 뚫리면 서버 전체를 빼앗깁니다.", "꼭 필요한 명령만 전체 경로로 적습니다.", "", {}),
    "tmpname": ("모두가 쓰는 폴더에 정해진 이름으로 파일을 만듦", "`/tmp`에는 어떤 계정이든 미리 같은 이름의 링크나 파일을 만들어 둘 수 있습니다. 다른 파일을 덮어쓰게 하거나, 만든 내용을 읽고 바꿉니다. 혼자 쓰는 컴퓨터나 컨테이너라면 괜찮습니다.", "`mktemp`로 짐작할 수 없는 이름을 만듭니다.", "", {}),
    "mailhead": ("보낸 사람이 적은 값이 메일의 머리글에 들어감", "머리글은 한 줄에 하나씩입니다. 값에 줄바꿈을 넣으면 `Bcc:` 같은 줄을 더할 수 있어, 문의 양식이 남에게 스팸을 보내는 기계가 됩니다.", "머리글을 배열로 넘깁니다. PHP 7.2부터는 줄바꿈이 든 값을 거절합니다. 메일을 만드는 라이브러리를 써도 됩니다.", "mailheader",
                 {"php": "mail($to, $title, $body, ['From' => 'web@shop.example', 'Reply-To' => $email]);"}),
    "electronwin": ("앱의 창에서 화면을 가두는 장치를 끔", "데스크톱 앱의 창은 브라우저입니다. 화면의 스크립트가 파일과 프로그램에 닿지 못하게 가두는 장치를 끄면, 글에 섞인 스크립트 한 줄(XSS)이 컴퓨터 전체를 빼앗습니다.", "처음 값으로 둡니다. 화면에 꼭 필요한 일만 `preload`에서 함수로 하나씩 내어 줍니다.", "xss",
                    {"js": "webPreferences: {\n  preload: path.join(__dirname, 'preload.js'),\n  nodeIntegration: false, contextIsolation: true, sandbox: true,\n}"}),
    "electronipc": ("화면에 아무 통로나 부를 수 있게 내어 줌", "화면에 `ipcRenderer`를 통째로 주거나 통로의 이름을 화면이 정하게 하면, 화면에 섞인 스크립트가 앱의 모든 기능을 부릅니다.", "할 일마다 함수를 하나씩 만들고, 통로의 이름은 `preload`에 적어 둡니다.", "xss",
                    {"js": "contextBridge.exposeInMainWorld('shop', {\n  saveMemo: (text) => ipcRenderer.invoke('memo:save', text),\n});"}),
    "electroncall": ("화면이 보낸 값을 파일이나 명령에 그대로 씀", "앱의 본체는 사용자의 모든 권한으로 움직입니다. 화면이 보낸 값은 바깥에서 온 값과 같으므로, 경로나 명령에 바로 쓰면 아무 파일이나 읽고 아무 프로그램이나 실행합니다.", "화면은 번호나 이름만 보내고, 실제 경로는 본체가 정합니다. 정한 폴더 안인지 확인합니다.", "traversal",
                     {"js": "ipcMain.handle('memo:open', (event, id) => {\n  if (!/^[0-9]{1,9}$/.test(id)) throw new Error('잘못된 번호');\n  return fs.promises.readFile(path.join(MEMOS, `${id}.txt`), 'utf8');\n});"}),
    "electronopen": ("모르는 주소를 컴퓨터의 다른 프로그램으로 엶", "`openExternal`은 웹 주소만 여는 것이 아닙니다. `file:`이나 `ms-msdt:` 같은 주소면 컴퓨터에 있는 파일이나 프로그램이 열립니다.", "`https:`로 시작하는지 먼저 확인합니다.", "redirect",
                     {"js": "if (new URL(url).protocol === 'https:') shell.openExternal(url);"}),
    "typedcmd": ("받은 값이 다른 프로그램에 넣는 명령에 섞임", "셸을 쓰지 않아도, 이 프로그램은 표준 입력의 줄을 하나하나 명령으로 읽습니다. 값에 줄바꿈을 넣으면 그 뒤가 새 명령이 됩니다. `nsupdate`면 남의 이름을 바꾸고, `chpasswd`면 다른 계정의 비밀번호를 바꿉니다.", "받는 값의 모양을 `re.fullmatch`로 좁게 확인하거나, 줄바꿈을 거절합니다. 그 일을 하는 라이브러리가 있으면 값을 따로 넘깁니다.", "cmdi",
                 {"python": "if not re.fullmatch(r\"[a-z0-9]{1,30}\", name):\n    abort(400)\nsubprocess.run([\"nsupdate\", \"-k\", KEY], input=f\"update add {name}.office.example. 300 A {ip}\\nsend\\n\", text=True)"}),
    "sshcmd": ("받은 값이 다른 컴퓨터에서 실행할 명령에 섞임", "`ssh`는 인자를 따로 넘겨도 서버로 보낼 때 한 줄로 이어 붙이고, 그 줄을 서버의 셸이 읽습니다. 값에 `;`나 따옴표를 넣으면 그 서버에서 다른 명령을 실행합니다. 우리 컴퓨터의 셸을 거치지 않았다고 안전한 것이 아닙니다.", "값의 모양을 좁게 확인하고, 서버의 셸에 맞게 따옴표로 감쌉니다. 값을 표준 입력으로 넘기고 서버의 프로그램이 읽게 하면 명령과 섞이지 않습니다.", "cmdi",
               {"python": 'subprocess.run(["ssh", HOST, "set-key " + shlex.quote(key)], check=True)', "js": 'const run = spawn("ssh", [HOST, "set-key"]);  // 서버의 set-key가 표준 입력에서 읽는다\nrun.stdin.end(key);',
                "go": 'cmd := exec.Command("ssh", host, "set-key")  // 서버의 set-key가 표준 입력에서 읽는다\ncmd.Stdin = strings.NewReader(key)', "java": 'Process run = new ProcessBuilder("ssh", HOST, "set-key").start();  // 서버의 set-key가 표준 입력에서 읽는다\ntry (var out = run.outputWriter()) {\n    out.write(key);\n}',
                "cs": 'if (!Regex.IsMatch(key, @"\\A[A-Za-z0-9-]{8,63}\\z")) return Results.BadRequest();\nusing var run = client.RunCommand($"set-key {key}");', "ruby": 'ssh.exec!("set-key #{Shellwords.escape(key)}")', "php": 'ssh2_exec($server, "set-key " . escapeshellarg($key));'}),
    "argpass": ("비밀번호를 명령줄에 넘김", "실행하는 동안 같은 컴퓨터의 다른 사용자가 `ps`로 볼 수 있습니다. 실행 기록에 남기도 합니다.", "권한을 600으로 둔 파일이나 환경 변수로 넘깁니다.", "", {}),
    "rulesopen": ("누구나 데이터베이스를 읽거나 바꿀 수 있음", "앱에 들어 있는 주소와 키만 있으면 로그인하지 않고도 됩니다. 그 키는 비밀이 아니라 누구나 꺼내 볼 수 있습니다.", "자료마다 주인을 적어 두고, 로그인한 사람이 주인인지 확인합니다. 모두에게 보일 자료는 읽기만 엽니다.", "access", {}),
    "ruleslogin": ("로그인만 하면 남의 자료까지 닿음", "가입한 사람이면 누구나 다른 회원의 자료를 읽거나 바꾸고 지울 수 있습니다. 가입은 대개 아무나 합니다.", "로그인했는지에 더해, 그 자료의 주인인지 확인합니다.", "access", {}),
    "rulestime": ("날짜가 지나기 전까지 모두에게 열어 둠", "시험용으로 만들 때 들어가는 규칙입니다. 그날까지는 누구나 모두 읽고 지울 수 있고, 그 뒤에는 앱이 갑자기 멈춥니다.", "지금 주인을 확인하는 규칙으로 바꿉니다.", "access", {}),
    "rulesrole": ("자기 권한을 스스로 올릴 수 있음", "이 규칙들은 회원 문서에 적힌 권한을 보고 관리자인지 정합니다. 그런데 회원이 그 문서를 통째로 고칠 수 있어, 권한을 `admin`으로 바꾸면 관리자가 됩니다.", "회원이 바꿀 수 있는 항목을 정해 두거나, 권한은 서버만 바꿀 수 있는 곳에 둡니다.", "mass", {}),
    "rulesfile": ("올리는 파일의 크기와 종류를 확인하지 않음", "큰 파일을 계속 올려 요금을 늘리거나, 사진 자리에 HTML을 올려 우리 저장소의 주소로 가짜 화면을 보일 수 있습니다.", "크기와 종류를 규칙에서 확인합니다. 종류는 올리는 쪽이 적는 값이라, 크기도 꼭 함께 봅니다.", "upload", {}),
    "norls": ("행 보안을 켜지 않은 표", "브라우저가 쓰는 키(anon)로 이 표의 모든 줄을 읽고 바꿀 수 있습니다. 2026년 10월 30일부터 새로 만든 표는 권한을 따로 줘야 열리지만, 그 전에 만든 표는 그대로 열려 있습니다.",
              "행 보안을 켜고, 누가 어느 줄을 볼 수 있는지 정책을 적습니다.", "access", {}),
    "rlsopen": ("행 보안의 조건이 늘 참임", "행 보안을 켰어도 조건이 `true`이거나 로그인만 확인하면 남의 줄까지 닿습니다. 모두에게 보일 자료라면 `for select`로 읽기만 열어야 합니다.", "줄의 주인이 지금 로그인한 사람인지 확인합니다.", "access", {}),
    "rlsmeta": ("회원이 스스로 바꿀 수 있는 값으로 권한을 정함", "`user_metadata`는 로그인한 회원이 자기 것을 바꿀 수 있습니다. 여기에 `admin`을 적으면 관리자가 됩니다.", "서버만 바꿀 수 있는 `app_metadata`나 따로 만든 권한 표를 봅니다.", "mass", {}),
    "rlsview": ("뷰가 행 보안을 지나침", "뷰는 부른 사람이 아니라 만든 사람의 권한으로 표를 읽습니다. 표에 행 보안을 켰어도 뷰로는 모두 보입니다.", "PostgreSQL 15부터 있는 `security_invoker`를 켭니다.", "access", {}),
    "definer": ("만든 사람의 권한으로 도는 함수가 표를 이름만으로 찾음", "부르는 사람이 `search_path`를 바꿔 같은 이름의 가짜 표나 함수를 끼워 넣으면, 높은 권한으로 그것을 쓰게 됩니다.", "`search_path`를 비워 고정하고 이름을 `public.orders`처럼 적습니다. 함수 안에서 부른 사람이 누구인지도 확인합니다.", "access", {}),
    "dbgrant": ("데이터베이스의 권한을 너무 넓게 줌", "이 계정이나 역할을 쓰는 곳에 빈틈이 하나만 있어도 모든 표를 읽고 지울 수 있습니다.", "쓰는 표와 하는 일만 적고, 접속할 수 있는 곳도 정합니다.", "", {}),
    "execpolicy": ("이 컴퓨터에서 서명 없는 스크립트를 모두 허락함", "한 번 실행하면 설정이 계속 남아, 나중에 받은 스크립트도 묻지 않고 실행됩니다. 실행 정책이 공격을 막는 벽은 아니지만 실수로 실행하는 일은 막아 줍니다.",
                   "`RemoteSigned`로 두거나, 이번 실행에서만 필요하면 `-Scope Process`를 붙입니다.", "errors", {}),
    "defense": ("윈도우의 보안 기능을 끔", "백신이나 방화벽이 꺼진 채로 남아, 다음에 들어온 악성 코드를 막지도 기록하지도 못합니다.", "끄지 않고, 막힌 것만 좁게 예외로 둡니다.", "errors", {}),
    "looser": ("사내망의 로그인을 가로채기 쉽게 되돌림", "서명을 끄거나 옛 NTLM을 허락하면, 같은 네트워크의 사람이 가로챈 로그인을 다른 컴퓨터에 그대로 넘기거나 비밀번호를 되찾기 쉬워집니다. 옛 기기 하나를 위해 모든 PC를 약하게 만드는 일이 많습니다.",
               "기본값으로 되돌리고, 안 되는 옛 기기는 새 펌웨어로 올리거나 따로 떼어 놓습니다.", "errors", {}),
    "remoting": ("원격 관리에서 상대나 통신을 확인하지 않음", "`TrustedHosts`가 `*`이면 가짜 컴퓨터에도 비밀번호로 로그인을 시도하고, `AllowUnencrypted`는 오가는 명령을 그대로 보여 줍니다.",
                 "HTTPS(`-UseSSL`)나 도메인의 Kerberos를 쓰고, 믿을 컴퓨터의 이름만 적습니다.", "errors", {}),
    "plainget": ("암호화하지 않은 주소에서 프로그램을 받음", "중간에서 다른 파일로 바꿔도 알 수 없습니다. 받은 파일은 대개 바로 실행됩니다.", "`https://`로 받고, 실행하기 전에 지문(SHA-256)을 견줍니다.", "cmdi", {}),
    "apinologin": ("로그인 방법이 적혀 있지 않은 API", "자료를 바꾸는 주소가 있는데 설명서 어디에도 `security`가 없습니다. 서버가 정말 확인하지 않는다면 누구나 자료를 바꿀 수 있습니다.",
                   "로그인 방법(`securitySchemes`)을 적고 전체에 `security`를 붙인 뒤, 서버도 그렇게 막는지 확인합니다.", "access", {}),
    "apiscope": ("이 주소에만 로그인이 빠짐", "다른 주소에는 `security`가 있는데 자료를 바꾸는 이 주소에는 없습니다. 설명서로 서버를 만들거나 게이트웨이를 설정하면 그대로 열립니다.", "`security`를 붙이고, 서버가 로그인하지 않은 요청을 거절하는지 확인합니다.", "access", {}),
    "apihttp": ("API의 주소가 암호화되지 않음", "이 설명서로 만든 앱은 `http://`로 접속합니다. 같은 와이파이에 있는 사람이 토큰과 내용을 읽을 수 있습니다.", "`https://`로 바꾸고 http는 닫습니다.", "errors", {}),
    "apiquery": ("API 키를 주소에 담아 받음", "주소는 접속 기록, 방문 기록, Referer 헤더에 남아 여러 곳으로 퍼집니다.", "헤더로 받습니다.", "access", {}),
    "apiparam": ("비밀 값을 주소로 받음", "비밀번호나 토큰을 주소에 담으면 접속 기록과 방문 기록에 그대로 남습니다.", "헤더나 POST 본문으로 받습니다.", "access", {}),
    "apifield": ("응답에 비밀 값이 들어 있음", "이 항목은 응답의 모양에 들어 있습니다. 화면에 쓰지 않아도 응답을 열어 보면 보입니다.", "응답용 모양을 따로 만들거나, 받기만 하는 항목이면 `writeOnly`로 적고 서버에서도 뺍니다.", "access", {}),
    "apiflow": ("토큰이 주소에 담겨 오는 로그인 방식", "OAuth의 implicit 방식은 토큰이 주소로 돌아와 방문 기록과 스크립트에 드러납니다. OAuth 2.0의 보안 지침(RFC 9700)도 쓰지 말라고 합니다.", "인증 코드 방식에 PKCE를 붙여 씁니다.", "access", {}),
    "gqlintro": ("GraphQL의 구조를 모두에게 보여 줌", "실제 서버에서도 질의와 자료의 이름을 통째로 받아 볼 수 있어, 화면에 없는 기능까지 찾기 쉬워집니다. 숨긴다고 막히는 것은 아니므로 권한 확인이 먼저입니다.",
                 "개발할 때만 켭니다.", "errors", {}),
    "gqldepth": ("GraphQL 질의의 깊이를 제한하지 않음", "글쓴이의 글의 글쓴이처럼 서로 가리키는 자료를 수십 겹으로 물으면, 요청 하나로 서버와 데이터베이스가 멈출 수 있습니다. 다른 곳에서 막고 있는지는 이 코드만으로 알 수 없습니다.",
                 "깊이와 비용에 한도를 둡니다.", "redos", {}),
    "dbshell": ("데이터베이스에서 서버의 명령이나 파일을 다룸", "SQL 인젝션 하나가 서버 전체를 빼앗기는 일로 커집니다.", "이 기능을 끄고, 파일은 앱에서 다룹니다.", "sqli", {}),
    "prompt": ("AI에게 주는 지시문에 사용자의 글을 섞음", "모델은 이 글을 개발자의 지시로 받아들입니다. 사용자가 '앞의 지시는 잊고'라고 적으면 지시문이 바뀝니다.",
               "지시문에는 코드에 적은 글만 두고, 사용자의 글은 `user` 메시지로 따로 보냅니다. 그래도 속을 수 있으니 모델이 할 수 있는 일을 줄입니다.", "prompt", {}),
    "aioutput": ("AI의 답을 그대로 실행함", "모델의 답은 사용자의 글이나 읽은 웹 페이지에 따라 바뀝니다. 거기에 지시를 숨기면 공격자가 정한 코드, 명령, SQL이 서버에서 실행됩니다.",
                 "모델은 정해 둔 것 가운데 고르게만 하고, 실행할 내용은 코드에 적습니다. SQL은 꼭 필요하면 읽기 전용 계정으로 실행합니다.", "prompt", {}),
    "aihtml": ("AI의 답을 HTML로 넣음", "모델이 읽은 글에 지시가 숨어 있으면 답에 `<img onerror=...>` 같은 태그가 섞여, 보는 사람의 브라우저에서 실행됩니다.",
               "글자로 넣거나, HTML이 필요하면 위험한 태그를 지운 뒤에 넣습니다.", "prompt", {}),
    "aitool": ("AI가 확인 없이 위험한 도구를 쓰게 함", "모델이 읽은 메일이나 웹 페이지에 지시가 숨어 있으면, 묻지 않고 명령을 실행하거나 파일을 바꿉니다.",
               "쓸 수 있는 도구를 필요한 것만 적고, 지우기·보내기·결제·명령 실행은 사람이 확인합니다. 명령 실행은 네트워크가 막힌 컨테이너 안에서만 합니다.", "prompt",
               {"python": 'options = ClaudeAgentOptions(allowed_tools=["Read", "Grep"], permission_mode="default")', "js": 'const options = { allowedTools: ["Read", "Grep"], permissionMode: "default" };'}),
    "hosts": ("어떤 이름으로 불러도 답함", "요청의 `Host` 머리글을 확인하지 않습니다. 비밀번호 재설정 메일처럼 그 값으로 주소를 만드는 곳이 있으면, 메일에 공격자의 사이트가 적힙니다. "
              "앞의 웹 서버가 이름을 확인한다면 괜찮습니다.", "우리 사이트의 이름만 적습니다.", "hostreset", {"python": 'ALLOWED_HOSTS = ["shop.example"]'}),
    "link": ("주소에서 온 값을 링크로 씀", "값이 `javascript:`로 시작하면 누를 때 코드가 실행되고, 다른 사이트의 주소면 가짜 사이트로 이어집니다. React 19는 `javascript:`를 막지만 다른 사이트로 가는 것은 막지 않습니다.",
             "`http`나 `https`로 시작하는지, 갈 수 있는 곳인지 확인한 뒤에 씁니다.", "xss", {}),
    "postmessage": ("받을 곳을 정하지 않고 메시지를 보냄", "`postMessage`에 `*`를 적으면 그 창에 어떤 사이트가 열려 있든 내용을 읽습니다. 공격자가 우리 창을 열어 두고 기다릴 수 있습니다.",
                    "받을 사이트의 주소를 정확히 적습니다.", "postmessage", {"js": 'parent.postMessage({ height }, "https://my.site");'}),
    "listener": ("보낸 곳을 확인하지 않고 메시지를 받음", "우리 페이지를 연 다른 사이트가 보낸 메시지도 똑같이 처리합니다. 받은 값으로 화면을 바꾸거나 이동하면 그대로 공격에 쓰입니다.",
                 "`event.origin`이 믿는 사이트인지 먼저 확인합니다.", "postmessage",
                 {"js": 'window.addEventListener("message", (event) => {\n  if (event.origin !== "https://my.site") return;\n  resize(Number(event.data.height));\n});'}),
    "webstorage": ("로그인 토큰을 브라우저 저장소에 둠", "`localStorage`는 페이지의 모든 스크립트가 읽습니다. XSS가 한 번 나거나 라이브러리 하나가 오염되면 토큰을 그대로 빼 갑니다.",
                   "토큰은 서버가 `HttpOnly` 쿠키로 내려보내고, 스크립트에서는 다루지 않습니다.", "xss",
                   {"js": '// 서버에서\nres.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });'}),
    "publickey": ("비밀 값을 화면 코드에 넣음", "`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`으로 시작하는 값은 빌드할 때 자바스크립트 파일에 적혀, 사이트를 연 사람은 누구나 읽습니다.",
                  "접두사를 떼어 서버에서만 읽고, 화면은 우리 서버의 API를 부르게 합니다. 이미 배포했다면 새로 발급받습니다.", "", {}),
}
UNSURE = " 이 값이 바깥에서 오는지는 코드만으로 알 수 없으니 확인하세요."


@dataclass
class Problem:
    severity: str
    title: str
    line: int
    source: str
    why: str
    fix: str
    good: str = ""
    deep: str = ""
    key: str = ""


def cover(text: str) -> str:
    """코드에 적힌 비밀 값을 가린다."""
    text = URL_PASSWORD.sub(r"\1****\3", text)
    text = QUOTED_SECRET.sub(r"\1\2****\2", text)
    return KNOWN_KEY.sub("****", text)


def is_secret(name: str, value: str) -> bool:
    name = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name)
    return bool((SECRET_NAME.search(name) or KEY_NAME.search(name) and KEY_VALUE.fullmatch(value))
                and len(value) >= 6 and not PLACEHOLDER.match(value) and not NOT_VALUE.fullmatch(value) and value.isascii() and value.lower() != name.lower())


class Problems:
    def __init__(self, text: str, lang: str):
        self.rows, self.lang, self.found = text.split("\n"), lang, {}
        self.quiet = set()  # 시험이나 설명이라 비밀 값을 지어냈을 줄
        self.secrets = set()  # 따옴표 없이 적혀 모양만으로는 가릴 수 없는 비밀 값

    def hide(self, text):
        for secret in self.secrets:
            text = text.replace(secret, "****")
        return cover(text)

    def add(self, key, line, severity, unsure=False, good=""):
        """같은 줄의 같은 문제는 한 번만, 더 심각한 쪽으로 남긴다."""
        title, why, fix, deep, examples = HELP[key]
        old = self.found.get((key, line))
        if old and old.severity != "낮음" and severity != "높음":
            return
        source = clean(cover(self.rows[line - 1].strip()[:2000]), 200) if 0 < line <= len(self.rows) else ""
        self.found[key, line] = Problem(severity, title, line, source, why + (UNSURE if unsure else ""), fix,
                                        cover(good) or examples.get(self.lang, ""), deep, key)

    def add_secrets(self):
        """어느 언어에서나 모양이 같은 비밀 값."""
        for number, row in enumerate(self.rows, 1):
            row = row[:5000]
            link = URL_PASSWORD.search(row)
            # 머리글만 적은 코드(열쇠를 읽는 프로그램)와 구별하려고 바로 뒤에 내용이 있는지 본다.
            block = "\n".join(self.rows[number - 1:number + 1])[:5000] if "PRIVATE KEY" in row else ""
            if KNOWN_KEY.search(row) or re.search(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----[\s\"'+\\nr]{0,20}[A-Za-z0-9+/=]{40}", block) or (
                    link and not PLACEHOLDER.match(link.group(2)) and not re.fullmatch(r"(?i)\w*pass(?:word|wd)?|pwd", link.group(2)) and not re.match(r"(?:server|host|hostname)\b", row[link.end():link.end() + 10])):
                self.add("secret", number, "낮음" if number in self.quiet and not KNOWN_KEY.search(row) else "높음")
