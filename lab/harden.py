"""보안 설정 만들기: 서버 종류와 사이트의 사정을 고르면 보안 헤더, 쿠키, 접속 제한 설정을 만들어 준다.

설정을 보여 주기만 하고 어디에도 적용하지 않는다.
"""

import re

from flask import render_template, request

SERVERS = {"nginx": "nginx", "apache": "Apache", "caddy": "Caddy", "flask": "Flask", "django": "Django", "express": "Express(Node)"}
HOST = re.compile(r"https://(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}(?::\d{1,5})?", re.I)
LOGIN_PATH = re.compile(r"/[\w/-]{0,100}")
WHY = {
    "Content-Security-Policy": "허락한 곳의 스크립트만 실행해, XSS가 생겨도 피해를 줄입니다.",
    "Strict-Transport-Security": "브라우저가 다음부터 HTTPS로만 접속합니다.",
    "X-Content-Type-Options": "파일 종류를 멋대로 바꿔 해석하지 않게 합니다.",
    "X-Frame-Options": "다른 사이트의 창 안에 들어가지 않게 해 클릭재킹을 막습니다.",
    "Referrer-Policy": "다른 사이트로 갈 때 주소의 뒷부분을 알려 주지 않습니다.",
    "Permissions-Policy": "쓰지 않는 카메라, 마이크, 위치 기능을 끕니다.",
    "Cross-Origin-Opener-Policy": "다른 사이트가 연 창과 서로 건드리지 못하게 합니다.",
}


def security_headers(options) -> list[tuple[str, str]]:
    hosts = " ".join(options["hosts"])
    own = "'self'" + (f" {hosts}" if hosts else "")
    csp = ["default-src 'self'", f"script-src {own}", f"style-src {own}" + (" 'unsafe-inline'" if options["inline_style"] else ""),
           "img-src 'self' data:" + (f" {hosts}" if hosts else ""), f"font-src {own}", "object-src 'none'", "base-uri 'none'",
           "form-action 'self'", "frame-ancestors " + ("'self'" if options["frame"] else "'none'")]
    rows = [("Content-Security-Policy", "; ".join(csp))]
    if options["https"]:
        # 되돌리기 어려운 설정이라 짧은 기간으로 시작하게 한다.
        rows.append(("Strict-Transport-Security", "max-age=86400"))
    return rows + [
        ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "SAMEORIGIN" if options["frame"] else "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"), ("Cross-Origin-Opener-Policy", "same-origin")]


def nginx(options, headers):
    login = options["login"]
    top = ["# http { } 블록 안", "limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;"]
    lines = ["server {"]
    if options["https"]:
        lines = ["server {", "    listen 80;", "    server_name my.site;", "    return 301 https://my.site$request_uri;", "}", "",
                 "server {", "    listen 443 ssl;", "    server_name my.site;", "    ssl_certificate     /etc/ssl/my.site.pem;",
                 "    ssl_certificate_key /etc/ssl/my.site.key;", "    ssl_protocols TLSv1.2 TLSv1.3;", ""]
    else:
        lines += ["    listen 80;", "    server_name my.site;", ""]
    lines += ["    server_tokens off;", "    client_max_body_size 5m;", "    client_header_timeout 10s;", "    client_body_timeout 10s;", ""]
    lines += [f'    add_header {name} "{value}" always;' for name, value in headers]
    lines += ["", "    # .env, .git 같은 숨은 파일은 보내지 않는다", "    location ~ /\\.(?!well-known) { deny all; }", "",
              f"    location = {login} {{", "        limit_req zone=login burst=5 nodelay;", "        limit_req_status 429;",
              "        proxy_pass http://127.0.0.1:8000;", "    }", "", "    location / {", "        proxy_pass http://127.0.0.1:8000;",
              "        proxy_set_header Host $host;", "        proxy_set_header X-Forwarded-For $remote_addr;",
              "        proxy_set_header X-Forwarded-Proto $scheme;", "    }", "}"]
    # 로그인 location에도 같은 전달 헤더가 필요하다.
    at = lines.index("        proxy_pass http://127.0.0.1:8000;")
    lines[at + 1:at + 1] = ["        proxy_set_header Host $host;", "        proxy_set_header X-Forwarded-For $remote_addr;",
                            "        proxy_set_header X-Forwarded-Proto $scheme;"]
    return [("/etc/nginx/conf.d/my.site.conf", "\n".join([*top, "", *lines]))], [
        "`location` 안에 `add_header`를 하나라도 쓰면 위의 헤더가 모두 빠집니다. 그 안에 다시 적거나 `include`로 함께 넣으세요.",
        "적용하기 전에 `nginx -t`로 문법을 확인하고, `nginx -s reload`로 반영합니다."]


def apache(options, headers):
    lines = ["# a2enmod headers ssl rewrite reqtimeout", "ServerTokens Prod", "ServerSignature Off", "TraceEnable Off", ""]
    if options["https"]:
        lines += ["<VirtualHost *:80>", "    ServerName my.site", "    Redirect permanent / https://my.site/", "</VirtualHost>", "",
                  "<VirtualHost *:443>", "    ServerName my.site", "    SSLEngine on", "    SSLCertificateFile    /etc/ssl/my.site.pem",
                  "    SSLCertificateKeyFile /etc/ssl/my.site.key", "    SSLProtocol -all +TLSv1.2 +TLSv1.3"]
    else:
        lines += ["<VirtualHost *:80>", "    ServerName my.site"]
    lines += ["    DocumentRoot /var/www/my.site/public", "", "    LimitRequestBody 5242880", "    RequestReadTimeout header=10-20,MinRate=500 body=10,MinRate=500", ""]
    lines += [f'    Header always set {name} "{value}"' for name, value in headers]
    lines += ["", "    <Directory /var/www/my.site/public>", "        Options -Indexes", "        AllowOverride None", "        Require all granted",
              "    </Directory>", "    # .env, .git 같은 숨은 파일은 보내지 않는다", '    <LocationMatch "/\\.(?!well-known)">',
              "        Require all denied", "    </LocationMatch>", "</VirtualHost>"]
    return [("/etc/apache2/sites-available/my.site.conf", "\n".join(lines))], [
        "Apache에는 로그인 횟수를 세는 기본 기능이 없습니다. 앱에서 제한하거나 fail2ban을 함께 쓰세요.",
        "적용하기 전에 `apachectl configtest`로 문법을 확인합니다."]


def caddy(options, headers):
    lines = [f"{'' if options['https'] else 'http://'}my.site {{", "    header {"]
    lines += [f'        {name} "{value}"' for name, value in headers]
    lines += ["        -Server", "    }", "    request_body {", "        max_size 5MB", "    }",
              "    # .env, .git 같은 숨은 파일은 보내지 않는다", "    @hidden {", "        path */.*", "        not path /.well-known/*", "    }", "    respond @hidden 404", "",
              "    reverse_proxy 127.0.0.1:8000", "}"]
    notes = ["로그인 횟수 제한은 기본 기능에 없어 앱에서 하거나 rate_limit 모듈을 더해야 합니다.",
             "적용하기 전에 `caddy validate`로 확인합니다."]
    return [("Caddyfile", "\n".join(lines))], (["Caddy는 HTTPS 인증서를 스스로 받고, HTTP 접속을 HTTPS로 넘깁니다."] if options["https"] else []) + notes


def flask(options, headers):
    rows = "\n".join(f'    "{name}": "{value}",' for name, value in headers)
    code = f'''import os
import time
from collections import defaultdict, deque

from flask import Flask, abort, request

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],  # python -c "import secrets; print(secrets.token_hex(32))"
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE={options["https"]},
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)

SECURITY_HEADERS = {{
{rows}
}}


@app.after_request
def add_security_headers(response):
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


tries = defaultdict(deque)  # 서버 프로세스가 여러 개면 Redis 같은 공용 저장소를 쓴다


@app.before_request
def limit_login():
    if request.method == "POST" and request.path == "{options["login"]}":
        recent, now = tries[request.remote_addr], time.monotonic()
        while recent and now - recent[0] > 60:
            recent.popleft()
        if len(recent) >= 5:
            abort(429)
        recent.append(now)
'''
    return [("app.py", code)], ["실제 서비스에서는 `app.run()` 대신 waitress나 gunicorn으로 켭니다.",
                                "앞에 nginx 같은 프록시가 있으면 `remote_addr`가 모두 프록시 주소가 되므로 `ProxyFix`로 바로잡습니다.",
                                "CSRF 토큰은 Flask-WTF의 `CSRFProtect(app)`로 더합니다."]


def django(options, headers):
    given = dict(headers)
    secure = '''SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 86400
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
''' if options["https"] else ""
    settings = f'''import os

DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
ALLOWED_HOSTS = ["my.site"]

{secure}SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "{given["X-Frame-Options"]}"
SECURE_REFERRER_POLICY = "{given["Referrer-Policy"]}"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "{given["Cross-Origin-Opener-Policy"]}"
DATA_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "mysite.middleware.extra_headers",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
'''
    middleware = f'''HEADERS = {{
    "Content-Security-Policy": "{given["Content-Security-Policy"]}",
    "Permissions-Policy": "{given["Permissions-Policy"]}",
}}


def extra_headers(get_response):
    def middleware(request):
        response = get_response(request)
        for name, value in HEADERS.items():
            response.headers.setdefault(name, value)
        return response
    return middleware
'''
    return [("mysite/settings.py", settings), ("mysite/middleware.py", middleware)], [
        "`python manage.py check --deploy`가 빠진 설정을 알려 줍니다.",
        "로그인 횟수 제한은 django-axes 같은 패키지로 더합니다.",
        "앞에 프록시가 HTTPS를 맡고 있으면 `SECURE_PROXY_SSL_HEADER`를 맞춰야 이동이 끝없이 되풀이되지 않습니다."]


def express(options, headers):
    rows = "\n".join(f'  "{name}": "{value}",' for name, value in headers)
    code = f'''const express = require("express");
const session = require("express-session");
const {{ rateLimit }} = require("express-rate-limit");

const app = express();
app.disable("x-powered-by");

const securityHeaders = {{
{rows}
}};
app.use((req, res, next) => {{
  res.set(securityHeaders);
  next();
}});

app.use(express.json({{ limit: "100kb" }}));
app.use(session({{
  name: "sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {{ httpOnly: true, secure: {str(options["https"]).lower()}, sameSite: "lax", maxAge: 60 * 60 * 1000 }},
}}));

app.use("{options["login"]}", rateLimit({{ windowMs: 60 * 1000, limit: 5 }}));
'''
    return [("app.js", code)], ["`npm install express express-session express-rate-limit`로 설치합니다.",
                                "앞에 프록시가 있으면 `app.set(\"trust proxy\", 1)`을 넣어야 접속 주소와 HTTPS를 바로 알아봅니다.",
                                "기본 세션 저장소는 개발용입니다. 실제 서비스에서는 Redis 같은 저장소를 씁니다."]


MAKERS = {"nginx": nginx, "apache": apache, "caddy": caddy, "flask": flask, "django": django, "express": express}


def read_options(args) -> tuple[dict, list[str]]:
    """고른 값을 읽는다. 설정 파일에 그대로 들어가므로 정해진 모양만 받는다."""
    problems = []
    hosts = []
    for word in re.split(r"[\s,]+", args.get("hosts", "")[:1000]):
        word = word.rstrip("/")
        if word and HOST.fullmatch(word):
            hosts.append(word.lower())
        elif word:
            problems.append(f"'{word[:60]}'은(는) https://로 시작하는 사이트 주소가 아니어서 뺐습니다.")
    login = args.get("login", "").strip() or "/login"
    if not LOGIN_PATH.fullmatch(login):
        problems.append("로그인 주소는 /login처럼 적어 주세요. /login으로 만들었습니다.")
        login = "/login"
    chosen = "server" in args
    server = args.get("server", "nginx")
    return {"server": server if server in SERVERS else "nginx", "https": bool(args.get("https")) or not chosen,
            "inline_style": bool(args.get("inline_style")), "frame": bool(args.get("frame")),
            "hosts": list(dict.fromkeys(hosts))[:10], "login": login}, problems


def make(options):
    headers = security_headers(options)
    files, notes = MAKERS[options["server"]](options, headers)
    return headers, files, notes


def register(app):
    @app.get("/harden")
    def harden():
        options, problems = read_options(request.args)
        headers, files, notes = make(options)
        return render_template("harden.html", o=options, problems=problems, servers=SERVERS, headers=headers, why=WHY, files=files,
                               notes=notes)
