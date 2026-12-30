import random
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import harden
from lab.code_check import SAMPLES, check_code, find_files, guess_lang


def found(text, name="a.conf"):
    result = check_code(text, name)
    assert not result.error
    return [(i.severity, i.title) for i in result.issues]


def server(body):
    """보안 헤더와 숨은 파일 규칙은 갖춘 서버에 한 가지만 더한다."""
    return ('server {\n  add_header Content-Security-Policy "default-src \'self\'";\n  add_header X-Content-Type-Options nosniff;\n'
            "  location ~ /\\. { deny all; }\n" + body + "\n}")


@pytest.mark.parametrize("body,title,good", [
    ("location /s { alias /srv/s/; }", "alias로 폴더 밖이 열림", "location /s/ {"),
    ("location /old { return 302 https://a.test$uri$is_args$args; }", "이동 주소에 $uri를 씀", "$request_uri;"),
    ("location /f { proxy_pass http://$arg_h/; }", "요청이 정한 곳으로 대신 접속함", "127.0.0.1"),
    ("location /b/ { autoindex on; }", "폴더 목록을 보여 줌", "off"),
    ("ssl_protocols TLSv1.1 TLSv1.2;", "오래된 TLS를 허용함", "TLSv1.3"),
    ("location /b/ { add_header Cache-Control public; }", "안쪽 add_header 때문에 보안 헤더가 빠짐", "include"),
    ("location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; }", "없는 PHP 파일도 PHP에 넘김", "try_files"),
    ("root /;", "시스템 폴더를 웹에 공개함", "/var/www"),
    ("add_header Access-Control-Allow-Origin $http_origin; add_header Access-Control-Allow-Credentials true;", "로그인한 응답을 아무 사이트에나 보여 줌", "map"),
])
def test_nginx(body, title, good):
    issue, = check_code(server(body), "a.conf").issues
    assert issue.title == title and good in issue.good and issue.line == 5


@pytest.mark.parametrize("body", [
    "location /s/ { alias /srv/s/; } location /t { alias /srv/t; } location ~ ^/u/(.*)$ { alias /srv/$1/; }",
    "location / { proxy_pass http://app; proxy_set_header Host $host; try_files $uri $uri/ =404; }",
    "location ~ \\.php$ { try_files $uri =404; fastcgi_pass php; } # autoindex on;", "ssl_protocols TLSv1.2 TLSv1.3; server_tokens off;",
    "location ~ \\.(?:css|js){1,2}$ { expires 1d; } location /a { return 200 'a;b{'; }", "location /x { rewrite ^/x/(.*)$ /$1 break; return 301 https://a.test$request_uri; }",
])
def test_nginx_safe(body):
    assert found(server(body)) == []


HOST = '<VirtualHost *:443>\n  Header set Content-Security-Policy "x"\n  Header set X-Content-Type-Options nosniff\n  {}\n</VirtualHost>'


@pytest.mark.parametrize("body,title", [
    ("Options Indexes FollowSymLinks", "폴더 목록을 보여 줌"), ("SSLProtocol all -SSLv3", "오래된 TLS를 허용함"), ("ProxyRequests On", "누구나 쓰는 프록시를 엶"),
    ("RewriteRule ^/(.*)$ http://app$1 [P,L]", "요청이 정한 곳으로 대신 접속함"), ("TraceEnable On", "TRACE 메서드를 켬"),
    ("<Directory />\n Require all granted\n</Directory>", "컴퓨터 전체 폴더를 허용함"), ("<Location /server-status>\n Require all granted\n</Location>", "서버 상태를 누구나 봄"),
    ("php_flag display_errors on", "오류 내용을 화면에 보여 줌"),
    ('Header set Access-Control-Allow-Origin "%{ORIGIN}e"\nHeader set Access-Control-Allow-Credentials true', "로그인한 응답을 아무 사이트에나 보여 줌"),
])
def test_apache(body, title):
    assert [t for _s, t in found(HOST.replace("{}", body))] == [title]


@pytest.mark.parametrize("body", ["Options -Indexes +FollowSymLinks", "SSLProtocol -all +TLSv1.2 +TLSv1.3", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", "ProxyPass / http://127.0.0.1:8000/",
                                  "RewriteRule ^/(.*)$ http://app/$1 [P]", "RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301]", "# Options Indexes"])
def test_apache_safe(body):
    assert found(HOST.replace("{}", body)) == []


@pytest.mark.parametrize("kind", ["nginx", "apache"])
@pytest.mark.parametrize("https", [True, False])
def test_generated_settings_pass(kind, https):
    options = {"server": kind, "https": https, "inline_style": True, "frame": False, "hosts": [], "login": "/login"}
    assert found(harden.make(options)[1][0][1]) == []


def test_names_and_guess(tmp_path):
    assert guess_lang("server {\n listen 80;\n}") == guess_lang("<VirtualHost *:80>\n</VirtualHost>") == "conf"
    assert guess_lang(SAMPLES["python"]) == "python" and found("[mysqld]\nport = 3306") == []
    (tmp_path / ".htaccess").write_text("Options +Indexes", "utf-8")
    path, = find_files(tmp_path)
    assert found(path.read_text("utf-8"), str(path)) == [("중간", "폴더 목록을 보여 줌")]


def test_broken_and_large_settings():
    dice, base = random.Random(2), SAMPLES["conf"] + HOST
    for _ in range(300):
        text = list(base)
        for _ in range(dice.randint(1, 30)):
            text[dice.randrange(len(text))] = dice.choice("{};\"'\\\n<># $/")
        check_code("".join(text), "a.conf")
    began = time.perf_counter()
    for text in ("server {" * 40_000, "server { a" * 30_000, "server {\n" + '"' * 90_000, "server {\n" + "\\" * 90_000, "server {\n" + "a{1," * 50_000, "server {\n" + "location /a { add_header a b; }\n" * 9_000,
                 "<VirtualHost a>\n" * 20_000, "Options Indexes\n" * 20_000, "<Directory />\n" + "Header set " * 30_000):
        check_code(text, "a.conf")
    assert time.perf_counter() - began < 15


def test_page(client):  # noqa: F811
    page = send(client, "/code", sample="conf").text
    assert "alias로 폴더 밖이 열림" in page and "서버 설정(nginx, Apache, " in page


EARLY = "미리 온 요청(0-RTT)을 앱에 알리지 않음"


@pytest.mark.parametrize("body, wrong", [
    ("ssl_early_data on;\nlocation / { proxy_pass http://127.0.0.1:8000; }", True),
    ("ssl_early_data on;\nproxy_set_header Early-Data $ssl_early_data;\nlocation / { proxy_pass http://127.0.0.1:8000; }", False),
    # 안쪽에 하나라도 적으면 바깥의 것은 사라진다
    ("ssl_early_data on;\nproxy_set_header Early-Data $ssl_early_data;\nlocation / { proxy_set_header Host a.example;\nproxy_pass http://127.0.0.1:8000; }", True),
    ("ssl_early_data on;\nlocation / { fastcgi_param EARLY $ssl_early_data; fastcgi_pass unix:/run/php.sock; }", False),
    ("ssl_early_data on;\nif ($ssl_early_data) { return 425; }\nlocation / { proxy_pass http://127.0.0.1:8000; }", False),
    ("ssl_early_data on;\nroot /var/www/a/public;", False),
    ("ssl_early_data off;\nlocation / { proxy_pass http://127.0.0.1:8000; }", False),
])
def test_early_data(body, wrong):
    assert (EARLY in {title for _severity, title in found(server(body))}) == wrong
