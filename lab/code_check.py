"""서버 코드 검사: 소스 코드를 읽어 취약한 줄과 고친 코드를 보여 준다. 코드를 실행하지 않는다.

페이지 분석(/page)은 브라우저가 받는 HTML을, 여기서는 서버에서 도는 코드를 본다.

실행: python -m lab.code_check 파일이나폴더
      python -m lab.code_check 폴더 --out 보고서.txt
"""

import argparse
import ast
import io
import json
import os
import re
import struct
import sys
import textwrap
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from flask import Response, render_template, request

from lab import code_passkey, code_api, code_anyhost, code_app, code_args, code_bcrypt, code_c, code_ci, code_clock, code_conf, code_cookietext, code_csharp, code_csv, code_deploy, code_deps, code_firstpw, code_otp, code_cipher, code_failopen, code_wholerow, code_sessfix, code_fallback, code_nolimit, code_price, code_docfill, code_fetchrun, code_hidecol, code_icsline, code_pdfhtml, code_qr, code_openany, code_merge, code_domain, code_electron, code_ext, code_frame, code_front, code_gate, code_getchange, code_glue, code_go, code_graphql, code_guard, code_half, code_hook, code_host, code_kotlin, code_laravel, code_logs, code_mime, code_number, code_origin, code_shared, code_urltoken, code_other, code_prefix, code_ps, code_python, code_query, code_race, code_rawhttp, code_ruby, code_rules, code_rust, code_same, code_server, code_shell, code_codeback, code_envdump, code_tokenaud, code_walletnonce, code_clipsecret, code_pushssrf, code_linkact, code_metrics, code_pwmail, code_srcmap, code_swcache, code_roomjoin, code_signed, code_record, code_pkgsign, code_tellwho, code_pwlimit, code_spring, code_sshhost, code_sql, code_swift, code_template, code_tagstrip, code_slowhash, code_tmpname, code_unpack, code_unzip, code_values, code_vba, code_when, code_word, code_ws
from lab.code_base import HELP, KNOWN_KEY, Problem
from lab.code_python import only_command
from lab.code_tests import NODE_TESTS, TESTS
from lab.deep import TOPICS
from lab.page_analyze import marked_source
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.report_tool import KINDS as REPORTABLE

LANGS = {"python": "파이썬", "js": "자바스크립트(Node, React, Vue)", "php": "PHP(라라벨)", "java": "자바(스프링, 안드로이드)", "kotlin": "코틀린(안드로이드, 스프링, Ktor)", "swift": "스위프트(iOS, Vapor)", "go": "Go", "cs": "C#", "ruby": "루비(Rails)", "shell": "셸 스크립트", "html": "HTML 템플릿", "conf": "서버 설정(nginx, Apache, SSH, PHP, Redis, PostgreSQL, MySQL)",
         "deploy": "배포 파일(Docker, GitHub Actions, GitLab CI, Jenkins, Ansible, 쿠버네티스, Terraform, AWS 정책)",
         "deps": "라이브러리 목록(requirements.txt, package.json, Gemfile 등)", "app": "모바일 앱 설정(안드로이드, iOS)", "rules": "Firebase 규칙", "ps": "PowerShell", "api": "API 설명서(OpenAPI, Swagger)", "graphql": "GraphQL 스키마", "rust": "러스트(Axum, Actix, Rocket)", "c": "C와 C++", "sql": "SQL(Supabase, PostgreSQL, MySQL)", "vba": "VBA와 VBScript(엑셀, 액세스, 옛 ASP)"}
# 예제와 연습 문제를 고를 때 쓰는 묶음
GROUPS = [("서버 언어", ["python", "js", "php", "java", "go", "cs", "ruby", "rust", "c"]), ("화면과 앱", ["html", "kotlin", "swift", "app"]),
          ("데이터베이스와 API", ["sql", "rules", "graphql", "api"]), ("설정과 배포", ["conf", "deploy", "deps", "shell", "ps", "vba"])]
SUFFIXES = {"AndroidManifest.xml": "app", "network_security_config.xml": "app", ".plist": "app", ".py": "python", ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".jsx": "js", ".tsx": "js", ".vue": "js", ".svelte": "js", ".mts": "js", ".cts": "js",
            ".php": "php", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".swift": "swift", ".sh": "shell", ".rules": "rules", ".sql": "sql", ".rs": "rust", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".graphql": "graphql", ".graphqls": "graphql", ".gql": "graphql", ".ps1": "ps", ".psm1": "ps", ".bas": "vba", ".vba": "vba", ".vbs": "vba", ".frm": "vba", ".asp": "vba", ".openapi.json": "api", ".bash": "shell", ".mapper.xml": "java", ".properties": "java", ".application.yml": "java", ".go": "go", ".cs": "cs", ".cshtml": "cs", ".razor": "cs", ".rb": "ruby", ".erb": "ruby", ".rake": "ruby", ".ru": "ruby",
            ".requirements": "deps", ".npmrc": "deps", "package.json": "deps", "go.mod": "deps", "composer.json": "deps", "Gemfile": "deps", "Gemfile.lock": "deps", "pom.xml": "deps", "settings.xml": "deps", ".gradle": "deps", ".versions.toml": "deps",
            ".html": "html", ".htm": "html", ".jinja": "html", ".jinja2": "html", ".j2": "html", ".conf": "conf", ".htaccess": "conf", ".yml": "deploy", ".yaml": "deploy", ".dockerfile": "deploy", ".tf": "deploy", ".tfvars": "deploy", ".policy.json": "deploy", ".jenkinsfile": "deploy", ".ansible": "deploy"}
# 화면에 보일 글을 언어마다 옮겨 적은 파일. "password"의 값은 비밀번호가 아니라 번역이다.
WORDS_FILE = re.compile(r"(?:^|[/\\])(?:langs?|locales?|i18n|translations?)[/\\]", re.I)
TEST_FILE = re.compile(r"(?:^|[/\\])(?:tests?|__tests__|spec|testdata|fixtures)[/\\]|(?:^|[/\\])(?:test_[^/\\]*|conftest)\.py$|(?:_test\.(?:go|py)|_spec\.rb|\.(?:test|spec)\.[jt]sx?|Tests?\.(?:java|kt|swift|php|cs|ps1))$")
SKIP_FOLDERS = {"node_modules", "venv", "env", "vendor", "dist", "build", "target", "__pycache__", "site-packages", "bower_components"}
MAX_CODE, MAX_FILES, MAX_UPLOADS = 400_000, 3000, 50
MAX_ZIP_FILES, MAX_ZIP_TOTAL = 1000, 10_000_000  # 압축 하나에서 읽는 파일 수와 모두 푼 크기
SECRET_FILES = re.compile(r"\.env(\.(?!example|sample|template|dist)\w+)?|id_(rsa|dsa|ecdsa|ed25519)|.+\.(pem|key|pfx|p12)|credentials\.json", re.I)
SAMPLES = {
    "c": '''#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *db_password = "shop-7d21e0";

void greet(const char *path) {
    char line[256], name[32];
    FILE *file = fopen(path, "r");
    if (!file || !fgets(line, sizeof line, file)) return;
    strcpy(name, line);
    printf(name);
    fclose(file);
}

int main(int argc, char **argv) {
    char command[128];
    if (argc < 2) return 1;
    snprintf(command, sizeof command, "ping -c 1 %s", argv[1]);
    system(command);
    greet("name.txt");
    return 0;
}
''',
    "python": '''from flask import Flask, request, redirect, render_template_string
import hashlib, os, random, sqlite3

app = Flask(__name__)
app.config["SECRET_KEY"] = "my-shop-2024"
db = sqlite3.connect("shop.db")

@app.post("/login")
def login():
    name = request.form["name"]
    hashed = hashlib.md5(request.form["password"].encode()).hexdigest()
    sql = f"SELECT * FROM users WHERE name = '{name}' AND pw = '{hashed}'"
    user = db.execute(sql).fetchone()
    token = str(random.randint(100000, 999999))
    return redirect(request.args.get("next", "/"))

@app.get("/ping")
def ping():
    return os.popen("ping -c 1 " + request.args["host"]).read()

@app.get("/hello")
def hello():
    return render_template_string("<h1>안녕 " + request.args["name"] + "</h1>")

@app.get("/order")
def order():
    # 안전: 값은 ? 자리로 따로 넘긴다
    return dict(db.execute("SELECT * FROM orders WHERE id = ?", (request.args["id"],)).fetchone())

app.run(debug=True)
''',
    "js": '''const express = require("express");
const { exec } = require("child_process");
const app = express();
const jwtSecret = "shop-secret-1";

app.post("/login", async (req, res) => {
  const { id, pw } = req.body;
  const user = await User.findOne({ id: id, pw: pw });
  res.cookie("session", user.token);
  res.redirect(req.query.next);
});

app.get("/search", (req, res) => {
  const q = req.query.q;
  db.query(`SELECT * FROM products WHERE name = '${q}'`);
  db.query("SELECT * FROM products WHERE name = ?", [q]); // 안전
  res.send("<p>" + q + "</p>");
});

app.get("/ping", (req, res) => exec("ping " + req.query.host));

// 화면(React)
function Comment({ comment }) {
  localStorage.setItem("accessToken", comment.viewer.token);
  return <div dangerouslySetInnerHTML={{ __html: comment.text }} />;
}
''',
    "html": '''<h1>{{ word|safe }} 검색 결과</h1>
<p>{{ word }}</p> {# 안전: 자동으로 이스케이프한다 #}
<input name="q" value={{ word }}>
<form action="/comment" method="post">
  <textarea name="text"></textarea>
</form>
<a href="#" onclick="follow('{{ user.name }}')">따르기</a>
<script>
  const recent = "{{ word }}";
  const user = {{ user|tojson }}; // 안전
  document.querySelector("#hi").innerHTML = "안녕, " + location.hash.slice(1);
</script>
''',
    "conf": '''server {
    listen 80;
    server_name my.site;
    return 301 https://my.site$uri;
}

server {
    listen 443 ssl;
    server_name my.site;
    ssl_protocols TLSv1 TLSv1.2;
    root /var/www/my.site/public;
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header X-Content-Type-Options "nosniff" always;

    location /static {
        alias /var/www/my.site/static/;
        add_header Cache-Control "public";
    }
    location /files/ {
        autoindex on;
    }
    location /fetch {
        proxy_pass http://$arg_host;
    }
    location / {
        proxy_pass http://127.0.0.1:8000;  # 안전: 넘길 곳이 정해져 있다
    }
}
''',
    "deploy": '''services:
  web:
    image: my-shop:1.4
    privileged: true
    environment:
      SECRET_KEY: my-shop-2024
      DB_PASSWORD: ${DB_PASSWORD}   # 안전: 값은 .env에 있다
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./uploads:/app/uploads
    ports:
      - "127.0.0.1:8000:8000"
  db:
    image: postgres
    environment:
      - POSTGRES_HOST_AUTH_METHOD=trust
    ports:
      - "5432:5432"
''',
    "app": '''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.shop">
  <uses-permission android:name="android.permission.INTERNET" />
  <application
      android:label="쇼핑몰"
      android:allowBackup="true"
      android:debuggable="true"
      android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true"> <!-- 안전: 아이콘을 눌러 여는 화면 -->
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
''',
    "deps": '''# 쇼핑몰 서버
--index-url http://pypi.company.example/simple
--extra-index-url https://pypi.org/simple
Flask==3.1.3
PyYAML==5.3
python-jose==3.3.0
reqeusts==2.32.4
gunicorn
shop-tools @ git+https://github.com/example/shop-tools@main
Pillow>=13.0.0,<14   # 안전: 고친 버전부터, 다음 큰 버전 전까지
''',
    "kotlin": '''package com.example.shop

import android.content.Intent
import android.net.http.SslError
import android.os.Bundle
import android.util.Log
import android.webkit.SslErrorHandler
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity

class EventActivity : AppCompatActivity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val page = intent.getStringExtra("page") ?: "https://shop.example/event"
        webView.settings.javaScriptEnabled = true
        webView.addJavascriptInterface(ShopBridge(this), "Shop")
        webView.webViewClient = object : WebViewClient() {
            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                handler.proceed()
            }
        }
        webView.loadUrl(page)
    }

    fun saveLogin(accessToken: String) {
        Log.d("login", "accessToken=$accessToken")
        prefs.edit().putString("access_token", accessToken).apply()
    }

    fun findOrders(word: String) =
        db.rawQuery("SELECT * FROM orders WHERE title = '$word'", null)
}
''',
    "swift": '''import UIKit
import WebKit

final class EventController: UIViewController, URLSessionDelegate {
    let webView = WKWebView()

    func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        webView.load(URLRequest(url: url))
        return true
    }

    func saveLogin(accessToken: String) {
        print("accessToken: \\(accessToken)")
        UserDefaults.standard.set(accessToken, forKey: "accessToken")
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAlways
    }

    func findOrders(word: String) {
        let sql = "SELECT * FROM orders WHERE title = '\\(word)'"
        sqlite3_prepare_v2(db, sql, -1, &statement, nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}
''',
    "rules": '''rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function signedIn() { return request.auth != null; }
    function isAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin';
    }
    match /users/{userId} {
      allow read: if signedIn();
      allow write: if signedIn() && request.auth.uid == userId;
    }
    match /products/{productId} {
      allow read: if true;
      allow write: if isAdmin();
    }
    match /messages/{messageId} {
      allow read, write: if true;
    }
    match /drafts/{draftId} {
      allow read, write: if request.time < timestamp.date(2027, 3, 1);
    }
  }
}
''',
    "sql": '''-- Supabase에서 쓰는 쇼핑몰 데이터베이스
create table public.orders (id bigint primary key, user_id uuid references auth.users, title text);
create table public.reviews (id bigint primary key, user_id uuid references auth.users, body text);
alter table public.reviews enable row level security;

create policy "후기는 누구나 읽는다" on public.reviews for select using (true);
create policy "후기를 고친다" on public.reviews for update to authenticated using (true);
create policy "관리자는 지운다" on public.reviews for delete to authenticated
  using ((select auth.jwt()) -> 'user_metadata' ->> 'role' = 'admin');

create function public.find_reviews(word text) returns setof public.reviews
language plpgsql security definer as $$
begin
  return query execute 'select * from public.reviews where rating > 3 and body = ' || word;
end $$;

create view public.review_list as select id, body from public.reviews;
grant all on all tables in schema public to anon;
create user report with password 'shop-3f9c1e77';
''',
    "ps": '''param(
    [string]$Name,
    [string]$Command
)
# 쇼핑몰 서버를 준비하고 회원을 찾는다
$password = ConvertTo-SecureString "shop-3f9c1e77" -AsPlainText -Force
$credential = New-Object PSCredential("shop", $password)

Set-ExecutionPolicy Unrestricted -Force
Set-MpPreference -DisableRealtimeMonitoring $true
Invoke-Expression (Invoke-WebRequest https://tools.example/setup.ps1).Content
Invoke-WebRequest http://files.example/tool.msi -OutFile tool.msi
Invoke-RestMethod https://intra.example/status -SkipCertificateCheck

icacls C:\\shop\\uploads /grant "Everyone:(OI)(CI)F"
Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value "*"

$query = "SELECT * FROM users WHERE name = '$Name'"
Invoke-Sqlcmd -ServerInstance db1 -Credential $credential -Query $query
Invoke-Expression "Restart-Service $Command"
''',
    "vba": '''Option Explicit
' 쇼핑몰의 회원을 엑셀에서 찾는다
Private Const DB_PASSWORD As String = "shop-3f9c1e77"

Sub FindMember()
    Dim name As String, sql As String, db As New ADODB.Connection
    name = InputBox("회원 이름")
    db.Open "Provider=MSOLEDBSQL;Server=db1;Database=shop;UID=shop;PWD=" & DB_PASSWORD

    sql = "SELECT id, phone FROM members " & _
          "WHERE name = '" & name & "'"
    ActiveSheet.Range("A2").CopyFromRecordset db.Execute(sql)
End Sub

Sub PingServer()
    Shell "cmd /c ping " & ActiveSheet.Range("B1").Value, vbNormalFocus
End Sub

Function GetRate() As String
    Dim web As Object
    Set web = CreateObject("WinHttp.WinHttpRequest.5.1")
    web.Open "GET", "https://intra.example/rate"
    web.Option(4) = 13056
    web.Send
    GetRate = web.ResponseText
End Function
''',
    "api": '''openapi: 3.1.0
info: { title: 쇼핑몰 API, version: "2.0" }
servers:
  - url: http://api.shop.example/v2
paths:
  /login:
    post:
      responses:
        "200": { description: 토큰 }
  /orders:
    get:
      security: [{ apiKey: [] }]
      parameters:
        - name: access_token
          in: query
          schema: { type: string }
      responses:
        "200":
          content:
            application/json:
              schema: { $ref: "#/components/schemas/Order" }
  /orders/{id}:
    delete:
      responses:
        "204": { description: 지움 }
components:
  securitySchemes:
    apiKey:
      type: apiKey
      in: query
      name: key
  schemas:
    Order:
      properties:
        title: { type: string }
        buyer:
          $ref: "#/components/schemas/Member"
    Member:
      properties:
        name: { type: string }
        password: { type: string }
''',
    "rust": '''use axum::{extract::{Path, Query, State}, response::{Html, Redirect}};
use std::process::Command;

const JWT_SECRET: &str = "shop-3f9c1e77";

#[derive(Deserialize)]
struct Search { word: String, page: i64 }

async fn search(State(db): State<PgPool>, Query(q): Query<Search>) -> Result<Json<Vec<Item>>, AppError> {
    let sql = format!("SELECT * FROM products WHERE title = '{}' LIMIT 20 OFFSET {}", q.word, q.page);
    Ok(Json(sqlx::query_as(&sql).fetch_all(&db).await?))
}

async fn hello(Path(name): Path<String>) -> Html<String> {
    Html(format!("<h1>안녕 {name}</h1>"))
}

async fn download(Path(name): Path<String>) -> Result<String, AppError> {
    Ok(tokio::fs::read_to_string(format!("files/{name}")).await?)
}

async fn ping(Query(q): Query<Target>) -> Result<String, AppError> {
    let out = Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", q.host)).output()?;
    Ok(String::from_utf8_lossy(&out.stdout).into())
}

async fn preview(Query(q): Query<Link>) -> Result<String, AppError> {
    let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;
    Ok(client.get(&q.url).send().await?.text().await?)
}
''',
    "graphql": '''type Query {
  me: User
  posts(first: Int = 20): [Post!]!
}

type User {
  id: ID!
  name: String!
  passwordHash: String!   # 응답에 나가면 안 된다
}

type Post {
  id: ID!
  title: String!
  writer: User!
}

type Mutation {
  login(name: String!, password: String!): String
  addPost(title: String!): Post @auth
  editPost(id: ID!, title: String!): Post @auth
  deletePost(id: ID!): Boolean
}
''',
    "shell": '''#!/bin/bash
# 쇼핑몰 서버에 새 버전을 올린다
DB_PASSWORD="shop-3f9c1e77"

curl -fsSL https://tools.example/setup.sh | sudo bash
curl -k -o /tmp/shop.tar.gz https://files.example/shop.tar.gz

tar xzf /tmp/shop.tar.gz -C /srv/shop
chmod -R 777 /srv/shop/uploads
mysqldump -u shop -p"$DB_PASSWORD" shop > /srv/backup/shop.sql

read -r -p "어느 회원으로 확인할까요? " name
mysql shop -e "SELECT * FROM users WHERE name = '$name'"

scp -o StrictHostKeyChecking=no /srv/backup/shop.sql backup@files.example:shop.sql
echo "deploy ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/deploy
''',
    "java": '''package com.shop;

import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    private final JdbcTemplate jdbc;
    private final RestTemplate rest;
    private final OrderRepository orderRepository;

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String word, @RequestParam int page) {
        String sql = "SELECT id, name FROM items WHERE name LIKE '%" + word + "%'";
        jdbc.queryForList("SELECT id FROM items WHERE name = ?", word); // 안전: 값을 따로 넘긴다
        return jdbc.queryForList(sql + " LIMIT 20 OFFSET " + page * 20);
    }

    @GetMapping("/orders/{id}")
    public Order show(@PathVariable Long id) {
        return orderRepository.findById(id).orElseThrow();
    }

    @GetMapping("/hello")
    public String hello(@RequestParam String name) {
        return "<h1>" + name + "님, 안녕하세요</h1>";
    }

    @PostMapping("/photos")
    public void upload(@RequestParam MultipartFile photo) throws IOException {
        photo.transferTo(new File("/srv/photos/" + photo.getOriginalFilename()));
    }

    @GetMapping("/preview")
    public String preview(@RequestParam String url) {
        return rest.getForObject(url, String.class);
    }
}
''',
    "cs": '''using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class ShopController : Controller
{
    private readonly SqlConnection db;

    public IActionResult Search(string name)
    {
        var command = new SqlCommand($"SELECT Id FROM Users WHERE Name = '{name}'", db);
        var safe = new SqlCommand("SELECT Id FROM Users WHERE Name = @name", db); // 안전: 값을 따로 넘긴다
        safe.Parameters.AddWithValue("@name", name);
        return Content("<h1>" + name + " 검색 결과</h1>", "text/html");
    }

    public IActionResult Photo(string file)
    {
        return PhysicalFile(Path.Combine("/srv/photos", file), "image/png");
    }

    [HttpPost, IgnoreAntiforgeryToken]
    public async Task<IActionResult> Upload(IFormFile photo, string next)
    {
        using var stream = System.IO.File.Create("wwwroot/photos/" + photo.FileName);
        await photo.CopyToAsync(stream);
        return Redirect(next);
    }

    private string NewToken() => new Random().Next().ToString();
}
''',
    "ruby": '''require "open3"

class ShopController < ApplicationController
  skip_forgery_protection

  def search
    name = params[:name]
    @users = User.where("name = '#{name}'")
    @same = User.where("name = ?", name) # 안전: 값을 따로 넘긴다
    @items = Item.order(Arel.sql(params[:sort]))
  end

  def ping
    host = params[:host]
    return head :bad_request unless host =~ /^[a-z0-9.-]+$/
    render plain: `ping -c 1 #{host}`
  end

  def photo
    send_file Rails.root.join("photos", params[:file])
  end

  def update
    current_user.update(params.require(:user).permit(:name, :role))
    redirect_to params[:next], allow_other_host: true
  end

  def show
    kind = params[:kind].constantize
    @title = "<b>#{params[:title]}</b>".html_safe
  end

  def new_token
    token = rand(10**8).to_s
    @safe = SecureRandom.hex(32) # 안전: 보안용 난수
  end
end
''',
    "go": '''package main

import (
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"os/exec"
)

var db *sql.DB

func search(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	query := fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", name)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	fmt.Fprintf(w, "<h1>%s 검색 결과</h1>", name)
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	exec.Command("sh", "-c", "ping -c 1 "+host).Run()
	exec.Command("ping", "-c", "1", host).Run() // 안전: 셸을 거치지 않는다
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
}

func newToken() string {
	return fmt.Sprint(rand.Int63())
}
''',
    "php": '''<?php
$db = new mysqli("localhost", "shop", "pw", "shop");
$name = $_POST["name"];
$result = $db->query("SELECT * FROM users WHERE name = '$name'");
echo "<p>안녕하세요, " . $_GET["who"] . "</p>";
echo htmlspecialchars($name); // 안전
include "pages/" . $_GET["page"] . ".php";
move_uploaded_file($_FILES["photo"]["tmp_name"], "uploads/" . $_FILES["photo"]["name"]);

class OrderController extends Controller
{
    public function index(Request $request)
    {
        $orders = Order::whereRaw("status = '{$request->status}'")->get();
        $same = Order::whereRaw("status = ?", [$request->status])->get(); // 안전: 값을 따로 넘긴다
        $request->user()->update($request->all());
        return redirect()->away($request->next);
    }

    public function show($id)
    {
        return view("orders.show", ["order" => Order::findOrFail($id)]);
    }
}
''',
}


@dataclass
class Checked:
    name: str
    lang: str
    issues: list[Problem] = field(default_factory=list)
    source: list = field(default_factory=list)
    error: str = ""

    @property
    def lang_name(self):
        return LANGS.get(self.lang, "")


def grouped(langs):
    """언어 목록을 묶음별로 나눈다. [(묶음 이름, [몇 번째인지])]"""
    langs = list(langs)
    groups = [(title, [n for key in keys for n, lang in enumerate(langs) if lang == key]) for title, keys in GROUPS]
    return [(title, spots) for title, spots in groups if spots]


def suffix(name: str) -> str:
    """파일 종류를 정하는 이름의 끝. 확장자가 없는 이름도 있다."""
    if re.match(r"(?:docker|container)file(?:\.|$)", Path(name).name, re.I):
        return ".dockerfile"
    if re.match(r"jenkinsfile(?:\.|$)", Path(name).name, re.I):
        return ".jenkinsfile"
    if re.fullmatch(r"ansible\.cfg|(?:hosts|inventory)(?:\.ini)?", Path(name).name, re.I):
        return ".ansible"
    if re.fullmatch(r"sshd_config|php\.ini(?:-\w{1,20})?|(?:my|mysql|mysqld|mariadb|[\w-]{0,30}-server)\.cnf|\.my\.cnf", Path(name).name, re.I) or re.search(r"(?:php|fpm|sshd_config\.d)[/\\](?:[^/\\]+[/\\])*[^/\\]+\.(?:ini|conf)$", name):
        return ".conf"
    if Path(name).name in ("package.json", ".npmrc", "go.mod", "composer.json", "Gemfile", "Gemfile.lock", "pom.xml", "settings.xml", "AndroidManifest.xml"):
        return Path(name).name
    if m := re.search(r"(\.gradle)(?:\.kts)?$|(\.versions\.toml)$", name):
        return m[1] or m[2]
    if name.lower().endswith(".txt") and re.search(r"(?:\A|[-_.])(?:requirements|constraints)[-_.]", Path(name).name, re.I) or re.search(r"(?:^|[/\\])requirements[/\\][^/\\]+\.txt$", name, re.I):
        return ".requirements"
    if re.search(r"(?:^|[/\\])(?:network[_-]?security[_-]?config\w*|\w*(?:file|provider)_?(?:provider_?)?paths)\.xml$", name, re.I):
        return "network_security_config.xml"
    if re.search(r"(?:database|rtdb)[\w.-]{0,40}rules[\w.-]{0,40}\.json$|(?:^|[/\\])[\w-]{0,60}\.rules\.json$", name, re.I):
        return ".rules"
    if re.search(r"(?:openapi|swagger)[\w.-]{0,60}\.json$", Path(name).name, re.I):
        return ".openapi.json"
    if re.search(r"(?:mapper|dao)\.xml$", name, re.I):
        return ".mapper.xml"
    if m := re.match(r"(?:application|bootstrap)(?:-[\w-]+)?\.(?:properties|(ya?ml))$", Path(name).name):
        return ".application.yml" if m[1] else ".properties"
    if name.lower().endswith(".properties"):
        return ""  # 번역 문장 같은 다른 목록
    if re.search(r"(?:policy|policies|trust|iam)[\w.-]*\.json$", Path(name).name, re.I):
        return ".policy.json"
    return ".htaccess" if name.endswith(".htaccess") else Path(name).suffix.lower()


def guess_lang(text: str) -> str:
    if code_server.kind_of(text):
        return "conf"
    if code_vba.looks_like_vba(text):
        return "vba"
    if code_c.looks_like_c(text):
        return "c"
    if code_app.looks_like_app(text):
        return "app"
    if code_api.looks_like_api(text):
        return "api"
    if code_rules.looks_like_rules(text):
        return "rules"
    if code_sql.looks_like_sql(text):
        return "sql"
    if code_deps.looks_like_deps(text):
        return "deps"
    if code_spring.looks_like_settings(text) or re.search(r"<mapper\s+namespace=", text):
        return "java"
    if code_ci.is_jenkins(text):
        return "deploy"
    if code_conf.looks_like_conf(text):
        return "conf"
    if code_deploy.looks_like_deploy(text):
        return "deploy"
    if code_csharp.looks_like_csharp(text):
        return "cs"
    if code_ruby.looks_like_ruby(text):
        return "ruby"
    if code_laravel.looks_like_blade(text):
        return "php"
    if code_graphql.looks_like_graphql(text):
        return "graphql"
    if code_rust.looks_like_rust(text):
        return "rust"
    if code_ps.looks_like_ps(text):
        return "ps"
    if code_shell.looks_like_shell(text):
        return "shell"
    if code_swift.looks_like_swift(text):
        return "swift"
    if code_kotlin.looks_like_kotlin(text):
        return "kotlin"
    if code_front.looks_like_vue(text):
        return "js"
    if re.match(r"\s*(?:<!|<[a-zA-Z]|\{%|\{#)", text):
        return "html"
    if re.search(r"<\?(?:php|=)|\$_(?:GET|POST|REQUEST|COOKIE)\b", text):
        return "php"
    if re.search(r"^[ \t]*(?:package[ \t]+\w+[ \t]*$|func[ \t]*(?:\([^()\n]{1,100}\)[ \t]*)?\w*\(|[A-Za-z_]\w{0,60}(?:[ \t]*,[ \t]*\w{1,60}){0,3}[ \t]*:=[ \t]*\S)", text, re.M):
        return "go"
    if re.search(r"^[ \t]*(?:import\s+[\w.]+(?:\.\*)?;|package\s+[\w.]+;)|\b(?:public|private|protected)\s+(?:static\s+|final\s+)*[\w<>\[\]]+\s+\w+\s*[({=]"
                 r"|@(?:RequestParam|GetMapping|PostMapping)\b|^[ \t]*String\s+\w+\s*=", text, re.M):
        return "java"
    if re.search(r"\b(?:const|let|var)\s+[\w${\[]|=>|\brequire\s*\(|\bfunction\b\s*\w*\s*\(|\breq\.(?:body|query|params)\b|;\s*$", text, re.M):
        # 파이썬에도 `;`를 쓸 수 있으므로, 파이썬으로 읽히면 파이썬이다.
        try:
            ast.parse(textwrap.dedent(text))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return "js"
    return "python"


LONG_WORD = re.compile(r"(?<!\w)\w{1000,}")  # 코드에 통째로 넣은 그림이나 글꼴. 이름이 아니므로 앞부분만 남긴다.


def check_code(text: str, name: str = "붙여 넣은 코드", lang: str = "") -> Checked:
    text = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")
    size = len(text)
    text = LONG_WORD.sub(lambda m: m.group()[:200], text)
    lang = lang if lang in LANGS else SUFFIXES.get(suffix(name)) or guess_lang(text)
    if suffix(name) == ".application.yml" and code_ci.is_ansible(text):
        lang = "deploy"
    if lang == "deploy" and suffix(name) in (".yml", ".yaml") and code_api.looks_like_api(text):
        lang = "api"
    result = Checked(clean(name, 200), lang)
    if size > MAX_CODE:
        result.error = f"파일이 너무 큽니다({MAX_CODE // 1000}KB까지)."
        return result
    try:
        if lang == "python":
            text = textwrap.dedent(text)
            found = code_python.check(text)
        elif lang == "conf":
            found = code_conf.check(text)
        elif lang == "deploy":
            found = code_deploy.check(text, name.endswith((".tf", ".tfvars")))
        elif lang == "app":
            found = code_app.check(text, name)
        elif lang == "deps":
            found = code_deps.check(text)
        elif lang == "kotlin":
            found = code_kotlin.check(text)
        elif lang == "rules":
            found = code_rules.check(text)
        elif lang == "rust":
            found = code_rust.check(text)
        elif lang == "c":
            found = code_c.check(text)
        elif lang == "graphql":
            found = code_graphql.check(text)
        elif lang == "ps":
            found = code_ps.check(text)
        elif lang == "vba":
            found = code_vba.check(text)
        elif lang == "api":
            found = code_api.check(text)
        elif lang == "sql":
            found = code_sql.check(text)
        elif lang == "swift":
            found = code_swift.check(text)
        elif lang == "shell":
            found = code_shell.check(text)
        elif lang == "go":
            found = code_go.check(text)
        elif lang == "cs":
            found = code_csharp.check(text)
        elif lang == "ruby":
            found = code_ruby.check(text)
            if name.endswith(".erb"):
                code_template.add_found(found, code_template.find_js_in(text))
        elif lang == "html":
            found = code_template.check(text)
        elif lang == "java" and re.search(r"<mapper\s+namespace=", text):
            found = code_spring.check_mapper(text)
        elif lang == "java" and (suffix(name) in (".properties", ".application.yml") or code_spring.looks_like_settings(text)):
            found = code_spring.check_settings(text)
        elif lang == "php" and (name.lower().endswith(".blade.php") or code_laravel.looks_like_blade(text)):
            found = code_laravel.check_blade(text)
        else:
            whole = text
            if name.lower().endswith((".vue", ".svelte")) or lang == "js" and code_front.looks_like_vue(text):
                text = code_front.script_only(text)
            found = code_other.check(text, lang)
            if lang == "java":
                code_spring.add(text, found)
                code_kotlin.add_android(text, found)
            if lang == "php":
                code_laravel.add(text, found)
            if lang == "js":
                code_template.add_found(found, code_template.find_js(text))
                text = whole
                code_front.add(text, found, name)
                code_graphql.add_js(text, found)
    except SyntaxError as exc:
        result.error = f"{exc.lineno or 1}행을 파이썬 문법으로 읽지 못했습니다. 코드가 잘리지 않았는지, 언어가 맞는지 확인해 주세요."
        return result
    except (ValueError, RecursionError, MemoryError):
        result.error = "코드가 너무 복잡하거나 읽을 수 없는 글자가 있습니다."
        return result
    if lang in code_host.FROM:
        code_host.add_links(text, found)
    if lang in code_query.LANGS:
        code_query.add_queries(text, found)
    if lang in code_hook.LANGS:
        code_hook.add_hooks(text, found)
    if lang in code_guard.LANGS:
        code_guard.add_guards(text, found)
    if lang in code_race.LANGS:
        code_race.add_races(text, found)
    if lang in code_unzip.LANGS:
        code_unzip.add_unzips(text, found)
    if lang in code_clock.LANGS:
        code_clock.add_clocks(text, found)
    code_sshhost.add_hosts(text, found)
    code_passkey.add_passkeys(text, found)
    code_getchange.add_changes(text, lang, found)
    if lang in code_args.CALLS:
        code_args.add_args(text, found)
    if lang in code_electron.LANGS:
        code_electron.add_windows(text, found)
    if lang in code_ws.LANGS:
        code_ws.add_sockets(text, found)
    if lang in code_bcrypt.LANGS:
        code_bcrypt.add_joins(text, found)
    if lang in code_rawhttp.LANGS:
        code_rawhttp.add_raw(text, found)
    if lang in code_tagstrip.LANGS:
        code_tagstrip.add_strips(text, found)
    if lang in code_cookietext.LANGS:
        code_cookietext.add_cookietexts(text, found)
    if lang in code_anyhost.LANGS:
        code_anyhost.add_anyhosts(text, found)
    if lang in code_tmpname.LANGS:
        code_tmpname.add_tmpnames(text, found)
    if lang == "js":
        code_merge.add_merges(text, found)
    if lang in code_otp.LANGS:
        code_otp.add_otps(text, found)
    if lang in code_cipher.LANGS:
        code_cipher.add_ciphers(text, found)
    if lang in code_failopen.LANGS:
        code_failopen.add_fails(text, found)
    if lang in code_wholerow.LANGS:
        code_wholerow.add_rows(text, found)
    if lang in code_sessfix.LANGS:
        code_sessfix.add_sessions(text, found)
    if lang in code_fallback.LANGS:
        code_fallback.add_fallbacks(text, found)
    if lang in code_nolimit.LANGS:
        code_nolimit.add_limits(text, found)
    if lang in code_price.LANGS:
        code_price.add_prices(text, found)
    if lang in code_roomjoin.LANGS:
        code_roomjoin.add_roomjoin(text, found)
    if lang in code_linkact.LANGS:
        code_linkact.add_linkact(text, found)
    if lang in code_metrics.LANGS:
        code_metrics.add_metriclabel(text, found)
    if lang in code_swcache.LANGS:
        code_swcache.add_swcache(text, found)
    if lang in code_srcmap.LANGS:
        code_srcmap.add_srcmap(text, found)
    if lang in code_pwmail.LANGS:
        code_pwmail.add_pwmail(text, found)
    if lang in code_pushssrf.LANGS:
        code_pushssrf.add_pushssrf(text, found)
    if lang in code_clipsecret.LANGS:
        code_clipsecret.add_clipsecret(text, found)
    if lang in code_walletnonce.LANGS:
        code_walletnonce.add_walletnonce(text, found)
    if lang in code_tokenaud.LANGS:
        code_tokenaud.add_tokenaud(text, found)
    if lang in code_envdump.LANGS:
        code_envdump.add_envdump(text, found)
    if lang in code_codeback.LANGS:
        code_codeback.add_codeback(text, found)
    if lang in code_signed.LANGS:
        code_signed.add_signed(text, found)
    if lang in code_record.LANGS:
        code_record.add_records(text, found)
    if lang in code_pkgsign.LANGS:
        code_pkgsign.add_repos(text, found)
    if lang in code_pwlimit.LANGS:
        code_pwlimit.add_limits(text, found)
    if lang in code_tellwho.LANGS:
        code_tellwho.add_tells(text, found, lang)
    if lang in code_fetchrun.LANGS:
        code_fetchrun.add_runs(text, found, lang)
    if lang in code_docfill.LANGS:
        code_docfill.add_fills(text, found, lang)
    if lang in code_icsline.LANGS:
        code_icsline.add_lines(text, found, lang)
    if lang in code_hidecol.LANGS:
        code_hidecol.add_hides(text, found, lang)
    if lang in code_pdfhtml.LANGS:
        code_pdfhtml.add_pages(text, found, lang)
    if lang in code_openany.LANGS:
        code_openany.add_opens(text, found, lang)
    if lang in code_qr.LANGS:
        code_qr.add_services(text, found)
    if lang in code_firstpw.LANGS:
        code_firstpw.add_firsts(text, found)
    if lang in code_slowhash.LANGS:
        code_slowhash.add_slowhashes(text, found)
    if lang in code_unpack.LANGS:
        code_unpack.add_unpacks(text, found)
    if lang in code_domain.LANGS:
        code_domain.add_domain(text, found)
    if lang in code_csv.LANGS:
        code_csv.add_csv(text, found)
    if lang in code_glue.LANGS:
        code_glue.add_glued(text, found)
    if lang in code_word.LANGS:
        code_word.add_words(text, found)
    if lang in code_prefix.LANGS:
        code_prefix.add_prefixes(text, found)
    if lang in code_same.LANGS:
        code_same.add_sames(text, found)
    if lang in code_when.LANGS:
        code_when.add_whens(text, found)
    if lang in code_half.LANGS:
        code_half.add_half(text, found)
    if lang in code_number.LANGS:
        code_number.add_numbers(text, found)
    if lang in code_values.LANGS:
        code_values.add_values(text, found)
    if lang in code_gate.LANGS:
        code_gate.add_gates(text, found)
    if lang in code_ext.LANGS:
        code_ext.add_endings(text, found)
    if lang in code_frame.LANGS:
        code_frame.add_frames(text, found)
    if lang in code_urltoken.LANGS:
        code_urltoken.add_tokens(text, found)
    if lang in code_mime.LANGS:
        code_mime.add_kinds(text, found)
    if lang in code_shared.LANGS:
        code_shared.add_shared(text, found)
    if lang in code_origin.LANGS:
        code_origin.add_origins(text, found)
    if lang in code_logs.LANGS:
        code_logs.add_logs(text, found)
    found.found = {spot: issue for spot, issue in found.found.items() if issue.key != "sqli" or issue.severity == "높음" or not (only_command(found.rows[issue.line - 1][:3000]) or only_command("\n".join(found.rows[issue.line - 1:issue.line + 3])[:3000]))}
    found.add_secrets()
    if WORDS_FILE.search(name):
        found.found = {spot: issue for spot, issue in found.found.items() if issue.key != "secret" or KNOWN_KEY.search(found.rows[issue.line - 1][:5000])}
    if TEST_FILE.search(name):
        if lang == "ps":  # 시험 파일은 일부러 명령을 글로 만들고, 비밀번호를 지어낸다
            found.found = {spot: issue for spot, issue in found.found.items() if issue.key not in ("cmdi", "token", "tls")}
        for issue in found.found.values():
            if issue.key != "secret":
                issue.severity, issue.why = "낮음", issue.why + " 시험 파일이라 실제로 쓰이는 코드는 아닐 수 있습니다."
            elif not KNOWN_KEY.search(found.rows[issue.line - 1][:5000]):
                issue.severity, issue.why = "낮음", issue.why + " 시험 파일이라 지어낸 값일 수 있습니다."
    result.issues = sorted(found.found.values(), key=lambda p: (SEVERITY_ORDER.index(p.severity), p.line))
    if found.secrets:
        for issue in result.issues:
            issue.source = found.hide(issue.source)
    result.source = marked_source(text, result.issues, (), cover=found.hide)
    return result


def skipped(parts) -> bool:
    """설치한 라이브러리와 숨은 폴더 안의 파일인지."""
    return any(p.startswith(".") and p != ".github" or p.lower() in SKIP_FOLDERS for p in parts)


def is_code(name: str) -> bool:
    return suffix(name) in SUFFIXES and not name.endswith((".min.js", ".d.ts"))


def secret_note(name: str) -> str:
    return f"{clean(name)}: 비밀 값이 담기는 파일입니다. 저장소에 올라가지 않게 .gitignore에 적으세요. 내용은 읽지 않았습니다."


def read_zip(data: bytes) -> tuple[list[Checked], list[str]]:
    """압축을 디스크에 풀지 않고 메모리에서 정해진 크기까지만 읽는다. (문제가 있거나 못 읽은 파일, 알림)"""
    results, notes, seen, total = [], [], 0, 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            for info in box.infolist():
                path = PurePosixPath(info.filename.replace("\\", "/"))
                if info.is_dir() or skipped(path.parts[:-1]):
                    continue
                if SECRET_FILES.fullmatch(path.name):
                    notes.append(secret_note(str(path)))
                if not is_code(str(path)):
                    continue
                if seen >= MAX_ZIP_FILES or total >= MAX_ZIP_TOTAL:
                    notes.append(f"파일이 많아 앞의 {seen}개만 검사했습니다.")
                    break
                with box.open(info) as member:
                    code = member.read(MAX_CODE * 4 + 1)
                seen, total = seen + 1, total + len(code)
                result = check_code(code.decode("utf-8", "replace"), str(path))
                if result.issues or result.error:
                    results.append(result)
    except (zipfile.BadZipFile, zlib.error, struct.error, EOFError, OSError, NotImplementedError, RuntimeError, ValueError):  # RuntimeError: 암호
        raise ValueError("압축 파일을 읽을 수 없습니다. 깨졌거나 암호가 걸려 있는지 확인해 주세요.") from None
    if not seen:
        raise ValueError("압축 안에 검사할 코드 파일이 없습니다.")
    results.sort(key=lambda r: (SEVERITY_ORDER.index(r.issues[0].severity) if r.issues else 9, r.name))
    return results, [f"압축 안의 코드 파일 {seen}개를 검사했고, 문제가 있는 파일만 보여 줍니다.", *notes[:20]]


def find_files(root: Path):
    """폴더에서 코드 파일을 찾는다. 설치한 라이브러리와 숨은 폴더, 압축된 파일은 건너뛴다."""
    if root.is_file():
        yield root
        return
    for folder, folders, files in os.walk(root):
        folders[:] = sorted(f for f in folders if not skipped([f]))
        for name in sorted(files):
            if is_code(str(Path(folder, name))):
                yield Path(folder, name)


def as_text(results: list[Checked]) -> str:
    count = Counter(i.severity for r in results for i in r.issues)
    lines = ["서버 코드 검사 보고서", f"파일 {len(results)}개, " + ", ".join(f"{s} {count[s]}" for s in SEVERITY_ORDER), ""]
    for r in results:
        if not r.issues and not r.error:
            continue
        lines += [f"== {r.name} ({r.lang_name})", *([f"   {r.error}"] if r.error else []), ""]
        for number, i in enumerate(r.issues, 1):
            lines += [f"{number}. [{i.severity}] {i.title}", f"   위치: {r.name}:{i.line}", f"   코드: {i.source}",
                      f"   이유: {i.why}", f"   고치는 법: {i.fix}"]
            lines += ["   고친 코드: " + i.good.replace("\n", "\n              ")] if i.good else []
            lines.append("")
    if not count:
        lines.append("알려진 모양의 문제는 찾지 못했습니다.")
    lines.append("권한 확인을 빠뜨린 것처럼 코드의 뜻을 알아야 하는 문제는 거의 찾지 못합니다. 안전하다는 보증은 아닙니다.")
    return "\n".join(lines) + "\n"


def read_uploads(files, lang) -> tuple[list[Checked], list[str]]:
    results, notes = [], []
    for f in files[:MAX_UPLOADS]:
        if f.filename.lower().endswith(".zip"):
            found, said = read_zip(f.read())
            results += found
            notes += said
        else:
            results.append(check_code(f.read(MAX_CODE * 4).decode("utf-8", "replace"), f.filename, lang))
    return results, notes


def by_kind(results):
    """같은 문제끼리 모은 차례. [(제목, 가장 높은 심각도, [(파일, 줄, 화면에서의 자리, 심각도)])]"""
    kinds = {}
    for r_at, r in enumerate(results, 1):
        for i_at, i in enumerate(r.issues, 1):
            kinds.setdefault(i.title, []).append((r.name, i.line, f"f{r_at}-{i_at}", i.severity))
    rows = [(title, min((s for *_, s in spots), key=SEVERITY_ORDER.index), spots) for title, spots in kinds.items()]
    return sorted(rows, key=lambda row: (SEVERITY_ORDER.index(row[1]), -len(row[2])))


def register(app):
    from lab import code_practice, code_quiz  # 두 문제집이 이 파일을 쓰므로 여기서 부른다

    @app.route("/code", methods=["GET", "POST"])
    def code_checker():
        text, lang = request.form.get("code") or request.form.get("text", ""), request.form.get("lang", "")
        sample = request.form.get("sample", "")
        results, notes, error = [], [], None
        if request.method == "POST":
            files = [f for f in request.files.getlist("files") + request.files.getlist("file") if f.filename]
            if sample in SAMPLES:
                results = [check_code(SAMPLES[sample], "예제", sample)]
            elif files:
                try:
                    results, notes = read_uploads(files, lang)
                except ValueError as exc:
                    error = str(exc)
            elif text.strip():
                results = [check_code(text, lang=lang)]
            else:
                error = "검사할 코드를 붙여 넣거나 파일을 골라 주세요."
        if results and request.form.get("format") == "txt":
            return Response(as_text(results), content_type="text/plain; charset=utf-8", headers={
                "Content-Disposition": "attachment; filename=code-report.txt"})
        if results and request.form.get("format") == "html":
            items = [{"severity": i.severity, "title": i.title, "why": i.why, "fix": i.fix, "good": i.good,
                      "place": f"{r.name} {i.line}행", "source": i.source} for r in results for i in r.issues]
            return Response(render_template(
                "report_print.html", heading="서버 코드 검사 보고서", items=items,
                notes=[f"{r.name}: {r.error}" for r in results if r.error], about=f"파일 {len(results)}개"),
                headers={"Content-Disposition": "attachment; filename=code-report.html"})
        count = Counter(i.severity for r in results for i in r.issues)
        return render_template("code_check.html", results=results, notes=notes, error=error, langs=LANGS, groups=[(title, [list(SAMPLES)[n] for n in spots]) for title, spots in grouped(SAMPLES)], topics=TOPICS,
                               kinds=by_kind(results), cards=HELP, tests=TESTS, node_tests=NODE_TESTS, reportable=REPORTABLE, quizzes=len(code_quiz.PUZZLES), tasks=len(code_practice.TASKS),
                               counts=[(s, count[s]) for s in SEVERITY_ORDER], total=sum(count.values()))


LEVELS = {"high": "높음", "medium": "중간", "low": "낮음"}


def as_rows(results) -> list[dict]:
    """JSON으로 적을 문제 목록. 비밀 값은 화면에서처럼 가려져 있다."""
    return [{"file": r.name.replace("\\", "/"), "line": i.line, "severity": i.severity, "key": i.key, "title": i.title, "source": i.source, "why": i.why, "fix": i.fix}
            for r in results for i in r.issues]


def without_known(results, path):
    """지난번 JSON에 있던 문제를 뺀다. 줄 번호는 밀릴 수 있어 파일, 종류, 줄의 글로 견준다."""
    rows = json.loads(Path(path).read_text(encoding="utf-8"))
    known = Counter((row["file"], row["key"], row["source"]) for row in rows)
    for r in results:
        fresh = []
        for i in sorted(r.issues, key=lambda i: i.line):
            mark = (r.name.replace("\\", "/"), i.key, i.source)
            if known[mark] > 0:
                known[mark] -= 1
            else:
                fresh.append(i)
        r.issues = sorted(fresh, key=lambda i: (SEVERITY_ORDER.index(i.severity), i.line))


def main(argv=None) -> int:
    kinds = ".py .js .ts .tsx .vue .php .java .kt .swift .sh .sql .ps1 .rs .c .cpp .graphql .rules .go .rb .erb .html .conf .yml, Dockerfile"
    parser = argparse.ArgumentParser(prog="python -m lab.code_check", description="서버 코드 검사")
    parser.add_argument("path", nargs="+", help=f"검사할 코드 파일이나 폴더({kinds})")
    parser.add_argument("--out", help="보고서를 저장할 텍스트 파일")
    parser.add_argument("--json", metavar="파일", help="찾은 문제를 JSON으로 저장할 파일(-이면 화면에)")
    parser.add_argument("--baseline", metavar="파일", help="지난번에 --json으로 저장한 파일. 거기 있던 문제는 빼고 새로 생긴 것만 보여 준다")
    parser.add_argument("--fail-on", choices=[*SEVERITY_ORDER, *LEVELS], help="이 심각도 이상의 문제가 있으면 2로 끝낸다(커밋 전 확인용)")
    args = parser.parse_args(argv)
    results = []
    for root in map(Path, args.path):
        if not root.exists():
            print(f"파일이나 폴더가 없습니다: {root}", file=sys.stderr)
            return 1
        if len(args.path) > 1 and root.is_file() and not is_code(str(root)):
            continue  # 바뀐 파일을 모두 넘겨받았을 때 그림이나 문서는 건너뛴다
        for path in find_files(root):
            if len(results) >= MAX_FILES:
                print(f"파일이 많아 {MAX_FILES}개까지만 검사했습니다.", file=sys.stderr)
                break
            try:
                with open(path, "rb") as file:
                    text = file.read(MAX_CODE * 4).decode("utf-8", "replace")
            except OSError as exc:
                print(f"{path}: 읽지 못했습니다. {exc}", file=sys.stderr)
                continue
            results.append(check_code(text, str(path if root.is_file() else path.relative_to(root))))
    if not results and len(args.path) == 1:
        print(f"검사할 코드 파일이 없습니다({kinds}).", file=sys.stderr)
        return 1
    if args.baseline:
        try:
            without_known(results, args.baseline)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"지난번 결과를 읽지 못했습니다: {args.baseline} ({type(exc).__name__})", file=sys.stderr)
            return 1
    sys.stdout.reconfigure(errors="replace")  # 한글 Windows 콘솔에 없는 글자 대비
    if args.out:
        Path(args.out).write_text(as_text(results), encoding="utf-8")
        print(f"보고서를 저장했습니다: {args.out}")
    if args.json:
        text = json.dumps(as_rows(results), ensure_ascii=False, indent=1) + "\n"
        if args.json == "-":
            print(text, end="")
        else:
            Path(args.json).write_text(text, encoding="utf-8")
            print(f"JSON을 저장했습니다: {args.json}")
    if not args.out and not args.json:
        print(as_text(results))
    worst = LEVELS.get(args.fail_on, args.fail_on)
    return 2 if worst and any(SEVERITY_ORDER.index(i.severity) <= SEVERITY_ORDER.index(worst) for r in results for i in r.issues) else 0


if __name__ == "__main__":
    sys.exit(main())
