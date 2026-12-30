"""취약한 줄 찾기: 짧은 서버 코드를 읽고 문제가 되는 줄을 고른다. 답과 해설은 서버 코드 검사가 만든다."""

from dataclasses import dataclass

from flask import abort, render_template, request

from lab.code_check import LANGS, check_code, grouped
from lab.deep import TOPICS


@dataclass(frozen=True)
class Puzzle:
    title: str
    lang: str
    code: str
    hint: str
    trap: str  # 헷갈리기 쉬운 다른 줄이 왜 괜찮은지


PUZZLES = [
    Puzzle("주문 찾기", "python", '''@app.get("/orders")
def orders():
    user_id = session["user_id"]
    word = request.args.get("word", "")
    mine = db.execute("SELECT * FROM orders WHERE user_id = ?", (user_id,))
    found = db.execute(f"SELECT * FROM orders WHERE memo LIKE '%{word}%'")
    return render_template("orders.html", mine=mine, found=found, word=word)
''', "두 SQL이 값을 넣는 방법을 비교해 보세요.",
           "5행은 `?` 자리로 값을 따로 넘깁니다. 7행은 템플릿이 자동으로 이스케이프합니다."),
    Puzzle("정렬 순서 고르기", "python", '''@app.get("/products")
def products():
    page = int(request.args.get("page", 1))
    order = request.args.get("order", "name")
    way = request.args.get("way", "ASC")
    if order not in ("name", "price"):
        abort(400)
    start = (page - 1) * 20
    return db.execute(f"SELECT * FROM products ORDER BY {order} {way} LIMIT 20 OFFSET {start}").fetchall()
''', "SQL에 들어가는 값 세 개가 각각 어떤 확인을 거쳤는지 따라가 보세요.",
           "`order`는 허용 목록으로, `page`는 `int`로 확인했습니다. `way`만 아무 확인 없이 SQL에 들어갑니다. "
           "`ASC`와 `DESC` 가운데서만 고르게 해야 합니다."),
    Puzzle("서버 상태 확인", "python", '''@app.post("/admin/ping")
def ping():
    host = request.form["host"].strip()
    count = min(int(request.form["count"]), 5)
    subprocess.run(["ping", "-c", str(count), "127.0.0.1"])
    result = subprocess.run(f"ping -c {count} {host}", shell=True, capture_output=True)
    app.logger.info("ping %s", count)
    return {"ok": result.returncode == 0}
''', "`;`를 넣었을 때 셸이 해석하는 줄은 어디일까요?",
           "5행은 셸을 거치지 않고 인자를 목록으로 넘깁니다. `.strip()`은 앞뒤 빈칸만 지워서 막는 효과가 없습니다."),
    Puzzle("첨부 파일 받기", "python", '''@app.get("/files")
def files():
    name = request.args["name"]
    kind = request.args.get("kind", "doc")
    folder = {"doc": "docs", "img": "images"}.get(kind, "docs")
    if name.endswith(".txt"):
        return send_from_directory(folder, name)
    return send_file(os.path.join("files", folder, name))
''', "`../../config.py`를 넣으면 어느 줄이 막고 어느 줄이 그냥 열까요?",
           "7행의 `send_from_directory`는 폴더 밖으로 나가는 이름을 거부합니다. `kind`는 정해진 폴더 이름으로만 바뀝니다."),
    Puzzle("비밀번호 재설정", "python", '''def make_reset_link(user):
    color = random.choice(["red", "blue"])
    token = "".join(random.choice("0123456789abcdef") for _ in range(32))
    save_token(user.id, generate_password_hash(token), expires=900)
    return url_for("reset", token=token, color=color, _external=True)
''', "길이가 길다고 추측하기 어려운 것은 아닙니다.",
           "2행도 같은 함수를 쓰지만 색은 비밀이 아닙니다. 토큰은 `secrets.token_urlsafe(32)`로 만들어야 합니다."),
    Puzzle("로그인 뒤 이동", "js", '''app.post("/login", async (req, res) => {
  const { id, pw } = req.body;
  const user = await User.findOne({ id: String(id) });
  if (!user || !(await bcrypt.compare(String(pw), user.hash))) return res.status(401).end();
  req.session.regenerate(() => {
    req.session.userId = user.id;
    if (req.query.tab) return res.redirect("/home#" + encodeURIComponent(req.query.tab));
    res.redirect(req.query.next || "/");
  });
});
''', "사용자가 이동할 곳을 통째로 정하는 줄을 찾으세요.",
           "7행은 `/home`으로 시작이 고정되어 있어 사이트 밖으로 나가지 못합니다. 3행은 `String()`으로 객체를 막습니다."),
    Puzzle("검색 결과 보여 주기", "js", '''app.get("/search", async (req, res) => {
  const q = req.query.q || "";
  const limit = Math.min(parseInt(req.query.limit, 10) || 20, 100);
  const rows = await db.query("SELECT name FROM products WHERE name LIKE ? LIMIT ?", [`%${q}%`, limit]);
  if (!rows.length) return res.send(`<p>'${q}' 결과가 없습니다.</p>`);
  res.render("search", { q, rows });
});
''', "결과가 없을 때 무슨 일이 일어나는지 보세요.",
           "4행은 값을 `?`로 넘깁니다. 6행의 템플릿은 자동으로 이스케이프하지만, 5행은 HTML을 직접 만듭니다."),
    Puzzle("프로필 바꾸기", "js", '''app.put("/me", login, async (req, res) => {
  const { nickname, bio } = req.body;
  if (String(nickname).length > 20) return res.status(400).end();
  await Log.create({ userId: req.user.id, action: "profile" });
  await req.user.update(req.body);
  res.json({ nickname, bio });
});
''', "요청에 `role`을 끼워 넣으면 어떻게 될까요?",
           "2행에서 항목을 골라 두었지만 저장할 때 쓰지 않았습니다. `update({ nickname, bio })`로 바꿔야 합니다."),
    Puzzle("방명록", "php", '''<?php
$page = (int)($_GET["page"] ?? 1);
$name = $_GET["name"] ?? "손님";
$rows = $pdo->query("SELECT * FROM guest LIMIT 10 OFFSET " . ($page * 10));
echo "<h1>" . htmlspecialchars($name) . "님, 어서 오세요</h1>";
echo "<a href='?name=" . $name . "&page=" . ($page + 1) . "'>다음</a>";
''', "같은 값이 두 번 나옵니다. 둘 다 처리했나요?",
           "5행은 `htmlspecialchars`로 처리했지만 6행은 잊었습니다. 4행의 `$page`는 숫자로 바꾼 값입니다."),
    Puzzle("회원 조회", "java", '''@GetMapping("/member")
public String member(@RequestParam String name, @RequestParam int age) throws SQLException {
    PreparedStatement count = conn.prepareStatement("SELECT COUNT(*) FROM member WHERE name = ?");
    count.setString(1, name);
    PreparedStatement list = conn.prepareStatement("SELECT * FROM member WHERE name = '" + name + "'");
    return show(count.executeQuery(), list.executeQuery());
}
''', "`PreparedStatement`를 쓰기만 하면 안전할까요?",
           "3행은 `?`로 값을 넘기지만, 5행은 `PreparedStatement`에 이미 값을 이어 붙인 문장을 넣었습니다."),
    Puzzle("그림 폴더 연결하기", "conf", '''location /css/ {
    alias /var/www/shop/css/;
}
location /img {
    alias /var/www/shop/img/;
}
location /docs {
    alias /var/www/shop/docs;
}
''', "`/img../`로 시작하는 주소를 보내면 어떤 파일 경로가 만들어질까요?",
           "1행은 두 줄 모두 빗금으로 끝나고, 7행은 두 줄 모두 빗금이 없어 짝이 맞습니다. 4행만 짝이 맞지 않아 `/var/www/shop/img/../`가 열립니다."),
    Puzzle("이슈에 자동으로 답하기", "deploy", '''on: issues
permissions:
  issues: write
jobs:
  reply:
    runs-on: ubuntu-latest
    steps:
      - run: echo "번호 ${{ github.event.issue.number }}"
      - run: echo "제목 ${{ github.event.issue.title }}"
      - run: echo "내용 $BODY"
        env:
          BODY: ${{ github.event.issue.body }}
''', "이슈를 쓰는 사람이 마음대로 정할 수 있는 값은 무엇이고, 그 값이 어디에 놓이나요?",
           "8행의 번호는 GitHub이 정하는 숫자입니다. 10행은 사용자가 쓴 글이지만 환경 변수로 넘겨서 셸이 명령으로 읽지 않습니다."),
    Puzzle("데이터베이스 띄우기", "deploy", '''services:
  web:
    image: shop:2.1
    ports:
      - "80:8000"
  db:
    image: postgres:17
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    ports:
      - "5432:5432"
  cache:
    image: redis:8
    ports:
      - "127.0.0.1:6379:6379"
''', "포트를 연 줄 세 개가 각각 누구에게 열리는지 보세요.",
           "5행은 손님이 들어올 웹 사이트라 열어야 합니다. 15행은 `127.0.0.1`이 붙어 이 컴퓨터에서만 닿습니다. 11행은 같은 네트워크의 누구나 데이터베이스에 닿습니다."),
    Puzzle("사진 보여 주기", "go", '''func photo(w http.ResponseWriter, r *http.Request) {
	size := sizes[r.FormValue("size")]
	name := r.FormValue("name")
	id, err := strconv.Atoi(r.FormValue("id"))
	if err != nil {
		http.Error(w, "번호가 잘못되었습니다.", http.StatusBadRequest)
		return
	}
	log.Printf("photo %d %s", id, size)
	db.Exec("UPDATE photos SET views = views + 1 WHERE id = ?", id)
	http.ServeFile(w, r, filepath.Join("photos", size, filepath.Clean(name)))
}
''', "`filepath.Clean`은 경로를 짧게 정리할 뿐입니다. `../../app.env`를 넣으면 무엇이 남을까요?",
           "2행의 `size`는 미리 적어 둔 목록에서 꺼낸 값입니다. 4행의 `id`는 숫자로 바꿨고 10행은 `?`로 넘깁니다. 11행의 `name`은 `filepath.Clean`을 거쳐도 `../`로 시작할 수 있습니다."),
    Puzzle("주문 찾아보기", "cs", '''[HttpGet("/orders")]
public async Task<IActionResult> Orders(string word, string sort, int page = 1)
{
    var order = sort == "price" ? "Price" : "CreatedAt";
    var me = User.FindFirstValue(ClaimTypes.NameIdentifier);
    var start = (page - 1) * 20;
    var mine = await db.Orders.FromSqlInterpolated($"SELECT * FROM Orders WHERE UserId = {me}").CountAsync();
    var rows = await db.Orders
        .FromSqlRaw($"SELECT * FROM Orders WHERE UserId = {{0}} AND Memo LIKE '%{word}%' ORDER BY {order}", me)
        .Skip(start).Take(20).ToListAsync();
    logger.LogInformation("{Count} orders", rows.Count);
    return View(new OrderList(mine, rows, word));
}
''', "글 앞에 `$`가 붙은 SQL이 두 개입니다. 받는 함수의 이름을 비교해 보세요.",
           "7행의 `FromSqlInterpolated`는 `{me}`를 글에 끼워 넣지 않고 매개변수로 바꿉니다. `FromSqlRaw`는 다 만들어진 글을 그대로 받으므로 `{word}`가 SQL이 됩니다. `{order}`는 4행에서 고른 두 값 가운데 하나이고, `{{0}}`은 `me`를 따로 넘기는 자리입니다."),
    Puzzle("문자 받지 않기", "ruby", '''class BlockedController < ApplicationController
  def create
    phone = params[:phone].to_s
    mail = params[:mail].to_s
    return head :bad_request unless mail =~ /\\A[^@\\s]+@[^@\\s]+\\z/
    return head :bad_request unless phone =~ /^01\\d{8,9}$/
    File.open("blocked.txt", "a") { |file| file.puts(phone) }
    Member.where("mail = ?", mail).update_all(blocked: true)
    redirect_to blocked_path, notice: "#{phone}로는 보내지 않습니다."
  end
end
''', "두 정규식의 처음과 끝을 비교해 보세요. 전화번호 뒤에 줄바꿈과 다른 번호를 붙여 보내면 어떻게 될까요?",
           "5행은 `\\A`와 `\\z`로 글 전체를 봅니다. 6행의 `^`와 `$`는 한 줄만 보므로 `01012345678`, 줄바꿈, 다른 사람의 번호를 이어 보내면 통과하고, 7행에서 목록에 두 줄이 들어갑니다. 8행은 `?`로 값을 넘기고, 9행의 알림은 화면에서 이스케이프됩니다."),
    Puzzle("주문 골라 보기", "php", '''class OrderController extends Controller
{
    public function index(Request $request)
    {
        $request->validate(['size' => 'required|integer|max:50', 'word' => 'required|string', 'sort' => 'required|in:price,created_at']);
        return $request->user()->orders()
            ->whereRaw('memo LIKE ?', ['%' . $request->word . '%'])
            ->orderByRaw($request->sort . ' desc')
            ->limit($request->size)->get();
    }

    public function count(Request $request)
    {
        $request->validate(['word' => 'required|string|max:50']);
        return DB::selectOne("SELECT COUNT(*) AS n FROM orders WHERE memo LIKE '%{$request->word}%'")->n;
    }
}
''', "검증 규칙마다 무엇을 막아 주는지 보세요. `string|max:50`은 따옴표를 막을까요?",
           "8행의 `sort`는 `in:`으로 두 값 가운데 하나만 통과하고, 9행의 `size`는 `integer`로 숫자만 통과합니다. 7행은 `?`로 값을 따로 넘깁니다. 15행의 `word`는 50자가 안 되는 글이면 무엇이든 통과하므로 `'`로 시작하는 SQL이 그대로 들어갑니다."),
    Puzzle("주문 끝낸 화면", "js", '''"use client";
import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";

const PAGES = { home: "/", orders: "/orders" };

export default function Done({ order }) {
  const params = useSearchParams();
  const [memo, setMemo] = useState(order.memo);

  useEffect(() => {
    const onMessage = (event) => {
      if (event.origin !== "https://pay.shop.example") return;
      setMemo(event.data.memo);
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, []);

  return (
    <main>
      <h1>{params.get("name")}님, 고맙습니다</h1>
      <p>{memo}</p>
      <div dangerouslySetInnerHTML={{ __html: order.gift }} />
      <a href={PAGES[params.get("next")] ?? "/"}>계속하기</a>
    </main>
  );
}
''', "React가 알아서 이스케이프하는 곳은 어디까지일까요? 이름부터 위험하다고 알려 주는 속성을 찾아보세요.",
           "24행은 선물 메시지를 이스케이프하지 않고 HTML로 넣습니다. 메시지에 `<img src=x onerror=...>`를 적어 선물하면 받는 사람의 화면에서 실행됩니다. 22행과 23행은 `{ }` 안이라 React가 글자로 바꿉니다. "
           "13행은 보낸 곳을 확인하고, 25행은 주소에서 온 값을 표에서 고르는 데만 씁니다."),
    Puzzle("주문 관리하기", "python", '''from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.html import format_html

SORTS = {"new": "-created", "price": "price"}


@login_required
def orders(request):
    word = request.GET.get("q", "")
    rows = request.user.order_set.filter(memo__contains=word)
    rows = rows.order_by(SORTS.get(request.GET.get("sort"), "-created"))
    title = format_html("<b>{}</b> 검색 결과", word)
    return render(request, "orders.html", {"orders": rows, "title": title})


@login_required
def cancel(request, order_id):
    order = get_object_or_404(Order, pk=order_id)
    order.cancel()
    return redirect("orders")
''', "`@login_required`가 확인하는 것과 확인하지 않는 것을 나눠 보세요.",
           "19행은 번호만으로 주문을 찾습니다. `@login_required`는 로그인했는지만 보므로, 로그인한 사람이면 남의 주문 번호를 넣어 취소할 수 있습니다. 11행은 `request.user`의 주문에서만 찾고, 12행은 정렬 기준을 표에서 고르고, "
           "13행의 `format_html`은 따로 넘긴 값을 이스케이프합니다."),
    Puzzle("적립금 내역", "go", '''package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

var sorts = map[string]string{"new": "created_at DESC", "big": "amount DESC"}

func points(c *gin.Context) {
	order, ok := sorts[c.Query("sort")]
	if !ok {
		order = "created_at DESC"
	}
	var rows []Point
	db.Where("user_id = ? AND memo LIKE ?", c.GetInt("userID"), "%"+c.Query("q")+"%").Order(order).Find(&rows)
	c.HTML(http.StatusOK, "points.html", gin.H{"rows": rows, "word": c.Query("q")})
}

func export(c *gin.Context) {
	name := c.Param("name")
	c.Header("Content-Disposition", "attachment")
	c.File("exports/" + name)
}

func back(c *gin.Context) {
	c.Redirect(http.StatusFound, "/points?page="+c.Query("page"))
}
''', "받은 값이 SQL, 화면, 파일, 주소 가운데 어디에 어떻게 들어가는지 하나씩 따라가 보세요.",
           "24행은 받은 이름을 폴더 뒤에 그대로 붙여 파일을 보냅니다. `..%2Fconfig.yaml`처럼 적으면 폴더 밖의 파일이 나갈 수 있습니다. `filepath.IsLocal`로 확인하거나 `filepath.Base`로 이름만 남깁니다. 17행은 `?`로 값을 따로 넘기고 정렬은 표에서 고릅니다. "
           "18행의 템플릿은 값을 이스케이프하고, 28행은 `/points`로 시작이 정해져 다른 사이트로 가지 않습니다."),
    Puzzle("알림에서 연 화면", "kotlin", '''package com.example.shop

import android.content.Intent
import android.os.Bundle
import android.util.Log
import androidx.appcompat.app.AppCompatActivity

class NoticeActivity : AppCompatActivity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        Log.d("notice", "로그인함: ${session.accessToken != null}")
        val word = intent.getStringExtra("word").orEmpty()
        val rows = db.rawQuery("SELECT title FROM notice WHERE title LIKE ?", arrayOf("%$word%"))
        list.show(rows)
        openGuide()
        openEvent()
    }

    private fun openGuide() {
        val page = intent.data ?: return
        if (page.scheme == "https" && page.host == "shop.example") guide.loadUrl(page.toString())
    }

    private fun openEvent() {
        val event = intent.getStringExtra("event") ?: return
        banner.loadUrl(event)
    }
}
''', "이 화면은 다른 앱도 열 수 있습니다. 다른 앱이 정한 값이 어디까지 가는지 보세요.",
           "26행은 다른 앱이 준 주소를 확인 없이 앱 안에서 엽니다. 주소 칸이 없는 화면이라 가짜 로그인 화면이 떠도 알아보기 어렵습니다. 21행처럼 `https`인지, 우리 사이트의 이름과 똑같은지 본 뒤에 엽니다. "
           "13행은 `?`로 값을 따로 넘기고, 11행은 토큰이 있는지만 적습니다."),
    Puzzle("로그인 보관함", "swift", r'''import Foundation
import Security

enum Vault {
    static func save(token: String, for user: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: user,
            kSecValueData as String: Data(token.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
        ]
        SecItemAdd(query as CFDictionary, nil)
        UserDefaults.standard.set(true, forKey: "hasToken")
        print("저장함: \(token.count)글자")
    }

    static func memo(title: String) throws -> [Memo] {
        try db.fetchAll("SELECT * FROM memo WHERE title = ?", [title])
    }
}
''', "토큰은 키체인에 넣었습니다. 언제 꺼낼 수 있게 했는지 보세요.",
           "10행은 휴대전화가 잠겨 있어도 토큰을 읽게 합니다. `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`로 바꾸면 잠금을 푼 동안에만, 이 기기에서만 읽힙니다. "
           "13행은 토큰이 있는지만, 14행은 길이만 남깁니다. 18행은 `?`로 값을 따로 넘깁니다."),
    Puzzle("동네 장터의 행 보안", "sql", r'''create table public.items (id bigint primary key, seller uuid references auth.users, title text, price int);
alter table public.items enable row level security;

create policy "누구나 구경한다" on public.items
  for select using (true);
create policy "내 이름으로 올린다" on public.items
  for insert to authenticated with check ((select auth.uid()) = seller);
create policy "판매자가 고친다" on public.items
  for update to authenticated
  using ((select auth.uid()) is not null);
create policy "내 물건만 내린다" on public.items
  for delete to authenticated using ((select auth.uid()) = seller);

create function public.search_items(word text) returns setof public.items
language sql stable
as $$ select * from public.items where title ilike '%' || word || '%' $$;
''', "정책의 이름이 아니라 괄호 안의 조건을 읽어 보세요.",
           "10행은 로그인했는지만 봅니다. 이름은 '판매자가 고친다'이지만 회원이면 누구나 남의 물건 값을 1원으로 바꿀 수 있습니다. `(select auth.uid()) = seller`로 비교합니다. "
           "5행은 모두에게 보여 주려는 목록이라 괜찮습니다. 16행의 `||`는 글자를 이어 찾을 말을 만들 뿐, SQL 문장을 만들어 실행하지 않습니다."),
    Puzzle("병합 요청을 시험하는 작업", "deploy", r'''stages: [test, deploy]

test:
  stage: test
  image: node:22.11
  script:
    - npm ci
    - echo "$CI_MERGE_REQUEST_TITLE" >> build.txt
    - test -n "$DEPLOY_HOST"
    - eval "npm test -- --label=$CI_COMMIT_REF_NAME"

deploy:
  stage: deploy
  image: alpine:3.21
  rules:
    - if: $CI_COMMIT_BRANCH == "main"
  script:
    - ssh deploy@"$DEPLOY_HOST" "deploy $CI_COMMIT_SHORT_SHA"
''', "GitLab CI의 `$이름`은 셸의 환경 변수입니다. 값이 명령으로 다시 읽히는 곳을 찾으세요.",
           "10행의 `eval`은 값을 끼워 넣은 글을 한 번 더 명령으로 읽습니다. 브랜치 이름에는 빈칸은 못 쓰지만 `;`, `$`, `|`는 쓸 수 있어 명령이 실행됩니다. `eval`을 빼고 `npm test -- --label=\"$CI_COMMIT_REF_NAME\"`로 적습니다. "
           "8행은 제목에 무엇이 있든 셸이 값으로만 넣습니다. Jenkinsfile의 큰따옴표였다면 위험합니다. 18행의 값은 GitLab이 만든 16진수뿐입니다."),
    Puzzle("서비스를 다루는 스크립트", "ps", r'''param(
    [ValidateSet("start", "stop")]
    [string]$Action,
    [string]$Service,
    [int]$Wait = 5
)
$credential = Get-Secret -Name shop-admin

if ($Action -eq "start") {
    Start-Service -Name $Service
}
Invoke-Expression "Start-Sleep $Wait"
Invoke-Expression "Get-Service $Service | Format-List"

$log = "C:\shop\logs\$(Get-Date -Format yyyyMMdd).txt"
"$Action $Service" | Out-File $log -Append
''', "`Invoke-Expression`은 두 번 나옵니다. 끼워 넣는 값이 무엇일 수 있는지 `param`에서 보세요.",
           "13행은 서비스의 이름을 끼워 넣은 글을 명령으로 읽습니다. 이름에 `x; Remove-LocalUser admin`처럼 적으면 뒤의 명령까지 실행됩니다. `Get-Service -Name $Service | Format-List`로 적으면 됩니다. "
           "12행의 `$Wait`는 숫자만 들어갈 수 있습니다. 10행은 값을 인자로 따로 넘깁니다."),
    Puzzle("책을 찾는 서버", "rust", r'''use axum::{extract::{Path, Query, State}, Json};

#[derive(Deserialize)]
struct Search { word: String, sort: String, page: i64 }

async fn books(State(db): State<PgPool>, Query(q): Query<Search>) -> Result<Json<Vec<Book>>, AppError> {
    let sort = match q.sort.as_str() { "price" => "price", _ => "title" };
    let sql = format!("SELECT * FROM books WHERE title = $1 ORDER BY {sort} OFFSET {}", q.page);
    let found = sqlx::query_as(&sql).bind(&q.word).fetch_all(&db).await?;
    Ok(Json(found))
}

async fn cover(Path((id, size)): Path<(i64, String)>) -> Result<Vec<u8>, AppError> {
    let path = format!("covers/{size}/{id}.png");
    Ok(tokio::fs::read(path).await?)
}
''', "`format!`에 들어가는 값마다, 어떤 글자가 올 수 있는지 따져 보세요.",
           "15행이 여는 파일의 이름에는 주소에서 온 `size`가 그대로 들어갑니다. `../../private`처럼 적으면 다른 폴더의 파일이 열립니다. 주소에서 `/`는 `%2F`로 적으면 한 칸 안에 들어갑니다. `match`로 `small`과 `large`만 받습니다. "
           "8행은 `sort`를 두 이름 가운데서 고르고, `page`는 숫자이며, 찾을 말은 `bind`로 따로 넘깁니다."),
    Puzzle("방 이름을 받는 서버", "c", r'''#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#define ROOM 32

int join_room(int client, char *reply, size_t size) {
    char line[256], room[ROOM], owner[ROOM];
    ssize_t got = recv(client, line, sizeof line - 1, 0);
    if (got <= 0) return -1;
    line[got] = '\0';

    char *slash = strchr(line, '/');
    if (!slash) return -1;
    *slash = '\0';
    if (strlen(line) >= sizeof room) return -1;
    strcpy(room, line);
    strcpy(owner, slash + 1);
    snprintf(reply, size, "%s: %s", room, owner);
    return 0;
}
''', "`strcpy`는 두 번 나옵니다. 베끼기 전에 길이를 본 것은 어느 쪽인지 보세요.",
           "18행은 `/` 뒤의 글을 32칸짜리 자리에 베끼는데, 길이를 보지 않습니다. 손님이 200자를 보내면 옆의 메모리를 덮어씁니다. "
           "17행은 바로 윗줄에서 길이를 확인했습니다. 9행은 받을 수 있는 크기를 한 칸 남겨 정했고, 19행은 `size`를 넘지 않게 씁니다."),
    Puzzle("수업 게시판의 스키마", "graphql", '''type Query {
  me: Student @auth
  notices: [Notice!]!
  classmates(first: Int = 30): [Student!]! @auth
}

type Notice {
  id: ID!
  title: String!
  passwordRequired: Boolean!
}

type Student {
  id: ID!
  name: String!
  lastLoginAt: String
  passwordHash: String
  passwordChangedAt: String
}

type Mutation {
  login(name: String!, password: String!): String
  rename(name: String!): Student @auth
}
''', "`password`가 들어간 이름이 여러 개입니다. 그 자리에서 무엇이 나오는지 보세요.",
           "17행은 같은 반 학생을 보다가 비밀번호의 해시까지 물어볼 수 있게 합니다. 해시가 나가면 자기 컴퓨터에서 비밀번호를 맞혀 볼 수 있습니다. "
           "10행은 참과 거짓, 18행은 날짜만 나옵니다. 22행의 비밀번호는 응답이 아니라 보내는 값입니다."),
    Puzzle("병원 예약의 설명서", "api", '''openapi: 3.1.0
info: { title: 병원 예약, version: "1.0" }
servers:
  - url: https://api.clinic.example/v1
paths:
  /login:
    post:
      responses: { "200": { description: 토큰 } }
  /doctors:
    get:
      responses: { "200": { description: 의사 목록 } }
  /bookings:
    get:
      security: [{ login: [] }]
      responses: { "200": { description: 내 예약 } }
  /bookings/{id}:
    delete:
      responses: { "204": { description: 취소 } }
  /me:
    put:
      security: [{ login: [] }]
      responses: { "200": { description: 바꾼 정보 } }
components:
  securitySchemes:
    login: { type: http, scheme: bearer }
''', "`security`가 적히지 않은 기능은 로그인 없이 부를 수 있습니다. 그래도 되는 것과 안 되는 것을 나눠 보세요.",
           "17행의 예약 취소에 로그인이 빠졌습니다. 번호만 알면 남의 예약을 지울 수 있습니다. 7행의 로그인과 10행의 의사 목록은 누구나 써야 합니다."),
    Puzzle("독서 모임의 규칙", "rules", '''rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /books/{bookId} {
      allow read: if true;
      allow write: if request.auth.token.admin == true;
    }
    match /notes/{userId}/items/{noteId} {
      allow read, write: if request.auth.uid == userId;
    }
    match /reviews/{reviewId} {
      allow read: if true;
      allow create: if request.auth.uid == request.resource.data.writer;
      allow update, delete: if request.auth != null;
    }
  }
}
''', "누가 쓴 것인지까지 보는 줄과, 로그인했는지만 보는 줄을 나눠 보세요.",
           "14행은 로그인만 하면 남의 감상문도 고치고 지울 수 있습니다. `resource.data.writer`가 나인지 봐야 합니다. 5행과 12행은 누구나 봐도 되는 책과 감상문입니다. 6행의 `token.admin`은 서버만 줄 수 있는 표시입니다."),
    Puzzle("댓글이 보이는 화면", "html", '''<h1>{{ post.title }}</h1>
<article>{{ post.body }}</article>
<ul>
  {% for c in comments %}
  <li id="c{{ c.id }}">
    <a href="/users/{{ c.user_id }}">{{ c.name }}</a>
    <p>{{ c.text|safe }}</p>
  </li>
  {% endfor %}
</ul>
<form method="post" action="/comments">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <input name="text" value="{{ draft }}" maxlength="300">
  <button>쓰기</button>
</form>
<script>const post = {{ post_info|tojson }};</script>
''', "`{{ }}`는 스스로 이스케이프합니다. 그 일을 하지 않게 한 곳을 찾으세요.",
           "7행의 `safe`는 이스케이프하지 말라는 뜻입니다. 댓글에 적은 `<script>`가 보는 사람마다 실행됩니다. 13행은 따옴표로 감쌌고, 16행의 `tojson`은 스크립트 안에 넣어도 되게 바꿔 줍니다."),
    Puzzle("일기 앱의 매니페스트", "app", '''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.diary">
  <uses-permission android:name="android.permission.INTERNET" />
  <application
      android:label="일기"
      android:allowBackup="false"
      android:usesCleartextTraffic="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
    <activity android:name=".LockActivity" android:exported="false" />
    <provider android:name=".PhotoProvider" android:authorities="com.example.diary.photo" android:exported="false" />
    <provider android:name=".DiaryProvider" android:authorities="com.example.diary.pages" android:exported="true" />
  </application>
</manifest>
''', "`exported`가 `true`인 두 곳을 견주어 보세요. 다른 앱이 불러야 하는 것은 어느 쪽일까요?",
           "15행은 휴대전화의 모든 앱이 일기의 내용을 읽을 수 있게 합니다. 잠금 화면도 거치지 않습니다. 7행은 아이콘을 눌러 여는 첫 화면이라 열려 있어야 합니다."),
    Puzzle("직원 찾기", "java", '''@GetMapping("/staff")
public List<String> staff(@RequestParam String team) throws NamingException {
    String safe = LdapEncoder.filterEncode(team);
    return ldap.search("ou=staff", "(&(objectClass=person)(ou=" + safe + "))", NAMES);
}

@GetMapping("/staff/find")
public List<String> find(@RequestParam String name) throws NamingException {
    String clean = name.trim().toLowerCase();
    log.info("직원 찾기: {}", clean.length());
    int limit = 20;
    SearchControls controls = new SearchControls();
    controls.setCountLimit(limit);
    return ldap.search("ou=staff", "(&(objectClass=person)(uid=" + clean + "))", controls, NAMES);
}
''', "`safe`와 `clean`은 이름만 보면 둘 다 안전해 보입니다. 무엇을 거쳤는지 보세요.",
           "4행의 `safe`는 괄호와 별표를 이스케이프했습니다. 14행의 `clean`은 빈칸을 지우고 소문자로 바꾸었을 뿐이라, `*)(employeeNumber=4*` 같은 값이 그대로 새 조건이 됩니다. 결과의 수를 제한해도 있는지 없는지는 알 수 있습니다."),
    Puzzle("알림을 받는 두 곳", "js", '''app.post("/webhooks/github", express.raw({ type: "application/json" }), (req, res) => {
  const made = crypto.createHmac("sha256", process.env.GITHUB_HOOK_KEY).update(req.body).digest();
  const sent = Buffer.from((req.get("X-Hub-Signature-256") ?? "").replace("sha256=", ""), "hex");
  if (sent.length !== made.length || !crypto.timingSafeEqual(sent, made)) return res.sendStatus(400);
  deployQueue.add(JSON.parse(req.body).after);
  res.sendStatus(202);
});

app.post("/webhooks/payment", express.json(), async (req, res) => {
  const { orderId, status, amount } = req.body;
  const order = await Order.findOne({ number: String(orderId) });
  if (!order || order.amount !== amount) return res.sendStatus(404);
  if (status === "DONE") await order.updateOne({ paid: true });
  res.sendStatus(204);
});
''', "로그인하지 않은 사람도 두 주소를 모두 부를 수 있습니다. 보낸 쪽이 진짜인지 어떻게 아는지 견주어 보세요.",
           "1행은 GitHub와 나만 아는 열쇠로 서명을 확인합니다. 9행은 주문의 금액이 맞는지만 보는데, 주문한 사람은 자기 주문의 번호와 금액을 이미 압니다."),
    Puzzle("쇼핑몰의 관리자 주소", "python", '''@app.get("/products")
def products():
    return jsonify(all_products())


@app.get("/admin/orders")
@admin_required
def orders():
    return jsonify(all_orders())


@app.post("/admin/orders/<int:number>/memo")
@admin_required
@limit("30/minute")
def write_memo(number):
    save_memo(number, request.form["memo"])
    return "", 204


@app.post("/admin/orders/<int:number>/refund")
@limit("30/minute")
def refund(number):
    give_back(number, request.form.get("reason", ""))
    return "", 204


@app.post("/admin/login")
@limit("5/minute")
def admin_login():
    return check_admin(request.form["name"], request.form["pw"])
''', "위험한 함수를 쓴 곳은 없습니다. 있어야 하는데 없는 것을 찾아보세요. 확인이 없어도 되는 주소도 섞여 있습니다.",
           "환불 주소에는 `@limit`만 있고 `@admin_required`가 없습니다. 횟수를 막는 것은 누구인지 확인하는 것이 아닙니다. 상품 목록과 로그인은 누구나 써야 하므로 없는 것이 맞습니다."),
    Puzzle("거래처의 주문서 읽기", "java", '''public class OrderReader {
    // 우리 창고 프로그램이 만든 파일
    Document readStock(InputStream file) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return factory.newDocumentBuilder().parse(file);
    }

    // 거래처가 올린 파일
    Document readOrder(MultipartFile sent) throws Exception {
        DocumentBuilderFactory reader = DocumentBuilderFactory.newInstance();
        reader.setNamespaceAware(true);
        return reader.newDocumentBuilder().parse(sent.getInputStream());
    }
}
''', "두 함수 모두 XML을 읽습니다. 어느 쪽이 `<!DOCTYPE>`을 받아들이는지, 그 파일은 누가 만든 것인지 보세요.",
           "`setNamespaceAware`는 보안과 상관없는 설정입니다. 자바의 XML 읽기는 처음 상태에서 바깥 파일을 끌어다 넣는 선언을 받아들이므로, 거래처가 보낸 파일이 서버의 파일을 읽게 만들 수 있습니다."),
    Puzzle("테마를 푸는 서버", "go", '''package backup

// 우리 서버가 만든 백업을 되살린다
func restoreOwn(file string, folder string) error {
	box, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer box.Close()
	for _, item := range box.File {
		if !filepath.IsLocal(item.Name) {
			return errors.New("폴더 밖을 가리키는 이름")
		}
		if err := write(filepath.Join(folder, item.Name), item); err != nil {
			return err
		}
	}
	return nil
}

// 회원이 올린 테마를 푼다
func installTheme(file string, folder string) error {
	box, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer box.Close()
	for _, item := range box.File {
		if strings.HasSuffix(item.Name, ".php") {
			continue
		}
		if err := write(filepath.Join(folder, item.Name), item); err != nil {
			return err
		}
	}
	return nil
}
''', "압축 안에 적힌 파일의 이름은 압축을 만든 사람이 마음대로 정합니다. 두 함수가 이름에서 무엇을 확인하는지 견주어 보세요.",
           "`.php`로 끝나는지만 볼 뿐, `../../.ssh/authorized_keys` 같은 이름은 막지 않습니다. `filepath.Join`은 `..`을 풀어 줄 뿐이라 폴더 밖의 파일을 덮어씁니다."),
    Puzzle("백업을 두 곳에 보내는 스크립트", "shell", r'''#!/bin/bash
set -euo pipefail
day=$(date +%F)
keep=/srv/backup

pg_dump --no-password shop > "$keep/shop-$day.sql"
gzip "$keep/shop-$day.sql"

# 우리 창고 서버로 하나 보낸다
scp -o UserKnownHostsFile=/etc/shop/known_hosts "$keep/shop-$day.sql.gz" backup@store1.example:/data/

# 다른 지역의 서버로도 하나 보낸다
scp -o StrictHostKeyChecking=no "$keep/shop-$day.sql.gz" backup@store2.example:/data/

find "$keep" -name 'shop-*.sql.gz' -mtime +14 -delete
''', "두 번의 `scp`가 상대 서버를 어떻게 확인하는지 견주어 보세요.",
           "`StrictHostKeyChecking=no`는 처음 보는 서버라도 묻지 않고 믿습니다. 중간에서 다른 서버로 이어 주면 회원 자료가 든 백업이 통째로 남에게 갑니다. 서버의 열쇠를 미리 받아 `known_hosts`에 적어 둡니다."),
    Puzzle("중고 서점의 주문 화면", "ruby", r'''class OrdersController < ApplicationController
  before_action :authenticate_user!

  def index
    @orders = current_user.orders.order(created_at: :desc)
  end

  def show
    @order = current_user.orders.find(params[:id])
  end

  def receipt
    @order = Order.find(params[:id])
    render layout: "print"
  end

  def cancel
    order = current_user.orders.find(params[:id])
    order.update!(state: "cancelled")
    redirect_to orders_path
  end
end
''', "모든 기능이 로그인을 확인합니다. 그다음에 주문을 어디에서 찾는지 견주어 보세요.",
           "`Order.find`는 모든 사람의 주문에서 찾습니다. 로그인만 했다면 주소의 번호를 바꾸어 남의 영수증을 볼 수 있습니다. 다른 기능처럼 `current_user.orders.find`로 찾으면 남의 번호는 없는 것으로 나옵니다."),
    Puzzle("로그인 뒤에 돌아갈 곳", "cs", r'''[ApiController]
public class AccountController : Controller
{
    [HttpPost("/login")]
    public async Task<IActionResult> Login(LoginForm form, string returnUrl)
    {
        if (!await _accounts.SignIn(form.Name, form.Password)) return Unauthorized();
        if (Url.IsLocalUrl(returnUrl)) return Redirect(returnUrl);
        return RedirectToAction("Index", "Home");
    }

    [HttpPost("/logout")]
    public async Task<IActionResult> Logout(string returnUrl)
    {
        await HttpContext.SignOutAsync();
        if (string.IsNullOrEmpty(returnUrl)) return Redirect("/");
        return Redirect(returnUrl);
    }

    [HttpGet("/help")]
    public IActionResult Help(string topic)
    {
        return RedirectToAction("Show", "Help", new { topic });
    }
}
''', "주소를 받는 기능이 셋입니다. 받은 값을 확인하는지, 확인한다면 무엇을 확인하는지 보세요.",
           "로그아웃은 값이 비었는지만 봅니다. `https://shop-login.example` 같은 바깥 주소도 그대로 따라가, 진짜 사이트의 링크를 눌렀는데 가짜 로그인 화면이 나옵니다. 로그인처럼 `Url.IsLocalUrl`로 우리 사이트 안의 주소인지 확인합니다. `RedirectToAction`은 정해 둔 화면으로만 갑니다."),
    Puzzle("동아리 회원 찾기", "kotlin", r'''@RestController
class MemberController(private val jdbc: JdbcTemplate, private val files: FileStore) {

    @GetMapping("/members")
    fun byClub(@RequestParam club: String): List<Member> =
        jdbc.query("SELECT id, name FROM members WHERE club = ?", mapper, club)

    @GetMapping("/members/{id}")
    fun one(@PathVariable id: Long): Member =
        jdbc.queryForObject("SELECT id, name FROM members WHERE id = $id", mapper)!!

    @GetMapping("/members/search")
    fun search(@RequestParam word: String): List<Member> =
        jdbc.query("SELECT id, name FROM members WHERE name LIKE '%$word%'", mapper)

    @GetMapping("/members/photo")
    fun photo(@RequestParam name: String): ByteArray =
        files.read(name.substringAfterLast('/').takeIf { it in files.names() } ?: "none.png")
}
''', "`$`로 값을 끼운 곳이 둘입니다. 끼운 값이 어떤 종류인지도 보세요.",
           "`word`는 글자라 `%' UNION SELECT ... --` 같은 말이 그대로 문장이 됩니다. `LIKE ?`로 두고 `\"%$word%\"`를 값으로 넘깁니다. 10행의 `id`는 `Long`이라 숫자가 아니면 함수에 닿기 전에 400으로 끝납니다. 그래도 `?`로 맞춰 두면 나중에 글자로 바뀌어도 안전합니다."),
    Puzzle("배포 프로그램의 권한", "deploy", r"""apiVersion: v1
kind: ServiceAccount
metadata:
  name: deployer
  namespace: shop
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: deployer
  namespace: shop
rules:
- apiGroups: ["apps"]
  resources: ["deployments"]
  verbs: ["get", "list", "patch"]
- apiGroups: [""]
  resources: ["secrets"]
  resourceNames: ["registry"]
  verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: deployer
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: deployer
subjects:
- kind: Group
  apiGroup: rbac.authorization.k8s.io
  name: system:serviceaccounts:shop
""", "역할에 적힌 일은 배포에 필요한 만큼입니다. 그 일을 누가 할 수 있게 되는지 보세요.",
           "`system:serviceaccounts:shop`은 `shop` 안의 모든 서비스 계정입니다. 손님의 요청을 받는 웹 파드도 다른 앱의 이미지를 바꾸고 레지스트리의 비밀번호를 읽을 수 있게 됩니다. 맨 위에서 만든 `deployer` 계정 하나만 적으면 됩니다. 17행은 비밀을 다루지만 `resourceNames`로 하나만 읽게 해서 괜찮습니다."),
    Puzzle("사진을 줄이는 서버", "c", r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int shrink(int argc, char **argv) {
    char line[512];

    if (argc != 3 || strlen(argv[1]) > 100) return 1;
    char *name = argv[1];
    int size = atoi(argv[2]);
    snprintf(line, sizeof line, "logger resize to %d", size);
    system(line);
    snprintf(line, sizeof line, "convert '%s' -resize %d small.png", name, size);
    system(line);
    execlp("file", "file", "--", name, (char *)NULL);
    return 0;
}
''', "명령을 실행하는 곳이 셋입니다. 셸을 거치는지, 어떤 값이 들어가는지 하나씩 보세요.",
           "`name`에 `a';id;'`를 넣으면 따옴표가 풀리고 `id`가 실행됩니다. 길이를 확인하고 따옴표로 감싸도 막지 못합니다. 13행도 `system`이지만 `size`는 `atoi`를 거친 숫자라 명령이 될 수 없습니다. 16행의 `execlp`는 셸 없이 인자를 따로 넘기므로 `;`가 그냥 글자입니다. 15행도 이렇게 고칩니다."),
    Puzzle("게시판의 이미지", "deploy", r'''FROM node:22-slim AS build
WORKDIR /src
ARG BUILD_DATE
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
COPY src ./src
RUN npm run build

FROM node:22-slim
WORKDIR /app
COPY --from=build /src/dist ./dist
COPY --from=build /src/node_modules ./node_modules
COPY .env ./
RUN node dist/check-config.js && rm .env
USER node
CMD ["node", "dist/server.js"]
''', "비밀이 들어가는 곳이 두 군데 보입니다. 다 만든 이미지에 무엇이 남는지 생각해 보세요.",
           "`.env`를 다음 줄에서 지우지만, 이미지의 층은 쌓이기만 합니다. 이미지를 받은 사람은 13행이 만든 층에서 파일을 그대로 꺼냅니다. 5행의 `--mount=type=secret`은 그 명령이 도는 동안만 보이고 층에 남지 않습니다. 설정은 켤 때 `docker run --env-file .env`로 넘깁니다."),
    Puzzle("쇼핑몰의 상품 찾기", "python", r'''import logging

from flask import Flask, jsonify, request, session

app = Flask(__name__)
log = logging.getLogger("shop")


@app.get("/search")
def search():
    page = int(request.args.get("page", 1))
    log.info(f"search page={page}")
    log.info("search member=%s", session["user_id"])
    log.info("search word=%r", request.args.get("q", ""))
    log.info(f"search from={request.headers.get('Referer', '')}")
    rows = find_items(request.args.get("q", ""), page)
    return jsonify(rows)
''', "기록을 남기는 줄이 넷입니다. 방문자가 줄바꿈을 넣을 수 있는 값이 어디로 들어가는지 보세요.",
           "헤더도 보내는 사람이 마음대로 적습니다. 값에 줄바꿈이 섞여 들어오면 그 뒤가 진짜 기록처럼 보이는 새 줄이 됩니다. Flask를 켜는 서버가 헤더의 줄바꿈을 막아 주는 일이 많지만, 거기에 기대지 말고 적는 쪽에서 막습니다. 12행은 숫자이고, 13행은 서버가 정한 번호이고, 14행은 `%r`이 줄바꿈을 `\\n`이라는 글자로 바꿔 적습니다. 15행도 `%r`로 적습니다."),
    Puzzle("최근에 본 책", "php", r'''<?php
require 'db.php';
session_start();
header('X-Content-Type-Options: nosniff');

$draft = $_SESSION['draft'] ?? serialize([]);
$items = unserialize($draft, ['allowed_classes' => false]);

$theme = json_decode($_COOKIE['theme'] ?? '{}', true);
$recent = unserialize(base64_decode($_COOKIE['recent'] ?? ''));

$find = $pdo->prepare('SELECT id, title FROM books WHERE id = ?');
foreach (array_slice((array) $recent, 0, 5) as $id) {
    $find->execute([(int) $id]);
    $book = $find->fetch();
    echo '<li>' . htmlspecialchars($book['title'] ?? '') . '</li>';
}
''', "`serialize`로 만든 글을 되살리는 곳과 JSON을 읽는 곳이 있습니다. 글이 어디에서 오는지, 무엇을 만들 수 있는지 보세요.",
           "쿠키는 방문자가 마음대로 바꿉니다. `unserialize`는 글에 적힌 클래스의 객체를 만들고, 그 객체가 사라질 때 실행되는 코드(`__destruct`)까지 부릅니다. 라이브러리에 든 클래스를 엮으면 서버에서 명령이 실행되기도 합니다. 10행은 `json_decode`로 바꿉니다. 7행은 서버에 둔 세션의 값이고 `allowed_classes`로 객체도 막았습니다. 9행의 JSON에서는 배열과 글자, 숫자만 나옵니다. 12행부터는 번호를 숫자로 바꾸어 쓰지만, 이미 10행에서 일이 벌어진 뒤라 늦습니다."),
    Puzzle("웹 방화벽의 예외", "conf", r'''SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyLimitAction Reject

SecAction "id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=5"

SecRule REMOTE_ADDR "@ipMatch 10.0.0.5" "id:10001,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"
SecRule REQUEST_URI "@beginsWith /reviews" "id:10002,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:body"
SecRule REQUEST_HEADERS:User-Agent "@contains ShopApp" "id:10003,phase:1,pass,nolog,ctl:ruleEngine=Off"
SecRule REQUEST_URI "@streq /healthz" "id:10004,phase:1,pass,nolog,ctl:auditEngine=Off"
''', "규칙을 빼 주는 줄이 넷입니다. 저마다 누가 정하는 값을 보고, 얼마나 넓게 빼는지 견줘 보세요.",
           "`User-Agent`는 보내는 사람이 마음대로 적습니다. `ShopApp`이라고만 적으면 누구나 웹 방화벽을 통째로 건너뜁니다. 8행은 접속한 주소를 봅니다. 주소는 헤더처럼 적어 보낼 수 없고, 끄지 않고 기록은 남깁니다. 9행은 후기의 `body` 칸에서 규칙 하나만 뺍니다. 11행은 주소가 정확히 `/healthz`일 때만, 검사가 아니라 기록을 끕니다."),
    Puzzle("초대 링크", "go", r'''package invites

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

func newInvite(teamID int, email string) (string, error) {
	now := time.Now()
	id := fmt.Sprintf("inv-%d-%d", teamID, now.Unix())
	inviteToken := fmt.Sprintf("%x", sha256.Sum256([]byte(email+now.Format(time.RFC3339))))
	if inviteToken == "" {
		inviteToken = rand.Text()
	}
	stored := sha256.Sum256([]byte(inviteToken))
	_, err := db.Exec("INSERT INTO invites (id, email, token_hash, ends_at) VALUES ($1, $2, $3, $4)",
		id, email, hex.EncodeToString(stored[:]), now.Add(24*time.Hour))
	return inviteToken, err
}
''', "해시가 두 번 나옵니다. 하나는 만들 때, 하나는 저장할 때입니다. 해시에 들어가는 값을 남이 알 수 있는지 견줘 보세요.",
           "토큰에 들어간 것은 이메일과 초 단위의 시각뿐입니다. 초대한 사람의 이메일을 알고 하루 안의 언제인지만 짐작해도 86,400가지라, 모두 해시해 보면 그 가운데 하나가 맞습니다. SHA-256이 튼튼해도 소용없습니다. 13행의 번호에도 시각이 들었지만 이 번호만으로는 초대를 받을 수 없습니다. 16행의 `rand.Text()`는 올바른 방법인데, 토큰이 빈 글일 때만 불리니 실행될 일이 없습니다. 18행은 표가 새어 나가도 토큰을 쓰지 못하게 해시로 저장하는 것이라 맞습니다."),
    Puzzle("데이터베이스에 들어올 사람", "conf", r'''# 종류    데이터베이스  사용자    주소             방법
local     all           all                        peer
host      all           all       127.0.0.1/32     scram-sha-256
hostssl   shop          shop      10.0.0.20/32     scram-sha-256
hostssl   shop          report    10.0.0.0/24      scram-sha-256
host      all           all       10.0.0.99/32     trust
host      all           all       0.0.0.0/0        reject
''', "PostgreSQL의 `pg_hba.conf`입니다. 위에서부터 읽다가 처음 맞는 줄의 방법으로 확인합니다. 방법의 이름이 무엇을 뜻하는지 보세요.",
           "`trust`는 믿는다는 뜻이라 아무것도 묻지 않습니다. 10.0.0.99에 있는 사람은 `postgres`라고 말하기만 하면 관리자가 되고, 관리자는 서버에서 명령도 실행할 수 있습니다. 주소 하나만 열었어도 그 컴퓨터가 뚫리거나 다른 기계가 그 주소를 쓰면 끝입니다. 2행의 `peer`는 서버의 계정 이름과 같을 때만 들여보냅니다. 7행의 `reject`는 위에서 맞지 않은 모든 접속을 거절하는 것이라 맨 아래에 있는 것이 맞습니다."),
    Puzzle("테마를 받아 오는 빌드 설정", "js", r'''import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";
import { readFileSync } from "node:fs";

const local = JSON.parse(readFileSync("./theme.json", "utf8"));

export default defineConfig(async () => {
  const answer = await fetch("https://theme.assets.example/v3/colors");
  const remote = await answer.json();
  const mix = new Function("base", "return " + remote.formula);
  const colors = { ...local.colors, main: String(remote.main).slice(0, 7) };
  return {
    plugins: [vue()],
    define: { __COLORS__: JSON.stringify(colors), __ACCENT__: JSON.stringify(mix(local.accent)) },
  };
});
''', "다른 서버에서 받은 값이 두 군데에 쓰입니다. 하나는 글자로, 하나는 다르게 쓰입니다.",
           "`new Function`은 글을 코드로 바꿉니다. `formula`에 무엇이 적힐지는 그 서버의 주인이 정하므로, 빌드하는 컴퓨터에서 아무 코드나 실행됩니다. 빌드 설정은 `npm run dev`만 해도 돌고, 그 컴퓨터에는 배포 열쇠가 있습니다. 저장소만 검사해서는 나쁜 코드가 보이지 않습니다. 5행과 9행의 JSON은 값만 만들고, 11행은 앞의 일곱 글자만 글자로 씁니다."),
    Puzzle("관리자가 플러그인을 더하는 서버", "cs", r'''using System.Diagnostics;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/plugins")]
public class PluginController(ILogger<PluginController> log) : ControllerBase
{
    private static readonly string Folder = "/srv/app/plugins";

    [HttpPost]
    [Authorize(Roles = "admin")]
    public IActionResult Install([FromForm] string name, [FromForm] string version)
    {
        if (!Version.TryParse(version, out var parsed)) return BadRequest();
        log.LogInformation("플러그인 설치 요청 {Version}", parsed);
        var info = new ProcessStartInfo("dotnet") { WorkingDirectory = Folder };
        info.ArgumentList.Add("restore");
        Process.Start(info);
        Process.Start("/bin/sh", "-c \"dotnet add package " + name + " --version " + parsed + "\"");
        return Accepted();
    }
}
''', "프로그램을 두 번 실행합니다. 받은 값이 어떤 모양으로 넘어가는지 견주어 보세요.",
           "`/bin/sh -c`에 글을 이어 붙이면 `name`에 `x; curl ...`처럼 적은 것까지 셸이 명령으로 실행합니다. `ArgumentList`에 하나씩 넣으면 셸을 거치지 않습니다. `version`은 15행에서 숫자로 된 버전으로 읽어 냈으므로 다른 글이 섞일 수 없습니다. 관리자만 쓰는 주소라도 관리자의 계정을 빼앗기면 서버까지 넘어갑니다. 셸을 거치지 않게 고쳐도 아무 이름이나 받으면 악성 라이브러리를 까는 길이 되니, 허락한 이름의 목록과도 견줍니다."),
    Puzzle("로그인을 마치고 돌아온 아이폰 앱", "swift", r'''import SwiftUI
import Security

final class LoginStore {
    private let service = "example.bookclub"

    func finish(_ callback: URL, expected: String) async throws {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        guard items.first(where: { $0.name == "state" })?.value == expected,
              let code = items.first(where: { $0.name == "code" })?.value else { throw LoginError.notMine }
        let answer = try await exchange(code)
        UserDefaults.standard.set(answer.displayName, forKey: "displayName")
        UserDefaults.standard.set(answer.refreshToken, forKey: "refreshToken")
        try saveToKeychain(answer.accessToken)
    }

    private func saveToKeychain(_ token: String) throws {
        let row: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: Data(token.utf8)
        ]
        SecItemDelete(row as CFDictionary)
        guard SecItemAdd(row as CFDictionary, nil) == errSecSuccess else { throw LoginError.keychain }
    }
}
''', "앱이 다시 켜져도 남는 곳에 세 가지를 적습니다. 어디에 무엇을 적는지 견주어 보세요.",
           "`UserDefaults`는 앱 폴더의 평범한 파일입니다. 컴퓨터로 옮긴 백업이나 탈옥한 기기에서 그대로 읽힙니다. `refreshToken`은 새 토큰을 계속 받을 수 있어, 비밀번호처럼 다뤄야 합니다. 14행처럼 키체인에 넣고, 이 기기에서 잠금이 풀렸을 때만 읽게 합니다. 12행은 화면에 보이는 이름이라 괜찮고, 9행은 `state`가 내가 보낸 값과 같은지 확인하는 줄입니다."),
    Puzzle("사진을 작게 보여 주는 서버", "rust", r'''use axum::{extract::{Query, State}, http::StatusCode, response::Html};
use serde::Deserialize;
use tokio::process::Command;

#[derive(Deserialize)]
pub struct Ask { id: i64, caption: String, width: u32 }

pub async fn thumbnail(State(app): State<App>, Query(ask): Query<Ask>) -> Result<Html<String>, StatusCode> {
    let photo = sqlx::query_as::<_, Photo>("SELECT id, path, title FROM photos WHERE id = $1")
        .bind(ask.id)
        .fetch_one(&app.db).await.map_err(|_| StatusCode::NOT_FOUND)?;
    let width = ask.width.clamp(16, 1200);
    let done = Command::new("convert").arg(&photo.path).arg("-resize").arg(width.to_string()).arg(format!("/srv/thumb/{}.png", photo.id)).status().await;
    if !done.map(|s| s.success()).unwrap_or(false) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let title = html_escape::encode_text(&photo.title);
    Ok(Html(format!("<h1>{title}</h1><p>{}</p><img src=\"/thumb/{}.png\">", ask.caption, photo.id)))
}
''', "주소에서 받은 값 세 가지가 각각 어디로 가는지 따라가 보세요. 러스트라고 해서 저절로 막아 주지 않는 것이 있습니다.",
           "`ask.caption`이 주소에서 온 그대로 HTML이 됩니다. `?caption=<script>…`인 주소를 보내면 연 사람의 브라우저에서 실행됩니다. 바로 위의 제목처럼 `html_escape::encode_text(&ask.caption)`을 거쳐야 합니다. 9행은 값을 `$1`로 따로 넘기고, 13행은 셸을 거치지 않고 인자를 하나씩 넘기며 크기도 12행에서 숫자로 묶었으니 괜찮습니다."),
    Puzzle("AI 비서에 붙이는 도서관 도구", "python", r'''import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("library")
SHELF = Path("/srv/library").resolve()


@mcp.tool()
def read_page(book: str, page: int) -> str:
    """책의 한 쪽을 읽는다."""
    file = (SHELF / book / f"{page}.txt").resolve()
    if not file.is_relative_to(SHELF):
        raise ValueError("없는 책입니다")
    return file.read_text(encoding="utf-8")


@mcp.tool()
def count_word(word: str) -> str:
    """책 전체에서 낱말이 나온 줄의 수를 센다."""
    done = subprocess.run(["grep", "-rcF", "--", word, str(SHELF)], capture_output=True, text=True)
    return done.stdout


@mcp.tool()
def make_cover(title: str, color: str) -> str:
    """제목을 넣은 표지 그림을 만든다."""
    if color not in ("navy", "ivory", "olive"):
        color = "navy"
    subprocess.run(f"convert -background {color} label:'{title}' /srv/covers/new.png", shell=True, check=True)
    return "/srv/covers/new.png"


mcp.run()
''', "AI가 함수의 인자를 채웁니다. AI가 읽은 책에 지시가 숨어 있다면 인자는 누가 정한 것일까요?",
           "`title`은 AI가 정하지만, AI는 책이나 웹에서 읽은 글에 따라 움직입니다. 제목에 `'; curl … | sh; '`를 넣으라는 글을 읽으면 그 명령이 내 컴퓨터에서 실행됩니다. `shell=True`를 빼고 `[\"convert\", \"-background\", color, f\"label:{title}\", …]`처럼 목록으로 넘깁니다. 14행은 책장 밖의 경로를 15행에서 막고, 23행은 목록으로 넘기면서 `--`로 옵션도 막았습니다. 사용자가 직접 부르지 않는 함수라도 인자는 바깥에서 온 값으로 다뤄야 합니다."),
    Puzzle("실시간으로 값을 부르는 경매장", "go", r'''package auction

import (
	"html/template"
	"net/http"

	"github.com/gorilla/websocket"
)

var page = template.Must(template.ParseFiles("auction.html"))

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

type Bid struct {
	Item  int `json:"item"`
	Price int `json:"price"`
}

func (s *Server) Room(w http.ResponseWriter, r *http.Request) {
	user, err := s.userFromCookie(r)
	if err != nil {
		http.Error(w, "로그인해 주세요", http.StatusUnauthorized)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(4096)
	for {
		var bid Bid
		if err := conn.ReadJSON(&bid); err != nil {
			return
		}
		var top int
		row := s.db.QueryRow("SELECT COALESCE(MAX(price), 0) FROM bids WHERE item = $1", bid.Item)
		if row.Scan(&top) == nil && bid.Price > top {
			s.db.Exec("INSERT INTO bids (item, price, bidder) VALUES ($1, $2, $3)", bid.Item, bid.Price, user.ID)
		}
	}
}
''', "로그인도 확인하고 SQL도 값을 따로 넘깁니다. 로그인한 회원이 다른 사이트를 열어 둔 채라면 이 연결은 누가 열 수 있을까요?",
           "15행이 어느 사이트에서 온 연결이든 받습니다. 웹소켓에는 CORS가 걸리지 않아, 공격자의 페이지가 연결을 열면 브라우저가 회원의 쿠키를 붙여 주고 24행의 로그인 확인도 지나갑니다. 이 줄을 지우면 라이브러리가 같은 사이트의 연결만 받습니다. 41행과 43행은 값을 `$1`로 따로 넘기고, 34행은 글의 크기를 묶었습니다."),
    Puzzle("백업을 마쳤다는 메일", "ps", r'''param(
    [string]$Folder = "D:\Backup",
    [string]$Mail,
    [int]$KeepDays = 30
)

$ErrorActionPreference = "Stop"
$name = "shop-{0}.bak" -f (Get-Date -Format "yyyy-MM-dd")
$file = Join-Path $Folder $name

$secret = Get-Secret -Name BackupLogin
Backup-SqlDatabase -ServerInstance "db01" -Database "shop" -BackupFile $file -Credential $secret

$size = (Get-Item $file).Length
if ($size -lt 10MB) {
    throw "백업이 너무 작습니다: $size"
}

$sum = (Get-FileHash $file -Algorithm SHA256).Hash
Add-Content -Path (Join-Path $Folder "sum.txt") -Value "$sum  $name"

$text = "백업을 마쳤습니다. $name ($size 바이트)"
Invoke-Expression "Send-MailMessage -To $Mail -From backup@shop.example -Subject '백업' -Body '$text' -SmtpServer mail01"
''', "비밀번호는 금고에서 꺼내고, 크기도 확인합니다. 부르는 쪽이 정하는 값이 글이 아니라 명령이 되는 곳은 어디일까요?",
           "`Invoke-Expression`은 글을 명령으로 다시 읽습니다. `$Mail`에 `a@b.example; 다른 명령`을 넣으면 세미콜론 뒤가 백업 계정의 권한으로 실행됩니다. 글로 만들지 말고 `Send-MailMessage -To $Mail -Body $text`처럼 바로 부르면 값은 끝까지 값입니다. 12행의 `$Folder`와 `$file`은 명령의 인자로 넘겨서 안전하고, 비밀번호는 11행에서 금고에서 꺼냅니다."),
    Puzzle("합창단의 악보 창고", "ruby", r'''require "sinatra"
require "sequel"
require "open-uri"

DB = Sequel.connect(ENV.fetch("DATABASE_URL"))
set :show_exceptions, false

helpers do
  def h(text)
    Rack::Utils.escape_html(text)
  end
end

get "/songs" do
  songs = DB[:songs].where(Sequel.ilike(:title, "%#{params[:q]}%")).limit(30)
  songs.map { |s| "<li>#{h(s[:title])}</li>" }.join
end

get "/songs/:id/cover" do
  song = DB[:songs].first(id: params[:id].to_i) or halt 404
  send_file File.join("covers", "#{song[:id]}.jpg")
end

get "/lyrics" do
  halt 400, "이름이 필요합니다" if params[:name].to_s.empty?
  content_type "text/plain"
  open("lyrics/" + params[:name], &:read)
end
''', "검색, 표지, 가사가 모두 주소에서 온 값을 씁니다. 값이 숫자로 바뀌거나 자리표시자로 가지 않고 그대로 파일 이름이 되는 곳은 어디일까요?",
           "`name`에 `../../../etc/passwd`를 넣으면 가사 폴더를 벗어난 파일이 열립니다. 25행은 비었는지만 봅니다. `File.basename(params[:name])`으로 폴더를 떼어 내고 `File.open`으로 엽니다. 앞에 `lyrics/`가 없었다면 더 나빴습니다. 루비 3의 `open`은 `|`로 시작하는 이름을 명령으로 실행합니다. 20행은 번호로 바꾼 값을 쓰고, 15행은 검색어를 값으로 넘기며, 16행은 화면에 넣기 전에 바꿉니다."),
    Puzzle("산행 사진 올리기", "php", r'''<?php
require __DIR__ . '/inc/db.php';
session_start();

if (!isset($_SESSION['member'])) {
    http_response_code(401);
    exit('로그인해 주세요');
}

$photo = $_FILES['photo'] ?? null;
if (!$photo || $photo['error'] !== UPLOAD_ERR_OK || $photo['size'] > 3_000_000) {
    exit('사진을 받지 못했습니다');
}
if (!in_array($photo['type'], ['image/jpeg', 'image/png'], true)) {
    exit('사진만 올릴 수 있습니다');
}

$folder = __DIR__ . '/uploads/' . date('Y/m');
if (!is_dir($folder)) {
    mkdir($folder, 0755, true);
}
$name = $photo['name'];
move_uploaded_file($photo['tmp_name'], $folder . '/' . $name);

$save = $db->prepare('INSERT INTO photos (member, name) VALUES (?, ?)');
$save->execute([$_SESSION['member'], $name]);
echo '올렸습니다: ' . htmlspecialchars($name);
''', "로그인, 크기, 종류를 모두 확인합니다. 그 확인에 쓴 값은 누가 정한 것이고, 마지막에 디스크에 남는 이름은 누가 정한 것일까요?",
           "`$name`은 보낸 사람이 정한 이름입니다. `ridge.php`라고 보내면 웹 폴더에 실행되는 파일이 놓입니다. 14행의 `type`도 보낸 쪽이 적어 넣는 값이라 `image/jpeg`라고 적기만 하면 지나갑니다. `bin2hex(random_bytes(16)) . '.jpg'`처럼 새 이름을 지어 저장하고, 종류는 `finfo`로 내용을 보고 정합니다. 18행의 폴더는 날짜로만 만들고, 25행은 자리표시자를 쓰며, 27행은 화면에 넣기 전에 바꿉니다."),
    Puzzle("밤마다 올리는 영상", "java", r'''import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;

public class RenderUpload {
    private static final Path KEY = Path.of("/etc/studio/upload_key");
    private static final Path OUT = Path.of("/srv/render/out");

    public static void main(String[] args) throws Exception {
        String host = System.getenv("STUDIO_HOST");
        Path movie = OUT.resolve(LocalDate.now() + ".mp4");
        if (!Files.exists(movie)) {
            System.err.println("오늘 만든 영상이 없습니다");
            return;
        }

        JSch jsch = new JSch();
        jsch.addIdentity(KEY.toString());
        Session session = jsch.getSession("upload", host, 22);
        session.setTimeout(10_000);
        session.setConfig("StrictHostKeyChecking", "no");
        session.connect();

        ChannelSftp sftp = (ChannelSftp) session.openChannel("sftp");
        sftp.connect();
        sftp.put(movie.toString(), "/works/" + movie.getFileName());
        sftp.exit();
        session.disconnect();
    }
}
''', "비밀번호 대신 열쇠를 쓰고, 이름도 코드가 정합니다. 그런데 접속한 상대가 정말 우리 서버인지는 누가 확인하나요?",
           "25행은 서버의 지문이 처음 보는 것이거나 바뀌었어도 묻지 않고 믿습니다. 중간에 끼어든 컴퓨터가 서버인 척하면 아직 공개하지 않은 영상을 그대로 넘겨줍니다. `jsch.setKnownHosts(파일)`로 미리 적어 둔 지문을 읽고 이 값은 `yes`로 둡니다. 22행의 열쇠는 파일의 자리만 적혀 있어 비밀이 코드에 없고, 15행의 이름은 날짜로만 만듭니다."),
    Puzzle("체육관 회원의 정보 고치기", "kotlin", r'''@RestController
@RequestMapping("/api/gym")
class MemberController(
    private val members: MemberRepository,
    private val visits: VisitRepository,
) {
    @GetMapping("/me")
    fun me(@AuthenticationPrincipal user: LoginUser): Member =
        members.findById(user.id).orElseThrow()

    @GetMapping("/visits")
    fun visits(@AuthenticationPrincipal user: LoginUser, @RequestParam month: Int): List<Visit> {
        require(month in 1..12)
        return visits.findByMemberIdAndMonth(user.id, month)
    }

    @PutMapping("/me")
    fun change(@AuthenticationPrincipal user: LoginUser, @RequestBody changed: Member): Member {
        changed.id = user.id
        return members.save(changed)
    }

    @DeleteMapping("/visits/{id}")
    fun cancel(@AuthenticationPrincipal user: LoginUser, @PathVariable id: Long) {
        visits.deleteByIdAndMemberId(id, user.id)
    }
}

@Entity
class Member(
    @Id @GeneratedValue var id: Long = 0,
    var name: String,
    var phone: String,
    var membership: String = "basic",
    var paidUntil: LocalDate? = null,
)
''', "로그인한 사람의 번호로 바꿔 넣으니 남의 정보는 고칠 수 없습니다. 그러면 내 정보 가운데 내가 고치면 안 되는 것은 없을까요?",
           "20행은 요청에 담긴 `Member`를 통째로 저장합니다. 화면에는 이름과 전화번호 칸만 있어도, 요청에 `membership`과 `paidUntil`을 넣으면 돈을 내지 않고 회원권을 바꿉니다. 고칠 수 있는 칸만 담은 `ChangeMember(name, phone)`를 따로 만들어 받고, 저장된 회원을 불러와 그 칸만 옮깁니다. 14행과 25행은 로그인한 사람의 번호를 조건에 함께 넣어 안전합니다."),
    Puzzle("VPN에 들어올 기기를 관리하는 서버", "cs", r'''[ApiController]
[Route("api/vpn")]
public class VpnController(StaffDb db, PeerStore peers) : ControllerBase
{
    [Authorize]
    [HttpGet("mine")]
    public async Task<IActionResult> Mine()
    {
        var id = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return Ok(await db.Devices.Where(d => d.StaffId == id).ToListAsync());
    }

    [Authorize(Roles = "admin")]
    [HttpPost("devices")]
    public async Task<IActionResult> Add(NewDevice device)
    {
        var made = await peers.AddAsync(device.StaffId, device.PublicKey);
        return Ok(new { made.Address });
    }

    [HttpDelete("devices/{id:int}")]
    public async Task<IActionResult> Remove(int id)
    {
        await peers.RemoveAsync(id);
        return NoContent();
    }

    [Authorize(Roles = "admin")]
    [HttpGet("devices")]
    public async Task<IActionResult> All()
    {
        return Ok(await db.Devices.OrderBy(d => d.StaffId).ToListAsync());
    }
}
''', "기기를 더하는 일과 목록을 보는 일은 관리자만 합니다. 네 주소의 위에 적힌 것을 하나씩 견주어 보세요.",
           "21행의 지우는 주소에만 `[Authorize(Roles = \"admin\")]`이 없습니다. 로그인하지 않은 사람도 `DELETE /api/vpn/devices/3`을 보내 남의 VPN을 끊습니다. 번호를 1부터 차례로 넣으면 회사 전체가 끊깁니다. 같은 것을 붙이면 되고, 클래스에 `[Authorize]`를 붙여 두면 빠뜨려도 로그인은 확인합니다. 10행은 로그인한 사람의 번호로만 찾아 안전합니다."),
    Puzzle("적립금과 전화번호 뒷자리", "sql", r'''create role shop_app login;
create role shop_owner nologin;
create schema shop authorization shop_owner;

create table shop.members (id bigint primary key, name text not null, phone text not null, points int not null default 0);
create table shop.point_log (member_id bigint not null, amount int not null, at timestamptz not null default now());

grant usage on schema shop to shop_app;
grant select (id, name, points) on shop.members to shop_app;

create function shop.add_points(who bigint, amount int) returns void
language plpgsql security definer
set search_path = shop, pg_temp
as $$
begin
  if amount not between 1 and 1000 then raise exception 'amount'; end if;
  update members set points = points + amount where id = who;
  insert into point_log (member_id, amount) values (who, amount);
end $$;

create function shop.phone_tail(who bigint) returns text
language sql security definer
as $$ select right(phone, 4) from members where id = who $$;

revoke all on function shop.add_points(bigint, int), shop.phone_tail(bigint) from public;
grant execute on function shop.add_points(bigint, int), shop.phone_tail(bigint) to shop_app;
''', "두 함수는 모두 표의 주인 권한으로 돕니다. 함수 안의 `members`가 어느 스키마의 표인지는 누가 정하나요?",
           "22행은 함수에 표의 주인 권한을 주면서 `set search_path`를 적지 않았습니다. 부른 사람이 `search_path`를 바꾸고 임시 표 `members`나 가짜 함수를 만들어 두면, 주인의 권한으로 도는 함수가 그것을 찾아 씁니다. 13행처럼 `set search_path = shop, pg_temp`를 붙입니다. 11행의 함수는 그렇게 묶었고, 16행에서 값의 범위도 확인합니다. 9행은 전화번호 칸을 빼고 읽게 해서 안전합니다."),
    Puzzle("직원이 sudo로 부르는 스크립트", "shell", r'''#!/bin/bash
# /usr/local/sbin/shop-admin : 직원이 sudo로 부른다
set -euo pipefail
PATH=/usr/sbin:/usr/bin
LOGS=/var/log/shop

action=${1:-}
target=${2:-}

case "$action" in
  restart)
    case "$target" in
      web|worker) systemctl restart "shop-$target" ;;
      *) echo "모르는 서비스" >&2; exit 2 ;;
    esac ;;
  logs)
    [[ $target =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || exit 2
    tail -n 200 -- "$LOGS/$target.log" ;;
  size)
    du -sh -- "$LOGS" ;;
  *) echo "restart, logs, size 가운데 하나" >&2; exit 2 ;;
esac

note=${3:-}
if [ -n "$note" ]; then
  logger -t shop-admin -- "$note"
  bash -c "echo $(date +%F) $note >> $LOGS/notes.txt"
fi
''', "이 스크립트는 관리자 권한으로 돕니다. 부르는 사람이 정하는 값은 셋입니다. 하나씩 어디까지 가는지 따라가 보세요.",
           "27행은 부른 사람이 적은 메모를 새 셸이 읽을 명령 안에 그대로 넣습니다. 메모에 `;`나 `$( )`가 있으면 관리자 권한으로 실행됩니다. 바깥의 큰따옴표는 이 셸만 막을 뿐 새로 켠 셸은 막지 못합니다. `printf '%s %s\\n' \"$(date +%F)\" \"$note\" >> \"$LOGS/notes.txt\"`로 바꾸면 메모는 글자로만 남습니다. 13행은 정해 둔 이름만 받고, 17행에서 날짜의 모양을 확인한 뒤에 18행에서 씁니다. 26행은 `--` 뒤에 따옴표로 묶어 넘겨서 안전합니다."),
    Puzzle("팀끼리 나누는 파일 서버", "rust", r'''use axum::{extract::{Multipart, Path, State}, http::StatusCode, response::IntoResponse, Json};
use std::path::PathBuf;
use tokio::fs;
use uuid::Uuid;

const ROOT: &str = "/srv/share";

pub async fn list(user: Member, State(db): State<Db>) -> Json<Vec<Item>> {
    Json(sqlx::query_as("select id, title from items where team = $1").bind(user.team).fetch_all(&db).await.unwrap_or_default())
}

pub async fn open(user: Member, State(db): State<Db>, Path(id): Path<i64>) -> Result<Vec<u8>, StatusCode> {
    let saved: (Uuid,) = sqlx::query_as("select file from items where id = $1 and team = $2")
        .bind(id).bind(user.team).fetch_one(&db).await.map_err(|_| StatusCode::NOT_FOUND)?;
    fs::read(PathBuf::from(ROOT).join(saved.0.to_string())).await.map_err(|_| StatusCode::NOT_FOUND)
}

pub async fn preview(user: Member, Path(name): Path<String>) -> Result<Vec<u8>, StatusCode> {
    let folder = PathBuf::from(ROOT).join("preview").join(user.team.to_string());
    let file = folder.join(&name);
    if !file.starts_with(&folder) {
        return Err(StatusCode::FORBIDDEN);
    }
    fs::read(file).await.map_err(|_| StatusCode::NOT_FOUND)
}

pub async fn upload(user: Member, State(db): State<Db>, mut form: Multipart) -> Result<impl IntoResponse, StatusCode> {
    let part = form.next_field().await.map_err(|_| StatusCode::BAD_REQUEST)?.ok_or(StatusCode::BAD_REQUEST)?;
    let title = part.file_name().unwrap_or("이름 없음").chars().take(80).collect::<String>();
    let id = Uuid::new_v4();
    let data = part.bytes().await.map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    fs::write(PathBuf::from(ROOT).join(id.to_string()), data).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    sqlx::query("insert into items (title, file, team) values ($1, $2, $3)").bind(title).bind(id).bind(user.team).execute(&db).await.ok();
    Ok(StatusCode::CREATED)
}
''', "파일을 읽거나 쓰는 곳은 셋입니다. 파일의 이름을 누가 정하는지, 확인하는 시점의 주소와 여는 주소가 같은 뜻인지 보세요.",
           "24행이 여는 주소에는 보낸 사람이 정한 이름이 들어 있습니다. 21행에서 확인한 것 같지만 `starts_with`는 글자의 앞부분만 견줍니다. 이름이 `../4/a.png`면 앞부분은 여전히 우리 팀 폴더라서 통과하고, 열 때는 다른 팀의 폴더로 갑니다. `fs::canonicalize`로 실제 주소를 구한 뒤에 견주거나, 이름에서 `file_name()`만 남깁니다. 15행은 데이터베이스에 저장해 둔 UUID를 쓰고, 32행은 서버가 만든 UUID로 저장합니다. 올린 사람이 적은 이름은 제목으로만 씁니다."),
    Puzzle("문의를 전하는 홈페이지", "php", r'''<?php
// 문의를 받아 담당자에게 보낸다
require __DIR__ . '/vendor/autoload.php';

use PHPMailer\PHPMailer\PHPMailer;

const DESKS = ['order' => 'order@shop.example', 'repair' => 'repair@shop.example'];

function answer(int $code, string $said): never
{
    http_response_code($code);
    echo htmlspecialchars($said, ENT_QUOTES);
    exit;
}

$desk = DESKS[$_POST['desk'] ?? ''] ?? null;
$from = filter_var($_POST['email'] ?? '', FILTER_VALIDATE_EMAIL);
$title = mb_substr(trim($_POST['title'] ?? ''), 0, 100);
$body = mb_substr($_POST['body'] ?? '', 0, 5000);
if (!$desk || !$from || $title === '') {
    answer(400, '빠진 칸이 있습니다.');
}

$mail = new PHPMailer(true);
$mail->setFrom('web@shop.example', '홈페이지');
$mail->addReplyTo($from);
$mail->addAddress($desk);
$mail->Subject = $title;
$mail->Body = $body;
$mail->send();

if (isset($_POST['copy'])) {
    $name = $_POST['name'] ?? '손님';
    mail($from, '문의를 받았습니다', $body, "From: web@shop.example\r\nX-Customer: $name");
}
answer(200, $title . ' 문의를 보냈습니다.');
''', "메일은 두 번 나갑니다. 받는 사람, 제목, 본문, 머리글 가운데 줄바꿈이 뜻을 가지는 것은 어디인가요?",
           "34행은 손님이 적은 이름을 머리글에 이어 붙입니다. 이름에 줄바꿈과 `Bcc:`를 넣으면 받는 사람을 더할 수 있어, 우리 서버가 남에게 스팸을 보냅니다. 머리글을 배열로 넘기면 PHP 7.2부터 줄바꿈이 든 값을 거절합니다: `mail($from, '문의를 받았습니다', $body, ['From' => 'web@shop.example', 'X-Customer' => $name])`. 17행은 주소의 모양을 확인하므로 줄바꿈이 들어갈 수 없고, 28행의 제목은 PHPMailer가 줄바꿈을 지웁니다. 36행은 `answer` 안에서 글자로 바꿔 내보냅니다."),
    Puzzle("내 서버의 이름 등록", "python", r'''"""직원이 제 개발 서버의 이름을 정하면 office.example에 등록하는 화면"""
import ipaddress
import re
import subprocess

from flask import Flask, abort, render_template, request, session

app = Flask(__name__)
app.config.from_prefixed_env()
KEY = "/etc/dns/office.key"
NAME = re.compile(r"[a-z][a-z0-9-]{0,30}")


def nsupdate(lines):
    subprocess.run(["nsupdate", "-k", KEY], input="\n".join([*lines, "send", ""]), text=True, check=True, timeout=10)


@app.post("/names")
def add():
    if "user" not in session:
        abort(401)
    name = request.form["name"].lower()
    if not NAME.fullmatch(name):
        abort(400)
    try:
        address = ipaddress.IPv4Address(request.form["address"])
    except ValueError:
        abort(400)
    note = request.form.get("note", "")[:60]
    full = f"{name}.office.example."
    nsupdate([f"update delete {full} A", f"update add {full} 300 A {address}"])
    if note:
        script = f'update add {full} 300 TXT "{note}"\nsend\n'
        subprocess.run(["nsupdate", "-k", KEY], input=script, text=True, check=True, timeout=10)
    return render_template("done.html", full=full, note=note)
''', "셸은 쓰지 않습니다. 그래도 `nsupdate`가 표준 입력을 어떻게 읽는지 생각해 보세요. 같은 일을 하는 줄이 둘인데, 넣는 값이 다릅니다.",
           "34행이 넘기는 글에는 손님이 적은 메모가 그대로 들어 있습니다. `nsupdate`는 한 줄을 한 명령으로 읽으므로, 메모에 따옴표와 줄바꿈, `update delete www.office.example.`을 넣으면 남의 이름을 지웁니다. 60글자면 충분합니다. 15행도 같은 프로그램을 부르지만 이름은 `NAME.fullmatch`로, 주소는 `IPv4Address`로 확인한 값입니다. 고치려면 메모에서 따옴표와 줄바꿈을 거절합니다: `if not re.fullmatch(r'[\\w .-]{0,60}', note, re.ASCII): abort(400)`. 메모를 도메인이 아니라 데이터베이스에 두면 더 낫습니다."),
    Puzzle("매장 컴퓨터의 백신 돌보기", "cs", r'''using System.Diagnostics;
using System.Text.RegularExpressions;

var app = WebApplication.CreateBuilder(args).Build();
var stores = new Dictionary<string, string> { ["mapo"] = "PC-MAPO", ["jongno"] = "PC-JONGNO" };

// 매장 PC의 백신 목록이 며칠 되었는지
app.MapGet("/pcs/{store}/age", async (string store) =>
{
    if (!stores.TryGetValue(store, out var pc)) return Results.NotFound();
    var start = new ProcessStartInfo("powershell.exe") { RedirectStandardOutput = true };
    start.ArgumentList.Add("-NoProfile");
    start.ArgumentList.Add("-Command");
    start.ArgumentList.Add($"(Get-MpComputerStatus -CimSession {pc}).AntivirusSignatureAge");
    using var run = Process.Start(start)!;
    return Results.Text(await run.StandardOutput.ReadToEndAsync());
}).RequireAuthorization("staff");

// 매장 PC의 백신 예외에서 폴더 하나를 지운다
app.MapPost("/pcs/{store}/exclusions/remove", async (string store, HttpRequest request) =>
{
    if (!stores.TryGetValue(store, out var pc)) return Results.NotFound();
    var form = await request.ReadFormAsync();
    var folder = form["folder"].ToString();
    if (!folder.StartsWith(@"C:\", StringComparison.OrdinalIgnoreCase)) return Results.BadRequest();
    var start = new ProcessStartInfo("powershell.exe");
    start.ArgumentList.Add("-NoProfile");
    start.ArgumentList.Add("-Command");
    start.ArgumentList.Add($"Remove-MpPreference -CimSession {pc} -ExclusionPath '{folder}'");
    using var run = Process.Start(start)!;
    await run.WaitForExitAsync();
    return run.ExitCode == 0 ? Results.Ok() : Results.Problem();
}).RequireAuthorization("staff");

app.Run();
''', "인자를 목록으로 따로 넘기면 셸이 끼어들지 않습니다. 그런데 여기서는 부르는 프로그램이 셸입니다.",
           "29행입니다. `ArgumentList`는 인자를 안전하게 나누어 넘기지만, `powershell.exe`는 `-Command` 뒤의 글을 명령으로 읽습니다. 폴더에 `C:\\a'; 명령 #`을 넣으면 작은따옴표를 닫고 관리 서버에서 명령을 실행합니다. 25행은 앞 세 글자만 봅니다. 14행도 같은 모양이지만 `pc`는 5행의 표에서 꺼낸 값이라 두 가지뿐입니다. 고치려면 값을 명령 글에 넣지 말고 환경 변수로 넘깁니다: `start.Environment[\"FOLDER\"] = folder;`와 `-ExclusionPath $env:FOLDER`. 작은따옴표를 두 개로 바꾸는 것은 PowerShell이 둥근 따옴표(`’`)도 따옴표로 읽어서 모자랍니다."),
    Puzzle("손님용 와이파이 돌보기", "go", r'''// 카페의 직원이 손님용 와이파이를 돌보는 화면. 공유기에는 ssh로 들어간다
package main

import (
	"log/slog"
	"net/http"
	"os/exec"
	"regexp"
)

const router = "root@10.0.0.1"

var name = regexp.MustCompile(`^[A-Za-z0-9-]{1,32}$`)

// 이름을 바꾼다
func rename(w http.ResponseWriter, r *http.Request) {
	ssid := r.PostFormValue("ssid")
	if !name.MatchString(ssid) {
		http.Error(w, "영문, 숫자, 빼기만 씁니다.", http.StatusBadRequest)
		return
	}
	run(w, exec.Command("ssh", router, "uci set wireless.guest.ssid="+ssid+"; uci commit wireless; wifi reload"))
}

// 암호를 바꾼다
func rekey(w http.ResponseWriter, r *http.Request) {
	key := r.PostFormValue("key")
	if len(key) < 12 || len(key) > 63 {
		http.Error(w, "암호는 12글자에서 63글자까지입니다.", http.StatusBadRequest)
		return
	}
	set := "wireless.guest.key='" + key + "'"
	run(w, exec.Command("ssh", router, "uci", "set", set, ";", "uci", "commit", "wireless", ";", "wifi", "reload"))
}

func run(w http.ResponseWriter, cmd *exec.Cmd) {
	if err := cmd.Run(); err != nil {
		slog.Error("공유기를 바꾸지 못함", "err", err)
		http.Error(w, "공유기를 바꾸지 못했습니다.", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func main() {
	staff := http.NewServeMux()
	staff.HandleFunc("POST /guest/name", rename)
	staff.HandleFunc("POST /guest/key", rekey)
	slog.Error("멈춤", "err", http.ListenAndServe("127.0.0.1:8080", signedIn(staff)))
}
''', "`exec.Command`는 셸을 거치지 않습니다. 그런데 `ssh`가 인자를 받아서 무엇을 하는지 생각해 보세요.",
           "33행입니다. `ssh`는 서버의 이름 뒤에 오는 인자를 모두 빈칸으로 이어 붙여 한 줄로 보내고, 공유기의 셸이 그 줄을 읽습니다. 인자를 하나씩 나눠 넘긴 것은 소용이 없습니다. 암호에 `'; 명령 #`을 넣으면 작은따옴표를 닫고 공유기에서 관리자 권한으로 명령을 실행합니다. 28행은 길이만 봅니다. 22행도 글을 이어 붙여 보내지만 18행에서 영문, 숫자, 빼기만 있는지 확인한 값입니다. 고치려면 암호를 명령에 넣지 않고 표준 입력으로 보냅니다: `cmd.Stdin = strings.NewReader(key)`로 넘기고, 공유기에는 표준 입력을 읽어 `uci`에 넘기는 짧은 스크립트를 둡니다."),
    Puzzle("분석하는 직원의 읽기 권한", "java", r'''// 분석하는 직원에게 표 하나를 읽는 권한을 주고 거두는 관리 화면
@RestController
@RequestMapping("/admin/readers")
@PreAuthorize("hasRole('DBA')")
public class ReaderController {
    private static final Map<String, String> TABLES = Map.of("orders", "sales.orders", "stock", "sales.stock");
    private static final Pattern NAME = Pattern.compile("[a-z][a-z0-9_]{2,30}");
    private final JdbcTemplate db;

    public ReaderController(JdbcTemplate db) {
        this.db = db;
    }

    @PostMapping("/grant")
    public ResponseEntity<Void> grant(@RequestParam String reader, @RequestParam String table) {
        String target = TABLES.get(table);
        if (target == null || !NAME.matcher(reader).matches()) {
            return ResponseEntity.badRequest().build();
        }
        db.execute("GRANT SELECT ON " + target + " TO " + reader);
        db.update("INSERT INTO reader_log (reader, target) VALUES (?, ?)", reader, target);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/revoke")
    public ResponseEntity<Void> revoke(@RequestParam String reader, @RequestParam String table) {
        String target = TABLES.get(table);
        Integer known = db.queryForObject("SELECT count(*) FROM reader_log WHERE target = ?", Integer.class, target);
        if (target == null || known == null || known == 0) {
            return ResponseEntity.notFound().build();
        }
        db.execute("REVOKE SELECT ON " + target + " FROM " + reader);
        db.update("DELETE FROM reader_log WHERE reader = ? AND target = ?", reader, target);
        return ResponseEntity.noContent().build();
    }
}
''', "권한을 주는 명령에는 `?`를 쓸 수 없어서 두 곳 모두 글을 이어 붙입니다. 이어 붙이기 전에 무엇을 확인했는지 비교해 보세요.",
           "32행입니다. 표는 6행의 목록에서 꺼낸 값이지만 `reader`는 확인하지 않았습니다. 28행은 그 표의 기록이 있는지만 셉니다. `reader`에 `kim; ALTER ROLE web SUPERUSER`를 넣으면 권한을 거두는 관리자 화면이 권한을 주는 데 쓰입니다. 20행도 같은 모양이지만 17행에서 `NAME`으로 소문자, 숫자, 밑줄만 있는지 확인했습니다. 21행과 33행은 `?`로 값을 따로 넘깁니다. 고치려면 28행 앞에서 똑같이 `NAME.matcher(reader).matches()`를 확인합니다. 데이터베이스가 이름을 감싸게 하려면 PostgreSQL의 `format('%I', ...)`나 `quote_ident`를 씁니다."),
    Puzzle("댓글로 부르는 미리보기", "deploy", r'''name: preview
on:
  issue_comment:
    types: [created]
permissions:
  contents: read
  pull-requests: write
jobs:
  preview:
    if: github.event.issue.pull_request && startsWith(github.event.comment.body, '/preview')
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - name: 부른 사람에게 알리기
        run: gh pr comment "$PR" --body "미리보기를 만드는 중입니다."
        env:
          PR: ${{ github.event.issue.number }}
          GH_TOKEN: ${{ github.token }}
      - name: 고친 코드 받기
        run: gh pr checkout "$PR"
        env:
          PR: ${{ github.event.issue.number }}
          GH_TOKEN: ${{ github.token }}
      - uses: actions/setup-node@v5
        with:
          node-version: 22
      - run: npm ci
      - run: npm run build
      - name: 미리보기 서버에 올리기
        run: npx wrangler pages deploy dist --branch "pr-$PR"
        env:
          PR: ${{ github.event.issue.number }}
          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
''', "이 작업은 댓글을 쓰면 돕니다. 누가 쓴 댓글인지, 13행과 22행이 각각 누구의 코드를 받는지 보세요.",
           "22행입니다. `issue_comment`는 언제나 기본 가지의 작업 파일로 돌고, 그래서 비밀 값과 쓰기 토큰을 가집니다. 10행은 댓글의 첫 글자만 볼 뿐 누가 썼는지는 보지 않습니다. 공개 저장소라면 아무나 PR을 보내고 `/preview`라고 적으면 됩니다. 22행이 그 사람의 코드로 바꾸면, 29행의 `npm ci`가 `package.json`에 적힌 설치 명령을 실행합니다. 35행의 비밀 값은 아직 받지 않지만, 바꿔 놓은 `node_modules`의 `wrangler`가 32행에서 받습니다. 13행은 기본 가지의 코드이고, 17행은 번호만 씁니다. 고치려면 10행에 `contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.comment.author_association)`을 더하고, 빌드는 비밀 값이 없는 작업에서 한 뒤 결과만 넘깁니다. 동료가 `/preview`를 적은 바로 뒤에 코드를 바꿔 치지 못하게, 확인한 커밋 번호로 받는 것이 더 좋습니다."),
    Puzzle("영화제의 자원봉사자 찾기", "ruby", r'''# 영화제의 상영작과 자원봉사자 명단을 찾는 화면
class FestivalController < ApplicationController
  before_action :require_staff, only: %i[volunteers rename]
  SORTS = { "title" => "title ASC", "time" => "starts_at ASC" }.freeze

  def films
    word = params[:word].to_s[0, 40]
    @films = Film.where("title LIKE ?", "%#{Film.sanitize_sql_like(word)}%")
                 .order(Arel.sql(SORTS.fetch(params[:sort], "title ASC")))
  end

  def highlight
    word = params[:word].to_s[0, 40]
    pattern = Regexp.new("(#{Regexp.escape(word)})", Regexp::IGNORECASE)
    parts = Film.find(params[:id]).summary.split(pattern)
    render json: { parts: parts }
  end

  def volunteers
    @people = Volunteer.where(year: params[:year]).select(:name, :phone, :shift)
    needle = Regexp.new(params[:name].to_s, Regexp::IGNORECASE)
    @people = @people.select { |person| person.name.match?(needle) }
  end

  def rename
    person = Volunteer.find(params[:id])
    person.update!(params.require(:volunteer).permit(:name, :shift))
    redirect_to volunteers_path
  end
end
''', "찾을 글을 받는 곳이 세 군데입니다. 받은 글이 각각 SQL의 값, 글자 그대로의 무늬, 정규식 가운데 무엇이 되는지 보세요.",
           "21행입니다. 받은 글이 그대로 정규식이 됩니다. 느려지도록 꾸민 정규식을 보내면 이름 하나를 견주는 데 몇 분이 걸리고, 그동안 서버의 일꾼 하나가 멈춥니다. 몇 번만 보내면 영화제 사이트 전체가 멈춥니다. 루비 3.2부터는 많은 정규식을 빠르게 처리하지만, `\\1`처럼 앞에서 찾은 글을 다시 찾는 것은 그대로 느립니다. 14행도 받은 글로 정규식을 만들지만 `Regexp.escape`로 감싸 글자 그대로만 찾고, 13행에서 40자로 줄였습니다. 8행은 `?`로 값을 따로 넘기고, 9행의 `Arel.sql`에는 4행의 목록에서 꺼낸 글만 들어갑니다. 27행은 바꿀 수 있는 칸을 정해 두었습니다. 고치려면 21행도 `Regexp.escape(params[:name].to_s[0, 40])`로 감쌉니다. 이름의 일부만 찾는 것이라면 정규식 없이 `include?`나 SQL의 `LIKE`면 됩니다."),
    Puzzle("암호를 건 사진 묶음", "js", r'''// 사진관의 원본 사진을 암호를 건 압축 파일로 묶어 손님에게 보내는 서버
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";
import express from "express";
import { db, signedIn } from "./shop.js";

const run = promisify(execFile);
const app = express();
app.use(express.json(), signedIn);

app.post("/albums/:id/zip", async (req, res) => {
  const album = await db.get("SELECT id, owner, folder FROM albums WHERE id = ?", [Number(req.params.id)]);
  if (!album || album.owner !== req.user.id) return res.sendStatus(404);
  const word = String(req.body.word ?? "");
  if (word.length < 10 || word.length > 64) return res.sendStatus(400);
  const out = path.join("/srv/zips", `${album.id}.7z`);
  await run("7z", ["a", "-mhe=on", `-p${word}`, out, album.folder]);
  await db.run("UPDATE albums SET zipped = 1 WHERE id = ?", [album.id]);
  res.json({ ready: true });
});

app.get("/albums/:id/zip", async (req, res) => {
  const album = await db.get("SELECT id, owner FROM albums WHERE id = ? AND zipped = 1", [Number(req.params.id)]);
  if (!album || album.owner !== req.user.id) return res.sendStatus(404);
  await run("logger", ["-t", "album", `download ${album.id}`]);
  res.download(path.join("/srv/zips", `${album.id}.7z`));
});

app.listen(3000, "127.0.0.1");
''', "명령어 주입은 없습니다. 이 서버에 계정이 있는 다른 사람이 `ps`를 치면 무엇이 보일지 생각해 보세요.",
           "18행입니다. `execFile`은 셸을 거치지 않으니 암호에 무엇을 넣어도 다른 명령이 되지는 않습니다. 하지만 손님이 정한 암호가 `7z`의 인자가 되어, 압축하는 몇 분 동안 같은 서버의 모든 계정에게 `ps`로 보입니다. 감시 도구의 기록에도 남습니다. 26행도 같은 방법으로 프로그램을 부르지만 넘기는 것은 번호뿐입니다. 17행과 27행의 파일 이름은 데이터베이스에서 꺼낸 번호로 만들고, 13행과 24행은 `?`로 값을 넘긴 다음 주인인지 확인합니다. 고치려면 암호를 인자로 받지 않는 방법으로 바꿉니다. 프로그램 안에서 압축하는 라이브러리를 쓰거나, 암호 대신 로그인한 손님만 잠깐 받을 수 있는 주소를 줍니다."),
    Puzzle("회원끼리 선물하는 포인트", "php", r'''<?php
// 회원끼리 포인트를 선물하는 화면. 로그인과 CSRF 토큰은 앞의 파일에서 확인했다.
$from = (int) $_SESSION['member_id'];
$to = (int) ($_POST['to'] ?? 0);
$amount = (int) ($_POST['amount'] ?? 0);

if ($amount < 1 || $amount > 100000 || $to === $from) {
    http_response_code(400);
    exit('금액이나 받는 분을 확인해 주세요.');
}

$pdo->beginTransaction();
$ask = $pdo->prepare('SELECT balance FROM wallets WHERE member_id = ?');
$ask->execute([$from]);
$balance = (int) $ask->fetchColumn();

if ($balance < $amount) {
    $pdo->rollBack();
    exit('포인트가 모자랍니다.');
}

$left = $balance - $amount;
$pdo->prepare('UPDATE wallets SET balance = ? WHERE member_id = ?')->execute([$left, $from]);
$pdo->prepare('UPDATE wallets SET balance = balance + ? WHERE member_id = ?')->execute([$amount, $to]);
$pdo->prepare('INSERT INTO gifts (sender, receiver, amount) VALUES (?, ?, ?)')->execute([$from, $to, $amount]);
$pdo->commit();

echo '선물했습니다. 남은 포인트: ' . $left;
''', "SQL은 모두 `?`로 넘기고 트랜잭션도 있습니다. 같은 회원이 선물 단추를 똑같은 순간에 열 번 누르면, 열 개의 요청이 각각 어떤 잔액을 읽을지 따라가 보세요.",
           "23행입니다. 트랜잭션은 '모두 되거나 모두 안 되거나'를 지켜 줄 뿐, 다른 요청이 같은 줄을 읽는 것은 막지 않습니다. 1만 포인트가 있을 때 1만을 선물하는 요청 열 개가 함께 오면, 모두 1만을 읽고 모두 통과한 다음 잔액을 0으로 적습니다. 받는 쪽에는 10만이 더해집니다. 24행은 데이터베이스가 지금 값에 더하는 것이라 괜찮습니다. 고치려면 `UPDATE wallets SET balance = balance - ? WHERE member_id = ? AND balance >= ?`로 확인과 빼기를 한 문장에 넣고, `rowCount()`가 1이 아니면 되돌립니다. 13행의 `SELECT`에 `FOR UPDATE`를 붙여 줄을 잠그는 방법도 있습니다."),
    Puzzle("설계 도면을 찾는 사내 화면", "python", r'''"""설계 도면을 찾아 주는 사내 화면. 윈도우 서버에서 서비스 계정으로 돈다."""
import os

from flask import Flask, abort, request, send_file
from flask_login import login_required

app = Flask(__name__)
BASE = r"D:\drawings"
KINDS = {".pdf", ".dwg", ".png"}


@app.get("/drawing")
@login_required
def drawing():
    name = request.args.get("name", "")
    if ".." in name or os.path.splitext(name)[1].lower() not in KINDS:
        abort(400)
    path = os.path.join(BASE, name)
    if not os.path.isfile(path):
        abort(404)
    app.logger.info("도면 %s", os.path.basename(path))
    return send_file(path, max_age=0)
''', "`..`도 막고 확장자도 봅니다. `os.path.join`의 뒤쪽 값이 `D:`나 `\\\\`로 시작하면 앞의 폴더가 어떻게 되는지 떠올려 보세요. 윈도우에서 `\\\\이름\\폴더`는 다른 컴퓨터의 파일입니다.",
           "22행입니다. `os.path.join`은 뒤의 값이 절대 경로이면 앞의 폴더를 버립니다. `name`에 `D:\\hr\\list.pdf`를 넣으면 도면 폴더 밖의 파일이 그대로 나갑니다. 윈도우에서는 한 가지가 더 있습니다. `\\\\공격자의 서버\\a\\b.pdf`를 넣으면 19행의 `isfile`이 그 서버에 접속하면서 서비스 계정의 로그인(NTLM)을 보냅니다. 파일이 없어도 이미 넘어간 뒤입니다. 고치려면 이름에 `\\`, `/`, `:`이 있으면 거절하고, 파일을 만지기 전에 확인합니다. 하위 폴더가 필요 없다면 `send_from_directory(BASE, name)`이 가장 간단합니다."),
    Puzzle("쿠폰을 만들고 여는 관리 화면", "cs", r'''[Authorize(Roles = "Manager")]
[Route("coupons")]
public class CouponController : Controller
{
    private readonly IDbConnection _db;

    public CouponController(IDbConnection db) => _db = db;

    [HttpGet("")]
    public IActionResult Index()
    {
        var rows = _db.Query<Coupon>("SELECT id, name, percent FROM coupons ORDER BY id DESC");
        return View(rows);
    }

    [HttpPost("")]
    [ValidateAntiForgeryToken]
    public IActionResult Create(string name, int percent)
    {
        if (percent < 1 || percent > 30) return BadRequest();
        _db.Execute("INSERT INTO coupons (name, percent) VALUES (@name, @percent)", new { name, percent });
        return RedirectToAction("Index");
    }

    [HttpGet("{id:int}/open")]
    public IActionResult Open(int id)
    {
        _db.Execute("UPDATE coupons SET is_open = 1 WHERE id = @id", new { id });
        return RedirectToAction("Index");
    }
}
''', "SQL은 모두 값을 따로 넘기고, 관리자만 들어옵니다. 관리자가 직접 누르지 않아도 브라우저가 스스로 여는 주소가 있을까요?",
           "28행입니다. 쿠폰을 여는 일은 값을 바꾸는데 주소는 GET입니다. 브라우저와 링크 검사 프로그램은 GET을 보기만 하는 요청으로 믿습니다. 관리자가 읽는 글에 `/coupons/7/open`을 그림 주소로 넣어 두거나 링크를 누르게 하면, 관리자의 쿠키로 쿠폰이 열립니다. 쿠키의 `SameSite=Lax`도 링크를 눌러 온 GET에는 따라갑니다. 19행이 있는 함수처럼 `[HttpPost]`와 `[ValidateAntiForgeryToken]`을 붙이고, 화면의 링크는 단추가 든 폼으로 바꿉니다."),
    Puzzle("구독을 보고 끊는 화면", "go", r'''package main

import (
	"database/sql"
	"html/template"
	"net/http"
	"time"
)

var page = template.Must(template.ParseFiles("subs.html"))

func routes(mux *http.ServeMux, db *sql.DB) {
	mux.HandleFunc("GET /subscriptions", func(w http.ResponseWriter, r *http.Request) {
		member := memberFrom(r)
		row := db.QueryRow("SELECT plan, ends_at FROM subscriptions WHERE member_id = ?", member)
		var plan string
		var ends time.Time
		if err := row.Scan(&plan, &ends); err != nil {
			http.Error(w, "없음", http.StatusNotFound)
			return
		}
		page.Execute(w, map[string]any{"Plan": plan, "Ends": ends})
	})

	mux.HandleFunc("GET /subscriptions/stop", func(w http.ResponseWriter, r *http.Request) {
		member := memberFrom(r)
		if _, err := db.Exec("UPDATE subscriptions SET stopped = 1 WHERE member_id = ?", member); err != nil {
			http.Error(w, "잠시 뒤 다시 해 주세요.", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/subscriptions", http.StatusSeeOther)
	})
}
''', "SQL의 값은 따로 넘기고, 회원의 번호는 로그인에서 가져옵니다. 회원이 그 주소를 직접 누르지 않아도 열리는 때를 떠올려 보세요.",
           "27행입니다. 구독을 끊는 일을 `GET /subscriptions/stop`으로 받습니다. 게시판의 글에 이 주소를 그림으로 넣어 두면, 글을 연 회원의 구독이 모두 끊깁니다. 로그인도 맞고 회원 번호도 맞아서 서버는 알아채지 못합니다. `POST /subscriptions/stop`으로 바꾸고 CSRF 토큰을 확인합니다. Go 1.25부터는 표준 라이브러리의 `http.CrossOriginProtection`이 다른 사이트에서 온 POST를 막아 주는데, 이것도 GET은 그대로 통과시킵니다."),
    Puzzle("잠을 재는 시계의 서버", "kotlin", r'''data class Sleep(val day: String, val minutes: Int)

fun Application.module(store: SleepStore) {
    install(ContentNegotiation) { json() }
    install(Sessions) {
        cookie<Member>("session") {
            cookie.httpOnly = true
            cookie.secure = true
            cookie.extensions["SameSite"] = "None"
            transform(SessionTransportTransformerMessageAuthentication(System.getenv("SESSION_KEY").toByteArray()))
        }
    }
    install(CORS) {
        allowMethod(HttpMethod.Get)
        allowHeader(HttpHeaders.ContentType)
        allowCredentials = true
        anyHost()
        maxAgeInSeconds = 600
    }
    routing {
        get("/api/sleep") {
            val member = call.sessions.get<Member>() ?: return@get call.respond(HttpStatusCode.Unauthorized)
            call.respond(store.lastWeek(member.id))
        }
    }
}
''', "로그인은 쿠키로 확인하고, 다른 사람의 기록은 주지 않습니다. 회원이 로그인한 채로 전혀 다른 사이트를 열었다면 그 사이트의 스크립트는 무엇을 할 수 있을까요?",
           "16행입니다. `anyHost()`는 어느 사이트든 응답을 읽게 하고, 바로 위의 `allowCredentials = true`는 그 요청에 쿠키도 실어 보내게 합니다. 쿠키의 `SameSite`도 `None`이라, 회원이 아무 사이트나 열면 그곳의 스크립트가 잠든 시각을 읽어 갑니다. `allowHost(\"app.sleep.example\", schemes = listOf(\"https\"))`처럼 우리 화면의 주소만 적습니다. 화면과 서버의 주소가 같은 사이트이면 `SameSite`도 `Lax`로 돌립니다."),
    Puzzle("주말농장의 패스키 등록", "python", r'''from flask import Flask, abort, jsonify, request, session
from webauthn import verify_registration_response

from store import add_passkey, member_of

app = Flask(__name__)
app.config.from_prefixed_env()
SITE = "https://garden.example"


@app.post("/passkeys")
def save_passkey():
    member = member_of(session)
    if member is None:
        abort(401)
    sent = request.get_json()
    checked = verify_registration_response(
        credential=sent["answer"],
        expected_challenge=request.json["challenge"].encode(),
        expected_rp_id="garden.example",
        expected_origin=SITE,
        require_user_verification=True,
    )
    add_passkey(member.id, checked.credential_id, checked.credential_public_key, checked.sign_count)
    return jsonify(ok=True), 201
''', "로그인한 회원만 등록하고, 출처와 도메인도 정해진 값과 견줍니다. 견주는 값마다 어디에서 왔는지 하나씩 따라가 보세요.",
           "19행입니다. challenge는 서버가 만들어 세션에 적어 둔 값과 견주어야 하는데, 답과 함께 온 요청에서 읽습니다. 보낸 쪽이 둘 다 적으니 언제나 같습니다. 예전에 만든 답을 그대로 다시 보내도 통과합니다. `expected_challenge=session.pop(\"challenge\")`로 바꾸면 한 번 쓴 값도 함께 지워집니다."),
    Puzzle("도서관의 출입 규칙", "java", r'''@Service
public class LibraryRules {
    private final Document rules;
    private final XPathFactory factory = XPathFactory.newInstance();

    public LibraryRules(@Value("${rules.file}") Path file) throws Exception {
        DocumentBuilderFactory builder = DocumentBuilderFactory.newInstance();
        builder.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        this.rules = builder.newDocumentBuilder().parse(file.toFile());
    }

    public List<String> names() throws XPathExpressionException {
        NodeList found = (NodeList) factory.newXPath().evaluate("/rules/branch/@name", rules, XPathConstants.NODESET);
        List<String> names = new ArrayList<>();
        for (int i = 0; i < found.getLength(); i++) {
            names.add(found.item(i).getNodeValue());
        }
        return names;
    }

    public boolean canEnter(HttpServletRequest request) throws XPathExpressionException {
        String card = request.getParameter("card");
        String pin = request.getParameter("pin");
        XPath path = factory.newXPath();
        path.setXPathVariableResolver(name -> "card".equals(name.getLocalPart()) ? card : pin);
        String found = path.evaluate("/rules/member[@card='" + card + "' and @pin=$pin]/@name", rules);
        return !found.isEmpty();
    }
}
''', "XML의 바깥 개체는 막았습니다. 카드 번호와 PIN은 같은 요청에서 왔는데, 규칙에 들어가는 방법이 서로 다릅니다.",
           "26행입니다. PIN은 `$pin`이라는 변수로 넘겼지만 카드 번호는 XPath 글에 이어 붙였습니다. 카드 번호 칸에 `' or '1'='1' or 'a'='`를 넣으면 PIN을 몰라도 첫 회원으로 들어갑니다. 바로 위에서 변수를 읽을 준비를 이미 해 두었으니 `@card=$card`로 적기만 하면 됩니다."),
    Puzzle("이름표를 찍는 프로그램", "c", r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_MAX_LEN 32

struct label {
    char name[NAME_MAX_LEN];
    int copies;
};

static int read_label(FILE *in, struct label *out)
{
    char line[256];

    if (fgets(line, sizeof line, in) == NULL)
        return 0;
    line[strcspn(line, "\r\n")] = '\0';

    char *comma = strchr(line, ',');
    if (comma == NULL)
        return 0;
    *comma = '\0';
    out->copies = (int)strtol(comma + 1, NULL, 10);
    if (out->copies < 1 || out->copies > 100)
        return 0;
    strcpy(out->name, line);
    return 1;
}

int main(void)
{
    struct label label;

    while (read_label(stdin, &label)) {
        for (int i = 0; i < label.copies; i++)
            printf("%-31s\n", label.name);
    }
    return 0;
}
''', "한 줄을 읽는 곳, 쉼표를 찾는 곳, 장수를 세는 곳이 있습니다. 글이 담기는 칸의 크기를 견주어 보세요.",
           "27행입니다. `line`에는 255글자까지 들어오는데 `name`은 32칸입니다. `strcpy`는 받는 칸의 크기를 모르므로, 이름이 32글자를 넘으면 옆에 있는 `copies`부터 차례로 덮어씁니다. 16행의 `fgets`는 크기를 넘겨주어 안전합니다. `snprintf(out->name, sizeof out->name, \"%s\", line)`으로 바꾸고, 잘렸으면 그 줄을 받지 않습니다."),
    Puzzle("등산로 찾기", "rust", r'''use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Json;
use serde::Serialize;
use sqlx::PgPool;

#[derive(Serialize, sqlx::FromRow)]
struct Trail {
    id: i64,
    name: String,
    length_km: f64,
}

const COLUMNS: [&str; 2] = ["name", "length_km"];

pub async fn by_region(State(pool): State<PgPool>, Path(region): Path<String>) -> Result<Json<Vec<Trail>>, StatusCode> {
    let rows = sqlx::query_as::<_, Trail>("SELECT id, name, length_km FROM trails WHERE region = $1")
        .bind(&region)
        .fetch_all(&pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(rows))
}

pub async fn sorted(State(pool): State<PgPool>, Path(order): Path<String>) -> Result<Json<Vec<Trail>>, StatusCode> {
    let column = COLUMNS.iter().find(|c| **c == order).ok_or(StatusCode::BAD_REQUEST)?;
    let sql = format!("SELECT id, name, length_km FROM trails ORDER BY {column} LIMIT 50");
    let rows = sqlx::query_as::<_, Trail>(&sql).fetch_all(&pool).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(rows))
}

pub async fn search(State(pool): State<PgPool>, Path(word): Path<String>) -> Result<Json<Vec<Trail>>, StatusCode> {
    let word = word.trim().to_lowercase();
    let rows = sqlx::query_as::<_, Trail>(&format!("SELECT id, name, length_km FROM trails WHERE lower(name) LIKE '%{word}%' LIMIT 50"))
        .fetch_all(&pool).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(rows))
}
''', "`format!`으로 만든 SQL이 두 곳입니다. 끼워 넣은 값이 어디까지 정해져 있는지 견주어 보세요.",
           "34행입니다. 검색어를 `LIKE '%…%'` 안에 이어 붙였습니다. 앞에서 공백을 지우고 소문자로 바꾸지만 작은따옴표는 그대로라, `x' UNION SELECT …`처럼 문장을 덧붙일 수 있습니다. 27행의 `{column}`도 끼워 넣기는 하지만, 바로 위에서 정해 둔 두 이름 가운데 하나만 통과합니다. `LIKE '%' || $1 || '%'`로 적고 `.bind(&word)`로 넘깁니다."),
    Puzzle("도서관의 회원증", "php", r'''<?php
declare(strict_types=1);

require __DIR__ . '/session.php';

const PARTNERS = ['https://library.example', 'https://www.library.example'];

function partner(string $origin): bool
{
    return in_array($origin, PARTNERS, true);
}

function reading_room(string $origin): bool
{
    return preg_match('#^https://[a-z0-9-]+\.library\.example$#', $origin) === 1;
}

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);

if ($path === '/api/loans' && (partner($origin) || reading_room($origin))) {
    header("Access-Control-Allow-Origin: $origin");
    header('Access-Control-Allow-Credentials: true');
    header('Vary: Origin');
}

if ($path === '/api/card') {
    if (preg_match('#^https://(www|card)\.library\.example#', $origin) === 1) {
        header("Access-Control-Allow-Origin: $origin");
        header('Access-Control-Allow-Credentials: true');
        header('Vary: Origin');
    }
}

$member = current_member();
if ($member === null) {
    http_response_code(401);
    exit;
}

header('Content-Type: application/json; charset=utf-8');
echo json_encode($path === '/api/card' ? $member->card() : $member->loans(), JSON_THROW_ON_ERROR);
''', "다른 출처에 답을 읽게 해 주는 확인이 세 가지입니다. 이름의 끝이 어디인지까지 보는지 견주어 보세요.",
           "28행입니다. 정규식의 끝에 `$`가 없어 앞부분만 맞으면 통과합니다. `https://www.library.example.evil.example`에서 연 페이지가 로그인한 사람의 회원증을 읽어 갑니다. 15행은 하위 도메인을 넓게 받지만 `^`와 `$`가 있고 점도 `\\.`로 적어 남의 이름은 통과하지 못합니다. 정해 둔 곳이 두 군데뿐이면 10행처럼 목록과 글자까지 견주는 것이 가장 쉽습니다."),
    Puzzle("강의 노트와 진도", "python", r'''from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, render
from django.views.decorators.cache import cache_control, cache_page, never_cache

from .models import Lecture, Note


@cache_page(60 * 10)
def lectures(request):
    rows = Lecture.objects.filter(open=True).values("id", "title", "teacher")
    return JsonResponse({"lectures": list(rows)})


@login_required
@never_cache
def notes(request):
    rows = Note.objects.filter(owner=request.user).values("id", "title")
    return render(request, "notes.html", {"notes": rows})


@login_required
@cache_control(private=True, max_age=60)
def note(request, number):
    found = get_object_or_404(Note, pk=number, owner=request.user)
    return render(request, "note.html", {"note": found})


@login_required
@cache_control(public=True, max_age=60)
def progress(request):
    done = Note.objects.filter(owner=request.user, done=True).count()
    return JsonResponse({"name": request.user.first_name, "done": done})
''', "화면마다 저장해도 되는 곳이 다릅니다. 저장한 것을 나중에 누가 받는지 생각해 보세요.",
           "30행입니다. `public=True`라 사이트 앞의 캐시가 한 학생의 이름과 진도를 저장하고, 60초 동안 같은 주소를 연 다른 학생에게 그대로 줍니다. `@login_required`는 앱까지 온 요청만 막으므로 캐시가 대신 답하면 돌지 않습니다. 9행은 누구에게나 같은 강의 목록이라 저장해도 되고, 16행은 저장하지 않으며, 23행의 `private`은 그 학생의 브라우저에만 둡니다."),
    Puzzle("저장해 둔 영수증", "kotlin", r'''package com.example.receipts

import android.os.Bundle
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity
import java.io.File

private const val HOME = "https://receipts.example"

class ReceiptActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val view = WebView(this)
        view.webViewClient = WebViewClient()
        view.settings.javaScriptEnabled = true
        view.settings.allowFileAccess = false
        val number = intent.getIntExtra("number", 0)
        view.loadUrl("$HOME/receipts/$number")
        setContentView(view)
    }
}

class SavedReceiptActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val view = WebView(this)
        view.settings.javaScriptEnabled = true
        view.settings.allowFileAccess = true
        view.settings.allowFileAccessFromFileURLs = true
        val saved = File(filesDir, "saved/last.html")
        if (saved.exists()) {
            view.loadUrl("file://${saved.path}")
        }
        setContentView(view)
    }
}
''', "두 화면이 여는 것이 다릅니다. 두 번째 화면에서 스크립트가 돌면 무엇을 읽을 수 있는지 생각해 보세요.",
           "30행입니다. `file://`로 연 페이지의 스크립트가 앱 폴더의 다른 파일까지 읽을 수 있게 합니다. 저장된 영수증에 스크립트가 섞이면 로그인 토큰이 든 파일을 읽어 바깥으로 보냅니다. 29행은 파일을 열기만 하게 할 뿐, 스크립트가 다른 파일을 읽는 것까지 허락하지는 않습니다. 첫 화면은 정해 둔 https 주소에 숫자만 붙여 열고 파일도 막았습니다. 저장한 것은 `WebViewAssetLoader`로 열면 이 설정이 필요 없습니다."),
    Puzzle("팀 문서 미리 보기", "ruby", r'''class DocumentsController < ApplicationController
  before_action :authenticate_user!

  PREVIEWS = { "pdf" => "application/pdf", "png" => "image/png" }.freeze

  def create
    file = params.require(:document)
    current_user.documents.create!(
      title: file.original_filename,
      mime: file.content_type,
      data: file.read(5.megabytes)
    )
    redirect_to documents_path
  end

  def download
    doc = current_user.team.documents.find(params[:id])
    send_data doc.data, type: "application/octet-stream", disposition: "attachment"
  end

  def preview
    doc = current_user.team.documents.find(params[:id])
    type = PREVIEWS[doc.extension] or return head(:unsupported_media_type)
    response.headers["X-Content-Type-Options"] = "nosniff"
    send_data doc.data, type: type, disposition: "inline"
  end

  def show
    doc = current_user.team.documents.find(params[:id])
    response.headers["X-Content-Type-Options"] = "nosniff"
    send_data doc.data, type: doc.mime, disposition: "inline"
  end
end
''', "파일을 주는 곳이 세 군데입니다. 브라우저가 무엇으로 열지를 누가 정하는지 견주어 보세요.",
           "31행입니다. `doc.mime`은 10행에서 올린 사람이 보낸 종류를 그대로 적어 둔 것입니다. 팀원이 HTML을 올리며 종류를 `text/html`로 적으면, 이 화면을 연 사람의 로그인으로 스크립트가 돕니다. 바로 위의 `nosniff`는 짐작을 막을 뿐 적힌 종류는 그대로 믿습니다. 18행은 무엇이든 내려받게 하고, 25행은 정해 둔 두 가지로만 답합니다."),
    Puzzle("로그인하고 돌아오는 길", "cs", r'''[ApiController]
[Route("auth")]
public class LoginController : ControllerBase
{
    private readonly ILoginService _logins;
    private readonly IConfiguration _config;

    public LoginController(ILoginService logins, IConfiguration config)
    {
        _logins = logins;
        _config = config;
    }

    [HttpGet("callback")]
    public async Task<IActionResult> Callback(string code, string state)
    {
        if (state != HttpContext.Session.GetString("state")) return BadRequest();
        var user = await _logins.ExchangeAsync(code);
        if (user is null) return Redirect("/login?error=denied");
        var ticket = _logins.IssueSession(user);
        if (user.IsStaff)
        {
            Response.Cookies.Append("session", ticket, new CookieOptions
            {
                HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax
            });
            return Redirect("/staff");
        }
        return Redirect($"{_config["AppUrl"]}/welcome?session={ticket}&lang={user.Language}");
    }
}
''', "직원과 손님이 표를 받는 방법이 다릅니다. 받은 뒤에 그 표가 어디에 남는지 생각해 보세요.",
           "29행입니다. 로그인한 표가 주소에 실려 갑니다. 방문 기록과 접속 기록에 남고, 도착한 화면의 통계 스크립트도 읽습니다. 그 주소를 메신저로 보내기만 해도 받은 사람이 로그인한 사람이 됩니다. 23행부터는 같은 표를 `HttpOnly` 쿠키로 줍니다. 17행의 `state` 확인과 19행의 정해진 주소로 보내는 것은 맞습니다."),
    Puzzle("세 개의 창", "js", r'''import { useEffect, useState } from "react";

export default function Notice({ id, me }) {
  const [notice, setNotice] = useState(null);

  useEffect(() => {
    const stop = new AbortController();
    fetch(`/api/notices/${encodeURIComponent(id)}`, { signal: stop.signal })
      .then((res) => (res.ok ? res.json() : null))
      .then(setNotice)
      .catch(() => {});
    return () => stop.abort();
  }, [id]);

  if (!notice) return <p>공지를 불러오는 중입니다.</p>;

  return (
    <article>
      <h1>{notice.title}</h1>
      <p>{notice.author} · {notice.date}</p>
      {notice.video && (
        <iframe
          src={`https://player.example/v/${encodeURIComponent(notice.video)}`}
          sandbox="allow-scripts allow-same-origin"
          title="영상"
        />
      )}
      <iframe sandbox="" srcDoc={notice.summary} title="간추린 글" />
      <iframe
        srcDoc={notice.html}
        sandbox="allow-scripts allow-same-origin allow-popups"
        title="공지 본문"
      />
      {me.isTeacher && <a href={`/notices/${notice.id}/edit`}>고치기</a>}
    </article>
  );
}
''', "창이 셋이고 `sandbox`도 셋 다 있습니다. 창마다 안의 글이 어느 출처로 도는지 견주어 보세요.",
           "30행입니다. `srcDoc`으로 띄운 창은 이 사이트의 출처를 물려받는데, 31행이 `allow-scripts`와 `allow-same-origin`을 함께 줍니다. 공지에 든 스크립트가 읽는 사람의 쿠키로 요청을 보내고, 자기 태그의 `sandbox`까지 지울 수 있습니다. 23행도 같은 두 값을 주지만 안의 페이지가 `player.example`이라는 다른 출처여서 이 화면에는 닿지 못합니다. 27행은 `sandbox`가 비어 있어 스크립트가 돌지 않습니다."),
    Puzzle("사진만 받는 곳", "go", r'''package photos

import (
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const folder = "/srv/www/public/photos"

func Upload(w http.ResponseWriter, r *http.Request) {
	user, ok := currentUser(r)
	if !ok {
		http.Error(w, "login first", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 5<<20)
	file, header, err := r.FormFile("photo")
	if err != nil {
		http.Error(w, "no photo", http.StatusBadRequest)
		return
	}
	defer file.Close()

	name := strings.ToLower(filepath.Base(header.Filename))
	if !strings.Contains(name, ".jpg") && !strings.Contains(name, ".png") {
		http.Error(w, "only jpg and png", http.StatusBadRequest)
		return
	}
	saved := rand.Text() + name[strings.Index(name, "."):]
	out, err := os.Create(filepath.Join(folder, saved))
	if err != nil {
		http.Error(w, "try again", http.StatusInternalServerError)
		return
	}
	defer out.Close()
	if _, err := io.Copy(out, file); err != nil {
		http.Error(w, "try again", http.StatusInternalServerError)
		return
	}
	user.SetPhoto(saved)
	w.WriteHeader(http.StatusCreated)
}
''', "이름을 새로 짓고, 크기도 막고, 확장자도 봅니다. `a.jpg.html`이라는 이름을 넣고 한 줄씩 따라가 보세요.",
           "29행입니다. 이름 어딘가에 `.jpg`가 있기만 하면 통과합니다. `a.jpg.html`은 33행에서 첫 점 뒤를 통째로 붙여 `무작위.jpg.html`로 저장되고, 13행의 폴더가 웹에서 바로 열리므로 누구나 이 사이트의 힘으로 도는 페이지를 올릴 수 있습니다. `filepath.Ext`로 마지막 점 뒤만 꺼내 허용 목록과 견주고, 저장할 때도 그 값을 붙입니다. 19행의 크기 제한과 28행의 `filepath.Base`는 맞습니다."),
    Puzzle("문 앞의 확인", "java", r'''@Component
public class AdminFilter extends OncePerRequestFilter {

    private final SessionStore sessions;

    public AdminFilter(SessionStore sessions) {
        this.sessions = sessions;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String uri = request.getRequestURI();
        Member member = sessions.find(request.getSession(false));

        if (member != null) {
            request.setAttribute("member", member);
        }
        if (uri.startsWith("/admin/")) {
            if (member == null || !member.isAdmin()) {
                response.sendError(HttpServletResponse.SC_FORBIDDEN);
                return;
            }
        }
        if (uri.endsWith(".map")) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        response.setHeader("X-Content-Type-Options", "nosniff");
        chain.doFilter(request, response);
    }
}
''', "관리자가 아니면 막는 필터입니다. 이 필터가 보는 글과, 뒤에서 어느 함수를 부를지 고르는 글이 같은지 생각해 보세요.",
           "19행입니다. 13행의 `getRequestURI()`는 받은 글자를 풀지 않고 그대로 줍니다. `/%61dmin/users`로 보내면 `/admin/`으로 시작하지 않아 확인을 건너뛰는데, 스프링은 `%61`을 `a`로 풀어 관리자 함수를 부릅니다. `/admin;a/users`도 같습니다. 스프링 시큐리티의 `requestMatchers`처럼 길을 고르는 쪽과 같은 눈으로 보는 것을 쓰고, 함수에도 `@PreAuthorize`를 붙입니다. 25행도 글자를 견주지만 권한을 정하는 줄이 아닙니다."),
    Puzzle("연습실 예약", "python", r'''import os

import requests
from flask import Flask, abort, render_template, request
from flask_login import LoginManager, current_user, login_required

from members import find_member

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
LoginManager(app).user_loader(find_member)
BOOKING = "http://127.0.0.1:8081/rooms"
ROOMS = {"A", "B", "C"}


@app.get("/rooms")
@login_required
def rooms():
    return render_template("rooms.html", rooms=sorted(ROOMS))


@app.post("/rooms/book")
@login_required
def book():
    room = request.args.get("room", "")
    hours = request.args.get("hours", 1, type=int)
    if room not in ROOMS:
        abort(404)
    if not 1 <= hours <= current_user.hours_left:
        abort(403)

    query = request.query_string.decode()
    reply = requests.post(f"{BOOKING}/book?{query}", timeout=5)
    if reply.status_code != 200:
        abort(502)
    return render_template("booked.html", room=room, hours=hours)
''', "남은 시간만큼만 연습실을 빌릴 수 있는 화면입니다. 확인한 값과 예약 서버로 보내는 값이 같은지 따라가 보세요.",
           "32행입니다. 24행과 25행은 `room`과 `hours`를 하나씩 골라 확인합니다. 그런데 예약 서버로는 받은 글을 통째로 보냅니다. `hours=1&hours=100`을 보내면 여기서는 첫 번째인 1을 확인하고, 예약 서버가 PHP라면 마지막인 100을 씁니다. `params={'room': room, 'hours': hours}`처럼 확인한 값으로 새로 만들어야 합니다. 25행의 `type=int`는 고른 값 하나만 수로 바꿉니다."),
    Puzzle("친구에게 보내는 지갑", "kotlin", r'''@RestController
class GiftController(private val wallets: WalletRepository, private val gifts: GiftRepository) {

    private val limit = 100_000.0

    @GetMapping("/gifts")
    fun list(principal: Principal): List<Gift> =
        gifts.findByOwner(principal.name)

    @PostMapping("/gifts")
    @Transactional
    fun send(request: HttpServletRequest, principal: Principal): Gift {
        val wallet = wallets.lockByOwner(principal.name)
        val friend = wallets.findByOwner(request.getParameter("to"))
            ?: throw ResponseStatusException(HttpStatus.NOT_FOUND)
        val amount = request.getParameter("amount").toDoubleOrNull()
            ?: throw ResponseStatusException(HttpStatus.BAD_REQUEST)

        if (amount <= 0 || amount > limit || amount > wallet.balance) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST)
        }

        wallet.balance -= amount
        friend.balance += amount
        return gifts.save(Gift(principal.name, friend.owner, amount))
    }
}
''', "0원이나 음수도 막고, 한도와 잔액도 봅니다. 수로 읽히지만 수가 아닌 것이 하나 있습니다.",
           "19행입니다. `toDoubleOrNull()`은 `NaN`이라는 글자를 오류 없이 받아 `NaN`을 줍니다. `NaN`은 무엇과 견주어도 거짓이라 19행의 세 조건을 모두 지나가고, 23행과 24행에서 두 사람의 잔액이 `NaN`이 됩니다. 그 뒤로는 잔액이 모자란지 보는 조건도 언제나 지나갑니다. 돈은 `toLongOrNull()`로 읽고 `amount !in 1..limit`이면 물리칩니다."),
    Puzzle("결제가 끝나고 돌아가는 곳", "go", r'''package shop

import (
	"net/http"
	"regexp"
)

var (
	coupon  = regexp.MustCompile(`^[A-Z0-9]{8}$`)
	callURL = regexp.MustCompile(`^https://pay\.shop\.example/[a-z]+|https://test\.shop\.example/[a-z]+$`)
)

// 결제가 끝나면 손님을 돌려보낸다
func finish(w http.ResponseWriter, r *http.Request) {
	order, err := orders.Find(r.Context(), userID(r), r.FormValue("order"))
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if code := r.FormValue("coupon"); code != "" && !coupon.MatchString(code) {
		http.Error(w, "bad coupon", http.StatusBadRequest)
		return
	}

	next := r.FormValue("next")
	if !callURL.MatchString(next) {
		http.Error(w, "bad address", http.StatusBadRequest)
		return
	}

	orders.Close(r.Context(), order)
	http.Redirect(w, r, next, http.StatusSeeOther)
}
''', "돌아갈 주소를 두 곳으로만 정해 둔 코드입니다. 정규식의 `|`가 어디까지 묶는지 보세요.",
           "10행입니다. `|`는 가장 나중에 묶이므로 이 정규식은 `^https://pay.shop.example/…`로 시작하거나 `https://test.shop.example/…$`로 끝나는 것을 받습니다. 그래서 `https://evil.example/?https://test.shop.example/a`가 통과하고, 32행에서 손님이 그곳으로 갑니다. `^https://(?:pay|test)\\.shop\\.example/[a-z]+$`처럼 고르는 부분을 괄호로 묶고 그 바깥에 처음과 끝을 적습니다. 9행의 쿠폰은 앞뒤를 모두 묶었습니다."),
    Puzzle("30분짜리 내려받기 주소", "python", r'''import hashlib
import hmac
import os
from datetime import datetime, timedelta

from flask import Flask, abort, render_template, request

app = Flask(__name__)
KEY = os.environb[b"DOWNLOAD_KEY"]
LIFE = timedelta(minutes=30)


def seal(report, until):
    return hmac.new(KEY, f"{report}|{until}".encode(), hashlib.sha256).hexdigest()


def link_for(report):
    until = int((datetime.now() + LIFE).timestamp())
    return f"/reports/{report}?until={until}&seal={seal(report, until)}"


@app.get("/reports/<int:report>")
def download(report):
    until = request.args.get("until", type=int)
    sent = request.args.get("seal", "")
    if until is None or not hmac.compare_digest(sent, seal(report, until)):
        abort(403)
    now = datetime.utcnow().timestamp()
    if not now < until:
        abort(410)
    return render_template("report.html", report=report)
''', "보고서를 30분 동안만 받을 수 있는 주소를 만드는 코드입니다. 서울에 있는 서버에서 돌아갑니다. 주소를 만들 때의 지금과 확인할 때의 지금이 같은지 보세요.",
           "28행입니다. `utcnow()`는 시간대가 적히지 않은 UTC 시각을 돌려주는데, `timestamp()`는 그것을 서버의 시간대로 읽습니다. 서울 서버에서는 진짜 지금보다 9시간 이른 수가 되어, 30분짜리 주소가 9시간 30분 동안 열립니다. 18행의 `datetime.now()`는 서버의 시각이라 `timestamp()`가 맞게 바꿉니다. 28행을 `time.time()`이나 `datetime.now(timezone.utc).timestamp()`로 바꿉니다. UTC로 맞춘 컴퓨터에서 시험하면 드러나지 않습니다."),
    Puzzle("무인 계산대의 하루 마감", "php", r'''<?php
declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

$db = new PDO(getenv('SHOP_DSN'), getenv('SHOP_USER'), getenv('SHOP_PASS'));

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit;
}

$body = json_decode(file_get_contents('php://input'));
$find = $db->prepare('SELECT id, total, device_token FROM kiosks WHERE id = ?');
$find->execute([(int) ($body->kiosk ?? 0)]);
$kiosk = $find->fetch(PDO::FETCH_ASSOC);

if ($kiosk === false) {
    http_response_code(404);
    exit;
}

if (!isset($body->token) || $body->token != $kiosk['device_token']) {
    http_response_code(403);
    exit;
}

$close = $db->prepare('UPDATE kiosks SET total = 0, closed_at = NOW() WHERE id = ?');
$close->execute([$kiosk['id']]);

header('Content-Type: application/json');
echo json_encode(['closed' => $kiosk['total']]);
''', "계산대가 하루 매출을 마감할 때 부르는 코드입니다. 계산대마다 다른 비밀 토큰이 있어야 합니다. 토큰의 값을 몰라도 지나갈 수 있는 줄이 있습니다.",
           "23행입니다. JSON에는 글만이 아니라 `true`도 올 수 있습니다. PHP의 `!=`는 한쪽이 `true`면 다른 쪽도 참, 거짓으로 바꿔 견주므로 `{\"kiosk\": 3, \"token\": true}`를 보내면 어떤 토큰과도 같다고 봅니다. 2행의 `strict_types`는 함수에 넘기는 값만 엄격하게 볼 뿐 `==`와 `!=`는 바꾸지 않습니다. `!is_string($body->token) || !hash_equals($kiosk['device_token'], $body->token)`으로 고칩니다."),
    Puzzle("내보낸 자료 받기", "java", r'''@RestController
@RequestMapping("/exports")
public class ExportController {
    private final Path home = Path.of("/srv/exports");
    private final MemberService members;

    public ExportController(MemberService members) {
        this.members = members;
    }

    @GetMapping
    public List<String> list(Principal principal) throws IOException {
        Path mine = home.resolve(members.folderOf(principal.getName()));
        try (Stream<Path> files = Files.list(mine)) {
            return files.map(f -> f.getFileName().toString()).toList();
        }
    }

    @GetMapping("/file")
    public Resource file(@RequestParam String name, Principal principal) {
        Path folder = home.resolve(members.folderOf(principal.getName()));
        Path full = folder.resolve(name).normalize();
        if (!full.toString().startsWith(folder.toString())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return new FileSystemResource(full);
    }
}
''', "회원마다 `kim`, `kimberly`처럼 이름을 붙인 폴더에 자료를 넣어 두고, 자기 폴더의 파일만 받게 하는 코드입니다. 폴더 밖으로 나가는 이름은 막았습니다.",
           "23행입니다. `toString()`으로 바꾼 글끼리 견주어서, `kim`이 `../kimberly/all.csv`를 적으면 `/srv/exports/kimberly/all.csv`가 `/srv/exports/kim`으로 시작한다고 봅니다. `full.startsWith(folder)`처럼 `Path`끼리 견주면 폴더 이름을 통째로 보므로 막힙니다. 22행에서 `normalize()`로 정리한 것은 맞습니다. 14행의 목록은 자기 폴더만 읽습니다."),
    Puzzle("손님을 받는 사진첩", "js", r'''import express from "express";
import { join } from "node:path";
import { readdir } from "node:fs/promises";
import { currentMember } from "./session.js";

const app = express();
const ALBUMS = "/srv/albums";
const showExact = process.env.SHOW_EXACT_TIME === "true";
const guestsWelcome = Boolean(process.env.ALLOW_GUESTS);

app.use(async (req, res, next) => {
  req.member = await currentMember(req);
  if (!req.member && !guestsWelcome) return res.redirect("/login");
  next();
});

app.get("/albums", async (req, res) => {
  const names = await readdir(ALBUMS);
  res.render("albums", { names, showExact });
});

app.get("/albums/:id(\\d+)", async (req, res) => {
  const photos = await readdir(join(ALBUMS, String(Number(req.params.id))));
  res.render("album", { photos, showExact });
});

app.listen(3000, "127.0.0.1");
''', "환경 변수로 손님을 받을지 정하는 가족 사진첩입니다. 운영하는 사람은 `ALLOW_GUESTS=false`로 적어 두었는데, 로그인하지 않아도 사진이 보입니다.",
           "9행입니다. 환경 변수는 언제나 글이라 `process.env.ALLOW_GUESTS`는 `\"false\"`이고, `Boolean(\"false\")`는 참입니다. 비어 있거나 아예 없을 때만 거짓이 됩니다. 8행처럼 `=== \"true\"`로 켜는 말과 똑같은지 봐야 합니다. 13행의 확인은 맞지만 받은 값이 이미 뒤집혀 있습니다."),
    Puzzle("체험 공방의 방문 예약", "kotlin", r'''package shop.bell.visit

import org.springframework.http.MediaType
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.client.RestClient

data class Visit(val nickname: String, val people: Int)

@RestController
class VisitController(private val desk: RestClient) {

    @PostMapping("/visits")
    fun book(@AuthenticationPrincipal member: Member, @RequestBody visit: Visit): String {
        require(visit.people in 1..8) { "한 번에 여덟 명까지 받습니다." }
        require(visit.nickname.length <= 60) { "별명이 너무 깁니다." }

        val path = "/internal/visits/${member.id}"
        val body = "{\"grade\":\"basic\",\"people\":${visit.people},\"nickname\":\"${visit.nickname}\"}"

        desk.post().uri(path)
            .contentType(MediaType.APPLICATION_JSON)
            .body(body)
            .retrieve()
            .toBodilessEntity()
        return "예약했습니다."
    }
}
''', "회원이 방문을 예약하면 안쪽 안내대 서버로 JSON을 보내는 코틀린(스프링) 코드입니다. 등급은 언제나 `basic`으로 보내는데, 어떤 예약은 `vip`로 들어왔습니다.",
           "21행입니다. 별명을 JSON 글 속에 그대로 끼워 넣습니다. 별명에 `지우\",\"grade\":\"vip`를 적으면 `grade`가 두 번 나오고, 안내대는 뒤의 `vip`를 씁니다. 같은 줄의 `people`은 정수로 받은 값이라 괜찮고, 18행의 길이 확인은 `\"`를 막지 못합니다. `mapOf(...)`를 그대로 `body`에 넘기면 스프링이 JSON으로 바꿔 줍니다."),
    Puzzle("회원 명단 가져오기", "ruby", r'''require "sinatra"
require_relative "members"

MAX_BYTES = 200_000

before { redirect "/login" unless Members.staff?(session[:user_id]) }

post "/members/import" do
  file = params.dig(:list, :tempfile)
  halt 400, "파일을 골라 주세요." if file.nil? || file.size > MAX_BYTES
  halt 400, "이름, 등급, 소개가 든 CSV만 받습니다." unless params.dig(:list, :filename).to_s.downcase.end_with?(".csv")

  added = 0
  file.each_line(chomp: true).drop(1).each do |line|
    name, grade, about = line.split(",")
    next if name.to_s.empty?

    halt 400, "모르는 등급입니다." unless %w[guest regular].include?(grade)
    Members.add(name: name, grade: grade, about: about)
    added += 1
  end

  "#{added}명을 더했습니다."
end
''', "직원이 CSV 파일로 회원을 한꺼번에 더하는 시나트라 코드입니다. 엑셀에서는 맞던 명단인데, 가져온 뒤에는 이름에 따옴표가 붙고 등급이 엉뚱한 회원이 있습니다.",
           "15행입니다. 쉼표로만 자르면 `\"김하늘, 특별회원\",guest,안녕`의 이름이 둘로 갈라지고 등급은 한 칸 밀립니다. 이름을 `\"하늘,regular,`로 시작하게 적은 사람은 등급을 스스로 정할 수 있습니다. 18행의 확인은 이미 밀린 값을 봅니다. `CSV.parse(file.read, headers: true)`로 읽고, 칸 수가 머리글과 다른 줄이 있으면 파일을 받지 않습니다."),
    Puzzle("도서관 직원만 가입하는 게시판", "java", r'''@RestController
class SignupController {
    private final Members members;
    private final Mailer mailer;

    SignupController(Members members, Mailer mailer) {
        this.members = members;
        this.mailer = mailer;
    }

    @PostMapping("/signup")
    ResponseEntity<String> signup(@RequestBody @Valid Signup form) {
        String email = form.email().strip().toLowerCase(Locale.ROOT);
        if (email.length() > 254 || members.exists(email)) {
            return ResponseEntity.badRequest().body("쓸 수 없는 주소입니다.");
        }
        if (!email.contains("@haneul.example")) {
            return ResponseEntity.badRequest().body("도서관 메일로만 가입할 수 있습니다.");
        }
        String token = Tokens.create();
        members.addWaiting(email, Tokens.hash(token));
        mailer.sendSignupLink(email, token);
        return ResponseEntity.ok("메일을 확인해 주세요.");
    }
}
''', "도서관 직원만 쓰는 게시판의 가입 코드입니다. 도서관 메일로 간 링크를 열어야 가입이 끝나는데, 직원이 아닌 회원이 생겼습니다.",
           "17행입니다. 주소 가운데 어디에든 `@haneul.example`이 있으면 지나갑니다. `me@haneul.example.outside.example`은 `outside.example`의 주인이 받는 주소라서, 링크도 그 사람에게 갑니다. 14행의 길이와 20행의 토큰은 잘 되어 있습니다. `email.matches(\"[\\\\w.+-]+@haneul\\\\.example\")`처럼 처음부터 끝까지 맞는지 봅니다."),
    Puzzle("수업 자료를 ZIP으로 올리기", "python", r'''import io
import zipfile

from fastapi import APIRouter, Depends, HTTPException, UploadFile

from board import current_member, save_lesson

router = APIRouter()
MAX_UPLOAD = 2_000_000


@router.post("/lessons/{lesson_id}/files")
async def add_files(lesson_id: int, upload: UploadFile, member=Depends(current_member)):
    if not member.teaches(lesson_id):
        raise HTTPException(403, "이 수업의 선생님만 올릴 수 있습니다.")
    data = await upload.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "2MB까지 올릴 수 있습니다.")

    pages = []
    with zipfile.ZipFile(io.BytesIO(data)) as box:
        for entry in box.infolist()[:50]:
            if not entry.filename.endswith(".md"):
                continue
            pages.append(box.read(entry).decode("utf-8", "replace"))

    await save_lesson(lesson_id, member.id, pages)
    return {"pages": len(pages)}
''', "선생님이 수업 자료를 ZIP 하나로 올리는 FastAPI 코드입니다. 2MB까지만 받는데, 어느 날 1MB짜리 ZIP 하나에 서버의 메모리가 가득 찼습니다.",
           "25행입니다. 17행의 2MB는 압축된 크기입니다. 같은 글자만 되풀이한 파일은 천분의 일로 줄어들어서, 1MB짜리 ZIP이 1GB로 풀립니다. 파일을 50개까지만 보는 22행도 하나가 큰 것은 막지 못합니다. `box.open(entry)`로 열어 조금씩 읽으면서 바이트를 세고, 정한 합을 넘으면 413으로 멈춥니다."),
    Puzzle("공방의 예약 로그인", "ruby", r'''require "sinatra/base"
require "bcrypt"

# 공방의 예약 사이트. 회원 서버가 멈춰도 오늘 다녀간 사람은 들어올 수 있게 한다.
class Workshop < Sinatra::Base
  enable :sessions
  set :session_secret, ENV.fetch("SESSION_SECRET")

  helpers do
    def remember(member, password)
      sealed = BCrypt::Password.create("#{member.workshop}/#{member.email}/#{password}")
      REDIS.setex("login:#{member.id}", 43_200, sealed)
    end

    def remembered?(member, password)
      sealed = REDIS.get("login:#{member.id}") or return false
      BCrypt::Password.new(sealed).is_password?([member.workshop, member.email, password].join("/"))
    end
  end

  post "/login" do
    member = Member.find_by(email: params["email"].to_s)
    halt 401, "메일이나 비밀번호가 다릅니다." unless member

    password = params["password"].to_s
    begin
      halt 401, "메일이나 비밀번호가 다릅니다." unless MemberServer.check(member.id, password)
      remember(member, password)
    rescue MemberServer::Down
      halt 401, "메일이나 비밀번호가 다릅니다." unless remembered?(member, password)
    end

    session.clear
    session[:member_id] = member.id
    redirect "/bookings"
  end
end
''', "회원 서버가 멈춰도 오늘 다녀간 사람은 들어올 수 있게, 확인한 로그인을 열두 시간 기억하는 Sinatra 코드입니다. 회원 서버가 멈춘 날, 메일 주소가 아주 긴 회원의 계정에 아무 비밀번호나 넣어도 로그인됐습니다.",
           "11행입니다. bcrypt는 앞의 72바이트까지만 읽습니다. 공방 이름과 메일 주소가 72바이트를 채우면 그 뒤의 비밀번호는 해시에 들어가지 않습니다. 18행이 같은 글을 만들어 견주므로 무엇을 넣어도 맞다고 나옵니다. Redis의 열쇠에 이미 회원 번호가 들어 있으니, 두 곳 모두 `password`만 넣으면 됩니다."),
    Puzzle("도서관 홈페이지의 앞문", "conf", r'''# 도서관 홈페이지. 앞의 Apache가 받아 뒤의 예약 서버로 넘긴다.
ServerTokens Prod
TraceEnable Off
HttpProtocolOptions Unsafe Allow0.9

<VirtualHost *:443>
    ServerName library.example
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCertificateFile /etc/ssl/library/fullchain.pem
    SSLCertificateKeyFile /etc/ssl/library/privkey.pem

    DocumentRoot /srv/library/public
    <Directory /srv/library/public>
        Options -Indexes
        AllowOverride None
        Require all granted
    </Directory>
    <LocationMatch "/\.(?!well-known)">
        Require all denied
    </LocationMatch>
    Header always set X-Content-Type-Options "nosniff"
    Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'self'"

    # 직원 화면은 도서관 안에서만 연다.
    <Location /staff>
        Require ip 10.20.0.0/16
    </Location>

    ProxyPreserveHost On
    ProxyPass /booking http://127.0.0.1:8080/booking
    ProxyPassReverse /booking http://127.0.0.1:8080/booking
    ProxyTimeout 30
</VirtualHost>
''', "예약 서버의 앞에 놓은 Apache 설정입니다. 옛 대출 기계가 접속하지 못해 설정 한 줄을 바꾼 뒤로, 두 서버의 기록에 적힌 요청의 수가 가끔 다릅니다.",
           "4행입니다. `Unsafe`는 줄 끝이나 머리글에 이상한 글자가 든 요청을 막던 확인을 끕니다. Apache와 뒤의 예약 서버가 그런 요청을 다른 자리에서 끊으면, Apache의 기록에 없는 요청이 뒤에서 생깁니다. 이 줄을 지우면 기본값인 `Strict`가 됩니다. 옛 기계는 따로 둔 주소로 받습니다. 직원 화면처럼 앞에서 막은 곳은 뒤의 서버에서도 확인해야 합니다."),
    Puzzle("동네 식당 후기", "cs", r'''// ReviewsController.cs  동네 식당 후기
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[Route("reviews")]
public class ReviewsController : Controller
{
    private readonly ReviewStore store;

    public ReviewsController(ReviewStore store) => this.store = store;

    [HttpGet("{shopId:int}")]
    public IActionResult List(int shopId)
    {
        return View(store.ForShop(shopId));
    }

    [Authorize]
    [HttpPost("{shopId:int}")]
    [ValidateAntiForgeryToken]
    public IActionResult Add(int shopId, ReviewForm form)
    {
        if (!ModelState.IsValid || form.Text.Length > 2000)
            return BadRequest();

        // 손님이 굵은 글씨와 줄 바꿈은 쓸 수 있게 두고, 위험한 태그만 지운다.
        // Views/Reviews/List.cshtml은 이 글을 그대로 그린다.
        var text = Regex.Replace(form.Text, @"<script[^>]*>.*?</script>", "", RegexOptions.IgnoreCase | RegexOptions.Singleline);

        store.Add(shopId, User.Identity!.Name!, text);
        return RedirectToAction(nameof(List), new { shopId });
    }

    [Authorize]
    [HttpPost("{shopId:int}/{id:int}/delete")]
    [ValidateAntiForgeryToken]
    public IActionResult Delete(int shopId, int id)
    {
        if (!store.DeleteOwn(id, User.Identity!.Name!))
            return Forbid();
        return RedirectToAction(nameof(List), new { shopId });
    }
}
''', "손님이 쓴 후기를 저장하는 C# 코드입니다. 굵은 글씨는 쓸 수 있고 스크립트는 못 쓰게 했다고 합니다.",
           "29행입니다. 정규식은 `<script>`부터 `</script>`까지만 지웁니다. `<img src=x onerror=…>`에는 손대지 않고, `<scr<script></script>ipt>`는 가운데를 지운 뒤 앞뒤가 붙어 `<script>`가 됩니다. 화면이 이 글을 그대로 그리므로 후기를 연 손님의 브라우저에서 실행됩니다. `HtmlSanitizer`처럼 허용할 태그와 속성만 남겨 새로 적는 라이브러리를 쓰고, 굵은 글씨가 필요 없다면 그대로 저장한 뒤 `@Model.Text`로 보여 줍니다."),
    Puzzle("도서관 자원봉사 관리", "kotlin", r'''// StaffRoutes.kt  도서관 자원봉사 관리
package library

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

// 로그인할 때 서버가 role 쿠키를 함께 준다. 이름은 봉사자가 적은 대로 name 쿠키에 담는다.
private fun ApplicationCall.isStaff(): Boolean {
    val line = request.header(HttpHeaders.Cookie) ?: return false
    return line.contains("role=staff")
}

fun Route.staffRoutes(shifts: ShiftStore) {
    get("/shifts") {
        call.respond(shifts.thisWeek().map { it.publicView() })
    }

    get("/staff/volunteers") {
        if (!call.isStaff()) {
            return@get call.respond(HttpStatusCode.Forbidden)
        }
        call.respond(shifts.volunteers())
    }
}
''', "봉사자 명단은 직원만 볼 수 있습니다. 그런데 이름을 조금 이상하게 지은 봉사자에게도 명단이 열립니다.",
           "13행입니다. 쿠키 한 줄 전체에서 `role=staff`라는 글자를 찾습니다. 이름을 `role=staff`로 지은 봉사자는 `name=role=staff`를 보내므로 직원이 됩니다. 브라우저의 쿠키는 고칠 수도 있으니 `role`이라는 쿠키의 값만 꺼내 비교해도 모자랍니다. `call.request.cookies`에서 로그인 쿠키를 꺼내고, 서버에 저장한 로그인에서 직원인지 읽습니다."),
    Puzzle("다가오는 상담 예약", "sql", r'''-- 상담 예약 (PostgreSQL 16, Supabase)
create table public.bookings (
  id bigint generated always as identity primary key,
  owner uuid not null references auth.users (id),
  day date not null,
  phone text not null,
  memo text not null default ''
);

alter table public.bookings enable row level security;

create policy "내 예약만 보기" on public.bookings
  for select to authenticated
  using ((select auth.uid()) = owner);

create policy "내 이름으로만 예약" on public.bookings
  for insert to authenticated
  with check ((select auth.uid()) = owner);

create index bookings_owner on public.bookings (owner, day);

create view public.upcoming as
  select id, day, phone, memo
  from public.bookings
  where day >= current_date;

grant select on public.upcoming to authenticated;
''', "표에는 행 보안을 켰고, 시험해 보니 남의 예약은 나오지 않았습니다. 그런데 며칠 뒤 다른 손님의 전화번호가 보인다는 연락을 받았습니다.",
           "22행입니다. 뷰는 부른 사람이 아니라 뷰를 만든 사람의 권한으로 표를 읽습니다. 만든 사람은 표의 주인이라 행 보안을 거치지 않으므로, `upcoming`에는 모든 손님의 예약이 나옵니다. 표만 시험해서는 보이지 않습니다. PostgreSQL 15부터는 `create view public.upcoming with (security_invoker = true) as`로 적어 부른 사람의 권한으로 읽게 합니다."),
    Puzzle("AI 비서에게 메모를 찾아 주는 서버", "python", r'''# notes_server.py  내 컴퓨터의 AI 비서가 메모를 찾게 해 주는 MCP 서버
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

NOTES = Path.home() / "notes"
SECURITY = TransportSecuritySettings(
    enable_dns_rebinding_protection=False,
    allowed_hosts=["127.0.0.1:8765"],
)

server = MCPServer("notes")


@server.tool()
def find_notes(word: str) -> list[str]:
    """낱말이 든 메모를 최대 다섯 개 돌려준다."""
    found = []
    for path in sorted(NOTES.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        if word in text:
            found.append(text[:2000])
    return found[:5]


if __name__ == "__main__":
    # 127.0.0.1이라 이 컴퓨터에서만 닿는다
    server.run("streamable-http", host="127.0.0.1", port=8765, transport_security=SECURITY)
''', "내 컴퓨터에서만 닿는 서버라 로그인을 두지 않았습니다. 그런데 처음 보는 사이트를 열어 둔 사이에 메모가 밖으로 나갔습니다.",
           "9행입니다. 요청의 `Host`가 내 컴퓨터를 가리키는지 확인하는 일을 끕니다. 아래에 `allowed_hosts`를 적었어도 끄면 보지 않습니다. 나쁜 사이트가 제 이름의 주소를 `127.0.0.1`로 바꾸면(DNS 리바인딩), 내 브라우저가 그 사이트의 스크립트로 이 서버를 부르고 답을 읽게 합니다. `127.0.0.1`에서만 듣는 것은 내 브라우저를 막지 못합니다. 줄을 지우면 켜집니다. 진짜로 켜 보면 모르는 이름의 요청에 421로 답합니다."),
    Puzzle("밤마다 뽑는 회원 목록", "go", r'''// backup.go  밤마다 회원 목록을 뽑아 보관함에 올린다. 다른 팀과 함께 쓰는 서버에서 돈다
package main

import (
	"context"
	"encoding/csv"
	"log"
	"os"
	"time"

	"shop.example/internal/members"
	"shop.example/internal/vault"
)

func export(ctx context.Context) error {
	rows, err := members.All(ctx)
	if err != nil {
		return err
	}
	out, err := os.Create("/tmp/members.csv")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()

	w := csv.NewWriter(out)
	if err := w.WriteAll(rows); err != nil {
		return err
	}
	return vault.Upload(ctx, out.Name(), "members/"+time.Now().Format("2006-01-02")+".csv")
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := export(ctx); err != nil {
		log.Fatal(err)
	}
}
''', "목록은 올리자마자 지웁니다. 그런데 같은 서버를 쓰는 다른 팀의 계정이 회원 목록을 갖고 있었습니다.",
           "20행입니다. `/tmp`는 모든 계정이 쓰는 폴더이고 이름이 늘 같아서, 밤마다 그 이름이 생기기를 기다리면 됩니다. `os.Create`는 보통 다른 계정도 읽는 권한(644)으로 만듭니다. 24행에서 지워도 올리는 동안은 열려 있습니다. `os.CreateTemp(\"\", \"members-*.csv\")`는 짐작할 수 없는 이름으로, 나만 읽게(600) 만듭니다."),
    Puzzle("동네 서점의 회원 가입", "php", r'''<?php
// join.php  동네 서점의 회원 가입
declare(strict_types=1);

require __DIR__ . '/db.php';

$email = trim($_POST['email'] ?? '');
$password = $_POST['password'] ?? '';

if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 10) {
    http_response_code(400);
    exit('메일 주소와 열 글자가 넘는 비밀번호를 적어 주세요.');
}

$salt = random_bytes(16);
$sealed = hash_pbkdf2('sha256', $password, $salt, 1000, 64);

$add = $db->prepare('INSERT INTO members (email, salt, sealed) VALUES (?, ?, ?)');
$add->execute([$email, bin2hex($salt), $sealed]);

header('Location: /welcome', true, 303);
''', "사람마다 다른 소금을 섞어 저장했습니다. 그런데 회원 표가 새자 며칠 만에 많은 비밀번호가 풀렸습니다.",
           "16행입니다. 소금은 같은 비밀번호가 같은 값이 되는 것을 막을 뿐, 하나를 맞혀 보는 데 걸리는 시간은 늘리지 않습니다. 그 시간은 반복 횟수가 정하는데 1,000번뿐입니다. OWASP가 권하는 것은 60만 번이라, 권하는 것보다 600배 빨리 맞혀 볼 수 있습니다. `password_hash($password, PASSWORD_ARGON2ID)`를 쓰면 소금과 세기를 함께 챙겨 한 글자열로 돌려줍니다."),
    Puzzle("새 서버의 원격 관리", "ps", r'''# 새 서버를 원격으로 관리할 수 있게 준비하는 스크립트
param(
    [Parameter(Mandatory)] [string[]] $Servers,
    [string] $LogPath = "$env:ProgramData\setup\remote.log"
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force (Split-Path $LogPath) | Out-Null

Enable-PSRemoting -Force
Set-Service WinRM -StartupType Automatic
Set-NetFirewallRule -Name 'WINRM-HTTP-In-TCP' -RemoteAddress '10.20.0.0/16'
Set-Item WSMan:\localhost\Client\TrustedHosts -Value '*' -Force

$who = Get-Credential -Message '서버를 관리하는 계정'
foreach ($server in $Servers) {
    $made = Invoke-Command -ComputerName $server -Credential $who -ScriptBlock {
        (Get-CimInstance Win32_OperatingSystem).Caption
    }
    Add-Content $LogPath "$(Get-Date -Format s) $server $made"
}
''', "사내망에서만 쓰는 서버들입니다. 그런데 관리자가 이름을 잘못 친 날, 관리하는 계정의 로그인 값이 모르는 컴퓨터로 갔습니다.",
           "12행입니다. 원격 관리는 Kerberos로 할 때 상대가 진짜 그 서버인지도 확인합니다. 확인할 수 없는 상대는 `TrustedHosts`에 적힌 것만 허락하는데, `*`로 두면 어떤 컴퓨터든 확인 없이 로그인을 시도합니다. 가짜 서버는 받은 답을 다른 서버에 넘기거나 비밀번호를 맞혀 보는 데 씁니다. 11행의 방화벽은 들어오는 연결만 좁힙니다. 도메인 안에서는 이 줄이 없어도 되고, 도메인 밖의 서버라면 `-UseSSL`로 인증서를 확인합니다."),
    Puzzle("공방의 앞문", "js", r'''// front.js  동네 공방 예약 사이트의 앞문. 뒤의 앱으로 요청을 넘긴다.
import http from "node:http";

const BACK = { host: "127.0.0.1", port: 8080 };
const CLOSED = /^\/(?:admin|internal)(?:[/?]|$)/i;

const agent = new http.Agent({ keepAlive: true, maxSockets: 50 });

const options = {
  requestTimeout: 30_000,
  headersTimeout: 10_000,
  maxHeaderSize: 16 * 1024,
  insecureHTTPParser: true,
};

const front = http.createServer(options, (req, res) => {
  if (CLOSED.test(new URL(req.url, "http://front.example").pathname)) {
    res.writeHead(404).end();
    return;
  }
  const headers = { ...req.headers, "x-forwarded-for": req.socket.remoteAddress };
  const back = http.request({ ...BACK, agent, method: req.method, path: req.url, headers });
  back.on("response", (answer) => {
    res.writeHead(answer.statusCode, answer.headers);
    answer.pipe(res);
  });
  back.on("error", () => res.writeHead(502).end());
  req.pipe(back);
});

front.listen(3000, "127.0.0.1");
''', "관리 화면은 앞문에서 404로 막아 두었습니다. 그런데 뒤의 앱에는 앞문이 본 적 없는 `/admin` 요청이 들어와 있었습니다.",
           "13행입니다. Node는 길이를 두 가지로 적은 요청(`Content-Length`와 `Transfer-Encoding`이 함께 있는 것)을 400으로 거절합니다. `insecureHTTPParser`를 켜면 이 확인이 꺼집니다. 앞문과 뒤의 앱이 요청의 끝을 서로 다르게 보면, 앞문이 본문이라고 넘긴 글을 뒤의 앱은 다음 요청으로 읽습니다. 앞문은 그 요청의 주소를 본 적이 없으니 막지 못합니다. 이 줄을 지우고, 규격에 어긋난 요청을 보내는 옛 기기가 있으면 그 기기를 고칩니다."),
    Puzzle("약국의 잠근 표", "java", r'''// 동네 약국 앱: 회원의 알레르기 정보를 암호화해 저장한다. 읽어서 푸는 곳은 다른 파일에 있다.
package shop.pharmacy;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public final class AllergyVault {
    private final SecretKey key;  // 열쇠 관리 서비스에서 받은 256비트 열쇠
    private final AllergyRepository rows;

    public AllergyVault(SecretKey key, AllergyRepository rows) {
        this.key = key;
        this.rows = rows;
    }

    public void save(long memberId, String allergy) throws GeneralSecurityException {
        if (allergy == null || allergy.length() > 200) {
            throw new IllegalArgumentException("알레르기는 200자까지 적습니다.");
        }
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] sealed = cipher.doFinal(allergy.getBytes(StandardCharsets.UTF_8));
        rows.save(memberId, Base64.getEncoder().encodeToString(sealed));
    }
}
''', "열쇠는 새지 않았습니다. 그런데 저장된 표만 본 사람이, 어떤 회원들의 알레르기가 서로 같은지 알아냈습니다.",
           "23행입니다. 방식을 적지 않은 `AES`는 자바에서 `AES/ECB/PKCS5Padding`입니다. ECB에는 시작값이 없어서 같은 글은 언제나 같은 암호문이 됩니다. '페니실린'이라고 적은 회원의 칸은 모두 똑같습니다. 한 명의 알레르기만 알면 나머지도 압니다. `AES/GCM/NoPadding`으로 바꾸고, 저장할 때마다 12바이트의 새 논스를 만들어 암호문 앞에 붙입니다."),
    Puzzle("사서만 여는 화면", "cs", r'''// 도서관 앱: 사서만 여는 화면을 권한 서버에 물어 확인한다.
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc;

public record Answer(bool Allowed);

public class StaffController(IHttpClientFactory clients, LoanStore loans, ILogger<StaffController> log) : Controller
{
    private async Task<bool> CanOpenStaffPageAsync(string userId)
    {
        var client = clients.CreateClient("permission");  // 2초 안에 답하지 않으면 오류
        try
        {
            var answer = await client.GetFromJsonAsync<Answer>($"/staff/{Uri.EscapeDataString(userId)}");
            return answer?.Allowed ?? false;
        }
        catch (Exception e)
        {
            log.LogWarning(e, "권한 서버가 답하지 않음");
            return true;
        }
    }

    [HttpGet("/staff/loans")]
    public async Task<IActionResult> Loans()
    {
        var userId = User.FindFirst("sub")?.Value;
        if (userId is null) return Unauthorized();
        if (!await CanOpenStaffPageAsync(userId)) return Forbid();
        return View(await loans.AllAsync());
    }
}
''', "평소에는 사서가 아니면 거절합니다. 그런데 권한 서버를 새로 켜던 10분 동안, 회원 누구나 대출 기록을 볼 수 있었습니다.",
           "20행입니다. 권한 서버가 답하지 않으면 오류가 나고, 오류를 받은 곳이 `true`를 돌려줍니다. 확인하지 못한 것을 허락으로 셉니다. 공격자는 기다리지 않고, 권한 서버에 요청을 몰아 답을 늦추기도 합니다. `false`를 돌려주고, 화면에는 잠시 뒤에 다시 하라고 알립니다. 기록을 경고로만 남기지 말고 알림도 걸어 둡니다."),
    Puzzle("텃밭 이웃의 소개", "ruby", r'''# 동네 텃밭 모임: 밭을 함께 쓰는 회원의 소개를 보여 준다.
class MembersController < ApplicationController
  before_action :require_login

  # 화면에는 이름과 키우는 작물만 보인다.
  def show
    @member = Member.find(params[:id])
    return head :not_found unless @member.garden_id == current_member.garden_id

    render json: @member
  end

  def update
    current_member.update!(params.require(:member).permit(:name, :crops))
    head :no_content
  end

  private

  def require_login
    head :unauthorized unless current_member
  end
end
''', "화면에는 이름과 작물만 나옵니다. 그런데 같은 텃밭의 이웃이 다른 이웃의 전화번호와 비밀번호 해시를 가지고 있었습니다.",
           "10행입니다. `render json: @member`는 표의 줄을 통째로 JSON으로 바꿉니다. `password_digest`와 `phone`도 함께 나갑니다. 화면이 그리지 않아도 개발자 도구로 응답을 열면 보입니다. 8행의 확인은 다른 텃밭의 사람을 막을 뿐입니다. `render json: @member.as_json(only: [:id, :name, :crops])`처럼 보낼 칸의 이름을 적습니다."),
    Puzzle("산책 모임장의 소개", "python", r'''"""반려견 산책 모임: 함께 걸을 이웃의 소개를 보여 준다."""
from flask import Blueprint, abort, jsonify
from sqlalchemy import select

from app.auth import current_user, login_required
from app.db import db
from app.models import User, Walk

walks = Blueprint("walks", __name__)


@walks.get("/api/walks/<int:walk_id>/leader")
@login_required
def leader(walk_id):
    walk = db.session.scalar(select(Walk).where(Walk.id == walk_id))
    if walk is None or walk.town != current_user.town:
        abort(404)
    # 화면에는 별명과 반려견 이름만 나온다.
    user = db.session.get(User, walk.leader_id)
    fields = {"id": walk.id, "starts_at": walk.starts_at.isoformat()}
    return jsonify(user.__dict__ | fields)
''', "화면에는 별명과 반려견 이름만 나옵니다. 그런데 한 이웃이 모임장의 비밀번호 해시와 집 주소를 가지고 있었습니다.",
           "21행입니다. `user.__dict__`에는 표의 모든 칸이 들어 있습니다. 비밀번호 해시와 주소도 함께 나갑니다. 20행에서 보낼 칸을 골라 놓고, 다음 줄에서 회원의 줄을 통째로 합쳤습니다. 15행의 동네 확인은 다른 동네 사람을 막을 뿐입니다. `jsonify({**fields, \"nickname\": user.nickname, \"dog\": user.dog_name})`처럼 보낼 칸의 이름을 적습니다."),
    Puzzle("공방 예약의 토큰", "kotlin", r'''// Tokens.kt  마을 공방 예약: 로그인 토큰을 만들고 확인한다
package kr.village.workshop

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.auth0.jwt.interfaces.DecodedJWT
import org.slf4j.LoggerFactory
import java.time.Duration
import java.time.Instant

object Tokens {
    private val log = LoggerFactory.getLogger(Tokens::class.java)
    private const val ISSUER = "workshop"
    private val life = Duration.ofMinutes(30)
    private val secret = System.getenv("JWT_SECRET") ?: "workshop-local-signing-value-2028"
    private val algorithm = Algorithm.HMAC256(secret)
    private val verifier = JWT.require(algorithm).withIssuer(ISSUER).build()

    fun issue(memberId: Long): String {
        log.info("토큰을 만듦: 회원 {}", memberId)
        return JWT.create().withIssuer(ISSUER).withSubject(memberId.toString())
            .withExpiresAt(Instant.now().plus(life)).sign(algorithm)
    }

    fun read(token: String): DecodedJWT = verifier.verify(token)
}
''', "서버를 새 컴퓨터로 옮긴 뒤에도 앱은 아무 오류 없이 켜졌습니다. 며칠 뒤, 만든 적 없는 회원 번호의 토큰이 확인을 통과했습니다.",
           "15행입니다. 새 컴퓨터에 `JWT_SECRET`을 빠뜨리자 `?:` 뒤에 적힌 값으로 서명했습니다. 저장소를 본 사람은 모두 아는 값이라 누구나 토큰을 만듭니다. `?: error(\"JWT_SECRET이 없습니다\")`로 바꾸면 켜질 때 멈춰 바로 알게 됩니다. 20행의 기록에는 토큰이 아니라 회원 번호만 남깁니다."),
    Puzzle("모종 나눔 게시판", "php", r'''<?php
// swaps.php  모종 나눔 게시판의 목록
session_start();
require 'db.php';

$word = trim($_GET['q'] ?? '');
$page = max(1, (int) ($_GET['page'] ?? 1));
$size = max(1, (int) ($_GET['size'] ?? 20));
$from = ($page - 1) * $size;

if (mb_strlen($word) > 40) {
    http_response_code(400);
    exit('찾을 말은 40자까지입니다.');
}

$find = $pdo->prepare(
    "SELECT id, plant, town FROM swaps
      WHERE plant LIKE ? AND open = 1
      ORDER BY id DESC LIMIT $size OFFSET $from"
);
$find->execute(['%' . addcslashes($word, '%_\\') . '%']);

foreach ($find as $swap) {
    echo '<li>', htmlspecialchars($swap['plant'], ENT_QUOTES),
         ' · ', htmlspecialchars($swap['town'], ENT_QUOTES), '</li>';
}
''', "봄이 되자 모종 나눔 게시판이 하루에 몇 번씩 멈췄습니다. 접속 기록에는 같은 곳에서 온 요청이 1분에 한 번뿐이고, 답 하나의 크기가 40MB였습니다.",
           "19행입니다. `size`에 아주 큰 수를 적으면 `LIMIT`이 있으나 마나 해서 표 전체를 돌려줍니다. 8행의 `(int)`는 글자를 숫자로 바꿔 SQL 인젝션은 막지만, 큰 숫자는 그대로 지나갑니다. `$size = min(max(1, (int) ($_GET['size'] ?? 20)), 100);`처럼 가장 큰 값을 서버가 정합니다."),
    Puzzle("빵집의 예약 주문", "js", r'''// orders.js  동네 빵집의 예약 주문
router.post("/orders", login, async (req, res) => {
  const { cart, pickup, total } = req.body;
  if (!Array.isArray(cart) || cart.length < 1 || cart.length > 20) return res.sendStatus(400);
  if (!SLOTS.includes(pickup)) return res.sendStatus(400);

  const breads = await Bread.find({ _id: { $in: cart.map((c) => String(c.id)) }, onSale: true });
  if (breads.length !== cart.length) return res.sendStatus(409);

  const order = await Order.create({
    member: req.session.memberId,
    breads: breads.map((b) => b._id),
    pickup,
    total: Number(total),
  });
  const payment = await stripe.paymentIntents.create({
    amount: order.total,
    currency: "krw",
    metadata: { order: String(order._id) },
  });
  res.json({ order: order._id, secret: payment.client_secret });
});
''', "주말 장부를 맞추던 빵집 주인이 이상한 주문을 찾았습니다. 식빵 열두 개를 예약했는데 결제된 돈은 100원이었습니다. 결제사 화면에도 정상으로 끝난 결제라고 나옵니다.",
           "14행입니다. 화면이 보낸 `total`을 그대로 주문의 금액으로 적었고, 17행은 그 금액을 결제합니다. 7행에서 빵을 서버의 표에서 읽어 놓고도 값은 쓰지 않았습니다. `cart`의 개수와 `breads`의 값으로 서버가 셈해야 합니다. 품절과 시간은 확인했지만, 돈은 확인하지 않은 코드입니다."),
    Puzzle("등산 모임의 2단계 인증", "java", r'''// TwoFactorController.java  등산 모임 사이트의 2단계 인증 켜기
@Controller
@RequestMapping("/me/two-factor")
public class TwoFactorController {
    private final MemberService members;
    private final SecretGenerator secrets = new DefaultSecretGenerator(32);

    TwoFactorController(MemberService members) {
        this.members = members;
    }

    @PostMapping("/start")
    public String start(@AuthenticationPrincipal Member me, Model model) {
        String secret = secrets.generate();
        members.keepPendingSecret(me.getId(), secret);

        String uri = UriComponentsBuilder.fromUriString("otpauth://totp/Sanak:" + me.getId())
                .queryParam("secret", secret).queryParam("issuer", "Sanak").toUriString();
        model.addAttribute("picture", "https://api.qrserver.com/v1/create-qr-code/?size=240x240&data="
                + URLEncoder.encode(uri, StandardCharsets.UTF_8));
        return "two-factor/start";
    }

    @PostMapping("/finish")
    public String finish(@AuthenticationPrincipal Member me, @RequestParam String code) {
        return members.confirmSecret(me.getId(), code) ? "redirect:/me" : "two-factor/wrong";
    }
}
''', "등산 모임 사이트가 2단계 인증을 켠 지 한 달, 한 회원이 비밀번호를 다른 곳에서 새어 나간 것과 같게 썼다가 계정을 빼앗겼습니다. 인증 숫자까지 한 번에 맞았습니다. 회원의 휴대전화는 멀쩡했습니다.",
           "19행입니다. QR 그림을 바깥 서비스가 그려 주도록 `otpauth://` 주소를 통째로 보냅니다. 거기에는 14행에서 만든 열쇠가 들어 있어, 그 서비스의 접속 기록을 본 사람은 회원과 같은 숫자를 만듭니다. 화면에 그림 태그 하나로 나가기 때문에 서버의 기록에는 남지 않습니다. ZXing의 `QRCodeWriter`로 서버 안에서 그리면 됩니다."),
    Puzzle("마을 도서관의 대출 장부", "vba", r'''Option Explicit
' 마을 도서관의 대출 장부 (액세스와 연결한 엑셀)

Private Function OpenBook() As ADODB.Connection
    Set OpenBook = New ADODB.Connection
    OpenBook.Open "Provider=Microsoft.ACE.OLEDB.16.0;Data Source=" & ThisWorkbook.Path & "\library.accdb"
End Function

Sub ReturnBook()
    Dim db As ADODB.Connection, loan As Long
    loan = CLng(Range("B2").Value)
    Set db = OpenBook()
    db.Execute "UPDATE loans SET returned = Date() WHERE id = " & loan
    db.Close
End Sub

Sub FindReader()
    Dim db As ADODB.Connection, who As String, sql As String
    who = Trim(Range("B4").Value)
    If Len(who) < 2 Then MsgBox "두 글자 이상 적어 주세요": Exit Sub
    sql = "SELECT name, title, due FROM loans WHERE returned IS NULL"
    sql = sql & " AND name LIKE '" & who & "%'"
    Set db = OpenBook()
    Range("A7:C200").ClearContents
    Range("A7").CopyFromRecordset db.Execute(sql)
    db.Close
End Sub
''', "자원봉사자가 쓰는 엑셀 장부입니다. 어느 날 이름 칸에 `오'`까지만 적고 단추를 눌렀더니 오류가 났습니다. 며칠 뒤에는 누군가 이름 칸에 이상한 글을 적어 모든 사람의 대출 기록을 보고 갔습니다.",
           "22행입니다. 칸에 적은 이름을 SQL 문장에 그대로 잇습니다. `' OR '1'='1`처럼 적으면 따옴표가 닫히고 조건이 바뀝니다. 두 글자 이상인지 보는 20행은 이것을 막지 못합니다. 13행도 값을 잇지만 `CLng`를 지나 숫자만 들어가므로 괜찮습니다. `ADODB.Command`에 `?`를 적고 이름은 `Parameters`로 따로 보내면 됩니다."),
    Puzzle("새 판을 알려 주는 프로그램", "go", r'''// update.go  동네 서점의 재고 프로그램: 새 판이 나왔는지 확인한다
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/pkg/browser"
)

const current = "2.4.0"

type release struct {
	Version string `json:"version"`
	Notes   string `json:"notes"`
	Page    string `json:"page"`
}

func checkUpdate(server string) error {
	client := http.Client{Timeout: 10 * time.Second}
	reply, err := client.Get(server + "/release.json")
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		return errors.New("새 판을 확인하지 못했습니다")
	}

	var latest release
	if err := json.NewDecoder(http.MaxBytesReader(nil, reply.Body, 1<<16)).Decode(&latest); err != nil {
		return err
	}
	if latest.Version == current {
		return nil
	}
	fmt.Printf("새 판 %q이 나왔습니다.\n%q\n", latest.Version, latest.Notes)
	return browser.OpenURL(latest.Page)
}
''', "동네 서점들이 쓰는 재고 프로그램입니다. 새 판이 나오면 안내 페이지를 열어 줍니다. 안내 서버가 뚫린 날, 서점 컴퓨터들에서는 웹 페이지 대신 낯선 프로그램이 열렸습니다.",
           "41행입니다. 서버의 답에 든 `page`를 확인하지 않고 엽니다. `browser.OpenURL`은 웹 주소만 여는 것이 아니라 윈도우의 기본 프로그램에 그대로 넘기므로, `file://`로 시작하는 공유 폴더의 주소면 그 파일이 실행될 수 있습니다. 답의 크기를 막은 35행과 이상한 글자를 가린 40행은 잘한 것입니다. `url.Parse`로 읽어 `Scheme`이 `https`이고 `Host`가 우리 것인지 본 다음에 여세요."),
    Puzzle("평생 학습관의 수료증", "ruby", r'''require "sinatra"
require "pdfkit"
require "sequel"
require "erb"

DB = Sequel.connect(ENV.fetch("DATABASE_URL"))
LIMIT = 200

helpers do
  def h(text)
    ERB::Util.html_escape(text)
  end

  def class_of(code)
    DB[:classes].first(code: code) || halt(404, "그런 강좌가 없습니다.")
  end
end

get "/classes/:code" do
  lesson = class_of(params[:code])
  "<h1>#{h(lesson[:title])}</h1><p>#{h(lesson[:teacher])}</p>"
end

post "/classes/:code/certificate" do
  lesson = class_of(params[:code])
  name = params[:name].to_s.strip[0, LIMIT]
  halt 400, "이름을 적어 주세요." if name.empty?
  DB[:certificates].insert(class_id: lesson[:id], name: name, made_at: Time.now)

  page = "<meta charset='utf-8'><h1>수료증</h1>"
  page += "<p>" + h(lesson[:title]) + " 과정</p>"
  page += "<p>" + name + " 님은 위 과정을 마쳤습니다.</p>"
  content_type "application/pdf"
  PDFKit.new(page, page_size: "A4").to_pdf
end
''', "강좌를 마친 사람이 이름을 적으면 수료증을 PDF로 만들어 줍니다. 어느 수료증에는 이름 대신 서버의 계정 목록이 찍혀 있었습니다.",
           "34행입니다. 32행에서 받은 이름을 그대로 넣은 글을 `PDFKit`이 HTML로 읽습니다. PDFKit이 부르는 wkhtmltopdf는 **서버 안에서 도는 브라우저**라서, 이름에 `<iframe src=\"file:///etc/passwd\">`를 적으면 서버의 파일이 수료증에 찍힙니다. 200자로 자른 26행은 이것을 막지 못합니다. 31행처럼 이름도 `h(name)`으로 넣고, `disable_local_file_access: true`와 `disable_javascript: true`를 함께 주세요. 브라우저로 보내는 화면이 아니라도 HTML을 만들 때는 이스케이프합니다."),
    Puzzle("거래처에 보내는 견적", "js", r'''import express from "express";
import ExcelJS from "exceljs";
import { db } from "./db.js";
import { requireStaff } from "./auth.js";

const router = express.Router();
const SHOWN = { header: { bold: true }, wide: 18 };

function heading(sheet) {
  sheet.getRow(1).font = SHOWN.header;
  sheet.views = [{ state: "frozen", ySplit: 1 }];
}

router.get("/quotes/:id/excel", requireStaff, async (req, res) => {
  const quote = await db.quote.findFirst({
    where: { id: Number(req.params.id), teamId: req.user.teamId },
    include: { items: true },
  });
  if (!quote) return res.sendStatus(404);

  const book = new ExcelJS.Workbook();
  book.creator = "";
  const sheet = book.addWorksheet("견적");
  sheet.columns = [
    { header: "품목", key: "name", width: SHOWN.wide },
    { header: "수량", key: "count", width: 8 },
    { header: "단가", key: "price", width: 12 },
    { header: "원가", key: "cost", width: 12, hidden: true },
  ];
  sheet.addRows(quote.items);
  heading(sheet);

  const total = book.addWorksheet("합계");
  total.addRow(["합계", quote.items.reduce((sum, i) => sum + i.count * i.price, 0)]);
  res.attachment(`quote-${quote.id}.xlsx`);
  await book.xlsx.write(res);
});

export default router;
''', "직원이 견적을 엑셀로 뽑아 거래처에 보냅니다. 거래처가 어느 날 우리가 얼마에 들여오는지 알고 있었습니다.",
           "28행입니다. 원가 칸을 빼지 않고 `hidden: true`로 숨기기만 했습니다. 받은 사람이 열을 골라 '숨기기 취소'를 누르면 원가가 나옵니다. 다른 팀의 견적을 막은 16행과 만든 사람을 비운 22행은 잘한 것입니다. 28행을 지우고, `addRows`에도 `quote.items.map(({ name, count, price }) => ({ name, count, price }))`처럼 보낼 칸만 넣으세요."),
    Puzzle("달력에 넣는 수업", "java", r'''// 동네 배움터: 수업을 달력에 넣는 .ics 파일을 만든다. 제목과 곳은 강사가 적는다.
@RestController
class LessonCalendar {
    private static final DateTimeFormatter UTC = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private final Lessons lessons;

    LessonCalendar(Lessons lessons) {
        this.lessons = lessons;
    }

    @GetMapping("/lessons/{id}.ics")
    ResponseEntity<String> download(@PathVariable long id, @AuthenticationPrincipal Member me) {
        Lesson lesson = lessons.findByIdAndMember(id, me.id()).orElseThrow(NotFound::new);
        return ResponseEntity.ok()
            .contentType(MediaType.parseMediaType("text/calendar;charset=utf-8"))
            .header("Content-Disposition", "attachment; filename=\"lesson-" + lesson.id() + ".ics\"")
            .body(write(lesson));
    }

    private static String write(Lesson lesson) {
        StringBuilder out = new StringBuilder();
        out.append("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//baeumteo//ko\r\nMETHOD:PUBLISH\r\nBEGIN:VEVENT\r\n");
        out.append("UID:lesson-").append(lesson.id()).append("@baeumteo.example\r\n");
        out.append("DTSTAMP:").append(UTC.format(Instant.now())).append("\r\n");
        out.append("DTSTART:").append(UTC.format(lesson.startsAt())).append("\r\n");
        out.append("ORGANIZER;CN=\"배움터\":mailto:hello@baeumteo.example\r\n");
        out.append("SUMMARY:" + lesson.title() + "\r\n");
        out.append("LOCATION:").append(escape(lesson.place())).append("\r\n");
        out.append("END:VEVENT\r\nEND:VCALENDAR\r\n");
        return out.toString();
    }

    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,")
            .replace("\r\n", "\\n").replace("\r", "\\n").replace("\n", "\\n");
    }
}
''', "수업을 휴대전화 달력에 넣는 파일을 만듭니다. 어느 강사의 수업을 받으면, 배움터가 만들지 않은 일정이 하나 더 생깁니다.",
           "27행입니다. 제목에 줄바꿈이 있으면 그 뒤가 새 칸이 됩니다. 제목을 `요가`, 줄바꿈, `END:VEVENT`, `BEGIN:VEVENT`…로 적으면 배움터의 이름으로 다른 일정과 링크가 들어갑니다. 28행처럼 `escape(lesson.title())`로 바꿔 적으세요. 내 수업인지 본 13행과, 번호만 넣은 16행은 괜찮습니다."),
    Puzzle("마을 학교의 확인서", "php", r'''<?php
// 마을 학교: 신청서에 적은 내용으로 확인서(.docx)를 만들어 내려받게 한다.
require 'app.php';

$me = require_login();
$stmt = $db->prepare('SELECT name, course, hours, memo FROM applies WHERE id = ? AND member_id = ?');
$stmt->execute([(int) ($_GET['id'] ?? 0), $me['id']]);
$apply = $stmt->fetch();
if (!$apply) {
    http_response_code(404);
    exit('없는 신청서입니다.');
}

function xml_text(string $text): string
{
    return htmlspecialchars($text, ENT_XML1 | ENT_QUOTES, 'UTF-8');
}

$path = tempnam(sys_get_temp_dir(), 'doc');
copy(__DIR__ . '/forms/confirm.docx', $path);
$zip = new ZipArchive();
$zip->open($path);
$xml = $zip->getFromName('word/document.xml');
$xml = str_replace('{{이름}}', xml_text($apply['name']), $xml);
$xml = str_replace('{{수업}}', xml_text($apply['course']), $xml);
$xml = str_replace('{{시간}}', (string) (int) $apply['hours'], $xml);
$xml = str_replace('{{남길 말}}', $apply['memo'], $xml);
$zip->addFromString('word/document.xml', $xml);
$zip->close();

header('Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document');
header('Content-Disposition: attachment; filename="confirm.docx"');
readfile($path);
unlink($path);
''', "신청서에 적은 내용으로 워드 확인서를 만들어 내려받게 합니다. 어떤 신청자가 받은 확인서에는 학교가 적지 않은 문단이 하나 더 있었습니다.",
           "27행입니다. 확인서의 본문은 XML이라, 남길 말에 `</w:t></w:r></w:p><w:p>…`를 적으면 문서의 구조가 바뀌어 이수 시간이나 도장 같은 문단을 지어 넣을 수 있습니다. `&` 하나만 있어도 문서가 열리지 않습니다. 24행처럼 `xml_text($apply['memo'])`로 바꿔 넣으세요. 숫자로 바꾼 26행은 괜찮습니다."),
    Puzzle("창고 문을 여는 앱", "swift", r'''import Foundation

// 마을 창고의 문을 여는 앱: 창고의 서버에 회원의 토큰을 보내면 문이 열린다.
final class DoorClient: NSObject, URLSessionDelegate {
    private let base = URL(string: "https://door.storage.example/api/")!
    private let vault: TokenVault
    private lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)

    init(vault: TokenVault) {
        self.vault = vault
    }

    func open(door: Int) async throws -> Bool {
        var request = URLRequest(url: base.appendingPathComponent("doors/\(door)/open"))
        request.httpMethod = "POST"
        request.timeoutInterval = 10
        request.setValue("Bearer \(try vault.token())", forHTTPHeaderField: "Authorization")
        let (_, response) = try await session.data(for: request)
        return (response as? HTTPURLResponse)?.statusCode == 204
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.host == "door.storage.example",
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
''', "휴대전화로 마을 창고의 문을 여는 앱입니다. 서버의 이름까지 확인하는데, 카페의 와이파이에서 문을 연 회원의 토큰이 새어 나갔습니다.",
           "29행입니다. 서버가 내민 인증서를 `SecTrustEvaluateWithError`로 확인하지 않고 그대로 믿습니다. 24행의 `host`는 앱이 접속하려던 이름일 뿐이라, 중간에 끼어든 사람의 서버에 이어져도 늘 `door.storage.example`입니다. 이 함수를 통째로 지우거나 `completionHandler(.performDefaultHandling, nil)`로 시스템에 맡기세요. 19행의 응답 확인과 17행의 토큰 싣기는 괜찮습니다."),
    Puzzle("수영장의 로그인", "kotlin", r'''// 마을 수영장의 로그인
package pool

import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController

data class LoginForm(val email: String, val password: String)

@RestController
class LoginController(
    private val members: MemberRepository,
    private val encoder: PasswordEncoder,
    private val sessions: SessionService,
    private val limiter: LoginLimiter,
) {
    @PostMapping("/login")
    fun login(@RequestBody form: LoginForm): ResponseEntity<String> {
        val email = form.email.trim().lowercase()
        if (!limiter.allow(email)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body("10분 뒤에 다시 시도하세요.")
        }
        val member = members.findByEmail(email)
            ?: return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("가입되지 않은 이메일입니다.")
        if (!encoder.matches(form.password, member.passwordHash)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("비밀번호가 맞지 않습니다.")
        }
        val cookie = sessions.start(member.id)
        return ResponseEntity.ok().header("Set-Cookie", cookie.toString()).body("환영합니다.")
    }
}
''', "로그인을 자주 틀리면 잠시 막고, 비밀번호는 해시로 견줍니다. 그런데 누군가 이 화면만 써서 동네 사람 가운데 누가 회원인지 알아냈습니다.",
           "27행입니다. 비밀번호가 틀렸을 때(29행)와 다른 답이라, 이메일만 바꿔 넣어 보면 회원인지 알 수 있습니다. 두 곳 모두 '이메일이나 비밀번호가 맞지 않습니다.'로 답하세요. 없는 회원일 때도 정해 둔 해시로 `encoder.matches`를 한 번 돌려야 답이 오는 시간까지 비슷해집니다. 24행의 '10분 뒤에'는 없는 이메일에도 똑같이 나오므로 괜찮습니다."),
    Puzzle("조합원 가입 화면", "html", r'''{# 마을 의료 생협의 가입 화면 #}
{% extends "base.html" %}
{% block content %}
<h1>조합원 가입</h1>
<form method="post" action="{{ url_for('join') }}">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <label>이름
    <input name="name" maxlength="30" autocomplete="name" required>
  </label>
  <label>이메일
    <input type="email" name="email" maxlength="254" autocomplete="username" required>
  </label>
  <label>비밀번호 (12자 이상)
    <input type="password" name="password" minlength="12" maxlength="128"
           autocomplete="new-password" required>
  </label>
  <label>비밀번호 확인
    <input type="password" name="password_again" minlength="12" maxlength="128"
           onpaste="return false" autocomplete="new-password" required>
  </label>
  <label>인증 번호 6자리
    <input name="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" required>
  </label>
  <button>가입하기</button>
</form>
{% if error %}<p role="alert">{{ error }}</p>{% endif %}
{% endblock %}
''', "비밀번호를 128자까지 받고, 관리 앱이 알아보게 autocomplete도 적었습니다. 그런데 조합원들이 가입할 때 긴 비밀번호를 포기하고 짧고 쉬운 것으로 바꿉니다.",
           "19행입니다. 확인 칸의 `onpaste`가 붙여넣기를 막습니다. 관리 앱이 지어 준 스무 글자를 손으로 똑같이 쳐야 하니, 사람들은 외우기 쉬운 것이나 다른 곳에서 쓰던 것으로 바꿉니다. 붙여넣기를 막아 얻는 것은 없습니다. 그 줄에서 `onpaste`를 지우세요. 22행의 6자리 제한은 인증 번호라서 괜찮습니다."),
    Puzzle("사진 서버의 도커 파일", "deploy", r'''# 마을 신문사: 사진을 줄이는 서버
FROM ubuntu:26.04@sha256:3d1556a8a18cf5307b121e0a98e93f1ddf1f3f8e092f1fddfd941254785b95d7

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*

COPY keys/photo-tools.asc /etc/apt/keyrings/photo-tools.asc

RUN echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/photo-tools.asc] https://apt.photo-tools.example/ubuntu resolute main" \
        > /etc/apt/sources.list.d/photo-tools.list \
    && echo "deb [arch=amd64 trusted=yes] https://apt.color-print.example/ubuntu resolute main" \
        > /etc/apt/sources.list.d/color-print.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends photo-resize color-profile \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/photo
COPY --chown=root:root app/ ./
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements.txt

USER 10001
CMD ["/opt/venv/bin/python", "resize.py"]
''', "바탕 이미지는 지문으로 못 박았고, 파이썬 라이브러리도 해시를 확인합니다. 저장소 주소도 모두 HTTPS입니다. 그래도 이미지에 남이 만든 프로그램이 들어올 길이 하나 있습니다.",
           "12행입니다. `trusted=yes`는 그 저장소의 서명을 확인하지 말라는 뜻입니다. HTTPS는 서버만 확인하므로, 저장소의 서버가 뚫리거나 주소가 남에게 넘어가면 바뀐 꾸러미가 관리자 권한으로 설치됩니다. 10행처럼 열쇠를 함께 넣고 `signed-by`로 정하세요."),
    Puzzle("마음 상담 센터의 오류 화면 되돌려 보기", "js", r'''// 마음 상담 센터: 오류가 나면 그 앞의 화면을 되돌려 볼 수 있게 한다.
import * as Sentry from '@sentry/react';
import { createRoot } from 'react-dom/client';
import { App } from './App.jsx';

Sentry.init({
  dsn: import.meta.env.VITE_SENTRY_DSN,
  environment: import.meta.env.MODE,
  tracesSampleRate: 0.05,
  replaysSessionSampleRate: 0,
  replaysOnErrorSampleRate: 1.0,
  integrations: [
    Sentry.replayIntegration({
      blockAllMedia: true,
      maskAllText: true,
      maskAllInputs: false,
    }),
  ],
  beforeSend(event) {
    if (event.request) delete event.request.cookies;
    return event;
  },
});

createRoot(document.getElementById('root')).render(<App />);
''', "오류가 났을 때 그 앞의 화면을 녹화해 개발자가 봅니다. 사진은 막았고, 화면의 글은 별표로 바꾸고, 쿠키도 지웁니다. 그래도 상담을 신청한 사람이 적은 글이 바깥 회사로 넘어갑니다. 몇 번째 줄 때문일까요?",
           "16행입니다. `maskAllText`는 화면에 **보이는 글**을 가리고, 입력 칸에 **적는 글**은 `maskAllInputs`가 가립니다. 처음 값은 둘 다 `true`인데 여기서 껐습니다. 비밀번호 칸은 도구가 따로 가리지만, 상담 글과 전화번호는 한 글자씩 적는 모습까지 녹화됩니다. 이 줄을 지우거나 `true`로 두세요. 꼭 보아야 하는 칸은 그 칸만 따로 정합니다."),
    Puzzle("마을 병원의 검사 결과지", "python", r'''"""마을 병원의 검사 결과지: 환자가 누르면 내려받기 주소를 만들어 준다."""
import os
from datetime import datetime, timedelta, timezone

from azure.storage.blob import BlobSasPermissions, generate_blob_sas
from flask import Blueprint, abort, redirect

from clinic.auth import current_patient, login_required
from clinic.db import find_result

results = Blueprint("results", __name__)


@results.get("/results/<int:number>")
@login_required
def download(number):
    row = find_result(number, patient_id=current_patient().id)
    if row is None:
        abort(404)
    sas = generate_blob_sas(
        account_name="villageclinic",
        container_name="results",
        blob_name=row.blob_name,
        account_key=os.environ["STORAGE_KEY"],
        permission=BlobSasPermissions(read=True),
        expiry=datetime.now(timezone.utc) + timedelta(days=365),
        protocol="https",
    )
    return redirect(f"https://villageclinic.blob.core.windows.net/results/{row.blob_name}?{sas}")
''', "로그인을 확인하고, 그 환자의 결과인지도 봅니다. 서명은 파일 하나에만, 읽기만, HTTPS로만 붙습니다. 그래도 이 주소가 병원 컴퓨터의 방문 기록에 남으면 다음 사람이 결과지를 봅니다. 몇 번째 줄 때문일까요?",
           "26행입니다. 누르자마자 내려받게 넘겨 주면서 기한을 1년으로 정했습니다. 로그인 확인은 **주소를 만들 때** 한 번뿐이고, 만들어진 주소는 1년 동안 누구에게나 열립니다. 기한은 내려받기를 시작할 때만 보므로 `timedelta(minutes=1)`이면 충분합니다."),
    Puzzle("마을은행의 본인 확인", "java", r'''@RestController
@RequestMapping("/api/phone")
public class PhoneController {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final SmsSender sms;
    private final StringRedisTemplate redis;
    private final RateLimiter limiter;

    public PhoneController(SmsSender sms, StringRedisTemplate redis, RateLimiter limiter) {
        this.sms = sms;
        this.redis = redis;
        this.limiter = limiter;
    }

    @PostMapping("/send")
    public ResponseEntity<?> send(@Valid @RequestBody PhoneForm form) {
        if (!limiter.allow("sms:" + form.phone(), 3, Duration.ofHours(1))) {
            return ResponseEntity.status(429).build();
        }
        String code = String.format("%06d", RANDOM.nextInt(1_000_000));
        redis.opsForValue().set("phone:" + form.phone(), code, Duration.ofMinutes(3));
        sms.sendMessage(form.phone(), "[마을은행] 인증번호 " + code);
        return ResponseEntity.ok(Map.of(
            "sent", true,
            "code", code,
            "seconds", 180));
    }

    @PostMapping("/check")
    public ResponseEntity<?> check(@Valid @RequestBody CheckForm form) {
        if (!limiter.allow("check:" + form.phone(), 5, Duration.ofMinutes(3))) {
            return ResponseEntity.status(429).build();
        }
        String saved = redis.opsForValue().getAndDelete("phone:" + form.phone());
        boolean same = saved != null && MessageDigest.isEqual(saved.getBytes(), form.code().getBytes());
        return same ? ResponseEntity.ok(Map.of("ok", true)) : ResponseEntity.status(400).build();
    }
}
''', "휴대전화 번호가 내 것인지 문자로 확인합니다. 번호는 안전한 난수로 만들고, 3분 뒤에 사라지고, 다섯 번만 받아 주고, 한 번 쓰면 없어집니다. 그런데 남의 번호로도 확인을 통과한 사람이 있습니다. 문자를 훔쳐보지는 않았습니다. 몇 번째 줄 때문일까요?",
           "25행입니다. 문자로 보낸 인증번호를 **요청한 사람의 브라우저에도** 돌려줍니다. 화면에 보이지 않아도 개발자 도구의 네트워크 탭에 그대로 나옵니다. 남의 번호를 넣고 응답에서 여섯 자리를 읽으면 통과합니다. 개발할 때 문자 요금을 아끼려고 넣은 줄이 남는 일이 많습니다. 응답에는 보냈다는 것과 남은 시간만 담습니다."),
    Puzzle("화면 묶음에 들어간 것", "js", r'''import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// 배포 서버의 환경 변수: DATABASE_URL, MAIL_PASSWORD, VITE_API_BASE
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const isTest = mode === "test";

  return {
    plugins: [react()],
    base: "/",
    server: {
      host: "127.0.0.1",
      port: 5173,
      proxy: {
        "/api": { target: env.VITE_API_BASE, changeOrigin: true },
      },
    },
    build: {
      outDir: "dist",
      sourcemap: false,
      emptyOutDir: true,
    },
    define: {
      __BUILD_TIME__: JSON.stringify(new Date().toISOString()),
      "process.env": env,
    },
    test: isTest ? { environment: "jsdom", globals: true } : undefined,
  };
});
''', "화면을 묶는 Vite의 설정입니다. 소스맵은 끄고, 개발 서버도 내 컴퓨터에서만 열립니다. 배포한 뒤 누군가 데이터베이스의 비밀번호를 알고 있었습니다. 서버는 뚫리지 않았고, 브라우저가 받은 파일에서 읽었다고 합니다. 몇 번째 줄 때문일까요?",
           "26행입니다. `define`에 적은 값은 **글자 그대로 자바스크립트 파일에 박힙니다.** 6행의 `loadEnv(…, \"\")`는 `VITE_`로 시작하지 않는 변수까지 모두 읽으므로, 묶은 컴퓨터의 `DATABASE_URL`과 `MAIL_PASSWORD`가 방문자 모두에게 갑니다. 화면에 필요한 것은 `import.meta.env.VITE_…`로 읽고, 꼭 넣어야 하면 이름 하나씩 적습니다. 이미 배포했다면 그 값들을 모두 새로 만들어야 합니다."),
    Puzzle("운세 앱에서 받은 열쇠", "kotlin", r'''@RestController
@RequestMapping("/api/login")
class KakaoLoginController(
    private val members: MemberRepository,
    private val tokens: SessionTokens,
    private val http: RestTemplate,
) {
    data class KakaoLogin(val accessToken: String, val device: String)
    data class KakaoUser(val id: Long)

    @PostMapping("/kakao")
    fun login(@RequestBody body: KakaoLogin): ResponseEntity<Any> {
        if (body.accessToken.length !in 20..200) {
            return ResponseEntity.badRequest().body(mapOf("message" to "다시 로그인해 주세요."))
        }
        val headers = HttpHeaders().apply { setBearerAuth(body.accessToken) }
        val answer = try {
            http.exchange("https://kapi.kakao.com/v2/user/me", HttpMethod.GET, HttpEntity<Void>(headers), KakaoUser::class.java)
        } catch (e: HttpClientErrorException) {
            return ResponseEntity.status(401).body(mapOf("message" to "카카오 로그인이 끝났습니다."))
        }
        val kakaoId = answer.body?.id ?: return ResponseEntity.status(401).build()
        val member = members.findByKakaoId(kakaoId) ?: members.save(Member(kakaoId = kakaoId))
        return ResponseEntity.ok(mapOf("token" to tokens.issue(member.id, body.device.take(40))))
    }
}
''', "휴대폰 앱이 카카오로 로그인한 뒤, 받은 액세스 토큰을 서버로 보내는 주소입니다. 토큰이 가짜면 카카오가 거절하므로 안전해 보입니다. 그런데 전혀 다른 '운세 앱'을 만든 사람이 우리 회원의 계정으로 들어왔습니다. 그 회원은 운세 앱에 카카오로 로그인했을 뿐입니다. 몇 번째 줄 때문일까요?",
           "18행입니다. `/v2/user/me`는 토큰의 **주인**이 누구인지만 알려 줍니다. 그 토큰이 **어느 앱에 발급된 것인지**는 묻지 않았으므로, 운세 앱이 받은 토큰을 여기에 넣어도 같은 사람으로 로그인됩니다. 먼저 `/v1/user/access_token_info`를 불러 `app_id`가 우리 앱의 번호인지 봅니다. 더 나은 방법은 앱이 인가 코드를 보내고 서버가 직접 토큰으로 바꾸거나, ID 토큰의 서명과 `aud`를 확인하는 것입니다."),
    Puzzle("언제나 통하는 서명", "js", r'''const express = require("express");
const session = require("express-session");
const { verifyMessage, isAddress } = require("ethers");
const members = require("./members");

const app = express();
app.use(express.json({ limit: "10kb" }));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: "lax", maxAge: 60 * 60 * 1000 },
}));

app.post("/login/wallet", async (req, res) => {
  const { address, signature } = req.body;
  if (!isAddress(address) || typeof signature !== "string") {
    return res.status(400).json({ message: "지갑을 다시 연결해 주세요." });
  }
  let signer;
  try {
    signer = verifyMessage(`market.example에 로그인합니다: ${address}`, signature);
  } catch {
    return res.status(400).json({ message: "서명을 읽지 못했습니다." });
  }
  if (signer.toLowerCase() !== address.toLowerCase()) {
    return res.status(401).json({ message: "지갑의 주인이 아닙니다." });
  }
  const member = await members.findByWallet(signer);
  if (!member) return res.status(404).json({ message: "가입한 지갑이 아닙니다." });
  req.session.regenerate((error) => {
    if (error) return res.status(500).json({ message: "잠시 뒤에 다시 해 주세요." });
    req.session.memberId = member.id;
    res.json({ name: member.name });
  });
});

module.exports = app;
''', "지갑으로 로그인하는 서버입니다. 비밀번호가 없으니 샐 것도 없고, 서명은 지갑의 주인만 만들 수 있습니다. 그런데 한 회원이 지난봄 가짜 장터에서 같은 문장에 서명한 뒤로, 누군가 그 회원으로 계속 들어옵니다. 세션을 모두 끊어도 다시 들어옵니다. 몇 번째 줄 때문일까요?",
           "22행입니다. 서명할 글이 **언제나 똑같아서**, 한 번 만들어진 서명이 영원히 통하는 비밀번호가 됩니다. 가짜 사이트가 같은 글에 서명을 받거나 요청 기록에서 서명이 새면 그대로 다시 쓸 수 있습니다. 로그인마다 서버가 무작위 값을 만들어 세션에 두고, 서명할 글에 넣고, 한 번 쓰면 지웁니다. 표준 문장(EIP-4361)을 쓰면 지갑이 글 속의 주소와 지금 열린 사이트를 견주어 경고해 줍니다."),
    Puzzle("복사하고 나서 남는 것", "swift", r'''import UIKit

final class AccountDetailViewController: UIViewController {
    private let vault: Vault
    private let accountID: UUID
    @IBOutlet private var siteLabel: UILabel!
    @IBOutlet private var copyButton: UIButton!

    init?(coder: NSCoder, vault: Vault, accountID: UUID) {
        self.vault = vault
        self.accountID = accountID
        super.init(coder: coder)
    }

    required init?(coder: NSCoder) { nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        siteLabel.text = vault.site(of: accountID)
    }

    @IBAction func copyTapped(_ sender: UIButton) {
        Task {
            guard await vault.unlock(reason: "저장한 비밀번호를 복사합니다") else { return }
            guard let password = try? await vault.password(of: accountID) else { return }
            UIPasteboard.general.string = password
            copyButton.setTitle("복사했습니다", for: .normal)
            try? await Task.sleep(for: .seconds(2))
            copyButton.setTitle("비밀번호 복사", for: .normal)
        }
    }
}
''', "비밀번호를 금고에 담아 두는 아이폰 앱입니다. 얼굴을 확인해야 금고가 열리고, 복사 단추를 누르면 2초 뒤 글자가 원래대로 돌아옵니다. 그런데 한 시간 뒤 옆자리의 맥에서 붙여 넣기를 했더니 그 비밀번호가 나왔습니다. 몇 번째 줄 때문일까요?",
           "26행입니다. `UIPasteboard.general.string`에 넣은 글은 **다른 것을 복사할 때까지** 남고, 같은 계정의 맥과 아이패드로도 넘어갑니다. 2초 뒤에 바뀌는 것은 단추의 글자뿐입니다. `setItems(_:options:)`로 `.localOnly`와 `.expirationDate`를 함께 정하면, 다른 기기로 가지 않고 정한 시각에 사라집니다. 금고를 여는 확인은 잘 되어 있지만, 꺼낸 다음의 값은 지켜 주지 못합니다."),
    Puzzle("알림을 켜는 버튼", "python", r'''import json
import os

from flask import Blueprint, abort, current_app, g, jsonify, request
from pywebpush import WebPushException, webpush

from .auth import login_required
from .store import subscriptions

bp = Blueprint("notify", __name__, url_prefix="/notify")
CLAIMS = {"sub": "mailto:admin@shop.example"}


@bp.post("/subscribe")
@login_required
def subscribe():
    info = request.get_json(silent=True) or {}
    if len(json.dumps(info)) > 2000:
        abort(413)
    subscriptions.save(owner=g.user.id, info=info.get("subscription"))
    return jsonify(ok=True)


@bp.post("/test")
@login_required
def send_test():
    row = subscriptions.latest(owner=g.user.id) or abort(404)
    try:
        webpush(row.info, json.dumps({"title": "알림이 켜졌습니다"}),
                vapid_private_key=os.environ["VAPID_KEY"], vapid_claims=dict(CLAIMS), timeout=5)
    except WebPushException as error:
        current_app.logger.warning("push failed: %s", error.__class__.__name__)
        return jsonify(ok=False), 502
    return jsonify(ok=True)
''', "쇼핑몰의 웹 알림을 켜고 시험 알림을 보내는 서버입니다. 로그인한 회원만 쓰고, 크기도 제한하고, 오류 내용도 보여 주지 않습니다. 그런데 서버의 기록에 이 프로그램이 사내 관리 서버로 접속을 시도한 자국이 남았습니다. 몇 번째 줄 때문일까요?",
           "20행입니다. 웹 푸시의 구독 정보에는 `endpoint`라는 **주소**가 들어 있고, 알림을 보낼 때 서버가 그 주소로 접속합니다. 원래는 브라우저가 구글이나 모질라의 주소를 적지만, 요청을 직접 만들면 `https://10.0.0.5/`처럼 아무 주소나 적을 수 있습니다. 게다가 `/test`의 200과 502가 접속이 되었는지까지 알려 줍니다. 저장하기 전에 `https`인지, 호스트가 `fcm.googleapis.com`, `updates.push.services.mozilla.com`, `*.push.apple.com`, `*.notify.windows.com` 가운데 하나인지 확인합니다."),
    Puzzle("지도 위의 배달", "cs", r'''using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;

namespace Shop.Realtime;

[Authorize]
public class OrderHub : Hub
{
    private readonly OrderStore _orders;

    public OrderHub(OrderStore orders) => _orders = orders;

    public override async Task OnConnectedAsync()
    {
        await Groups.AddToGroupAsync(Context.ConnectionId, "notice");
        await base.OnConnectedAsync();
    }

    public async Task FollowOrder(int orderId)
    {
        await Groups.AddToGroupAsync(Context.ConnectionId, $"order-{orderId}");
        await Clients.Caller.SendAsync("following", orderId);
    }

    public async Task MoveRider(int orderId, double lat, double lng)
    {
        if (!await _orders.IsRiderAsync(orderId, Context.UserIdentifier))
            throw new HubException("맡은 주문이 아닙니다.");
        await Clients.Group($"order-{orderId}").SendAsync("rider", lat, lng);
    }
}
''', "배달이 어디쯤 왔는지 지도에 바로 보여 주는 실시간 연결입니다. 로그인해야 연결되고, 위치를 보내는 사람이 그 주문을 맡았는지도 확인합니다. 그런데 어느 손님이 남의 집으로 가는 배달을 처음부터 끝까지 지켜보았습니다. 몇 번째 줄 때문일까요?",
           "21행입니다. 손님이 보낸 주문 번호로 **그 주문의 그룹에 바로 넣어** 줍니다. `[Authorize]`는 로그인했는지만 보므로, 번호를 하나씩 바꾸면 남의 배달 위치가 모두 옵니다. 보내는 쪽(`MoveRider`)은 확인하는데 듣는 쪽은 빠졌습니다. 들어가기 전에 `if (!await _orders.IsOwnerAsync(orderId, Context.UserIdentifier)) throw new HubException(...)`처럼 그 주문의 손님인지 봅니다."),
    Puzzle("친절한 가입 메일", "java", r'''package shop.member;

import java.security.SecureRandom;
import java.util.Base64;

import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class JoinService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final MemberRepository members;
    private final PasswordEncoder encoder;
    private final JavaMailSender mailer;

    public JoinService(MemberRepository members, PasswordEncoder encoder, JavaMailSender mailer) {
        this.members = members;
        this.encoder = encoder;
        this.mailer = mailer;
    }

    @Transactional
    public void invite(String name, String email) {
        byte[] bytes = new byte[18];
        RANDOM.nextBytes(bytes);
        String password = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        members.save(new Member(name, email, encoder.encode(password)));

        SimpleMailMessage message = new SimpleMailMessage();
        message.setTo(email);
        message.setSubject("가입을 환영합니다");
        message.setText("아이디: " + email + "\n비밀번호: " + password);
        mailer.send(message);
    }
}
''', "관리자가 회원을 초대하면 비밀번호를 만들어 주는 코드입니다. 안전한 난수로 만들고, 데이터베이스에는 해시만 넣습니다. 그런데 반년 뒤 어느 회원의 **메일함**이 뚫리자 이 쇼핑몰의 계정도 바로 넘어갔습니다. 몇 번째 줄 때문일까요?",
           "35행입니다. 해시로만 저장한 비밀번호를 **메일에는 그대로** 적어 보냅니다. 메일은 받은 편지함, 보낸 편지함, 중간의 서버와 백업에 몇 년씩 남습니다. 비밀번호를 보내지 말고, 한 번만 쓰고 한 시간 뒤에 끝나는 링크를 보내 회원이 직접 정하게 합니다. 링크의 값도 데이터베이스에는 해시로 둡니다."),
    Puzzle("한 줄로 줄인 스크립트", "js", r'''const path = require("path");
const CopyPlugin = require("copy-webpack-plugin");
const HtmlPlugin = require("html-webpack-plugin");

module.exports = {
  mode: "production",
  entry: "./src/main.js",
  output: {
    path: path.resolve(__dirname, "dist"),
    filename: "assets/[name].[contenthash].js",
    clean: true,
  },
  devtool: "source-map",
  module: {
    rules: [
      { test: /\.jsx?$/, exclude: /node_modules/, use: "babel-loader" },
      { test: /\.css$/, use: ["style-loader", "css-loader"] },
    ],
  },
  plugins: [
    new HtmlPlugin({ template: "./src/index.html" }),
    new CopyPlugin({ patterns: [{ from: "public", to: "." }] }),
  ],
};
''', "쇼핑몰의 화면을 묶어 배포하는 webpack 설정입니다. `dist` 폴더를 그대로 웹 서버에 올립니다. 스크립트는 한 줄로 줄여 나가는데, 어느 날 누군가 회사만 아는 주석과 변수 이름까지 적어 가며 문의를 보냈습니다. 몇 번째 줄 때문일까요?",
           "13행입니다. `devtool: \"source-map\"`은 스크립트마다 `.map` 파일을 만들고, 스크립트 끝에 그 이름을 적습니다. 개발자 도구를 열면 **원래 소스가 주석까지** 나옵니다. 배포할 때는 `devtool: false`로 끄거나, `hidden-source-map`으로 만들어 오류 수집 도구에만 올리고 폴더에서 지웁니다. 다만 소스가 가려진다고 안전해지는 것은 아니니, 확인은 서버에서 해야 합니다."),
    Puzzle("저절로 보내진 선물", "kotlin", r'''class LinkActivity : AppCompatActivity() {
    private val wallet by lazy { Wallet(this) }
    private val api by lazy { ShopApi.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val link = intent.data ?: return finish()
        when (link.path) {
            "/product" -> openProduct(link.getQueryParameter("id"))
            "/gift" -> openGift(link)
            else -> finish()
        }
    }

    private fun openProduct(id: String?) {
        val number = id?.toLongOrNull() ?: return finish()
        startActivity(ProductActivity.intentFor(this, number))
        finish()
    }

    private fun openGift(link: Uri) {
        val to = link.getQueryParameter("to") ?: return finish()
        val amount = link.getQueryParameter("amount")?.toIntOrNull() ?: return finish()
        if (amount !in 1..50_000) return finish()
        lifecycleScope.launch {
            wallet.sendGift(to, amount)
            Toast.makeText(this@LinkActivity, R.string.gift_sent, Toast.LENGTH_SHORT).show()
            finish()
        }
    }
}
''', "쇼핑몰 앱에서 `https://shop.example/`로 시작하는 링크를 받는 화면입니다. 연결 확인도 되어 있어 다른 앱은 끼어들지 못하고, 금액도 5만 원까지만 받습니다. 그런데 게시판의 '이벤트 보기'를 눌렀을 뿐인데 적립금이 모르는 사람에게 갔다는 신고가 들어왔습니다. 몇 번째 줄 때문일까요?",
           "26행입니다. 링크에 적힌 `to`와 `amount`로 **묻지 않고 바로** 보냅니다. 링크는 누구나 만들어 어디에나 붙일 수 있고, 앱에는 이미 로그인되어 있습니다. 연결 확인은 링크를 받는 앱이 맞는지만 볼 뿐, 링크를 만든 사람이 누구인지는 알려 주지 않습니다. 금액의 한도는 한 번의 피해를 줄일 뿐입니다. 받는 사람과 금액을 보여 주는 화면을 열고, 사람이 단추를 눌렀을 때 보냅니다."),
    Puzzle("비밀 변수로 가린 비밀번호", "deploy", r'''variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_db_instance" "main" {
  identifier          = "shop-db"
  engine              = "mysql"
  instance_class      = "db.t4g.small"
  allocated_storage   = 20
  storage_encrypted   = true
  publicly_accessible = false
  username            = "shop"
  password            = var.db_password
}

resource "aws_instance" "web" {
  ami                    = var.ami_id
  instance_type          = "t3.small"
  vpc_security_group_ids = [aws_security_group.web.id]

  user_data = <<-EOF
    #!/bin/bash
    set -euo pipefail
    dnf install -y shop-server
    echo "DB_HOST=${aws_db_instance.main.address}" >> /etc/shop.env
    echo "DB_PASSWORD=${var.db_password}" >> /etc/shop.env
    chown shop: /etc/shop.env && chmod 600 /etc/shop.env
    systemctl enable --now shop
  EOF
}
''', "쇼핑몰의 데이터베이스와 웹 서버를 만드는 테라폼입니다. 비밀번호는 `sensitive` 변수로 받고, 서버 안의 파일도 주인만 읽게 했습니다. 그런데 웹에서 주소를 대신 가져오는 기능의 구멍 하나로 데이터베이스의 비밀번호가 새어 나갔습니다. 몇 번째 줄 때문일까요?",
           "27행입니다. `user_data`는 서버를 켤 때 넘기는 스크립트인데 **암호화되지 않고 계속 남습니다.** 서버 안에서는 `169.254.169.254/latest/user-data`에서 누구나 읽을 수 있습니다. `/etc/shop.env`를 주인만 읽게 해도 원본인 스크립트가 그대로 보입니다. `sensitive`는 테라폼의 화면에서만 가려 줍니다. 14행의 값도 상태 파일에는 남지만, 그것은 웹에서 읽을 수 있는 곳이 아닙니다. 스크립트에는 비밀 보관소에서 읽는 명령만 적고, 이 서버에 그 비밀 하나만 읽는 역할을 줍니다."),
    Puzzle("인터넷이 끊겨도 열리는 병원", "js", r'''const CACHE = "clinic-v3";
const SHELL = ["/offline.html", "/assets/app.js", "/assets/app.css"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(SHELL)));
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name !== CACHE) await caches.delete(name);
    }
  })());
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  event.respondWith(answer(event.request));
});

async function answer(request) {
  const cache = await caches.open(CACHE);
  try {
    const fresh = await fetch(request);
    if (fresh.status === 200) await cache.put(request, fresh.clone());
    return fresh;
  } catch {
    return (await cache.match(request)) || cache.match("/offline.html");
  }
}
''', "병원 예약 사이트의 서비스 워커입니다. 서버는 진료 기록의 응답마다 `Cache-Control: no-store`를 붙이고, 로그아웃하면 쿠키도 지웁니다. 그런데 도서관 컴퓨터에서 로그아웃한 사람의 진료 기록을, 다음 사람이 인터넷 선을 뽑고 열어 보았습니다. 몇 번째 줄 때문일까요?",
           "25행입니다. 성공한 답을 **가리지 않고 모두** 저장합니다. 서비스 워커의 저장소(Cache Storage)는 `no-store`를 따르지 않습니다. 개발자가 넣으라고 하면 넣고, 지우라고 할 때까지 남습니다. 28행은 저장된 것을 꺼낼 뿐이라, 저장하지 않았다면 안내 화면만 나옵니다. `SHELL`에 적은 파일만 저장하고, 로그아웃의 응답에는 `Clear-Site-Data: \"cache\", \"cookies\", \"storage\"`를 붙입니다."),
    Puzzle("주소를 숫자 이름표로 쓴 곳", "python", r'''from prometheus_client import Counter
from flask import Flask, request

app = Flask(__name__)
REQUESTS = Counter("http_requests_total", "요청 수", ["method", "route", "status"])


@app.after_request
def count(response):
    REQUESTS.labels(method=request.method, route=request.path, status=response.status_code).inc()
    return response


@app.route("/reset/<token>")
def reset(token):
    return "ok"
''', "쇼핑몰 서버의 요청 수를 세는 프로그램입니다. `route`에 주소를 넣으면 `/reset/<token>`이 나올 때마다 그 주소가 새 줄이 됩니다. 어느 줄 때문일까요?",
           "10행입니다. `request.path`는 주소 그대로라서 토큰과 사용자 번호가 이름표가 됩니다. 이름표 값이 끝없이 늘어나 메모리가 차고, 재설정 링크까지 숫자 화면에 실립니다. `route`에는 `/reset/{token}`처럼 틀만 넣거나, 정해 둔 목록에 없으면 `other`로 모읍니다."),
]


def answers(puzzle):
    return check_code(puzzle.code, lang=puzzle.lang).issues


def register(app, missions):
    @app.get("/code/quiz")
    def code_quiz_list():
        return render_template("code_list.html", heading="취약한 줄 찾기", about="짧은 코드를 읽고 공격할 수 있는 줄을 고릅니다. 비슷하지만 안전한 줄이 섞여 있습니다.",
                               items=PUZZLES, done=missions.finished("quiz"), groups=grouped(p.lang for p in PUZZLES), endpoint="code_quiz", langs=LANGS)

    @app.route("/code/quiz/<int:number>", methods=["GET", "POST"])
    def code_quiz(number):
        if not 1 <= number <= len(PUZZLES):
            abort(404, "그런 문제가 없습니다.")
        puzzle = PUZZLES[number - 1]
        picked = request.form.get("line", type=int)
        issues = answers(puzzle) if request.method == "POST" else []
        if picked in {i.line for i in issues}:
            missions.finish("quiz", number)
        return render_template(
            "code_quiz.html", puzzle=puzzle, number=number, total=len(PUZZLES),
            rows=list(enumerate(puzzle.code.rstrip("\n").split("\n"), 1)), picked=picked, issues=issues, tried=request.method == "POST",
            right=picked in {i.line for i in issues}, lines={i.line for i in issues}, lang=LANGS[puzzle.lang], topics=TOPICS)
