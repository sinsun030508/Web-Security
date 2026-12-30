"""루비(Rails, Sinatra) 코드와 ERB 화면 검사."""

import random
import time

import pytest

from lab.code_check import SAMPLES, check_code, guess_lang
from lab.code_ruby import normal

HIGH, MID, LOW = "높음", "중간", "낮음"


def found(body, name="a.rb"):
    result = check_code(body, name)
    assert result.lang == "ruby" and not result.error
    return [(i.key, i.severity) for i in result.issues]


def action(body):
    rows = "\n    ".join(body.split("\n"))
    return f"class ItemsController < ApplicationController\n  def act\n    {rows}\n  end\nend\n"


@pytest.mark.parametrize("body, expected", [
    # SQL
    ("User.where(\"name = '#{params[:name]}'\")", ("sqli", HIGH)),
    ("User.where(\"name = '\" + params[:name] + \"'\")", ("sqli", HIGH)),
    ("name = params[:name].strip\nUser.where(\"name = '#{name}'\").first", ("sqli", HIGH)),
    ("User.where(params[:filter])", ("sqli", HIGH)),
    ("User.find_by_sql(<<~SQL)\n  SELECT * FROM users\n  WHERE name = '#{params[:name]}'\nSQL", ("sqli", HIGH)),
    ("db.execute \"SELECT * FROM users WHERE name = '#{params[:name]}'\"", ("sqli", HIGH)),
    ("Item.order(params[:sort])", ("sqli", MID)),
    ("Item.order(Arel.sql(params[:sort]))", ("sqli", HIGH)),
    ("User.where(\"name = ?\", params[:name])", None),
    ("User.where([\"name = ?\", params[:name]])", None),
    ("User.where(\"name = :name\", name: params[:name])", None),
    ("User.where(name: params[:name]).order(:id)", None),
    ("Item.find(params[:id])", None),
    ("User.where(\"id = #{params[:id].to_i}\")", None),
    ("User.where(\"id = #{Integer(params[:id])}\")", None),
    ("User.where(\"name = #{User.connection.quote(params[:name])}\")", None),
    ("dir = params[:dir] == \"desc\" ? \"desc\" : \"asc\"\nItem.order(\"price #{dir}\")", None),
    ("return head(:bad_request) unless %w[name price].include?(params[:sort])\nItem.order(params[:sort])", None),
    ("sort = SORTS.fetch(params[:sort], \"name\")\nItem.order(sort)", None),
    ("sort = params[:sort].presence_in(%w[name price]) || \"name\"\nItem.order(\"#{sort} asc\")", None),
    # 명령
    ("system(\"ping -c 1 #{params[:host]}\")", ("cmdi", HIGH)),
    ("out = `ping -c 1 #{params[:host]}`", ("cmdi", HIGH)),
    ("out = %x(ping -c 1 #{params[:host]})", ("cmdi", HIGH)),
    ("out, status = Open3.capture2e(\"ping \" + params[:host])", ("cmdi", HIGH)),
    ("system(\"sh\", \"-c\", \"ping #{params[:host]}\")", ("cmdi", HIGH)),
    ("text = open(params[:url]).read", ("cmdi", HIGH)),
    ("system(\"ping\", \"-c\", \"1\", params[:host])", None),
    ("system(\"ping -c 1 #{Shellwords.escape(params[:host])}\")", None),
    ("system(\"ping -c 1 #{params[:host].shellescape}\")", None),
    ("return head(:bad_request) unless params[:host].match?(/\\A[a-z0-9.-]+\\z/)\nsystem(\"ping -c 1 #{params[:host]}\")", None),
    # 화면
    ("@title = \"<b>#{params[:title]}</b>\".html_safe", ("xss", HIGH)),
    ("render html: params[:title].html_safe", ("xss", HIGH)),
    ("@title = \"<b>#{h(params[:title])}</b>\".html_safe", None),
    ("@title = \"<br>\".html_safe", None),
    ("render plain: params[:title]", None),
    ("render json: { title: params[:title] }", None),
    ("render inline: \"<h1>#{params[:title]}</h1>\"", ("ssti", HIGH)),
    ("ERB.new(params[:text]).result", ("ssti", HIGH)),
    # 파일
    ("send_file Rails.root.join(\"files\", params[:name])", ("traversal", HIGH)),
    ("text = File.read(\"files/#{params[:name]}\")", ("traversal", HIGH)),
    ("render file: params[:page]", ("traversal", HIGH)),
    ("render params[:page]", ("traversal", MID)),
    ("send_file File.join(\"files\", File.basename(params[:name]))", None),
    ("path = File.expand_path(params[:name], ROOT)\nreturn head(:not_found) unless path.start_with?(\"#{ROOT}/\")\nsend_file path", None),
    ("send_file Photo.find(params[:id]).path", None),
    # 이동과 접속
    ("redirect_to params[:next]", ("redirect", MID)),
    ("redirect_to params[:next], allow_other_host: true", ("redirect", HIGH)),
    ("redirect_to params[:next], allow_other_host: false", None),
    ("redirect_to url_from(params[:next]) || root_path", None),
    ("redirect_to \"/items/#{params[:id]}\"", None),
    ("redirect_to item_path(params[:id])", None),
    ("redirect_to action: :show, id: params[:id]", None),
    ("body = Net::HTTP.get(URI(params[:url]))", ("ssrf", HIGH)),
    ("body = URI.open(params[:url]).read", ("ssrf", HIGH)),
    ("uri = URI.parse(params[:url])\nreturn head(:bad_request) unless HOSTS.include?(uri.host)\nbody = Net::HTTP.get(uri)", None),
    ("body = HTTParty.get(\"https://api.shop.example/items/#{params[:id]}\")", None),
    # 코드와 객체
    ("eval(params[:code])", ("code", HIGH)),
    ("params[:kind].classify.constantize.find(params[:id])", ("code", HIGH)),
    ("item.public_send(params[:act])", ("code", HIGH)),
    ("item.public_send(\"#{params[:act]}_by_user\")", None),
    ("KINDS.fetch(params[:kind]).find(params[:id])", None),
    ("Marshal.load(Base64.decode64(cookies[:cart]))", ("deserialize", HIGH)),
    ("YAML.unsafe_load(params[:text])", ("deserialize", HIGH)),
    ("YAML.load(params[:text])", ("deserialize", MID)),
    ("YAML.safe_load(params[:text])", None),
    # 항목
    ("user.update(params.require(:user).permit!)", ("mass", HIGH)),
    ("user.update(params.require(:user).permit(:name, :admin))", ("mass", MID)),
    ("user.update(params.require(:user).permit(:name, :email))", None),
    # 올린 파일
    ("file = params[:photo]\nFile.binwrite(\"public/#{file.original_filename}\", file.read)", ("upload", HIGH)),
    ("file = params[:photo]\nFile.binwrite(Rails.root.join(\"up\", File.basename(file.original_filename)), file.read)", ("upload", MID)),
    ("file = params[:photo]\nFile.binwrite(\"up/#{SecureRandom.uuid}#{File.extname(file.original_filename)}\", file.read)", None),
])
def test_actions(body, expected):
    assert found(action(body)) == ([expected] if expected else [])


def test_line_anchors_do_not_guard():
    body = "host = params[:host]\nreturn head(:bad_request) unless host =~ /^[a-z.]+$/\nsystem(\"ping #{host}\")"
    result = check_code(action(body), "a.rb")
    assert [(i.key, i.line) for i in result.issues] == [("cmdi", 5), ("anchor", 4)] and "\\z" in result.issues[1].good


def test_inputs_come_in_many_ways():
    # 짧은 함수가 돌려준 값은 같은 파일에서 따라간다
    helper = "class A < ApplicationController\n  def index\n    @items = Item.order(Arel.sql(sort_column))\n  end\n  private\n  def sort_column\n    {}\n  end\nend\n"
    assert found(helper.format("params[:sort]")) == [("sqli", HIGH)]
    assert not found(helper.format('Item.column_names.include?(params[:sort]) ? params[:sort] : "name"'))
    # 라이브러리의 params는 요청이 아닐 수 있다
    assert not found("class Client\n  def get(params)\n    system(\"curl #{params[:url]}\")\n  end\nend\n") or found("class Client\n  def get(params)\n    system(\"curl #{params[:url]}\")\n  end\nend\n") == [("cmdi", MID)]
    # 앞 함수의 값은 다음 함수로 이어지지 않는다
    assert not found("class A < ApplicationController\n  def a\n    path = params[:p]\n  end\n  def b\n    path = Photo.first.path\n    send_file path\n  end\nend\n")


def test_sinatra():
    head = "require 'sinatra'\n"
    assert found(head + 'get "/hi" do\n  "<h1>#{params[:name]}</h1>"\nend\n') == [("xss", HIGH)]
    assert not found(head + 'get "/hi" do\n  "<h1>#{h(params[:name])}</h1>"\nend\n')
    assert found(head + 'get "/go" do\n  redirect params["next"]\nend\n') == [("redirect", HIGH)]
    assert found(head + 'get "/t" do\n  erb "안녕 #{params[:name]}"\nend\n') == [("ssti", HIGH)]
    assert not found(head + 'get "/t" do\n  erb :hello, locals: { name: params[:name] }\nend\n')
    assert found(head + 'post "/u" do\n  User.create(params[:user])\nend\n') == [("mass", HIGH)]


@pytest.mark.parametrize("line, expected", [
    ("skip_before_action :verify_authenticity_token", ("csrf", MID)),
    ("protect_from_forgery with: :exception", None),
    ("config.action_controller.allow_forgery_protection = false", ("csrf", MID)),
    ("config.action_controller.allow_forgery_protection = false # test environment", None),
    ("http.verify_mode = OpenSSL::SSL::VERIFY_NONE", ("tls", MID)),
    ("http.verify_mode = OpenSSL::SSL::VERIFY_PEER", None),
    ("JWT.decode(token, nil, false)", ("jwt", HIGH)),
    ('JWT.decode(token, key, true, algorithm: "HS256")', None),
    ('JWT.encode(payload, "shop-key", "HS256")', ("weakkey", HIGH)),
    ("doc = Nokogiri::XML(text) { |config| config.noent }", ("xxe", MID)),
    ("hashed = Digest::SHA256.hexdigest(password)", ("storage", MID)),
    ("sum = Digest::SHA256.hexdigest(body)", None),
    ("token = rand(10**8)", ("token", MID)),
    ("token = SecureRandom.hex(32)", None),
    ("dice = rand(6)", None),
    ("cookies[:session] = { value: id }", ("cookie", MID)),
    ("cookies[:session] = { value: id, httponly: true }", None),
    ("cookies[:theme] = { value: id }", None),
    ("render json: { error: e.backtrace }", ("errors", LOW)),
    ("config.force_ssl = true; config.consider_all_requests_local = true", ("debug", MID)),
    ("config.consider_all_requests_local = true", None),
    ("entry.extract(File.join(dir, entry.name))", ("zipslip", HIGH)),
])
def test_shapes(line, expected):
    assert found(line) == ([expected] if expected else [])


def test_secrets_are_hidden():
    for line in ('password = "Zq7CanaryX9k2"', "config.secret_key_base = 'Zq7CanaryX9k2'", 'set :session_secret, "Zq7CanaryX9k2"', '{ "api_key" => "Zq7CanaryX9k2" }'):
        result = check_code("x = 1\n" + line, "a.rb")
        assert [(i.key, i.line) for i in result.issues] == [("secret", 2)] and "Zq7CanaryX9k2" not in str(result)
    for line in ('password = ENV["SHOP_PASSWORD_1"]', 'password = ENV.fetch("SHOP_PASSWORD_1")', 'validates :password, presence: true'):
        assert not found(line)


def test_erb_page():
    page = """<h1><%= @item.name %></h1>
<%# raw @item.text %>
<%= raw @item.text %>
<%== params[:q] %>
<%= sanitize(@item.text) %>
<input value=<%= @item.name %>>
<a href="<%= params[:back] %>">뒤로</a>
<form action="/a" method="post"></form>
<form action="/a" method="post"><%= token_tag %></form>
<script>
  const a = "<%= params[:q] %>";
  const b = <%= raw @item.to_json %>;
  const c = "<%= j @item.name %>";
  box.innerHTML = location.hash;
</script>
<%= link_to "목록", items_path %>
"""
    result = check_code(page, "show.html.erb")
    assert sorted((i.line, i.deep, i.severity) for i in result.issues) == [
        (3, "xss", MID), (4, "xss", HIGH), (6, "xss", MID), (7, "xss", HIGH), (8, "csrf", MID), (11, "xss", HIGH), (14, "xss", MID)]
    assert guess_lang(page) == "ruby"


def test_strings_become_plain():
    assert normal("a = \"x #{b} y\" # c") == 'a = ("x " + (b) + " y") '
    assert normal("a = 'it #{b}'") == 'a = "it #{b}"'
    assert normal("a = <<~X, 1\n  hi #{b}\nX\nc") == 'a = ("  hi " + (b) + " "), 1\n\n\nc'
    assert normal("a = %w[b c]") == 'a = ["b", "c"]'
    assert normal("a = b / c / d") == "a = b / c / d"
    assert normal("a =~ /\\A[a-z]+\\z/i") == "a =~ RX_FULL" and normal("a.gsub(/[^a-z]/, '')") == 'a.gsub(RX_NOT, "")'
    assert normal("=begin\nsystem(a)\n=end\nb") == "\n\n\nb"


def test_comments_and_sample():
    assert not found(action("# redirect_to params[:next]\nputs 'system(params[:a])'"))
    result = check_code(SAMPLES["ruby"])
    assert guess_lang(SAMPLES["ruby"]) == result.lang == "ruby"
    assert {i.key for i in result.issues} == {"csrf", "sqli", "cmdi", "anchor", "traversal", "mass", "redirect", "code", "xss", "token"} and all(i.good for i in result.issues)
    assert not any("안전" in i.source for i in result.issues)
    for key, text in SAMPLES.items():
        assert (guess_lang(text) == "ruby") == (key == "ruby"), key


def test_broken_and_large_files():
    dice, base = random.Random(3), SAMPLES["ruby"]
    for name in ("a.rb", "a.erb"):
        for _ in range(100):
            rows = list(base if name == "a.rb" else "<% x do %><%= raw a %>\n<script><%= b %></script>" * 9)
            for _ in range(dice.randint(1, 30)):
                rows[dice.randrange(len(rows))] = dice.choice("{}[]()<>\"'`%#/|\\;=~*\n ")
            check_code("".join(rows), name)
    began = time.perf_counter()
    for part in ('"', '"#{', '"#{a}" + ', "'", "`", "/", "/a", "%w[", "%(", "<<~A\n", "<<A, ", "=begin\n", "#", "{", "(", "def a(", "def a\n", "a = b\n", "a = b + ", "a.", "a ? ", "a[", "params[:a]", "params.fetch(:a, ",
                 "system ", "raw(", ".html_safe", "x.where(", " ", "\n", "render a, ", "get 'a' do ", "a.to_i", "a.b(c)", "<%", "<%= ", "<script>", "<form method=post ", "<a b="):
        for text, name in ((part * (30_000 // len(part)), "a.rb"), ((part * 30 + "\n") * (30_000 // len(part) // 30), "a.erb")):
            start = time.perf_counter()
            check_code(text, name)
            guess_lang(text)
            took = time.perf_counter() - start
            assert took < 5, (part, name, took)
    assert time.perf_counter() - began < 40
